// Detectores v1.4 del edge (señales baratas post/pre-request):
//   - enum404: ráfaga de respuestas 404 del upstream por IP
//     (enumeración de rutas/archivos) → score tipo firma.
//   - credstuff: flood de POSTs fallidos a rutas de auth por IP
//     (credential stuffing); un login OK (2xx-3xx) resetea.
//   - botshape: UA de browser sin headers de browser (Accept-Language,
//     Accept-Encoding, sec-fetch-*) → bot haciéndose pasar por humano.
//   - canary: paths trampa empujados por el control; tocarlos es
//     certeza casi total de scanner → score máximo + deny.
//
// Todo corre en O(1) por request: contadores en memoria con ventana
// deslizante, sin I/O — igual que el sentinel.
package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/proxea/proxea/internal/sentinel"
	"github.com/proxea/proxea/internal/telemetry"
)

// ipWindow es un contador por IP con ventana deslizante: guarda los
// timestamps de hits recientes y poda los que salen de la ventana en
// cada add. Las IPs sin hits en ventana quedan con slice de 1 — mismo
// patrón de memoria que el map de IPs del sentinel (acotado por
// tráfico, sin goroutines de limpieza).
type ipWindow struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newIPWindow() *ipWindow { return &ipWindow{hits: map[string][]time.Time{}} }

// add registra un hit de ip en now y devuelve cuántos hits quedan
// dentro de la ventana (incluido este).
func (w *ipWindow) add(ip string, now time.Time, window time.Duration) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	cutoff := now.Add(-window)
	h := w.hits[ip]
	i := 0
	for i < len(h) && !h[i].After(cutoff) {
		i++
	}
	h = append(h[i:], now)
	w.hits[ip] = h
	return len(h)
}

// reset olvida el contador de una IP (p.ej. login exitoso).
func (w *ipWindow) reset(ip string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.hits, ip)
}

// dedup es un "una vez por ventana" por clave: mark devuelve true si
// la clave no se vio dentro del ttl (y la registra). Sirve para no
// inflar score repitiendo el mismo evento barato (botshape ip+ua).
type dedup struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

func newDedup(ttl time.Duration) *dedup {
	return &dedup{ttl: ttl, seen: map[string]time.Time{}}
}

func (d *dedup) mark(key string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.seen[key]; ok && now.Sub(t) < d.ttl {
		return false
	}
	d.seen[key] = now
	// poda ocasional: el map acota por tráfico pero conviene un tope.
	if len(d.seen) > 10000 {
		for k, t := range d.seen {
			if now.Sub(t) >= d.ttl {
				delete(d.seen, k)
			}
		}
	}
	return true
}

// Canaries es la lista de paths canario que el control empuja en el
// pull (campo canary_paths). Swap atómico como vhosts/allowlist:
// Set reemplaza toda la lista; Match es lock-free en request path.
// Lista vacía → feature inactiva. Match por prefijo case-insensitive
// (mismo criterio que honeypots).
type Canaries struct {
	v atomic.Value // []string prefijos lowercased
}

// Set normaliza (trim + lowercase) y guarda la lista vigente.
func (c *Canaries) Set(paths []string) {
	if c == nil {
		return
	}
	norm := make([]string, 0, len(paths))
	for _, p := range paths {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			norm = append(norm, p)
		}
	}
	c.v.Store(norm)
}

// List devuelve los canaries vigentes (cache persist, tests).
func (c *Canaries) List() []string {
	if c == nil {
		return nil
	}
	if l, ok := c.v.Load().([]string); ok {
		return l
	}
	return nil
}

// Match devuelve el prefijo canario que matchea path, o "".
func (c *Canaries) Match(path string) string {
	l := c.List()
	if len(l) == 0 {
		return ""
	}
	low := strings.ToLower(path)
	for _, p := range l {
		if strings.HasPrefix(low, p) {
			return p
		}
	}
	return ""
}

// browserMarkers: tokens que un UA de browser real siempre trae.
// El bot que se disfraza copia UAs completas, así que cualquiera de
// estos tokens ya vale como "parece browser".
var browserMarkers = []string{"Mozilla", "Chrome", "Safari", "Firefox"}

// staticExt: extensiones de assets que un browser pide sin ser
// sospechoso — el shape check no corre sobre estáticos (un cliente
// real pidiendo /app.css directo tampoco trae contexto de página).
var staticExt = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".webp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
	".otf": true, ".mp4": true, ".webm": true, ".mp3": true,
	".wav": true, ".pdf": true, ".wasm": true,
}

func isStaticPath(path string) bool {
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		return staticExt[strings.ToLower(path[i:])]
	}
	return false
}

// hasSecFetch: ¿trae algún header Sec-Fetch-*? Los browsers modernos
// los mandan en toda navegación; un bot que copia UA no.
func hasSecFetch(h http.Header) bool {
	for k := range h {
		if len(k) >= 10 && strings.EqualFold(k[:10], "Sec-Fetch-") {
			return true
		}
	}
	return false
}

// botShapeSuspect: UA que parece browser PERO le faltan TODOS los
// headers que un browser manda siempre (Accept-Language,
// Accept-Encoding y cualquier Sec-Fetch-*). Requests a assets
// estáticos no cuentan.
func botShapeSuspect(r *http.Request) bool {
	ua := r.UserAgent()
	browser := false
	for _, m := range browserMarkers {
		if strings.Contains(ua, m) {
			browser = true
			break
		}
	}
	if !browser || isStaticPath(r.URL.Path) {
		return false
	}
	return r.Header.Get("Accept-Language") == "" &&
		r.Header.Get("Accept-Encoding") == "" &&
		!hasSecFetch(r.Header)
}

// statusWriter captura el status code que el reverse proxy sirve al
// cliente. Mantiene Flush/Hijack/Unwrap para no degradar streaming,
// upgrades (websocket) ni el ResponseController de net/http.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Flush passthrough: streaming/SSE siguen fluyendo.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack passthrough: upgrades (101 websocket) siguen funcionando.
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("hijack no soportado por el writer")
}

// Unwrap expone el writer real al http.ResponseController (deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// countWriter cuenta los bytes escritos al cliente (metering v1.6).
// Envuelve al writer real debajo de statusWriter/captureWriter — toda
// respuesta (upstream, cache, deny) suma. Mismos passthroughs para no
// degradar streaming/upgrades.
type countWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (w *countWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *countWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("hijack no soportado por el writer")
}

func (w *countWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// countReader cuenta los bytes del body realmente leídos (metering).
// Se instala antes de MaxBytesReader — el tope sigue aplicando encima.
type countReader struct {
	rc io.ReadCloser
	n  int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countReader) Close() error { return c.rc.Close() }

// postUpstream corre tras proxy-ear la respuesta: alimenta los
// contadores de enum404 y credstuff con el status REAL del upstream.
// Solo corre en requests que llegaron al upstream (los denegados
// antes nunca pasan por aquí). Nunca bloquea ni decide — solo score.
func (e *Edge) postUpstream(r *http.Request, ev *telemetry.Event) {
	key := sentinel.ScoreKey(ev.IP)
	st := ev.Upstream
	now := time.Now()

	// enum404: burst de 404 del upstream. Al alcanzar el umbral (y
	// cada burst adicional) → evento con peso de firma; el sentinel
	// acumula y banea solo si la ráfaga sigue. El reason del evento
	// pasa a ser el detector: es la señal nueva del request (ya era
	// "allow" con su reason de Analyze).
	if st == http.StatusNotFound && e.enumBurst > 0 {
		if n := e.enumWin.add(key, now, e.enumWindow); n%e.enumBurst == 0 {
			e.sent.RecordEvent(key, "enum404")
			e.metrics.Detect("enum404")
			// En un evento observado Reason pertenece al enforcement
			// hipotético que habría cortado antes; el detector post-response
			// suma score/métrica pero no pisa esa evidencia.
			if !ev.Observed {
				ev.Reason = "enum404"
			}
		}
	}

	// credstuff: POSTs fallidos a rutas de auth. Status 2xx-3xx =
	// login que funcionó → resetea el contador de la IP (tráfico
	// legítimo reintentando no debe escalar). Solo POST cuenta.
	if e.authBurst > 0 && r.Method == http.MethodPost && e.authPathHit(r.URL.Path) {
		if st >= http.StatusOK && st < http.StatusBadRequest {
			e.authWin.reset(key)
		} else if n := e.authWin.add(key, now, e.authWindow); n%e.authBurst == 0 {
			e.sent.RecordEvent(key, "credstuff")
			e.metrics.Detect("credstuff")
			if !ev.Observed {
				ev.Reason = "credstuff"
			}
		}
	}
}

// authPathHit: ¿path bajo algún prefijo de auth_paths?
func (e *Edge) authPathHit(path string) bool {
	if len(e.authPaths) == 0 {
		return false
	}
	low := strings.ToLower(path)
	for _, p := range e.authPaths {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// Package waf evalúa firmas URI (portadas del prototipo) + Coraza CRS
// en modo detection_only o blocking. Devuelve hit + qué firma disparó.
package waf

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
)

// signature portada de proxea_gate.py — URI patterns ofensivos.
type signature struct {
	name string
	re   *regexp.Regexp
}

var signatures = []signature{
	{"traversal", regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|%252e)`)},
	{"php_rce", regexp.MustCompile(`(?i)(php://|data://|expect://)`)},
	{"rce_shell", regexp.MustCompile(`(?i)(/bin/sh|/bin/bash|cmd\.exe|powershell)`)},
	{"sqli_meta", regexp.MustCompile(`(?i)(union\s+select|information_schema|sleep\s*\(|benchmark\s*\()`)},
	{"xss_tag", regexp.MustCompile(`(?i)(<script|javascript:|onerror=|onload=)`)},
	{"proto_smuggle", regexp.MustCompile(`(?i)(file://|gopher://|dict://)`)},
	{"env_leak", regexp.MustCompile(`(?i)(/proc/|/etc/passwd|/etc/shadow|\.env\b|wp-config)`)},
}

// CheckURI aplica las firmas del prototipo al path+query.
// Chequea el URI crudo y hasta 2 niveles de URL-decode
// (sqli/xss viajan como %20, %3C...). Devuelve la firma o "".
func CheckURI(uri string) string {
	cur := uri
	for i := 0; i < 3; i++ {
		low := strings.ToLower(cur)
		for _, s := range signatures {
			if s.re.MatchString(low) {
				return s.name
			}
		}
		dec, err := url.QueryUnescape(cur)
		if err != nil || dec == cur {
			break
		}
		cur = dec
	}
	return ""
}

// Mode de Coraza.
type Mode int

const (
	DetectionOnly Mode = iota // loggea, nunca bloquea
	Blocking                  // bloquea tras evaluar CRS
)

// Engine envuelve Coraza + firmas rápidas.
// pwaf es el PATCH ENGINE: un segundo WAF Coraza construido SOLO con
// las waf_directives del control (virtual patching) y SecRuleEngine
// On forzado — bloquea aunque el engine principal esté en
// detection_only. Se evalúa ANTES del engine principal en Inspect.
type Engine struct {
	mu   sync.RWMutex
	waf  coraza.WAF
	pwaf coraza.WAF
	mode Mode
}

// slashFS envuelve el rootFS de coraza normalizando '\ ' → '/':
// el parser seclang hace filepath.Join del dir padre al resolver
// Includes y en Windows produce "@owasp_crs\X.conf", que el FS
// embebido (slash-only, como todo fs.FS) no encuentra. En Linux el
// join ya sale con '/' y el wrapper es no-op.
type slashFS struct{ fs.FS }

func slashNorm(name string) string { return strings.ReplaceAll(name, `\`, "/") }

func (f slashFS) Open(name string) (fs.File, error) {
	return f.FS.Open(slashNorm(name))
}
func (f slashFS) ReadFile(name string) ([]byte, error) {
	return fs.ReadFile(f.FS, slashNorm(name))
}
func (f slashFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(f.FS, slashNorm(name))
}
func (f slashFS) Glob(pattern string) ([]string, error) {
	return fs.Glob(f.FS, slashNorm(pattern))
}

// New crea el engine. directives vacío → solo firmas rápidas (sin Coraza).
// Las directivas se parsean con rootFS = coreruleset.FS (envuelto para
// normalizar separadores Windows): los Includes "@crs-setup.conf.example"
// y "@owasp_crs/…" resuelven del FS embebido (paths del OS no resuelven
// con ese root). OJO: "@coraza.conf-recommended" de coreruleset ≥v4.24
// trae SecRequestBodyJsonDepthLimit, que coraza v3.3.3 no conoce — con
// esa pin, incluirlo rompe el parseo; el default de config replica el
// setup mínimo equivalente en línea.
func New(directives string, mode Mode) (*Engine, error) {
	e := &Engine{mode: mode}
	w, err := buildWAF(directives)
	if err != nil {
		return nil, err
	}
	e.waf = w
	return e, nil
}

// buildWAF compila un coraza.WAF desde directivas seclang con el FS
// embebido del coreruleset como root (Includes @…). "" → nil, nil
// (engine queda solo con firmas rápidas).
func buildWAF(directives string) (coraza.WAF, error) {
	if strings.TrimSpace(directives) == "" {
		return nil, nil
	}
	return coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(directives).
		WithRootFS(slashFS{coreruleset.FS}))
}

// Reload recompila el WAF Coraza con nuevas directivas y lo swappea
// atómicamente — virtual patching empujado por el control en el pull.
// Fallo de build → error y el WAF vigente se conserva intacto
// (fail-safe: nunca deja al edge sin WAF por un push malo).
// directives "" → vuelve a solo firmas rápidas (Coraza off).
func (e *Engine) Reload(directives string) error {
	w, err := buildWAF(directives)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.waf = w
	e.mu.Unlock()
	return nil
}

// HasCoraza: ¿hay un WAF Coraza cargado? (tests, observabilidad)
func (e *Engine) HasCoraza() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.waf != nil
}

// buildPatchWAF compila el patch engine: SOLO las directivas del
// control — sin CRS ni yaml — con SecRuleEngine On FORZADO al final
// (gana sobre cualquier engine previo del payload): el virtual
// patching bloquea aunque el engine principal esté en
// detection_only. SecRequestBodyAccess On de preludio para que las
// reglas de fase 2 vean el body (el control puede apagarlo si quiere).
// "" → nil, nil (patch off, cero overhead).
func buildPatchWAF(directives string) (coraza.WAF, error) {
	d := strings.TrimSpace(directives)
	if d == "" {
		return nil, nil
	}
	return buildWAF("SecRequestBodyAccess On\n" + d + "\nSecRuleEngine On")
}

// ReloadPatch recompila el patch engine con las directivas del
// control y lo swappea atómicamente (mismo lock que el main reload;
// el caller los aplica en secuencia — un fallo del patch conserva el
// patch vigente y NO impide aplicar el main). "" → patch off.
func (e *Engine) ReloadPatch(directives string) error {
	w, err := buildPatchWAF(directives)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.pwaf = w
	e.mu.Unlock()
	return nil
}

// HasPatch: ¿hay patch engine activo? (tests, observabilidad)
func (e *Engine) HasPatch() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.pwaf != nil
}

// noiseRule: ids que NO son detecciones de ataque — setup del CRS
// (900000-909999: crs-setup checks, anomaly counters, paranoia init)
// e internas de coraza (200xxx: body processor y límites del
// recommended). Se filtran de Matched para que waf_rules del evento
// solo traiga reglas de ataque reales (910000+ y custom).
func noiseRule(id int) bool {
	return (id >= 900000 && id <= 909999) ||
		(id >= 200000 && id <= 200999)
}

// InspectResult es lo que sale del pipeline WAF.
type InspectResult struct {
	FastHit   string   // firma rápida disparada o ""
	CorazaHit bool     // engine principal interrumpió (si está en blocking)
	PatchHit  bool     // patch engine del control interrumpió (siempre blocking)
	PatchID   int      // id de la regla del patch que cortó (0 = no visible)
	Matched   []string // reglas de ataque que matchearon (setup CRS filtrado)
	Blocked   bool     // true → request NO debe llegar al backend
}

// maxBodyBuffer: techo local del buffer de body para Coraza (20 MB) —
// sobre el límite SecRequestBodyLimit del recommended (13 MB) para no
// truncar lo que el engine sí puede inspeccionar parcial. En el edge
// real el body ya viene capado a rate.max_body (64 KB default).
const maxBodyBuffer = 20 << 20

// Inspect evalúa la request: firmas rápidas siempre; luego el PATCH
// engine del control (SecRuleEngine On forzado — bloquea aunque el
// engine principal esté en detection_only) y por último el engine
// principal según modo. En DetectionOnly, el Coraza principal observa
// pero no bloquea por reglas: solo el patch (y las firmas rápidas)
// pueden cortar el request en ese modo.
func (e *Engine) Inspect(r *http.Request, w http.ResponseWriter) InspectResult {
	res := InspectResult{}
	uri := r.URL.RequestURI()
	if hit := CheckURI(uri); hit != "" {
		res.FastHit = hit
		res.Blocked = true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	// patch engine primero: virtual patching real — las reglas del
	// control bloquean aunque detection_only tenga al main en shadow.
	// Sus matches se reportan sin filtrar (las escribió el operador).
	if e.pwaf != nil {
		interrupted, ids := inspectTx(e.pwaf, r)
		for _, id := range ids {
			res.Matched = append(res.Matched, fmt.Sprintf("rule:%d", id))
		}
		if interrupted {
			res.PatchHit = true
			if len(ids) > 0 {
				res.PatchID = ids[len(ids)-1]
			}
			res.Blocked = true
		}
	}
	if e.waf == nil {
		return res
	}
	interrupted, ids := inspectTx(e.waf, r)
	for _, id := range ids {
		if noiseRule(id) {
			continue // setup CRS / internos coraza: ruido operativo
		}
		res.Matched = append(res.Matched, fmt.Sprintf("rule:%d", id))
	}
	if interrupted {
		res.CorazaHit = true
		if e.mode == Blocking {
			res.Blocked = true
		}
	}
	return res
}

// prefixReadCloser recompone un body del que ya se leyó un prefijo:
// primero devuelve lo bufferado y después sigue leyendo el resto del
// reader original. Así la inspección WAF puede capar lo que analiza sin
// truncar jamás el stream que el reverse proxy debe reenviar.
type prefixReadCloser struct {
	prefix *bytes.Reader
	rest   io.ReadCloser
}

func (b *prefixReadCloser) Read(p []byte) (int, error) {
	if b.prefix != nil {
		n, err := b.prefix.Read(p)
		if err != io.EOF {
			return n, err
		}
		b.prefix = nil
	}
	return b.rest.Read(p)
}

func (b *prefixReadCloser) Close() error { return b.rest.Close() }

// inspectTx corre la transacción Coraza completa de w sobre r:
// conexión, URI, headers, body fase 2 (se lee UNA vez y se restaura
// intacto — el reverse proxy lo sigue necesitando, y un engine
// posterior debe poder leerlo otra vez) y logging. Devuelve si hubo
// interrupción + los ids de reglas que matchearon, en orden.
func inspectTx(w coraza.WAF, r *http.Request) (interrupted bool, ids []int) {
	tx := w.NewTransaction()
	defer tx.Close()

	host, _, _ := strings.Cut(r.RemoteAddr, ":")
	port := 0
	fmt.Sscanf(r.RemoteAddr[strings.LastIndex(r.RemoteAddr, ":")+1:], "%d", &port)
	tx.ProcessConnection(host, port, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	tx.SetServerName(r.Host)
	for k, vv := range r.Header {
		for _, v := range vv {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("host", r.Host)

	if it := tx.ProcessRequestHeaders(); it != nil {
		interrupted = true
	}
	// fase 2: el body se lee UNA vez para inspección, capado al tope
	// Coraza-side para no buffer infinito. Lo leído NO se pierde: queda
	// como prefijo delante del resto no consumido, así el upstream recibe
	// exactamente el mismo byte stream aunque el body supere el cap.
	if !interrupted && tx.IsRequestBodyAccessible() &&
		r.Body != nil && r.Body != http.NoBody {
		body, rerr := io.ReadAll(io.LimitReader(r.Body, maxBodyBuffer))
		if rerr != nil {
			// Error de red/reader: conserva lo alcanzado como antes y cierra
			// el origen roto; no hay stream confiable que continuar.
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
		} else {
			r.Body = &prefixReadCloser{prefix: bytes.NewReader(body), rest: r.Body}
		}
		if rerr == nil && len(body) > 0 {
			if it, _, berr := tx.ReadRequestBodyFrom(bytes.NewReader(body)); berr == nil && it != nil {
				interrupted = true
			}
		}
	}
	if !interrupted {
		if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
			interrupted = true
		}
	}
	tx.ProcessLogging()

	for _, m := range tx.MatchedRules() {
		if id := m.Rule().ID(); id != 0 {
			ids = append(ids, id)
		}
	}
	return interrupted, ids
}

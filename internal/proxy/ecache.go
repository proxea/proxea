// Edge cache (v1.6): cache en memoria de respuestas GET a rutas
// estáticas, con variantes identity + brotli precomputadas.
//
// Diseño: solo se cachean respuestas que el origin ya marcó como
// cacheables (200 sin no-store/private/no-cache ni Set-Cookie) o que
// no declaran Cache-Control en absoluto (statics vía default_ttl).
// El request debe ser GET a extensión estática, sin Authorization y
// sin no-cache propio. El body se captura íntegro en memoria
// (max_item acota) — los estáticos locales son chicos y el origin
// suele estar pegado al edge; para lo elegible no hay streaming.
//
// Encoding: al proxy-ear un request cacheable se borra
// Accept-Encoding edge→origin (el origin devuelve identity), y el
// edge sirve la variante br/identity según el Accept-Encoding del
// cliente. Vary: Accept-Encoding se reinyecta al responder.
//
// LRU por bytes: al insertar se expulsan los más viejos (tail de la
// lista) hasta entrar bajo max_bytes. Entradas expiradas se tratan
// como miss y se purgan perezosamente al leer.
package proxy

import (
	"bytes"
	"container/list"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
)

// Defaults del cache (el yaml puede sobreescribirlos).
const (
	cacheDefMaxMB     = 64
	cacheDefMaxItemKB = 2048
	cacheDefTTLS      = 300
	cacheMaxTTLS      = 86400
	brotliQuality     = 5 // rápido y aún mejor ratio que gzip-9 en texto
)

// CacheConf: parámetros del yaml (0 = default).
type CacheConf struct {
	Enabled  bool
	MaxBytes int64 // tope de memoria total (default 64 MiB)
	MaxItem  int64 // tope por respuesta cacheable (default 2 MiB)
	DefTTL   time.Duration
	MaxTTL   time.Duration
	Now      func() time.Time // tests
}

// centry es una respuesta cacheada: headers subset + cuerpo
// identity + variante brotli (si el cuerpo comprime).
type centry struct {
	key  string
	hdr  http.Header // solo hop-by-hop saneado (subset abajo)
	body []byte
	br   []byte // nil si no comprime (binarios ya comprimidos)
	exp  time.Time
	size int64 // len(body)+len(br): lo que ocupa en el cache
}

// RespCache: LRU por bytes con TTL por entrada.
type RespCache struct {
	mu       sync.Mutex
	ll       *list.List // front = más reciente
	m        map[string]*list.Element
	bytes    int64
	maxBytes int64
	maxItem  int64
	defTTL   time.Duration
	maxTTL   time.Duration
	now      func() time.Time
	hits     int64 // exposición vía metrics (solo lectura informativa)
	miss     int64
	stored   int64
}

// NewCache construye el cache; nil si !Enabled (el edge chequea nil).
func NewCache(c CacheConf) *RespCache {
	if !c.Enabled {
		return nil
	}
	rc := &RespCache{
		ll:       list.New(),
		m:        map[string]*list.Element{},
		maxBytes: c.MaxBytes,
		maxItem:  c.MaxItem,
		defTTL:   c.DefTTL,
		maxTTL:   c.MaxTTL,
		now:      c.Now,
	}
	if rc.maxBytes <= 0 {
		rc.maxBytes = cacheDefMaxMB << 20
	}
	if rc.maxItem <= 0 {
		rc.maxItem = cacheDefMaxItemKB << 10
	}
	if rc.defTTL <= 0 {
		rc.defTTL = cacheDefTTLS * time.Second
	}
	if rc.maxTTL <= 0 {
		rc.maxTTL = cacheMaxTTLS * time.Second
	}
	if rc.now == nil {
		rc.now = time.Now
	}
	return rc
}

// cacheEligible: ¿el request puede tocar el cache? Solo GET a rutas
// con extensión estática, sin credenciales propias y sin no-cache.
func (rc *RespCache) cacheEligible(r *http.Request) bool {
	if rc == nil || r.Method != http.MethodGet {
		return false
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		return false
	}
	if ccContains(r.Header.Get("Cache-Control"), "no-cache") ||
		ccContains(r.Header.Get("Cache-Control"), "no-store") ||
		ccContains(r.Header.Get("Cache-Control"), "max-age=0") ||
		ccContains(r.Header.Get("Pragma"), "no-cache") {
		return false
	}
	return isStaticPath(r.URL.Path)
}

// cacheKey: host + path + query crudos. Los query params en estáticos
// suelen ser cache-busting (?v=hash) — distinguirlos es lo correcto.
func cacheKey(r *http.Request) string {
	k := normalizeHost(r.Host) + " " + r.URL.EscapedPath()
	if q := r.URL.RawQuery; q != "" {
		k += "?" + q
	}
	return k
}

// ccContains: ¿el header Cache-Control/Pragma incluye el token?
func ccContains(hdr, tok string) bool {
	for _, part := range strings.Split(hdr, ",") {
		if strings.EqualFold(strings.TrimSpace(part), tok) {
			return true
		}
	}
	return false
}

// Get devuelve la entrada si existe y no expiró (la mueve al frente).
// Expirada → se elimina y cuenta como miss.
func (rc *RespCache) Get(key string) *centry {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	el, ok := rc.m[key]
	if !ok {
		rc.miss++
		return nil
	}
	e := el.Value.(*centry)
	if rc.now().After(e.exp) {
		rc.removeLocked(el)
		rc.miss++
		return nil
	}
	rc.ll.MoveToFront(el)
	rc.hits++
	return e
}

// Put inserta (o reemplaza) una entrada y expulsa LRU hasta caber.
func (rc *RespCache) Put(e *centry) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if old, ok := rc.m[e.key]; ok {
		rc.removeLocked(old)
	}
	el := rc.ll.PushFront(e)
	rc.m[e.key] = el
	rc.bytes += e.size
	rc.stored++
	for rc.bytes > rc.maxBytes && rc.ll.Len() > 0 {
		rc.removeLocked(rc.ll.Back())
	}
}

func (rc *RespCache) removeLocked(el *list.Element) {
	if el == nil {
		return
	}
	e := el.Value.(*centry)
	rc.ll.Remove(el)
	delete(rc.m, e.key)
	rc.bytes -= e.size
}

// Purge vacía el cache; devuelve cuántas entradas tenía.
func (rc *RespCache) Purge() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	n := rc.ll.Len()
	rc.ll.Init()
	rc.m = map[string]*list.Element{}
	rc.bytes = 0
	return n
}

// Stats: tamaño/uso para status del admin.
func (rc *RespCache) Stats() (items, bytesUsed, maxBytes, hits, misses int64) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return int64(rc.ll.Len()), rc.bytes, rc.maxBytes, rc.hits, rc.miss
}

// maybeStore decide si la respuesta capturada es cacheable y la
// mete. Devuelve true si se almacenó (para métrica "store").
//
// Reglas: status 200, sin Set-Cookie, sin Content-Encoding ajeno
// (nosotros borramos Accept-Encoding al origen), Vary solo con
// Accept-Encoding (cualquier otro token = respuesta personalizada).
// TTL: max-age del origin clampeado a [1s, maxTTL]; sin Cache-Control
// → defTTL (la ruta ya es estática por extensión).
func (rc *RespCache) maybeStore(key string, cap *captureWriter) bool {
	if cap.status != http.StatusOK || cap.oversize {
		return false
	}
	h := cap.hdr
	if h.Get("Set-Cookie") != "" || h.Get("Content-Encoding") != "" {
		return false
	}
	if ccContains(h.Get("Cache-Control"), "no-store") ||
		ccContains(h.Get("Cache-Control"), "private") ||
		ccContains(h.Get("Cache-Control"), "no-cache") {
		return false
	}
	ttl := rc.defTTL
	if ma := ccMaxAge(h.Get("Cache-Control")); ma > 0 {
		ttl = time.Duration(ma) * time.Second
		if ttl > rc.maxTTL {
			ttl = rc.maxTTL
		}
	} else if h.Get("Cache-Control") != "" && !ccContains(h.Get("Cache-Control"), "public") {
		// Cache-Control presente pero sin max-age ni public
		// (must-revalidate, s-maxage...) → no arriesgar.
		return false
	}
	if vary := varyTokens(h.Get("Vary")); len(vary) > 0 {
		for _, v := range vary {
			if !strings.EqualFold(v, "Accept-Encoding") {
				return false
			}
		}
	}
	body := cap.buf
	// brotli solo si comprime (assets binarios ya van comprimidos:
	// un br más grande que el body no se guarda ni se sirve).
	var br []byte
	if enc := brotliEncode(body); len(enc) > 0 && len(enc) < len(body) {
		br = enc
	}
	hdr := http.Header{}
	for _, k := range []string{
		"Content-Type", "ETag", "Last-Modified", "Expires",
		"Cache-Control", "Content-Disposition", "Cross-Origin-Resource-Policy",
	} {
		if v := h.Get(k); v != "" {
			hdr.Set(k, v)
		}
	}
	rc.Put(&centry{
		key:  key,
		hdr:  hdr,
		body: body,
		br:   br,
		exp:  rc.now().Add(ttl),
		size: int64(len(body) + len(br)),
	})
	return true
}

// ccMaxAge extrae N de "max-age=N" (primer match).
func ccMaxAge(hdr string) int {
	for _, part := range strings.Split(hdr, ",") {
		part = strings.TrimSpace(part)
		if len(part) > 8 && strings.EqualFold(part[:8], "max-age=") {
			if n, err := strconv.Atoi(strings.TrimSpace(part[8:])); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// brotliEncode comprime a nivel brotliQuality. nil si falla —
// el caller trata nil como "sin variante br".
func brotliEncode(b []byte) []byte {
	var out bytes.Buffer
	w := brotli.NewWriterLevel(&out, brotliQuality)
	if _, err := w.Write(b); err != nil {
		_ = w.Close()
		return nil
	}
	if err := w.Close(); err != nil {
		return nil
	}
	return out.Bytes()
}

func varyTokens(hdr string) []string {
	var out []string
	for _, part := range strings.Split(hdr, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// serve escribe la entrada al cliente eligiendo variante por
// Accept-Encoding. Reinyecta Vary: Accept-Encoding cuando hay br.
func (e *centry) serve(w http.ResponseWriter, r *http.Request) {
	for k, vs := range e.hdr {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	body := e.body
	if e.br != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "br") {
		body = e.br
		w.Header().Set("Content-Encoding", "br")
	}
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// captureWriter bufferiza status+headers+body de una respuesta
// upstream para poder cachearla. Solo se usa en requests elegibles
// (GET estático): si el body pasa max_item se marca oversize — el
// contenido ya bufferizado se sirve igual al cliente (nunca se
// trunca la respuesta al usuario), pero no entra al cache.
// Implementa Flush para no romper clientes que esperan flush
// (aunque aquí todo se escribe post-ServeHTTP, es el mismo contrato
// que statusWriter).
type captureWriter struct {
	w        http.ResponseWriter
	hdr      http.Header
	status   int
	buf      []byte
	max      int64
	oversize bool
	wrote    bool // WriteHeader capturado
	sent     bool // status ya reenviado al cliente
}

func newCaptureWriter(w http.ResponseWriter, maxItem int64) *captureWriter {
	return &captureWriter{w: w, hdr: http.Header{}, max: maxItem}
}

func (c *captureWriter) Header() http.Header { return c.w.Header() }

func (c *captureWriter) WriteHeader(status int) {
	if c.wrote {
		return
	}
	c.wrote = true
	c.status = status
	for k, vs := range c.w.Header() {
		cp := make([]string, len(vs))
		copy(cp, vs)
		c.hdr[k] = cp
	}
}

func (c *captureWriter) Write(p []byte) (int, error) {
	if !c.wrote {
		c.WriteHeader(http.StatusOK)
	}
	c.flushStatus()
	if !c.oversize {
		if int64(len(c.buf)+len(p)) <= c.max {
			c.buf = append(c.buf, p...)
		} else {
			// pasó el tope: al cliente sigue todo, pero ya no entra
			// al cache — se suelta el buffer.
			c.oversize = true
			c.buf = nil
		}
	}
	return c.w.Write(p)
}

// flushStatus reenvía el status real al cliente (una sola vez).
// Respuestas sin body nunca llaman Write — finish() las cubre.
func (c *captureWriter) flushStatus() {
	if c.sent {
		return
	}
	c.sent = true
	c.w.WriteHeader(c.status)
}

// finish se llama post-ServeHTTP: garantiza que respuestas sin body
// (304, redirects) también emitan su status al cliente.
func (c *captureWriter) finish() {
	if !c.wrote {
		c.WriteHeader(http.StatusOK)
	}
	c.flushStatus()
}

// Flush cumple http.Flusher (no-op de captura; flush real al final).
func (c *captureWriter) Flush() {
	if f, ok := c.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (c *captureWriter) Unwrap() http.ResponseWriter { return c.w }

func (c *captureWriter) statusOr200() int {
	if c.status == 0 {
		return http.StatusOK
	}
	return c.status
}

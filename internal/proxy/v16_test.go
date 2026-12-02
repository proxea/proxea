// Tests de v1.6: credential canary, metering por vhost, edge cache+brotli.
package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/proxea/proxea/internal/sentinel"
)

// reqIPBody: como reqIP pero con body (para los POST de credcanary).
func reqIPBody(e *Edge, ip, method, target, ua, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = ip + ":1234"
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}

// TestCredCanaryHit: POST a auth_path con el marcador → 403 deny,
// reason credcanary:<marker>, score máximo y ban inmediato.
func TestCredCanaryHit(t *testing.T) {
	sink := &eventSink{}
	cfg := &Config{
		AuthPaths: []string{"/login"},
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
			GlobalRPS: 400, Decay: 0.92,
		}, nil),
	}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, cfg, sink)
	e.credCanaries.Set([]string{"pxc_deadbeef1234"})

	body := "user=admin&pass=pxc_deadbeef1234&x=1"
	w := reqIPBody(e, "10.6.6.1", "POST", "http://edge/login", "bot/1.0", body, nil)
	if w.Code != 403 {
		t.Fatalf("credcanary debió 403: %d", w.Code)
	}
	if !sink.hasReason("credcanary:pxc_deadbeef1234") {
		t.Fatalf("falta reason credcanary: %v", sink.reasons())
	}
	if sc := e.sent.Score("10.6.6.1"); sc != 100 {
		t.Fatalf("credcanary no dio score máximo: %.1f", sc)
	}
	if e.sent.BannedCount() != 1 {
		t.Fatal("credcanary no baneó en el acto")
	}
}

// TestCredCanaryMissBodyIntact: POST a auth_path SIN marcador pasa al
// backend y el body llega íntegro (el sniff repone lo leído).
func TestCredCanaryMissBodyIntact(t *testing.T) {
	var gotBody string
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Write([]byte("ok"))
	}, &Config{AuthPaths: []string{"/login"}}, nil)
	e.credCanaries.Set([]string{"pxc_deadbeef1234"})

	body := "user=juan&pass=secreta123&otro=campo"
	w := reqIPBody(e, "10.6.6.2", "POST", "http://edge/login", "bot/1.0", body, nil)
	if w.Code != 200 {
		t.Fatalf("POST limpio debió pasar: %d", w.Code)
	}
	if gotBody != body {
		t.Fatalf("body no llegó íntegro al backend: %q != %q", gotBody, body)
	}
}

// TestCredCanaryOnlyAuthPaths: el marcador en un POST a ruta NO-auth
// no dispara nada (la trampa solo vive en login).
func TestCredCanaryOnlyAuthPaths(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{AuthPaths: []string{"/login"}}, nil)
	e.credCanaries.Set([]string{"pxc_deadbeef1234"})

	w := reqIPBody(e, "10.6.6.3", "POST", "http://edge/api/comentarios",
		"bot/1.0", "texto con pxc_deadbeef1234 incluido", nil)
	if w.Code != 200 {
		t.Fatalf("marcador fuera de auth_path debió pasar: %d", w.Code)
	}
	// y un GET a la auth path tampoco (solo POST snifea)
	w = reqIPBody(e, "10.6.6.3", "GET", "http://edge/login?u=pxc_deadbeef1234",
		"bot/1.0", "", nil)
	if w.Code != 200 {
		t.Fatalf("GET con marcador en query debió pasar: %d", w.Code)
	}
}

// TestCredCanariesHolder: Set normaliza (trim/vacíos) y Match es literal.
func TestCredCanariesHolder(t *testing.T) {
	c := &CredCanaries{}
	if c.Match([]byte("pxc_x")) != "" {
		t.Fatal("match en holder vacío")
	}
	c.Set([]string{" pxc_aaa ", "", "  ", "pxc_bbb"})
	if got := c.Match([]byte("user=x&pass=pxc_bbb")); got != "pxc_bbb" {
		t.Fatalf("match literal falló: %q", got)
	}
	if c.Match([]byte("pxc_AAA")) != "" {
		t.Fatal("los marcadores son case-sensitive: pxc_AAA no debe matchear pxc_aaa")
	}
	if c.Match([]byte("x=pxc_aaa")) != "pxc_aaa" {
		t.Fatal("match exacto case-sensitive falló")
	}
	c.Set(nil)
	if c.Match([]byte("pxc_bbb")) != "" {
		t.Fatal("lista vaciada siguió matcheando")
	}
}

// TestMeteringDeltas: ServeHTTP alimenta Meter por Host; MeterDeltas
// drena y MeterRestore reintegra.
func TestMeteringDeltas(t *testing.T) {
	m := NewMetrics()
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("0123456789")) // 10 bytes out
	}, &Config{Metrics: m}, nil)

	reqIPBody(e, "10.7.7.1", "POST", "http://api.ejemplo.com/login", "x", "abc", nil)
	reqIP(e, "10.7.7.1", "GET", "http://otro.com/a.css", "x", nil)

	rows := m.MeterDeltas()
	if len(rows) != 2 {
		t.Fatalf("2 dominios medidos: %+v", rows)
	}
	byDom := map[string]MeterRow{}
	for _, r := range rows {
		byDom[r.Domain] = r
	}
	a := byDom["api.ejemplo.com"]
	if a.Requests != 1 || a.BytesIn != 3 {
		t.Fatalf("meter api.ejemplo.com mal: %+v", a)
	}
	if a.BytesOut <= 0 {
		t.Fatalf("bytes_out no contados: %+v", a)
	}
	// segundo drain vacío
	if rows := m.MeterDeltas(); len(rows) != 0 {
		t.Fatalf("deltas no se drenaron: %+v", rows)
	}
	// restore reintegra para el próximo flush
	m.MeterRestore(rows)
	if rows2 := m.MeterDeltas(); len(rows2) != 2 {
		t.Fatalf("restore no reintegró: %+v", rows2)
	}
}

// TestEdgeCacheHit: GET a estático → miss+store; segundo GET → hit
// desde memoria (el backend solo se llama UNA vez).
func TestEdgeCacheHit(t *testing.T) {
	calls := 0
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Write([]byte("body{color:red}"))
	}, &Config{
		Cache: NewCache(CacheConf{Enabled: true, MaxBytes: 1 << 20, MaxItem: 1 << 20}),
	}, nil)

	w := reqIP(e, "10.8.8.1", "GET", "http://edge/app.css", "Mozilla/5.0", nil)
	if w.Code != 200 || w.Body.String() != "body{color:red}" {
		t.Fatalf("miss no sirvió el body: %d %q", w.Code, w.Body)
	}
	if calls != 1 {
		t.Fatalf("miss debió llamar al backend: %d", calls)
	}
	w = reqIP(e, "10.8.8.2", "GET", "http://edge/app.css", "Mozilla/5.0", nil)
	if w.Code != 200 || w.Body.String() != "body{color:red}" {
		t.Fatalf("hit no sirvió el body: %d %q", w.Code, w.Body)
	}
	if calls != 1 {
		t.Fatalf("hit debió NO llamar al backend: %d", calls)
	}
}

// TestEdgeCacheBrotli: cliente con Accept-Encoding: br recibe la
// variante comprimida en el hit (y Content-Encoding: br).
func TestEdgeCacheBrotli(t *testing.T) {
	payload := strings.Repeat("console.log('hola');\n", 200) // comprimible
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", "public, max-age=600")
		w.Write([]byte(payload))
	}, &Config{
		Cache: NewCache(CacheConf{Enabled: true, MaxBytes: 1 << 20, MaxItem: 1 << 20}),
	}, nil)

	reqIP(e, "10.8.8.3", "GET", "http://edge/app.js", "x", nil) // miss+store
	w := reqIP(e, "10.8.8.4", "GET", "http://edge/app.js", "x",
		map[string]string{"Accept-Encoding": "gzip, br"})
	if w.Code != 200 {
		t.Fatalf("hit br: %d", w.Code)
	}
	if w.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("hit sin Content-Encoding br: %v", w.Header())
	}
	dec := brotli.NewReader(w.Body)
	got, err := io.ReadAll(dec)
	if err != nil || string(got) != payload {
		t.Fatalf("body br no decodifica al original: err=%v len=%d", err, len(got))
	}
	// y sin br el cliente recibe identity
	w = reqIP(e, "10.8.8.5", "GET", "http://edge/app.js", "x",
		map[string]string{"Accept-Encoding": "gzip"})
	if w.Header().Get("Content-Encoding") != "" || w.Body.String() != payload {
		t.Fatal("cliente sin br recibió variante equivocada")
	}
}

// TestEdgeCacheRespectsNoStore: no-store/private/Set-Cookie y errores
// no entran al cache — cada request pega al backend.
func TestEdgeCacheRespectsNoStore(t *testing.T) {
	calls := 0
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte("x"))
	}, &Config{
		Cache: NewCache(CacheConf{Enabled: true, MaxBytes: 1 << 20, MaxItem: 1 << 20}),
	}, nil)
	for i := 0; i < 3; i++ {
		reqIP(e, "10.8.8.6", "GET", "http://edge/a.css", "x", nil)
	}
	if calls != 3 {
		t.Fatalf("no-store se cacheó: %d calls", calls)
	}
}

// TestEdgeCacheRequestGates: Authorization, Cookie y Cache-Control:
// no-cache del request jamás tocan el cache.
func TestEdgeCacheRequestGates(t *testing.T) {
	calls := 0
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Write([]byte("x"))
	}, &Config{
		Cache: NewCache(CacheConf{Enabled: true, MaxBytes: 1 << 20, MaxItem: 1 << 20}),
	}, nil)
	hdr := map[string]string{"Authorization": "Bearer t"}
	reqIP(e, "10.8.8.7", "GET", "http://edge/a.css", "x", hdr)
	reqIP(e, "10.8.8.8", "GET", "http://edge/a.css", "x", hdr)
	if calls != 2 {
		t.Fatalf("request con Authorization tocó el cache: %d", calls)
	}
	reqIP(e, "10.8.8.9", "GET", "http://edge/b.css", "x",
		map[string]string{"Cache-Control": "no-cache"})
	reqIP(e, "10.8.8.9", "GET", "http://edge/b.css", "x",
		map[string]string{"Cache-Control": "no-cache"})
	if calls != 4 {
		t.Fatalf("request no-cache tocó el cache: %d", calls)
	}
	// y un POST a estático tampoco se cachea
	reqIPBody(e, "10.8.8.9", "POST", "http://edge/c.css", "x", "b", nil)
	reqIPBody(e, "10.8.8.9", "POST", "http://edge/c.css", "x", "b", nil)
	if calls != 6 {
		t.Fatalf("POST a estático tocó el cache: %d", calls)
	}
}

// TestEdgeCacheTTL: la entrada expira según max-age → re-proxy.
func TestEdgeCacheTTL(t *testing.T) {
	now := time.Now()
	rc := NewCache(CacheConf{
		Enabled: true, MaxBytes: 1 << 20, MaxItem: 1 << 20,
		Now: func() time.Time { return now },
	})
	calls := 0
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Write([]byte("v"))
	}, &Config{Cache: rc}, nil)

	reqIP(e, "10.8.8.9", "GET", "http://edge/t.css", "x", nil)
	now = now.Add(30 * time.Second)
	reqIP(e, "10.8.8.9", "GET", "http://edge/t.css", "x", nil)
	if calls != 1 {
		t.Fatalf("hit dentro del TTL no sirvió del cache: %d", calls)
	}
	now = now.Add(31 * time.Second)
	reqIP(e, "10.8.8.9", "GET", "http://edge/t.css", "x", nil)
	if calls != 2 {
		t.Fatalf("entrada expirada no re-proxy-eó: %d", calls)
	}
}

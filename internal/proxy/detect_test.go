// Tests de los detectores v1.4: enum404, credstuff, botshape, canary.
package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/proxea/proxea/internal/feed"
	"github.com/proxea/proxea/internal/ratelimit"
	"github.com/proxea/proxea/internal/sentinel"
	"github.com/proxea/proxea/internal/telemetry"
)

// eventSink colecta los telemetry.Event que el edge emite (Reporter).
type eventSink struct {
	mu  sync.Mutex
	evs []telemetry.Event
}

func (s *eventSink) report(ev telemetry.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evs = append(s.evs, ev)
}

func (s *eventSink) reasons() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.evs))
	for i, e := range s.evs {
		out[i] = e.Reason
	}
	return out
}

func (s *eventSink) hasReason(prefix string) bool {
	for _, r := range s.reasons() {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

// mkEdge monta un edge de test con los detectores que hagan falta.
// El sentinel va con thresholds altÃ­simos: el test mide el detector,
// no el ban por acumulaciÃ³n de no_auth.
func mkEdge(t *testing.T, backend http.HandlerFunc, cfg *Config, sink *eventSink) *Edge {
	t.Helper()
	bs := httptest.NewServer(backend)
	t.Cleanup(bs.Close)
	bu, _ := url.Parse(bs.URL)
	cfg.Backend = bu
	if cfg.Limiter == nil {
		cfg.Limiter = ratelimit.New(6000, 200, 400)
	}
	if cfg.Sentinel == nil {
		cfg.Sentinel = sentinel.New(sentinel.Thresholds{
			TarpitScore: 1e6, BanScore: 1e6, BanSeconds: 3600,
			GlobalRPS: 400, Decay: 0.92,
		}, nil)
	}
	cfg.WAF = mustWAF(t)
	if cfg.Feeds == nil {
		cfg.Feeds = feed.New(0, nil)
	}
	if cfg.Secret == "" {
		cfg.Secret = "s"
	}
	if cfg.MaxBodyKB == 0 {
		cfg.MaxBodyKB = 64
	}
	if len(cfg.AllowedMeth) == 0 {
		cfg.AllowedMeth = []string{"GET", "POST", "HEAD"}
	}
	if sink != nil {
		cfg.Reporter = sink.report
	}
	e, err := New(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// reqIP dispara un request desde una IP concreta con headers extra.
func reqIP(e *Edge, ip, method, target, ua string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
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

// TestEnum404Burst: N respuestas 404 del upstream disparan el evento
// enum404 una vez (y upstream_status queda registrado). TrÃ¡fico limpio
// no dispara nada.
func TestEnum404Burst(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}, &Config{Enum404Burst: 5, Enum404WindowS: 60}, sink)

	for i := 0; i < 4; i++ {
		w := reqIP(e, "10.1.1.1", "GET", fmt.Sprintf("http://edge/dir%d", i), "Mozilla/5.0", nil)
		if w.Code != 404 {
			t.Fatalf("upstream 404 debiÃ³ pasar al cliente: %d", w.Code)
		}
	}
	if sink.hasReason("enum404") {
		t.Fatal("enum404 disparÃ³ antes del burst")
	}
	reqIP(e, "10.1.1.1", "GET", "http://edge/dir5", "Mozilla/5.0", nil)
	if !sink.hasReason("enum404") {
		t.Fatalf("enum404 no disparÃ³ tras el burst: %v", sink.reasons())
	}
	// el evento lleva el status upstream real
	last := sink.evs[len(sink.evs)-1]
	if last.Upstream != 404 {
		t.Fatalf("upstream_status no registrado: %+v", last)
	}
	// y el evento sumÃ³ score de firma (+40)
	if sc := e.sent.Score("10.1.1.1"); sc < 40 {
		t.Fatalf("enum404 no sumÃ³ score: %.1f", sc)
	}
}

// TestEnum404Clean: backend que responde 200 â†’ jamÃ¡s hay enum404.
func TestEnum404Clean(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}, &Config{Enum404Burst: 3, Enum404WindowS: 60}, sink)

	for i := 0; i < 8; i++ {
		reqIP(e, "10.1.1.2", "GET", fmt.Sprintf("http://edge/p%d", i), "Mozilla/5.0", nil)
	}
	if sink.hasReason("enum404") {
		t.Fatal("enum404 disparÃ³ con trÃ¡fico limpio")
	}
}

// TestCredStuff: POSTs fallidos a rutas auth disparan credstuff al
// llegar al burst; POSTs a otras rutas no cuentan; un 2xx del upstream
// (login OK) resetea el contador.
func TestCredStuff(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" && r.URL.Query().Get("ok") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}, &Config{
		AuthPostBurst:   5,
		AuthPostWindowS: 60,
		AuthPaths:       []string{"/login", "/auth"},
	}, sink)
	ip := "10.2.2.2"

	// POSTs a ruta no-auth con 401 â€” nunca cuentan
	for i := 0; i < 7; i++ {
		reqIP(e, ip, "POST", "http://edge/api/ok", "client/1.0", nil)
	}
	if sink.hasReason("credstuff") {
		t.Fatal("credstuff disparÃ³ fuera de rutas auth")
	}
	// 4 fallos de login â†’ todavÃ­a no (burst=5)
	for i := 0; i < 4; i++ {
		reqIP(e, ip, "POST", "http://edge/login", "client/1.0", nil)
	}
	if sink.hasReason("credstuff") {
		t.Fatal("credstuff disparÃ³ antes del burst")
	}
	// login OK (200) â†’ resetea el contador
	reqIP(e, ip, "POST", "http://edge/login?ok=1", "client/1.0", nil)
	// 4 fallos mÃ¡s â†’ sin el reset serÃ­an 8; con reset van 4 â†’ no dispara
	for i := 0; i < 4; i++ {
		reqIP(e, ip, "POST", "http://edge/login", "client/1.0", nil)
	}
	if sink.hasReason("credstuff") {
		t.Fatal("login OK no reseteÃ³ el contador")
	}
	// el 5to fallo tras el reset â†’ dispara
	reqIP(e, ip, "POST", "http://edge/login", "client/1.0", nil)
	if !sink.hasReason("credstuff") {
		t.Fatalf("credstuff no disparÃ³ tras el burst: %v", sink.reasons())
	}
	if sc := e.sent.Score(ip); sc < 40 {
		t.Fatalf("credstuff no sumÃ³ score: %.1f", sc)
	}
}

// TestBotshape: UA de browser sin headers de browser â†’ marca dedup y
// suma score; UA de browser completa o no-browser â†’ nada; assets
// estÃ¡ticos tampoco.
func TestBotshape(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{Botshape: true}, sink)

	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"

	// 1. UA browser sin Accept-Language/Accept-Encoding/Sec-Fetch â†’ sospechoso
	reqIP(e, "10.3.3.1", "GET", "http://edge/api/x", chromeUA, nil)
	if len(e.botSeen.seen) != 1 {
		t.Fatalf("botshape no marcÃ³ la IP+UA sospechosa: %v", e.botSeen.seen)
	}
	if sc := e.sent.Score("10.3.3.1"); sc < 18 { // ~20*decay
		t.Fatalf("botshape no sumÃ³ score: %.1f", sc)
	}
	// misma ip+ua otra vez â†’ dedup 300s, no re-suma
	before := e.sent.Score("10.3.3.1")
	reqIP(e, "10.3.3.1", "GET", "http://edge/api/y", chromeUA, nil)
	if len(e.botSeen.seen) != 1 {
		t.Fatal("dedup fallÃ³: segunda marca misma ip+ua")
	}
	_ = before // el score puede subir por otros factores; lo que no debe
	// pasar es otra marca en el dedup.

	// 2. UA browser CON los headers de browser real â†’ no sospechoso
	reqIP(e, "10.3.3.2", "GET", "http://edge/api/x", chromeUA, map[string]string{
		"Accept-Language": "es-ES,es;q=0.9",
		"Accept-Encoding": "gzip, deflate, br",
		"Sec-Fetch-Mode":  "navigate",
	})
	// 3. UA no-browser (curl) sin esos headers â†’ no sospechoso
	reqIP(e, "10.3.3.3", "GET", "http://edge/api/x", "curl/8.4.0", nil)
	// 4. UA browser pero path de asset estÃ¡tico â†’ no cuenta
	reqIP(e, "10.3.3.4", "GET", "http://edge/assets/app.css", chromeUA, nil)

	if len(e.botSeen.seen) != 1 {
		t.Fatalf("botshape marcÃ³ de mÃ¡s (browser real/curl/estÃ¡tico): %v",
			e.botSeen.seen)
	}
}

// TestCanary: path canario â†’ deny 403 + evento canary + score mÃ¡ximo
// (ban en el acto); path normal pasa al backend.
func TestCanary(t *testing.T) {
	sink := &eventSink{}
	// canary necesita thresholds reales: el ban inmediato depende de
	// que el score 100 cruce BanScore=85.
	cfg := &Config{Sentinel: sentinel.New(sentinel.Thresholds{
		TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
		GlobalRPS: 400, Decay: 0.92,
	}, nil)}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, cfg, sink)
	e.canaries.Set([]string{"/backup-db.sql", "/internal/secret"})

	// path normal â†’ pasa
	w := reqIP(e, "10.4.4.1", "GET", "http://edge/home", "Mozilla/5.0", nil)
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("path normal debiÃ³ 200: %d %s", w.Code, w.Body)
	}
	// canary â†’ 403 deny + reason canary:<path> + score mÃ¡ximo
	w = reqIP(e, "10.4.4.2", "GET", "http://edge/backup-db.sql", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("canary debiÃ³ 403: %d", w.Code)
	}
	if !sink.hasReason("canary:backup-db.sql") {
		t.Fatalf("falta reason canary en el evento: %v", sink.reasons())
	}
	if sc := e.sent.Score("10.4.4.2"); sc != 100 {
		t.Fatalf("canary no dio score mÃ¡ximo: %.1f", sc)
	}
	if e.sent.BannedCount() != 1 {
		t.Fatal("canary no baneÃ³ en el acto")
	}
	// el ban activo convierte el siguiente request en tarpit/ban
	w = reqIP(e, "10.4.4.2", "GET", "http://edge/home", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("IP baneada por canary debiÃ³ seguir 403: %d", w.Code)
	}
	// prefijo del canary tambiÃ©n es trampa
	w = reqIP(e, "10.4.4.3", "GET", "http://edge/internal/secret/x", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("subpath del canary debiÃ³ 403: %d", w.Code)
	}
}

// TestCanaryOff: sin canary_paths la feature estÃ¡ inactiva.
func TestCanaryOff(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{}, nil)
	w := reqIP(e, "10.4.4.9", "GET", "http://edge/backup-db.sql", "scan/1.0", nil)
	if w.Code != 200 {
		t.Fatalf("sin canaries el path debiÃ³ pasar: %d", w.Code)
	}
}

// TestCanariesSwap: el holder swappea listas como vhosts (pull).
func TestCanariesSwap(t *testing.T) {
	c := &Canaries{}
	if c.Match("/x") != "" {
		t.Fatal("match en lista vacÃ­a")
	}
	c.Set([]string{" /Tok1/ ", "", "  "})
	if got := c.Match("/tok1/sub"); got != "/tok1/" {
		t.Fatalf("match case-insensitive+trim fallÃ³: %q", got)
	}
	c.Set(nil) // pull con [] explÃ­cito â†’ apaga
	if c.Match("/tok1/sub") != "" {
		t.Fatal("lista vaciada siguiÃ³ matcheando")
	}
}

// TestIPWindow: ventana deslizante â€” hits viejos salen del conteo y
// reset olvida la IP.
func TestIPWindow(t *testing.T) {
	w := newIPWindow()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	win := 60 * time.Second
	ip := "1.2.3.4"
	w.add(ip, t0, win)
	w.add(ip, t0.Add(30*time.Second), win)
	w.add(ip, t0.Add(59*time.Second), win)
	// add en t0+61: cutoff t0+1 â†’ el hit de t0 sale; quedan 2 + este
	if n := w.add(ip, t0.Add(61*time.Second), win); n != 3 {
		t.Fatalf("hits viejos no salieron de la ventana: %d", n)
	}
	// add en t0+120: cutoff t0+60 â†’ solo queda el de t0+61 + este
	if n := w.add(ip, t0.Add(120*time.Second), win); n != 2 {
		t.Fatalf("ventana no deslizÃ³: %d", n)
	}
	w.reset(ip)
	if n := w.add(ip, t0.Add(121*time.Second), win); n != 1 {
		t.Fatalf("reset no olvidÃ³ la IP: %d", n)
	}
}

// TestBotShapeSuspectUnit: la decisiÃ³n del shape es por funciÃ³n pura â€”
// assets estÃ¡ticos y UAs no-browser quedan fuera aunque falten headers.
func TestBotShapeSuspectUnit(t *testing.T) {
	mk := func(ua, target string, hdr map[string]string) *http.Request {
		r := httptest.NewRequest("GET", target, nil)
		if ua != "" {
			r.Header.Set("User-Agent", ua)
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return r
	}
	chrome := "Mozilla/5.0 Chrome/120.0"
	if !botShapeSuspect(mk(chrome, "http://x/api", nil)) {
		t.Fatal("chrome sin headers browser debiÃ³ ser sospechoso")
	}
	if botShapeSuspect(mk(chrome, "http://x/api", map[string]string{
		"Accept-Language": "en-US",
	})) {
		t.Fatal("chrome con Accept-Language no es sospechoso")
	}
	if botShapeSuspect(mk(chrome, "http://x/api", map[string]string{
		"sec-fetch-site": "none", // case-insensitive en mapa de headers
	})) {
		t.Fatal("chrome con sec-fetch no es sospechoso")
	}
	if botShapeSuspect(mk("curl/8.0", "http://x/api", nil)) {
		t.Fatal("curl no es UA de browser")
	}
	if botShapeSuspect(mk(chrome, "http://x/a/app.js", nil)) {
		t.Fatal("asset estÃ¡tico no cuenta")
	}
}

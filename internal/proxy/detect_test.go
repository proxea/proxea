// Tests de los detectores v1.4: enum404, credstuff, botshape, canary.
package proxy

import (
	"fmt"
	"net"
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

// last devuelve el último evento reportado (los Reporter del edge se
// invocan sincrónicamente al final de ServeHTTP).
func (s *eventSink) last() telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.evs) == 0 {
		return telemetry.Event{}
	}
	return s.evs[len(s.evs)-1]
}

// mkEdge monta un edge de test con los detectores que hagan falta.
// El sentinel va con thresholds altísimos: el test mide el detector,
// no el ban por acumulación de no_auth.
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
	if strings.Contains(ip, ":") {
		r.RemoteAddr = "[" + ip + "]:1234"
	} else {
		r.RemoteAddr = ip + ":1234"
	}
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
// enum404 una vez (y upstream_status queda registrado). Tráfico limpio
// no dispara nada.
func TestEnum404Burst(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}, &Config{Enum404Burst: 5, Enum404WindowS: 60}, sink)

	for i := 0; i < 4; i++ {
		w := reqIP(e, "10.1.1.1", "GET", fmt.Sprintf("http://edge/dir%d", i), "Mozilla/5.0", nil)
		if w.Code != 404 {
			t.Fatalf("upstream 404 debió pasar al cliente: %d", w.Code)
		}
	}
	if sink.hasReason("enum404") {
		t.Fatal("enum404 disparó antes del burst")
	}
	reqIP(e, "10.1.1.1", "GET", "http://edge/dir5", "Mozilla/5.0", nil)
	if !sink.hasReason("enum404") {
		t.Fatalf("enum404 no disparó tras el burst: %v", sink.reasons())
	}
	// el evento lleva el status upstream real
	last := sink.evs[len(sink.evs)-1]
	if last.Upstream != 404 {
		t.Fatalf("upstream_status no registrado: %+v", last)
	}
	// y el evento sumó score de firma (+40)
	if sc := e.sent.Score("10.1.1.1"); sc < 40 {
		t.Fatalf("enum404 no sumó score: %.1f", sc)
	}
}

// TestIPv6EventKeepsAddressAndScoreKey: el evento conserva la address
// individual y expone aparte la /64 usada para scoring — el control ve
// la rotación sin esconderla.
func TestIPv6EventKeepsAddressAndScoreKey(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{}, sink)
	ip := "2001:db8:aaaa:bbbb::9"
	w := reqIP(e, ip, "GET", "http://edge/", "Mozilla/5.0", nil)
	if w.Code != 200 {
		t.Fatalf("request v6 limpio debió 200: %d", w.Code)
	}
	if len(sink.evs) != 1 {
		t.Fatalf("evento no reportado: %+v", sink.evs)
	}
	ev := sink.evs[0]
	if ev.IP != ip || ev.ScoreKey != "2001:db8:aaaa:bbbb::/64" {
		t.Fatalf("evento v6 sin ip+score_key esperados: %+v", ev)
	}

	w = reqIP(e, "10.9.9.9", "GET", "http://edge/", "Mozilla/5.0", nil)
	if w.Code != 200 {
		t.Fatalf("request v4 limpio debió 200: %d", w.Code)
	}
	ev = sink.evs[len(sink.evs)-1]
	if ev.ScoreKey != "" {
		t.Fatalf("v4 no debe llevar score_key redundante: %+v", ev)
	}
}

// TestEnum404IPv6RotationSharesBurst: las ventanas que alimentan score
// también agregan por /64 — rotar la address no reinicia enum404.
func TestEnum404IPv6RotationSharesBurst(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}, &Config{Enum404Burst: 2, Enum404WindowS: 60}, sink)

	reqIP(e, "2001:db8:aaaa:bbbb::1", "GET", "http://edge/a", "Mozilla/5.0", nil)
	if sink.hasReason("enum404") {
		t.Fatal("enum404 disparó antes del burst agregado")
	}
	reqIP(e, "2001:db8:aaaa:bbbb::2", "GET", "http://edge/b", "Mozilla/5.0", nil)
	if !sink.hasReason("enum404") {
		t.Fatalf("rotar dentro del /64 reinició enum404: %v", sink.reasons())
	}
	if sc := e.sent.Score("2001:db8:aaaa:bbbb::3"); sc < 40 {
		t.Fatalf("enum404 no sumó al score compartido del /64: %.1f", sc)
	}
}

// TestBotshapeIPv6DedupBy64: el dedup ip+ua usa la entidad de scoring;
// la misma UA rotando dentro de una /64 no re-infla el score, pero otra
// /64 sí cuenta como cliente distinto.
func TestBotshapeIPv6DedupBy64(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{Botshape: true}, nil)
	chromeUA := "Mozilla/5.0 Chrome/120.0 Safari/537.36"
	reqIP(e, "2001:db8:aaaa:bbbb::1", "GET", "http://edge/api/x", chromeUA, nil)
	reqIP(e, "2001:db8:aaaa:bbbb::2", "GET", "http://edge/api/y", chromeUA, nil)
	if len(e.botSeen.seen) != 1 {
		t.Fatalf("rotation dentro del /64 rompió dedup: %v", e.botSeen.seen)
	}
	for key := range e.botSeen.seen {
		if !strings.HasPrefix(key, "2001:db8:aaaa:bbbb::/64 ") {
			t.Fatalf("dedup no usa la clave /64: %q", key)
		}
	}
	reqIP(e, "2001:db8:aaaa:bbbc::1", "GET", "http://edge/api/z", chromeUA, nil)
	if len(e.botSeen.seen) != 2 {
		t.Fatalf("otra /64 no es independiente en dedup: %v", e.botSeen.seen)
	}
}

// TestDynamicAllowlistIPv6WinsOverScoring: una /64 allowlisteada salta
// honeypot+score completo; la /64 vecina sigue el pipeline normal.
func TestDynamicAllowlistIPv6WinsOverScoring(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{Honeypots: []string{"/wp-admin"}}, nil)
	_, n, err := net.ParseCIDR("2001:db8:aaaa:bbbb::/64")
	if err != nil {
		t.Fatal(err)
	}
	e.dynAllow.Set([]*net.IPNet{n})

	allowedIP := "2001:db8:aaaa:bbbb::1"
	w := reqIP(e, allowedIP, "GET", "http://edge/wp-admin/options.php", "scan/1.0", nil)
	if w.Code != 200 {
		t.Fatalf("allowlisted /64 no ganó al honeypot/scoring: %d", w.Code)
	}
	if sc := e.sent.Score(allowedIP); sc != 0 {
		t.Fatalf("allowlisted /64 acumuló score: %.1f", sc)
	}

	otherIP := "2001:db8:aaaa:bbbc::1"
	w = reqIP(e, otherIP, "GET", "http://edge/wp-admin/options.php", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("/64 fuera de allowlist debió seguir denegada: %d", w.Code)
	}
	if sc := e.sent.Score(otherIP); sc == 0 {
		t.Fatal("/64 fuera de allowlist no acumuló score")
	}
}

// TestEnum404Clean: backend que responde 200 → jamás hay enum404.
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
		t.Fatal("enum404 disparó con tráfico limpio")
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

	// POSTs a ruta no-auth con 401 — nunca cuentan
	for i := 0; i < 7; i++ {
		reqIP(e, ip, "POST", "http://edge/api/ok", "client/1.0", nil)
	}
	if sink.hasReason("credstuff") {
		t.Fatal("credstuff disparó fuera de rutas auth")
	}
	// 4 fallos de login → todavía no (burst=5)
	for i := 0; i < 4; i++ {
		reqIP(e, ip, "POST", "http://edge/login", "client/1.0", nil)
	}
	if sink.hasReason("credstuff") {
		t.Fatal("credstuff disparó antes del burst")
	}
	// login OK (200) → resetea el contador
	reqIP(e, ip, "POST", "http://edge/login?ok=1", "client/1.0", nil)
	// 4 fallos más → sin el reset serían 8; con reset van 4 → no dispara
	for i := 0; i < 4; i++ {
		reqIP(e, ip, "POST", "http://edge/login", "client/1.0", nil)
	}
	if sink.hasReason("credstuff") {
		t.Fatal("login OK no reseteó el contador")
	}
	// el 5to fallo tras el reset → dispara
	reqIP(e, ip, "POST", "http://edge/login", "client/1.0", nil)
	if !sink.hasReason("credstuff") {
		t.Fatalf("credstuff no disparó tras el burst: %v", sink.reasons())
	}
	if sc := e.sent.Score(ip); sc < 40 {
		t.Fatalf("credstuff no sumó score: %.1f", sc)
	}
}

// TestBotshape: UA de browser sin headers de browser → marca dedup y
// suma score; UA de browser completa o no-browser → nada; assets
// estáticos tampoco.
func TestBotshape(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{Botshape: true}, sink)

	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"

	// 1. UA browser sin Accept-Language/Accept-Encoding/Sec-Fetch → sospechoso
	reqIP(e, "10.3.3.1", "GET", "http://edge/api/x", chromeUA, nil)
	if len(e.botSeen.seen) != 1 {
		t.Fatalf("botshape no marcó la IP+UA sospechosa: %v", e.botSeen.seen)
	}
	if sc := e.sent.Score("10.3.3.1"); sc < 18 { // ~20*decay
		t.Fatalf("botshape no sumó score: %.1f", sc)
	}
	// misma ip+ua otra vez → dedup 300s, no re-suma
	before := e.sent.Score("10.3.3.1")
	reqIP(e, "10.3.3.1", "GET", "http://edge/api/y", chromeUA, nil)
	if len(e.botSeen.seen) != 1 {
		t.Fatal("dedup falló: segunda marca misma ip+ua")
	}
	_ = before // el score puede subir por otros factores; lo que no debe
	// pasar es otra marca en el dedup.

	// 2. UA browser CON los headers de browser real → no sospechoso
	reqIP(e, "10.3.3.2", "GET", "http://edge/api/x", chromeUA, map[string]string{
		"Accept-Language": "es-ES,es;q=0.9",
		"Accept-Encoding": "gzip, deflate, br",
		"Sec-Fetch-Mode":  "navigate",
	})
	// 3. UA no-browser (curl) sin esos headers → no sospechoso
	reqIP(e, "10.3.3.3", "GET", "http://edge/api/x", "curl/8.4.0", nil)
	// 4. UA browser pero path de asset estático → no cuenta
	reqIP(e, "10.3.3.4", "GET", "http://edge/assets/app.css", chromeUA, nil)

	if len(e.botSeen.seen) != 1 {
		t.Fatalf("botshape marcó de más (browser real/curl/estático): %v",
			e.botSeen.seen)
	}
}

// TestCanary: path canario → deny 403 + evento canary + score máximo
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

	// path normal → pasa
	w := reqIP(e, "10.4.4.1", "GET", "http://edge/home", "Mozilla/5.0", nil)
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("path normal debió 200: %d %s", w.Code, w.Body)
	}
	// canary → 403 deny + reason canary:<path> + score máximo
	w = reqIP(e, "10.4.4.2", "GET", "http://edge/backup-db.sql", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("canary debió 403: %d", w.Code)
	}
	if !sink.hasReason("canary:backup-db.sql") {
		t.Fatalf("falta reason canary en el evento: %v", sink.reasons())
	}
	if sc := e.sent.Score("10.4.4.2"); sc != 100 {
		t.Fatalf("canary no dio score máximo: %.1f", sc)
	}
	if e.sent.BannedCount() != 1 {
		t.Fatal("canary no baneó en el acto")
	}
	// el ban activo convierte el siguiente request en tarpit/ban
	w = reqIP(e, "10.4.4.2", "GET", "http://edge/home", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("IP baneada por canary debió seguir 403: %d", w.Code)
	}
	// prefijo del canary también es trampa
	w = reqIP(e, "10.4.4.3", "GET", "http://edge/internal/secret/x", "scan/1.0", nil)
	if w.Code != 403 {
		t.Fatalf("subpath del canary debió 403: %d", w.Code)
	}
}

// TestCanaryOff: sin canary_paths la feature está inactiva.
func TestCanaryOff(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{}, nil)
	w := reqIP(e, "10.4.4.9", "GET", "http://edge/backup-db.sql", "scan/1.0", nil)
	if w.Code != 200 {
		t.Fatalf("sin canaries el path debió pasar: %d", w.Code)
	}
}

// TestCanariesSwap: el holder swappea listas como vhosts (pull).
func TestCanariesSwap(t *testing.T) {
	c := &Canaries{}
	if c.Match("/x") != "" {
		t.Fatal("match en lista vacía")
	}
	c.Set([]string{" /Tok1/ ", "", "  "})
	if got := c.Match("/tok1/sub"); got != "/tok1/" {
		t.Fatalf("match case-insensitive+trim falló: %q", got)
	}
	c.Set(nil) // pull con [] explícito → apaga
	if c.Match("/tok1/sub") != "" {
		t.Fatal("lista vaciada siguió matcheando")
	}
}

// TestIPWindow: ventana deslizante — hits viejos salen del conteo y
// reset olvida la IP.
func TestIPWindow(t *testing.T) {
	w := newIPWindow()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	win := 60 * time.Second
	ip := "1.2.3.4"
	w.add(ip, t0, win)
	w.add(ip, t0.Add(30*time.Second), win)
	w.add(ip, t0.Add(59*time.Second), win)
	// add en t0+61: cutoff t0+1 → el hit de t0 sale; quedan 2 + este
	if n := w.add(ip, t0.Add(61*time.Second), win); n != 3 {
		t.Fatalf("hits viejos no salieron de la ventana: %d", n)
	}
	// add en t0+120: cutoff t0+60 → solo queda el de t0+61 + este
	if n := w.add(ip, t0.Add(120*time.Second), win); n != 2 {
		t.Fatalf("ventana no deslizó: %d", n)
	}
	w.reset(ip)
	if n := w.add(ip, t0.Add(121*time.Second), win); n != 1 {
		t.Fatalf("reset no olvidó la IP: %d", n)
	}
}

// TestBotShapeSuspectUnit: la decisión del shape es por función pura —
// assets estáticos y UAs no-browser quedan fuera aunque falten headers.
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
		t.Fatal("chrome sin headers browser debió ser sospechoso")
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
		t.Fatal("asset estático no cuenta")
	}
}

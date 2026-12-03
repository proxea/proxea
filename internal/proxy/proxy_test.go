package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/proxea/proxea/internal/feed"
	"github.com/proxea/proxea/internal/iptoasn"
	"github.com/proxea/proxea/internal/ratelimit"
	"github.com/proxea/proxea/internal/rules"
	"github.com/proxea/proxea/internal/sentinel"
	"github.com/proxea/proxea/internal/telemetry"
	"github.com/proxea/proxea/internal/waf"
)

func testEdge(t *testing.T, tarpitSecs float64) (*Edge, *httptest.Server) {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
			GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF:         mustWAF(t),
		Feeds:       feed.New(0, nil),
		Audit:       audit,
		Secret:      "test-secret",
		MaxBodyKB:   64,
		AllowedMeth: []string{"GET", "POST", "HEAD"},
		TarpitSecs:  tarpitSecs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, backend
}

func mustWAF(t *testing.T) *waf.Engine {
	t.Helper()
	e, err := waf.New("", waf.Blocking)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func req(t *testing.T, e *Edge, method, target, ua string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("User-Agent", ua)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}

func TestCleanPassesToBackend(t *testing.T) {
	e, backend := testEdge(t, 0.1)
	defer backend.Close()
	w := req(t, e, "GET", "http://edge/health", "Mozilla/5.0")
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("limpio debió proxear 200: %d %s", w.Code, w.Body)
	}
}

func TestSignatureDenyUniform(t *testing.T) {
	e, backend := testEdge(t, 0.1)
	defer backend.Close()
	w := req(t, e, "GET", "http://edge/../../etc/passwd", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("traversal debió 403: %d", w.Code)
	}
	if w.Body.String() != string(denyBody) {
		t.Fatalf("deny no uniforme: %q", w.Body)
	}
}

func TestMethodDeny(t *testing.T) {
	e, backend := testEdge(t, 0.1)
	defer backend.Close()
	w := req(t, e, "DELETE", "http://edge/", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("DELETE debió 403: %d", w.Code)
	}
}

func TestRateLimitDeny(t *testing.T) {
	e, backend := testEdge(t, 0.1)
	defer backend.Close()
	e.rl = ratelimit.New(1, 2, 0) // 2 burst → el 3ro cae
	for i := 0; i < 2; i++ {
		req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	}
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("rate debió 403: %d", w.Code)
	}
}

func TestFailClosedNoBackend(t *testing.T) {
	_, err := New(Config{Secret: "x"})
	if err == nil {
		t.Fatal("sin backend debió fallar (fail-closed)")
	}
	_, err = New(Config{Backend: &url.URL{}, Secret: ""})
	if err == nil {
		t.Fatal("sin secret debió fallar (fail-closed)")
	}
}

func TestHoneypotDeny(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF:         mustWAF(t),
		Feeds:       feed.New(0, nil),
		Audit:       audit,
		Secret:      "s",
		MaxBodyKB:   64,
		AllowedMeth: []string{"GET"},
		Honeypots:   []string{"/wp-admin", "/.git"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// prefijo + case-insensitive → 403 sin llegar al backend
	for _, p := range []string{"/wp-admin/options.php", "/WP-Admin", "/.git/config"} {
		w := req(t, e, "GET", "http://edge"+p, "Mozilla/5.0")
		if w.Code != 403 {
			t.Fatalf("honeypot %s debió 403: %d", p, w.Code)
		}
	}
	// un prefijo parecido pero no trampa pasa
	w := req(t, e, "GET", "http://edge/wp-administer", "Mozilla/5.0")
	// /wp-admin ES prefijo de /wp-administer → también trampa. OK es 403.
	if w.Code != 403 {
		t.Fatalf("prefijo honeypot debió 403: %d", w.Code)
	}
	w = req(t, e, "GET", "http://edge/legit", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("ruta limpia debió 200: %d", w.Code)
	}
}

// TestObserveHoneypotPassThroughRecords: observe mode no bloquea el
// honeypot — llega al upstream — pero el evento conserva decision/reason
// del enforcement hipotético con observed=true. El scoring sigue subiendo
// y un request limpio no lleva el flag.
func TestObserveHoneypotPassThroughRecords(t *testing.T) {
	sink := &eventSink{}
	hits := make(chan struct{}, 4)
	sent := sentinel.New(sentinel.Thresholds{
		TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
		GlobalRPS: 400, Decay: 0.92,
	}, nil)
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		hits <- struct{}{}
		w.Write([]byte("ok"))
	}, &Config{
		Observe:   true,
		Honeypots: []string{"/wp-admin"},
		Sentinel:  sent,
	}, sink)

	w := req(t, e, "GET", "http://edge/wp-admin/options.php", "Mozilla/5.0")
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("honeypot observado debió pasar upstream: %d %q", w.Code, w.Body.String())
	}
	if len(hits) != 1 {
		t.Fatalf("backend no recibió el request observado: hits=%d", len(hits))
	}
	ev := sink.last()
	if ev.Decision != "deny" || ev.Reason != "honeypot:wp-admin" || !ev.Observed {
		t.Fatalf("evento observado mal: %+v", ev)
	}
	if ev.FastHit != "honeypot" || ev.Upstream != 200 {
		t.Fatalf("fast_hit/upstream mal en observado: %+v", ev)
	}
	score1 := sent.Score("10.0.0.9")
	if score1 <= 0 {
		t.Fatalf("scoring no arrancó tras honeypot observado: %v", score1)
	}

	// Segundo hit observado: el pipeline completo sigue acumulando score.
	req(t, e, "GET", "http://edge/wp-admin/options.php", "Mozilla/5.0")
	if score2 := sent.Score("10.0.0.9"); score2 <= score1 {
		t.Fatalf("scoring no acumuló en observe: antes=%v después=%v", score1, score2)
	}

	// Tráfico que enforcement también habría permitido: pasa, pero sin flag.
	w = req(t, e, "GET", "http://edge/legit", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("limpio debió 200: %d", w.Code)
	}
	ev = sink.last()
	if ev.Decision != "allow" || ev.Observed {
		t.Fatalf("tráfico normal no debe llevar observed: %+v", ev)
	}
}

// TestObserveWAFPassThrough: una firma que en enforce sería 403 llega al
// upstream en observe y queda como deny hipotético observado.
func TestObserveWAFPassThrough(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{Observe: true}, sink)

	w := req(t, e, "GET", "http://edge/../../etc/passwd", "Mozilla/5.0")
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("WAF observado debió pasar upstream: %d %q", w.Code, w.Body.String())
	}
	ev := sink.last()
	if ev.Decision != "deny" || ev.Reason != "waf:traversal" || !ev.Observed {
		t.Fatalf("evento WAF observado mal: %+v", ev)
	}
	if ev.Upstream != 200 {
		t.Fatalf("upstream_status debe reflejar el pass-through real: %+v", ev)
	}
}

// TestObserveBodySizePassThroughIntact: el cap de body también es
// enforcement. En observe el request grande llega completo al upstream
// y el evento conserva el deny hipotético body_size.
func TestObserveBodySizePassThroughIntact(t *testing.T) {
	sink := &eventSink{}
	gotLen := make(chan int, 1)
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotLen <- len(b)
		w.Write([]byte("ok"))
	}, &Config{Observe: true, MaxBodyKB: 1}, sink)

	payload := strings.Repeat("x", 4096)
	r := httptest.NewRequest("POST", "http://edge/upload", strings.NewReader(payload))
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("body observado debió pasar upstream: %d %q", w.Code, w.Body.String())
	}
	if len(gotLen) != 1 || <-gotLen != len(payload) {
		t.Fatalf("upstream no recibió el body íntegro: len(channel)=%d", len(gotLen))
	}
	ev := sink.last()
	if ev.Decision != "deny" || ev.Reason != "body_size" || !ev.Observed {
		t.Fatalf("body_size observado mal: %+v", ev)
	}
}

// TestObserveSentinelBanPassThrough: cruzar ban score tampoco frena el
// request en observe. El evento sigue mostrando el would-be ban (reason
// ban:… como en enforce) con observed=true.
func TestObserveSentinelBanPassThrough(t *testing.T) {
	sink := &eventSink{}
	sent := sentinel.New(sentinel.Thresholds{
		TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
		GlobalRPS: 400, Decay: 0.92,
	}, nil)
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{Observe: true, Sentinel: sent}, sink)
	sent.AddScore("10.0.0.9", 80)

	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("ban observado debió pasar upstream: %d %q", w.Code, w.Body.String())
	}
	ev := sink.last()
	if ev.Decision != "tarpit" || !strings.HasPrefix(ev.Reason, "ban:") || !ev.Observed {
		t.Fatalf("would-be ban no visible como observado: %+v", ev)
	}
}

// TestObserveRateLimitPassThrough: rate cuenta y scorea igual, pero el
// request excedido sigue al upstream sin Retry-After falso.
func TestObserveRateLimitPassThrough(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{
		Observe: true,
		Limiter: ratelimit.New(1, 2, 0), // burst 2 → el 3ro sería deny
	}, sink)
	req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("rate observado debió pasar upstream: %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "" {
		t.Fatalf("pass-through observado llevó Retry-After=%q", got)
	}
	ev := sink.last()
	if ev.Decision != "deny" || ev.Reason != "rate" || !ev.Observed {
		t.Fatalf("rate observado mal: %+v", ev)
	}
}

// TestObserveFirstEnforcementWins: un POST oversize a un honeypot toca
// DOS capas que enforcement cortaría — pero enforcement real habría
// caído en la primera (body_size, capa 0). El evento observado conserva
// ese veredicto; el honeypot posterior no lo pisa.
func TestObserveFirstEnforcementWins(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Write([]byte("ok"))
	}, &Config{
		Observe:   true,
		MaxBodyKB: 1,
		Honeypots: []string{"/wp-admin"},
	}, sink)

	r := httptest.NewRequest("POST", "http://edge/wp-admin/x", strings.NewReader(strings.Repeat("x", 4096)))
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("observe debió pasar upstream: %d", w.Code)
	}
	ev := sink.last()
	if ev.Decision != "deny" || ev.Reason != "body_size" || !ev.Observed {
		t.Fatalf("el primer enforcement hipotético debió ganar: %+v", ev)
	}
}

// TestObservePostUpstreamKeepsHypotheticalReason: un hit WAF observado
// cuyo upstream 404ea dispara enum404 — el detector suma score/métrica
// pero NO pisa el reason del enforcement hipotético original.
func TestObservePostUpstreamKeepsHypotheticalReason(t *testing.T) {
	sink := &eventSink{}
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}, &Config{
		Observe:         true,
		Enum404Burst:    1, // cualquier 404 dispara el detector
		Enum404WindowS:  60,
		AuthPostBurst:   1000,
		AuthPostWindowS: 60,
	}, sink)

	w := req(t, e, "GET", "http://edge/../../etc/passwd", "Mozilla/5.0")
	if w.Code != http.StatusNotFound {
		t.Fatalf("la respuesta real es la del upstream (404): %d", w.Code)
	}
	ev := sink.last()
	if ev.Decision != "deny" || ev.Reason != "waf:traversal" || !ev.Observed {
		t.Fatalf("enum404 post-response pisó el veredicto hipotético: %+v", ev)
	}
	if ev.Upstream != http.StatusNotFound {
		t.Fatalf("upstream_status debe ser el real: %+v", ev)
	}
}

func TestRouteLongestPrefix(t *testing.T) {
	mk := func(body string) (*httptest.Server, *url.URL) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(body))
		}))
		u, _ := url.Parse(s.URL)
		return s, u
	}
	s1, u1 := mk("b-api")
	defer s1.Close()
	s2, u2 := mk("b-root")
	defer s2.Close()
	s3, u3 := mk("b-apiv2")
	defer s3.Close()
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: u2, // fallback
		Routes: []Route{
			{Prefix: "/", Backend: u2},
			{Prefix: "/api/", Backend: u1},
			{Prefix: "/api/v2/", Backend: u3},
		},
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: mustWAF(t), Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"/api/v2/x":  "b-apiv2", // longest-prefix gana
		"/api/users": "b-api",
		"/otra/cosa": "b-root",
		"/apiv2/x":   "b-root", // /api/ no es prefijo de /apiv2
	}
	for path, want := range cases {
		w := req(t, e, "GET", "http://edge"+path, "Mozilla/5.0")
		if w.Body.String() != want {
			t.Fatalf("%s → %q, esperaba %q", path, w.Body.String(), want)
		}
	}
}

func TestRouteRateRule(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	h := &rules.Holder{}
	h.Put(rules.Compile([]rules.Rule{
		{ID: 7, Kind: "rate", Pattern: `^/api/login`, Action: "rate:2/min", Enabled: 1},
	}))
	e, err := New(Config{
		Backend: bu, Rules: h,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: mustWAF(t), Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET", "POST"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		w := req(t, e, "POST", "http://edge/api/login", "Mozilla/5.0")
		if w.Code != 200 {
			t.Fatalf("hit %d debió pasar: %d", i, w.Code)
		}
	}
	w := req(t, e, "POST", "http://edge/api/login", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("route_rate debió 403: %d", w.Code)
	}
	// otra ruta no consume el bucket
	w = req(t, e, "GET", "http://edge/otra", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("otra ruta debió 200: %d", w.Code)
	}
}

func TestChallengeFlow(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: mustWAF(t), Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET"},
		JSChallenge: true, ChallengeSecret: "ch-sec", ChallengeDifficulty: 2, // baja para el test
	})
	if err != nil {
		t.Fatal(err)
	}
	// score alto sembrado → el próximo request cruza tarpit sin ban
	e.sent.AddScore("10.0.0.9", 60)
	// 1. request sin cookie → 200 página challenge (no tarpit)
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "var chal=") {
		t.Fatalf("debió servir challenge: %d %s", w.Code, w.Body.String()[:80])
	}
	// extraer chal del HTML: var chal="<exp>.<sig>",diff=2,
	body := w.Body.String()
	i := strings.Index(body, `var chal="`) + len(`var chal="`)
	j := strings.Index(body[i:], `"`) + i
	chal := body[i:j]
	// 2. PoW en Go: nonce tal que sha256(chal|nonce) tenga 2 ceros hex
	var nonce string
	for n := 0; n < 200000; n++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", chal, n)))
		if strings.HasPrefix(hex.EncodeToString(sum[:]), "00") {
			nonce = fmt.Sprintf("%d", n)
			break
		}
	}
	if nonce == "" {
		t.Fatal("no se halló nonce PoW")
	}
	// 3. POST verify → cookie px_ch
	r2 := httptest.NewRequest("POST", "http://edge"+challengePath, bytes.NewReader(
		[]byte(fmt.Sprintf(`{"chal":%q,"nonce":%q}`, chal, nonce))))
	r2.RemoteAddr = "10.0.0.9:1234"
	r2.Header.Set("User-Agent", "Mozilla/5.0")
	r2.Header.Set("X-Real-IP", "10.0.0.9")
	w2 := httptest.NewRecorder()
	e.ServeHTTP(w2, r2)
	if w2.Code != 200 || !strings.Contains(w2.Body.String(), `"ok":true`) {
		t.Fatalf("verify debió 200: %d %s", w2.Code, w2.Body.String())
	}
	var ck *http.Cookie
	for _, c := range w2.Result().Cookies() {
		if c.Name == challengeCookie {
			ck = c
		}
	}
	if ck == nil {
		t.Fatal("sin cookie px_ch")
	}
	// 4. request con cookie → pasa al backend (challenge_ok + halve)
	r3 := httptest.NewRequest("GET", "http://edge/", nil)
	r3.RemoteAddr = "10.0.0.9:1234"
	r3.Header.Set("User-Agent", "Mozilla/5.0")
	r3.Header.Set("X-Real-IP", "10.0.0.9")
	r3.AddCookie(ck)
	w3 := httptest.NewRecorder()
	e.ServeHTTP(w3, r3)
	if w3.Code != 200 || w3.Body.String() != "ok" {
		t.Fatalf("con cookie debió proxear: %d", w3.Code)
	}
	// 5. verify con nonce malo → 403
	r4 := httptest.NewRequest("POST", "http://edge"+challengePath,
		bytes.NewReader([]byte(fmt.Sprintf(`{"chal":%q,"nonce":"zzz"}`, chal))))
	r4.RemoteAddr = "10.0.0.9:1234"
	r4.Header.Set("User-Agent", "Mozilla/5.0")
	w4 := httptest.NewRecorder()
	e.ServeHTTP(w4, r4)
	if w4.Code != 403 {
		t.Fatalf("PoW malo debió 403: %d", w4.Code)
	}
}

func TestChallengeOffNoPage(t *testing.T) {
	// sin js_challenge: tarpit por score sigue siendo tarpit normal
	e, backend := testEdge(t, 0.05)
	defer backend.Close()
	e.sent = sentinel.New(sentinel.Thresholds{
		TarpitScore: 10, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
	}, nil)
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 403 || strings.Contains(w.Body.String(), "var chal=") {
		t.Fatalf("sin challenge debió tarpit 403: %d", w.Code)
	}
}

func TestIPtoASNEnrichment(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	asn := iptoasn.New("", "", 0)
	if _, err := asn.Load(strings.NewReader(
		"10.0.0.0\t10.255.255.255\t65000\tUS\tEXAMPLE-ORG\n")); err != nil {
		t.Fatal(err)
	}
	var got telemetry.Event
	e, err := New(Config{
		Backend: bu, IPtoASN: asn,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: mustWAF(t), Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET"},
		Reporter: func(ev telemetry.Event) { got = ev },
	})
	if err != nil {
		t.Fatal(err)
	}
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("200 esperado: %d", w.Code)
	}
	if got.Country != "US" || !strings.HasPrefix(got.ASN, "AS65000") {
		t.Fatalf("iptoasn no enriqueció: %+v", got)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	e, backend := testEdge(t, 0.05)
	defer backend.Close()
	req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	w := httptest.NewRecorder()
	e.MetricsHandler(w, httptest.NewRequest("GET", "/_proxea/metrics", nil))
	out := w.Body.String()
	for _, want := range []string{
		`proxea_requests_total{decision="allow",vhost=""} 1`,
		`proxea_request_latency_ms_bucket{le="+Inf"}`,
		`proxea_request_latency_ms_count`,
		`proxea_rules_active`,
		`proxea_banned_ips`,
		`proxea_uptime_seconds`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics sin %q:\n%s", want, out)
		}
	}
}

// Allowlist dinámica = EXENCIÓN del pipeline, no gate: una IP fuera de
// la lista sigue el pipeline normal (NO se deniega); una dentro salta
// TODO — score alto, método prohibido, lo que sea.
func TestDynamicAllowlist(t *testing.T) {
	e, backend := testEdge(t, 0.05)
	defer backend.Close()
	_, n, _ := net.ParseCIDR("172.31.0.0/16")
	e.dynAllow.Set([]*net.IPNet{n})
	// RemoteAddr 10.0.0.9 NO está en 10.9/16 → pipeline normal →
	// request limpio pasa (regresión: la allowlist no gatea).
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("fuera de allowlist debió seguir pipeline normal: %d", w.Code)
	}
	// pero sin exención sí aplican las reglas: método prohibido → 403
	w = req(t, e, "DELETE", "http://edge/", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("DELETE fuera de allowlist debió 403: %d", w.Code)
	}
	// IP con score de ban: fuera de allowlist quedaría tarpit/ban
	e.sent.AddScore("10.0.0.9", 100)
	w = req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("score 100 fuera de allowlist debió 403: %d", w.Code)
	}
	// meto 10.0/8 dinámicamente → exento: score 100 Y método malo pasan
	_, n2, _ := net.ParseCIDR("10.0.0.0/8")
	e.dynAllow.Set([]*net.IPNet{n, n2})
	w = req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("allowlisted con score 100 debió 200 (exento): %d", w.Code)
	}
	w = req(t, e, "DELETE", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("allowlisted con DELETE debió 200 (exento): %d", w.Code)
	}
	// lista vacía → la IP vuelve al pipeline (sigue ban_active) → 403
	e.dynAllow.Set(nil)
	w = req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("al vaciar allowlist el ban debió aplicar: %d", w.Code)
	}
}

// TestResponseHeaderScrubbing: los headers fingerprinting del origin
// no llegan al cliente (anti-fingerprint). Los normales pasan intactos.
func TestResponseHeaderScrubbing(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41 (Ubuntu)")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Header().Set("Via", "1.1 varnish")
		w.Header().Set("X-Runtime", "0.123")
		w.Header().Set("X-Generator", "Drupal 10 (https://www.drupal.org)")
		w.Header().Set("X-Drupal-Cache", "HIT")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-AspNetMvc-Version", "5.2")
		w.Header().Set("X-Backend-Server", "web3.internal")
		w.Header().Set("X-Served-By", "cache-iad-kjyo")
		w.Header().Set("X-Pingback", "http://x/xmlrpc.php")
		w.Header().Set("X-Version", "1.2.3")
		w.Header().Set("X-Proxea-Origin-Auth", "secreto-rebotado")
		// headers normales que SÍ deben pasar:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sess=abc; HttpOnly")
		w.Header().Set("X-Request-Id", "req-123")
		w.WriteHeader(200)
		w.Write([]byte("{}"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: mustWAF(t), Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET"},
	})
	if err != nil {
		t.Fatal(err)
	}
	w := req(t, e, "GET", "http://edge/", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("request debió 200: %d", w.Code)
	}
	resp := w.Result()
	for _, h := range []string{
		"Server", "X-Powered-By", "Via", "X-Runtime", "X-Generator",
		"X-Drupal-Cache", "X-Aspnet-Version", "X-Aspnetmvc-Version",
		"X-Backend-Server", "X-Served-By", "X-Pingback", "X-Version",
		"X-Proxea-Origin-Auth",
	} {
		if got := resp.Header.Get(h); got != "" {
			t.Fatalf("header %s=%q llegó al cliente (no scrubbed)", h, got)
		}
	}
	for h, want := range map[string]string{
		"Content-Type": "application/json",
		"Set-Cookie":   "sess=abc; HttpOnly",
		"X-Request-Id": "req-123",
	} {
		if got := resp.Header.Get(h); got != want {
			t.Fatalf("header normal %s=%q, esperaba %q", h, got, want)
		}
	}
}

func TestTarpitOnHighScore(t *testing.T) {
	e, backend := testEdge(t, 0.05)
	defer backend.Close()
	// sqlmap+no_auth=47; segundo hit: 47*0.92+47=90 ≥85 → ban+tarpit
	req(t, e, "GET", "http://edge/a", "sqlmap/1.7")
	start := time.Now()
	w := req(t, e, "GET", "http://edge/b", "sqlmap/1.7")
	if w.Code != 403 {
		t.Fatalf("tarpit debió 403: %d", w.Code)
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Fatal("tarpit debió tardar ~tarpitSecs")
	}
	// ban activo → siguiente también tarpit
	w2 := req(t, e, "GET", "http://edge/c", "Mozilla/5.0")
	if w2.Code != 403 {
		t.Fatalf("ban activo debió 403: %d", w2.Code)
	}
}

// TestPatchBlocksInDetectionMode: con el engine principal en
// detection_only, las waf_directives del control (patch engine)
// bloquean de verdad — 403 + reason waf:patch:<id> + métrica
// patchblock. Sin match del patch pasa; regla no empujada por el
// control (disabled) también pasa.
func TestPatchBlocksInDetectionMode(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	// main engine en DetectionOnly: observa, jamás corta por regla
	wfe, err := waf.New("SecRuleEngine DetectionOnly\n"+
		`SecRule REQUEST_URI "@contains /shadow" "id:1,phase:1,deny,status:403"`,
		waf.DetectionOnly)
	if err != nil {
		t.Fatal(err)
	}
	// patch engine: solo directivas del control, engine On forzado
	if err := wfe.ReloadPatch(
		`SecRule REQUEST_URI "@contains /atak" "id:100,phase:1,deny,status:403"`); err != nil {
		t.Fatal(err)
	}
	sink := &eventSink{}
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
			GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: wfe, Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET"},
		Reporter: sink.report,
	})
	if err != nil {
		t.Fatal(err)
	}

	// request que matchea el patch → 403 REAL pese a detection_only
	w := req(t, e, "GET", "http://edge/atak", "Mozilla/5.0")
	if w.Code != 403 {
		t.Fatalf("patch debió 403 en detection_only: %d", w.Code)
	}
	if w.Body.String() != string(denyBody) {
		t.Fatalf("deny no uniforme: %q", w.Body)
	}
	if !sink.hasReason("waf:patch:100") {
		t.Fatalf("falta reason waf:patch: %v", sink.reasons())
	}

	// request sin match del patch → pasa al backend
	w = req(t, e, "GET", "http://edge/legit", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("sin match del patch debió 200: %d", w.Code)
	}
	// regla "disabled" (no llega del control): el patch no la conoce
	w = req(t, e, "GET", "http://edge/otra", "Mozilla/5.0")
	if w.Code != 200 {
		t.Fatalf("regla ausente del control bloqueó: %d", w.Code)
	}

	// métrica patchblock en el endpoint prometheus
	mw := httptest.NewRecorder()
	e.MetricsHandler(mw, httptest.NewRequest("GET", "/_proxea/metrics", nil))
	if !strings.Contains(mw.Body.String(),
		`proxea_detect_events_total{kind="patchblock"} 1`) {
		t.Fatalf("métrica patchblock ausente:\n%s", mw.Body.String())
	}
}

// TestDetectMetrics: proxea_detect_events_total{kind=…} en
// /_proxea/metrics — cada detector cuenta donde dispara.
func TestDetectMetrics(t *testing.T) {
	e, backend := testEdge(t, 0.05)
	defer backend.Close()
	e.canaries.Set([]string{"/canary-x"})
	req(t, e, "GET", "http://edge/canary-x", "scan/1.0")
	w := httptest.NewRecorder()
	e.MetricsHandler(w, httptest.NewRequest("GET", "/_proxea/metrics", nil))
	out := w.Body.String()
	for _, want := range []string{
		`proxea_detect_events_total{kind="canary"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics sin %q:\n%s", want, out)
		}
	}
}

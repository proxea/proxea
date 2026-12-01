package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/proxea/proxea/internal/feed"
	"github.com/proxea/proxea/internal/ratelimit"
	"github.com/proxea/proxea/internal/sentinel"
	"github.com/proxea/proxea/internal/telemetry"
)

// edgeConVhosts: edge con backend default + tabla de vhosts ya compilada.
func edgeConVhosts(t *testing.T, vh *Vhosts, routes []Route,
	rep func(telemetry.Event)) (*Edge, *httptest.Server) {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	bu, _ := url.Parse(backend.URL)
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu, Routes: routes, Vhosts: vh,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 65, BanScore: 85, BanSeconds: 3600, GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF: mustWAF(t), Feeds: feed.New(0, nil), Audit: audit,
		Secret: "s", MaxBodyKB: 64, AllowedMeth: []string{"GET", "POST"},
		Reporter: rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, backend
}

// reqHost dispara un request con Host explÃ­cito (y headers opcionales).
func reqHost(t *testing.T, e *Edge, target, host string,
	hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	r.Host = host
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("User-Agent", "Mozilla/5.0")
	for k, v := range hdrs {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}

func vhostsCon(t *testing.T, specs ...VhostSpec) *Vhosts {
	t.Helper()
	vh := &Vhosts{}
	m, warns := CompileVhosts(specs, false, true, false) // allowPrivate: origins httptest son loopback
	if len(warns) > 0 {
		t.Fatalf("compile warns: %v", warns)
	}
	vh.Set(m)
	return vh
}

func TestVhostMatchNormalize(t *testing.T) {
	vh := vhostsCon(t,
		VhostSpec{Domain: "cliente.com", OriginURL: "http://o1.example", OriginSecret: "s1"},
		VhostSpec{Domain: "WWW.Shop.COM", OriginURL: "http://o2.example", OriginSecret: "s2"},
	)
	cases := map[string]string{
		"cliente.com":         "cliente.com",  // exacto
		"CLIENTE.COM":         "cliente.com",  // case
		"cliente.com:8443":    "cliente.com",  // port-strip
		"cliente.com.":        "cliente.com",  // trailing dot
		"www.cliente.com":     "cliente.com",  // www â†’ apex
		"shop.com":            "www.shop.com", // apex â†’ www (twin)
		"www.shop.com:443":    "www.shop.com", // twin + puerto
		"otro.com":            "",             // sin match
		"sub.cliente.com":     "",             // subdominio no es twin
		"www.www.cliente.com": "",             // un solo toggle
	}
	for host, want := range cases {
		got := ""
		if e := vh.Match(host); e != nil {
			got = e.Domain
		}
		if got != want {
			t.Fatalf("Match(%q)=%q esperaba %q", host, got, want)
		}
	}
}

func TestVhostProxySecretInjectAndStrip(t *testing.T) {
	var gotAuth, gotFwdHost, gotRealIP string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("X-Proxea-Origin-Auth")
		gotFwdHost = r.Header.Get("X-Forwarded-Host")
		gotRealIP = r.Header.Get("X-Real-IP")
		w.Write([]byte("desde-origin"))
	}))
	defer origin.Close()
	vh := vhostsCon(t, VhostSpec{
		Domain: "cliente.com", OriginURL: origin.URL, OriginSecret: "px_secreto",
	})
	e, backend := edgeConVhosts(t, vh, nil, nil)
	defer backend.Close()

	// cliente intenta inyectar el header â†’ el edge lo pisa con el secreto real
	w := reqHost(t, e, "http://edge/x", "Cliente.COM:8443",
		map[string]string{"X-Proxea-Origin-Auth": "INYECTADO"})
	if w.Code != 200 || w.Body.String() != "desde-origin" {
		t.Fatalf("vhost debiÃ³ proxy-ear al origin: %d %q", w.Code, w.Body.String())
	}
	if gotAuth != "px_secreto" {
		t.Fatalf("origin recibiÃ³ auth %q (esperaba px_secreto, no spoof)", gotAuth)
	}
	if gotFwdHost != "Cliente.COM:8443" {
		t.Fatalf("X-Forwarded-Host=%q esperaba host original", gotFwdHost)
	}
	if gotRealIP != "10.0.0.9" {
		t.Fatalf("X-Real-IP=%q esperaba IP del cliente", gotRealIP)
	}
}

func TestVhostSecretStripEnDefaultBackend(t *testing.T) {
	var gotAuth string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("X-Proxea-Origin-Auth")
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	vh := vhostsCon(t, VhostSpec{Domain: "cliente.com", OriginURL: "http://o.example", OriginSecret: "x"})
	audit, _ := telemetry.Open("-")
	e, err := New(Config{
		Backend: bu, Vhosts: vh,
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
	// host sin vhost â†’ default; el header inyectado NO puede llegar
	w := reqHost(t, e, "http://edge/", "otro.com",
		map[string]string{"X-Proxea-Origin-Auth": "INYECTADO"})
	if w.Code != 200 {
		t.Fatalf("default debiÃ³ 200: %d", w.Code)
	}
	if gotAuth != "" {
		t.Fatalf("backend recibiÃ³ %q â€” el strip de entrada fallÃ³", gotAuth)
	}
}

func TestVhostPrefixRouteWins(t *testing.T) {
	mk := func(body string) (*httptest.Server, *url.URL) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(body))
		}))
		u, _ := url.Parse(s.URL)
		return s, u
	}
	originSrv, _ := mk("desde-origin")
	defer originSrv.Close()
	routeSrv, routeURL := mk("desde-ruta")
	defer routeSrv.Close()

	vh := vhostsCon(t, VhostSpec{
		Domain: "cliente.com", OriginURL: originSrv.URL, OriginSecret: "px",
	})
	e, backend := edgeConVhosts(t, vh, []Route{
		{Prefix: "/api/", Backend: routeURL},
	}, nil)
	defer backend.Close()

	// Host matchea vhost: el dominio provisionado gana a rutas GLOBALES
	// sin Host â€” todo su namespace pertenece al origin del cliente (si
	// no, el catch-all "/" eclipsarÃ­a el dominio: bug visto en prod).
	w := reqHost(t, e, "http://edge/api/x", "cliente.com", nil)
	if w.Body.String() != "desde-origin" {
		t.Fatalf("vhost debiÃ³ ganar a ruta global: %q", w.Body.String())
	}
	// ruta global sÃ­ aplica en host SIN vhost (fallback normal)
	w = reqHost(t, e, "http://edge/api/x", "otro.com", nil)
	if w.Body.String() != "desde-ruta" {
		t.Fatalf("ruta global debiÃ³ aplicar en host sin vhost: %q", w.Body.String())
	}
}

// Una ruta con Host fijado sÃ­ gana al vhost del mismo host â€”
// override explÃ­cito por dominio (ej. /admin â†’ nuestro panel).
func TestHostScopedRouteWinsOverVhost(t *testing.T) {
	mk := func(body string) (*httptest.Server, *url.URL) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(body))
		}))
		u, _ := url.Parse(s.URL)
		return s, u
	}
	originSrv, _ := mk("desde-origin")
	defer originSrv.Close()
	routeSrv, routeURL := mk("desde-ruta-host")
	defer routeSrv.Close()

	vh := vhostsCon(t, VhostSpec{
		Domain: "cliente.com", OriginURL: originSrv.URL, OriginSecret: "px",
	})
	e, backend := edgeConVhosts(t, vh, []Route{
		{Host: "cliente.com", Prefix: "/admin/", Backend: routeURL},
	}, nil)
	defer backend.Close()

	w := reqHost(t, e, "http://edge/admin/panel", "cliente.com", nil)
	if w.Body.String() != "desde-ruta-host" {
		t.Fatalf("ruta host-scoped debiÃ³ ganar al vhost: %q", w.Body.String())
	}
	w = reqHost(t, e, "http://edge/otra", "cliente.com", nil)
	if w.Body.String() != "desde-origin" {
		t.Fatalf("path fuera de ruta host-scoped debiÃ³ ir al vhost: %q", w.Body.String())
	}
}

func TestVhostFallbackDefault(t *testing.T) {
	vh := vhostsCon(t, VhostSpec{
		Domain: "cliente.com", OriginURL: "http://o.example", OriginSecret: "px",
	})
	e, backend := edgeConVhosts(t, vh, nil, nil)
	defer backend.Close()
	// Host que no es vhost ni ruta â†’ backend default (jamÃ¡s deny)
	w := reqHost(t, e, "http://edge/", "desconocido.com", nil)
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("sin vhost match debiÃ³ caer al default: %d %q", w.Code, w.Body.String())
	}
}

func TestVhostACMEHostPolicy(t *testing.T) {
	vh := vhostsCon(t,
		VhostSpec{Domain: "cliente.com", OriginURL: "http://o.example"},
		VhostSpec{Domain: "www.shop.com", OriginURL: "http://o2.example"},
	)
	cases := map[string]bool{
		"cliente.com":     true,
		"CLIENTE.COM":     true, // normaliza case
		"cliente.com:443": true, // normaliza puerto
		"www.shop.com":    true,
		"www.cliente.com": false, // twin www NO entra a HostPolicy (solo exactos)
		"shop.com":        false, // twin apex de www.shop.com tampoco
		"otro.com":        false,
		"":                false,
	}
	for host, want := range cases {
		if got := vh.HasExact(host); got != want {
			t.Fatalf("HasExact(%q)=%v esperaba %v", host, got, want)
		}
	}
	// tras Set con tabla nueva, un dominio retirado deja de emitir certs
	m, _ := CompileVhosts([]VhostSpec{
		{Domain: "nuevo.com", OriginURL: "http://o3.example"},
	}, false, true, false)
	vh.Set(m)
	if vh.HasExact("cliente.com") || !vh.HasExact("nuevo.com") {
		t.Fatal("HostPolicy no siguiÃ³ el swap de la tabla")
	}
}

func TestOriginHealthUpDown(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	down.Close() // vivo solo para obtener una URL que siempre falle

	vh := vhostsCon(t,
		VhostSpec{Domain: "up.com", OriginURL: up.URL},
		VhostSpec{Domain: "down.com", OriginURL: down.URL},
	)
	hc := &http.Client{Timeout: 2 * time.Second}
	vh.CheckOrigins(hc)
	h := vh.Health()
	if len(h) != 2 {
		t.Fatalf("health len=%d esperaba 2", len(h))
	}
	// Health ordenado por dominio: [down.com, up.com]
	if h[0].Domain != "down.com" || h[0].Up || h[0].Fails != 1 {
		t.Fatalf("down.com debiÃ³ up=false fails=1: %+v", h[0])
	}
	if h[1].Domain != "up.com" || !h[1].Up || h[1].Fails != 0 {
		t.Fatalf("up.com debiÃ³ up=true fails=0: %+v", h[1])
	}
	// segundo probe: down acumula fails consecutivos
	vh.CheckOrigins(hc)
	h = vh.Health()
	if h[0].Fails != 2 {
		t.Fatalf("down.com fails=%d esperaba 2", h[0].Fails)
	}
	// UpMap alimenta proxea_origin_up{vhost}
	um := vh.UpMap()
	if um["up.com"] != true || um["down.com"] != false {
		t.Fatalf("UpMap mal: %v", um)
	}
}

func TestVhostTelemetryAndMetrics(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("desde-origin"))
	}))
	defer origin.Close()
	var lastEv telemetry.Event
	vh := vhostsCon(t, VhostSpec{
		Domain: "cliente.com", OriginURL: origin.URL, OriginSecret: "px",
	})
	e, backend := edgeConVhosts(t, vh, nil, func(ev telemetry.Event) { lastEv = ev })
	defer backend.Close()

	reqHost(t, e, "http://edge/", "cliente.com", nil)
	if lastEv.Vhost != "cliente.com" {
		t.Fatalf("evento sin vhost: %+v", lastEv)
	}
	reqHost(t, e, "http://edge/", "otro.com", nil)
	if lastEv.Vhost != "" {
		t.Fatalf("default backend no debiÃ³ llevar vhost: %+v", lastEv)
	}
	// mÃ©trica: serie con label vhost en ambas variantes
	w := httptest.NewRecorder()
	e.MetricsHandler(w, httptest.NewRequest("GET", "/_proxea/metrics", nil))
	out := w.Body.String()
	for _, want := range []string{
		`proxea_requests_total{decision="allow",vhost="cliente.com"} 1`,
		`proxea_requests_total{decision="allow",vhost=""} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics sin %q:\n%s", want, out)
		}
	}
	// status expone el health de vhosts
	ws := httptest.NewRecorder()
	e.StatusHandler(ws, httptest.NewRequest("GET", "/_proxea/status", nil))
	if !strings.Contains(ws.Body.String(), `"vhosts"`) {
		t.Fatalf("status sin vhosts: %s", ws.Body.String())
	}
}

func TestCompileVhostsDescartaRotos(t *testing.T) {
	m, warns := CompileVhosts([]VhostSpec{
		{Domain: "", OriginURL: "http://o.example"},    // sin dominio
		{Domain: "malo.com", OriginURL: "sin-esquema"}, // origin invÃ¡lido
		{Domain: "dup.com", OriginURL: "http://o.example"},
		{Domain: "DUP.com:443", OriginURL: "http://o2.example"}, // dup normalizado
		{Domain: "ok.com", OriginURL: "https://o3.example:8443"},
	}, false, true, false)
	if len(m) != 2 || m["dup.com"] == nil || m["ok.com"] == nil {
		t.Fatalf("compile mal: %v", m)
	}
	if len(warns) != 3 {
		t.Fatalf("warns=%d esperaba 3: %v", len(warns), warns)
	}
}

// SSRF guard: origins que resuelven a IP no pÃºblica se descartan con
// allowPrivate=false (default producto). Cubre loopback literal,
// metadata cloud, ULA y scheme no-http.
func TestCompileVhostsSSRFGuard(t *testing.T) {
	m, warns := CompileVhosts([]VhostSpec{
		{Domain: "a.com", OriginURL: "http://127.0.0.1:8080"},
		{Domain: "b.com", OriginURL: "http://169.254.169.254/latest"},
		{Domain: "c.com", OriginURL: "http://[::1]/"},
		{Domain: "d.com", OriginURL: "http://10.1.2.3"},
		{Domain: "e.com", OriginURL: "http://192.168.1.1"},
		{Domain: "f.com", OriginURL: "ftp://ftp.example.com"},
	}, false, false, false)
	if len(m) != 0 {
		t.Fatalf("SSRF guard dejÃ³ pasar: %v", m)
	}
	if len(warns) != 6 {
		t.Fatalf("warns=%d esperaba 6: %v", len(warns), warns)
	}
}

// TestVhostResponseScrubbed: el scrubbing tambiÃ©n aplica al origin del
// vhost (tercer punto de salida del edge).
func TestVhostResponseScrubbed(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "gunicorn/21.2.0")
		w.Header().Set("X-Powered-By", "Django/4.2")
		w.Header().Set("X-Generator", "Django CMS")
		w.Header().Set("X-Proxea-Origin-Auth", "rebote-del-origin")
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("desde-origin"))
	}))
	defer origin.Close()
	vh := vhostsCon(t, VhostSpec{
		Domain: "cliente.com", OriginURL: origin.URL, OriginSecret: "px",
	})
	e, backend := edgeConVhosts(t, vh, nil, nil)
	defer backend.Close()

	w := reqHost(t, e, "http://edge/", "cliente.com", nil)
	if w.Code != 200 || w.Body.String() != "desde-origin" {
		t.Fatalf("vhost debiÃ³ proxy-ear: %d %q", w.Code, w.Body.String())
	}
	resp := w.Result()
	for _, h := range []string{"Server", "X-Powered-By", "X-Generator", "X-Proxea-Origin-Auth"} {
		if got := resp.Header.Get(h); got != "" {
			t.Fatalf("vhost: header %s=%q llegÃ³ al cliente", h, got)
		}
	}
	if resp.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("Content-Type perdido: %q", resp.Header.Get("Content-Type"))
	}
}

func TestPublicIP(t *testing.T) {
	bad := []string{"127.0.0.1", "10.0.0.1", "169.254.169.254",
		"192.168.0.1", "172.16.5.5", "100.64.1.1", "0.0.0.0",
		"::1", "fe80::1", "fc00::1", "224.0.0.1"}
	for _, s := range bad {
		if publicIP(net.ParseIP(s)) {
			t.Fatalf("publicIP(%s)=true, esperaba false", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(net.ParseIP(s)) {
			t.Fatalf("publicIP(%s)=false, esperaba true", s)
		}
	}
}

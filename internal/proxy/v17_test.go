// Tests v1.7 â€” ghost mode ("el proxy que no existe"):
// deny uniforme estilo nginx, decoy welcome, dark close, 502 upstream,
// Retry-After suprimido y compat legacy (ghost off = JSON denied).
package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/proxea/proxea/internal/feed"
	"github.com/proxea/proxea/internal/ratelimit"
	"github.com/proxea/proxea/internal/sentinel"
)

// ghostCfg: config base con ghost activo y trampas para tener varias
// vÃ­as de deny que comparar por uniformidad.
func ghostCfg(profile string) *Config {
	return &Config{
		Ghost:        true,
		GhostProfile: profile,
		Honeypots:    []string{"/.env", "/wp-admin"},
		AuthPaths:    []string{"/login"},
	}
}

func TestGhostDenyNginx404(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("nginx"), nil)

	for _, tc := range []struct{ method, path string }{
		{"DELETE", "http://edge/"},          // mÃ©todo no permitido
		{"GET", "http://edge/.env"},         // honeypot
		{"GET", "http://edge/wp-admin/x"},   // honeypot 2
		{"OPTIONS", "http://edge/"},         // mÃ©todo
		{"PUT", "http://edge/"},             // mÃ©todo
	} {
		w := reqIP(e, "10.9.9."+tc.method[1:]+"9", tc.method, tc.path, "x", nil)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s %s â†’ %d, esperaba nginx 404", tc.method, tc.path, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != "text/html" {
			t.Fatalf("%s %s Content-Type=%q delata API", tc.method, tc.path, ct)
		}
		if sv := w.Header().Get("Server"); sv != "nginx" {
			t.Fatalf("%s %s Server=%q", tc.method, tc.path, sv)
		}
		body := w.Body.String()
		if !strings.Contains(body, "404 Not Found") ||
			!strings.Contains(body, "<center>nginx</center>") {
			t.Fatalf("%s %s body no es pÃ¡gina nginx: %q", tc.method, tc.path, body)
		}
		for _, leak := range []string{"denied", "autorizado", "proxea", "json"} {
			if strings.Contains(strings.ToLower(body), leak) {
				t.Fatalf("%s %s body filtra %q: %q", tc.method, tc.path, leak, body)
			}
		}
	}
}

// TestGhostDenyUniform: distintas vÃ­as de deny producen respuestas
// byte-idÃ©nticas â€” no hay orÃ¡culo que distinga WAF de mÃ©todo de trampa.
func TestGhostDenyUniform(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("nginx"), nil)

	a := reqIP(e, "10.9.1.1", "DELETE", "http://edge/", "x", nil)
	b := reqIP(e, "10.9.1.2", "GET", "http://edge/.env", "x", nil)
	c := reqIP(e, "10.9.1.3", "PUT", "http://edge/x", "x", nil)
	if a.Code != b.Code || b.Code != c.Code ||
		a.Body.String() != b.Body.String() || b.Body.String() != c.Body.String() {
		t.Fatalf("denies no uniformes: %d/%d/%d", a.Code, b.Code, c.Code)
	}
}

// TestGhostOffLegacy: ghost apagado conserva el deny JSON histÃ³rico.
func TestGhostOffLegacy(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, &Config{}, nil)
	w := reqIP(e, "10.9.2.1", "DELETE", "http://edge/", "x", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("legacy deny = %d, esperaba 403", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"denied"`) {
		t.Fatalf("legacy body: %q", w.Body.String())
	}
}

// TestGhostWelcomeDecoy: perfil welcome sirve la pÃ¡gina default de
// nginx con 200 â€” el investigador cree que el server estÃ¡ "sin
// configurar", no que hay un WAF.
func TestGhostWelcomeDecoy(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("welcome"), nil)
	w := reqIP(e, "10.9.3.1", "DELETE", "http://edge/", "x", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("welcome deny = %d, esperaba 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Welcome to nginx!") {
		t.Fatalf("welcome body: %q", w.Body.String())
	}
	if w.Header().Get("Server") != "nginx" {
		t.Fatalf("Server=%q", w.Header().Get("Server"))
	}
}

// TestGhostDarkRecorderFallback: con un writer sin Hijack (recorder),
// dark cae a la 404 nginx â€” nunca devuelve JSON ni error raro.
func TestGhostDarkRecorderFallback(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("dark"), nil)
	w := reqIP(e, "10.9.4.1", "DELETE", "http://edge/", "x", nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("dark fallback = %d", w.Code)
	}
}

// TestGhostDarkCierra: con TCP real el socket se cierra sin respuesta
// â€” puerto muerto.
func TestGhostDarkCierra(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("dark"), nil)
	srv := httptest.NewServer(e)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/", nil)
	_, err := srv.Client().Do(req)
	if err == nil {
		t.Fatal("dark debiÃ³ cerrar la conexiÃ³n sin responder")
	}
	if !strings.Contains(err.Error(), "EOF") &&
		!strings.Contains(err.Error(), "reset") &&
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("error inesperado: %v", err)
	}
}

// TestGhostUpstreamError502: origin caÃ­do en ghost = pÃ¡gina nginx 502
// (igual que un nginx real con upstream muerto), no el JSON denied.
func TestGhostUpstreamError502(t *testing.T) {
	// backend que se cierra antes de servir: toda request â†’ ErrorHandler.
	bs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	bu, _ := url.Parse(bs.URL)
	bs.Close()
	e, err := New(Config{
		Backend:     bu,
		Limiter:     ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 1e6, BanScore: 1e6, BanSeconds: 3600,
			GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF:         mustWAF(t),
		Feeds:       feed.New(0, nil),
		Secret:      "s",
		MaxBodyKB:   64,
		AllowedMeth: []string{"GET", "POST", "HEAD"},
		Ghost:       true,
		GhostProfile: "nginx",
	})
	if err != nil {
		t.Fatal(err)
	}
	w := reqIP(e, "10.9.5.1", "GET", "http://edge/", "x", nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("upstream caÃ­do ghost = %d, esperaba 502", w.Code)
	}
	if !strings.Contains(w.Body.String(), "502 Bad Gateway") {
		t.Fatalf("body 502: %q", w.Body.String())
	}
}

// TestGhostRateSinRetryAfter: un rate-limit deny no puede llevar
// Retry-After en ghost â€” delatarÃ­a el throttle sobre un "404".
func TestGhostRateSinRetryAfter(t *testing.T) {
	cfg := ghostCfg("nginx")
	cfg.Limiter = ratelimit.New(1, 1, 400) // 1/min, burst 1
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, cfg, nil)
	reqIP(e, "10.9.6.1", "GET", "http://edge/ok1", "x", nil)
	w := reqIP(e, "10.9.6.1", "GET", "http://edge/ok2", "x", nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("rate deny ghost = %d", w.Code)
	}
	if ra := w.Header().Get("Retry-After"); ra != "" {
		t.Fatalf("Retry-After %q delata el rate limit", ra)
	}
}

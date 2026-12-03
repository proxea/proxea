// Tests v1.7 — ghost mode ("el proxy que no existe"):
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
// vías de deny que comparar por uniformidad.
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

	// matriz medida de nginx stock en path inexistente: GET/HEAD/POST
	// → 404; OPTIONS/PUT/DELETE/desconocidos → 405 (el static module
	// los rechaza antes de mirar el path). La deny fantasma reproduce
	// esa matriz exacta — todo lo demás sería fingerprint.
	for _, tc := range []struct {
		method, path string
		status       int
		title        string
	}{
		{"DELETE", "http://edge/", 405, "405 Not Allowed"},
		{"GET", "http://edge/.env", 404, "404 Not Found"},
		{"GET", "http://edge/wp-admin/x", 404, "404 Not Found"},
		{"OPTIONS", "http://edge/", 405, "405 Not Allowed"},
		{"PUT", "http://edge/", 405, "405 Not Allowed"},
	} {
		w := reqIP(e, "10.9.9."+tc.method[1:]+"9", tc.method, tc.path, "x", nil)
		if w.Code != tc.status {
			t.Fatalf("%s %s → %d, esperaba nginx %d", tc.method, tc.path, w.Code, tc.status)
		}
		if ct := w.Header().Get("Content-Type"); ct != "text/html" {
			t.Fatalf("%s %s Content-Type=%q delata API", tc.method, tc.path, ct)
		}
		if sv := w.Header().Get("Server"); sv != "nginx" {
			t.Fatalf("%s %s Server=%q", tc.method, tc.path, sv)
		}
		body := w.Body.String()
		if !strings.Contains(body, tc.title) ||
			!strings.Contains(body, "<center>nginx</center>") {
			t.Fatalf("%s %s body no es página nginx %q: %q", tc.method, tc.path, tc.title, body)
		}
		for _, leak := range []string{"denied", "autorizado", "proxea", "json"} {
			if strings.Contains(strings.ToLower(body), leak) {
				t.Fatalf("%s %s body filtra %q: %q", tc.method, tc.path, leak, body)
			}
		}
	}
}

// TestGhostDenyUniform: distintas vías de deny producen respuestas
// byte-idénticas — no hay oráculo que distinga WAF de método de trampa.
func TestGhostDenyUniform(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("nginx"), nil)

	// uniformidad por clase de la matriz nginx: todos los métodos
	// no-GET-ish reciben el MISMO 405 byte-idéntico entre sí, y los
	// GET el mismo 404 — la variación por método es la de nginx, no
	// una señal del edge.
	a := reqIP(e, "10.9.1.1", "DELETE", "http://edge/", "x", nil)
	b := reqIP(e, "10.9.1.2", "OPTIONS", "http://edge/cualquier", "x", nil)
	c := reqIP(e, "10.9.1.3", "PUT", "http://edge/x", "x", nil)
	if a.Code != b.Code || b.Code != c.Code ||
		a.Body.String() != b.Body.String() || b.Body.String() != c.Body.String() {
		t.Fatalf("405s no uniformes entre métodos: %d/%d/%d", a.Code, b.Code, c.Code)
	}
	g1 := reqIP(e, "10.9.1.4", "GET", "http://edge/.env", "x", nil)
	g2 := reqIP(e, "10.9.1.5", "GET", "http://edge/wp-admin/x", "x", nil)
	if g1.Code != g2.Code || g1.Body.String() != g2.Body.String() {
		t.Fatalf("404s no uniformes entre vías de deny")
	}
}

// TestGhostUpstream404Converge: un 404 QUE VIENE DEL BACKEND (la app
// no tiene ese path) se reescribe a la página nginx byte-exacta — sin
// ello el JSON del framework fingerprintea el origin y distingue
// "denegado" de "no existe". Es la promesa central del ghost mode:
// deny honeypot y path-inexistente son indistinguibles byte a byte.
func TestGhostUpstream404Converge(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Write([]byte("ok"))
			return
		}
		// backend estilo FastAPI: JSON 404 + header propio de la app
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "abc123")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"detail":"Not Found"}`))
	}, ghostCfg("nginx"), nil)

	missing := reqIP(e, "10.9.3.1", "GET", "http://edge/no-existe", "x", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("upstream 404 convergido cambió status: %d", missing.Code)
	}
	if strings.Contains(missing.Body.String(), "detail") ||
		strings.Contains(missing.Body.String(), "json") {
		t.Fatalf("body del framework pasó intacto: %q", missing.Body.String())
	}
	if missing.Header().Get("X-Request-Id") != "" {
		t.Fatal("header de la app sobrevivió a la convergencia")
	}
	if ct := missing.Header().Get("Content-Type"); ct != "text/html" {
		t.Fatalf("Content-Type convergido = %q", ct)
	}
	if sv := missing.Header().Get("Server"); sv != "nginx" {
		t.Fatalf("Server convergido = %q", sv)
	}
	// LA promesa del demo: deny honeypot y path-inexistente son
	// byte-idénticos — no hay oráculo que los distinga.
	denied := reqIP(e, "10.9.3.2", "GET", "http://edge/.env", "x", nil)
	if missing.Code != denied.Code || missing.Body.String() != denied.Body.String() {
		t.Fatalf("no convergen: missing=%d/%q denied=%d/%q",
			missing.Code, missing.Body.String(), denied.Code, denied.Body.String())
	}
	// y la ruta real sigue pasando intacta — la convergencia no se traga
	// respuestas legítimas.
	ok := reqIP(e, "10.9.3.3", "GET", "http://edge/", "x", nil)
	if ok.Code != 200 || ok.Body.String() != "ok" {
		t.Fatalf("tráfico legítimo afectado: %d/%q", ok.Code, ok.Body.String())
	}
}

// TestGhostUpstream404PassThrough: opt-out para APIs cuyo contrato usa
// JSON 404 — ghost_pass_upstream_404: true deja pasar el 404 del
// backend tal cual.
func TestGhostUpstream404PassThrough(t *testing.T) {
	cfg := ghostCfg("nginx")
	cfg.GhostPassUpstream404 = true
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"detail":"Not Found"}`))
	}, cfg, nil)

	w := reqIP(e, "10.9.4.1", "GET", "http://edge/no-existe", "x", nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"detail"`) {
		t.Fatalf("opt-out no preservó el body del contrato: %q", w.Body.String())
	}
}

// TestGhostOffLegacy: ghost apagado conserva el deny JSON histórico.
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

// TestGhostWelcomeDecoy: perfil welcome sirve la página default de
// nginx con 200 — el investigador cree que el server está "sin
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
// dark cae a la 404 nginx — nunca devuelve JSON ni error raro.
func TestGhostDarkRecorderFallback(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("dark"), nil)
	w := reqIP(e, "10.9.4.1", "GET", "http://edge/.env", "x", nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("dark fallback = %d", w.Code)
	}
}

// TestGhostDarkCierra: con TCP real el socket se cierra sin respuesta
// — puerto muerto.
func TestGhostDarkCierra(t *testing.T) {
	e := mkEdge(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}, ghostCfg("dark"), nil)
	srv := httptest.NewServer(e)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/", nil)
	_, err := srv.Client().Do(req)
	if err == nil {
		t.Fatal("dark debió cerrar la conexión sin responder")
	}
	if !strings.Contains(err.Error(), "EOF") &&
		!strings.Contains(err.Error(), "reset") &&
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("error inesperado: %v", err)
	}
}

// TestGhostUpstreamError502: origin caído en ghost = página nginx 502
// (igual que un nginx real con upstream muerto), no el JSON denied.
func TestGhostUpstreamError502(t *testing.T) {
	// backend que se cierra antes de servir: toda request → ErrorHandler.
	bs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	bu, _ := url.Parse(bs.URL)
	bs.Close()
	e, err := New(Config{
		Backend: bu,
		Limiter: ratelimit.New(6000, 200, 400),
		Sentinel: sentinel.New(sentinel.Thresholds{
			TarpitScore: 1e6, BanScore: 1e6, BanSeconds: 3600,
			GlobalRPS: 400, Decay: 0.92,
		}, nil),
		WAF:          mustWAF(t),
		Feeds:        feed.New(0, nil),
		Secret:       "s",
		MaxBodyKB:    64,
		AllowedMeth:  []string{"GET", "POST", "HEAD"},
		Ghost:        true,
		GhostProfile: "nginx",
	})
	if err != nil {
		t.Fatal(err)
	}
	w := reqIP(e, "10.9.5.1", "GET", "http://edge/", "x", nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("upstream caído ghost = %d, esperaba 502", w.Code)
	}
	if !strings.Contains(w.Body.String(), "502 Bad Gateway") {
		t.Fatalf("body 502: %q", w.Body.String())
	}
}

// TestGhostRateSinRetryAfter: un rate-limit deny no puede llevar
// Retry-After en ghost — delataría el throttle sobre un "404".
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

package proxy

// v1.8 — private surface: rutas admin/panel solo alcanzables desde
// private_cidrs (WireGuard). Público → deny uniforme (invisible).

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
)

func okBackend(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("ok"))
}

// hit privado desde IP pública → deny 404 (ghost) + score.
func TestPrivatePublicDenied(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		Ghost:        true,
		PrivatePaths: []string{"/admin", "/ops-internal"},
		PrivateCIDRs: []string{"172.31.0.0/16", "127.0.0.0/8"},
	}, nil)
	for i, p := range []string{"/admin", "/admin/", "/admin/settings", "/ops-internal/panel"} {
		w := reqIP(e, fmt.Sprintf("203.0.113.%d", i+1), "GET", "http://edge"+p, "x", nil)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s público debió 404 (invisible): %d", p, w.Code)
		}
	}
}

// frontera de segmento: /administrator NO es ruta privada → upstream.
func TestPrivateSegmentBoundary(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		PrivatePaths: []string{"/admin"},
		PrivateCIDRs: []string{"172.31.0.0/16"},
	}, nil)
	w := reqIP(e, "203.0.113.9", "GET", "http://edge/administrator", "x", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("/administrator no es /admin → upstream 200: %d", w.Code)
	}
}

// hit privado desde WG → pasa al upstream.
func TestPrivateWGAllowed(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		PrivatePaths: []string{"/admin"},
		PrivateCIDRs: []string{"172.31.0.0/16"},
	}, nil)
	w := reqIP(e, "172.31.0.2", "GET", "http://edge/admin", "x", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("/admin desde WG debió llegar al upstream: %d", w.Code)
	}
}

// loopback cuenta como privado si está en private_cidrs.
func TestPrivateLoopback(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		PrivatePaths: []string{"/admin"},
		PrivateCIDRs: []string{"127.0.0.0/8"},
	}, nil)
	w := reqIP(e, "127.0.0.1", "GET", "http://edge/admin", "x", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("/admin desde loopback debió pasar: %d", w.Code)
	}
}

// private_paths con private_cidrs vacío = nadie pasa (fail-closed).
func TestPrivateEmptyCIDRsBlocksAll(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		PrivatePaths: []string{"/admin"},
	}, nil)
	for _, ip := range []string{"203.0.113.9", "172.31.0.2", "127.0.0.1"} {
		w := reqIP(e, ip, "GET", "http://edge/admin", "x", nil)
		if w.Code != http.StatusNotFound && w.Code != http.StatusForbidden {
			t.Fatalf("/admin desde %s con cidrs vacío debió deny: %d", ip, w.Code)
		}
	}
}

// sin private_paths la feature está off: nada gatea.
func TestPrivateOffWhenNoPaths(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		PrivateCIDRs: []string{"172.31.0.0/16"},
	}, nil)
	if got := e.privateHit("/admin"); got != "" {
		t.Fatalf("sin private_paths privateHit debió \"\": %q", got)
	}
	w := reqIP(e, "203.0.113.9", "GET", "http://edge/admin", "x", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("feature off → /admin público al upstream: %d", w.Code)
	}
}

// la IP se lee de X-Real-IP (nginx post-realip), como el resto del pipeline.
func TestPrivateUsesXRealIP(t *testing.T) {
	e := mkEdge(t, okBackend, &Config{
		PrivatePaths: []string{"/admin"},
		PrivateCIDRs: []string{"172.31.0.0/16"},
	}, nil)
	w := reqIP(e, "127.0.0.1", "GET", "http://edge/admin", "x",
		map[string]string{"X-Real-IP": "172.31.0.2"})
	if w.Code != http.StatusOK {
		t.Fatalf("X-Real-IP WG debió permitir /admin: %d", w.Code)
	}
}

// CIDR inválido en config no rompe el arranque (se ignora).
func TestPrivateBadCIDRIgnored(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	e, err := New(Config{
		Backend:      u,
		Secret:       "s",
		AllowedMeth:  []string{"GET"},
		PrivatePaths: []string{"/admin"},
		PrivateCIDRs: []string{"esto-no-es-cidr", "172.31.0.0/16"},
	})
	if err != nil {
		t.Fatalf("New con CIDR roto: %v", err)
	}
	if len(e.privateNets) != 1 {
		t.Fatalf("CIDR roto debió ignorarse, quedan %d", len(e.privateNets))
	}
}

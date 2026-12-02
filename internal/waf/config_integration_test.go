// Integration test: las directivas que genera config.EffectiveWAFDirectives
// (el default de producción, hoy con Include @coraza.conf-recommended)
// tienen que compilar en el engine real y detectar. Sin esto, un cambio
// de versión de coraza/coreruleset que rompa el include chain pasaría
// los tests unitarios (que usan directivas propias) y fallaría solo
// en producción.
package waf_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/proxea/proxea/internal/config"
	"github.com/proxea/proxea/internal/waf"
)

func directivesDeProduccion(t *testing.T, blocking bool) string {
	t.Helper()
	c := &config.Config{WAFCRS: true}
	if blocking {
		c.WAFBlocking = true
	} else {
		c.Thresholds.DetectionOnly = true
	}
	d := c.EffectiveWAFDirectives()
	if strings.TrimSpace(d) == "" {
		t.Fatal("EffectiveWAFDirectives vacío con waf_crs: true")
	}
	return d
}

func TestConfigDefaultCompilaEnEngine(t *testing.T) {
	e, err := waf.New(directivesDeProduccion(t, true), waf.Blocking)
	if err != nil {
		t.Fatalf("directivas de producción no compilan: %v", err)
	}
	if !e.HasCoraza() {
		t.Fatal("engine sin Coraza con directivas de producción")
	}
}

// Los payloads van en el body JSON (URI limpia) para aislar Coraza
// de las firmas rápidas — un SQLi en URI también pega en CheckURI y
// el test no probaría nada del engine.
func TestConfigDefaultDetectaSQLi(t *testing.T) {
	e, err := waf.New(directivesDeProduccion(t, true), waf.Blocking)
	if err != nil {
		t.Fatalf("directivas de producción no compilan: %v", err)
	}
	r := httptest.NewRequest("POST", "http://x/api",
		strings.NewReader(`{"q":"' OR 1=1--"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.23:4444"
	res := e.Inspect(r, nil)
	if !res.CorazaHit {
		t.Fatalf("SQLi en body JSON no disparó Coraza con config de producción; matched=%v", res.Matched)
	}
	if !res.Blocked {
		t.Fatal("SQLi no bloqueado en modo blocking con config de producción")
	}
}

// Regression del vector exacto de GHSA-6gcq-wc29-5xf2: JSON anidado a
// miles de niveles causaba stack overflow irrecuperable en coraza
// pre-fix. Con v3.8.x + el depth limit del recommended la transacción
// interrumpe limpio — si esto paniquea o se cuelga, el test muere con
// el proceso y lo verías en el runner.
func TestConfigDefaultJSONProfundoNoEsDoS(t *testing.T) {
	e, err := waf.New(directivesDeProduccion(t, true), waf.Blocking)
	if err != nil {
		t.Fatalf("directivas de producción no compilan: %v", err)
	}
	depth := 5000
	payload := strings.Repeat(`{"a":`, depth) + "1" + strings.Repeat("}", depth)
	r := httptest.NewRequest("POST", "http://x/api", strings.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.23:4444"
	done := make(chan waf.InspectResult, 1)
	go func() { done <- e.Inspect(r, nil) }()
	select {
	case res := <-done:
		if !res.Blocked {
			t.Logf("nota: JSON profundo no bloqueado (depth parcial) — lo importante es que no hubo DoS")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Inspect colgado con JSON anidado 5000 niveles — DoS vector vivo")
	}
}

func TestConfigDefaultDetectionOnlyNoBloquea(t *testing.T) {
	e, err := waf.New(directivesDeProduccion(t, false), waf.DetectionOnly)
	if err != nil {
		t.Fatalf("directivas de producción no compilan: %v", err)
	}
	r := httptest.NewRequest("POST", "http://x/api",
		strings.NewReader(`{"q":"' OR 1=1--"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.23:4444"
	res := e.Inspect(r, nil)
	if len(res.Matched) == 0 {
		t.Fatal("detection_only no observó el SQLi — CRS no está evaluando")
	}
	if res.Blocked {
		t.Fatal("detection_only bloqueó — el SecRuleEngine final no gana sobre el recommended")
	}
}

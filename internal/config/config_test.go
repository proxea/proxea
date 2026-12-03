package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "edge.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadAppliesDefaults(t *testing.T) {
	p := writeTemp(t, "mode: edge\nbackend: http://127.0.0.1:8080\n")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Thresholds.BanScore != 85 || c.Thresholds.TarpitScore != 65 {
		t.Fatalf("defaults threshold mal: %+v", c.Thresholds)
	}
	if c.Rate.PerMin != 120 || c.NftSet != "proxea_ban" {
		t.Fatalf("defaults rate/nft mal: %+v", c)
	}
}

func TestLoadObserveFlag(t *testing.T) {
	p := writeTemp(t, "mode: edge\nobserve: true\n")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Observe {
		t.Fatal("observe: true no parseó")
	}
}

func TestLoadRejectsBadMode(t *testing.T) {
	p := writeTemp(t, "mode: banana\n")
	if _, err := Load(p); err == nil {
		t.Fatal("modo inválido aceptado")
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	// Un typo como `ghost_mod` (por `ghost_mode`) no puede pasar desapercibido:
	// el edge arrancaría sin ghost mode y el operador creería estar invisible.
	p := writeTemp(t, "mode: edge\nghost_mod: true\n")
	if _, err := Load(p); err == nil {
		t.Fatal("campo desconocido aceptado: el loader debe ser estricto")
	}
}

func TestReloadKeepsPreviousOnError(t *testing.T) {
	good := writeTemp(t, "mode: edge\nlisten: 127.0.0.1:9999\n")
	c, err := Load(good)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(c)

	bad := writeTemp(t, "mode: [broken\n")
	if err := m.Reload(bad); err == nil {
		t.Fatal("reload con YAML roto no falló")
	}
	if m.Get().Listen != "127.0.0.1:9999" {
		t.Fatal("config previa perdida tras reload fallido")
	}
}

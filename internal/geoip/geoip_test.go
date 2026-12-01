package geoip

import "testing"

func TestOpen_EmptyNoop(t *testing.T) {
	r, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Loaded() {
		t.Fatal("resolver sin DB reporta loaded")
	}
	c, a, ok := r.Lookup("8.8.8.8")
	if ok || c != "" || a != "" {
		t.Fatalf("lookup sin DB devolvio datos: %q %q %v", c, a, ok)
	}
}

func TestOpen_BadPath(t *testing.T) {
	if _, err := Open("no-existe.mmdb", ""); err == nil {
		t.Fatal("Open con path inexistente no dio error")
	}
}

func TestLookup_BadIP(t *testing.T) {
	r, _ := Open("", "")
	defer r.Close()
	if _, _, ok := r.Lookup("basura"); ok {
		t.Fatal("lookup de ip invalida ok=true")
	}
}

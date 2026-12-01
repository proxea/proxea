package ratelimit

import (
	"testing"
	"time"
)

func TestBurstExhaustsTokens(t *testing.T) {
	l := New(60, 5, 0)
	for i := 0; i < 5; i++ {
		if !l.Allow("ip1") {
			t.Fatalf("hit %d debería pasar", i)
		}
	}
	if l.Allow("ip1") {
		t.Fatal("sexto hit debió bloquearse")
	}
	// otra clave no se ve afectada
	if !l.Allow("ip2") {
		t.Fatal("ip2 debió pasar")
	}
}

func TestRefillOverTime(t *testing.T) {
	l := New(60, 2, 0) // 1 token/segundo
	base := time.Now()
	l.now = func() time.Time { return base }
	l.Allow("k")
	l.Allow("k")
	if l.Allow("k") {
		t.Fatal("debió bloquear sin refill")
	}
	l.now = func() time.Time { return base.Add(2 * time.Second) }
	if !l.Allow("k") {
		t.Fatal("tras 2s debió recargar un token")
	}
}

func TestRouteLimiter_Enforce(t *testing.T) {
	l := NewRouteLimiter()
	// rate:2/min → los primeros 2 pasan, el 3ro cae
	if !l.Allow("7|1.1.1.1", 2) || !l.Allow("7|1.1.1.1", 2) {
		t.Fatal("primeros 2 debieron pasar")
	}
	if l.Allow("7|1.1.1.1", 2) {
		t.Fatal("tercer request debió denegarse")
	}
	// misma IP, otra regla → bucket independiente
	if !l.Allow("8|1.1.1.1", 2) {
		t.Fatal("otra regla no debió verse afectada")
	}
	// otra IP → bucket independiente
	if !l.Allow("7|2.2.2.2", 2) {
		t.Fatal("otra IP no debió verse afectada")
	}
}

func TestRouteLimiter_Refill(t *testing.T) {
	l := NewRouteLimiter()
	base := time.Now()
	l.now = func() time.Time { return base }
	l.Allow("r|ip", 1)
	if l.Allow("r|ip", 1) {
		t.Fatal("segundo hit debió caer")
	}
	l.now = func() time.Time { return base.Add(61 * time.Second) }
	if !l.Allow("r|ip", 1) {
		t.Fatal("tras 1min debió recargar")
	}
}

func TestRouteLimiter_ExpiryAndCap(t *testing.T) {
	l := NewRouteLimiter()
	base := time.Now()
	l.now = func() time.Time { return base }
	for i := 0; i < 100; i++ {
		l.Allow("r|ip"+string(rune('a'+i)), 5)
	}
	// avanza 11min: todo expira en el próximo barrido
	l.now = func() time.Time { return base.Add(11 * time.Minute) }
	l.calls = 255 // fuerza barrido en la próxima llamada
	l.Allow("r|nuevo", 5)
	if l.Len() != 1 {
		t.Fatalf("expirados no se limpiaron: %d", l.Len())
	}
	// tope duro 10k: lleno y verifico que no crece indefinido
	l2 := NewRouteLimiter()
	l2.now = func() time.Time { return base }
	for i := 0; i < routeMaxEntries+50; i++ {
		l2.Allow("r|"+string(rune(i%256))+"|"+string(rune(i/256))+string(rune(i)), 5)
	}
	if l2.Len() > routeMaxEntries {
		t.Fatalf("superó el tope: %d", l2.Len())
	}
}

func TestRouteLimiter_ZeroRate(t *testing.T) {
	l := NewRouteLimiter()
	if !l.Allow("k", 0) {
		t.Fatal("rate 0 no debe limitar")
	}
}

func TestGlobalDDoSTrigger(t *testing.T) {
	l := New(100000, 100000, 10) // per-key no limita; global umbral 10/s
	for i := 0; i < 10; i++ {
		l.Allow("same" + string(rune('a'+i)))
	}
	if !l.DDoSMode() {
		t.Fatal("ddos_mode debió activarse con 10 hits/1s")
	}
	if l.GlobalRPS() != 10 {
		t.Fatalf("global rps esperado 10, got %d", l.GlobalRPS())
	}
}

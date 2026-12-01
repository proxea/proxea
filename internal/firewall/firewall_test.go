package firewall

import (
	"testing"
	"time"
)

func TestStub_BanUnban(t *testing.T) {
	n := New("inet proxea", "banned4", 3600, true) // dry_run → stub
	until := time.Now().Add(time.Hour).Truncate(time.Second)

	if err := n.Ban("1.2.3.4", until); err != nil {
		t.Fatal(err)
	}
	banned := n.Banned()
	got, ok := banned["1.2.3.4"]
	if !ok {
		t.Fatal("ban no registro la ip")
	}
	if !got.Equal(until) {
		t.Fatalf("until=%v, esperaba %v", got, until)
	}

	if err := n.Unban("1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.Banned()["1.2.3.4"]; ok {
		t.Fatal("unban no quito la ip")
	}
}

func TestStub_InitRulesetNoop(t *testing.T) {
	n := New("inet proxea", "banned4", 0, true)
	if err := n.InitRuleset("input", "8080"); err != nil {
		t.Fatalf("stub InitRuleset fallo: %v", err)
	}
}

func TestBanned_CopyIsolated(t *testing.T) {
	n := New("inet proxea", "banned4", 0, true)
	n.Ban("9.9.9.9", time.Now().Add(time.Hour))
	m := n.Banned()
	delete(m, "9.9.9.9")
	if _, ok := n.Banned()["9.9.9.9"]; !ok {
		t.Fatal("Banned() comparte el mapa interno")
	}
}

// Tests del ban L4 en nftables: el FAILSAFE es lo crítico —
// allowlist dinámica, allow_cidrs, loopback e IP propia del edge
// jamás llegan al exec de nft (v4 va a banned4, v6 a banned6).
package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/proxea/proxea/internal/config"
	"github.com/proxea/proxea/internal/proxy"
	"github.com/proxea/proxea/internal/waf"
)

// TestNftBanFailsafe: IPs protegidas nunca ejecutan nft; una IP
// pública limpia sí, con el comando exacto del spec.
func TestNftBanFailsafe(t *testing.T) {
	calls := make(chan string, 8)
	old := runNFT
	runNFT = func(args ...string) ([]byte, error) {
		calls <- strings.Join(args, " ")
		return nil, nil
	}
	defer func() { runNFT = old }()

	_, dynNet, _ := net.ParseCIDR("10.0.0.0/8")
	allow := &proxy.CIDRs{}
	allow.Set([]*net.IPNet{dynNet})
	_, staticNet, _ := net.ParseCIDR("172.16.0.0/12")
	nb := &nftBans{
		table:     "inet proxea-fw",
		set:       "banned4",
		ttl:       3600,
		allow:     allow,
		allowCIDR: []*net.IPNet{staticNet},
		own:       map[string]bool{"1.2.3.4": true},
	}

	// cada una de estas IPs está protegida por una regla del failsafe
	protected := []string{
		"10.9.9.9",   // allowlist dinámica del control
		"172.16.8.8", // allow_cidrs estático del yaml
		"127.0.0.1",  // loopback
		"127.5.0.9",  // loopback (todo 127/8)
		"1.2.3.4",    // IP propia del edge
		"::1",        // loopback v6 (protegida como 127/8 en v4)
		"0.0.0.0",    // unspecified
		"no-es-ip",   // input corrupto
	}
	for _, ip := range protected {
		nb.ban(ip)
	}
	select {
	case c := <-calls:
		t.Fatalf("nft se ejecutó para una IP protegida: %s", c)
	case <-time.After(150 * time.Millisecond):
		// ok: ningún exec salió
	}

	// IP pública limpia → sí ejecuta, con el comando exacto
	nb.ban("8.8.4.4")
	select {
	case c := <-calls:
		want := "add element inet proxea-fw banned4 { 8.8.4.4 timeout 3600s }"
		if c != want {
			t.Fatalf("comando nft mal:\n got %q\nwant %q", c, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nft no se ejecutó para IP pública limpia")
	}
}

// TestNftBansNil: nb nil (feature off) es no-op seguro.
func TestNftBansNil(t *testing.T) {
	var nb *nftBans
	nb.ban("8.8.8.8") // no panic, no exec
}

// TestNftBanObserveNeverExecs: en observe mode un ban puede existir como
// estado/telemetría, pero JAMÁS sale un exec de nft — ni siquiera para
// una IP pública limpia que en enforce instalaría el elemento.
func TestNftBanObserveNeverExecs(t *testing.T) {
	calls := make(chan string, 1)
	old := runNFT
	runNFT = func(args ...string) ([]byte, error) {
		calls <- strings.Join(args, " ")
		return nil, nil
	}
	defer func() { runNFT = old }()

	cfg := &config.Config{Observe: true}
	cfg.Defaults()
	cfg.Thresholds.BanSeconds = 600
	nb := newNftBans(cfg, &proxy.CIDRs{})
	nb.ban("8.8.4.4")
	select {
	case c := <-calls:
		t.Fatalf("observe mode ejecutó nft: %s", c)
	case <-time.After(150 * time.Millisecond):
		// ok: would-be ban quedó solo como estado/telemetría
	}
}

// TestNftBanIPv6: una v6 pública limpia banea contra banned6 con el
// mismo mecanismo y failsafe que v4 (mismas protecciones; si el set
// no existe en el server el exec falla y solo loggea — cubierto por
// TestNftBanErrorLogged). v4-mapped va a banned4 en forma canónica.
func TestNftBanIPv6(t *testing.T) {
	calls := make(chan string, 8)
	old := runNFT
	runNFT = func(args ...string) ([]byte, error) {
		calls <- strings.Join(args, " ")
		return nil, nil
	}
	defer func() { runNFT = old }()

	nb := &nftBans{
		table: "inet proxea-fw", set: "banned4", set6: "banned6",
		ttl: 3600, allow: &proxy.CIDRs{}, own: map[string]bool{},
	}
	// v6 limpia → set banned6 con la /64 contenedora, no la address individual
	nb.ban("2001:db8::5")
	select {
	case c := <-calls:
		want := "add element inet proxea-fw banned6 { 2001:db8::/64 timeout 3600s }"
		if c != want {
			t.Fatalf("comando nft v6 mal:\n got %q\nwant %q", c, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nft no se ejecutó para IPv6 limpia")
	}

	// la clave ya normalizada que manda el sentinel produce el mismo elemento
	nb.ban("2001:db8::/64")
	select {
	case c := <-calls:
		want := "add element inet proxea-fw banned6 { 2001:db8::/64 timeout 3600s }"
		if c != want {
			t.Fatalf("clave /64 no produjo el elemento esperado:\n got %q\nwant %q", c, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nft no se ejecutó para clave /64")
	}

	// v6 protegidas: allowlist dinámica v6, IP propia dentro de la /64
	// objetivo (aunque el trigger sea otra address) y loopback ::1.
	_, dyn6, _ := net.ParseCIDR("2001:db8::/32")
	nb.allow.Set([]*net.IPNet{dyn6})
	nb.own["fd00::9"] = true
	for _, ip := range []string{"2001:db8::6", "fd00::10", "::1"} {
		nb.ban(ip)
	}
	select {
	case c := <-calls:
		t.Fatalf("nft corrió para v6 protegida: %s", c)
	case <-time.After(150 * time.Millisecond):
	}

	// v4-mapped (::ffff:8.8.4.4) → banned4 con forma canónica v4
	nb2 := &nftBans{
		table: "inet proxea-fw", set: "banned4", set6: "banned6",
		ttl: 10, allow: &proxy.CIDRs{}, own: map[string]bool{},
	}
	nb2.ban("::ffff:8.8.4.4")
	select {
	case c := <-calls:
		want := "add element inet proxea-fw banned4 { 8.8.4.4 timeout 10s }"
		if c != want {
			t.Fatalf("v4-mapped debió ir a banned4:\n got %q\nwant %q", c, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nft no corrió para v4-mapped")
	}
}

// TestNftBanIPv6AllowlistOverlap: como el elemento nft es un rango,
// cualquier allowlist que TOCA ese rango lo veta — exacta /64, contenedora
// o incluso una /128 interna (banear el rango también cortaría esa IP).
// Una /64 vecina no solapa y el ban sí sale.
func TestNftBanIPv6AllowlistOverlap(t *testing.T) {
	calls := make(chan string, 8)
	old := runNFT
	runNFT = func(args ...string) ([]byte, error) {
		calls <- strings.Join(args, " ")
		return nil, nil
	}
	defer func() { runNFT = old }()

	nb := &nftBans{
		table: "inet proxea-fw", set: "banned4", set6: "banned6",
		ttl: 3600, allow: &proxy.CIDRs{}, own: map[string]bool{},
	}
	target := "2001:db8:aaaa:bbbb::9"
	protected := []string{
		"2001:db8:aaaa:bbbb::/64",   // exactamente el rango objetivo
		"2001:db8:aaaa::/48",        // contenedora
		"2001:db8:aaaa:bbbb::5/128", // una sola IP dentro del rango
	}
	for _, cidr := range protected {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		nb.allow.Set([]*net.IPNet{n})
		nb.ban(target)
	}
	// allow_cidrs estático comparte el mismo failsafe de solape
	nb.allow.Set(nil)
	_, staticNet, _ := net.ParseCIDR("2001:db8:aaaa:bbbb::5/128")
	nb.allowCIDR = []*net.IPNet{staticNet}
	nb.ban(target)

	select {
	case c := <-calls:
		t.Fatalf("nft corrió con allowlist solapando el /64: %s", c)
	case <-time.After(150 * time.Millisecond):
	}

	// vecina no solapante: no protege, el elemento /64 sí se instala
	nb.allowCIDR = nil
	_, adjacent, _ := net.ParseCIDR("2001:db8:aaaa:bbbc::/64")
	nb.allow.Set([]*net.IPNet{adjacent})
	nb.ban(target)
	select {
	case c := <-calls:
		want := "add element inet proxea-fw banned6 { 2001:db8:aaaa:bbbb::/64 timeout 3600s }"
		if c != want {
			t.Fatalf("comando con allowlist vecina mal:\n got %q\nwant %q", c, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("allowlist vecina bloqueó un /64 no solapado")
	}
}

// TestNftBanErrorLogged: un exec que falla solo loggea — ban() jamás
// devuelve error ni propaga nada.
func TestNftBanErrorLogged(t *testing.T) {
	calls := make(chan string, 1)
	old := runNFT
	runNFT = func(args ...string) ([]byte, error) {
		calls <- strings.Join(args, " ")
		return []byte("set does not exist"), errFakeNft
	}
	defer func() { runNFT = old }()

	nb := &nftBans{table: "inet proxea-fw", set: "banned4", ttl: 10,
		allow: &proxy.CIDRs{}, own: map[string]bool{}}
	nb.ban("9.9.9.9")
	select {
	case <-calls:
	case <-time.After(2 * time.Second):
		t.Fatal("exec no corrió para IP limpia")
	}
}

type fakeNftErr struct{}

func (fakeNftErr) Error() string { return "nft falló (fake)" }

var errFakeNft = fakeNftErr{}

// TestNewNftBans: el constructor puebla allow_cidrs y tabla/set desde
// la config resuelta (defaults aplicados).
func TestNewNftBans(t *testing.T) {
	cfg := &config.Config{}
	cfg.Defaults()
	cfg.AllowCIDRs = []string{"192.168.0.0/16", "cidr-roto"}
	cfg.Thresholds.BanSeconds = 600
	nb := newNftBans(cfg, &proxy.CIDRs{})
	if nb.table != "inet proxea-fw" || nb.set != "banned4" ||
		nb.set6 != "banned6" || nb.ttl != 600 {
		t.Fatalf("nftBans mal armado: %+v", nb)
	}
	if len(nb.allowCIDR) != 1 {
		t.Fatalf("allow_cidrs mal parseados: %d", len(nb.allowCIDR))
	}
	// una IP dentro de allow_cidrs estático → unsafe
	if nb.safe("192.168.1.1") {
		t.Fatal("allow_cidrs no protegió en safe()")
	}
	if !nb.safe("8.8.8.8") {
		t.Fatal("IP limpia marcada unsafe")
	}
}

// TestCombineWAFDirectives: yaml primero + control después; engine se
// apéndice solo si el set combinado no lo trae.
func TestCombineWAFDirectives(t *testing.T) {
	// yaml + control concatenados en orden
	got := combineWAFDirectives(
		"SecRuleEngine On\nSecRule REQUEST_URI \"@contains /a\" \"id:1,deny\"",
		"SecRule REQUEST_URI \"@contains /b\" \"id:2,deny\"", waf.Blocking)
	if !strings.Contains(got, "/a") || !strings.Contains(got, "/b") {
		t.Fatalf("no concatenó yaml+control: %q", got)
	}
	if strings.Index(got, "/a") > strings.Index(got, "/b") {
		t.Fatal("el control no va después del yaml")
	}
	// sin SecRuleEngine en el combinado → se apéndice el del modo
	got = combineWAFDirectives("", "SecRule REQUEST_URI \"@contains /x\" \"id:1,deny\"",
		waf.DetectionOnly)
	if !strings.HasSuffix(got, "SecRuleEngine DetectionOnly") {
		t.Fatalf("engine detection no apéndice: %q", got)
	}
	got = combineWAFDirectives("", "SecRule REQUEST_URI \"@contains /x\" \"id:1,deny\"",
		waf.Blocking)
	if !strings.HasSuffix(got, "SecRuleEngine On") {
		t.Fatalf("engine blocking no apéndice: %q", got)
	}
	// base vacía + control vacío → "" (Coraza queda off)
	if got := combineWAFDirectives("", "  ", waf.Blocking); got != "" {
		t.Fatalf("combinado vacío debió dar '': %q", got)
	}
}

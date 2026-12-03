// Bans L4 reales en nftables (v1.4, opt-in con nft_bans: true).
// Cuando el Sentinel banea una entidad, además del deny L7 se mete el
// elemento al set nftables con timeout — v4 individual, v6 como la /64
// contenedora — y el paquete muere en el kernel antes de tocar el edge.
// Es una capa NUEVA separada del fw.Nft legacy (nft_set/nft_dry_run):
// tabla/set propios y failsafe duro.
//
// FAILSAFE DURO: jamás se ejecuta nft para una entidad que toque la
// allowlist dinámica del control, allow_cidrs estático del yaml,
// loopback/unspecified o una IP del propio edge — el chequeo corre
// ANTES de spawnear el exec y en v6 es por solape con la /64 completa.
// La familia decide el set: v4 → nft_ban_set (banned4/ipv4_addr),
// v6 → nft_ban_set6 (banned6/ipv6_addr, con flags timeout+interval).
// Los sets los crea ops en el server: si el set no existe o banned6
// no tiene interval, el exec de nft falla y solo queda log (nunca crash).
// El exec corre async con timeout duro de 2s y sus errores son solo
// log: nft roto o colgado jamás frena el request path ni el onBan
// del sentinel (que corre bajo su mutex).
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/proxea/proxea/internal/config"
	"github.com/proxea/proxea/internal/proxy"
	"github.com/proxea/proxea/internal/sentinel"
)

// runNFT es el exec real de nft, inyectable en tests. Timeout duro 2s:
// un nft colgado nunca frena nada — el proceso muere por contexto.
var runNFT = func(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "nft", args...).CombinedOutput()
}

// nftBans decide y ejecuta bans L4 con el failsafe.
type nftBans struct {
	table     string          // "inet proxea-fw"
	set       string          // "banned4" (ipv4_addr)
	set6      string          // "banned6" (ipv6_addr)
	ttl       int             // segundos (ban_seconds del sentinel)
	allow     *proxy.CIDRs    // allowlist dinámica (control → pull)
	allowCIDR []*net.IPNet    // allow_cidrs estático del yaml
	own       map[string]bool // IPs propias del edge (interfaces locales)
	observe   bool            // true = jamás ejecutar nft (modo observación)
}

// newNftBans construye el ejecutor desde la config vigente.
// Solo se crea si cfg.NftBans es true — el resto del path ni existe.
func newNftBans(cfg *config.Config, allow *proxy.CIDRs) *nftBans {
	var allowCIDR []*net.IPNet
	for _, c := range cfg.AllowCIDRs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			allowCIDR = append(allowCIDR, n)
		}
	}
	return &nftBans{
		table:     cfg.NftBanTable,
		set:       cfg.NftBanSet,
		set6:      cfg.NftBanSet6,
		ttl:       cfg.Thresholds.BanSeconds,
		allow:     allow,
		allowCIDR: allowCIDR,
		own:       localIPs(),
		observe:   cfg.Observe,
	}
}

// localIPs: todas las IPs del propio edge (interfaces del host).
// Banearse a sí mismo en L4 = el edge se autodeniaría upstreams y
// peor: un scanner spoofeando X-Real-IP podría apagar el edge.
func localIPs() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP != nil {
			out[n.IP.String()] = true
		}
	}
	return out
}

// parseBanAddr acepta la forma individual o la clave CIDR del sentinel
// y devuelve la dirección base canonicalizada. v4-mapped cuenta como v4.
func parseBanAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Addr().Unmap().WithZone("")
		if a.Is4() && !p.IsSingleIP() {
			return netip.Addr{}, false // v4 no tiene entidad de scoring por rango
		}
		return a, true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// addr6 lleva v4 a su forma mapped para comparar rangos en un solo
// espacio de direcciones; prefix6 hace lo mismo con CIDRs.
func addr6(a netip.Addr) netip.Addr {
	if a.Is4() {
		return netip.AddrFrom16(a.As16())
	}
	return a.WithZone("")
}

func prefix6(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	if p.Addr().Is4() {
		return netip.PrefixFrom(addr6(p.Addr()), p.Bits()+96).Masked()
	}
	return p.Masked()
}

func banPrefix(a netip.Addr) netip.Prefix {
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	return netip.PrefixFrom(a, 64).Masked()
}

// overlapsNets: true si el target toca cualquier CIDR protegido. Un
// error de conversión cuenta como overlap — ante la duda no se banea.
func overlapsNets(target netip.Prefix, nets []*net.IPNet) bool {
	t6 := prefix6(target)
	for _, n := range nets {
		if n == nil {
			continue
		}
		p, err := netip.ParsePrefix(n.String())
		if err != nil || !p.IsValid() {
			return true
		}
		if t6.Overlaps(prefix6(p)) {
			return true
		}
	}
	return false
}

func overlapsOwn(target netip.Prefix, own map[string]bool) bool {
	t6 := prefix6(target)
	for raw, yes := range own {
		if !yes {
			continue
		}
		if a, ok := parseBanAddr(raw); ok && t6.Contains(addr6(a)) {
			return true
		}
	}
	return false
}

// setFor es el FAILSAFE: devuelve el set destino según la familia de
// la IP (v4 → n.set, v6 → n.set6) + el elemento normalizado, solo si es
// baneable. v4 queda por dirección; v6 entra como la /64 contenedora.
// Cualquier duda → ok=false (nunca banear de más en L4: un L4 mal puesto
// corta el tráfico antes del edge y no hay deny elegante).
func (n *nftBans) setFor(ip string) (set string, target string, ok bool) {
	a, valid := parseBanAddr(sentinel.ScoreKey(ip))
	if !valid || a.IsLoopback() || a.IsUnspecified() {
		return "", "", false
	}
	prefix := banPrefix(a)
	if overlapsOwn(prefix, n.own) {
		return "", "", false // la propia IP del edge jamás
	}
	if n.allow != nil && overlapsNets(prefix, n.allow.List()) {
		return "", "", false // allowlist dinámica del control jamás
	}
	if overlapsNets(prefix, n.allowCIDR) {
		return "", "", false // allow_cidrs estático jamás
	}
	if a.Is4() {
		set, target = n.set, a.String() // v4 (incluye ::ffff:v4 mapeada) → banned4
	} else {
		set, target = n.set6, prefix.String() // v6 real → /64 en banned6
	}
	if set == "" {
		return "", "", false // familia sin set configurado → fuera
	}
	return set, target, true
}

// safe es el FAILSAFE: true solo si la IP puede ir a algún set nft.
func (n *nftBans) safe(ip string) bool {
	_, _, ok := n.setFor(ip)
	return ok
}

// ban añade la IP al set con timeout banTTL — banned4 para v4,
// banned6 para v6 (mismo mecanismo y failsafe; si el set no existe en
// el server, nft falla y solo loggea). El chequeo failsafe es
// síncrono y barato; el exec corre en goroutine — el caller (onBan
// del sentinel) está bajo el mutex del sentinel y no puede esperar.
func (n *nftBans) ban(ip string) {
	if n == nil || n.observe {
		return // observe mode: el ban se registra, jamás se instala en nft
	}
	set, target, ok := n.setFor(ip)
	if !ok {
		return
	}
	ttl := n.ttl
	if ttl < 1 {
		ttl = 1
	}
	table := n.table
	go func() {
		// nft add element inet proxea-fw banned4 { 1.2.3.4 timeout 3600s }
		// nft add element inet proxea-fw banned6 { 2001:db8::/64 timeout 3600s }
		cmd := fmt.Sprintf("add element %s %s { %s timeout %ds }",
			table, set, target, ttl)
		if out, err := runNFT(strings.Fields(cmd)...); err != nil {
			log.Printf("nft ban %s: %v: %s", target, err, out)
		}
	}()
}

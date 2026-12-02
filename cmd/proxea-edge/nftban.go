// Bans L4 reales en nftables (v1.4, opt-in con nft_bans: true).
// Cuando el Sentinel banea una IP, además del deny L7 se mete la IP al
// set nftables con timeout — el paquete muere en el kernel antes de
// tocar el edge. Es una capa NUEVA separada del fw.Nft legacy
// (nft_set/nft_dry_run): tabla/set propios y failsafe duro.
//
// FAILSAFE DURO: jamás se ejecuta nft para una IP que esté en la
// allowlist dinámica del control, en allow_cidrs estático del yaml,
// que sea loopback/unspecified, o que sea una IP del propio edge —
// el chequeo corre ANTES de spawnear el exec. La familia decide el
// set: v4 → nft_ban_set (banned4/ipv4_addr), v6 → nft_ban_set6
// (banned6/ipv6_addr). Los sets los crea ops en el server: si el set
// no existe, el exec de nft falla y solo queda log (nunca crash).
// El exec corre async con timeout duro de 2s y sus errores son solo
// log: nft roto o colgado jamás frena el request path ni el onBan
// del sentinel (que corre bajo su mutex).
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/proxea/proxea/internal/config"
	"github.com/proxea/proxea/internal/proxy"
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

func inNets(p net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n != nil && n.Contains(p) {
			return true
		}
	}
	return false
}

// setFor es el FAILSAFE: devuelve el set destino según la familia de
// la IP (v4 → n.set, v6 → n.set6) + la IP normalizada, solo si es
// baneable. Cualquier duda → ok=false (nunca banear de más en L4: un
// L4 mal puesto corta el tráfico antes del edge y no hay deny
// elegante). Mismas protecciones para ambas familias.
func (n *nftBans) setFor(ip string) (set string, pip net.IP, ok bool) {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil || p.IsLoopback() || p.IsUnspecified() {
		return "", nil, false
	}
	if n.own[p.String()] {
		return "", nil, false // la propia IP del edge jamás
	}
	if n.allow != nil && inNets(p, n.allow.List()) {
		return "", nil, false // allowlist dinámica del control jamás
	}
	if inNets(p, n.allowCIDR) {
		return "", nil, false // allow_cidrs estático jamás
	}
	if p.To4() != nil {
		set = n.set // v4 (incluye ::ffff:v4 mapeada) → banned4
	} else {
		set = n.set6 // v6 real → banned6
	}
	if set == "" {
		return "", nil, false // familia sin set configurado → fuera
	}
	return set, p, true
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
	if n == nil {
		return
	}
	set, pip, ok := n.setFor(ip)
	if !ok {
		return
	}
	ttl := n.ttl
	if ttl < 1 {
		ttl = 1
	}
	table := n.table
	norm := pip.String() // forma canónica: ::ffff:8.8.4.4 → 8.8.4.4 (banned4)
	go func() {
		// nft add element inet proxea-fw banned4 { 1.2.3.4 timeout 3600s }
		// nft add element inet proxea-fw banned6 { 2001:db8::1 timeout 3600s }
		cmd := fmt.Sprintf("add element %s %s { %s timeout %ds }",
			table, set, norm, ttl)
		if out, err := runNFT(strings.Fields(cmd)...); err != nil {
			log.Printf("nft ban %s: %v: %s", norm, err, out)
		}
	}()
}

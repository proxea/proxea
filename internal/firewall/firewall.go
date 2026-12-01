// Package firewall sincroniza bans del Sentinel a nftables (L4).
// En hosts sin nftables (dev/Windows) opera como stub que solo loggea.
package firewall

import (
	"fmt"
	"log"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Nft es el syncer a nftables. Si Binary no existe → stub.
type Nft struct {
	Table   string // "inet proxea"
	Set     string // "banned4"
	Timeout int    // segundos de ban en el set (0 = manual)
	mu      sync.Mutex
	stub    bool
	dryRun  bool
	banned  map[string]time.Time
}

func New(table, set string, timeoutSec int, dryRun bool) *Nft {
	n := &Nft{Table: table, Set: set, Timeout: timeoutSec, dryRun: dryRun, banned: map[string]time.Time{}}
	if _, err := exec.LookPath("nft"); err != nil || dryRun {
		n.stub = true
		log.Printf("firewall: modo stub (nft no disponible o dry_run)")
	}
	return n
}

// Ban añade la IP al set nftables con timeout. Stub → solo registra.
func (n *Nft) Ban(ip string, until time.Time) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.banned[ip] = until
	if n.stub {
		log.Printf("firewall[stub]: ban %s hasta %s", ip, until.Format(time.RFC3339))
		return nil
	}
	ttl := int(time.Until(until).Seconds())
	if ttl < 1 {
		ttl = 1
	}
	// add element inet proxea banned4 { 1.2.3.4 timeout 1h }
	cmd := fmt.Sprintf("add element %s %s { %s timeout %ds }", n.Table, n.Set, ip, ttl)
	out, err := exec.Command("nft", strings.Fields(cmd)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft ban %s: %v: %s", ip, err, out)
	}
	return nil
}

// Unban quita la IP del set. Stub → solo registra.
func (n *Nft) Unban(ip string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.banned, ip)
	if n.stub {
		log.Printf("firewall[stub]: unban %s", ip)
		return nil
	}
	cmd := fmt.Sprintf("delete element %s %s { %s }", n.Table, n.Set, ip)
	out, err := exec.Command("nft", strings.Fields(cmd)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft unban %s: %v: %s", ip, err, out)
	}
	return nil
}

// Banned lista IPs actualmente en el set (memoria local; nft es la verdad).
func (n *Nft) Banned() map[string]time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make(map[string]time.Time, len(n.banned))
	for k, v := range n.banned {
		out[k] = v
	}
	return out
}

// InitRuleset crea tabla+set+chain básicos si no existen (idempotente).
func (n *Nft) InitRuleset(chainHook, backendPort string) error {
	if n.stub {
		return nil
	}
	script := fmt.Sprintf(`
table %s {
  set %s {
    type ipv4_addr
    flags timeout
  }
  chain input {
    type filter hook input priority -300; policy accept;
    ip saddr @%s drop
  }
}
`, n.Table, n.Set, n.Set)
	c := exec.Command("nft", "-f", "-")
	c.Stdin = strings.NewReader(script)
	if o, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("init ruleset: %v: %s", err, o)
	}
	_ = chainHook
	_ = backendPort
	return nil
}

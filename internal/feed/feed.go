// Package feed descarga y mantiene blocklists de IPs/redes
// (firehol-style, una IP/CIDR por línea) con refresco periódico.
package feed

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type cidrSet struct {
	nets []*net.IPNet
	ips  map[string]struct{}
}

func (c *cidrSet) contains(ipStr string) bool {
	if _, ok := c.ips[ipStr]; ok {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range c.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Feeds gestiona N listas remotas.
type Feeds struct {
	mu      sync.RWMutex
	sets    map[string]*cidrSet // nombre → set
	urls    map[string]string
	client  *http.Client
	maxLine int
}

func New(refreshEvery time.Duration, urls map[string]string) *Feeds {
	f := &Feeds{
		sets:   make(map[string]*cidrSet),
		urls:   urls,
		client: &http.Client{Timeout: 30 * time.Second},
	}
	for name := range urls {
		f.sets[name] = &cidrSet{ips: map[string]struct{}{}}
	}
	if refreshEvery > 0 {
		go f.loop(refreshEvery)
	}
	return f
}

func (f *Feeds) loop(every time.Duration) {
	f.RefreshAll()
	t := time.NewTicker(every)
	for range t.C {
		f.RefreshAll()
	}
}

// RefreshAll re-descarga todas las fuentes. Error en una no tumba las demás.
func (f *Feeds) RefreshAll() {
	for name, url := range f.urls {
		if err := f.refresh(name, url); err != nil {
			log.Printf("feed %s: %v", name, err)
		}
	}
}

func (f *Feeds) refresh(name, url string) error {
	resp, err := f.client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	ns := &cidrSet{ips: map[string]struct{}{}}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// quitar comentario inline
		if i := strings.IndexAny(line, " #;"); i > 0 {
			line = line[:i]
		}
		if strings.Contains(line, "/") {
			if _, n, err := net.ParseCIDR(line); err == nil {
				ns.nets = append(ns.nets, n)
			}
		} else if net.ParseIP(line) != nil {
			ns.ips[line] = struct{}{}
		}
	}
	f.mu.Lock()
	f.sets[name] = ns
	f.mu.Unlock()
	log.Printf("feed %s: %d cidrs, %d ips", name, len(ns.nets), len(ns.ips))
	return nil
}

// Stats devuelve entradas cargadas por feed (métrica proxea_feed_entries).
func (f *Feeds) Stats() map[string]int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make(map[string]int, len(f.sets))
	for name, s := range f.sets {
		out[name] = len(s.nets) + len(s.ips)
	}
	return out
}

// Listed devuelve el nombre del feed que contiene la IP, o "".
func (f *Feeds) Listed(ip string) string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for name, s := range f.sets {
		if s.contains(ip) {
			return name
		}
	}
	return ""
}

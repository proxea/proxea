// Package iptoasn resuelve IP → ASN/país sin MaxMind, usando el TSV
// combinado de iptoasn.com (ip2asn-combined.tsv.gz):
//
//	range_start \t range_end \t AS_number \t country_code \t description
//
// Se descarga como un feed más, se cachea en disco y se consulta con
// búsqueda binaria sobre rangos ordenados. Sin datos → lookup vacío
// (fail-open: el edge opera igual que sin geo).
package iptoasn

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type entry struct {
	start   netip.Addr
	end     netip.Addr
	asn     uint32
	country string
	org     string
}

// DB es la tabla en memoria, ordenada por range_start.
// Los refrescos reemplazan la tabla entera (swap bajo RWMutex).
type DB struct {
	mu      sync.RWMutex
	entries []entry
	url     string
	cache   string
	client  *http.Client
}

// New crea la DB: carga cachePath si existe (boot rápido offline) y,
// si url no está vacía, lanza el refresco periódico en background.
// refreshEvery <= 0 → 24h.
func New(url, cachePath string, refreshEvery time.Duration) *DB {
	d := &DB{
		url:    url,
		cache:  cachePath,
		client: &http.Client{Timeout: 90 * time.Second},
	}
	if cachePath != "" {
		if f, err := os.Open(cachePath); err == nil {
			n, err := d.Load(f)
			f.Close()
			if err != nil {
				log.Printf("iptoasn cache %s: %v", cachePath, err)
			} else {
				log.Printf("iptoasn cache: %d rangos", n)
			}
		}
	}
	if url != "" {
		if refreshEvery <= 0 {
			refreshEvery = 24 * time.Hour
		}
		go d.loop(refreshEvery)
	}
	return d
}

func (d *DB) loop(every time.Duration) {
	if err := d.Refresh(); err != nil {
		log.Printf("iptoasn refresh: %v", err)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		if err := d.Refresh(); err != nil {
			log.Printf("iptoasn refresh: %v", err)
		}
	}
}

// Refresh descarga el TSV, lo parsea y hace swap atómico de la tabla.
// Persiste el body crudo en cache para el próximo boot.
func (d *DB) Refresh() error {
	resp, err := d.client.Get(d.url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
	}
	n, err := d.Load(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if d.cache != "" {
		if err := os.WriteFile(d.cache, raw, 0o600); err != nil {
			log.Printf("iptoasn cache write: %v", err)
		}
	}
	log.Printf("iptoasn: %d rangos cargados", n)
	return nil
}

// Load parsea (gzip o plano, detectado por magic) y reemplaza la
// tabla. Público para tests y carga offline manual.
func (d *DB) Load(r io.Reader) (int, error) {
	entries, err := parse(maybeGzip(r))
	if err != nil {
		return 0, err
	}
	d.mu.Lock()
	d.entries = entries
	d.mu.Unlock()
	return len(entries), nil
}

// maybeGzip detecta el magic 1f 8b y envuelve en gzip.Reader.
func maybeGzip(r io.Reader) io.Reader {
	br := bufio.NewReader(r)
	head, err := br.Peek(2)
	if err == nil && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err == nil {
			return gz
		}
	}
	return br
}

// parse lee el TSV y devuelve rangos ordenados por start.
// AS 0 (no enrutado) se descarta: lookup debe fallar abierto ahí.
// org/country se internan — repiten mucho entre rangos vecinos.
func parse(r io.Reader) ([]entry, error) {
	intern := map[string]string{}
	str := func(s string) string {
		if v, ok := intern[s]; ok {
			return v
		}
		intern[s] = s
		return s
	}
	var out []entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 5 {
			continue
		}
		start, err1 := netip.ParseAddr(strings.TrimSpace(f[0]))
		end, err2 := netip.ParseAddr(strings.TrimSpace(f[1]))
		asn, err3 := strconv.ParseUint(strings.TrimSpace(f[2]), 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || asn == 0 {
			continue
		}
		out = append(out, entry{
			start:   start,
			end:     end,
			asn:     uint32(asn),
			country: str(strings.TrimSpace(f[3])),
			org:     str(strings.TrimSpace(f[4])),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// el archivo ya viene ordenado, pero el sort garantiza el invariante
	// de la búsqueda binaria aunque la fuente cambie.
	sort.Slice(out, func(i, j int) bool {
		return out[i].start.Compare(out[j].start) < 0
	})
	return out, nil
}

// Lookup devuelve ("AS13335 CLOUDFLARENET", "US", true) o vacío.
// Ranges no se solapan y están ordenados → binary search sobre end.
func (d *DB) Lookup(ipStr string) (asnOrg, country string, ok bool) {
	if d == nil {
		return "", "", false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", "", false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	i := sort.Search(len(d.entries), func(i int) bool {
		return d.entries[i].end.Compare(ip) >= 0
	})
	if i < len(d.entries) && d.entries[i].start.Compare(ip) <= 0 {
		e := d.entries[i]
		return fmt.Sprintf("AS%d %s", e.asn, e.org), e.country, true
	}
	return "", "", false
}

// Len: rangos cargados (tests, status).
func (d *DB) Len() int {
	if d == nil {
		return 0
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.entries)
}

// Métricas del edge en formato Prometheus para /_proxea/metrics.
// Todo contador vive aquí; los gauges (reglas, feeds, bans) se leen
// al servir el endpoint — nada de I/O en el request path.
package proxy

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// LatBucketsMS: buckets del histogram proxea_request_latency_ms.
var LatBucketsMS = []float64{1, 5, 10, 50, 100, 500, 1000, 5000}

// reqKey agrupa el contador por decisión + vhost que sirvió.
// vhost="" = request que no pasó por un vhost (ruta prefix o default).
type reqKey struct {
	decision string
	vhost    string
}

// MeterRow es un delta de tráfico por vhost entre dos heartbeats:
// requests + bytes in (cuerpo del cliente) + bytes out (respuesta al
// cliente, incluyendo hits de cache). El control los acumula para
// cuotas SaaS por tenant/dominio.
type MeterRow struct {
	Domain   string `json:"domain"`
	Requests int64  `json:"requests"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

// meterAgg contadores acumulados por vhost.
type meterAgg struct {
	reqs, in, out int64
}

// Metrics acumula contadores por (decisión, vhost), contadores por
// detector, histograma de latencia, ventana deslizante de 1min para
// rps_1m (heartbeat), metering por vhost y contadores de cache.
type Metrics struct {
	start time.Time

	mu       sync.Mutex
	req      map[reqKey]int64 // (decision,vhost) → total
	detect   map[string]int64 // kind → total (enum404, credstuff, …)
	buckets  []int64          // len(LatBucketsMS)+1 → el último es +Inf
	sum      float64
	count    int64
	hits     []time.Time          // timestamps últimos 60s para rps_1m
	meter    map[string]*meterAgg // vhost → acumulado desde el boot
	meterDel map[string]*meterAgg // vhost → delta desde el último drain
	cache    map[string]int64     // result (hit|miss|store) → total
}

func NewMetrics() *Metrics {
	return &Metrics{
		start:    time.Now(),
		req:      map[reqKey]int64{},
		detect:   map[string]int64{},
		buckets:  make([]int64, len(LatBucketsMS)+1),
		meter:    map[string]*meterAgg{},
		meterDel: map[string]*meterAgg{},
		cache:    map[string]int64{},
	}
}

// Observe registra un request: decisión + vhost ("" si no aplica) +
// latencia en ms.
func (m *Metrics) Observe(decision, vhost string, ms float64) {
	if decision == "" {
		decision = "unknown"
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.req[reqKey{decision, vhost}]++
	m.sum += ms
	m.count++
	for i, b := range LatBucketsMS {
		if ms <= b {
			m.buckets[i]++
		}
	}
	m.buckets[len(LatBucketsMS)]++ // +Inf siempre
	m.hits = append(m.hits, now)
	// poda de la ventana de 1min en el mismo lock
	cutoff := now.Add(-time.Minute)
	i := 0
	for i < len(m.hits) && m.hits[i].Before(cutoff) {
		i++
	}
	m.hits = m.hits[i:]
}

// Detect incrementa el contador del detector que disparó el evento:
// enum404, credstuff, botshape, canary, patchblock o l4ban. Sale como
// proxea_detect_events_total{kind=…}. O(1) bajo el mismo mutex de
// Observe — barato en request path.
func (m *Metrics) Detect(kind string) {
	m.mu.Lock()
	m.detect[kind]++
	m.mu.Unlock()
}

// Meter acumula tráfico por vhost: un request con `in` bytes de
// cuerpo recibido y `out` bytes de respuesta servidos (cuenta todo lo
// escrito al cliente, incluyendo denies y hits de cache). vhost="" se
// agrupa como "" — el control lo interpreta como tráfico sin dominio.
// Cardinalidad acotada: las keys son dominios de la tabla vhosts.
func (m *Metrics) Meter(vhost string, in, out int64) {
	m.mu.Lock()
	a := m.meter[vhost]
	if a == nil {
		a = &meterAgg{}
		m.meter[vhost] = a
	}
	a.reqs++
	a.in += in
	a.out += out
	d := m.meterDel[vhost]
	if d == nil {
		d = &meterAgg{}
		m.meterDel[vhost] = d
	}
	d.reqs++
	d.in += in
	d.out += out
	m.mu.Unlock()
}

// MeterDeltas drena los deltas desde el último llamado (los resetea)
// y los devuelve como filas para el heartbeat. Si no hubo tráfico,
// devuelve nil — el edge no empuja filas vacías.
func (m *Metrics) MeterDeltas() []MeterRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.meterDel) == 0 {
		return nil
	}
	rows := make([]MeterRow, 0, len(m.meterDel))
	for v, d := range m.meterDel {
		rows = append(rows, MeterRow{
			Domain: v, Requests: d.reqs, BytesIn: d.in, BytesOut: d.out,
		})
	}
	m.meterDel = map[string]*meterAgg{}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Domain < rows[j].Domain })
	return rows
}

// MeterRestore reintegra deltas previamente drenados (p.ej. cuando el
// heartbeat que los llevaba falló): se suman de vuelta al acumulado
// para que el próximo latido los vuelva a intentar.
func (m *Metrics) MeterRestore(rows []MeterRow) {
	if len(rows) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range rows {
		d := m.meterDel[r.Domain]
		if d == nil {
			d = &meterAgg{}
			m.meterDel[r.Domain] = d
		}
		d.reqs += r.Requests
		d.in += r.BytesIn
		d.out += r.BytesOut
	}
}

// Cache cuenta un resultado del edge cache: hit, miss o store.
// proxea_cache_total{result=…}.
func (m *Metrics) Cache(result string) {
	m.mu.Lock()
	m.cache[result]++
	m.mu.Unlock()
}

// RPS1m: requests/segundo en la ventana del último minuto.
func (m *Metrics) RPS1m() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := time.Now().Add(-time.Minute)
	n := 0
	for i := len(m.hits) - 1; i >= 0 && !m.hits[i].Before(cutoff); i-- {
		n++
	}
	return float64(n) / 60.0
}

// Uptime en segundos desde que se creó el edge.
func (m *Metrics) Uptime() float64 { return time.Since(m.start).Seconds() }

// Gauges: valores puntuales que el handler consulta en vivo.
type Gauges struct {
	RulesActive int
	FeedEntries map[string]int // feed → entradas
	BannedIPs   int
	OriginUp    map[string]bool // dominio vhost → último probe ok
}

// WriteProm serializa todo en texto Prometheus 0.0.4.
func (m *Metrics) WriteProm(w io.Writer, g Gauges) {
	m.mu.Lock()
	defer m.mu.Unlock()
	io.WriteString(w,
		"# HELP proxea_requests_total Requests procesados por decision y vhost.\n"+
			"# TYPE proxea_requests_total counter\n")
	keys := make([]reqKey, 0, len(m.req))
	for k := range m.req {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].decision != keys[j].decision {
			return keys[i].decision < keys[j].decision
		}
		return keys[i].vhost < keys[j].vhost
	})
	for _, k := range keys {
		fmt.Fprintf(w, "proxea_requests_total{decision=%q,vhost=%q} %d\n",
			k.decision, k.vhost, m.req[k])
	}

	io.WriteString(w,
		"# HELP proxea_detect_events_total Eventos disparados por detector (enum404, credstuff, botshape, canary, patchblock, l4ban).\n"+
			"# TYPE proxea_detect_events_total counter\n")
	kinds := make([]string, 0, len(m.detect))
	for k := range m.detect {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(w, "proxea_detect_events_total{kind=%q} %d\n", k, m.detect[k])
	}

	io.WriteString(w,
		"# HELP proxea_request_latency_ms Latencia por request en ms.\n"+
			"# TYPE proxea_request_latency_ms histogram\n")
	for i, b := range LatBucketsMS {
		fmt.Fprintf(w, "proxea_request_latency_ms_bucket{le=%q} %d\n",
			fmt.Sprintf("%g", b), m.buckets[i])
	}
	fmt.Fprintf(w, "proxea_request_latency_ms_bucket{le=\"+Inf\"} %d\n",
		m.buckets[len(LatBucketsMS)])
	fmt.Fprintf(w, "proxea_request_latency_ms_sum %g\n", m.sum)
	fmt.Fprintf(w, "proxea_request_latency_ms_count %d\n", m.count)

	io.WriteString(w,
		"# HELP proxea_rules_active Reglas del control compiladas.\n"+
			"# TYPE proxea_rules_active gauge\n")
	fmt.Fprintf(w, "proxea_rules_active %d\n", g.RulesActive)

	io.WriteString(w,
		"# HELP proxea_feed_entries Entradas cargadas por feed.\n"+
			"# TYPE proxea_feed_entries gauge\n")
	feeds := make([]string, 0, len(g.FeedEntries))
	for k := range g.FeedEntries {
		feeds = append(feeds, k)
	}
	sort.Strings(feeds)
	for _, k := range feeds {
		fmt.Fprintf(w, "proxea_feed_entries{feed=%q} %d\n", k, g.FeedEntries[k])
	}

	io.WriteString(w,
		"# HELP proxea_banned_ips IPs con ban activo del sentinel.\n"+
			"# TYPE proxea_banned_ips gauge\n")
	fmt.Fprintf(w, "proxea_banned_ips %d\n", g.BannedIPs)

	io.WriteString(w,
		"# HELP proxea_origin_up 1 si el último probe al origin del vhost respondió.\n"+
			"# TYPE proxea_origin_up gauge\n")
	doms := make([]string, 0, len(g.OriginUp))
	for d := range g.OriginUp {
		doms = append(doms, d)
	}
	sort.Strings(doms)
	for _, d := range doms {
		up := 0
		if g.OriginUp[d] {
			up = 1
		}
		fmt.Fprintf(w, "proxea_origin_up{vhost=%q} %d\n", d, up)
	}

	io.WriteString(w,
		"# HELP proxea_meter_requests_total Requests por vhost (acumulado desde boot).\n"+
			"# TYPE proxea_meter_requests_total counter\n"+
			"# HELP proxea_meter_bytes_total Bytes por vhost y dirección (in=cuerpo del cliente, out=respuesta).\n"+
			"# TYPE proxea_meter_bytes_total counter\n")
	vhosts := make([]string, 0, len(m.meter))
	for v := range m.meter {
		vhosts = append(vhosts, v)
	}
	sort.Strings(vhosts)
	for _, v := range vhosts {
		a := m.meter[v]
		fmt.Fprintf(w, "proxea_meter_requests_total{vhost=%q} %d\n", v, a.reqs)
		fmt.Fprintf(w, "proxea_meter_bytes_total{vhost=%q,direction=%q} %d\n", v, "in", a.in)
		fmt.Fprintf(w, "proxea_meter_bytes_total{vhost=%q,direction=%q} %d\n", v, "out", a.out)
	}

	io.WriteString(w,
		"# HELP proxea_cache_total Resultados del edge cache por tipo (hit, miss, store).\n"+
			"# TYPE proxea_cache_total counter\n")
	results := make([]string, 0, len(m.cache))
	for r := range m.cache {
		results = append(results, r)
	}
	sort.Strings(results)
	for _, r := range results {
		fmt.Fprintf(w, "proxea_cache_total{result=%q} %d\n", r, m.cache[r])
	}

	io.WriteString(w,
		"# HELP proxea_uptime_seconds Segundos desde el boot del edge.\n"+
			"# TYPE proxea_uptime_seconds gauge\n")
	fmt.Fprintf(w, "proxea_uptime_seconds %d\n", int64(m.Uptime()))
}

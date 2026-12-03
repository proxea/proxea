// Vhosts: dominios públicos → origins remotos, empujados por el
// control en el pull de config (campo "vhosts"). El holder tiene swap
// atómico: el pull loop reemplaza la tabla completa y los requests
// leen la vigente sin locks.
//
// Resolución en ServeHTTP: rutas prefix ganan primero; si ninguna
// matchea, el Host normalizado busca en la tabla (apex↔www son
// equivalentes); sin match → backend default (compat, jamás deny).
//
// Cada vhost lleva su propio reverse proxy con transport dedicado:
// al proxy-ear se fija X-Proxea-Origin-Auth (origin_secret) tras
// borrar cualquier copia del cliente — el secreto jamás es inyectable.
//
// SSRF guard: el origin DEBE resolver a IP pública. Loopback, privados,
// link-local, metadata (169.254/16), CGNAT, multicast y unspecified se
// rechazan al compilar y en CADA dial (anti DNS-rebinding). Un origin
// interno es un pivot hacia la red del edge. Opt-out explícito para
// labs/integraciones: yaml origin_allow_private (default false).
package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// originAuthHeader es el header edge→origin con el secreto del vhost.
// Se borra SIEMPRE del request entrante (anti-spoof) antes del pipeline.
const originAuthHeader = "X-Proxea-Origin-Auth"

// VhostSpec es un dominio tal como llega del control (o del cache).
type VhostSpec struct {
	Domain       string `json:"domain"`        // "cliente.com"
	OriginURL    string `json:"origin_url"`    // "https://origen.cliente:8443"
	OriginSecret string `json:"origin_secret"` // px_...
}

// VhostEntry es un vhost compilado: origin parseado + proxy propio.
type VhostEntry struct {
	Domain string   // normalizado (lowercase, sin puerto)
	Origin *url.URL // destino base; su path (si trae) es prefijo
	Secret string   // valor de X-Proxea-Origin-Auth hacia el origin
	rp     *httputil.ReverseProxy
}

// OriginHealth: resultado del último probe al origin (health loop).
type OriginHealth struct {
	Domain    string  `json:"domain"`
	Origin    string  `json:"origin"`
	Up        bool    `json:"up"`
	LatencyMS float64 `json:"latency_ms"`
	Fails     int     `json:"fails"` // probes fallidos consecutivos
}

// Vhosts es la tabla dominio→entry con swap atómico y health snapshot.
// Todos los métodos son nil-safe: un holder nil equivale a tabla vacía.
type Vhosts struct {
	mu     sync.Mutex   // serializa Set/CheckOrigins (fuera del request path)
	table  atomic.Value // map[string]*VhostEntry
	health atomic.Value // map[string]OriginHealth
}

func (v *Vhosts) tableMap() map[string]*VhostEntry {
	if v == nil {
		return nil
	}
	if m, ok := v.table.Load().(map[string]*VhostEntry); ok {
		return m
	}
	return nil
}

func (v *Vhosts) healthMap() map[string]OriginHealth {
	if v == nil {
		return nil
	}
	if m, ok := v.health.Load().(map[string]OriginHealth); ok {
		return m
	}
	return nil
}

// Set reemplaza la tabla vigente y poda el health de dominios que ya
// no existen (conserva fails/latencia de los que sobreviven).
func (v *Vhosts) Set(m map[string]*VhostEntry) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if m == nil {
		m = map[string]*VhostEntry{}
	}
	v.table.Store(m)
	old := v.healthMap()
	nh := make(map[string]OriginHealth, len(m))
	for d, e := range m {
		h := old[d]
		h.Domain = d
		h.Origin = e.Origin.String()
		nh[d] = h
	}
	v.health.Store(nh)
}

// normalizeHost: lowercase, sin puerto, sin brackets IPv6 ni dot final.
// "Cliente.COM:8443" → "cliente.com"; "www.x.com." → "www.x.com".
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.Count(h, ":") == 1 {
		// "host:puerto" sin SplitHostPort válido: corta solo si el
		// sufijo es numérico (un IPv6 pelado tiene >1 colon → intacto).
		if i := strings.LastIndex(h, ":"); i > 0 && isNumeric(h[i+1:]) {
			h = h[:i]
		}
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Match resuelve host → vhost. Exacto primero; luego el equivalente
// apex↔www (si entra "www.x" prueba "x" y viceversa). nil = sin match.
func (v *Vhosts) Match(host string) *VhostEntry {
	m := v.tableMap()
	if len(m) == 0 {
		return nil
	}
	h := normalizeHost(host)
	if e := m[h]; e != nil {
		return e
	}
	alt := h
	if strings.HasPrefix(h, "www.") {
		alt = h[4:]
	} else {
		alt = "www." + h
	}
	return m[alt]
}

// HasExact: ¿dominio exacto vigente? Sin twin www — la HostPolicy de
// ACME solo deja emitir certs para dominios realmente provisionados.
func (v *Vhosts) HasExact(host string) bool {
	_, ok := v.tableMap()[normalizeHost(host)]
	return ok
}

// Domains ordenados (log al boot, status).
func (v *Vhosts) Domains() []string {
	m := v.tableMap()
	out := make([]string, 0, len(m))
	for d := range m {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// Specs devuelve la tabla vigente como specs ordenadas por dominio —
// para persistir el estado efectivo en el config_cache.
func (v *Vhosts) Specs() []VhostSpec {
	m := v.tableMap()
	out := make([]VhostSpec, 0, len(m))
	for _, d := range v.Domains() {
		e := m[d]
		out = append(out, VhostSpec{
			Domain:       e.Domain,
			OriginURL:    e.Origin.String(),
			OriginSecret: e.Secret,
		})
	}
	return out
}

// Health: snapshot ordenado del último probe por dominio.
// Nunca nil → el status JSON emite "vhosts":[] aunque no haya probes.
func (v *Vhosts) Health() []OriginHealth {
	h := v.healthMap()
	out := make([]OriginHealth, 0, len(h))
	for _, d := range v.Domains() {
		if s, ok := h[d]; ok {
			out = append(out, s)
		}
	}
	return out
}

// UpMap: dominio → último resultado (para proxea_origin_up{vhost}).
func (v *Vhosts) UpMap() map[string]bool {
	h := v.healthMap()
	out := make(map[string]bool, len(h))
	for d, s := range h {
		out[d] = s.Up
	}
	return out
}

// CompileVhosts valida specs y construye la tabla dominio→entry.
// Origin inválido o dominio vacío/duplicado → se descarta con warning
// (un vhost roto del control nunca tumba el edge). insecure=true solo
// si el yaml trae origin_insecure — relaja la verificación TLS del
// origin para labs self-signed; default verifica. allowPrivate=false
// rechaza origins que resuelvan a IP no pública (SSRF guard).
func CompileVhosts(specs []VhostSpec, insecure, allowPrivate, ghost, rewrite404 bool) (map[string]*VhostEntry, []string) {
	out := map[string]*VhostEntry{}
	var warns []string
	if len(specs) == 0 {
		return out, warns
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	//nolint:gosec // opt-in explícito vía origin_insecure (default verify)
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecure}
	if !allowPrivate {
		// anti-rebinding: cada conexión al origin re-resuelve y valida
		// la IP destino en el momento del dial.
		tr.DialContext = safeDialContext
	}
	resolver := net.DefaultResolver
	for _, s := range specs {
		d := normalizeHost(s.Domain)
		if d == "" {
			warns = append(warns, "vhost con dominio vacío (descartado)")
			continue
		}
		if _, dup := out[d]; dup {
			warns = append(warns, fmt.Sprintf("vhost %s duplicado (descartado)", d))
			continue
		}
		u, err := url.Parse(strings.TrimSpace(s.OriginURL))
		if err != nil || u.Scheme == "" || u.Host == "" {
			warns = append(warns,
				fmt.Sprintf("vhost %s origin inválido %q (descartado)", d, s.OriginURL))
			continue
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			warns = append(warns,
				fmt.Sprintf("vhost %s origin scheme %q no permitido (descartado)", d, u.Scheme))
			continue
		}
		if !allowPrivate {
			if w := checkOriginPublic(resolver, u); w != "" {
				warns = append(warns,
					fmt.Sprintf("vhost %s origin %s (descartado)", d, w))
				continue
			}
		}
		out[d] = &VhostEntry{
			Domain: d,
			Origin: u,
			Secret: s.OriginSecret,
			rp:     newVhostProxy(u, s.OriginSecret, tr, upstreamErrWriter(ghost), rewrite404),
		}
	}
	return out, warns
}

// Rangos IP que jamás son un origin público legítimo.
var ssrfBlocked = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"224.0.0.0/4", "240.0.0.0/4",
		"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// publicIP: ¿la IP es un destino origin aceptable?
func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() {
		return false
	}
	for _, n := range ssrfBlocked {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// checkOriginPublic resuelve el host del origin UNA vez al compilar y
// exige que TODA IP resuelta sea pública — un solo regreso privado ya
// descarta el vhost (fail visible en el pull log del edge).
func checkOriginPublic(r *net.Resolver, u *url.URL) string {
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if !publicIP(ip) {
			return fmt.Sprintf("IP %s no pública (SSRF guard)", ip)
		}
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return fmt.Sprintf("no resuelve (%v)", err)
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return fmt.Sprintf("resuelve a %s no pública (SSRF guard)", ip)
		}
	}
	return ""
}

// safeDialContext re-valida el destino EN EL DIAL — si el DNS del
// origin cambia a una IP privada tras el alta (rebinding), la conexión
// se rechaza aquí aunque el vhost siga vigente.
func safeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		r := net.DefaultResolver
		ips, err := r.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		ok := false
		for _, rip := range ips {
			if publicIP(rip) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("ssrf: %s no resuelve a IP pública", host)
		}
	} else if !publicIP(ip) {
		return nil, fmt.Errorf("ssrf: destino %s no público", ip)
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, network, net.JoinHostPort(host, port))
}

// newVhostProxy: igual que el de rutas pero con transport propio
// (origin_insecure) y lockdown de headers edge→origin.
func newVhostProxy(origin *url.URL, secret string, tr http.RoundTripper, errFn func(http.ResponseWriter, *http.Request), rewrite404 bool) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: tr,
		Director: func(r *http.Request) {
			origHost := r.Host // Host original del cliente (pre-rewrite)
			r.URL.Scheme = origin.Scheme
			r.URL.Host = origin.Host
			r.Host = origin.Host
			if origin.Path != "" && origin.Path != "/" {
				r.URL.Path = joinURLPath(origin.Path, r.URL.Path)
			}
			// lockdown: el cliente jamás inyecta el secreto del origin
			r.Header.Del(originAuthHeader)
			if secret != "" {
				r.Header.Set(originAuthHeader, secret)
			}
			r.Header.Set("X-Forwarded-Host", origHost)
			// X-Real-IP = la IP que el edge usó para decidir (el
			// inbound pudo venir del proxy frontal); XFF lo concatena
			// el ReverseProxy automáticamente.
			r.Header.Set("X-Real-IP", clientIP(r))
		},
		ModifyResponse: func(resp *http.Response) error {
			scrubHeaders(resp.Header)
			if rewrite404 && resp.StatusCode == http.StatusNotFound {
				convergeUpstream404(resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			errFn(w, r)
		},
	}
}

// joinURLPath une el path base del origin con el del request.
func joinURLPath(base, req string) string {
	if base == "" || base == "/" {
		return req
	}
	if req == "" {
		return base
	}
	return strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(req, "/")
}

// CheckOrigins prueba cada origin vigente (HEAD; fallback a GET si el
// servidor rechaza HEAD) y guarda el snapshot de health. Corre desde
// una goroutine — jamás en el request path. Los requests siguen
// fluyendo aunque un origin acumule fails (fail visible, no bypass).
func (v *Vhosts) CheckOrigins(hc *http.Client) {
	if v == nil || hc == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	m := v.tableMap()
	if len(m) == 0 {
		return
	}
	old := v.healthMap()
	nh := make(map[string]OriginHealth, len(m))
	for d, e := range m {
		st := old[d] // arrastra fails consecutivos si el dominio sobrevive
		st.Domain = d
		st.Origin = e.Origin.String()
		t0 := time.Now()
		ok := probeOrigin(hc, e.Origin)
		st.LatencyMS = float64(time.Since(t0).Microseconds()) / 1000.0
		if ok {
			st.Up = true
			st.Fails = 0
		} else {
			st.Up = false
			st.Fails++
		}
		nh[d] = st
	}
	v.health.Store(nh)
}

// probeOrigin: HEAD liviano; si el origin no soporta HEAD o el probe
// falla a nivel red → GET. Up = respondió con status < 500.
func probeOrigin(hc *http.Client, u *url.URL) bool {
	up := func(resp *http.Response, err error) (*http.Response, bool) {
		if err != nil {
			return nil, false
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return resp, true
	}
	req, err := http.NewRequest(http.MethodHead, u.String(), nil)
	if err != nil {
		return false
	}
	resp, ok := up(hc.Do(req))
	if !ok || resp.StatusCode == http.StatusMethodNotAllowed ||
		resp.StatusCode == http.StatusNotImplemented {
		// HEAD rechazado o fallo de red → GET mínimo.
		resp2, ok2 := up(hc.Get(u.String()))
		if !ok2 {
			return false
		}
		return resp2.StatusCode < 500
	}
	return resp.StatusCode < 500
}

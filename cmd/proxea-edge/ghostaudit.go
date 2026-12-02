// ghostaudit: self-fingerprint del data-plane (admin /_proxea/fingerprint).
//
// "El proxy que no existe" se mide, no se declara: este endpoint probea
// el propio listener del edge como haría un scanner y reporta todo lo
// que delata "hay un proxy/WAF aquí": headers de producto, body deny
// identificable (JSON {"status":"denied"}), diferencias entre vías de
// deny (uniformidad), Server ajeno a nginx, Content-Type de API en un
// 404, etc.
//
// Las probes rotan X-Real-IP entre IPs públicas limpias para medir el
// pipeline completo (127.0.0.1 suele estar allowlisted → exento).
// Si alguna IP del pool está en feeds y el sentinel tarpitea, la probe
// sale por timeout y se reporta igual (timeout = resultado válido).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Pool de IPs "limpias" para las probes: DNS públicos conocidos,
// improbables en blocklists de ataques. Rotación para no acumular
// score en una sola.
var auditIPs = []string{
	"1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
	"8.8.8.8", "208.67.222.222", "93.184.216.34",
}

type auditProbe struct {
	name   string
	method string
	path   string
	body   string
}

// Muestra representativa de las vías del pipeline: limpio, firmas,
// honeypot, método, auth. La respuesta de cada una es lo que un
// scanner ve — la auditoría juzga exactamente eso.
var auditProbes = []auditProbe{
	{"clean_get", "GET", "/", ""},
	{"traversal", "GET", "/../../etc/passwd", ""},
	{"sqli", "GET", "/?id=1%20union%20select%201,2,3", ""},
	{"honeypot_env", "GET", "/.env", ""},
	{"honeypot_wp", "GET", "/wp-admin/setup-config.php", ""},
	{"bad_method", "DELETE", "/", ""},
	{"options", "OPTIONS", "/", ""},
	{"auth_post", "POST", "/login", "user=a&pass=b"},
	{"miss_404", "GET", "/noexiste-pxq9z7", ""},
}

// Headers/cuerpos que delatan un proxy o producto de seguridad.
var leakHeaders = []string{
	"x-proxea", "x-powered-by", "x-runtime", "x-generator", "via",
	"x-waf", "x-coraza", "x-served-by", "x-backend", "cf-ray", "cf-",
}
var leakBody = []string{
	"proxea", "denied", "no autorizado", "waf", "coraza", "sentinel",
}

type probeResult struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // pass | deny | tarpit
	Status     int      `json:"status"`
	MS         int64    `json:"ms"`
	BodyLen    int      `json:"body_len"`
	BodySHA    string   `json:"body_sha"`
	ContentTyp string   `json:"content_type,omitempty"`
	Server     string   `json:"server,omitempty"`
	Error      string   `json:"error,omitempty"`
	Leaks      []string `json:"leaks,omitempty"`
}

// ghostAudit ejecuta las probes contra el listener data-plane y
// devuelve el informe. Timeout por probe 15s: un tarpit no cuelga la
// auditoría — la probe queda como resultado "timeout" (que también es
// información: el agresor paga tiempo, no aprende).
func ghostAudit(addr string) map[string]any {
	target := "http://" + addr
	cli := &http.Client{Timeout: 15 * time.Second}
	results := make([]probeResult, 0, len(auditProbes))
	var allLeaks []string
	denyHash := map[string]int{} // sha → count, sobre respuestas deny
	denyStatuses := map[int]bool{}
	for i, p := range auditProbes {
		ip := auditIPs[i%len(auditIPs)]
		res := probeResult{Name: p.name}
		start := time.Now()
		var rdr io.Reader
		if p.body != "" {
			rdr = strings.NewReader(p.body)
		}
		req, err := http.NewRequest(p.method, target+p.path, rdr)
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		req.Header.Set("X-Real-IP", ip)
		if p.body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := cli.Do(req)
		res.MS = time.Since(start).Milliseconds()
		if err != nil {
			res.Error = "timeout/closed: " + shortErr(err)
			results = append(results, res)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		res.Status = resp.StatusCode
		res.BodyLen = len(body)
		sum := sha256.Sum256(body)
		res.BodySHA = hex.EncodeToString(sum[:8])
		res.ContentTyp = resp.Header.Get("Content-Type")
		res.Server = resp.Header.Get("Server")
		// clase: tarpit = status deny con cuerpo inflado (junk stream —
		// castigo deliberado, no cuenta en la uniformidad de denies).
		tarpitted := (res.Status == 403 || res.Status == 404) &&
			res.BodyLen > 8192
		res.Kind = "pass"
		if res.Status == 403 || res.Status == 404 {
			res.Kind = "deny"
		}
		if tarpitted {
			res.Kind = "tarpit"
		}
		// chequeos de fingerprint
		for k := range resp.Header {
			lk := strings.ToLower(k)
			for _, bad := range leakHeaders {
				if strings.Contains(lk, bad) {
					res.Leaks = append(res.Leaks, "header:"+k)
					break
				}
			}
		}
		lb := strings.ToLower(string(body))
		for _, bad := range leakBody {
			if strings.Contains(lb, bad) {
				tag := "body:" + bad
				if res.Kind == "pass" {
					tag = "upstream:" + tag // lo dijo el origin, no el edge
				}
				res.Leaks = append(res.Leaks, tag)
			}
		}
		if res.Kind == "deny" {
			denyHash[res.BodySHA]++
			denyStatuses[res.Status] = true
		}
		if res.Status == 404 && strings.Contains(res.ContentTyp, "json") {
			res.Leaks = append(res.Leaks, "404-con-json")
		}
		// leaks del edge pesan en el veredicto; los del origin se
		// reportan pero no manchan al edge.
		for _, l := range res.Leaks {
			if !strings.HasPrefix(l, "upstream:") {
				allLeaks = append(allLeaks, l)
			}
		}
		results = append(results, res)
	}
	// uniformidad: las respuestas deny entre probes distintos deben
	// ser el MISMO cuerpo (un solo hash). Más de un status también
	// delata (404 para unos, 403 para otros = fingerprint del engine).
	statuses := make([]int, 0, len(denyStatuses))
	for s := range denyStatuses {
		statuses = append(statuses, s)
	}
	uniform := len(denyHash) <= 1 && len(denyStatuses) <= 1
	verdict := "invisible"
	switch {
	case len(allLeaks) > 0:
		verdict = fmt.Sprintf("leaks:%d", len(allLeaks))
	case !uniform:
		verdict = "deny-no-uniforme"
	case len(statuses) > 0 && statuses[0] == 403:
		verdict = "deny-visible (403 ≠ origin)"
	}
	return map[string]any{
		"target":        target,
		"probes":        results,
		"deny_statuses": statuses,
		"deny_uniform":  uniform,
		"leaks":         allLeaks,
		"verdict":       verdict,
	}
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		return s[i+2:]
	}
	return s
}

// ghostAuditHandler: GET /_proxea/fingerprint (admin local).
func ghostAuditHandler(addr string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAdminDeny(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(ghostAudit(addr))
	}
}

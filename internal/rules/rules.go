// Package rules evalúa las reglas pusheadas desde el control-plane
// (GET /v1/edges/{tenant}/config). Set es thread-safe: el pull loop
// reemplaza el set completo, los requests leen el vigente.
package rules

import (
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"sync/atomic"
)

// Rule tal como la devuelve el control (/v1/edges/{t}/config).
type Rule struct {
	ID      int    `json:"id"`
	Kind    string `json:"kind"` // signature|ua|geo|asn|rate|method
	Pattern string `json:"pattern"`
	Action  string `json:"action"` // deny|tarpit|allow|score:+N|rate:N/min
	Enabled int    `json:"enabled"`
	// SamplePct 0-100: porcentaje de IPs a las que aplica la regla
	// (canary). 0/ausente = 100 (siempre). Determinista por IP.
	SamplePct int `json:"sample_pct,omitempty"`
}

// compiled es una regla ya validada (regex precompilado si aplica).
type compiled struct {
	Rule
	re        *regexp.Regexp
	scorePt   float64
	ratePerMn int // >0 solo si action rate:N/min
}

// ReqCtx es lo que la regla puede mirar del request.
type ReqCtx struct {
	URI     string
	Method  string
	UA      string
	Country string // ISO-2 o ""
	ASN     string // org o ""
	IP      string // necesaria para sample_pct (hash determinista)
}

// Verdict de Eval.
type Verdict struct {
	Action     string  // deny|tarpit|allow|score|rate|""
	Score      float64 // solo si Action=="score"
	RatePerMin int     // solo si Action=="rate": N tokens/minuto
	RuleID     int
	Matched    bool
}

// Set es una lista inmutable de reglas compiladas.
type Set struct {
	rules []compiled
}

// Compile construye un Set; reglas con patrón inválido se descartan
// (una regla rota del control nunca tumba el edge).
func Compile(raw []Rule) *Set {
	s := &Set{}
	for _, r := range raw {
		if r.Enabled == 0 {
			continue
		}
		c := compiled{Rule: r}
		switch r.Kind {
		case "signature", "rate":
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				continue // patrón malo → se ignora esa regla
			}
			c.re = re
		case "ua", "geo", "asn", "method":
			// match barato, sin regex (ver match())
		default:
			continue
		}
		switch {
		case r.Action == "deny", r.Action == "tarpit", r.Action == "allow":
		case strings.HasPrefix(r.Action, "score:"):
			var n float64
			if _, err := fmt.Sscanf(r.Action, "score:%f", &n); err != nil || n <= 0 {
				continue
			}
			c.scorePt = n
		case strings.HasPrefix(r.Action, "rate:"):
			// rate:N/min solo tiene sentido con kind=rate (patrón = ruta)
			var n int
			var unit string
			if _, err := fmt.Sscanf(r.Action, "rate:%d/%s", &n, &unit); err != nil ||
				n <= 0 || unit != "min" || r.Kind != "rate" {
				continue
			}
			c.ratePerMn = n
		default:
			continue
		}
		s.rules = append(s.rules, c)
	}
	return s
}

// match: signature/rate = regex sobre URI; el resto string match.
func (c *compiled) match(rc ReqCtx) bool {
	switch c.Kind {
	case "signature", "rate":
		return c.re != nil && c.re.MatchString(rc.URI)
	case "ua":
		return strings.Contains(
			strings.ToLower(rc.UA), strings.ToLower(c.Pattern))
	case "geo":
		return rc.Country != "" &&
			strings.EqualFold(rc.Country, c.Pattern)
	case "asn":
		return rc.ASN != "" && strings.Contains(
			strings.ToLower(rc.ASN), strings.ToLower(c.Pattern))
	case "method":
		return strings.EqualFold(rc.Method, c.Pattern)
	}
	return false
}

// sampled fuera: canary por IP. fnv1a(ip)%100 es un bucket 0-99
// determinista — la misma IP siempre cae del mismo lado del corte.
func (c *compiled) sampled(ip string) bool {
	pct := c.SamplePct
	if pct <= 0 || pct >= 100 {
		return true // 0/ausente/100 = aplica a todas
	}
	h := fnv.New32a()
	h.Write([]byte(ip))
	return h.Sum32()%100 < uint32(pct)
}

// Eval devuelve el primer veredicto que matchea. Orden del control.
// allow gana siempre (allowlist explícita corta el pipeline).
func (s *Set) Eval(rc ReqCtx) Verdict {
	if s == nil {
		return Verdict{}
	}
	for _, c := range s.rules {
		if !c.sampled(rc.IP) || !c.match(rc) {
			continue
		}
		if c.scorePt > 0 {
			return Verdict{Action: "score", Score: c.scorePt,
				RuleID: c.ID, Matched: true}
		}
		if c.ratePerMn > 0 {
			return Verdict{Action: "rate", RatePerMin: c.ratePerMn,
				RuleID: c.ID, Matched: true}
		}
		return Verdict{Action: c.Action, RuleID: c.ID, Matched: true}
	}
	return Verdict{}
}

// Len: reglas activas compiladas (heartbeat, métricas).
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.rules)
}

// Holder: swap atómico del set vigente (pull loop escribe, requests leen).
type Holder struct {
	cur atomic.Pointer[Set]
}

func (h *Holder) Get() *Set  { return h.cur.Load() }
func (h *Holder) Put(s *Set) { h.cur.Store(s) }

// Len: reglas activas del set vigente (0 si nunca hubo pull).
func (h *Holder) Len() int { return h.Get().Len() }

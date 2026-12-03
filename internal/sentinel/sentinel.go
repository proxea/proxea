// Package sentinel implementa el scoring adaptativo anti-bot/DDoS.
// Portado de proxea_sentinel.py (prototipo): score 0-100 con decay,
// tarpit a 65, ban 1h a 85, modo DDoS global.
package sentinel

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	badUA = regexp.MustCompile(`(?i)(masscan|zgrab|nikto|sqlmap|nmap|dirbuster|gobuster|ffuf|acunetix|nessus|libwww|python-requests/2\.(9|1[01])\.)`)
	botUA = regexp.MustCompile(`(?i)(bot|crawler|spider|scan|httpclient|wget|curl/)`)
)

const (
	ActionAllow  = "allow"
	ActionDeny   = "deny"
	ActionTarpit = "tarpit"
)

// ScoreKey es la entidad de scoring de una fuente: v4 conserva la
// dirección individual; v6 colapsa a la /64 contenedora. Las v4-mapped
// (::ffff:a.b.c.d) se tratan como v4. Entradas no parseables quedan igual.
func ScoreKey(ip string) string {
	s := strings.TrimSpace(ip)
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Addr().Unmap().WithZone("")
		if a.Is4() {
			if p.IsSingleIP() {
				return a.String()
			}
			return s
		}
		if a.Is6() {
			return netip.PrefixFrom(a, 64).Masked().String()
		}
		return s
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return s
}

// Verdict es la decisión del sentinel para un request.
type Verdict struct {
	Action   string
	Score    float64
	Reason   string
	BanUntil time.Time
}

// ReqCtx contexto mínimo del request para evaluar.
type ReqCtx struct {
	IP           string
	Method       string
	Path         string // path completo con query
	UserAgent    string
	AuthOK       bool
	SignatureHit bool
}

type ipState struct {
	score     float64
	banUntil  time.Time
	banStreak int // bans previos de la IP (racha → TTL escalado ×2^n, cap ×16)
	hits      []time.Time
	paths     []string
}

// Thresholds configurables (del YAML / prototipo).
type Thresholds struct {
	TarpitScore   float64
	BanScore      float64
	BanSeconds    int
	GlobalRPS     int
	Decay         float64
	TarpitSeconds float64
}

type topEntry struct {
	IP    string  `json:"ip"`
	Score float64 `json:"score"`
}

// Sentinel mantiene estado por entidad de scoring (IP v4 o /64 v6).
type Sentinel struct {
	mu       sync.Mutex
	ips      map[string]*ipState
	th       Thresholds
	global   []time.Time
	ddosMode bool
	now      func() time.Time
	onBan    func(ip string, until time.Time, score float64, reason string)
}

func New(th Thresholds, onBan func(ip string, until time.Time, score float64, reason string)) *Sentinel {
	return &Sentinel{
		ips:   make(map[string]*ipState),
		th:    th,
		now:   time.Now,
		onBan: onBan,
	}
}

// AddScore suma puntos directos al score de una IP (reglas control score:+N).
// No dispara ban inmediato: el próximo Analyze lo evalúa con decay.
func (s *Sentinel) AddScore(ip string, points float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := ScoreKey(ip)
	st := s.ips[key]
	if st == nil {
		st = &ipState{}
		s.ips[key] = st
	}
	st.score = min100(st.score + points)
}

// SeedScore siembra reputación desde el control (warm-start).
// Solo sube: si la IP ya tiene estado con score mayor, se respeta
// el score vivo — el control nunca baja una reputación local.
// Además siembra la racha de bans: un warm score que ya cruza el
// ban score implica historial de ban previo → el próximo ban arranca
// escalado (×2). Tampoco baja una racha viva mayor.
func (s *Sentinel) SeedScore(ip string, score float64) {
	if score <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := ScoreKey(ip)
	st := s.ips[key]
	if st == nil {
		st = &ipState{}
		s.ips[key] = st
	}
	if st.score < score {
		st.score = min100(score)
	}
	if score >= s.th.BanScore && st.banStreak == 0 {
		st.banStreak = 1
	}
}

// HalveScore reduce el score vivo a la mitad. Lo usa el JS challenge:
// un cliente que resolvió el PoW demostró ser un navegador real.
func (s *Sentinel) HalveScore(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.ips[ScoreKey(ip)]; st != nil {
		st.score /= 2
	}
}

// BannedCount: IPs con ban activo ahora (métrica proxea_banned_ips).
func (s *Sentinel) BannedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	n := 0
	for _, st := range s.ips {
		if st.banUntil.After(now) {
			n++
		}
	}
	return n
}

// banSecondsLocked: TTL del próximo ban con escalación por racha —
// ban_seconds × 2^(bans previos), cap ×16 (shift tope 4). El primer
// ban de una IP sale con el TTL base; reincidir dobla cada vez
// (1h→2h→4h→8h→16h max). La racha vive solo en memoria; el warm
// score del control la siembra si la IP ya venía caliente.
func (s *Sentinel) banSecondsLocked(st *ipState) int {
	shift := st.banStreak
	if shift > 4 {
		shift = 4 // cap ×16 = 2^4
	}
	return s.th.BanSeconds << shift
}

// streakReason anota la racha en el reason del ban — auditiva de
// escalación en el log y en el reporte al control (streak=1 es el
// primer ban, streak=N va con TTL ×2^(N-1)).
func streakReason(reason string, streak int) string {
	return fmt.Sprintf("%s streak=%d", reason, streak)
}

// eventPoints: peso por tipo de evento externo. Los eventos v1.4
// (enum404, credstuff, botshape, canary) pesan como firma o más —
// son señales de certeza alta, no ruido heurístico.
var eventPoints = map[string]float64{
	"auth_fail": 8,
	"rate":      8,
	"signature": 8,
	"botshape":  20,  // UA de browser sin headers de browser
	"enum404":   40,  // enumeración (burst de 404 upstream)
	"credstuff": 40,  // credential stuffing (flood POST a auth)
	"canary":    100, // token canario tocado → ban práctico inmediato
}

// RecordEvent alimenta score por eventos externos (auth_fail, rate,
// signature, enum404, credstuff, botshape, canary…). Si el evento
// cruza el ban score, el ban aplica YA (no espera al próximo
// Analyze): un canary banea en el mismo request. Con ban activo no
// re-dispara onBan — el re-ban llega cuando expire si sigue la ráfaga.
func (s *Sentinel) RecordEvent(ip, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := ScoreKey(ip)
	st := s.ips[key]
	if st == nil {
		st = &ipState{}
		s.ips[key] = st
	}
	pts, ok := eventPoints[kind]
	if !ok {
		return
	}
	st.score = min100(st.score + pts)
	now := s.now()
	if st.score >= s.th.BanScore && !st.banUntil.After(now) {
		st.banUntil = now.Add(time.Duration(s.banSecondsLocked(st)) * time.Second)
		st.banStreak++
		if s.onBan != nil {
			s.onBan(key, st.banUntil, st.score, streakReason("event:"+kind, st.banStreak))
		}
	}
}

// Score expone el score vivo de una IP (tests, observabilidad).
func (s *Sentinel) Score(ip string) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.ips[ScoreKey(ip)]; st != nil {
		return st.score
	}
	return 0
}

func (s *Sentinel) rpsLocked(st *ipState, now time.Time, window time.Duration) float64 {
	cutoff := now.Add(-window)
	keep := st.hits[:0]
	for _, t := range st.hits {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	st.hits = keep
	return float64(len(st.hits)) / window.Seconds()
}

func (s *Sentinel) touchGlobalLocked(now time.Time) {
	cutoff := now.Add(-time.Second)
	keep := s.global[:0]
	for _, t := range s.global {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	s.global = append(keep, now)
	s.ddosMode = len(s.global) >= s.th.GlobalRPS
}

func min100(v float64) float64 {
	if v > 100 {
		return 100
	}
	return v
}

func (s *Sentinel) scoreReqLocked(st *ipState, rc ReqCtx, now time.Time) (float64, string) {
	st.hits = append(st.hits, now)
	pathKey := rc.Path
	if i := indexByte(pathKey, '?'); i >= 0 {
		pathKey = pathKey[:i]
	}
	if len(pathKey) > 120 {
		pathKey = pathKey[:120]
	}
	st.paths = append(st.paths, pathKey)
	if len(st.paths) > 64 {
		st.paths = st.paths[1:]
	}

	score := st.score * s.th.Decay
	var reasons []string
	add := func(v float64, r string) { score += v; reasons = append(reasons, r) }

	if rc.SignatureHit {
		add(40, "signature")
	}
	if !rc.AuthOK {
		add(12, "no_auth")
	}
	ua := rc.UserAgent
	if ua == "" {
		add(18, "empty_ua")
	} else if badUA.MatchString(ua) {
		add(35, "bad_ua")
	} else if botUA.MatchString(ua) && !rc.AuthOK {
		add(15, "bot_ua")
	}

	rps := s.rpsLocked(st, now, 10*time.Second)
	if rps > 8 {
		v := (rps - 8) * 4
		if v > 40 {
			v = 40
		}
		add(v, "burst")
	}
	if rps > 20 {
		add(25, "ddos_like")
	}

	unique := map[string]struct{}{}
	for _, p := range st.paths {
		unique[p] = struct{}{}
	}
	if len(unique) >= 12 && len(st.paths) >= 15 {
		add(22, "path_scan")
	}
	if s.ddosMode {
		add(15, "global_ddos_mode")
	}
	if rc.Method != "GET" && rc.Method != "POST" && rc.Method != "HEAD" {
		add(20, "weird_method")
	}

	st.score = min100(score)
	reason := "ok"
	if len(reasons) > 0 {
		reason = joinPlus(reasons)
	}
	return st.score, reason
}

// Analyze evalúa un request y devuelve el veredicto.
func (s *Sentinel) Analyze(rc ReqCtx) Verdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.touchGlobalLocked(now)

	key := ScoreKey(rc.IP)
	st := s.ips[key]
	if st == nil {
		st = &ipState{}
		s.ips[key] = st
	}
	if st.banUntil.After(now) {
		return Verdict{ActionTarpit, st.score, "ban_active", st.banUntil}
	}

	score, reason := s.scoreReqLocked(st, rc, now)
	if score >= s.th.BanScore {
		st.banUntil = now.Add(time.Duration(s.banSecondsLocked(st)) * time.Second)
		st.banStreak++
		if s.onBan != nil {
			s.onBan(key, st.banUntil, score, streakReason(reason, st.banStreak))
		}
		return Verdict{ActionTarpit, score, "ban:" + streakReason(reason, st.banStreak), st.banUntil}
	}
	if score >= s.th.TarpitScore {
		return Verdict{ActionTarpit, score, "tarpit:" + reason, st.banUntil}
	}
	if s.ddosMode && !rc.AuthOK {
		return Verdict{ActionDeny, score, "global_ddos_mode", st.banUntil}
	}
	return Verdict{ActionAllow, score, reason, st.banUntil}
}

// Status expone el estado para /_proxea/status.
func (s *Sentinel) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	banned := 0
	var tops []topEntry
	for ip, st := range s.ips {
		if st.banUntil.After(now) {
			banned++
		}
		tops = append(tops, topEntry{ip, st.score})
	}
	sort.Slice(tops, func(i, j int) bool { return tops[i].Score > tops[j].Score })
	if len(tops) > 8 {
		tops = tops[:8]
	}
	return map[string]any{
		"ddos_mode":     s.ddosMode,
		"global_rps_1s": len(s.global),
		"banned_ips":    banned,
		"ban_score":     s.th.BanScore,
		"tarpit_score":  s.th.TarpitScore,
		"top_scores":    tops,
	}
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func joinPlus(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "+"
		}
		out += p
	}
	return out
}

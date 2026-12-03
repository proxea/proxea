package sentinel

import (
	"strings"
	"testing"
	"time"
)

func testSentinel(onBan func(string, time.Time, float64, string)) *Sentinel {
	return New(Thresholds{
		TarpitScore: 65, BanScore: 85, BanSeconds: 3600,
		GlobalRPS: 400, Decay: 0.92,
	}, onBan)
}

func okReq(ip string) ReqCtx {
	return ReqCtx{IP: ip, Method: "GET", Path: "/", UserAgent: "Mozilla/5.0", AuthOK: true}
}

func TestCleanRequestAllowed(t *testing.T) {
	s := testSentinel(nil)
	v := s.Analyze(okReq("1.1.1.1"))
	if v.Action != ActionAllow {
		t.Fatalf("request limpio debió pasar: %+v", v)
	}
}

func TestBadUAAddsScore(t *testing.T) {
	s := testSentinel(nil)
	rc := okReq("2.2.2.2")
	rc.UserAgent = "sqlmap/1.7"
	rc.AuthOK = false
	v := s.Analyze(rc)
	if v.Score < 40 {
		t.Fatalf("sqlmap debió sumar score alto: %+v", v)
	}
	// 47 < tarpit 65: pasa pero queda marcado; siguiente hit de firma lo hunde.
	rc.SignatureHit = true
	v = s.Analyze(rc)
	if v.Action == ActionAllow {
		t.Fatalf("sqlmap+firma debió tarpit/deny: %+v", v)
	}
}

func TestBanAt85(t *testing.T) {
	var bannedIP string
	s := testSentinel(func(ip string, _ time.Time, _ float64, _ string) { bannedIP = ip })
	rc := ReqCtx{IP: "3.3.3.3", Method: "DELETE", Path: "/x?../../etc", UserAgent: "sqlmap", AuthOK: false, SignatureHit: true}
	v := s.Analyze(rc)
	if v.Action != ActionTarpit || bannedIP != "3.3.3.3" {
		t.Fatalf("score %f debió banear: %+v", v.Score, v)
	}
	// segundo hit: ban activo → tarpit inmediato
	v2 := s.Analyze(okReq("3.3.3.3"))
	if v2.Action != ActionTarpit || v2.Reason != "ban_active" {
		t.Fatalf("ban activo debió tarpit: %+v", v2)
	}
}

func TestSeedScore(t *testing.T) {
	s := testSentinel(nil)
	// siembra inicial: crea estado con el score del control
	s.SeedScore("9.9.9.1", 50)
	if st := s.ips["9.9.9.1"]; st == nil || st.score != 50 {
		t.Fatalf("seed no aplicó: %+v", st)
	}
	// nunca baja un score vivo mayor
	s.SeedScore("9.9.9.1", 30)
	if s.ips["9.9.9.1"].score != 50 {
		t.Fatal("seed bajó un score vivo")
	}
	// sí sube si el control manda más
	s.SeedScore("9.9.9.1", 70)
	if s.ips["9.9.9.1"].score != 70 {
		t.Fatal("seed no subió score")
	}
	// clamp a 100 y score 0 ignorado
	s.SeedScore("9.9.9.1", 250)
	if s.ips["9.9.9.1"].score != 100 {
		t.Fatal("seed no clampeó a 100")
	}
	s.SeedScore("9.9.9.2", 0)
	if s.ips["9.9.9.2"] != nil {
		t.Fatal("seed 0 creó estado")
	}
}

func TestHalveScore(t *testing.T) {
	s := testSentinel(nil)
	s.AddScore("8.8.8.8", 60)
	s.HalveScore("8.8.8.8")
	if s.ips["8.8.8.8"].score != 30 {
		t.Fatalf("halve mal: %f", s.ips["8.8.8.8"].score)
	}
	// ip sin estado: no panic, no crea nada
	s.HalveScore("7.7.7.7")
	if s.ips["7.7.7.7"] != nil {
		t.Fatal("halve creó estado de la nada")
	}
}

func TestBannedCount(t *testing.T) {
	s := testSentinel(nil)
	if s.BannedCount() != 0 {
		t.Fatal("banned inicial no es 0")
	}
	rc := ReqCtx{IP: "6.6.6.6", Method: "DELETE", Path: "/x", UserAgent: "sqlmap", SignatureHit: true}
	s.Analyze(rc)
	if s.BannedCount() != 1 {
		t.Fatalf("banned tras ban != 1: %d", s.BannedCount())
	}
}

// TestRecordEventWeights: los eventos v1.4 pesan según su certeza —
// canary banea en el acto (score máximo), enum404/credstuff como firma
// fuerte, botshape medio; kind desconocido no suma.
func TestRecordEventWeights(t *testing.T) {
	var banned []string
	s := testSentinel(func(ip string, _ time.Time, _ float64, _ string) {
		banned = append(banned, ip)
	})
	s.RecordEvent("5.5.5.7", "enum404")
	if sc := s.Score("5.5.5.7"); sc != 40 {
		t.Fatalf("enum404 debió sumar 40: %.1f", sc)
	}
	s.RecordEvent("5.5.5.8", "credstuff")
	if sc := s.Score("5.5.5.8"); sc != 40 {
		t.Fatalf("credstuff debió sumar 40: %.1f", sc)
	}
	s.RecordEvent("5.5.5.9", "botshape")
	if sc := s.Score("5.5.5.9"); sc != 20 {
		t.Fatalf("botshape debió sumar 20: %.1f", sc)
	}
	s.RecordEvent("5.5.5.10", "kind-inventado")
	if sc := s.Score("5.5.5.10"); sc != 0 {
		t.Fatalf("kind desconocido sumó: %.1f", sc)
	}
	// canary: score 100 → ban en el acto, sin esperar Analyze
	s.RecordEvent("5.5.5.11", "canary")
	if sc := s.Score("5.5.5.11"); sc != 100 {
		t.Fatalf("canary debió dar 100: %.1f", sc)
	}
	if len(banned) != 1 || banned[0] != "5.5.5.11" {
		t.Fatalf("canary no baneó en el acto: %v", banned)
	}
	v := s.Analyze(okReq("5.5.5.11"))
	if v.Action != ActionTarpit || v.Reason != "ban_active" {
		t.Fatalf("ban de canary no persiste: %+v", v)
	}
	// otro evento durante el ban no re-dispara onBan
	s.RecordEvent("5.5.5.11", "rate")
	if len(banned) != 1 {
		t.Fatalf("re-ban durante ban activo: %v", banned)
	}
}

func TestPathScanAccumulates(t *testing.T) {
	s := testSentinel(nil)
	var last Verdict
	for i := 0; i < 16; i++ {
		rc := okReq("4.4.4.4")
		rc.Path = "/p" + string(rune('a'+i))
		last = s.Analyze(rc)
	}
	if last.Score < 20 {
		t.Fatalf("path scan debió acumular score: %+v", last)
	}
}

// TestBanEscalationStreak: cada ban nuevo de la misma IP dobla el TTL
// del anterior — ×1, ×2, ×4, ×8, ×16 y cap ×16 (el quinto+ ban ya no
// crece). La racha va anotada en el reason del ban report.
func TestBanEscalationStreak(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	var bans []struct {
		until  time.Time
		reason string
	}
	s := New(Thresholds{
		TarpitScore: 65, BanScore: 85, BanSeconds: 100,
		GlobalRPS: 400, Decay: 0.92,
	}, func(ip string, until time.Time, _ float64, reason string) {
		bans = append(bans, struct {
			until  time.Time
			reason string
		}{until, reason})
	})
	s.now = func() time.Time { return now }
	ip := "7.7.7.7"

	mults := []int{1, 2, 4, 8, 16, 16} // ban #6 respeta el cap ×16
	prevUntil := start
	for i, m := range mults {
		if i == 0 {
			now = start
		} else {
			now = prevUntil.Add(time.Second) // ban anterior expiró
		}
		s.RecordEvent(ip, "canary")
		if len(bans) != i+1 {
			t.Fatalf("ban #%d no disparó (%d bans)", i+1, len(bans))
		}
		wantTTL := time.Duration(100*m) * time.Second
		if got := bans[i].until.Sub(now); got != wantTTL {
			t.Fatalf("ban #%d TTL %v, esperaba %v (×%d)", i+1, got, wantTTL, m)
		}
		if want := "streak=" + string(rune('1'+i)); !strings.Contains(bans[i].reason, want) {
			t.Fatalf("ban #%d reason sin %q: %q", i+1, want, bans[i].reason)
		}
		prevUntil = bans[i].until
	}
}

// TestBanStreakSeededFromWarm: un warm score que ya cruza ban_score
// implica historial de ban → el primer ban local sale escalado
// (×2). Warm bajo no siembra racha → TTL base.
func TestBanStreakSeededFromWarm(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var untils []time.Time
	s := New(Thresholds{
		TarpitScore: 65, BanScore: 85, BanSeconds: 100,
		GlobalRPS: 400, Decay: 0.92,
	}, func(_ string, until time.Time, _ float64, _ string) {
		untils = append(untils, until)
	})
	s.now = func() time.Time { return now }

	// warm 90 ≥ ban_score → historial → primer ban ya ×2
	s.SeedScore("8.8.8.1", 90)
	s.RecordEvent("8.8.8.1", "rate") // 90+8=98 ≥85 → ban
	if len(untils) != 1 {
		t.Fatalf("ban no disparó: %d", len(untils))
	}
	if got := untils[0].Sub(now); got != 200*time.Second {
		t.Fatalf("streak sembrado debió dar TTL ×2: %v", got)
	}

	// warm bajo → sin racha → TTL base ×1
	s.SeedScore("8.8.8.2", 50)
	s.RecordEvent("8.8.8.2", "canary")
	if len(untils) != 2 {
		t.Fatalf("segundo ban no disparó: %d", len(untils))
	}
	if got := untils[1].Sub(now); got != 100*time.Second {
		t.Fatalf("sin historial debió ser TTL base: %v", got)
	}
}

func TestScoreKeyNormalization(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":        "203.0.113.7",
		"2001:db8:aaaa:bbbb:1111:2222:3333:4444": "2001:db8:aaaa:bbbb::/64",
		"2001:db8:aaaa:bbbb:ffff::1":             "2001:db8:aaaa:bbbb::/64",
		"2001:db8:aaaa:bbbc::1":                  "2001:db8:aaaa:bbbc::/64",
		"2001:db8:aaaa:bbbb::/64":                "2001:db8:aaaa:bbbb::/64",
		"::ffff:203.0.113.7":  "203.0.113.7",
		"::ffff:cb00:7107":    "203.0.113.7",
		"no-es-ip":            "no-es-ip",
	}
	for in, want := range cases {
		if got := ScoreKey(in); got != want {
			t.Fatalf("ScoreKey(%q)=%q, esperaba %q", in, got, want)
		}
	}
}

// TestIPv6RotationSharesScore: rotar el interface identifier dentro de
// una /64 no resetea el score; otra /64 arranca independiente.
func TestIPv6RotationSharesScore(t *testing.T) {
	s := testSentinel(nil)
	s.AddScore("2001:db8:aaaa:bbbb::1", 40)
	if got := s.Score("2001:db8:aaaa:bbbb::ffff"); got != 40 {
		t.Fatalf("otra dirección del mismo /64 no comparte score: %.1f", got)
	}
	key := "2001:db8:aaaa:bbbb::/64"
	if len(s.ips) != 1 || s.ips[key] == nil {
		t.Fatalf("estado no quedó agregado en %s: %+v", key, s.ips)
	}
	s.AddScore("2001:db8:aaaa:bbbc::1", 10)
	if got := s.Score("2001:db8:aaaa:bbbb::2"); got != 40 {
		t.Fatalf("otra /64 contaminó el score original: %.1f", got)
	}
	if got := s.Score("2001:db8:aaaa:bbbc::2"); got != 10 {
		t.Fatalf("la segunda /64 no es independiente: %.1f", got)
	}
}

// TestIPv6BanCoversRotating64: el ban se reporta por /64 y cualquier
// address rotation dentro de ella cae en ban_active; una /64 vecina no.
func TestIPv6BanCoversRotating64(t *testing.T) {
	var banned []string
	s := testSentinel(func(ip string, _ time.Time, _ float64, _ string) {
		banned = append(banned, ip)
	})
	s.RecordEvent("2001:db8:aaaa:bbbb::1", "canary")
	want := "2001:db8:aaaa:bbbb::/64"
	if len(banned) != 1 || banned[0] != want {
		t.Fatalf("ban v6 no salió por /64: %v", banned)
	}
	v := s.Analyze(okReq("2001:db8:aaaa:bbbb::2"))
	if v.Action != ActionTarpit || v.Reason != "ban_active" {
		t.Fatalf("rotation dentro del /64 evadió el ban: %+v", v)
	}
	v = s.Analyze(okReq("2001:db8:aaaa:bbbc::2"))
	if v.Reason == "ban_active" {
		t.Fatalf("ban de una /64 alcanzó otra /64: %+v", v)
	}
}

// TestIPv4ScoringUnaffected: v4 sigue por dirección individual.
func TestIPv4ScoringUnaffected(t *testing.T) {
	var banned []string
	s := testSentinel(func(ip string, _ time.Time, _ float64, _ string) {
		banned = append(banned, ip)
	})
	s.RecordEvent("192.0.2.10", "canary")
	if len(banned) != 1 || banned[0] != "192.0.2.10" {
		t.Fatalf("ban v4 no quedó individual: %v", banned)
	}
	if v := s.Analyze(okReq("192.0.2.10")); v.Reason != "ban_active" {
		t.Fatalf("la IP baneada no quedó activa: %+v", v)
	}
	if v := s.Analyze(okReq("192.0.2.11")); v.Reason == "ban_active" {
		t.Fatalf("vecino v4 heredó un ban individual: %+v", v)
	}
}

// TestIPv4MappedScoring: ::ffff:a.b.c.d comparte identidad con la v4
// canonical — jamás se colapsa en un /64 v6 artificial.
func TestIPv4MappedScoring(t *testing.T) {
	var banned []string
	s := testSentinel(func(ip string, _ time.Time, _ float64, _ string) {
		banned = append(banned, ip)
	})
	s.RecordEvent("::ffff:192.0.2.10", "canary")
	if len(banned) != 1 || banned[0] != "192.0.2.10" {
		t.Fatalf("v4-mapped no baneó como v4 canonical: %v", banned)
	}
	if v := s.Analyze(okReq("192.0.2.10")); v.Reason != "ban_active" {
		t.Fatalf("v4 canonical no comparte el ban mapped: %+v", v)
	}
	if v := s.Analyze(okReq("::ffff:192.0.2.11")); v.Reason == "ban_active" {
		t.Fatalf("otra v4 mapped heredó el ban: %+v", v)
	}
}

func TestIPv6SeedScoreNormalized(t *testing.T) {
	s := testSentinel(nil)
	s.SeedScore("2001:db8:aaaa:bbbb::1", 50)
	if got := s.Score("2001:db8:aaaa:bbbb::99"); got != 50 {
		t.Fatalf("seed por host no cubrió la /64: %.1f", got)
	}
	s.SeedScore("2001:db8:aaaa:bbbb::/64", 70)
	if got := s.Score("2001:db8:aaaa:bbbb::99"); got != 70 {
		t.Fatalf("seed ya normalizada no subió la /64: %.1f", got)
	}
}

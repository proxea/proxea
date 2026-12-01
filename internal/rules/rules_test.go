package rules

import (
	"fmt"
	"testing"
)

func TestCompile_SkipsBadRules(t *testing.T) {
	s := Compile([]Rule{
		{ID: 1, Kind: "signature", Pattern: "(bad", Action: "deny", Enabled: 1},
		{ID: 2, Kind: "alien", Pattern: "x", Action: "deny", Enabled: 1},
		{ID: 3, Kind: "ua", Pattern: "curl", Action: "volar", Enabled: 1},
		{ID: 4, Kind: "ua", Pattern: "curl", Action: "deny", Enabled: 0}, // off
		{ID: 5, Kind: "ua", Pattern: "curl", Action: "deny", Enabled: 1},
	})
	if len(s.rules) != 1 {
		t.Fatalf("quedaron %d reglas, esperaba 1", len(s.rules))
	}
}

func TestEval_Kinds(t *testing.T) {
	s := Compile([]Rule{
		{ID: 10, Kind: "ua", Pattern: "sqlmap", Action: "deny", Enabled: 1},
		{ID: 11, Kind: "method", Pattern: "TRACE", Action: "deny", Enabled: 1},
		{ID: 12, Kind: "geo", Pattern: "KP", Action: "deny", Enabled: 1},
		{ID: 13, Kind: "asn", Pattern: "badhost", Action: "tarpit", Enabled: 1},
		{ID: 14, Kind: "signature", Pattern: `\bwp-login`, Action: "score:+25", Enabled: 1},
	})

	if v := s.Eval(ReqCtx{URI: "/", Method: "GET", UA: "sqlmap/1.5"}); !v.Matched || v.RuleID != 10 {
		t.Fatalf("ua rule no pego: %+v", v)
	}
	if v := s.Eval(ReqCtx{URI: "/", Method: "trace"}); !v.Matched || v.RuleID != 11 {
		t.Fatalf("method rule no pego: %+v", v)
	}
	if v := s.Eval(ReqCtx{URI: "/", Method: "GET", Country: "kp"}); !v.Matched || v.RuleID != 12 {
		t.Fatalf("geo rule no pego: %+v", v)
	}
	if v := s.Eval(ReqCtx{URI: "/", Method: "GET", ASN: "BadHost Inc."}); !v.Matched || v.RuleID != 13 || v.Action != "tarpit" {
		t.Fatalf("asn rule no pego: %+v", v)
	}
	if v := s.Eval(ReqCtx{URI: "/wp-login.php", Method: "POST"}); !v.Matched || v.Action != "score" || v.Score != 25 {
		t.Fatalf("score rule: %+v", v)
	}
	if v := s.Eval(ReqCtx{URI: "/", Method: "GET", UA: "Mozilla"}); v.Matched {
		t.Fatalf("matcheo de mas: %+v", v)
	}
}

func TestEval_OrderAndNil(t *testing.T) {
	var nilSet *Set
	if v := nilSet.Eval(ReqCtx{}); v.Matched {
		t.Fatal("set nil matcheo")
	}
	s := Compile([]Rule{
		{ID: 20, Kind: "ua", Pattern: "x", Action: "deny", Enabled: 1},
		{ID: 21, Kind: "ua", Pattern: "x", Action: "allow", Enabled: 1},
	})
	if v := s.Eval(ReqCtx{UA: "x"}); v.RuleID != 20 {
		t.Fatalf("orden roto: %+v", v)
	}
}

func TestEval_SamplePctDeterministic(t *testing.T) {
	s := Compile([]Rule{
		{ID: 30, Kind: "signature", Pattern: ".*", Action: "deny",
			Enabled: 1, SamplePct: 50},
	})
	// el bucket es fnv1a(ip)%100 — busco una IP dentro y otra fuera
	var inIP, outIP string
	for i := 0; i < 10000 && (inIP == "" || outIP == ""); i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		if s.Eval(ReqCtx{URI: "/x", IP: ip}).Matched {
			inIP = ip
		} else {
			outIP = ip
		}
	}
	if inIP == "" || outIP == "" {
		t.Fatal("sample 50 debió partir las IPs en dos grupos")
	}
	// determinista: misma IP → mismo resultado siempre
	for i := 0; i < 5; i++ {
		if !s.Eval(ReqCtx{URI: "/x", IP: inIP}).Matched {
			t.Fatalf("IP %s cambió de bucket", inIP)
		}
		if s.Eval(ReqCtx{URI: "/x", IP: outIP}).Matched {
			t.Fatalf("IP %s cambió de bucket", outIP)
		}
	}
	// 0/ausente = siempre aplica; 100 también
	all := Compile([]Rule{
		{ID: 31, Kind: "signature", Pattern: ".*", Action: "deny", Enabled: 1},
		{ID: 32, Kind: "ua", Pattern: "z", Action: "deny", Enabled: 1, SamplePct: 100},
	})
	if !all.Eval(ReqCtx{URI: "/y", IP: outIP}).Matched {
		t.Fatal("sample ausente debió aplicar a toda IP")
	}
	// IP vacía: bucket fijo pero no crashea
	_ = s.Eval(ReqCtx{URI: "/x"})
}

func TestEval_RatePerMin(t *testing.T) {
	s := Compile([]Rule{
		{ID: 40, Kind: "rate", Pattern: `^/api/login`, Action: "rate:5/min", Enabled: 1},
	})
	v := s.Eval(ReqCtx{URI: "/api/login", IP: "1.2.3.4"})
	if !v.Matched || v.Action != "rate" || v.RatePerMin != 5 || v.RuleID != 40 {
		t.Fatalf("rate verdict mal: %+v", v)
	}
	if v := s.Eval(ReqCtx{URI: "/otra", IP: "1.2.3.4"}); v.Matched {
		t.Fatal("rate no debió matchear otra ruta")
	}
}

func TestCompile_RateValidation(t *testing.T) {
	s := Compile([]Rule{
		// action rate:N/min solo vale con kind=rate
		{ID: 41, Kind: "signature", Pattern: "x", Action: "rate:5/min", Enabled: 1},
		// unidades/valores malos se descartan
		{ID: 42, Kind: "rate", Pattern: "x", Action: "rate:5/sec", Enabled: 1},
		{ID: 43, Kind: "rate", Pattern: "x", Action: "rate:0/min", Enabled: 1},
		{ID: 44, Kind: "rate", Pattern: "x", Action: "rate:abc/min", Enabled: 1},
		// kind=rate con action deny sigue valiendo (regex + deny normal)
		{ID: 45, Kind: "rate", Pattern: "x", Action: "deny", Enabled: 1},
	})
	if s.Len() != 1 {
		t.Fatalf("validación rate: quedaron %d reglas, esperaba 1", s.Len())
	}
}

func TestHolder_Swap(t *testing.T) {
	h := &Holder{}
	if h.Get() != nil {
		t.Fatal("holder nuevo no es nil")
	}
	h.Put(Compile([]Rule{
		{ID: 1, Kind: "ua", Pattern: "bot", Action: "deny", Enabled: 1},
	}))
	if v := h.Get().Eval(ReqCtx{UA: "badbot"}); !v.Matched {
		t.Fatal("holder.Get tras Put no matchea")
	}
}

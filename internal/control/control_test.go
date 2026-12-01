package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newSrv(t *testing.T, h http.HandlerFunc) (*httptest.Server, *Client) {
	srv := httptest.NewServer(h)
	return srv, New(srv.URL, "acme", "tok123")
}

func TestPullConfig(t *testing.T) {
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/edges/acme/config" {
			t.Errorf("path raro: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok123" {
			t.Errorf("auth mal: %q", r.Header.Get("Authorization"))
		}
		json.NewEncoder(w).Encode(map[string]any{
			"tenant": "acme",
			"rules": []map[string]any{
				{"id": 1, "kind": "ua", "pattern": "x", "action": "deny", "enabled": 1},
			},
			"feeds": []any{},
			"ts":    12345,
		})
	})
	defer srv.Close()

	cfg, err := c.PullConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tenant != "acme" || len(cfg.Rules) != 1 || cfg.TS != 12345 {
		t.Fatalf("config mal parseado: %+v", cfg)
	}
}

func TestReportBan(t *testing.T) {
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("ip") != "1.2.3.4" || q.Get("reason") != "sqli" ||
			q.Get("score") == "" || q.Get("until") == "" {
			t.Errorf("ban params: %s", q)
		}
		if r.Header.Get("Authorization") != "Bearer tok123" {
			t.Errorf("sin bearer")
		}
		w.Write([]byte(`{"status":"ok"}`))
	})
	defer srv.Close()

	if err := c.ReportBan("1.2.3.4", "sqli", 92, time.Unix(1800000000, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestReportEvent(t *testing.T) {
	var gotBody map[string]any
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/events" || r.URL.Query().Get("tenant") != "acme" {
			t.Errorf("events mal: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer tok123" {
			t.Errorf("events sin bearer")
		}
		json.NewDecoder(r.Body).Decode(&gotBody)
		w.Write([]byte(`{"status":"ok"}`))
	})
	defer srv.Close()

	err := c.ReportEvent(map[string]any{"ip": "5.5.5.5", "decision": "deny"})
	if err != nil {
		t.Fatal(err)
	}
	if gotBody["ip"] != "5.5.5.5" {
		t.Fatalf("body events: %v", gotBody)
	}
}

func TestPullConfigOptionalFields(t *testing.T) {
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"tenant": "acme",
			"rules":  []any{},
			"ts":     1,
			"allowlist": []map[string]any{
				{"cidr": "10.0.0.0/8", "note": "office"},
			},
			"warm": []map[string]any{
				{"ip": "6.6.6.6", "score": 55.5},
			},
		})
	})
	defer srv.Close()
	cfg, err := c.PullConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Allowlist) != 1 || cfg.Allowlist[0].CIDR != "10.0.0.0/8" {
		t.Fatalf("allowlist mal: %+v", cfg.Allowlist)
	}
	if len(cfg.Warm) != 1 || cfg.Warm[0].IP != "6.6.6.6" || cfg.Warm[0].Score != 55.5 {
		t.Fatalf("warm mal: %+v", cfg.Warm)
	}
}

func TestPullConfigWithoutOptionals(t *testing.T) {
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"tenant": "acme", "rules": []any{}, "ts": 1,
		})
	})
	defer srv.Close()
	cfg, err := c.PullConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Allowlist != nil || cfg.Warm != nil {
		t.Fatal("campos ausentes debieron quedar nil")
	}
}

func TestPullConfigVhosts(t *testing.T) {
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"tenant": "acme",
			"rules":  []any{},
			"ts":     1,
			"vhosts": []map[string]any{
				{"domain": "cliente.com", "origin_url": "https://origen.cliente:8443",
					"origin_secret": "px_abc"},
			},
		})
	})
	defer srv.Close()
	cfg, err := c.PullConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Vhosts) != 1 || cfg.Vhosts[0].Domain != "cliente.com" ||
		cfg.Vhosts[0].OriginURL != "https://origen.cliente:8443" ||
		cfg.Vhosts[0].OriginSecret != "px_abc" {
		t.Fatalf("vhosts mal: %+v", cfg.Vhosts)
	}
}

func TestHeartbeat(t *testing.T) {
	var got HeartbeatBody
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/edges/acme/heartbeat" || r.Method != "POST" {
			t.Errorf("heartbeat mal: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok123" {
			t.Errorf("heartbeat sin bearer")
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"status":"ok"}`))
	})
	defer srv.Close()
	err := c.Heartbeat(HeartbeatBody{
		EdgeID: "edge-1", Version: "1.1.0", UptimeS: 120,
		RulesCount: 7, RPS1m: 3.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.EdgeID != "edge-1" || got.RulesCount != 7 || got.RPS1m != 3.5 {
		t.Fatalf("heartbeat body mal: %+v", got)
	}
}

func TestEnroll(t *testing.T) {
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/edges/enroll" {
			t.Errorf("enroll path: %s", r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&gotBody)
		json.NewEncoder(w).Encode(map[string]string{"edge_token": "tok-nuevo"})
	}))
	defer srv.Close()
	tok, err := Enroll(srv.URL, "acme", "enroll-secret", "edge-9")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "tok-nuevo" {
		t.Fatalf("token mal: %q", tok)
	}
	if gotBody["tenant"] != "acme" || gotBody["enroll_token"] != "enroll-secret" ||
		gotBody["edge_id"] != "edge-9" {
		t.Fatalf("enroll body mal: %v", gotBody)
	}
}

func TestEnrollRetryAndFail(t *testing.T) {
	fails := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fails++
		if fails < 3 {
			w.WriteHeader(500)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"edge_token": "ok"})
	}))
	defer srv.Close()
	// 2 fallos → el tercer intento recupera
	oldSleep := enrollSleep
	enrollSleep = func(time.Duration) {}
	defer func() { enrollSleep = oldSleep }()
	tok, err := Enroll(srv.URL, "acme", "k", "e")
	if err != nil || tok != "ok" {
		t.Fatalf("enroll retry: tok=%q err=%v", tok, err)
	}
	if fails != 3 {
		t.Fatalf("intentos=%d esperaba 3", fails)
	}
}

func TestFailures(t *testing.T) {
	srv, c := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	})
	defer srv.Close()
	if _, err := c.PullConfig(); err == nil {
		t.Fatal("pull 401 sin error")
	}
	if err := c.ReportBan("1.1.1.1", "x", 1, time.Now()); err == nil {
		t.Fatal("ban 401 sin error")
	}
}

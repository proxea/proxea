"""Tests del control plane — TestClient in-memory, sin levantar uvicorn."""
import os
import socket
import tempfile

os.environ["PROXEA_DB"] = tempfile.mktemp(suffix=".db")
os.environ["PROXEA_ADMIN_TOKEN"] = "test-admin"

from fastapi.testclient import TestClient

import egress
import main

client = TestClient(main.app)
ADMIN = {"Authorization": "Bearer test-admin"}


# ---------- helpers de red falsa para egress/verify ----------

def mock_dns_publico(monkeypatch, ip="93.184.216.34"):
    """getaddrinfo que resuelve todo host a una IP pública fija."""
    def fake_gai(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)


def mock_dns_a(monkeypatch, ip):
    """getaddrinfo que resuelve todo host a la IP dada (ej. 127.0.0.1)."""
    mock_dns_publico(monkeypatch, ip)


class _FakeHTTPResp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status = status
        self._body = body
        self._headers = headers or {}

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]

    def getheader(self, name):
        return self._headers.get(name.lower()) or self._headers.get(name)


class _FakeHTTPConn:
    """HTTPConnection falsa — class attrs configuran respuesta y captura."""
    next_resp = None          # _FakeHTTPResp a devolver
    raise_on = None           # excepción a lanzar en request
    captured = []             # (host_ip, port, method, path, headers)

    def __init__(self, host, port=None, timeout=None, **k):
        self.host = host
        self.port = port

    def request(self, method, path, headers=None):
        _FakeHTTPConn.captured.append((self.host, self.port, method, path, headers or {}))
        if _FakeHTTPConn.raise_on is not None:
            raise _FakeHTTPConn.raise_on

    def getresponse(self):
        return _FakeHTTPConn.next_resp

    def close(self):
        pass


def mock_http(monkeypatch, resp=None, raise_on=None):
    """Pincha http.client.HTTPConnection con la falsa y resetea captura."""
    _FakeHTTPConn.next_resp = resp
    _FakeHTTPConn.raise_on = raise_on
    _FakeHTTPConn.captured = []
    import http.client
    monkeypatch.setattr(http.client, "HTTPConnection", _FakeHTTPConn)
    return _FakeHTTPConn.captured


def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_tenant_and_edge_auth():
    r = client.post("/v1/tenants", params={"id": "t1", "name": "Test"}, headers=ADMIN)
    assert r.status_code == 200
    token = r.json()["edge_token"]

    # edge reporta ban con su token
    edge = {"Authorization": f"Bearer {token}"}
    r = client.post("/v1/edges/t1/ban",
                    params={"ip": "1.2.3.4", "reason": "sqlmap", "score": 90, "until": 9999999999},
                    headers=edge)
    assert r.status_code == 200

    # token incorrecto → 401
    r = client.post("/v1/edges/t1/ban",
                    params={"ip": "1.2.3.4", "reason": "x", "score": 1, "until": 1},
                    headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401


def test_rules_flow():
    r = client.post("/v1/rules",
                    params={"tenant": "t1", "kind": "ua", "pattern": "sqlmap",
                            "action": "deny"}, headers=ADMIN)
    assert r.status_code == 200
    rid = r.json()["id"]

    r = client.get("/v1/rules", params={"tenant": "t1"}, headers=ADMIN)
    assert any(x["id"] == rid for x in r.json()["rules"])

    r = client.post(f"/v1/rules/{rid}/toggle",
                    params={"enabled": "false"}, headers=ADMIN)
    assert r.status_code == 200


def test_no_admin_token_denies():
    r = client.get("/v1/bans", headers={"Authorization": "Bearer x"})
    assert r.status_code == 401


def test_tenants_list_and_unban():
    r = client.post("/v1/tenants", params={"id": "t3", "name": "Panel"}, headers=ADMIN)
    token = r.json()["edge_token"]
    edge = {"Authorization": f"Bearer {token}"}

    # lista de tenants (sin edge_token expuesto)
    r = client.get("/v1/tenants", headers=ADMIN)
    assert r.status_code == 200
    t3 = [t for t in r.json()["tenants"] if t["id"] == "t3"][0]
    assert "edge_token" not in t3

    # ban + unban
    client.post("/v1/edges/t3/ban",
                params={"ip": "5.6.7.8", "reason": "test", "score": 99,
                        "until": 9999999999}, headers=edge)
    bans = client.get("/v1/bans", headers=ADMIN).json()["bans"]
    bid = [b for b in bans if b["ip"] == "5.6.7.8"][0]["id"]
    r = client.post(f"/v1/bans/{bid}/unban", headers=ADMIN)
    assert r.status_code == 200
    bans2 = [b["ip"] for b in client.get("/v1/bans", headers=ADMIN).json()["bans"]]
    assert "5.6.7.8" not in bans2


def test_public_status_no_auth_no_pii():
    r = client.post("/v1/tenants", params={"id": "t2", "name": "Pub"}, headers=ADMIN)
    token = r.json()["edge_token"]
    edge = {"Authorization": f"Bearer {token}"}
    client.post("/v1/edges/t2/ban",
                params={"ip": "10.20.30.40", "reason": "sqlmap", "score": 95,
                        "until": 9999999999}, headers=edge)
    client.post("/v1/events",
                params={"tenant": "t2"},
                json={"ip": "10.20.30.40", "method": "GET", "path": "/x",
                      "decision": "deny", "reason": "signature", "score": 95},
                headers=edge)

    r = client.get("/v1/public/status")  # sin Authorization
    assert r.status_code == 200
    j = r.json()
    assert j["ok"] and j["bans_active"] >= 1
    assert j["events_per_hour"] >= 1
    # IP enmascarada en el feed público
    assert all("10.20.30.40" not in e["text"] for e in j["recent_events"])
    assert any("10.20.x.x" in e["text"] for e in j["recent_events"])


# ---------------- features V2 ----------------


def test_heartbeat_edges_online():
    r = client.post("/v1/tenants", params={"id": "th", "name": "HB"}, headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}

    r = client.post("/v1/edges/th/heartbeat",
                    json={"edge_id": "e1", "version": "0.2.0", "uptime_s": 61,
                          "rules_count": 3, "rps_1m": 1.5}, headers=edge)
    assert r.status_code == 200

    r = client.get("/v1/edges", params={"tenant": "th"}, headers=ADMIN)
    edges = r.json()["edges"]
    assert any(e["edge_id"] == "e1" and e["online"] for e in edges)

    # public/status deriva edges_online de heartbeats, no de eventos
    st = client.get("/v1/public/status").json()
    assert st["edges_online"] >= 1


def test_rbac_viewer_cannot_mutate():
    r = client.post("/v1/tokens", json={"role": "viewer", "label": "v1"},
                    headers=ADMIN)
    assert r.status_code == 200
    vtok = r.json()["token"]
    viewer = {"Authorization": f"Bearer {vtok}"}

    # viewer lee
    assert client.get("/v1/rules", params={"tenant": "t1"},
                      headers=viewer).status_code == 200
    # viewer NO muta rules (requiere operator)
    r = client.post("/v1/rules",
                    params={"tenant": "t1", "kind": "ua", "pattern": "x",
                            "action": "deny"}, headers=viewer)
    assert r.status_code == 403
    # viewer NO crea tokens (requiere admin)
    assert client.post("/v1/tokens", json={"role": "viewer"},
                       headers=viewer).status_code == 403
    # ni audit
    assert client.get("/v1/audit", headers=viewer).status_code == 403

    # ?token= NO se acepta (S5): los tokens en query quedan en logs,
    # historial del browser y referers. Solo Bearer.
    r = client.get("/v1/events", params={"token": vtok})
    assert r.status_code == 401
    # con Bearer sí
    r = client.get("/v1/events", headers={"Authorization": f"Bearer {vtok}"})
    assert r.status_code == 200

    # GET /v1/tokens jamás expone el token
    lst = client.get("/v1/tokens", headers=ADMIN).json()["tokens"]
    assert all("token" not in t for t in lst)
    tid = [t for t in lst if t["label"] == "v1"][0]["id"]
    assert client.delete(f"/v1/tokens/{tid}", headers=ADMIN).status_code == 200
    # token borrado ya no autentica
    assert client.get("/v1/rules", params={"tenant": "t1"},
                      headers=viewer).status_code == 401


def test_token_ttl_expires():
    """expires_in_s time-boxea el token: vencido → unauthorized como si no
    existiera (mismo 401, sin leak de que existió)."""
    import main as _m
    import time as _t
    # token que expira en 60s → funciona
    r = client.post("/v1/tokens",
                    json={"role": "viewer", "label": "ttl-ok",
                          "expires_in_s": 60},
                    headers=ADMIN)
    assert r.status_code == 200, r.text
    d = r.json()
    assert "expires_at" in d and d["expires_at"] > int(_t.time())
    tok = d["token"]
    assert client.get("/v1/rules", params={"tenant": "t1"},
                      headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    # forzar vencimiento: expires_at en el pasado directo a la DB
    _m.db.add_admin_token("expired-tok", "viewer", "ttl-dead",
                          expires_at=int(_t.time()) - 1)
    assert client.get("/v1/rules", params={"tenant": "t1"},
                      headers={"Authorization": "Bearer expired-tok"}
                      ).status_code == 401
    # expires_in_s inválido → 400
    assert client.post("/v1/tokens",
                       json={"role": "viewer", "expires_in_s": -5},
                       headers=ADMIN).status_code == 400
    # lista muestra expires_at sin exponer el token
    lst = client.get("/v1/tokens", headers=ADMIN).json()["tokens"]
    row = [t for t in lst if t["label"] == "ttl-ok"][0]
    assert row["expires_at"] and "token" not in row


def test_simulate():
    client.post("/v1/tenants", params={"id": "tsim", "name": "Sim"}, headers=ADMIN)
    client.post("/v1/rules",
                params={"tenant": "tsim", "kind": "ua", "pattern": "sqlmap",
                        "action": "deny"}, headers=ADMIN)
    client.post("/v1/rules",
                params={"tenant": "tsim", "kind": "signature",
                        "pattern": r"\.\.", "action": "score:+30"},
                headers=ADMIN)

    r = client.post("/v1/simulate",
                    json={"tenant": "tsim", "ip": "9.9.9.9", "method": "GET",
                          "path": "/a", "ua": "sqlmap/1.0"}, headers=ADMIN)
    j = r.json()
    assert j["verdict"] == "deny" and j["matched_rule_id"]

    r = client.post("/v1/simulate",
                    json={"tenant": "tsim", "ip": "9.9.9.9", "method": "GET",
                          "path": "/../etc", "ua": "ok"}, headers=ADMIN)
    j = r.json()
    assert j["verdict"] == "score" and j["score_delta"] == 30

    r = client.post("/v1/simulate",
                    json={"tenant": "tsim", "ip": "9.9.9.9", "method": "GET",
                          "path": "/clean", "ua": "ok"}, headers=ADMIN)
    j = r.json()
    assert j["verdict"] == "pass" and j["matched_rule_id"] is None

    # viewer no puede simular (requiere operator)
    assert client.post("/v1/simulate", json={"tenant": "tsim"}).status_code == 401


def test_allowlist_in_config_pull():
    r = client.post("/v1/tenants", params={"id": "tal", "name": "AL"}, headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}

    r = client.post("/v1/allowlist",
                    json={"tenant": "tal", "cidr": "10.0.0.0/8", "note": "corp"},
                    headers=ADMIN)
    assert r.status_code == 200 and r.json()["id"]

    lst = client.get("/v1/allowlist", params={"tenant": "tal"},
                     headers=ADMIN).json()["allowlist"]
    assert any(a["cidr"] == "10.0.0.0/8" for a in lst)

    cfg = client.get("/v1/edges/tal/config", headers=edge).json()
    assert any(a["cidr"] == "10.0.0.0/8" for a in cfg["allowlist"])
    assert "warm" in cfg

    aid = lst[0]["id"]
    assert client.delete(f"/v1/allowlist/{aid}", headers=ADMIN).status_code == 200
    assert client.get("/v1/allowlist", params={"tenant": "tal"},
                      headers=ADMIN).json()["allowlist"] == []


def test_warm_reputation():
    r = client.post("/v1/tenants", params={"id": "trep", "name": "Rep"},
                    headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}

    for i in range(2):
        client.post("/v1/edges/trep/ban",
                    params={"ip": "3.3.3.3", "reason": f"r{i}", "score": 50,
                            "until": 9999999999}, headers=edge)
    cfg = client.get("/v1/edges/trep/config", headers=edge).json()
    w = [w for w in cfg["warm"] if w["ip"] == "3.3.3.3"]
    assert w and w[0]["score"] == 40  # min(60, 20 * 2 bans)


def test_sample_pct():
    client.post("/v1/tenants", params={"id": "tsp", "name": "SP"}, headers=ADMIN)
    r = client.post("/v1/rules",
                    params={"tenant": "tsp", "kind": "ua", "pattern": "x",
                            "action": "deny", "sample_pct": 25}, headers=ADMIN)
    rid = r.json()["id"]
    rule = [x for x in client.get("/v1/rules", params={"tenant": "tsp"},
                                 headers=ADMIN).json()["rules"]
            if x["id"] == rid][0]
    assert rule["sample_pct"] == 25

    # default 100
    r = client.post("/v1/rules",
                    params={"tenant": "tsp", "kind": "ua", "pattern": "y",
                            "action": "deny"}, headers=ADMIN)
    rid2 = r.json()["id"]
    rule2 = [x for x in client.get("/v1/rules", params={"tenant": "tsp"},
                                  headers=ADMIN).json()["rules"]
             if x["id"] == rid2][0]
    assert rule2["sample_pct"] == 100


def test_edge_enroll():
    r = client.post("/v1/tenants", params={"id": "ten", "name": "En"}, headers=ADMIN)
    enroll = r.json()["enroll_token"]

    r = client.post("/v1/edges/enroll",
                    json={"tenant": "ten", "enroll_token": enroll,
                          "edge_id": "edge-a"})
    assert r.status_code == 200
    etok = r.json()["edge_token"]

    # el edge_token enrolado sirve para heartbeat y config
    edge = {"Authorization": f"Bearer {etok}"}
    assert client.post("/v1/edges/ten/heartbeat",
                       json={"edge_id": "edge-a"}, headers=edge).status_code == 200
    assert client.get("/v1/edges/ten/config", headers=edge).status_code == 200

    # enroll_token malo → 401
    assert client.post("/v1/edges/enroll",
                       json={"tenant": "ten", "enroll_token": "bad",
                             "edge_id": "e2"}).status_code == 401

    # enroll_token nunca sale en el listado de tenants
    t = [x for x in client.get("/v1/tenants", headers=ADMIN).json()["tenants"]
         if x["id"] == "ten"][0]
    assert "enroll_token" not in t and "edge_token" not in t


def test_stats_summary_and_timeseries():
    r = client.post("/v1/tenants", params={"id": "tst", "name": "ST"}, headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}
    for _ in range(3):
        client.post("/v1/events", params={"tenant": "tst"},
                    json={"ip": "1.1.1.1", "method": "GET", "path": "/p",
                          "decision": "deny", "reason": "sig", "score": 10},
                    headers=edge)

    s = client.get("/v1/stats/summary", params={"tenant": "tst", "hours": 24},
                   headers=ADMIN).json()
    assert s["events_total"] == 3
    assert s["by_decision"]["deny"] == 3
    assert s["top_ips"][0]["ip"] == "1.1.1.1" and s["top_ips"][0]["n"] == 3
    assert s["avg_score"] == 10

    ts = client.get("/v1/stats/timeseries",
                    params={"tenant": "tst", "hours": 24}, headers=ADMIN).json()
    assert sum(b["n"] for b in ts["buckets"]) == 3
    assert sum(b["deny"] for b in ts["buckets"]) == 3


def test_manual_ban_and_audit():
    client.post("/v1/tenants", params={"id": "tmb", "name": "MB"}, headers=ADMIN)
    r = client.post("/v1/bans",
                    json={"tenant": "tmb", "ip": "8.8.8.8", "reason": "manual",
                          "until": 9999999999, "note": "via panel"},
                    headers=ADMIN)
    assert r.status_code == 200 and r.json()["id"]

    bans = client.get("/v1/bans", params={"tenant": "tmb"},
                      headers=ADMIN).json()["bans"]
    assert any(b["ip"] == "8.8.8.8" for b in bans)

    aud = client.get("/v1/audit", headers=ADMIN).json()["audit"]
    assert any(a["action"] == "ban.create" for a in aud)
    # ningún token aparece en el audit trail
    assert all("Bearer" not in (a["detail"] or "") for a in aud)


def test_metrics_no_auth_no_ips():
    r = client.get("/metrics")
    assert r.status_code == 200
    body = r.text
    assert "proxea_bans_active" in body
    assert "proxea_edges_online" in body
    assert "proxea_events_hour" in body
    # sin IPs en las métricas
    assert "10.20.30.40" not in body and "8.8.8.8" not in body


def test_alerts_config_and_ban_storm(monkeypatch):
    r0 = client.post("/v1/tenants", params={"id": "tal2", "name": "A2"}, headers=ADMIN)
    edge_tok = r0.json()["edge_token"]  # plaintext solo existe al crear (S7)
    # el test usa una URL interna de propósito: ejerce el opt-in explícito
    # (PROXEA_WEBHOOK_ALLOW_PRIVATE) — sin él debe rechazarse (ver test SSRF)
    monkeypatch.setattr(main, "_WEBHOOK_ALLOW_PRIVATE", True)
    r = client.post("/v1/alerts/config",
                    json={"tenant": "tal2",
                          "webhook_url": "http://127.0.0.1:9/hook",
                          "kinds": "ban_storm"}, headers=ADMIN)
    assert r.status_code == 200
    lst = client.get("/v1/alerts/config", params={"tenant": "tal2"},
                     headers=ADMIN).json()["alerts"]
    assert lst and lst[0]["webhook_url"].endswith("/hook")

    sent = []
    monkeypatch.setattr(main, "_post_webhook",
                        lambda url, payload: sent.append(payload))

    edge = {"Authorization": f"Bearer {edge_tok}"}
    for i in range(6):
        client.post("/v1/edges/tal2/ban",
                    params={"ip": f"7.7.7.{i}", "reason": "s", "score": 10,
                            "until": 9999999999}, headers=edge)

    main.check_alerts()
    assert any(p["kind"] == "ban_storm" and p["tenant"] == "tal2" for p in sent)

    # cooldown: mismo kind+tenant no repite en <30min
    sent.clear()
    main.check_alerts()
    assert not any(p["tenant"] == "tal2" for p in sent)


def test_event_score_key_ipv6_visible():
    r = client.post("/v1/tenants", params={"id": "tv6", "name": "V6"}, headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}
    cases = [
        ("2001:db8:aaaa:bbbb::9", "2001:db8:aaaa:bbbb::/64"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("203.0.113.10", None),
    ]
    for ip, _want in cases:
        client.post("/v1/events", params={"tenant": "tv6"},
                    json={"ip": ip, "method": "GET", "path": "/v6",
                          "decision": "allow", "reason": "test", "score": 1},
                    headers=edge)

    events = client.get("/v1/events", params={"tenant": "tv6"},
                        headers=ADMIN).json()["events"]
    for ip, want in cases:
        row = next(e for e in events if e["ip"] == ip)
        assert row["score_key"] == want
        # la address individual sigue visible; la clave no la reemplaza
        assert row["ip"] == ip


def test_event_observed_flag_persisted():
    r = client.post("/v1/tenants", params={"id": "tobs", "name": "Obs"}, headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}
    client.post("/v1/events", params={"tenant": "tobs"},
                json={"ip": "5.5.5.5", "method": "GET", "path": "/.env",
                      "decision": "deny", "reason": "honeypot:env",
                      "score": 20, "observed": True},
                headers=edge)
    client.post("/v1/events", params={"tenant": "tobs"},
                json={"ip": "5.5.5.6", "method": "GET", "path": "/ok",
                      "decision": "allow", "reason": "ok", "score": 0},
                headers=edge)

    events = client.get("/v1/events", params={"tenant": "tobs"},
                        headers=ADMIN).json()["events"]
    obs = next(e for e in events if e["ip"] == "5.5.5.5")
    normal = next(e for e in events if e["ip"] == "5.5.5.6")
    # SQLite guarda el flag como 1; NULL significa outcome real/legacy
    # (el edge omite observed=false por omitempty).
    assert obs["observed"] == 1
    assert normal["observed"] is None


def test_events_stream_sse():
    r = client.post("/v1/tenants", params={"id": "tss", "name": "SS"}, headers=ADMIN)
    edge = {"Authorization": f"Bearer {r.json()['edge_token']}"}
    client.post("/v1/events", params={"tenant": "tss"},
                json={"ip": "2.2.2.2", "method": "GET", "path": "/s",
                      "decision": "allow", "reason": "r", "score": 0},
                headers=edge)

    # SSE con Bearer — el panel consume el stream con fetch+reader,
    # que sí manda headers (no usa EventSource nativo)
    with client.stream("GET", "/v1/events/stream",
                       params={"tenant": "tss"},
                       headers={"Authorization": "Bearer test-admin"}) as resp:
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")
        for line in resp.iter_lines():
            if line.startswith("data:"):
                assert "2.2.2.2" in line
                break

    # ?token= ya no se acepta en el stream tampoco (S5)
    assert client.get("/v1/events/stream",
                      params={"tenant": "tss", "token": "test-admin"}).status_code == 401

    # sin auth → 401
    assert client.get("/v1/events/stream",
                      params={"tenant": "tss"}).status_code == 401


# ---------------- dominios / vhosts (SaaS "asigna tu dominio") ----------------

from types import SimpleNamespace


def _mk_tenant(tid: str) -> dict:
    """Crea tenant y devuelve el header Authorization de su edge."""
    r = client.post("/v1/tenants", params={"id": tid, "name": tid},
                    headers=ADMIN)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['edge_token']}"}


def test_domain_create_instructions():
    _mk_tenant("td1")
    r = client.post("/v1/domains",
                    json={"tenant": "td1",
                          "domain": "https://WWW.Cliente.COM:8080/x",
                          "origin_url": "https://203.0.113.10:8443"},
                    headers=ADMIN)
    assert r.status_code == 200
    j = r.json()
    # normalización: apex, lowercase, sin esquema/puerto/path/www
    assert j["domain"] == "cliente.com"
    assert j["origin_secret"].startswith("px_") and len(j["origin_secret"]) > 20
    assert j["verify_token"].startswith("pxv_")
    assert j["method"] == "file" and j["status"] == "pending"
    assert j["instructions"]["file"]["url"] == \
        "http://cliente.com/.well-known/proxea-verify.txt"
    assert j["instructions"]["file"]["content"] == j["verify_token"]
    assert j["instructions"]["dns"]["record"] == "proxea-verify.cliente.com TXT"
    assert j["instructions"]["dns"]["value"] == j["verify_token"]

    # duplicado mismo tenant → 409
    r2 = client.post("/v1/domains",
                     json={"tenant": "td1", "domain": "cliente.com",
                           "origin_url": "https://203.0.113.10:8443"},
                     headers=ADMIN)
    assert r2.status_code == 409


def test_domain_validation():
    _mk_tenant("tdv")
    base = {"tenant": "tdv", "origin_url": "http://o.local"}
    # IP literal no es dominio asignable
    assert client.post("/v1/domains", json={**base, "domain": "1.2.3.4"},
                       headers=ADMIN).status_code == 400
    # hostname sin TLD / con caracteres inválidos
    assert client.post("/v1/domains", json={**base, "domain": "no_es_dominio"},
                       headers=ADMIN).status_code == 400
    # origin_url: file:// y sin host → 400
    assert client.post("/v1/domains",
                       json={"tenant": "tdv", "domain": "ok.com",
                             "origin_url": "file:///etc/passwd"},
                       headers=ADMIN).status_code == 400
    assert client.post("/v1/domains",
                       json={"tenant": "tdv", "domain": "ok.com",
                             "origin_url": "http://"},
                       headers=ADMIN).status_code == 400
    # method inválido y tenant fantasma
    assert client.post("/v1/domains",
                       json={**base, "domain": "ok.com", "method": "ptr"},
                       headers=ADMIN).status_code == 400
    assert client.post("/v1/domains",
                       json={"tenant": "ghost", "domain": "ok.com",
                             "origin_url": "http://o.local"},
                       headers=ADMIN).status_code == 404


def test_domain_list_masks_secrets():
    _mk_tenant("td2")
    r = client.post("/v1/domains",
                    json={"tenant": "td2", "domain": "a.com",
                          "origin_url": "http://10.0.0.1"},
                    headers=ADMIN)
    real_secret = r.json()["origin_secret"]
    real_vtok = r.json()["verify_token"]

    lst = client.get("/v1/domains", params={"tenant": "td2"},
                     headers=ADMIN).json()["domains"]
    assert len(lst) == 1
    d = lst[0]
    assert d["domain"] == "a.com" and d["status"] == "pending"
    assert d["origin_secret"] == "px_…"
    assert d["verify_token"] == real_vtok[:8] + "…"
    # ningún secreto completo aparece serializado
    assert real_secret not in str(lst) and real_vtok not in str(lst)


def test_domain_verify_file_ok(monkeypatch):
    _mk_tenant("td3")
    r = client.post("/v1/domains",
                    json={"tenant": "td3", "domain": "v.com",
                          "origin_url": "http://o.local"}, headers=ADMIN)
    did, vtok = r.json()["id"], r.json()["verify_token"]

    mock_dns_publico(monkeypatch, "93.184.216.34")
    cap = mock_http(monkeypatch, _FakeHTTPResp(200, (vtok + "\n").encode()))
    r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
    assert r.status_code == 200 and r.json()["status"] == "verified"
    # conectó a la IP pineada (no al hostname) con Host del dominio
    assert len(cap) == 1
    ip, port, method, path, hdrs = cap[0]
    assert ip == "93.184.216.34" and method == "GET"
    assert path == "/.well-known/proxea-verify.txt"
    assert hdrs.get("Host") == "v.com"

    st = client.get(f"/v1/domains/verify-status/{did}",
                    headers=ADMIN).json()
    assert st["status"] == "verified" and st["active"] is False
    d = client.get("/v1/domains", params={"tenant": "td3"},
                   headers=ADMIN).json()["domains"][0]
    assert d["verified_at"]


def test_domain_verify_file_mismatch_and_http_error(monkeypatch):
    _mk_tenant("td4")
    r = client.post("/v1/domains",
                    json={"tenant": "td4", "domain": "m.com",
                          "origin_url": "http://o.local"}, headers=ADMIN)
    did = r.json()["id"]

    mock_dns_publico(monkeypatch)
    # body sin el token → pending + detail
    mock_http(monkeypatch, _FakeHTTPResp(200, b"otro"))
    r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
    assert r.json()["status"] == "pending" and r.json()["detail"]
    st = client.get(f"/v1/domains/verify-status/{did}",
                    headers=ADMIN).json()
    assert st["status"] == "pending" and st["last_check"]

    # error de red → pending, no excepción
    mock_http(monkeypatch, raise_on=OSError("connection refused"))
    r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
    assert r.status_code == 200 and r.json()["status"] == "pending"


def test_domain_verify_dns_dig(monkeypatch):
    _mk_tenant("td5")
    r = client.post("/v1/domains",
                    json={"tenant": "td5", "domain": "d.com",
                          "origin_url": "http://o.local", "method": "dns"},
                    headers=ADMIN)
    did, vtok = r.json()["id"], r.json()["verify_token"]

    def fake_run(cmd, **k):
        assert cmd[:3] == ["dig", "+short", "TXT"]
        assert cmd[3] == "proxea-verify.d.com"
        return SimpleNamespace(stdout=f'"v=spf1 -all"\n"{vtok}"')

    monkeypatch.setattr(main.subprocess, "run", fake_run)
    r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
    assert r.json()["status"] == "verified"


def test_domain_verify_dns_fallback_and_503(monkeypatch):
    _mk_tenant("td6")
    r = client.post("/v1/domains",
                    json={"tenant": "td6", "domain": "f.com",
                          "origin_url": "http://o.local", "method": "dns"},
                    headers=ADMIN)
    did, vtok = r.json()["id"], r.json()["verify_token"]

    calls = []

    def fake_run(cmd, **k):
        calls.append(cmd[0])
        if cmd[0] == "dig":
            raise FileNotFoundError("no dig")
        return SimpleNamespace(stdout=f'TXT record: "{vtok}"')

    monkeypatch.setattr(main.subprocess, "run", fake_run)
    r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
    assert r.json()["status"] == "verified"
    assert calls == ["dig", "nslookup"]          # fallback ejecutado

    # sin dig ni nslookup → 503
    def no_tools(cmd, **k):
        raise FileNotFoundError(cmd[0])
    monkeypatch.setattr(main.subprocess, "run", no_tools)
    r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
    assert r.status_code == 503


def test_domain_toggle_requires_verified(monkeypatch):
    _mk_tenant("td7")
    r = client.post("/v1/domains",
                    json={"tenant": "td7", "domain": "g.com",
                          "origin_url": "http://o.local"}, headers=ADMIN)
    did, vtok = r.json()["id"], r.json()["verify_token"]

    # pending → no se puede activar
    r = client.post(f"/v1/domains/{did}/toggle",
                    json={"active": True}, headers=ADMIN)
    assert r.status_code == 400

    mock_dns_publico(monkeypatch)
    mock_http(monkeypatch, _FakeHTTPResp(200, vtok.encode()))
    client.post(f"/v1/domains/{did}/verify", headers=ADMIN)

    # ya verified → activa (query param también vale)
    r = client.post(f"/v1/domains/{did}/toggle",
                    params={"active": "true"}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["active"] is True
    # desactivar siempre permitido
    r = client.post(f"/v1/domains/{did}/toggle",
                    json={"active": False}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["active"] is False


def test_domain_origin_secret_lockdown():
    _mk_tenant("td8")
    r = client.post("/v1/domains",
                    json={"tenant": "td8", "domain": "s.com",
                          "origin_url": "http://o.local"}, headers=ADMIN)
    did, secret = r.json()["id"], r.json()["origin_secret"]

    # el endpoint dedicado sí devuelve el secret real
    r = client.get(f"/v1/domains/{did}/origin-secret", headers=ADMIN)
    assert r.json()["origin_secret"] == secret
    # ...y queda auditado con actor
    aud = client.get("/v1/audit", headers=ADMIN).json()["audit"]
    assert any(a["action"] == "domain.secret.reveal" for a in aud)

    # viewer NO puede revelar el secret (requiere operator)
    r = client.post("/v1/tokens", json={"role": "viewer", "label": "vw8"},
                    headers=ADMIN)
    viewer = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.get(f"/v1/domains/{did}/origin-secret",
                      headers=viewer).status_code == 403
    # ni crear/verificar/borrar dominios
    assert client.post("/v1/domains",
                       json={"tenant": "td8", "domain": "x.com",
                             "origin_url": "http://o"},
                       headers=viewer).status_code == 403
    assert client.post(f"/v1/domains/{did}/verify",
                       headers=viewer).status_code == 403
    assert client.delete(f"/v1/domains/{did}",
                         headers=viewer).status_code == 403
    # pero sí listar y consultar verify-status
    assert client.get("/v1/domains", params={"tenant": "td8"},
                      headers=viewer).status_code == 200
    assert client.get(f"/v1/domains/verify-status/{did}",
                      headers=viewer).status_code == 200


def test_config_pull_vhosts_only_verified_active(monkeypatch):
    edge = _mk_tenant("td9")
    d1 = client.post("/v1/domains",
                     json={"tenant": "td9", "domain": "uno.com",
                           "origin_url": "https://1.1.1.1:8443"},
                     headers=ADMIN).json()
    client.post("/v1/domains",                      # queda pending
                json={"tenant": "td9", "domain": "dos.com",
                      "origin_url": "http://2.2.2.2"}, headers=ADMIN)
    d3 = client.post("/v1/domains",                 # verified pero inactive
                     json={"tenant": "td9", "domain": "tres.com",
                           "origin_url": "http://3.3.3.3"},
                     headers=ADMIN).json()

    mock_dns_publico(monkeypatch)
    mock_http(monkeypatch, _FakeHTTPResp(200, d1["verify_token"].encode()))
    client.post(f"/v1/domains/{d1['id']}/verify", headers=ADMIN)
    _FakeHTTPConn.next_resp = _FakeHTTPResp(200, d3["verify_token"].encode())
    client.post(f"/v1/domains/{d3['id']}/verify", headers=ADMIN)
    client.post(f"/v1/domains/{d1['id']}/toggle",
                json={"active": True}, headers=ADMIN)

    cfg = client.get("/v1/edges/td9/config", headers=edge).json()
    assert cfg["vhosts"] == [{
        "domain": "uno.com",
        "origin_url": "https://1.1.1.1:8443",
        "origin_secret": d1["origin_secret"],       # el pull SÍ lleva el secret
    }]
    # resto de claves del contrato intactas
    assert {"tenant", "rules", "feeds", "allowlist", "warm", "ts"} <= set(cfg)


def test_domain_delete():
    _mk_tenant("td10")
    r = client.post("/v1/domains",
                    json={"tenant": "td10", "domain": "bye.com",
                          "origin_url": "http://o.local"}, headers=ADMIN)
    did = r.json()["id"]
    assert client.delete(f"/v1/domains/{did}", headers=ADMIN).status_code == 200
    assert client.get("/v1/domains", params={"tenant": "td10"},
                      headers=ADMIN).json()["domains"] == []
    assert client.delete(f"/v1/domains/{did}", headers=ADMIN).status_code == 404
    aud = client.get("/v1/audit", headers=ADMIN).json()["audit"]
    assert any(a["action"] == "domain.delete" for a in aud)


# ---------------- waf_rules (SecLang) + canary paths ----------------


def _mk_role(role: str, label: str) -> dict:
    """Header Authorization de un admin_token con el rol dado."""
    r = client.post("/v1/tokens", json={"role": role, "label": label},
                    headers=ADMIN)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_waf_rules_crud_and_rbac():
    _mk_tenant("tw1")
    op = _mk_role("operator", "op-waf")
    viewer = _mk_role("viewer", "vw-waf")
    directives = ('SecRule REQUEST_URI "@contains /admin" '
                  '"id:1001,phase:1,deny"')

    r = client.post("/v1/waf-rules",
                    json={"tenant": "tw1", "name": "admin-guard",
                          "directives": directives}, headers=op)
    assert r.status_code == 200 and r.json()["id"]
    rid = r.json()["id"]

    # viewer NO muta (crear/toggle/borrar → 403)
    assert client.post("/v1/waf-rules",
                       json={"tenant": "tw1", "name": "x",
                             "directives": "SecRule A B"},
                       headers=viewer).status_code == 403
    assert client.post(f"/v1/waf-rules/{rid}/toggle",
                       headers=viewer).status_code == 403
    assert client.delete(f"/v1/waf-rules/{rid}",
                         headers=viewer).status_code == 403
    # ...pero sí lee (lista y detalle)
    assert client.get("/v1/waf-rules", params={"tenant": "tw1"},
                      headers=viewer).status_code == 200
    assert client.get(f"/v1/waf-rules/{rid}",
                      headers=viewer).status_code == 200

    # delete (operator) → 200; segundo delete y get → 404
    assert client.delete(f"/v1/waf-rules/{rid}", headers=op).status_code == 200
    assert client.get(f"/v1/waf-rules/{rid}", headers=ADMIN).status_code == 404
    assert client.delete(f"/v1/waf-rules/{rid}", headers=op).status_code == 404


def test_waf_rules_validation():
    _mk_tenant("tw2")
    # directives vacío / solo espacios → 400
    assert client.post("/v1/waf-rules",
                       json={"tenant": "tw2", "name": "e",
                             "directives": "   "},
                       headers=ADMIN).status_code == 400
    # >64KB → 400
    big = "SecRule A B\n" + ("#" * (66 * 1024))
    assert client.post("/v1/waf-rules",
                       json={"tenant": "tw2", "name": "big",
                             "directives": big},
                       headers=ADMIN).status_code == 400
    # tenant fantasma → 404
    assert client.post("/v1/waf-rules",
                       json={"tenant": "ghost", "name": "x",
                             "directives": "SecRule A B"},
                       headers=ADMIN).status_code == 404
    # name duplicado en el mismo tenant → 409; en otro tenant → 200
    client.post("/v1/waf-rules",
                json={"tenant": "tw2", "name": "dup",
                      "directives": "SecRule A B"}, headers=ADMIN)
    assert client.post("/v1/waf-rules",
                       json={"tenant": "tw2", "name": "dup",
                             "directives": "SecRule C D"},
                       headers=ADMIN).status_code == 409
    _mk_tenant("tw2b")
    assert client.post("/v1/waf-rules",
                       json={"tenant": "tw2b", "name": "dup",
                             "directives": "SecRule C D"},
                       headers=ADMIN).status_code == 200


def test_waf_rules_list_truncates_and_get_full():
    _mk_tenant("tw3")
    long_dir = ('SecRule REQUEST_URI "@contains x" "id:1,deny"\n'
                + "# comentario largo\n" * 40)      # >200 chars
    rid = client.post("/v1/waf-rules",
                      json={"tenant": "tw3", "name": "larga",
                            "directives": long_dir},
                      headers=ADMIN).json()["id"]

    lst = client.get("/v1/waf-rules", params={"tenant": "tw3"},
                     headers=ADMIN).json()["waf_rules"]
    assert len(lst) == 1
    assert lst[0]["directives"].endswith("…")
    assert len(lst[0]["directives"]) <= 201
    assert long_dir not in str(lst)

    full = client.get(f"/v1/waf-rules/{rid}", headers=ADMIN).json()
    assert full["directives"] == long_dir
    assert full["enabled"] is True


def test_waf_rules_toggle_flip():
    _mk_tenant("tw4")
    rid = client.post("/v1/waf-rules",
                      json={"tenant": "tw4", "name": "t",
                            "directives": "SecRule A B"},
                      headers=ADMIN).json()["id"]
    # flip sin parámetro: enabled 1 → 0 → 1
    r = client.post(f"/v1/waf-rules/{rid}/toggle", headers=ADMIN)
    assert r.status_code == 200 and r.json()["enabled"] is False
    r = client.post(f"/v1/waf-rules/{rid}/toggle", headers=ADMIN)
    assert r.json()["enabled"] is True
    # enabled= explícito también vale
    r = client.post(f"/v1/waf-rules/{rid}/toggle",
                    json={"enabled": False}, headers=ADMIN)
    assert r.json()["enabled"] is False
    row = client.get(f"/v1/waf-rules/{rid}", headers=ADMIN).json()
    assert row["enabled"] is False and row["updated_at"] >= row["created_at"]
    # id inexistente → 404
    assert client.post("/v1/waf-rules/99999/toggle",
                       headers=ADMIN).status_code == 404


def test_canary_generate_list_delete():
    _mk_tenant("tc1")
    r1 = client.post("/v1/canary/generate", json={"tenant": "tc1"},
                     headers=ADMIN)
    assert r1.status_code == 200
    p1 = r1.json()["path"]
    assert p1.startswith("/px-") and len(p1) == 4 + 16

    p2 = client.post("/v1/canary/generate", json={"tenant": "tc1"},
                     headers=ADMIN).json()["path"]
    assert p1 != p2                                  # aleatorios y únicos

    lst = client.get("/v1/canary", params={"tenant": "tc1"},
                     headers=ADMIN).json()["canary_paths"]
    paths = [c["path"] for c in lst]
    assert p1 in paths and p2 in paths
    assert all(c["hits"] == 0 for c in lst)

    # tenant fantasma → 404
    assert client.post("/v1/canary/generate", json={"tenant": "ghost"},
                       headers=ADMIN).status_code == 404

    cid = [c for c in lst if c["path"] == p1][0]["id"]
    assert client.delete(f"/v1/canary/{cid}", headers=ADMIN).status_code == 200
    assert client.delete(f"/v1/canary/{cid}", headers=ADMIN).status_code == 404

    # viewer lee pero no muta
    viewer = _mk_role("viewer", "vw-canary")
    assert client.get("/v1/canary", params={"tenant": "tc1"},
                      headers=viewer).status_code == 200
    assert client.post("/v1/canary/generate", json={"tenant": "tc1"},
                       headers=viewer).status_code == 403


def test_canary_hits_from_events():
    edge = _mk_tenant("tc2")
    path = client.post("/v1/canary/generate", json={"tenant": "tc2"},
                       headers=ADMIN).json()["path"]
    # el edge reporta el deny del canary con reason=canary:*
    client.post("/v1/events", params={"tenant": "tc2"},
                json={"ip": "4.4.4.4", "method": "GET", "path": path,
                      "decision": "deny", "reason": "canary", "score": 100},
                headers=edge)
    client.post("/v1/events", params={"tenant": "tc2"},
                json={"ip": "4.4.4.4", "method": "GET", "path": path + "?x=1",
                      "decision": "deny", "reason": f"canary:{path}",
                      "score": 100}, headers=edge)
    # evento con reason distinto sobre el mismo path NO cuenta
    client.post("/v1/events", params={"tenant": "tc2"},
                json={"ip": "4.4.4.4", "method": "GET", "path": path,
                      "decision": "allow", "reason": "signature",
                      "score": 0}, headers=edge)
    lst = client.get("/v1/canary", params={"tenant": "tc2"},
                     headers=ADMIN).json()["canary_paths"]
    assert lst[0]["hits"] == 2


def test_config_pull_waf_and_canary():
    edge = _mk_tenant("tp1")
    _mk_tenant("tp2")
    # tp1: 2 enabled + 1 disabled; tp2: 1 (no debe mezclarse entre tenants)
    client.post("/v1/waf-rules",
                json={"tenant": "tp1", "name": "r1",
                      "directives": 'SecRule A "id:1,deny"'},
                headers=ADMIN)
    client.post("/v1/waf-rules",
                json={"tenant": "tp1", "name": "r2",
                      "directives": 'SecRule B "id:2,deny"'},
                headers=ADMIN)
    rid_off = client.post("/v1/waf-rules",
                          json={"tenant": "tp1", "name": "off",
                                "directives": 'SecRule OFF "id:9,deny"'},
                          headers=ADMIN).json()["id"]
    client.post(f"/v1/waf-rules/{rid_off}/toggle",
                json={"enabled": False}, headers=ADMIN)
    client.post("/v1/waf-rules",
                json={"tenant": "tp2", "name": "otro",
                      "directives": 'SecRule T2 "id:99,deny"'},
                headers=ADMIN)

    client.post("/v1/canary/generate", json={"tenant": "tp1"}, headers=ADMIN)
    client.post("/v1/canary/generate", json={"tenant": "tp1"}, headers=ADMIN)
    client.post("/v1/canary/generate", json={"tenant": "tp2"}, headers=ADMIN)

    cfg = client.get("/v1/edges/tp1/config", headers=edge).json()
    # solo enabled, orden por id, concatenadas con \n
    assert cfg["waf_directives"] == \
        'SecRule A "id:1,deny"\nSecRule B "id:2,deny"'
    assert "id:9" not in cfg["waf_directives"]
    assert "id:99" not in cfg["waf_directives"]
    # canary: solo paths del tenant correcto
    assert len(cfg["canary_paths"]) == 2
    assert all(p.startswith("/px-") for p in cfg["canary_paths"])


def test_config_pull_backward_compat():
    """Edge viejo: el pull siempre trae todos los campos (vacíos si no hay
    datos) — quien no los conozca simplemente los ignora."""
    edge = _mk_tenant("told")
    cfg = client.get("/v1/edges/told/config", headers=edge).json()
    assert cfg["waf_directives"] == ""
    assert cfg["canary_paths"] == []
    # contrato previo intacto
    assert {"tenant", "rules", "feeds", "allowlist", "warm", "vhosts",
            "ts"} <= set(cfg)


# ---------------- v1.6: credential canaries + metering ----------------


def test_cred_canary_generate_list_delete():
    _mk_tenant("tc3")
    r1 = client.post("/v1/cred-canary/generate", json={"tenant": "tc3"},
                     headers=ADMIN)
    assert r1.status_code == 200
    m1 = r1.json()["marker"]
    assert m1.startswith("pxc_") and len(m1) == 4 + 16

    m2 = client.post("/v1/cred-canary/generate", json={"tenant": "tc3"},
                     headers=ADMIN).json()["marker"]
    assert m1 != m2

    lst = client.get("/v1/cred-canary", params={"tenant": "tc3"},
                     headers=ADMIN).json()["cred_canaries"]
    marks = [c["marker"] for c in lst]
    assert m1 in marks and m2 in marks
    assert all(c["hits"] == 0 for c in lst)

    # tenant fantasma → 404
    assert client.post("/v1/cred-canary/generate", json={"tenant": "ghost"},
                       headers=ADMIN).status_code == 404

    cid = [c for c in lst if c["marker"] == m1][0]["id"]
    assert client.delete(f"/v1/cred-canary/{cid}",
                         headers=ADMIN).status_code == 200
    assert client.delete(f"/v1/cred-canary/{cid}",
                         headers=ADMIN).status_code == 404

    # viewer lee pero no muta
    viewer = _mk_role("viewer", "vw-cred")
    assert client.get("/v1/cred-canary", params={"tenant": "tc3"},
                      headers=viewer).status_code == 200
    assert client.post("/v1/cred-canary/generate", json={"tenant": "tc3"},
                       headers=viewer).status_code == 403


def test_cred_canary_hits_from_events():
    edge = _mk_tenant("tc4")
    marker = client.post("/v1/cred-canary/generate", json={"tenant": "tc4"},
                         headers=ADMIN).json()["marker"]
    # el edge reporta el deny con reason=credcanary:<marker>
    client.post("/v1/events", params={"tenant": "tc4"},
                json={"ip": "7.7.7.7", "method": "POST", "path": "/login",
                      "decision": "deny", "reason": f"credcanary:{marker}",
                      "score": 100}, headers=edge)
    # reason sin el marcador NO cuenta; marcador de otro tenant tampoco
    client.post("/v1/events", params={"tenant": "tc4"},
                json={"ip": "7.7.7.7", "method": "POST", "path": "/login",
                      "decision": "deny", "reason": "credstuff",
                      "score": 40}, headers=edge)
    client.post("/v1/events", params={"tenant": "tc4"},
                json={"ip": "7.7.7.7", "method": "POST", "path": "/login",
                      "decision": "deny", "reason": "credcanary:pxc_ajeno",
                      "score": 100}, headers=edge)
    lst = client.get("/v1/cred-canary", params={"tenant": "tc4"},
                     headers=ADMIN).json()["cred_canaries"]
    assert lst[0]["hits"] == 1


def test_config_pull_cred_canaries():
    edge = _mk_tenant("tp3")
    _mk_tenant("tp4")
    client.post("/v1/cred-canary/generate", json={"tenant": "tp3"},
                headers=ADMIN)
    client.post("/v1/cred-canary/generate", json={"tenant": "tp3"},
                headers=ADMIN)
    client.post("/v1/cred-canary/generate", json={"tenant": "tp4"},
                headers=ADMIN)

    cfg = client.get("/v1/edges/tp3/config", headers=edge).json()
    assert len(cfg["cred_canaries"]) == 2
    assert all(m.startswith("pxc_") for m in cfg["cred_canaries"])
    # y el tenant sin canaries recibe [] (campo siempre presente)
    edge4 = _mk_tenant("tp5")
    cfg4 = client.get("/v1/edges/tp5/config", headers=edge4).json()
    assert cfg4["cred_canaries"] == []


def test_metering_ingest_and_summary():
    edge = _mk_tenant("tm1")
    # heartbeat con deltas de 2 dominios
    r = client.post("/v1/edges/tm1/heartbeat",
                    json={"edge_id": "e1", "version": "1.6.0", "uptime_s": 60,
                          "rules_count": 3, "rps_1m": 1.5,
                          "meter": [
                              {"domain": "a.com", "requests": 10,
                               "bytes_in": 1000, "bytes_out": 5000},
                              {"domain": "b.com", "requests": 5,
                               "bytes_in": 200, "bytes_out": 900},
                              {"domain": "vacio.com", "requests": 0,
                               "bytes_in": 0, "bytes_out": 0},
                          ]},
                    headers=edge)
    assert r.status_code == 200
    # segundo latido acumula
    client.post("/v1/edges/tm1/heartbeat",
                json={"edge_id": "e1",
                      "meter": [{"domain": "a.com", "requests": 3,
                                 "bytes_in": 100, "bytes_out": 700}]},
                headers=edge)

    j = client.get("/v1/metering", params={"tenant": "tm1"},
                   headers=ADMIN).json()
    by_dom = {d["domain"]: d for d in j["domains"]}
    assert by_dom["a.com"]["requests"] == 13
    assert by_dom["a.com"]["bytes_out"] == 5700
    assert by_dom["b.com"]["requests"] == 5
    assert "vacio.com" not in by_dom  # filas en 0 se descartan

    # viewer lee; token de edge NO (es admin API)
    viewer = _mk_role("viewer", "vw-meter")
    assert client.get("/v1/metering", params={"tenant": "tm1"},
                      headers=viewer).status_code == 200
    # hours fuera de rango → 400
    assert client.get("/v1/metering", params={"tenant": "tm1", "hours": 0},
                      headers=ADMIN).status_code == 400


# ---------------- CORS fail-closed (S6) ----------------

def test_cors_fail_closed_sin_env():
    """Sin PROXEA_CORS_ORIGINS el control no emite Access-Control-Allow-Origin
    para orígenes arbitrarios: el browser bloquea el fetch cross-origin.
    El default anterior '*' dejaba el status scrapeable desde cualquier web
    y un token filtrado usable desde cualquier origen."""
    r = client.get("/v1/public/status", headers={"Origin": "https://evil.example"})
    assert r.status_code == 200
    acao = r.headers.get("access-control-allow-origin")
    assert acao != "*", f"CORS abierto de fábrica: {acao}"
    assert acao is None or "evil.example" not in acao
    # preflight de un origen no declarado tampoco autoriza
    pre = client.options("/v1/public/status", headers={
        "Origin": "https://evil.example",
        "Access-Control-Request-Method": "GET",
    })
    assert pre.headers.get("access-control-allow-origin") in (None, "") or \
        "evil.example" not in pre.headers.get("access-control-allow-origin", "")


# ---------------- SSRF egress guard (S4, S10) ----------------

def test_egress_is_public_ip_tabla():
    """La vara es is_global: cualquier espacio no enrutable rechaza."""
    malas = ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9",
             "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
             "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1",
             "::1", "fc00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1",
             "::ffff:10.1.2.3", "no-es-ip"]
    buenas = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"]
    for ip in malas:
        assert not egress.is_public_ip(ip), f"{ip} pasó como pública"
    for ip in buenas:
        assert egress.is_public_ip(ip), f"{ip} rechazada siendo pública"


def test_verify_rechaza_loopback_y_metadata(monkeypatch):
    """El tenant controla el DNS de su dominio: si apunta a loopback o
    metadata cloud, la verificación debe fallar SIN conectar jamás."""
    _mk_tenant("tssrf")
    r = client.post("/v1/domains",
                    json={"tenant": "tssrf", "domain": "evil.com",
                          "origin_url": "http://o.local"}, headers=ADMIN)
    did = r.json()["id"]

    for ip_mala in ("127.0.0.1", "169.254.169.254", "10.0.0.8", "192.168.0.1"):
        mock_dns_a(monkeypatch, ip_mala)
        cap = mock_http(monkeypatch, _FakeHTTPResp(200, b"x"))
        r = client.post(f"/v1/domains/{did}/verify", headers=ADMIN)
        assert r.json()["status"] == "pending"
        assert "no permitido" in r.json()["detail"] or "no pública" in r.json()["detail"]
        assert cap == [], f"conectó a {ip_mala} pese al guard"


def test_verify_rechaza_resolucion_mixta(monkeypatch):
    """Respuesta DNS mezclando pública+privada = rebinding smell: se
    rechaza el host entero aunque haya una IP buena disponible."""
    def fake_gai(host, port, *a, **k):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 0)),
        ]
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)
    cap = mock_http(monkeypatch, _FakeHTTPResp(200, b"x"))
    try:
        egress.http_get_pinned("http://mix.example/x")
        assert False, "resolución mixta pasó el guard"
    except egress.EgressBlocked:
        pass
    assert cap == []


def test_verify_redirect_a_privado_no_se_sigue(monkeypatch):
    """Redirect 302 a una URL cuyo host resuelve a privado: el segundo
    salto se valida con la misma vara y jamás conecta."""
    # primera respuesta: redirect a internal.example
    cap = mock_http(monkeypatch, _FakeHTTPResp(
        302, b"", {"location": "http://internal.example/secret"}))

    # DNS: primer host público, segundo (el redirect) a loopback
    def fake_gai(host, port, *a, **k):
        ip = "127.0.0.1" if "internal" in host else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)

    try:
        egress.http_get_pinned("http://legit.example/x")
        assert False, "redirect a privado se siguió"
    except egress.EgressBlocked:
        pass
    # solo conectó al primer host (público); nunca al destino del redirect
    assert len(cap) == 1
    assert cap[0][0] == "93.184.216.34"


def test_verify_redirect_https_no_se_sigue(monkeypatch):
    """Redirect a https no se sigue (la verificación es pre-cert)."""
    cap = mock_http(monkeypatch, _FakeHTTPResp(
        302, b"", {"location": "https://legit.example/x"}))
    mock_dns_publico(monkeypatch)
    try:
        egress.http_get_pinned("http://legit.example/x")
        assert False, "redirect a https se siguió"
    except egress.EgressBlocked as e:
        assert "https" in str(e)
    assert len(cap) == 1


def test_webhook_url_privada_rechazada_en_config():
    """S10: configurar una webhook a la red interna debe ser 400 de
    fábrica — el opt-in es la única vía (ejercido en test_alerts)."""
    client.post("/v1/tenants", params={"id": "twssrf", "name": "W"}, headers=ADMIN)
    for url in ("http://127.0.0.1:9000/hook", "http://169.254.169.254/latest",
                "http://[::1]/hook", "gopher://x/1"):
        r = client.post("/v1/alerts/config",
                        json={"tenant": "twssrf", "webhook_url": url},
                        headers=ADMIN)
        assert r.status_code == 400, f"{url} aceptada: {r.status_code}"
        assert "webhook_url" in r.json()["detail"]


# ---------------- at-rest hashing (S7) + rate limit auth (S9) ----------------

def test_tokens_solo_hashes_en_sqlite():
    """Ningún token plaintext en la DB: ni admin, ni edge, ni enroll.
    Los valores almacenados deben ser hex sha256 de 64 chars."""
    import sqlite3 as _sq
    raw = _sq.connect(main.db.path)
    for table, col in (("admin_tokens", "token_hash"),
                       ("edge_tokens", "token_hash")):
        try:
            rows = raw.execute(f"SELECT {col} FROM {table}").fetchall()
        except _sq.OperationalError:
            rows = []
        for (v,) in rows:
            assert len(v) == 64 and all(ch in "0123456789abcdef" for ch in v), \
                f"{table}.{col} no parece hash: len={len(v)}"
    rows = raw.execute(
        "SELECT edge_token_hash, enroll_token_hash FROM tenants").fetchall()
    assert rows, "test sin tenants — el chequeo no prueba nada"
    for eh, nh in rows:
        for v in (eh, nh):
            if v:
                assert len(v) == 64 and all(ch in "0123456789abcdef" for ch in v)
    raw.close()


def test_migracion_db_vieja_preserva_tokens(tmp_path):
    """Una DB con schema pre-hash migra in-place: columnas renombradas,
    valores rehasheados, y el token original sigue autenticando."""
    import sqlite3 as _sq
    from db import DB, token_hash

    dbfile = str(tmp_path / "vieja.db")
    raw = _sq.connect(dbfile)
    raw.executescript("""
    CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL,
        edge_token TEXT NOT NULL, enroll_token TEXT, created_at INTEGER NOT NULL);
    CREATE TABLE admin_tokens (token TEXT PRIMARY KEY, role TEXT NOT NULL,
        label TEXT, created_at INTEGER NOT NULL);
    """)
    raw.execute("INSERT INTO tenants VALUES('legacy','L','edgetok123','enrolltok456',1)")
    raw.execute("INSERT INTO admin_tokens VALUES('admintok789','admin','x',1)")
    raw.commit()
    raw.close()

    mig = DB(dbfile)  # corre schema + _migrate
    # columnas renombradas
    with mig.connect() as cx:
        cols = {r["name"] for r in cx.execute("PRAGMA table_info(tenants)")}
    assert "edge_token_hash" in cols and "edge_token" not in cols
    # valores rehasheados
    assert mig.edge_token_valid("legacy", "edgetok123") is True
    assert mig.edge_token_valid("legacy", "malo") is False
    assert mig.token_role("admintok789") == ("admin", "x")
    assert mig.token_role("malo") is None
    # enroll sigue valiendo
    row = mig.get_tenant("legacy")
    assert row["enroll_token_hash"] == token_hash("enrolltok456")
    # idempotente: reabrir no rompe nada ni rehashea dos veces
    mig2 = DB(dbfile)
    assert mig2.edge_token_valid("legacy", "edgetok123") is True


def test_migracion_events_observed_idempotente(tmp_path):
    """DBs viejas ganan events.observed por ALTER nullable; reabrir no repite
    ni rompe la migración."""
    import sqlite3 as _sq
    from db import DB

    dbfile = str(tmp_path / "events-vieja.db")
    raw = _sq.connect(dbfile)
    raw.executescript("""
    CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id TEXT NOT NULL,
        ip TEXT,
        method TEXT,
        path TEXT,
        decision TEXT,
        reason TEXT,
        score REAL,
        created_at INTEGER NOT NULL
    );
    """)
    raw.commit()
    raw.close()

    mig = DB(dbfile)
    with mig.connect() as cx:
        cols = {r["name"] for r in cx.execute("PRAGMA table_info(events)")}
    assert "observed" in cols
    mig.record_event("legacy", {"ip": "6.6.6.6", "method": "GET", "path": "/x",
                                "decision": "deny", "reason": "honeypot:x",
                                "observed": True})
    assert mig.recent_events("legacy", 1)[0]["observed"] == 1
    mig2 = DB(dbfile)  # idempotente: segunda apertura no falla ni duplica
    assert mig2.recent_events("legacy", 1)[0]["observed"] == 1


def test_rate_limit_auth_banea_tras_fallos():
    """S9: 10 fallos de auth seguidos → la IP queda baneada (429) y hasta
    un token VÁLIDO es rechazado durante el ban. Éxito resetea contador."""
    main._auth_guard.reset()
    # 9 fallos: todavía deja intentar (401, no 429)
    for i in range(9):
        r = client.get("/v1/rules", params={"tenant": "t1"},
                       headers={"Authorization": f"Bearer token-malo-{i}"})
        assert r.status_code == 401, f"fallo {i}: {r.status_code}"
    # el décimo dispara el ban
    r = client.get("/v1/rules", params={"tenant": "t1"},
                   headers={"Authorization": "Bearer token-malo-10"})
    assert r.status_code in (401, 429)
    # ahora hasta con token válido → 429
    r = client.get("/v1/rules", params={"tenant": "t1"}, headers=ADMIN)
    assert r.status_code == 429
    assert "retry-after" in {k.lower(): v for k, v in r.headers.items()}
    # el ban quedó auditado
    aud = client.get("/v1/audit", headers={"Authorization": "Bearer test-admin"})
    # (audit requiere admin — pero estamos baneados: forzamos reset para leer)
    main._auth_guard.reset()
    aud = client.get("/v1/audit", headers=ADMIN).json()["audit"]
    assert any(a["action"] == "auth.ban" for a in aud)
    # tras reset, el token válido vuelve a funcionar
    assert client.get("/v1/rules", params={"tenant": "t1"},
                      headers=ADMIN).status_code == 200


def test_exito_resetea_contador_de_fallos():
    """Un operador que se equivoca una vez no acumula castigo: el éxito
    posterior limpia su contador."""
    main._auth_guard.reset()
    bad = {"Authorization": "Bearer no-existe"}
    assert client.get("/v1/rules", params={"tenant": "t1"}, headers=bad).status_code == 401
    assert client.get("/v1/rules", params={"tenant": "t1"}, headers=bad).status_code == 401
    # éxito → reset
    assert client.get("/v1/rules", params={"tenant": "t1"}, headers=ADMIN).status_code == 200
    # fallos vuelven a empezar de cero: 9 seguidos no banean
    for i in range(9):
        assert client.get("/v1/rules", params={"tenant": "t1"},
                          headers=bad).status_code == 401
    main._auth_guard.reset()  # no dejar estado para otros tests

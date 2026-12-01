"""PROXEA control plane — FastAPI + SQLite.

Endpoints:
  GET  /health
  POST /v1/tenants                        (admin) → {id, edge_token, enroll_token}
  GET  /v1/tenants                        (admin)
  POST /v1/tokens                         (admin) {role,label} → {id,token,role,label}
  GET  /v1/tokens                         (admin) lista role/label — NUNCA el token
  DELETE /v1/tokens/{id}                  (admin)
  GET  /v1/audit?limit=                   (admin)
  POST /v1/rules                          (operator) +sample_pct opcional (canary)
  GET  /v1/rules?tenant=                  (viewer)
  POST /v1/rules/{id}/toggle              (operator)
  POST /v1/bans                           (operator) ban manual {tenant,ip,reason,until,note?,score?}
  POST /v1/bans/{id}/unban                (operator)
  GET  /v1/bans?tenant=                   (viewer)
  POST /v1/allowlist                      (operator) {tenant,cidr,note}
  GET  /v1/allowlist?tenant=              (operator)
  DELETE /v1/allowlist/{id}               (operator) también DELETE /v1/allowlist?id=
  POST /v1/simulate                       (operator) evalúa reglas sin side-effects
  GET  /v1/stats/summary?tenant=&hours=   (viewer)
  GET  /v1/stats/timeseries?tenant=&hours=(viewer)
  GET  /v1/events?tenant=&limit=          (viewer)
  GET  /v1/events/stream?tenant=          (viewer; SSE live tail)
  GET  /v1/edges?tenant=                  (admin) edges por heartbeat (<90s = online)
  POST /v1/edges/enroll                   (sin Bearer; {tenant,enroll_token,edge_id} → {edge_token})
  POST /v1/edges/{tenant}/heartbeat       (edge_token)
  POST /v1/edges/{tenant}/ban             (edge reporta ban)
  GET  /v1/edges/{tenant}/config          (edge pull; rules+allowlist+warm+feeds+vhosts)
  POST /v1/events                         (edge reporta evento; auth edge_token)
  POST /v1/domains                        (operator) alta dominio → secrets + instructions
  GET  /v1/domains?tenant=                (viewer) lista con secretos enmascarados
  POST /v1/domains/{id}/verify            (operator) verificación real file|dns
  POST /v1/domains/{id}/toggle            (operator) active=1 solo si verified
  GET  /v1/domains/{id}/origin-secret     (operator) único endpoint que revela el secret
  DELETE /v1/domains/{id}                 (operator)
  GET  /v1/domains/verify-status/{id}     (viewer) {status, active, last_check}
  POST /v1/waf-rules                      (operator) {tenant,name,directives} SecLang
  GET  /v1/waf-rules?tenant=              (viewer) lista con directives truncadas
  GET  /v1/waf-rules/{id}                 (viewer) regla completa
  POST /v1/waf-rules/{id}/toggle          (operator) flip enabled (o enabled= fijo)
  DELETE /v1/waf-rules/{id}               (operator)
  POST /v1/canary/generate                (operator) {tenant} → path /px-<hex>
  GET  /v1/canary?tenant=                 (viewer) paths + hits
  DELETE /v1/canary/{id}                  (operator)
  POST /v1/cred-canary/generate           (operator) {tenant} → marker pxc_<hex>
  GET  /v1/cred-canary?tenant=            (viewer) marcadores + hits
  DELETE /v1/cred-canary/{id}             (operator)
  GET  /v1/metering?tenant=&hours=        (viewer) requests+bytes por dominio
  GET  /v1/public/status                  (público, sin PII)
  GET  /metrics                           (público, Prometheus, sin IPs)
  GET/POST /v1/alerts/config              (operator) webhooks ban_storm|edge_down

Auth admin: Authorization: Bearer <PROXEA_ADMIN_TOKEN | admin_token de tabla>
  — SOLO Bearer. ?token= no se acepta en ningún endpoint: los tokens en
  query string quedan en access logs, historial del browser y referers.
  El panel consume el SSE con fetch+reader (que sí lleva headers).
Auth edge:  Authorization: Bearer <edge_token del tenant | edge_token enrolado>
RBAC: viewer < operator < admin. PROXEA_ADMIN_TOKEN (env) = admin implícito.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse

from db import DB, token_hash
from egress import EgressBlocked, check_webhook_url, http_get_pinned

DB_PATH = os.environ.get("PROXEA_DB", "proxea.db")
ADMIN_TOKEN = os.environ.get("PROXEA_ADMIN_TOKEN", "")
# opt-in explícito para webhooks a destinos internos (automatización
# on-LAN legítima). Default off: toda webhook URL debe resolver a IPs
# públicas. Jamás aplica a la verificación de dominios — eso lo controla
# un tenant y ahí el egress guard es innegociable.
_WEBHOOK_ALLOW_PRIVATE = os.environ.get(
    "PROXEA_WEBHOOK_ALLOW_PRIVATE", "").strip().lower() in ("1", "true", "yes")


# ---------- lifespan: task de alertas en background ----------

async def _alerts_loop():
    """Cada 60s evalúa ban_storm/edge_down y dispara los webhooks configurados."""
    while True:
        try:
            await asyncio.to_thread(check_alerts)
        except Exception:
            pass  # el loop nunca muere por una alerta fallida
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(_alerts_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="proxea-control", version="0.2.0", lifespan=lifespan)
db = DB(DB_PATH)

# CORS — aplica al status público y al panel admin (fetch desde el site).
# FAIL-CLOSED por defecto: sin PROXEA_CORS_ORIGINS no se emite ningún
# header CORS y el browser bloquea todo fetch cross-origin. El default
# anterior '*' dejaba el status público scrapeable desde cualquier
# origen y —mucho peor— convertía cualquier token filtrado en usable
# desde la web entera. Los despliegues reales DEBEN declarar el origen
# del sitio explícitamente: PROXEA_CORS_ORIGINS="https://example.com"
_cors_env = os.environ.get("PROXEA_CORS_ORIGINS") or os.environ.get("PROXEA_STATUS_ORIGINS", "")
CORS_ORIGINS = [o.strip() for o in _cors_env.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


# ---------- auth: RBAC (viewer < operator < admin) ----------

ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}


class _AuthGuard:
    """Rate limit de fallos de autenticación por IP (S9).

    Sin esto, `_require`/`_check_edge` comparan tokens sin conteo: fuerza
    bruta online ilimitada si el control queda expuesto más allá del
    WireGuard (el panel a veces se publica más de lo planeado). Los
    tokens son urlsafe de 256+ bits — inviables en la práctica — pero
    el principio importa: N fallos en ventana → ban temporal de la IP.

    - 10 fallos en 10min → 429 durante 10min.
    - éxito resetea el contador de la IP (un operador legit que se
      equivoca una vez no queda castigado).
    - en memoria: reinicia con el proceso — suficiente para el modelo
      (un brute-force sostenido no sobrevive al ban de cada IP).

    Caveat documentado: si el control cuelga de un reverse proxy que no
    preserva la IP real, todos comparten la del proxy — el ban es
    colectivo. El deployment correcto expone el control solo por WG.
    """

    def __init__(self, max_fails: int = 10, window_s: int = 600, ban_s: int = 600):
        self.max_fails = max_fails
        self.window_s = window_s
        self.ban_s = ban_s
        self._fails: dict[str, tuple[int, float]] = {}  # ip → (count, window_start)
        self._banned: dict[str, float] = {}             # ip → banned_until
        self._lock = threading.Lock()

    def banned_remaining(self, ip: str) -> int | None:
        now = time.time()
        with self._lock:
            until = self._banned.get(ip)
            if until and until > now:
                return int(until - now) + 1
        return None

    def fail(self, ip: str) -> bool:
        """Registra un fallo; True si la IP acaba de quedar baneada."""
        now = time.time()
        with self._lock:
            cnt, start = self._fails.get(ip, (0, now))
            if now - start > self.window_s:
                cnt, start = 0, now
            cnt += 1
            self._fails[ip] = (cnt, start)
            if cnt >= self.max_fails:
                self._banned[ip] = now + self.ban_s
                self._fails.pop(ip, None)
                return True
        return False

    def ok(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)

    def reset(self) -> None:
        """Tests: limpia contadores y bans."""
        with self._lock:
            self._fails.clear()
            self._banned.clear()


_auth_guard = _AuthGuard()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _guard_check(ip: str) -> None:
    """429 si la IP está baneada por fallos de auth repetidos."""
    rem = _auth_guard.banned_remaining(ip)
    if rem is not None:
        raise HTTPException(429, "too many auth failures — banned temporarily",
                            headers={"Retry-After": str(rem)})


def _guard_fail(ip: str, scope: str) -> None:
    if _auth_guard.fail(ip):
        _audit("guard", "auth.ban", f"ip={ip} scope={scope} ban={_auth_guard.ban_s}s")


def _actor_for(token: str | None):
    """(role, actor) para un bearer token, o None si no es válido."""
    if not token:
        return None
    if ADMIN_TOKEN and secrets.compare_digest(token, ADMIN_TOKEN):
        return ("admin", "admin")
    row = db.token_role(token)
    if row:
        role, label = row
        return (role, f"token:{label or role}")
    return None


def _require(min_role: str):
    """Dependency: exige rol >= min_role. SOLO Bearer — nunca ?token=.

    Los tokens en query string quedan en access logs del reverse proxy
    de enfrente, en el historial del browser, en referers y en cualquier
    screenshot de una URL. El panel manda Authorization en todos sus
    fetches — incluido el stream SSE, que consume con fetch+reader (no
    con EventSource), así que ningún consumidor necesita el fallback.

    Fallos de auth cuentan contra el _AuthGuard de la IP (S9).
    """
    def dep(request: Request, authorization: str | None = Header(None)) -> str:
        ip = _client_ip(request)
        _guard_check(ip)
        tok = None
        if authorization and authorization.startswith("Bearer "):
            tok = authorization[7:].strip()
        got = _actor_for(tok)
        if got is None:
            _guard_fail(ip, "admin")
            raise HTTPException(401, "unauthorized")
        _auth_guard.ok(ip)
        role, actor = got
        if ROLE_LEVEL.get(role, 0) < ROLE_LEVEL[min_role]:
            raise HTTPException(403, "forbidden")
        return actor
    return dep


def _check_edge(tenant: str, auth: str | None, request: Request):
    """Auth de edge: edge_token del tenant O un token enrolado (edge_tokens).
    Fallos cuentan contra el _AuthGuard de la IP (S9)."""
    ip = _client_ip(request)
    _guard_check(ip)
    if not auth or not auth.startswith("Bearer "):
        _guard_fail(ip, "edge")
        raise HTTPException(401, "unauthorized")
    ok = db.edge_token_valid(tenant, auth[7:].strip())
    if ok is None:
        raise HTTPException(404, "tenant not found")
    if not ok:
        _guard_fail(ip, "edge")
        raise HTTPException(401, "unauthorized")
    _auth_guard.ok(ip)


def _audit(actor: str, action: str, detail: str | None = None):
    """Persiste la mutación en audit_log. NUNCA incluir tokens en detail."""
    db.add_audit(actor, action, detail)


def _b(body: dict, qp, key: str, default=None):
    """Campo desde query param o body JSON — los POSTs nuevos admiten ambos."""
    return qp if qp is not None else body.get(key, default)


# ---------- health ----------

@app.get("/health")
def health():
    return {"status": "ok", "ts": int(time.time())}


# ---------- tenants ----------

@app.post("/v1/tenants")
def create_tenant(id: str, name: str, actor: str = Depends(_require("admin"))):
    token = secrets.token_urlsafe(32)
    enroll = secrets.token_urlsafe(24)
    with db.connect() as c:
        c.execute(
            "INSERT INTO tenants(id,name,edge_token_hash,enroll_token_hash,created_at) "
            "VALUES(?,?,?,?,?)",
            (id, name, token_hash(token), token_hash(enroll), int(time.time())),
        )
    _audit(actor, "tenant.create", f"tenant={id} name={name}")
    # edge_token y enroll_token solo se devuelven aquí, al crear
    return {"id": id, "edge_token": token, "enroll_token": enroll}


@app.get("/v1/tenants")
def list_tenants(actor: str = Depends(_require("admin"))):
    """id + name + created_at. Los tokens solo se muestran al crear."""
    with db.connect() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,name,created_at FROM tenants ORDER BY created_at DESC")]
    return {"tenants": rows}


# ---------- admin tokens (RBAC) ----------

@app.post("/v1/tokens")
def create_token(body: dict = Body(default={}),
                 role: str | None = None, label: str | None = None,
                 expires_in_s: int | None = None,
                 actor: str = Depends(_require("admin"))):
    role = _b(body, role, "role")
    label = _b(body, label, "label")
    expires_in_s = _b(body, expires_in_s, "expires_in_s")
    if role not in ROLE_LEVEL:
        raise HTTPException(400, "role inválido (viewer|operator|admin)")
    # TTL opcional: viewer time-boxed para pentest/auditoría, etc.
    exp = None
    if expires_in_s is not None:
        try:
            exp = int(time.time()) + int(expires_in_s)
        except (TypeError, ValueError):
            raise HTTPException(400, "expires_in_s debe ser entero (segundos)")
        if exp <= int(time.time()):
            raise HTTPException(400, "expires_in_s debe ser positivo")
    tok = secrets.token_urlsafe(32)
    tid = db.add_admin_token(tok, role, label, exp)
    _audit(actor, "token.create",
           f"role={role} label={label} ttl={expires_in_s or 'none'}")
    out = {"id": tid, "token": tok, "role": role, "label": label}
    if exp:
        out["expires_at"] = exp
    return out


@app.get("/v1/tokens")
def list_tokens(actor: str = Depends(_require("admin"))):
    """Solo id + role + label — el token jamás sale por la API."""
    return {"tokens": db.list_admin_tokens()}


@app.delete("/v1/tokens/{token_id}")
def delete_token(token_id: int, actor: str = Depends(_require("admin"))):
    if not db.delete_admin_token(token_id):
        raise HTTPException(404, "token not found")
    _audit(actor, "token.delete", f"id={token_id}")
    return {"status": "ok"}


# ---------- audit ----------

@app.get("/v1/audit")
def get_audit(limit: int = 200, actor: str = Depends(_require("admin"))):
    return {"audit": db.list_audit(min(limit, 1000))}


# ---------- rules ----------

@app.post("/v1/rules")
def add_rule(tenant: str | None = None, kind: str | None = None,
             pattern: str | None = None, action: str | None = None,
             sample_pct: int | None = None, body: dict = Body(default={}),
             actor: str = Depends(_require("operator"))):
    tenant = _b(body, tenant, "tenant")
    kind = _b(body, kind, "kind")
    pattern = _b(body, pattern, "pattern")
    action = _b(body, action, "action")
    sp = _b(body, sample_pct, "sample_pct", 100)
    if not tenant or not kind or not pattern or not action:
        raise HTTPException(400, "tenant, kind, pattern y action son obligatorios")
    if kind not in ("signature", "ua", "geo", "asn", "rate", "method"):
        raise HTTPException(400, "kind inválido")
    if action not in ("deny", "tarpit", "allow") and not action.startswith("score:"):
        raise HTTPException(400, "action inválida")
    try:
        sp = int(sp)
    except (TypeError, ValueError):
        raise HTTPException(400, "sample_pct inválido")
    if not 1 <= sp <= 100:
        raise HTTPException(400, "sample_pct debe estar entre 1 y 100")
    rid = db.add_rule(tenant, kind, pattern, action, sp)
    _audit(actor, "rule.create",
           f"id={rid} tenant={tenant} kind={kind} action={action} pct={sp}")
    return {"id": rid}


@app.get("/v1/rules")
def list_rules(tenant: str, actor: str = Depends(_require("viewer"))):
    return {"rules": db.list_rules(tenant)}


@app.post("/v1/rules/{rule_id}/toggle")
def toggle_rule(rule_id: int, enabled: bool | None = None,
                body: dict = Body(default={}),
                actor: str = Depends(_require("operator"))):
    en = _b(body, enabled, "enabled")
    if en is None:
        raise HTTPException(400, "enabled es obligatorio")
    if isinstance(en, str):
        en = en.strip().lower() in ("1", "true", "yes", "on")
    if not db.toggle_rule(rule_id, bool(en)):
        raise HTTPException(404, "rule not found")
    _audit(actor, "rule.toggle", f"id={rule_id} enabled={bool(en)}")
    return {"status": "ok"}


# ---------- bans ----------

@app.post("/v1/bans")
def create_ban(body: dict = Body(default={}),
               tenant: str | None = None, ip: str | None = None,
               reason: str | None = None, until: int | None = None,
               note: str | None = None, score: float | None = None,
               actor: str = Depends(_require("operator"))):
    """Ban manual desde el panel (el edge usa /v1/edges/{t}/ban)."""
    tenant = _b(body, tenant, "tenant")
    ip = _b(body, ip, "ip")
    reason = _b(body, reason, "reason", "manual")
    until = _b(body, until, "until")
    note = _b(body, note, "note")
    score = _b(body, score, "score", 100)
    if not tenant or not ip or until is None:
        raise HTTPException(400, "tenant, ip y until son obligatorios")
    if not db.get_tenant(tenant):
        raise HTTPException(404, "tenant not found")
    bid = db.record_ban(tenant, ip, reason, float(score), int(until), note)
    _audit(actor, "ban.create", f"tenant={tenant} ip={ip} until={until} reason={reason}")
    return {"id": bid, "status": "ok"}


@app.post("/v1/bans/{ban_id}/unban")
def unban(ban_id: int, actor: str = Depends(_require("operator"))):
    """Libera un ban antes de su expiración (until = ahora)."""
    with db.connect() as c:
        cur = c.execute("UPDATE bans SET until=? WHERE id=?",
                        (int(time.time()), ban_id))
    if not cur.rowcount:
        raise HTTPException(404, "ban not found")
    _audit(actor, "ban.unban", f"ban_id={ban_id}")
    return {"status": "ok"}


@app.get("/v1/bans")
def list_bans(tenant: str | None = None, actor: str = Depends(_require("viewer"))):
    return {"bans": db.active_bans(tenant)}


# ---------- allowlist ----------

@app.post("/v1/allowlist")
def allowlist_add_ep(body: dict = Body(default={}),
                     tenant: str | None = None, cidr: str | None = None,
                     note: str | None = None,
                     actor: str = Depends(_require("operator"))):
    tenant = _b(body, tenant, "tenant")
    cidr = _b(body, cidr, "cidr")
    note = _b(body, note, "note")
    if not tenant or not cidr:
        raise HTTPException(400, "tenant y cidr son obligatorios")
    if not db.get_tenant(tenant):
        raise HTTPException(404, "tenant not found")
    aid = db.allowlist_add(tenant, cidr, note)
    _audit(actor, "allowlist.add", f"tenant={tenant} cidr={cidr}")
    return {"id": aid, "status": "ok"}


@app.get("/v1/allowlist")
def allowlist_list_ep(tenant: str | None = None,
                      actor: str = Depends(_require("operator"))):
    return {"allowlist": db.allowlist_list(tenant)}


@app.delete("/v1/allowlist/{entry_id}")
def allowlist_delete_ep(entry_id: int, actor: str = Depends(_require("operator"))):
    if not db.allowlist_delete(entry_id):
        raise HTTPException(404, "allowlist entry not found")
    _audit(actor, "allowlist.delete", f"id={entry_id}")
    return {"status": "ok"}


@app.delete("/v1/allowlist")
def allowlist_delete_q(id: int | None = None, tenant: str | None = None,
                       cidr: str | None = None,
                       actor: str = Depends(_require("operator"))):
    """Variante por query: ?id= o ?tenant=&cidr=."""
    ok = False
    if id is not None:
        ok = db.allowlist_delete(id)
        detail = f"id={id}"
    elif tenant and cidr:
        ok = db.allowlist_delete_pair(tenant, cidr)
        detail = f"tenant={tenant} cidr={cidr}"
    else:
        raise HTTPException(400, "id o tenant+cidr son obligatorios")
    if not ok:
        raise HTTPException(404, "allowlist entry not found")
    _audit(actor, "allowlist.delete", detail)
    return {"status": "ok"}


# ---------- waf_rules (SecLang por tenant) ----------
#
# El panel guarda reglas WAF en SecLang multilínea; el edge las recibe ya
# concatenadas en el pull (waf_directives) y las evalúa en su motor.

WAF_MAX_DIRECTIVES = 64 * 1024      # 64KB por regla: de sobra para SecLang


def _waf_rule_out(r: dict, full: bool = False) -> dict:
    """Serialización de waf_rules. En listados las directives se truncan a
    200 chars + '…'; el detalle /{id} las devuelve completas."""
    d = dict(r)
    d["enabled"] = bool(d["enabled"])
    if not full and len(d["directives"]) > 200:
        d["directives"] = d["directives"][:200] + "…"
        d["truncated"] = True
    return d


@app.post("/v1/waf-rules")
def create_waf_rule(body: dict = Body(default={}),
                    tenant: str | None = None, name: str | None = None,
                    directives: str | None = None,
                    actor: str = Depends(_require("operator"))):
    tenant = _b(body, tenant, "tenant")
    name = _b(body, name, "name")
    directives = _b(body, directives, "directives")
    if not tenant:
        raise HTTPException(400, "tenant es obligatorio")
    if not isinstance(name, str) or not name.strip():
        raise HTTPException(400, "name es obligatorio")
    if not db.get_tenant(tenant):
        raise HTTPException(404, "tenant not found")
    if not isinstance(directives, str) or not directives.strip():
        raise HTTPException(400, "directives no puede estar vacío")
    if len(directives.encode("utf-8", "replace")) > WAF_MAX_DIRECTIVES:
        raise HTTPException(400, "directives excede el máximo de 64KB")
    rid = db.add_waf_rule(tenant, name.strip(), directives)
    if rid is None:
        raise HTTPException(409, "ya existe una waf_rule con ese name en el tenant")
    _audit(actor, "waf_rule.create",
           f"id={rid} tenant={tenant} name={name.strip()}")
    return {"id": rid}


@app.get("/v1/waf-rules")
def list_waf_rules_ep(tenant: str, actor: str = Depends(_require("viewer"))):
    """Lista del tenant — directives truncadas a 200 chars (vista previa)."""
    return {"waf_rules": [_waf_rule_out(r) for r in db.list_waf_rules(tenant)]}


@app.get("/v1/waf-rules/{rule_id}")
def get_waf_rule_ep(rule_id: int, actor: str = Depends(_require("viewer"))):
    """Detalle completo — incluye las directives enteras."""
    r = db.get_waf_rule(rule_id)
    if not r:
        raise HTTPException(404, "waf_rule not found")
    return _waf_rule_out(r, full=True)


@app.post("/v1/waf-rules/{rule_id}/toggle")
def toggle_waf_rule_ep(rule_id: int, enabled: bool | None = None,
                       body: dict = Body(default={}),
                       actor: str = Depends(_require("operator"))):
    """Flip de enabled si no se pasa nada; con enabled= fija el valor."""
    r = db.get_waf_rule(rule_id)
    if not r:
        raise HTTPException(404, "waf_rule not found")
    en = _b(body, enabled, "enabled")
    if en is None:
        en = not bool(r["enabled"])            # flip
    elif isinstance(en, str):
        en = en.strip().lower() in ("1", "true", "yes", "on")
    db.set_waf_rule_enabled(rule_id, bool(en))
    _audit(actor, "waf_rule.toggle", f"id={rule_id} enabled={bool(en)}")
    return {"status": "ok", "enabled": bool(en)}


@app.delete("/v1/waf-rules/{rule_id}")
def delete_waf_rule_ep(rule_id: int, actor: str = Depends(_require("operator"))):
    if not db.delete_waf_rule(rule_id):
        raise HTTPException(404, "waf_rule not found")
    _audit(actor, "waf_rule.delete", f"id={rule_id}")
    return {"status": "ok"}


# ---------- canary paths (honeypot) ----------
#
# Paths aleatorios /px-<hex> que ningún cliente legítimo debería pedir.
# El edge los recibe en el pull (canary_paths), deniega el request y lo
# reporta como evento con reason=canary[:path] vía POST /v1/events — ahí
# record_event incrementa el contador hits del path correspondiente.

@app.post("/v1/canary/generate")
def canary_generate(body: dict = Body(default={}),
                    tenant: str | None = None,
                    actor: str = Depends(_require("operator"))):
    """Genera un canary path aleatorio (/px-<16 hex>) para el tenant."""
    tenant = _b(body, tenant, "tenant")
    if not tenant:
        raise HTTPException(400, "tenant es obligatorio")
    if not db.get_tenant(tenant):
        raise HTTPException(404, "tenant not found")
    # reintenta si colisiona con un path existente (prácticamente imposible)
    cid = None
    path = None
    for _ in range(5):
        path = "/px-" + secrets.token_hex(8)
        cid = db.add_canary_path(tenant, path)
        if cid is not None:
            break
    if cid is None:
        raise HTTPException(500, "no se pudo generar un path único")
    _audit(actor, "canary.generate", f"tenant={tenant} path={path}")
    return {"id": cid, "path": path}


@app.get("/v1/canary")
def canary_list(tenant: str, actor: str = Depends(_require("viewer"))):
    """Paths canary del tenant con su contador de hits."""
    return {"canary_paths": db.list_canary_paths(tenant)}


@app.delete("/v1/canary/{canary_id}")
def canary_delete(canary_id: int, actor: str = Depends(_require("operator"))):
    if not db.delete_canary_path(canary_id):
        raise HTTPException(404, "canary path not found")
    _audit(actor, "canary.delete", f"id={canary_id}")
    return {"status": "ok"}


# ---------- credential canaries (v1.6) ----------
#
# Marcadores pxc_<hex> que el operador planta en listas de credenciales
# que distribuye (o sospecha filtradas). El edge los recibe en el pull
# (cred_canaries) y snifea bodies de POSTs a auth_paths: un hit =
# la lista se está usando contra el sitio → score máximo + deny, y el
# evento reason=credcanary:<marker> incrementa hits aquí.

@app.post("/v1/cred-canary/generate")
def cred_canary_generate(body: dict = Body(default={}),
                         tenant: str | None = None,
                         actor: str = Depends(_require("operator"))):
    """Genera un marcador credencial-trampa (pxc_<16 hex>) para el tenant."""
    tenant = _b(body, tenant, "tenant")
    if not tenant:
        raise HTTPException(400, "tenant es obligatorio")
    if not db.get_tenant(tenant):
        raise HTTPException(404, "tenant not found")
    cid = None
    marker = None
    for _ in range(5):
        marker = "pxc_" + secrets.token_hex(8)
        cid = db.add_cred_canary(tenant, marker)
        if cid is not None:
            break
    if cid is None:
        raise HTTPException(500, "no se pudo generar un marcador único")
    _audit(actor, "cred_canary.generate", f"tenant={tenant} id={cid}")
    return {"id": cid, "marker": marker}


@app.get("/v1/cred-canary")
def cred_canary_list(tenant: str, actor: str = Depends(_require("viewer"))):
    """Marcadores cred-trampa del tenant con su contador de hits."""
    return {"cred_canaries": db.list_cred_canaries(tenant)}


@app.delete("/v1/cred-canary/{canary_id}")
def cred_canary_delete(canary_id: int, actor: str = Depends(_require("operator"))):
    if not db.delete_cred_canary(canary_id):
        raise HTTPException(404, "cred canary not found")
    _audit(actor, "cred_canary.delete", f"id={canary_id}")
    return {"status": "ok"}


# ---------- dominios (SaaS "asigna tu dominio") ----------
#
# Flujo: POST /v1/domains (pending) → el cliente publica el verify_token
# (archivo .well-known o TXT DNS) → POST /{id}/verify (verified) →
# POST /{id}/toggle active=1 → el dominio sale como vhost en el pull del edge.

# hostname válido: labels alnum+guion, ≥1 punto, TLD alfabético o punycode.
_DOMAIN_RX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


def _normalize_domain(raw: str) -> str:
    """Apex normalizado: lowercase, sin esquema, sin puerto/path/userinfo,
    sin punto final FQDN y sin 'www.' inicial (el match de www lo hace el edge)."""
    d = (raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)  # quita http://, https://, etc.
    d = d.split("/", 1)[0]                        # sin path
    d = d.split("@")[-1]                          # sin userinfo
    d = d.rstrip(".")                             # FQDN trailing dot fuera
    if d.startswith("["):                         # literal IPv6 (se rechaza luego)
        d = d[1:].split("]", 1)[0]
    else:
        d = d.split(":", 1)[0]                    # sin puerto
    if d.startswith("www."):
        d = d[4:]
    return d


def _domain_valid(d: str) -> bool:
    """Hostname público válido y NO un literal IP."""
    if not d or len(d) > 253:
        return False
    try:
        ipaddress.ip_address(d)
        return False                       # IP literal: no es dominio asignable
    except ValueError:
        pass
    return bool(_DOMAIN_RX.match(d))


def _origin_url_valid(u: str) -> bool:
    """http(s)://host[:port][/path-base] — rechaza file://, gopher://, sin host,
    credenciales embebidas, query/fragment y puertos inválidos."""
    try:
        p = urllib.parse.urlparse((u or "").strip())
        _ = p.port                          # ValueError si el puerto es malo
    except ValueError:
        return False
    if p.scheme not in ("http", "https"):
        return False
    if not p.hostname or p.username or p.password:
        return False
    if p.query or p.fragment:
        return False
    # hostname ya viene lowercase y sin corchetes IPv6 via urlparse
    return bool(re.fullmatch(r"[a-z0-9.\-:]+", p.hostname))


def _domain_public(d: dict) -> dict:
    """Serialización para listar: NUNCA secretos completos.

    verify_token → 8 primeros chars + '…' (suficiente para identificarlo);
    origin_secret → 'px_…' fijo (el real solo sale por /origin-secret)."""
    return {
        "id": d["id"],
        "tenant_id": d["tenant_id"],
        "domain": d["domain"],
        "origin_url": d["origin_url"],
        "method": d["method"],
        "status": d["status"],
        "active": d["active"],
        "created_at": d["created_at"],
        "verified_at": d["verified_at"],
        "last_check": d.get("last_check"),
        "origin_secret": "px_…",
        "verify_token": (d["verify_token"] or "")[:8] + "…",
    }


def _verify_file(domain: str, verify_token: str):
    """method=file — GET http://{domain}/.well-known/proxea-verify.txt.

    Solo http (el dominio aún no tiene cert propio), máx 2 redirects
    re-validados, body máx 4KB. Anti-SSRF: la resolución DNS es estricta
    (cualquier IP no pública rechaza el host entero) y la conexión va
    pineada a la IP validada — ni rebinding ni redirects a la red
    interna (egress.py). Devuelve (ok, detail)."""
    url = f"http://{domain}/.well-known/proxea-verify.txt"
    try:
        status, body, _final = http_get_pinned(url, timeout=6, max_redirects=2)
    except EgressBlocked as e:
        return False, f"destino no permitido: {str(e)[:160]}"
    except Exception as e:
        return False, f"http error: {str(e)[:160]}"
    if status != 200:
        return False, f"http {status}"
    if len(body) > 4096:
        return False, "respuesta >4KB"
    if body.decode("utf-8", "replace").strip() == verify_token:
        return True, "archivo .well-known verificado"
    return False, "token no encontrado en el archivo"


def _verify_dns(domain: str, verify_token: str):
    """method=dns — TXT proxea-verify.{domain} debe contener el token.

    Usa `dig +short TXT`; si dig no existe cae a nslookup; si tampoco → 503."""
    name = f"proxea-verify.{domain}"
    try:
        out = subprocess.run(["dig", "+short", "TXT", name],
                             capture_output=True, text=True, timeout=6)
        txt = out.stdout
    except FileNotFoundError:
        try:
            out = subprocess.run(["nslookup", "-type=TXT", name],
                                 capture_output=True, text=True, timeout=6)
            txt = out.stdout
        except FileNotFoundError:
            raise HTTPException(503, "dns tools no disponibles (dig|nslookup)")
        except subprocess.TimeoutExpired:
            return False, "dns: timeout en nslookup"
    except subprocess.TimeoutExpired:
        return False, "dns: timeout en dig"
    if verify_token in (txt or ""):
        return True, "registro TXT verificado"
    return False, "token no encontrado en TXT"


@app.post("/v1/domains")
def create_domain(body: dict = Body(default={}),
                  tenant: str | None = None, domain: str | None = None,
                  origin_url: str | None = None, method: str | None = None,
                  actor: str = Depends(_require("operator"))):
    tenant = _b(body, tenant, "tenant")
    domain = _b(body, domain, "domain")
    origin_url = _b(body, origin_url, "origin_url")
    method = (_b(body, method, "method", "file") or "file").strip().lower()
    if not tenant or not domain or not origin_url:
        raise HTTPException(400, "tenant, domain y origin_url son obligatorios")
    if not db.get_tenant(tenant):
        raise HTTPException(404, "tenant not found")
    if method not in ("file", "dns"):
        raise HTTPException(400, "method inválido (file|dns)")
    d = _normalize_domain(domain)
    if not _domain_valid(d):
        raise HTTPException(400, "domain inválido (hostname público, no IP literal)")
    origin_url = origin_url.strip()
    if not _origin_url_valid(origin_url):
        raise HTTPException(400, "origin_url inválido (http(s)://host[:port][/path])")
    osecret = "px_" + secrets.token_urlsafe(24)
    vtok = "pxv_" + secrets.token_urlsafe(20)
    did = db.add_domain(tenant, d, origin_url, osecret, vtok, method)
    if did is None:
        raise HTTPException(409, "domain ya registrado para este tenant")
    _audit(actor, "domain.create", f"tenant={tenant} domain={d} method={method}")
    # origin_secret y verify_token completos SOLO se devuelven aquí, al crear
    return {
        "id": did,
        "domain": d,
        "origin_url": origin_url,
        "origin_secret": osecret,
        "verify_token": vtok,
        "method": method,
        "status": "pending",
        "instructions": {
            "file": {
                "url": f"http://{d}/.well-known/proxea-verify.txt",
                "content": vtok,
            },
            "dns": {
                "record": f"proxea-verify.{d} TXT",
                "value": vtok,
            },
        },
    }


@app.get("/v1/domains")
def list_domains_ep(tenant: str | None = None,
                    actor: str = Depends(_require("viewer"))):
    """Lista de dominios — los secretos siempre enmascarados."""
    return {"domains": [_domain_public(d) for d in db.list_domains(tenant)]}


@app.post("/v1/domains/{domain_id}/verify")
def verify_domain(domain_id: int, actor: str = Depends(_require("operator"))):
    """Ejecuta la verificación real según el method del dominio."""
    d = db.get_domain(domain_id)
    if not d:
        raise HTTPException(404, "domain not found")
    if d["method"] == "dns":
        ok, detail = _verify_dns(d["domain"], d["verify_token"])
    else:
        ok, detail = _verify_file(d["domain"], d["verify_token"])
    if ok:
        db.set_domain_verified(domain_id, detail)
        _audit(actor, "domain.verify", f"id={domain_id} domain={d['domain']}")
        return {"status": "verified", "detail": detail}
    db.set_domain_check(domain_id, detail)
    return {"status": "pending", "detail": detail}


@app.post("/v1/domains/{domain_id}/toggle")
def toggle_domain(domain_id: int, active: bool | None = None,
                  body: dict = Body(default={}),
                  actor: str = Depends(_require("operator"))):
    """active=1 solo si el dominio ya está verified (400 si pending)."""
    d = db.get_domain(domain_id)
    if not d:
        raise HTTPException(404, "domain not found")
    en = _b(body, active, "active")
    if en is None:
        raise HTTPException(400, "active es obligatorio")
    if isinstance(en, str):
        en = en.strip().lower() in ("1", "true", "yes", "on")
    if en and d["status"] != "verified":
        raise HTTPException(400, "domain no verificado: activa solo tras verificar")
    db.set_domain_active(domain_id, bool(en))
    _audit(actor, "domain.toggle", f"id={domain_id} active={bool(en)}")
    return {"status": "ok", "active": bool(en)}


@app.get("/v1/domains/{domain_id}/origin-secret")
def domain_origin_secret(domain_id: int,
                         actor: str = Depends(_require("operator"))):
    """ÚNICO endpoint que revela origin_secret. Queda en audit_log con actor."""
    d = db.get_domain(domain_id)
    if not d:
        raise HTTPException(404, "domain not found")
    _audit(actor, "domain.secret.reveal", f"id={domain_id} domain={d['domain']}")
    return {"origin_secret": d["origin_secret"]}


@app.delete("/v1/domains/{domain_id}")
def delete_domain_ep(domain_id: int, actor: str = Depends(_require("operator"))):
    d = db.get_domain(domain_id)
    if not db.delete_domain(domain_id):
        raise HTTPException(404, "domain not found")
    _audit(actor, "domain.delete",
           f"id={domain_id} domain={d['domain'] if d else '?'}")
    return {"status": "ok"}


@app.get("/v1/domains/verify-status/{domain_id}")
def domain_verify_status(domain_id: int,
                         actor: str = Depends(_require("viewer"))):
    """Estado para polling desde el panel: status + active + último chequeo."""
    d = db.get_domain(domain_id)
    if not d:
        raise HTTPException(404, "domain not found")
    return {"status": d["status"], "active": bool(d["active"]),
            "last_check": d.get("last_check")}


# ---------- simulador (misma semántica que internal/rules/rules.go) ----------

def _eval_rules(rules: list, rc: dict):
    """Replica rules.go: primer match gana, en orden de id.

    signature/rate = regex sobre URI; ua = contains case-insensitive;
    geo = ISO eq; asn = contains; method = eq; enabled=0 se salta;
    reglas con patrón/acción inválidos se descartan (como Compile).
    """
    for r in rules:
        if not r.get("enabled"):
            continue
        kind, pat = r.get("kind"), r.get("pattern") or ""
        if kind in ("signature", "rate"):
            try:
                rx = re.compile(pat)
            except re.error:
                continue  # patrón malo → regla ignorada
            ok = bool(rx.search(rc.get("uri") or ""))
        elif kind == "ua":
            ok = pat.lower() in (rc.get("ua") or "").lower()
        elif kind == "geo":
            ok = bool(rc.get("country")) and \
                (rc.get("country") or "").lower() == pat.lower()
        elif kind == "asn":
            ok = bool(rc.get("asn")) and \
                pat.lower() in (rc.get("asn") or "").lower()
        elif kind == "method":
            ok = (rc.get("method") or "").lower() == pat.lower()
        else:
            continue  # kind desconocido → regla ignorada
        if not ok:
            continue
        action = r.get("action") or ""
        if action in ("deny", "tarpit", "allow"):
            return {"matched": True, "matched_rule_id": r["id"],
                    "action": action, "score_delta": 0, "verdict": action}
        if action.startswith("score:"):
            try:
                n = float(action.split(":", 1)[1])
            except ValueError:
                continue
            if n <= 0:
                continue
            return {"matched": True, "matched_rule_id": r["id"],
                    "action": action, "score_delta": n, "verdict": "score"}
        continue  # acción desconocida → regla ignorada
    return {"matched": False, "matched_rule_id": None, "action": None,
            "score_delta": 0, "verdict": "pass"}


@app.post("/v1/simulate")
def simulate(body: dict = Body(default={}),
             tenant: str | None = None, actor: str = Depends(_require("operator"))):
    """Evalúa las reglas del tenant como lo haría el edge. Sin side-effects."""
    tenant = _b(body, tenant, "tenant")
    if not tenant:
        raise HTTPException(400, "tenant es obligatorio")
    rc = {
        "uri": body.get("path") or body.get("uri") or "",
        "method": body.get("method") or "",
        "ua": body.get("ua") or "",
        "country": body.get("country") or "",
        "asn": body.get("asn") or "",
    }
    return _eval_rules(db.list_rules(tenant), rc)


# ---------- stats ----------

@app.get("/v1/stats/summary")
def stats_summary(tenant: str | None = None, hours: int = 24,
                  actor: str = Depends(_require("viewer"))):
    hours = max(1, min(hours, 720))
    return db.stats_summary(tenant, hours)


@app.get("/v1/metering")
def metering(tenant: str | None = None, hours: int = 24,
             actor: str = Depends(_require("viewer"))):
    """Tráfico agregado por dominio en la ventana (v1.6).

    Lo empuja el edge en cada heartbeat; hours acota la ventana
    (default 24). Para cuotas SaaS: requests + bytes in/out por
    dominio del tenant."""
    if hours < 1 or hours > 24 * 30:
        raise HTTPException(400, "hours fuera de rango (1-720)")
    return {"window_hours": hours,
            "domains": db.metering_summary(tenant, hours)}


@app.get("/v1/stats/timeseries")
def stats_timeseries(tenant: str | None = None, hours: int = 24,
                     actor: str = Depends(_require("viewer"))):
    hours = max(1, min(hours, 720))
    return {"buckets": db.stats_timeseries(tenant, hours)}


# ---------- edges: enroll, heartbeat, config ----------

@app.post("/v1/edges/enroll")
def enroll(body: dict = Body(default={}),
           tenant: str | None = None, enroll_token: str | None = None,
           edge_id: str | None = None):
    """Sin Bearer: el edge presenta el enroll_token del tenant y recibe
    su propio edge_token (multi-edge)."""
    tenant = _b(body, tenant, "tenant")
    etok = _b(body, enroll_token, "enroll_token")
    eid = _b(body, edge_id, "edge_id", "default")
    if not tenant or not etok:
        raise HTTPException(400, "tenant y enroll_token son obligatorios")
    row = db.get_tenant(tenant)
    if not row:
        raise HTTPException(404, "tenant not found")
    if not row.get("enroll_token_hash") or \
            not secrets.compare_digest(token_hash(etok), row["enroll_token_hash"]):
        raise HTTPException(401, "unauthorized")
    tok = db.add_edge_token(tenant, eid)
    _audit(f"edge:{eid}", "edge.enroll", f"tenant={tenant} edge_id={eid}")
    return {"edge_token": tok}


@app.post("/v1/edges/{tenant}/heartbeat")
def heartbeat(tenant: str, request: Request, body: dict = Body(default={}),
              edge_id: str | None = None, version: str | None = None,
              uptime_s: int | None = None, rules_count: int | None = None,
              rps_1m: float | None = None,
              authorization: str | None = Header(None)):
    _check_edge(tenant, authorization, request)
    db.record_heartbeat(
        tenant,
        _b(body, edge_id, "edge_id", "default"),
        _b(body, version, "version"),
        _b(body, uptime_s, "uptime_s"),
        _b(body, rules_count, "rules_count"),
        _b(body, rps_1m, "rps_1m"),
    )
    # metering v1.6: deltas por vhost que viajan en el mismo latido.
    meter = body.get("meter") if isinstance(body, dict) else None
    if meter:
        db.record_metering(tenant, meter)
    return {"status": "ok"}


@app.get("/v1/edges")
def list_edges(tenant: str | None = None,
               actor: str = Depends(_require("admin"))):
    """Edges con heartbeat: last_seen <90s = online."""
    return {"edges": db.list_edges(tenant)}


@app.post("/v1/edges/{tenant}/ban")
def report_ban(tenant: str, request: Request, ip: str, reason: str, score: float, until: int,
               authorization: str | None = Header(None)):
    _check_edge(tenant, authorization, request)
    db.record_ban(tenant, ip, reason, score, until)
    _audit(f"edge:{tenant}", "ban.report",
           f"ip={ip} reason={reason} score={score} until={until}")
    return {"status": "ok"}


@app.get("/v1/edges/{tenant}/config")
def edge_config(tenant: str, request: Request, authorization: str | None = Header(None)):
    _check_edge(tenant, authorization, request)
    return {
        "tenant": tenant,
        "rules": db.list_rules(tenant),          # incluye sample_pct
        "feeds": [],
        "allowlist": [{"cidr": r["cidr"], "note": r["note"]}
                      for r in db.allowlist_list(tenant)],
        "warm": db.warm_scores(tenant),           # reputación persistente
        # vhosts: dominios verified+active — el edge enruta por Host y firma
        # al origen con X-Proxea-Origin-Auth = origin_secret
        "vhosts": db.list_vhosts(tenant),
        # SecLang concatenada de las waf_rules enabled ("" si no hay ninguna)
        "waf_directives": db.waf_directives_bundle(tenant),
        # honeypot paths activos del tenant ([] si no hay)
        "canary_paths": db.canary_paths_active(tenant),
        # marcadores credenciales-trampa (v1.6): el edge los busca en
        # bodies de POSTs a auth_paths ([] si no hay)
        "cred_canaries": db.cred_canaries_active(tenant),
        "ts": int(time.time()),
    }


# ---------- events ----------

@app.post("/v1/events")
def report_event(tenant: str, request: Request, ev: dict, authorization: str | None = Header(None)):
    _check_edge(tenant, authorization, request)
    db.record_event(tenant, ev)
    return {"status": "ok"}


@app.get("/v1/events")
def list_events(tenant: str | None = None, limit: int = 200,
                actor: str = Depends(_require("viewer"))):
    return {"events": db.recent_events(tenant, min(limit, 1000))}


@app.get("/v1/events/stream")
async def events_stream(tenant: str | None = None,
                        actor: str = Depends(_require("viewer"))):
    """SSE live tail: últimos 10 eventos + poll cada 2s por id>last_id.
    Máx 10 minutos; keepalive ':ka' cada 15s sin eventos."""
    async def gen():
        last_id = 0
        for r in reversed(db.recent_events(tenant, 10)):
            last_id = max(last_id, r["id"])
            yield f"data: {json.dumps(r)}\n\n"
        deadline = time.monotonic() + 600
        last_send = time.monotonic()
        while time.monotonic() < deadline:
            sent = False
            for r in db.events_after(tenant, last_id):
                last_id = r["id"]
                yield f"data: {json.dumps(r)}\n\n"
                sent = True
            now = time.monotonic()
            if sent:
                last_send = now
            elif now - last_send >= 15:
                yield ":ka\n\n"
                last_send = now
            await asyncio.sleep(2)

    return StreamingResponse(
        gen(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---------- público: status ----------

def _mask_ip(ip: str | None) -> str:
    """a.b.x.x — el status público nunca expone IPs completas."""
    if not ip:
        return "unknown"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.x.x"
    return ip.split(":")[0] + "::x"


def _age(ts: int) -> str:
    s = max(0, int(time.time()) - ts)
    if s < 60:
        return f"hace {s}s"
    if s < 3600:
        return f"hace {s // 60}m"
    return f"hace {s // 3600}h"


_EVENT_ICON = {"deny": "✕", "tarpit": "⏳", "allow": "✓", "score": "＋", "ban": "✕"}


@app.get("/v1/public/status")
def public_status():
    """Agregados públicos para la status page del sitio.

    Sin auth, sin PII: contadores + eventos recientes con IP enmascarada.
    edges_online se deriva de heartbeats (<90s), no de eventos.
    """
    now = int(time.time())
    with db.connect() as c:
        bans_active = c.execute(
            "SELECT COUNT(*) AS n, COALESCE(MAX(score),0) AS top FROM bans WHERE until>?",
            (now,),
        ).fetchone()
        ev_hour = c.execute(
            "SELECT COUNT(*) AS n FROM events WHERE created_at>?",
            (now - 3600,),
        ).fetchone()["n"]
        edges = c.execute(
            "SELECT COUNT(*) AS n FROM edge_heartbeats WHERE last_seen>?",
            (now - 90,),
        ).fetchone()["n"]
        last_events = [dict(r) for r in c.execute(
            "SELECT ip,decision,reason,score,created_at FROM events ORDER BY id DESC LIMIT 8"
        )]
        last_ban = c.execute(
            "SELECT created_at FROM bans ORDER BY id DESC LIMIT 1"
        ).fetchone()

    recent = [
        {
            "icon": _EVENT_ICON.get(e["decision"] or "", "＋"),
            "text": f"{e['decision']} {_mask_ip(e['ip'])} — {e['reason']} · score {e['score']}",
            "meta": _age(e["created_at"]),
        }
        for e in last_events
    ]
    edge_up = edges > 0
    return {
        "ok": True,
        "bans_active": bans_active["n"],
        "top_score": bans_active["top"],
        "events_per_hour": ev_hour,
        "edges_online": edges,
        "recent_events": recent,
        "services": [
            {"name": "proxea-control", "state": "up", "detail": "FastAPI + SQLite"},
            {
                "name": "proxea-edge",
                "state": "up" if edge_up else "down",
                "detail": _age(last_ban["created_at"]) if last_ban else "sin bans reportados",
            },
        ],
        "ts": now,
    }


# ---------- métricas Prometheus (sin auth, sin IPs) ----------

def _lbl(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


@app.get("/metrics")
def metrics():
    now = int(time.time())
    with db.connect() as c:
        ev_rows = c.execute(
            "SELECT tenant_id, decision, COUNT(*) AS n FROM events "
            "GROUP BY tenant_id, decision").fetchall()
        bans_active = c.execute(
            "SELECT COUNT(*) AS n FROM bans WHERE until>?", (now,)).fetchone()["n"]
        rule_rows = c.execute(
            "SELECT tenant_id, COUNT(*) AS n FROM rules WHERE enabled=1 "
            "GROUP BY tenant_id").fetchall()
        edges_online = c.execute(
            "SELECT COUNT(*) AS n FROM edge_heartbeats WHERE last_seen>?",
            (now - 90,)).fetchone()["n"]
        ev_hour = c.execute(
            "SELECT COUNT(*) AS n FROM events WHERE created_at>?",
            (now - 3600,)).fetchone()["n"]

    out = [
        "# HELP proxea_events_total Eventos reportados por los edges",
        "# TYPE proxea_events_total counter",
    ]
    for r in ev_rows:
        out.append(
            f'proxea_events_total{{tenant="{_lbl(r["tenant_id"])}",'
            f'decision="{_lbl(r["decision"] or "unknown")}"}} {r["n"]}')
    out += [
        "# HELP proxea_bans_active Bans activos",
        "# TYPE proxea_bans_active gauge",
        f"proxea_bans_active {bans_active}",
        "# HELP proxea_rules_active Reglas habilitadas por tenant",
        "# TYPE proxea_rules_active gauge",
    ]
    for r in rule_rows:
        out.append(
            f'proxea_rules_active{{tenant="{_lbl(r["tenant_id"])}"}} {r["n"]}')
    out += [
        "# HELP proxea_edges_online Edges con heartbeat <90s",
        "# TYPE proxea_edges_online gauge",
        f"proxea_edges_online {edges_online}",
        "# HELP proxea_events_hour Eventos en la última hora",
        "# TYPE proxea_events_hour gauge",
        f"proxea_events_hour {ev_hour}",
    ]
    return PlainTextResponse("\n".join(out) + "\n")


# ---------- alertas webhook ----------

ALERT_COOLDOWN_S = 1800       # mismo kind+tenant no repite en <30min
_edge_prev_online: dict = {}  # estado online previo por (tenant, edge_id)


@app.get("/v1/alerts/config")
def alerts_get(tenant: str | None = None,
               actor: str = Depends(_require("operator"))):
    return {"alerts": db.alert_config_list(tenant)}


@app.post("/v1/alerts/config")
def alerts_set(body: dict = Body(default={}),
               tenant: str | None = None, webhook_url: str | None = None,
               kinds: str | None = None, enabled: bool | None = None,
               actor: str = Depends(_require("operator"))):
    tenant = _b(body, tenant, "tenant")
    url = _b(body, webhook_url, "webhook_url")
    kinds = _b(body, kinds, "kinds", "ban_storm,edge_down")
    en = _b(body, enabled, "enabled", True)
    if isinstance(kinds, list):
        kinds = ",".join(str(k) for k in kinds)
    if isinstance(en, str):
        en = en.strip().lower() in ("1", "true", "yes", "on")
    if not tenant or not url:
        raise HTTPException(400, "tenant y webhook_url son obligatorios")
    # SSRF guard (S10): la URL se valida en config-time — sin esquema
    # raro, sin IPs internas salvo opt-in — y se re-valida en post-time
    # porque el DNS puede cambiar después de configurada.
    try:
        check_webhook_url(url, allow_private=_WEBHOOK_ALLOW_PRIVATE)
    except EgressBlocked as e:
        raise HTTPException(400, f"webhook_url no permitida: {e}")
    db.alert_config_set(tenant, url, str(kinds), bool(en))
    _audit(actor, "alerts.config", f"tenant={tenant} kinds={kinds} enabled={bool(en)}")
    return {"status": "ok"}


# Opener sin redirects para webhooks: un endpoint de webhook acepta el
# POST directamente; si redirige, algo va mal — y un redirect es la vía
# clásica de saltarse la validación de la URL original hacia la red interna.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_webhook_opener = urllib.request.build_opener(_NoRedirect)


def _post_webhook(url: str, payload: dict):
    # re-validación en post-time: el DNS pudo cambiar desde el config
    check_webhook_url(url, allow_private=_WEBHOOK_ALLOW_PRIVATE)
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    _webhook_opener.open(req, timeout=10).read()


def _fire_alert(kind: str, tenant: str, detail: str, configs: list, now: int):
    cfg = next((c for c in configs if c["tenant_id"] == tenant), None)
    if not cfg:
        return
    kinds = [k.strip() for k in (cfg["kinds"] or "").split(",") if k.strip()]
    if kind not in kinds:
        return
    if db.alert_recently_sent(kind, tenant, now - ALERT_COOLDOWN_S):
        return  # cooldown 30min
    payload = {"kind": kind, "tenant": tenant, "detail": detail, "ts": now}
    try:
        _post_webhook(cfg["webhook_url"], payload)
        db.alert_mark_sent(kind, tenant, now)
    except Exception:
        pass  # webhook caído: no marca cooldown, reintenta en el próximo tick


def check_alerts(now: int | None = None):
    """Un paso de evaluación de alertas (el loop lo corre cada 60s).

    ban_storm: >5 bans nuevos en 5min por tenant.
    edge_down: heartbeat last_seen >300s si antes estaba online.
    """
    now = int(now or time.time())
    with db.connect() as c:
        storms = [dict(r) for r in c.execute(
            "SELECT tenant_id, COUNT(*) AS n FROM bans WHERE created_at>? "
            "GROUP BY tenant_id HAVING n>5", (now - 300,))]
        heartbeats = [dict(r) for r in c.execute("SELECT * FROM edge_heartbeats")]
        configs = [dict(r) for r in c.execute(
            "SELECT * FROM alert_config WHERE enabled=1")]

    for s in storms:
        _fire_alert("ban_storm", s["tenant_id"],
                    f"{s['n']} bans nuevos en 5min", configs, now)

    for hb in heartbeats:
        key = (hb["tenant_id"], hb["edge_id"])
        online = (now - hb["last_seen"]) < 90
        was = _edge_prev_online.get(key, online)  # primera vez: estado actual
        if was and (now - hb["last_seen"]) > 300:
            _fire_alert("edge_down", hb["tenant_id"],
                        f"edge {hb['edge_id']} sin heartbeat "
                        f"hace {now - hb['last_seen']}s", configs, now)
        _edge_prev_online[key] = online


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8090)

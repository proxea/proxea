"""PROXEA control — storage SQLite V2.

Tablas: tenants, rules, bans, events, feeds, edge_heartbeats, admin_tokens,
audit_log, allowlist, ip_reputation, alert_config, alert_sent, edge_tokens,
domains, waf_rules, canary_paths.
Mismo patrón que el resto del stack: un archivo, sin ORM pesado.

_migrate() hace PRAGMA table_info + ALTER TABLE ADD COLUMN cuando falta
una columna — idempotente, corre en cada arranque de DB.
"""
from __future__ import annotations

import hashlib
import ipaddress
import secrets
import sqlite3
import time
from contextlib import contextmanager


def score_key_for(ip: str | None) -> str | None:
    """Entidad de scoring visible para un evento: /64 en IPv6 real.

    IPv4 devuelve None (la granularidad sigue siendo la propia IP); una
    v4-mapped se muestra como su IPv4 canonical. Entradas inválidas no
    inventan clave."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv4Address):
        return None
    if addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(ipaddress.ip_network(f"{addr}/64", strict=False))


def token_hash(token: str) -> str:
    """sha256 hex del token — lo único que toca disco (S7).

    Sin salt deliberado: los tokens son urlsafe de 32+ bytes generados
    con secrets (256+ bits de entropía) — la fuerza bruta offline es
    inviable y las rainbow tables no existen a ese tamaño de espacio.
    Salt/HMAC defenderían secretos de baja entropía; acá solo sumarían
    complejidad y gestión de llaves."""
    return hashlib.sha256(token.encode()).hexdigest()

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    edge_token_hash TEXT NOT NULL,
    enroll_token_hash TEXT,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL,          -- signature|ua|geo|asn|rate|method
    pattern TEXT NOT NULL,
    action TEXT NOT NULL,        -- deny|tarpit|score:+N|allow
    enabled INTEGER NOT NULL DEFAULT 1,
    sample_pct INTEGER NOT NULL DEFAULT 100,   -- canary: % de tráfico que evalúa la regla
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    reason TEXT NOT NULL,
    score REAL NOT NULL,
    until INTEGER NOT NULL,
    note TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bans_active ON bans(ip, until);
CREATE INDEX IF NOT EXISTS idx_bans_ts ON bans(created_at);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    ip TEXT,
    score_key TEXT,
    observed INTEGER,      -- 1 = enforcement hipotético en observe mode; NULL = outcome real
    method TEXT,
    path TEXT,
    ua TEXT,
    country TEXT,
    asn TEXT,
    decision TEXT,
    reason TEXT,
    score REAL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(created_at);
CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_refresh INTEGER,
    item_count INTEGER NOT NULL DEFAULT 0
);
-- heartbeat por edge físico: un tenant puede tener varios edges
CREATE TABLE IF NOT EXISTS edge_heartbeats (
    tenant_id TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    version TEXT,
    uptime_s INTEGER,
    rules_count INTEGER,
    rps_1m REAL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, edge_id)
);
-- tokens admin con rol (RBAC). Se guarda SOLO el hash sha256 del token —
-- el plaintext se muestra una vez al crear y nunca toca disco. Una copia
-- del SQLite (backup mal protegido, error de perms) ya no entrega tokens
-- vivos: son urlsafe de 32+ bytes (256+ bits), fuerza bruta inviable aun
-- sin salt — bcrypt aplica a passwords humanos, no a tokens de esta
-- entropía, y costaría latencia en cada request autenticado.
CREATE TABLE IF NOT EXISTS admin_tokens (
    token_hash TEXT PRIMARY KEY,
    role TEXT NOT NULL,          -- viewer|operator|admin
    label TEXT,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    cidr TEXT NOT NULL,
    note TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE(tenant_id, cidr)
);
-- reputación persistente: el edge siembra estos scores al arrancar (warm)
CREATE TABLE IF NOT EXISTS ip_reputation (
    tenant_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    bans_count INTEGER NOT NULL DEFAULT 0,
    last_ban_ts INTEGER,
    last_score REAL,
    PRIMARY KEY (tenant_id, ip)
);
CREATE TABLE IF NOT EXISTS alert_config (
    tenant_id TEXT PRIMARY KEY,
    webhook_url TEXT NOT NULL,
    kinds TEXT NOT NULL DEFAULT 'ban_storm,edge_down',
    enabled INTEGER NOT NULL DEFAULT 1
);
-- cooldown de alertas: mismo kind+tenant no repite en <30min
CREATE TABLE IF NOT EXISTS alert_sent (
    kind TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    PRIMARY KEY (kind, tenant_id)
);
-- un edge_token por edge físico (enroll). El edge_token del tenant sigue
-- válido. Ambos se guardan hasheados (mismo criterio que admin_tokens).
CREATE TABLE IF NOT EXISTS edge_tokens (
    token_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    edge_id TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
-- modelo SaaS "asigna tu dominio": pending → verified → active=1 → el dominio
-- aparece como vhost en el pull de config del edge.
CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    domain TEXT NOT NULL,          -- apex normalizado (lowercase, sin www.)
    origin_url TEXT NOT NULL,      -- http(s)://host[:port][/path-base]
    origin_secret TEXT NOT NULL,   -- header X-Proxea-Origin-Auth edge→origen
    verify_token TEXT NOT NULL,    -- prueba de control del dominio
    method TEXT NOT NULL DEFAULT 'file',     -- file|dns
    status TEXT NOT NULL DEFAULT 'pending',  -- pending|verified
    active INTEGER NOT NULL DEFAULT 0,
    last_check TEXT,               -- detalle del último intento de verificación
    created_at INTEGER NOT NULL,
    verified_at INTEGER,
    UNIQUE(tenant_id, domain)
);
CREATE INDEX IF NOT EXISTS idx_domains_tenant ON domains(tenant_id);
-- reglas WAF por tenant en SecLang (estilo mod_security): el edge las
-- recibe ya concatenadas en el pull (waf_directives) y las evalúa en su
-- motor. name es único por tenant; enabled decide si viaja en el pull.
CREATE TABLE IF NOT EXISTS waf_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    directives TEXT NOT NULL,      -- SecLang multilínea
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,      -- ISO-8601 UTC
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id, name)
);
-- honeypot paths: paths aleatorios /px-<hex> que ningún cliente legítimo
-- debería pedir. El edge los deniega y reporta eventos reason=canary:*;
-- record_event incrementa hits del path correspondiente.
CREATE TABLE IF NOT EXISTS canary_paths (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    path TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,      -- ISO-8601 UTC
    UNIQUE(tenant_id, path)
);
-- credenciales-trampa (v1.6): marcadores que el edge busca en bodies de
-- POSTs a auth_paths. Un hit = lista de credenciales filtrada siendo
-- probada contra el sitio → ban inmediato en el edge.
CREATE TABLE IF NOT EXISTS cred_canaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    marker TEXT NOT NULL,            -- literal, ej. "pxc_<16hex>"
    hits INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,        -- ISO-8601 UTC
    UNIQUE(tenant_id, marker)
);
-- metering por vhost (v1.6): deltas de tráfico que el edge empuja en
-- cada heartbeat (~30s). Serie temporal — las cuotas SaaS se calculan
-- agregando por tenant/domain/ventana.
CREATE TABLE IF NOT EXISTS metering (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    domain TEXT NOT NULL,            -- '' = tráfico sin vhost asignado
    requests INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL,       -- cuerpo recibido del cliente
    bytes_out INTEGER NOT NULL,      -- respuesta servida (incluye cache)
    ts INTEGER NOT NULL              -- epoch del flush del edge
);
CREATE INDEX IF NOT EXISTS idx_metering_ts ON metering(tenant_id, ts);
"""


class DB:
    def __init__(self, path: str):
        self.path = path
        with self.connect() as c:
            c.executescript(SCHEMA)
            self._migrate(c)

    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        try:
            yield c
            c.commit()
        finally:
            c.close()

    def _migrate(self, c: sqlite3.Connection):
        """ALTER TABLE idempotente para DBs creadas con schema viejo."""
        def cols(table: str) -> set:
            return {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}

        # --- S7: tokens plaintext → hashes sha256, in-place ---
        # Determinista: si existe la columna vieja (edge_token/token), la DB
        # es pre-hash y TODAS las filas se rehashean una única vez; si no,
        # ya migró y no se toca nada. Rehashear in-place preserva la validez
        # de los tokens existentes (sha256(plaintext) matchea al autenticar)
        # — no hace falta reemitir nada.
        tcols = cols("tenants")
        if "edge_token" in tcols:
            c.execute("ALTER TABLE tenants RENAME COLUMN edge_token TO edge_token_hash")
            if "enroll_token" in tcols:
                c.execute("ALTER TABLE tenants RENAME COLUMN enroll_token TO enroll_token_hash")
            else:
                c.execute("ALTER TABLE tenants ADD COLUMN enroll_token_hash TEXT")
            for r in c.execute(
                    "SELECT id, edge_token_hash, enroll_token_hash FROM tenants").fetchall():
                c.execute(
                    "UPDATE tenants SET edge_token_hash=?, enroll_token_hash=? WHERE id=?",
                    (token_hash(r["edge_token_hash"]) if r["edge_token_hash"] else None,
                     token_hash(r["enroll_token_hash"]) if r["enroll_token_hash"] else None,
                     r["id"]))
        elif "enroll_token_hash" not in tcols:
            c.execute("ALTER TABLE tenants ADD COLUMN enroll_token_hash TEXT")

        # backfill de enroll vacíos (DBs legacy o rows sin enroll): token
        # hasheado cuyo plaintext no conoce nadie — igual que antes, que
        # nunca se listaba. Para enrolar un edge nuevo en un tenant legacy
        # hace falta reemisión a nivel SQL; el edge_token del tenant sigue
        # sirviendo para el primer edge.
        if "enroll_token_hash" in cols("tenants"):
            for r in c.execute(
                    "SELECT id FROM tenants WHERE enroll_token_hash IS NULL OR enroll_token_hash=''"
            ).fetchall():
                c.execute("UPDATE tenants SET enroll_token_hash=? WHERE id=?",
                          (token_hash(secrets.token_urlsafe(24)), r["id"]))

        if "token" in cols("admin_tokens"):
            c.execute("ALTER TABLE admin_tokens RENAME COLUMN token TO token_hash")
            for r in c.execute("SELECT token_hash FROM admin_tokens").fetchall():
                c.execute("UPDATE admin_tokens SET token_hash=? WHERE token_hash=?",
                          (token_hash(r["token_hash"]), r["token_hash"]))

        if "token" in cols("edge_tokens"):
            c.execute("ALTER TABLE edge_tokens RENAME COLUMN token TO token_hash")
            for r in c.execute("SELECT token_hash FROM edge_tokens").fetchall():
                c.execute("UPDATE edge_tokens SET token_hash=? WHERE token_hash=?",
                          (token_hash(r["token_hash"]), r["token_hash"]))

        if "sample_pct" not in cols("rules"):
            c.execute("ALTER TABLE rules ADD COLUMN sample_pct INTEGER NOT NULL DEFAULT 100")

        ev_cols = cols("events")
        for col in ("ua", "country", "asn", "score_key"):
            if col not in ev_cols:
                c.execute(f"ALTER TABLE events ADD COLUMN {col} TEXT")
        # observe mode (shadow): 1 marca acciones que enforcement HABRÍA
        # aplicado pero que pasaron al upstream; NULL = outcome real/legacy.
        if "observed" not in ev_cols:
            c.execute("ALTER TABLE events ADD COLUMN observed INTEGER")

        if "note" not in cols("bans"):
            c.execute("ALTER TABLE bans ADD COLUMN note TEXT")

        # domains existe desde SCHEMA (IF NOT EXISTS); la guarda cubre DBs
        # creadas con una versión previa de la tabla sin last_check.
        if "last_check" not in cols("domains"):
            c.execute("ALTER TABLE domains ADD COLUMN last_check TEXT")

        # TTL de tokens: NULL = nunca expira (compat con tokens viejos)
        if "expires_at" not in cols("admin_tokens"):
            c.execute("ALTER TABLE admin_tokens ADD COLUMN expires_at INTEGER")

    # ---------------- bans ----------------

    def record_ban(self, tenant: str, ip: str, reason: str, score: float,
                   until: int, note: str | None = None) -> int:
        now = int(time.time())
        with self.connect() as c:
            cur = c.execute(
                "INSERT INTO bans(tenant_id,ip,reason,score,until,note,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (tenant, ip, reason, score, until, note, now),
            )
            # reputación persistente: cada ban (edge o manual) cuenta
            c.execute(
                "INSERT INTO ip_reputation(tenant_id,ip,bans_count,last_ban_ts,last_score) "
                "VALUES(?,?,1,?,?) "
                "ON CONFLICT(tenant_id,ip) DO UPDATE SET "
                "bans_count=bans_count+1, last_ban_ts=excluded.last_ban_ts, "
                "last_score=excluded.last_score",
                (tenant, ip, now, score),
            )
            return int(cur.lastrowid)

    def active_bans(self, tenant: str | None = None):
        q = "SELECT * FROM bans WHERE until>?"
        args: list = [int(time.time())]
        if tenant:
            q += " AND tenant_id=?"
            args.append(tenant)
        q += " ORDER BY created_at DESC LIMIT 500"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    # ---------------- eventos ----------------

    def record_event(self, tenant: str, ev: dict):
        reason = ev.get("reason") or ""
        score_key = ev.get("score_key") or score_key_for(ev.get("ip"))
        if score_key:
            score_key = score_key[:80]
        # El edge omite observed cuando es false (omitempty). En SQLite
        # queda NULL — mismo valor que una fila legacy — y solo 1 significa
        # "habría sido enforcement pero pasó". Las consultas de evaluación
        # filtran observed=1, así legacy y no-observado quedan fuera igual.
        observed = 1 if ev.get("observed") else None
        with self.connect() as c:
            c.execute(
                "INSERT INTO events(tenant_id,ip,score_key,observed,method,path,ua,country,asn,"
                "decision,reason,score,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    tenant,
                    ev.get("ip"),
                    score_key,
                    observed,
                    ev.get("method"),
                    (ev.get("path") or "")[:300],
                    (ev.get("ua") or "")[:300],
                    ev.get("country"),
                    ev.get("asn"),
                    ev.get("decision"),
                    ev.get("reason"),
                    ev.get("score"),
                    int(time.time()),
                ),
            )
            # hit de canary: el edge deniega requests a un canary path y lo
            # reporta con reason=canary[:/px-...]. Incrementa hits del path
            # correspondiente — candidatos: event.path sin query y, si el
            # reason lo trae embebido ("canary:/px-..."), ese sufijo.
            if reason.startswith("canary"):
                cand = [(ev.get("path") or "").split("?", 1)[0]]
                if ":" in reason:
                    cand.append(reason.split(":", 1)[1].strip())
                for p in cand:
                    cur = c.execute(
                        "UPDATE canary_paths SET hits=hits+1 "
                        "WHERE tenant_id=? AND path=?", (tenant, p))
                    if cur.rowcount:
                        break
            # hit de credential canary: reason=credcanary:<marker> — el
            # sufijo es el marcador mismo (literal, no un path).
            elif reason.startswith("credcanary:"):
                marker = reason.split(":", 1)[1].strip()
                if marker:
                    c.execute(
                        "UPDATE cred_canaries SET hits=hits+1 "
                        "WHERE tenant_id=? AND marker=?", (tenant, marker))

    def recent_events(self, tenant: str | None = None, limit: int = 200):
        q = "SELECT * FROM events"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        q += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    def events_after(self, tenant: str | None, last_id: int, limit: int = 200):
        """Eventos con id > last_id en orden cronológico (para el stream SSE)."""
        q = "SELECT * FROM events WHERE id>?"
        args: list = [last_id]
        if tenant:
            q += " AND tenant_id=?"
            args.append(tenant)
        q += " ORDER BY id ASC LIMIT ?"
        args.append(limit)
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    # ---------------- reglas ----------------

    def list_rules(self, tenant: str):
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM rules WHERE tenant_id=? ORDER BY id", (tenant,))]

    def add_rule(self, tenant: str, kind: str, pattern: str, action: str,
                 sample_pct: int = 100) -> int:
        with self.connect() as c:
            cur = c.execute(
                "INSERT INTO rules(tenant_id,kind,pattern,action,sample_pct,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (tenant, kind, pattern, action, sample_pct, int(time.time())),
            )
            return int(cur.lastrowid)

    def toggle_rule(self, rule_id: int, enabled: bool) -> bool:
        with self.connect() as c:
            cur = c.execute("UPDATE rules SET enabled=? WHERE id=?",
                            (1 if enabled else 0, rule_id))
            return cur.rowcount > 0

    # ---------------- tenants / enrolamiento ----------------

    def get_tenant(self, tenant: str):
        with self.connect() as c:
            r = c.execute("SELECT * FROM tenants WHERE id=?", (tenant,)).fetchone()
            return dict(r) if r else None

    def edge_token_valid(self, tenant: str, token: str):
        """None si el tenant no existe; True/False si el token matchea.

        Acepta el edge_token del tenant O un token enrolado (edge_tokens).
        Comparación por hash: el plaintext jamás está en disco."""
        h = token_hash(token)
        with self.connect() as c:
            r = c.execute("SELECT edge_token_hash FROM tenants WHERE id=?",
                          (tenant,)).fetchone()
            if not r:
                return None
            if r["edge_token_hash"] and secrets.compare_digest(h, r["edge_token_hash"]):
                return True
            ok = c.execute(
                "SELECT 1 FROM edge_tokens WHERE tenant_id=? AND token_hash=?",
                (tenant, h)).fetchone()
            return bool(ok)

    def add_edge_token(self, tenant: str, edge_id: str) -> str:
        """Genera edge_token, guarda SOLO el hash y devuelve el plaintext
        para entregarlo una vez al edge que enrola."""
        token = secrets.token_urlsafe(32)
        with self.connect() as c:
            c.execute(
                "INSERT INTO edge_tokens(token_hash,tenant_id,edge_id,created_at) "
                "VALUES(?,?,?,?)",
                (token_hash(token), tenant, edge_id, int(time.time())),
            )
        return token

    # ---------------- heartbeats ----------------

    def record_heartbeat(self, tenant: str, edge_id: str, version, uptime_s,
                         rules_count, rps_1m):
        with self.connect() as c:
            c.execute(
                "INSERT INTO edge_heartbeats(tenant_id,edge_id,version,uptime_s,"
                "rules_count,rps_1m,last_seen) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(tenant_id,edge_id) DO UPDATE SET "
                "version=excluded.version, uptime_s=excluded.uptime_s, "
                "rules_count=excluded.rules_count, rps_1m=excluded.rps_1m, "
                "last_seen=excluded.last_seen",
                (tenant, edge_id, version, uptime_s, rules_count, rps_1m,
                 int(time.time())),
            )

    def list_edges(self, tenant: str | None = None):
        now = int(time.time())
        q = "SELECT * FROM edge_heartbeats"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        q += " ORDER BY last_seen DESC"
        with self.connect() as c:
            rows = [dict(r) for r in c.execute(q, args)]
        for r in rows:
            r["online"] = (now - r["last_seen"]) < 90  # <90s = online
            r["age_s"] = now - r["last_seen"]
        return rows

    def edges_online_count(self) -> int:
        with self.connect() as c:
            return c.execute(
                "SELECT COUNT(*) AS n FROM edge_heartbeats WHERE last_seen>?",
                (int(time.time()) - 90,)).fetchone()["n"]

    # ---------------- admin tokens (RBAC) ----------------

    def token_role(self, token: str):
        """(role, label) del admin_token o None. Un token con expires_at
        vencido se comporta como inexistente (mismo unauthorized).
        Lookup por hash — el plaintext nunca está en la tabla."""
        now = int(time.time())
        with self.connect() as c:
            r = c.execute(
                "SELECT role,label FROM admin_tokens WHERE token_hash=? "
                "AND (expires_at IS NULL OR expires_at > ?)",
                (token_hash(token), now)).fetchone()
            return (r["role"], r["label"]) if r else None

    def add_admin_token(self, token: str, role: str, label: str | None,
                        expires_at: int | None = None) -> int:
        """Guarda solo el hash; el plaintext lo conoce quien lo creó."""
        with self.connect() as c:
            cur = c.execute(
                "INSERT INTO admin_tokens(token_hash,role,label,created_at,expires_at) "
                "VALUES(?,?,?,?,?)",
                (token_hash(token), role, label, int(time.time()), expires_at),
            )
            return int(cur.lastrowid)  # rowid implícito = id público

    def list_admin_tokens(self):
        """Nunca devuelve el token — solo id, role, label, created_at, expires_at."""
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT rowid AS id, role, label, created_at, expires_at "
                "FROM admin_tokens ORDER BY created_at")]

    def delete_admin_token(self, token_id: int) -> bool:
        with self.connect() as c:
            cur = c.execute("DELETE FROM admin_tokens WHERE rowid=?", (token_id,))
            return cur.rowcount > 0

    # ---------------- audit ----------------

    def add_audit(self, actor: str, action: str, detail: str | None = None):
        with self.connect() as c:
            c.execute(
                "INSERT INTO audit_log(ts,actor,action,detail) VALUES(?,?,?,?)",
                (int(time.time()), actor, action, detail),
            )

    def list_audit(self, limit: int = 200):
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]

    # ---------------- allowlist ----------------

    def allowlist_add(self, tenant: str, cidr: str, note: str | None = None) -> int:
        with self.connect() as c:
            cur = c.execute(
                "INSERT INTO allowlist(tenant_id,cidr,note,created_at) VALUES(?,?,?,?) "
                "ON CONFLICT(tenant_id,cidr) DO UPDATE SET note=excluded.note",
                (tenant, cidr, note, int(time.time())),
            )
            return int(cur.lastrowid)

    def allowlist_list(self, tenant: str | None = None):
        q = "SELECT * FROM allowlist"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        q += " ORDER BY id"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    def allowlist_delete(self, entry_id: int) -> bool:
        with self.connect() as c:
            cur = c.execute("DELETE FROM allowlist WHERE id=?", (entry_id,))
            return cur.rowcount > 0

    def allowlist_delete_pair(self, tenant: str, cidr: str) -> bool:
        with self.connect() as c:
            cur = c.execute(
                "DELETE FROM allowlist WHERE tenant_id=? AND cidr=?",
                (tenant, cidr))
            return cur.rowcount > 0

    # ---------------- reputación (warm) ----------------

    def warm_scores(self, tenant: str):
        """IPs con bans en los últimos 7 días → score semilla min(60, 20*bans)."""
        with self.connect() as c:
            rows = c.execute(
                "SELECT ip, bans_count FROM ip_reputation "
                "WHERE tenant_id=? AND bans_count>0 AND last_ban_ts>?",
                (tenant, int(time.time()) - 7 * 86400)).fetchall()
        return [{"ip": r["ip"], "score": min(60, 20 * r["bans_count"])}
                for r in rows]

    # ---------------- stats ----------------

    def stats_summary(self, tenant: str | None, hours: int):
        now = int(time.time())
        since = now - hours * 3600
        where = "WHERE created_at>=?"
        args: list = [since]
        if tenant:
            where += " AND tenant_id=?"
            args.append(tenant)
        with self.connect() as c:
            total = c.execute(
                f"SELECT COUNT(*) AS n FROM events {where}", args).fetchone()["n"]
            avg = c.execute(
                f"SELECT COALESCE(AVG(score),0) AS a FROM events {where}",
                args).fetchone()["a"]
            by_dec = {
                (r["decision"] or "unknown"): r["n"]
                for r in c.execute(
                    f"SELECT decision, COUNT(*) AS n FROM events {where} "
                    "GROUP BY decision", args)
            }
            top_ips = [
                {"ip": r["ip"], "n": r["n"], "masked": False}
                for r in c.execute(
                    f"SELECT ip, COUNT(*) AS n FROM events {where} "
                    "AND ip IS NOT NULL GROUP BY ip ORDER BY n DESC LIMIT 10", args)
            ]
            top_paths = [
                {"path": r["path"], "n": r["n"]}
                for r in c.execute(
                    f"SELECT path, COUNT(*) AS n FROM events {where} "
                    "GROUP BY path ORDER BY n DESC LIMIT 10", args)
            ]
            top_reasons = [
                {"reason": r["reason"], "n": r["n"]}
                for r in c.execute(
                    f"SELECT reason, COUNT(*) AS n FROM events {where} "
                    "AND reason IS NOT NULL GROUP BY reason ORDER BY n DESC LIMIT 10",
                    args)
            ]
            bq = "SELECT COUNT(*) AS n FROM bans WHERE until>?"
            bargs: list = [now]
            if tenant:
                bq += " AND tenant_id=?"
                bargs.append(tenant)
            bans_active = c.execute(bq, bargs).fetchone()["n"]
        return {
            "events_total": total,
            "by_decision": by_dec,
            "top_ips": top_ips,
            "top_paths": top_paths,
            "top_reasons": top_reasons,
            "avg_score": round(avg, 2),
            "bans_active": bans_active,
        }

    def stats_timeseries(self, tenant: str | None, hours: int):
        """Buckets por hora: [{bucket(epoch),n,deny,tarpit,allow}]."""
        since = int(time.time()) - hours * 3600
        q = ("SELECT (created_at - (created_at % 3600)) AS bucket, COUNT(*) AS n, "
             "COALESCE(SUM(decision='deny'),0) AS deny, "
             "COALESCE(SUM(decision='tarpit'),0) AS tarpit, "
             "COALESCE(SUM(decision='allow'),0) AS allow "
             "FROM events WHERE created_at>=?")
        args: list = [since]
        if tenant:
            q += " AND tenant_id=?"
            args.append(tenant)
        q += " GROUP BY bucket ORDER BY bucket"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    # ---------------- alertas ----------------

    def alert_config_set(self, tenant: str, url: str, kinds: str, enabled: bool):
        with self.connect() as c:
            c.execute(
                "INSERT INTO alert_config(tenant_id,webhook_url,kinds,enabled) "
                "VALUES(?,?,?,?) "
                "ON CONFLICT(tenant_id) DO UPDATE SET webhook_url=excluded.webhook_url, "
                "kinds=excluded.kinds, enabled=excluded.enabled",
                (tenant, url, kinds, 1 if enabled else 0),
            )

    def alert_config_list(self, tenant: str | None = None):
        q = "SELECT * FROM alert_config"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    def alert_recently_sent(self, kind: str, tenant: str, since_ts: int) -> bool:
        with self.connect() as c:
            r = c.execute(
                "SELECT ts FROM alert_sent WHERE kind=? AND tenant_id=?",
                (kind, tenant)).fetchone()
            return bool(r and r["ts"] > since_ts)

    def alert_mark_sent(self, kind: str, tenant: str, ts: int):
        with self.connect() as c:
            c.execute(
                "INSERT INTO alert_sent(kind,tenant_id,ts) VALUES(?,?,?) "
                "ON CONFLICT(kind,tenant_id) DO UPDATE SET ts=excluded.ts",
                (kind, tenant, ts),
            )

    # ---------------- feeds ----------------

    def upsert_feed(self, name: str, url: str):
        with self.connect() as c:
            c.execute(
                "INSERT INTO feeds(name,url,enabled) VALUES(?,?,1) "
                "ON CONFLICT(name) DO UPDATE SET url=excluded.url",
                (name, url),
            )

    # ---------------- dominios (SaaS "asigna tu dominio") ----------------

    def add_domain(self, tenant: str, domain: str, origin_url: str,
                   origin_secret: str, verify_token: str,
                   method: str = "file"):
        """Inserta el dominio en pending. None si ya existe (UNIQUE tenant+domain)."""
        try:
            with self.connect() as c:
                cur = c.execute(
                    "INSERT INTO domains(tenant_id,domain,origin_url,"
                    "origin_secret,verify_token,method,status,active,created_at) "
                    "VALUES(?,?,?,?,?,?,'pending',0,?)",
                    (tenant, domain, origin_url, origin_secret, verify_token,
                     method, int(time.time())),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError:
            return None

    def list_domains(self, tenant: str | None = None):
        """Todas las columnas — el endpoint decide qué enmascarar."""
        q = "SELECT * FROM domains"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        q += " ORDER BY id"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    def get_domain(self, domain_id: int):
        with self.connect() as c:
            r = c.execute("SELECT * FROM domains WHERE id=?",
                          (domain_id,)).fetchone()
            return dict(r) if r else None

    def set_domain_verified(self, domain_id: int, detail: str):
        """Marca verified + verified_at y guarda el detalle del chequeo."""
        with self.connect() as c:
            c.execute(
                "UPDATE domains SET status='verified', verified_at=?, "
                "last_check=? WHERE id=?",
                (int(time.time()), detail, domain_id))

    def set_domain_check(self, domain_id: int, detail: str):
        """Solo anota el resultado del último intento (sigue pending)."""
        with self.connect() as c:
            c.execute("UPDATE domains SET last_check=? WHERE id=?",
                      (detail, domain_id))

    def set_domain_active(self, domain_id: int, active: bool) -> bool:
        with self.connect() as c:
            cur = c.execute("UPDATE domains SET active=? WHERE id=?",
                            (1 if active else 0, domain_id))
            return cur.rowcount > 0

    def delete_domain(self, domain_id: int) -> bool:
        with self.connect() as c:
            cur = c.execute("DELETE FROM domains WHERE id=?", (domain_id,))
            return cur.rowcount > 0

    def list_vhosts(self, tenant: str):
        """Vhosts del pull edge: SOLO status=verified AND active=1.

        Aquí sí viaja origin_secret — el edge lo necesita para firmar
        sus peticiones al origen del cliente."""
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT domain, origin_url, origin_secret FROM domains "
                "WHERE tenant_id=? AND status='verified' AND active=1 "
                "ORDER BY id", (tenant,))]

    # ---------------- waf_rules (SecLang por tenant) ----------------

    @staticmethod
    def _now_iso() -> str:
        """Timestamp ISO-8601 UTC — las columnas TEXT nuevas lo usan
        (las viejas INTEGER guardan epoch)."""
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def add_waf_rule(self, tenant: str, name: str, directives: str):
        """Inserta la regla WAF enabled=1. None si (tenant,name) ya existe."""
        now = self._now_iso()
        try:
            with self.connect() as c:
                cur = c.execute(
                    "INSERT INTO waf_rules(tenant_id,name,directives,enabled,"
                    "created_at,updated_at) VALUES(?,?,?,1,?,?)",
                    (tenant, name, directives, now, now),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError:
            return None

    def list_waf_rules(self, tenant: str):
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM waf_rules WHERE tenant_id=? ORDER BY id",
                (tenant,))]

    def get_waf_rule(self, rule_id: int):
        with self.connect() as c:
            r = c.execute("SELECT * FROM waf_rules WHERE id=?",
                          (rule_id,)).fetchone()
            return dict(r) if r else None

    def set_waf_rule_enabled(self, rule_id: int, enabled: bool) -> bool:
        with self.connect() as c:
            cur = c.execute(
                "UPDATE waf_rules SET enabled=?, updated_at=? WHERE id=?",
                (1 if enabled else 0, self._now_iso(), rule_id))
            return cur.rowcount > 0

    def delete_waf_rule(self, rule_id: int) -> bool:
        with self.connect() as c:
            cur = c.execute("DELETE FROM waf_rules WHERE id=?", (rule_id,))
            return cur.rowcount > 0

    def waf_directives_bundle(self, tenant: str) -> str:
        """Directives de TODAS las waf_rules enabled del tenant, orden por id,
        unidas con '\\n' — tal como las consume el edge en el pull."""
        with self.connect() as c:
            rows = c.execute(
                "SELECT directives FROM waf_rules "
                "WHERE tenant_id=? AND enabled=1 ORDER BY id",
                (tenant,)).fetchall()
        return "\n".join(r["directives"] for r in rows)

    # ---------------- canary paths (honeypot) ----------------

    def add_canary_path(self, tenant: str, path: str):
        """Inserta el canary path con hits=0. None si ya existe en el tenant."""
        try:
            with self.connect() as c:
                cur = c.execute(
                    "INSERT INTO canary_paths(tenant_id,path,hits,created_at) "
                    "VALUES(?,?,0,?)",
                    (tenant, path, self._now_iso()),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError:
            return None

    def list_canary_paths(self, tenant: str | None = None):
        q = "SELECT * FROM canary_paths"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        q += " ORDER BY id"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    def delete_canary_path(self, canary_id: int) -> bool:
        with self.connect() as c:
            cur = c.execute("DELETE FROM canary_paths WHERE id=?",
                            (canary_id,))
            return cur.rowcount > 0

    def canary_paths_active(self, tenant: str):
        """Solo los paths (strings) del tenant — lo que va en el pull edge."""
        with self.connect() as c:
            return [r["path"] for r in c.execute(
                "SELECT path FROM canary_paths WHERE tenant_id=? ORDER BY id",
                (tenant,))]

    # ---------------- credential canaries (v1.6) ----------------

    def add_cred_canary(self, tenant: str, marker: str):
        """Inserta el marcador cred-trampa con hits=0. None si ya existe."""
        try:
            with self.connect() as c:
                cur = c.execute(
                    "INSERT INTO cred_canaries(tenant_id,marker,hits,created_at) "
                    "VALUES(?,?,0,?)",
                    (tenant, marker, self._now_iso()),
                )
                return int(cur.lastrowid)
        except sqlite3.IntegrityError:
            return None

    def list_cred_canaries(self, tenant: str | None = None):
        q = "SELECT * FROM cred_canaries"
        args: list = []
        if tenant:
            q += " WHERE tenant_id=?"
            args.append(tenant)
        q += " ORDER BY id"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

    def delete_cred_canary(self, canary_id: int) -> bool:
        with self.connect() as c:
            cur = c.execute("DELETE FROM cred_canaries WHERE id=?",
                            (canary_id,))
            return cur.rowcount > 0

    def cred_canaries_active(self, tenant: str):
        """Solo los marcadores (strings) del tenant — lo que va en el pull."""
        with self.connect() as c:
            return [r["marker"] for r in c.execute(
                "SELECT marker FROM cred_canaries WHERE tenant_id=? ORDER BY id",
                (tenant,))]

    # ---------------- metering por vhost (v1.6) ----------------

    def record_metering(self, tenant: str, rows: list):
        """Persiste los deltas del heartbeat y poda filas >30 días.

        rows: [{"domain","requests","bytes_in","bytes_out"}] tal como
        llegan del edge. Filas con todo en 0 se ignoran."""
        if not rows:
            return
        now = int(time.time())
        with self.connect() as c:
            for r in rows:
                if not isinstance(r, dict):
                    continue
                req = int(r.get("requests") or 0)
                bi = int(r.get("bytes_in") or 0)
                bo = int(r.get("bytes_out") or 0)
                if req <= 0 and bi <= 0 and bo <= 0:
                    continue
                c.execute(
                    "INSERT INTO metering(tenant_id,domain,requests,"
                    "bytes_in,bytes_out,ts) VALUES(?,?,?,?,?,?)",
                    (tenant, (r.get("domain") or "")[:253], req, bi, bo, now),
                )
            # retención 30 días — un delete barato por heartbeat
            c.execute("DELETE FROM metering WHERE ts<?", (now - 30 * 86400,))

    def metering_summary(self, tenant: str | None, hours: int = 24):
        """Agregado por dominio en la ventana: requests + bytes in/out.

        Devuelve [{domain, requests, bytes_in, bytes_out, last_ts}]
        ordenado por bytes_out desc."""
        since = int(time.time()) - hours * 3600
        q = ("SELECT domain, SUM(requests) AS requests, "
             "SUM(bytes_in) AS bytes_in, SUM(bytes_out) AS bytes_out, "
             "MAX(ts) AS last_ts FROM metering WHERE ts>=?")
        args: list = [since]
        if tenant:
            q += " AND tenant_id=?"
            args.append(tenant)
        q += " GROUP BY domain ORDER BY bytes_out DESC"
        with self.connect() as c:
            return [dict(r) for r in c.execute(q, args)]

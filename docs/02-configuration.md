# Configuration reference

`edge.yaml` — the annotated example shipped in `deploy/edge.example.yaml` is the canonical reference. This page explains the important blocks and how they interact.

## Core

```yaml
mode: edge                  # edge (full pipeline) | agent (telemetry + firewall only)
listen: 127.0.0.1:8091      # internal HTTP listener (nginx proxies here)
admin_listen: 127.0.0.1:8092  # localhost-only admin API
backend: http://127.0.0.1:8080
edge_secret: <required>     # signs internal requests — fail-closed without it
admin_token: <required>
```

The admin API binds loopback only. It exposes status, metrics, config reload, cache purge/stats and the ghost-mode self-audit under `/_proxea/*`. It is never meant to be reachable from the network.

## Observe mode (shadow)

```yaml
observe: true   # default false = enforce
```

The whole pipeline runs — honeypots, canaries, WAF, rate limits, rules, Sentinel scoring — but **nothing is enforced**: no deny, no tarpit, no `Retry-After`, no nftables ban, no control-plane ban report. Every request reaches the upstream exactly as if the edge were not there, and every event records what enforcement *would* have done.

In the event stream the hypothetical verdict is visible as `decision`/`reason` (e.g. `deny` / `waf:sqli_meta`, `tarpit` / `ban:credstuff streak=1`) plus **`observed: true`**, while `upstream_status` shows what the origin actually answered. Requests that would have passed anyway carry no flag — an absent `observed` always describes a real outcome. When several layers would have fired, the **first** hypothetical enforcement wins, because that is the one real enforcement would have executed before cutting the pipeline. Scoring accumulates unchanged, so escalation trajectories (tarpit → ban, `ban_active` repeats) are fully visible. Metrics count hypothetical verdicts by design — they answer "what *would* traffic look like enforced?".

Two documented exceptions stay real when explicitly enabled, because the operator opted into that interaction: the **maze** (opt-in trap content, not a denial of legitimate traffic) and the **JS challenge** — each applies only when it is the first action of the pipeline; once an earlier hypothetical enforcement exists, they stand down like everything else.

Flipping `observe` requires a **restart** of the edge: hot reload does not rebuild the constructed pipeline. The full evaluation workflow — queries, false-positive criteria, rollout — is in [07-evaluation.md](07-evaluation.md).

## Routing

Two layers:

1. **Prefix routes** — `routes:` maps path prefixes to backends; longest prefix wins.
2. **vhosts** — domain → remote origin mappings pushed by the control plane. Only domains verified and activated there are served. To the origin the edge adds `X-Proxea-Origin-Auth: <origin_secret>` (stripped from client input, so it cannot be forged) and `X-Forwarded-Host`.

Resolution order: prefix routes first, then Host matching (apex ↔ www equivalent), then the default backend.

## TLS

Two deployment styles:

- **Behind nginx (recommended):** nginx terminates TLS, edge sees plain HTTP on loopback. Best fingerprint parity — a real nginx is what the internet talks to.
- **Direct with ACME:** the `acme:` block enables on-demand Let's Encrypt for provisioned vhosts (`autocert`, http-01 on :80, TLS on :443). The HostPolicy only allows exact provisioned domains — arbitrary SNI never triggers issuance. Note the Go TLS stack differs subtly from nginx; see [limitations](04-limitations.md).

## The defensive pipeline

In order, per request:

| Stage | Config keys | What it does |
|---|---|---|
| allowlist | control-managed, `allow_cidrs` | skips the whole pipeline |
| honeypots | `honeypot_paths` | trap paths (`/.env`, `/wp-admin`…) → deny + score |
| private surface | `private_paths`, `private_cidrs` | admin/panel paths only reachable from VPN/loopback; everyone else gets the uniform ghost denial |
| canaries | control-pushed | trap URLs/credentials → instant score 100 + ban |
| WAF | `waf_crs`, `waf_directives`, `waf_blocking` | fast signatures + optional OWASP CRS |
| rate | `rate.per_min`, `rate.burst`, `rate.max_body` | per-IP token bucket |
| feeds | `feed_urls` | IP blocklists (e.g. firehol level1) |
| geo/ASN | `geo_db`, `asn_feed_url` | country/ASN enrichment for rules |
| rules | control-managed | signature/ua/geo/asn/rate/method → deny/tarpit/allow/score |
| Sentinel | `thresholds.*` | per-IP score → tarpit → ban |

## Sentinel scoring

```yaml
thresholds:
  tarpit_score: 65     # score ≥ this → tarpit instead of clean denial
  ban_score: 85        # score ≥ this → ban
  ban_seconds: 3600
  global_rps: 400
  score_decay: 0.92    # scores decay over time — forgiveness is built in
```

Score sources: honeypot hits, WAF signatures, behavioral detectors (enum404, credstuff, botshape), feed matches, rule actions `score:+N`. Canary hits go straight to 100. IPv6 is scored per containing `/64` (IPv4 remains per-address), so rotating interface identifiers inside one subscriber prefix cannot reset accumulation; events still report the individual address and include the `/64` as `score_key`.

## Ghost mode

```yaml
ghost_mode: true
ghost_profile: nginx   # nginx (404, recommended) | welcome (decoy 200) | dark (close socket)
ghost_jitter_ms: 0     # add 30-80 for remote origins so deny timing matches origin timing
ghost_pass_upstream_404: false  # default: rewrite upstream 404s to the nginx page
```

Every denial — method, honeypot, WAF, rate, sentinel — returns the byte-identical page of a stock nginx: same status, headers and body. `Retry-After` is suppressed because it would reveal a rate limiter behind a "404". Upstream errors render as a stock nginx 502. Upstream 404s — the backend answering "the app does not have this path" — are rewritten to the same nginx 404 page as any denial, in the nginx profile: without that, the framework body (FastAPI JSON, Rails HTML) fingerprints the origin and, worse, distinguishes *denied* from *does not exist* — the exact oracle ghost mode exists to erase. Set `ghost_pass_upstream_404: true` to opt out if your API contract relies on JSON 404 bodies. Off = legacy JSON `{"status":"denied"}`.

Verify with the self-audit:

```bash
curl http://127.0.0.1:8092/_proxea/fingerprint
```

## nftables L4 bans (opt-in)

```yaml
nft_bans: true
nft_ban_table: inet proxea-fw
nft_ban_set: banned4
nft_ban_set6: banned6
```

Requires the sets and early drop rules. `banned6` must have the `interval` flag because IPv6 bans install the containing `/64` range:

```bash
nft add set inet proxea-fw banned4 '{ type ipv4_addr; flags timeout; }'
nft add set inet proxea-fw banned6 '{ type ipv6_addr; flags timeout,interval; }'
# plus: ip saddr @banned4 drop and ip6 saddr @banned6 drop early in the input chain
```

Hard failsafes: never bans allowlisted IPs, `allow_cidrs`, loopback or the edge's own address; for IPv6, any protected address overlapping the containing `/64` vetoes the range ban (the allowlist wins). nft errors only log — they never break the request path. If `banned6` already exists without `interval`, delete and recreate it before enabling IPv6 L4 bans.

## Behavioral detectors (opt-in)

```yaml
enum_404_burst: 20        # upstream 404s per IP in window → enum404 event (+40)
enum_404_window_s: 60
auth_post_burst: 15       # POSTs to auth_paths in window → credstuff (+40)
auth_post_window_s: 60
auth_paths: ["/auth", "/login", "/signin", "/api/auth"]
botshape: true            # browser-like UA missing real browser headers (+20)
```

A successful login (upstream 2xx/3xx) resets the credential-stuffing counter — real users don't get punished for typo bursts.

## Edge cache (opt-in)

Static assets (`.css`, `.js`, images…) GET-cached in a byte-bounded LRU with Brotli pre-compression. Never caches responses with `Set-Cookie`, `no-store`, `private`, or requests carrying `Authorization`/`Cookie`. TTL honors origin `Cache-Control` clamped to `cache_max_ttl_s`.

## Control plane

```yaml
control_url: http://127.0.0.1:8090
control_token: <token>
tenant_id: default
# enroll_token: <token>   # alternative: edge self-enrolls
```

The edge pulls config every 60s and caches it (`config_cache`) — if the control plane dies, the edge keeps enforcing the last known config. Audit trail in `audit_log` (hash-chained JSONL).

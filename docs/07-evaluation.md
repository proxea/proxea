# Evaluation workflow: observe mode before enforcement

Turning on a security pipeline you have never measured is how you end up blocking paying customers. Detection-only CRS ([tuning](06-tuning.md)) measures one layer; **`observe: true` measures the entire edge** — every trap, limit, rule and the Sentinel itself — against your real traffic before anything can hurt a user.

## What observe mode does

```yaml
observe: true   # deploy/edge.example.yaml, default false
```

With observe mode on, the full pipeline runs exactly as in enforcement: preflight gates, honeypots, private surface, canaries, credential canaries, WAF (fast signatures, Coraza, virtual patches), per-IP and per-rule rate limits, control rules, Sentinel scoring and escalation. But **nothing is ever blocked, slowed or banned**:

- no deny response, no tarpit delay, no `Retry-After` header
- no nftables ban — not even the process exec (`nft` is never invoked)
- no ban report into the control-plane bans table (that table is real, active enforcement state — hypothetical entries would corrupt it and trip ban-storm alerts)
- large bodies pass intact: the `max_body` cap is part of the enforcement being measured, so it is not installed either

Every request reaches the upstream byte-identically to an edge that was not there. Meanwhile every event records the hypothetical outcome.

Scoring is deliberately **not** neutralized: Sentinel accumulates points, crosses tarpit/ban thresholds and tracks ban streaks exactly as it would enforced. That is what makes escalation trajectories visible — you can see not just "this request would be denied" but "this IP would already be in `ban_active` repeat-offender state".

## Reading the events

Each event that would have enforced carries:

```json
{"decision": "deny", "reason": "honeypot:wp-admin", "observed": true, "upstream_status": 200, ...}
```

- `decision` / `reason` — the enforcement the edge **would** have applied (`deny/honeypot:…`, `deny/waf:sqli_meta`, `tarpit/ban:credstuff streak=1`, …)
- `observed: true` — marks the verdict as hypothetical; the request actually proceeded upstream
- `upstream_status` — what the origin really answered, so you can correlate "would have denied" with "the origin handled it fine"

An **absent** `observed` always means the decision is real: a deny without the flag was actually blocked, an allow passed with no hypothetical enforcement. Normal traffic that enforcement would also have allowed does not carry the flag — the flag population is exactly "requests enforcement would have changed".

When several layers would have fired on one request, the event keeps the **first** hypothetical enforcement — the one real enforcement would have executed before cutting the pipeline — while later layers still run for scoring and detection visibility.

Metrics count hypothetical denies/tarpits as their hypothetical class: the dashboard answers "what would traffic look like enforced?", which is the question evaluation exists to answer.

### The two exceptions

Two opt-in features remain real enforcement when explicitly enabled, because turning them on is already an explicit interaction choice:

- the **maze** — trap content a crawler chooses to enter, not a denial of legitimate traffic
- the **JS challenge** — real proof-of-work when enabled

Both stand down once an earlier hypothetical enforcement exists on the request (real enforcement would never have reached them), so they can only ever be the first action. If you want a perfectly clean measurement, leave them off during evaluation.

## The workflow

```
1. Deploy with observe: true        → restart the edge
2. Collect days/weeks of traffic    → events stream to the control plane
3. Query the hypothetical verdicts  → what would have been blocked?
4. Investigate and tune             → exclusions, rule changes, threshold calibration
5. Flip observe: false              → RESTART the edge — hot reload does not rebuild the pipeline
6. Keep measuring                   → evaluation is a loop, not a gate you pass once
```

Flipping the flag requires a restart in both directions: the pipeline is constructed once at startup, and `/_proxea/reload` only refreshes data-plane configuration. A restarted edge re-reads `edge.yaml` and builds the mode you asked for.

## Querying the control plane

Events land in the control-plane SQLite database (`$PROXEA_DB`, or `proxea.db` in the control process working directory — typically `/var/lib/proxea/proxea.db` in deployments). The column is `observed INTEGER` — `1` for hypothetical verdicts, `NULL` for real outcomes and legacy rows.

Would-be enforcements grouped by verdict:

```bash
sqlite3 /var/lib/proxea/proxea.db "
  SELECT decision, reason, COUNT(*) AS n
  FROM events
  WHERE observed = 1
  GROUP BY decision, reason
  ORDER BY n DESC;"
```

IPs that would be eating bans right now:

```bash
sqlite3 /var/lib/proxea/proxea.db "
  SELECT ip, reason, COUNT(*) AS n
  FROM events
  WHERE observed = 1 AND decision = 'tarpit'
  GROUP BY ip, reason
  ORDER BY n DESC LIMIT 20;"
```

Would-be denies where the origin answered 2xx — the classic false-positive hunting ground (a deny verdict on a request the application was happy to serve deserves scrutiny):

```bash
sqlite3 /var/lib/proxea/proxea.db "
  SELECT reason, path, ip, upstream_status
  FROM events
  WHERE observed = 1 AND decision = 'deny'
    AND upstream_status BETWEEN 200 AND 299
  ORDER BY rowid DESC LIMIT 50;"
```

Verifying that real traffic stays clean — the absence of observed events for your own monitoring/health-check sources is itself a release criterion:

```bash
sqlite3 /var/lib/proxea/proxea.db "
  SELECT COUNT(*) FROM events
  WHERE observed = 1 AND ip IN ('10.0.0.5', '10.0.0.6');"
```

The same data is available through the API — `GET /v1/events` returns full rows including `observed` — but for evaluation the SQL groupings are usually the faster instrument.

## What "false-positive-free" means

Absolute zero hypothetical verdicts is not the bar — the internet really does scan you, and honeypot/canary hits on real attacks are the system working. The bar is:

1. **No observed verdict on traffic you can attribute to legitimate users** — your own IPs, health checks, monitoring, known API clients. Any hit here is a tuning bug: scope private surface correctly, allowlist what is yours, adjust the detector.
2. **Every surviving verdict class is explainable** — you can say why `deny/waf:sqli_meta` on `/?q=union%20select` is correct, and you have written exclusions for the CRS rules that fire on your own payload shapes.
3. **No accumulation on clean actors** — watch score trajectories for a full ban cycle (`ban_seconds`). A legitimate IP drifting upward means a behavioral detector is mis-scoped for your traffic (see [tuning](06-tuning.md) for enum404/credstuff/botshape calibration).
4. **Volume is stable** — a sudden growth of `observed=1` after a deploy means the new version trips the pipeline; that signal survives into enforcement, so it is worth catching while it is still free.

When those hold for the measurement window, flip the flag, restart, and the edge enforces the exact pipeline you just watched not hurt anyone.

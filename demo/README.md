# Proxea demo playground

A self-contained attack/defense lab. Docker compose builds the edge from
this repository's source, boots the control plane, and puts a small demo
application ("Acme Shop") behind it. The target has **no direct port** —
the only way to reach it is through the edge, exactly like a real
deployment.

```
you → attacks container ─┐
                         ├→ proxea-edge (:8080 on your host) → target (hidden)
                         └→ watch the control plane score you in real time
```

## Run it

```bash
cd demo
docker compose up -d --build
```

First build takes a few minutes (Go compile + Python deps). Then open two
terminals:

```bash
# terminal 1 — the defender's view: live events + bans feed
docker compose run --rm attacks watch

# terminal 2 — be the attacker
docker compose run --rm attacks enumerate    # gobuster-style path enumeration
docker compose run --rm attacks sqli         # sqlmap-style probes
docker compose run --rm attacks credstuff    # credential stuffing
```

## What to watch for

**In the attack output:** the first probes get real answers. Then, as the
scoring engine profiles you, every response converges to the exact same
nginx 404 page — whether the path exists or not. You can no longer tell
"denied" from "does not exist". Slower responses mean the tarpit is
eating your time. This is ghost mode doing its job.

**In the events feed:** every probe you fired, tagged — `enum404` for the
enumeration pattern, `waf` for the CRS hits, `credstuff` for the login
hammering — with the score accumulating per IP. Active bans from the control
plane are merged into the same tail when the score finally crosses the line.

**The ban is real.** Sentinel escalations end in a layer-4 nftables drop
inside the demo network — not an HTTP error, a firewall rule. Once it
lands, your probes blackhole: every connection times out with no answer
at all, because docker hands your next attack container the *same*
recycled IP. That is what being banned feels like — the box stops
existing. To attack again immediately, reset the defender:

```bash
docker compose up -d --force-recreate edge   # fresh netns, fresh scores
```

(Bans here carry a 10-minute TTL, so waiting works too.)

## The maze — for crawlers, not attackers

The demo also runs the anti-crawler maze. Fetch this in your browser or
with curl:

```bash
curl http://localhost:8080/articles/anything-at-all
```

Every path under `/articles/` serves a generated article — deterministic,
plausible-looking, and absolutely meaningless. Every page links 12-24
deeper pages, which link deeper still: an infinite labyrinth no crawler
ever leaves, poisoning the dataset it feeds as a bonus. And
`http://localhost:8080/robots.txt` disallows `/articles/` — so the only
crawlers that ever enter are the ones that ignore robots.txt. They
select themselves.

Watch the events feed while you fetch maze pages: `decision="maze"` —
visibility without scoring. The maze doesn't ban; banning would free the
crawler. The labyrinth is the punishment.

## Verify ghost mode yourself

```bash
# a path that never existed, and a denied honeypot — compare byte for byte
curl -i http://localhost:8080/this-path-is-nothing
curl -i http://localhost:8080/.env
```

## Reset

```bash
docker compose down -v    # wipes the control plane database too
```

## Notes

- The demo runs the WAF in **blocking** mode with scoring thresholds
  tightened so attacks trip within seconds. Production defaults are
  detection-only-first and more patient — see `deploy/edge.example.yaml`.
- Demo tokens are hardcoded in `demo/config/edge.yaml` and
  `demo/control/seed.py`, clearly marked. They exist so the stack is
  deterministic. Never reuse them anywhere.
- TLS is out of scope here — in a real deployment nginx terminates TLS in
  front of the edge (see the quickstart docs).

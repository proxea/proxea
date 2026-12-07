# 08 — Coexistence: proxea with your existing stack

Most people don't replace their edge stack — they add to it. This document
covers the patterns that work, the ones that don't, and why.

## The composition rule

proxea's invisibility properties depend on it being the thing the internet
talks to. The composition order that preserves everything:

```
internet → nginx/traefik/caddy (TLS termination) → proxea-edge → your app
```

Wait — read that again, because the order is the opposite of what most
people first assume. proxea does **not** terminate TLS itself; something
sits in front doing TLS. That something should be as featureless as
possible, because whatever it is, *its* fingerprint is what the attacker
sees first. The recommendation is a stock nginx doing nothing but TLS
termination and proxying — which is exactly what proxea's ghost mimics,
so the whole chain converges visually.

What **doesn't** work: putting proxea in front of your reverse proxy.
proxea is an HTTP-layer defense — it needs to see requests, not TLS
handshakes.

## nginx Proxy Manager / Traefik / Caddy

All three work fine as the TLS-terminating front layer, with caveats:

- **nginx Proxy Manager**: disable its built-in "block common exploits"
  features for hosts routed through proxea. Two layers answering attacks
  differently reintroduces fingerprintable diversity — the exact thing
  proxea removes. Let NPM do TLS and routing; let proxea do defense.
- **Traefik**: same principle. Strip middlewares that inject their own
  error pages or headers for the routes behind proxea.
- **Caddy**: fine as TLS layer. Note Caddy adds its own `Server` header
  by default in some paths — proxea scrubs response headers on the way
  out anyway, so this mostly doesn't matter, but verify with the built-in
  self-audit.

The self-audit exists precisely for this: whatever sits in front, it tells
you what leaks. `GET http://127.0.0.1:8092/_proxea/fingerprint` probes the
edge from the outside and reports anything that would give it away — the
target verdict is `invisible` (see [02-configuration.md](02-configuration.md)).

## CrowdSec — complement, not competitor

CrowdSec and proxea operate at different layers and compose well:

- **CrowdSec** is a collaborative detection engine: it parses logs, shares
  community blocklists, and its bouncers enforce at various points. Its
  killer feature is the crowdsourced intelligence — IPs that attacked
  *other people*, blocked before they reach you.
- **proxea** is a deception edge: it doesn't rely on prior knowledge of an
  IP. It watches what the requester *does* — honeypot paths, canary URLs,
  enumeration shape — and responds in kind. Its killer feature is that
  attackers can't tell it's there, and crawlers get maze-poisoned instead
  of blocked.

Running both:

1. CrowdSec bouncer at the front (nginx/firewall) drops known-bad IPs
   before they cost you anything. Mass volume reduction.
2. proxea behind it handles the unknown — the scanners nobody has reported
   yet, the crawlers rotating through residential proxies, the patient
   enumerators. These are exactly the attackers blocklists miss, and
   exactly the ones behavior-based deception catches.

There is no conflict: CrowdSec's bans are invisible anyway (connection
dropped or answered generically), and proxea's ghost behavior is unaffected
by what happens in front of it — it only sees what gets through.

## fail2ban, iptables rules, and other layers

Same logic: anything that drops connections before the HTTP layer is
invisible to the attacker by construction and composes fine. What you
should avoid is running a second HTTP-layer answering defense (another
WAF returning its own block pages) in front of or behind proxea — response
diversity is fingerprintable.

## Docker networking note

The published images (`ghcr.io/proxea/proxea-edge`,
`ghcr.io/proxea/proxea-control`) expect:

- edge: `NET_ADMIN` capability if you want real nftables bans inside the
  container — without it everything else works, bans degrade to HTTP-layer
  deny/tarpit (which is still invisible). Host-level nftables sync via the
  control plane is the alternative for the strictest setup.
- control: a volume at `/data` for the SQLite database, and the mandatory
  `PROXEA_ADMIN_TOKEN`.

The `demo/docker-compose.yml` stack is a working compose reference — it
wires edge, control and a target app together (and attacks itself).

# Tuning and false positives

A WAF that blocks a paying customer gets switched to detection-only "for now" and stays there forever. Proxea is designed around the opposite workflow: measure honestly first, then tighten with evidence.

## The golden rule

**Never enable CRS blocking on untested traffic.** The default is detection-only for a reason. The correct rollout:

```
1. waf_crs: true, detection_only: true   → measure days/weeks of real traffic
2. Review CRS hits in the event feed     → which rules fire on legitimate users?
3. Write exclusions for real false positives
4. Enable blocking in stages             → highest-confidence rule classes first
5. Keep measuring                        → tightening is a loop, not a switch
```

## Reading what the edge sees

The control plane aggregates every decision. Watch:

- **Events by kind** — signature hits, honeypot touches, canary hits, enum404, credstuff, botshape
- **Score distribution per IP** — are real users accumulating points? Anything above ~20 on legitimate traffic deserves investigation
- **The rule simulator** (`POST /v1/simulate`) — test how a request *would* be evaluated before deploying a rule change

## Rule authoring

Rules are managed per tenant in the control plane:

| kind | matches | example use |
|---|---|---|
| `signature` | regex on URI | block exploit probes on paths you don't use |
| `ua` | substring of User-Agent | known-bad scanner agents |
| `geo` | country code | regions you don't serve (careful) |
| `asn` | ASN substring | bulletproof-hosting networks |
| `rate` | regex on URI + threshold | per-endpoint rate limits |
| `method` | HTTP method | methods your API never uses |

Actions: `deny`, `tarpit`, `allow`, or `score:+N` to feed Sentinel without immediate punishment.

**Prefer `score:` over `deny` for anything ambiguous.** A false positive on a scoring rule costs a user a fraction of their budget; a false positive on a deny costs them the session.

## Behavioral detector tuning

**enum404** — catches slow directory brute-forcing. If your app legitimately 404s a lot (SPA routes, missing avatars), raise `enum_404_burst` or scope expectations. Default 20/60s assumes normal apps don't 404 constantly per user.

**credstuff** — count POSTs to auth paths. A successful login resets the counter. If your users legitimately fail logins in bursts (password manager confusion, shared office IPs), raise the burst or lengthen decay.

**botshape** — flags browser-claimed UAs missing real browser header sets. Expect false positives from privacy-hardened browsers, curl impersonation done by your own monitoring, and some embedded clients. This detector is +20 by design: it should contribute to suspicion, never convict alone.

## Canary hygiene

Canaries only work if legitimate traffic never touches them:

- **Canary paths** should be plausible-but-unused: backup-looking filenames, old admin panels, paths that never existed in your app
- **Credential canaries** (`pxc_` markers) belong in seeded leak lists, never in anything a real user could type
- Rotate periodically — a canary the internet has indexed as noise loses its signal

## nftables failsafes

Before enabling `nft_bans`, triple-check:

1. Your own access networks are in the control-plane allowlist or `allow_cidrs`
2. Health-check/uptime-monitor IPs are accounted for
3. The edge's own address can never be banned (built-in failsafe, but verify your NAT setup doesn't make your admin traffic appear as the edge address)

A misconfigured ban list can lock you out of your own infrastructure at layer 4 — the one mistake HTTP-level debugging cannot undo.

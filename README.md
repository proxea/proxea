<img src="media/logo.svg" width="72" alt="Proxea logo">

# Proxea

[![ci](https://github.com/proxea/proxea/actions/workflows/ci.yml/badge.svg)](https://github.com/proxea/proxea/actions/workflows/ci.yml)
[![demo-smoke](https://github.com/proxea/proxea/actions/workflows/demo-smoke.yml/badge.svg)](https://github.com/proxea/proxea/actions/workflows/demo-smoke.yml)
[![release](https://img.shields.io/github/v/release/proxea/proxea)](https://github.com/proxea/proxea/releases)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/proxea/proxea)](go.mod)

**The reverse proxy that isn't there.**

Proxea is a self-hosted defensive edge: it sits between the internet and your
application, and it is designed around one unusual idea — a defensive proxy
should not announce itself. Every denial it produces is byte-identical to the
404 page of a stock nginx with no site configured. Attackers don't get a
block page, a `cf-ray` header, or a product signature to investigate. They
get nothing — and the ones who keep digging ban themselves.

```
client → nginx (TLS) → proxea-edge ─┬─ allow → your backend
                                    └─ deny  → ghost nginx 404
                                               (or tarpit, or silence)
```

**Status: public beta.** It defended a production API through months
of real attack traffic before being open-sourced. Self-hosted, single binary,
no SaaS, no telemetry.

![Proxea demo — the attacker learns nothing, the defender learns everything](media/demo-hero.gif)

*Two views of the same sixty seconds. Above the wall: uniform nginx 404s, a
tarpit, a dead port. Below the wall: every probe, scored and explained.*

## Why

Every mainstream edge security product identifies itself. Cloudflare signs
every response. WAFs answer attacks with distinctive block pages that confirm
exactly what is protecting you and often which ruleset you run. That
information shapes the attacker's next move.

Proxea inverts this:

- **Untraceable** — no headers of its own, no branded error pages, no
  telemetry to third parties. Response headers from your backend are
  scrubbed (`Server`, `X-Powered-By`, `X-Generator`, …). A built-in
  self-audit endpoint probes the edge from the outside and reports anything
  that would give it away; the target verdict is `invisible`.
- **Hostile to attackers** — an adaptive scoring engine (Sentinel) tracks
  behavior per IP: honeypot paths, canary URLs, credential-stuffing shapes,
  enumeration patterns, WAF hits, impossible browsers. Cross the threshold
  and you are banned **at layer 4 in nftables** — a real firewall drop, not
  a symbolic HTTP 403.
- **Active deception** — honeypot paths (`/.env`, `/wp-admin`, …) deny on
  contact. Canary URLs planted only in the control plane ban anyone who
  touches them — zero false positives by construction, because no legitimate
  client can know they exist. Credential canaries plant markers in leaked
  credential lists: if your leaked creds get replayed, the replay itself
  springs the trap.
- **Fail-closed** — no configured secrets, no start. Control plane down,
  last-good config cache. Every safe default is the strict one.

## Features

- **Ghost mode** — denials are bit-exact nginx 404 pages, a "Welcome to
  nginx!" decoy, or a closed socket (`dark` profile). Optional jitter so
  timing doesn't leak either.
- **OWASP CRS built in** — Coraza v3.8 with the full Core Rule Set v4
  compiled into the binary. Detection-only by default (measure first),
  blocking when you opt in. Virtual patching per tenant: push SecLang
  directives from the control plane, applied atomically without restart.
- **Observe mode** — `observe: true` runs the *entire* pipeline in shadow:
  every trap, limit, rule and Sentinel escalation is evaluated and recorded,
  but nothing is ever blocked, tarpitted or banned (`nft` is never even
  executed). Every event carries what *would* have happened. Deploy in
  shadow, measure your false positives against real traffic, flip to
  enforcement when the data says you're ready — adoption as a ramp, not a
  leap of faith. See [the evaluation workflow](docs/07-evaluation.md).
- **Rate limiting, scoring, tarpits** — per-IP token buckets, decay-based
  scoring, and a ghost-skinned tarpit that wastes attacker time while
  looking like a slow nginx.
- **The maze** — an infinite poison labyrinth for hostile crawlers. Paths
  under a configured prefix serve deterministically generated articles:
  plausible-looking, absolutely meaningless, each linking 12-24 deeper
  pages. The crawler that enters never leaves — and poisons the dataset
  it feeds as a bonus. Optional `robots.txt` trap: the edge serves one
  disallowing the maze, so the only crawlers that enter are the ones that
  ignore robots.txt. They select themselves.
- **Proof-of-work anti-bot challenge** — SHA-256 PoW in the browser,
  verified in O(1) at the edge, cookie-signed for 6h. Humans pass without
  noticing; bulk automation stops cold.
- **Threat feeds + ASN/geo** — FireHOL and custom blocklists, ASN lookup
  without MaxMind.
- **Static asset cache + Brotli** — optional, bounded LRU in RAM.
- **Control plane** — multi-tenant API (FastAPI + SQLite): rules, bans,
  allowlists, domain onboarding with DNS/file verification, webhook alerts,
  per-domain metering, live event stream (SSE). Tokens are stored hashed;
  auth is rate-limited; egress is pinned against SSRF.
- **`proxea-cli`** — operate the control plane from the terminal.
- **Atomic self-checking deploys** — `deploy/deploy.sh` swaps the binary,
  runs the e2e probe suite, and rolls back automatically on failure.

## Quickstart

On a Linux VPS (Debian 12+/Ubuntu 22.04+), with the release binaries and
this repo:

```bash
sudo bash deploy/install.sh
```

The installer creates the `proxea` system user, installs both binaries,
sets up the control plane with hash-pinned Python dependencies, generates a
random admin token, and enables the systemd units. Then:

```bash
# minimum config — secrets are mandatory, the edge refuses to boot without them
$EDITOR /etc/proxea/edge.yaml
systemctl enable --now proxea-edge

# verify: hostile probe returns the exact nginx 404
curl -i https://your-domain/.env

# self-audit: what would give the edge away?
curl http://127.0.0.1:8092/_proxea/fingerprint
```

Full guide: [quickstart guide](docs/01-quickstart.md) ·
[configuration reference](docs/02-configuration.md) ·
[threat model](docs/03-threat-model.md)

## Try the demo

The `demo/` directory is a self-contained playground: docker compose brings
up the edge, the control plane, and a deliberately attack-worthy target app.
Run the attack scripts — scanner enumeration, credential stuffing, SQLi —
and watch yourself get scored, tarpitted and banned in real time.

```bash
cd demo && docker compose up -d --build

docker compose run --rm attacks watch       # terminal 1: the defender's view
docker compose run --rm attacks enumerate   # terminal 2: gobuster-style enumeration
docker compose run --rm attacks credstuff   # credential stuffing → L4 ban
```

See [demo/README.md](demo/README.md).

This is what the defender's terminal looks like while the attack scripts
run — first the honeypot denials, then scoring, the tarpit, and finally
the layer-4 ban:

![Live defender feed — real CI-recorded footage of the demo banning its attacker](media/demo-defender-live.gif)

*This clip is not a mockup: it is recorded by CI from the real compose
stack (`demo-record` workflow), and the same run captures the resulting
nftables ruleset as evidence that the ban is a real firewall mutation.
Regeneration instructions and the full-length scene clips live in
[demo/media/README.md](demo/media/README.md).*

## The other side of the wall

Invisible to attackers does not mean invisible to you. Every decision the
edge makes — every probe, score, rule hit and ban — streams to the control
plane live, with the reason attached:

![Control plane overview — bans, scores, edges reporting, live activity](media/panel-overview.webp)

![Decision log — every request with its verdict, reason and score](media/panel-events.webp)

*The console shown is one client of the control plane API. The stream is
plain SSE and the data model is documented — point `curl` at it or build
your own.*

## What Proxea is not

- **Not a CDN.** No caching network, no global PoPs — it protects the one
  server you run it on. (It can cache static assets locally, but that's a
  side effect.)
- **Not SaaS.** Your traffic never touches our infrastructure, because we
  don't have any. There is nothing to leak because nothing leaves.
- **Not a magic shield.** It does not stop a determined human targeting
  *you* specifically, kernel-level DDoS floods beyond your pipe, or
  application-layer bugs in your own code. The honest version of what it
  does and doesn't defend against is in the
  [threat model](docs/03-threat-model.md).

## How it compares — honestly

Different tools solve different layers of the problem. This table includes
what the others do *better*, because picking the wrong tool helps nobody:

| | **proxea** | **CrowdSec** | **BunkerWeb** | **Cloudflare** |
|---|---|---|---|---|
| What it is | invisible deception edge | collaborative detection engine | full-feature WAF | cloud CDN + WAF |
| What the attacker sees | nothing — a stock nginx 404 | block page / captcha | WAF block page | `cf-ray` on everything |
| AI-crawler answer | infinite poison maze | blocklist deny | rate limits / challenges | managed bot rules |
| Deception | honeypots + canaries + maze, integrated with scoring | — | — | — |
| Architecture | single binary + control plane | agent + bouncers | nginx+lua, multi-service | SaaS |
| Community blocklists | — | yes, crowdsourced — its killer feature | optional CrowdSec plugin | yes |
| Maturity | weeks old, public beta | 5+ years, huge install base | 6+ years, big community | a decade, planetary scale |
| Your traffic leaves your infra | never | never (blocklist metadata only) | never | always — it's their network |

Choose **CrowdSec** if you want community-vetted blocklists and mature
bouncers for everything you run — it's the right answer for broad
prevention, and you can run it *alongside* proxea: they operate at
different layers. Choose **BunkerWeb** if you want a mainstream,
batteries-included WAF with a polished management UI. Choose
**Cloudflare** if you want someone else to run the whole thing and don't
mind your traffic living on their network.

Choose **proxea** for the two things none of them do: a defensive edge the
attacker cannot fingerprint or even confirm exists, and an active answer
to the AI-crawler problem that costs you ~nothing and costs the crawler
real money. They compose — proxea in front, anything else behind.

## Performance

Measured, not vibes: at concurrency 10 the full defensive pipeline adds
**~0 ms p50 over a featureless Go reverse proxy** (scoring, honeypots,
telemetry — all of it), while CRS v4 inspection at PL1 costs ~0.5 ms p50 —
the price any CRS deployment pays, configurable if you don't need it. Every
number published with methodology, raw data, the noisy rounds we didn't
cherry-pick out, and a harness you can run yourself:
[BENCHMARKS.md](BENCHMARKS.md).

## Architecture

```
proxea-edge (Go, single static binary)
  pipeline: allowlist → honeypots → canaries → cred-canaries
          → WAF (Coraza CRS) → rate → feeds → geo/ASN → rules → Sentinel
  verdicts: allow | ghost-404 | tarpit | ban (nftables)

proxea-control (Python/FastAPI + SQLite)
  tenants · rules · domains · bans · events (SSE) · cred-canaries
  metering · feeds · alerts · RBAC (viewer/operator/admin)
```

## Security

Vulnerabilities are handled through GitHub private vulnerability reporting —
see [SECURITY.md](SECURITY.md). Do not open public issues for security
reports.

**Verifying release binaries.** Releases from v1.10.0 onward are built by
GitHub Actions from the tagged commit, with reproducible-build checking in
the workflow itself. Every release ships `SHA256SUMS` signed with cosign
keyless — the signer identity is this repository's release workflow,
recorded in sigstore's public transparency log. To verify that what you
downloaded is what the CI built:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.bundle \
  --certificate-identity-regexp "github.com/proxea/proxea" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS --ignore-missing
```

Each binary also ships with an SPDX SBOM (`*.sbom.json`, generated with
syft) listing exactly what went into it.

## License

Apache-2.0 — see [LICENSE](LICENSE).

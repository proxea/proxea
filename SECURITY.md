# Security Policy

Proxea is a security product. We hold ourselves to the standard we sell:
if you find a vulnerability in Proxea, we want to hear about it before
anyone else does.

## Reporting a Vulnerability

**Preferred: GitHub Private Vulnerability Reporting.**

Open a private security advisory on this repository
(*Security* tab → *Advisories* → *Report a vulnerability*). This keeps
the report confidential, encrypted in transit, and threaded — we can
discuss details, credit you, and coordinate disclosure in one place.

**Alternative: email** `security@proxea.dev`

If you use email, include enough detail to reproduce the issue:
affected version/commit, configuration context, and impact. Do not
include real production secrets or third-party data in the report.

Please **do not** open public issues for security vulnerabilities.

## What to expect

| Step | Timeline |
|---|---|
| Acknowledgement of your report | within 72 hours |
| Initial assessment + severity | within 7 days |
| Fix or mitigation for confirmed issues | target: 30 days for critical/high |
| Coordinated public disclosure | after fix is released, timeline agreed with you |

We will keep you informed at each step. If we disagree on severity we
will explain why, openly.

## Scope

**In scope:**

- The edge proxy (`cmd/proxea-edge`, `internal/*`): authentication,
  authorization, WAF evaluation, TLS handling, virtual patching,
  rate limiting, ban enforcement, ghost mode.
- The control plane (`control/*`): API auth/RBAC, SSRF surfaces,
  token storage, audit integrity, webhook delivery.
- Supply chain of released artifacts (install script, release
  binaries, checksums).
- Bypasses of documented security properties — e.g. a way to make a
  deny response distinguishable from vanilla nginx when ghost mode is
  on, or a WAF bypass with security impact.

**Out of scope:**

- Attacks requiring physical access or root on the host.
- Vulnerabilities in upstream dependencies with no demonstrated impact
  on Proxea (please report them upstream — but do tell us if you find
  impact through Proxea's integration).
- Denial of service against the edge by volumetric traffic alone
  (rate limiting has documented limits — see the limitations doc at https://proxea.dev/docs/04-limitations).
- Self-XSS, missing best-practice headers without exploit impact,
  scanner output without a demonstrated attack.

## Safe harbor

If you act in good faith, against your own deployment or with explicit
permission, and you don't access or destroy other people's data, we
will not pursue legal action. Don't attack production systems you
don't own — including ours.

## Hall of fame

We credit reporters in release notes unless you prefer to stay
anonymous. Thank you for making Proxea safer.

# Threat model

What Proxea is designed to stop, what it is not designed to stop, and the assumptions everything depends on. Read this before deploying — a security product deployed outside its threat model is worse than none.

## What Proxea defends against

**Automated reconnaissance and scanning.** Scanners probing for `.env`, `wp-admin`, `.git`, phpmyadmin and friends hit honeypot paths, score up, and get tarpitted or banned. Ghost mode means the scanner learns nothing: the response is the same nginx 404 it would get from an empty server, so it cannot tell a protected path from a nonexistent one.

**Credential stuffing and brute force.** POST bursts to auth endpoints are detected per-IP. Credential canaries — marker credentials planted in leaked lists — turn any attempt that uses them into an instant maximum-score ban. A successful login resets the counter so real users are not punished.

**Web application attacks.** Fast built-in signatures plus the OWASP Core Rule Set (CRS v4) via Coraza, covering the OWASP Top Ten classes: SQLi, XSS, RCE, path traversal, SSRF probes, and more.

**HTTP floods and aggressive automation.** Per-IP rate limiting, global RPS caps, adaptive scoring, and tarpits that cost the attacker time and sockets instead of bandwidth. The tarpit never reflects traffic at third parties.

**Repeat offenders.** Sentinel accumulates behavior per IP across requests. Persistent hostility escalates from slow responses to real layer-4 bans in nftables — the connection dies at the network layer, not with an HTTP error page.

**Passive fingerprinting of the defensive layer.** Responses carry no product headers, no framework banners, no distinctive error pages. The goal is that an observer cannot determine that any protective layer exists at all.

## What Proxea does NOT defend against

**Vulnerabilities in your application.** Proxea reduces exploit traffic reaching your app, but a WAF is not a patch. Virtual patching buys time; fixing the code is the remediation.

**Large-scale volumetric DDoS.** A single VPS edge cannot absorb multi-gigabit floods. If your uplink is saturated, nothing at layer 7 helps. Volumetric protection requires upstream/network-layer capacity — exactly what large CDN networks sell.

**Attacks by legitimate users with valid credentials.** Account-level abuse, business-logic fraud and insider threats are out of scope.

**The host itself.** SSH exposure, kernel vulnerabilities, weak passwords, unpatched services — Proxea protects HTTP traffic, not the machine. Harden the host independently.

**Compromise of the control plane or admin tokens.** Anyone holding operator tokens can reconfigure the edge. Protect them like root passwords.

## Assumptions the model depends on

1. **The origin is locked down.** If attackers can reach your backend directly by IP, the edge is decorative. Configure the backend to only accept requests carrying the `X-Proxea-Origin-Auth` secret, and firewall everything else.
2. **Forwarding headers cannot be spoofed.** nginx must overwrite `X-Real-IP`/`X-Forwarded-For` with the real client address — never trust or append client-supplied values. The shipped nginx snippet does this.
3. **Private paths are only as private as the VPN.** `private_paths` gating assumes your WireGuard/loopback networks are the only ones in `private_cidrs`.
4. **Ghost mode reduces signal; it is not magic.** Obscurity is one layer, not the defense. The real enforcement is scoring, WAF rules, and L4 bans — ghost mode just denies attackers the feedback loop.
5. **Fail-closed is deliberate.** The edge refuses to start without valid secrets, and a dead control plane means the last cached config keeps enforcing. If either behavior surprises you in production, that is the design working.

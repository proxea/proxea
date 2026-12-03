# Limitations

The honest list. Every security product has them — the difference is whether the docs tell you.

## Platform

- **Linux-oriented.** Layer-4 bans require nftables. The edge compiles and runs elsewhere, but the L4 enforcement, systemd units and install script target Debian/Ubuntu.
- **IPv6 rotation vs rate limiting.** Sentinel scoring, behavioral windows and L4 bans aggregate IPv6 per `/64`, but request-rate buckets remain per address, so full-prefix rotation can still dilute rate-limit pressure. Prefix-aware rate limiting is roadmap work.

## Fingerprinting

- **Ghost mode covers HTTP responses, not the TLS handshake.** Behind nginx this doesn't matter — nginx terminates TLS and the fingerprint genuinely is nginx. In direct-ACME mode the Go TLS stack differs subtly from nginx's (cipher ordering, extensions). A determined observer with TLS-layer tooling can distinguish it. "Invisible" is a verified property of the HTTP layer, not a promise of absolute undetectability.
- **Timing side channels.** Local origins make denial timing uniform. Remote origins may need `ghost_jitter_ms` tuning, and even then, careful statistical measurement is out of scope.

## Detection

- **CRS runs detection-only by default.** Blocking mode exists behind an explicit flag, but enabling it without measuring false positives on your real traffic will break legitimate users. This is a deliberate conservative default, not missing functionality — but it means out-of-the-box CRS is observational.
- **No managed virtual-patch feed.** Virtual patching exists as a mechanism (per-tenant SecLang pushed from the control plane), but rules for newly disclosed CVEs are written by you, not shipped by a vendor team. If you want a curated, continuously updated patch feed today, that is what CrowdSec or commercial WAFs sell.
- **No crowdsourced intelligence network.** Blocklist feeds are consumed, but there is no shared network effect between Proxea installations.
- **Behavioral detectors are heuristics.** botshape in particular can false-positive on unusual-but-legitimate clients (some privacy browsers, embedded API consumers). Test with your real traffic.

## Resilience and scale

- **Sentinel state is in memory.** Restarting the edge resets IP scores (bans already committed to nftables survive). Persistent state replication is roadmap work.
- **Single-node design.** No clustering, no HA pair, no multi-region. The control plane is SQLite. This is a deliberate simplicity trade for small high-risk services — not an enterprise architecture.
- **No volumetric DDoS absorption.** See the threat model: layer-7 tools cannot fix a saturated pipe.

## Maturity

- **No independent security audit yet.** The self-audit fingerprint verifies HTTP uniformity, not implementation correctness.
- **Small user base.** You are an early adopter. Expect sharp edges, and please report them — see [security disclosure](05-security.md).

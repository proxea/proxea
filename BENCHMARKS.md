# Benchmarks

What does proxea cost you in latency and throughput? These are real measured
numbers, with the methodology and the harness committed so you can reproduce
them — and with the caveats honestly stated, because benchmark marketing is
a genre we don't want to participate in.

## Read this first: what these numbers mean

Everything below was measured on **localhost loopback on one Windows desktop**.
That means:

- **Absolute numbers are machine-specific.** Requests-per-second on loopback
  with a 128-byte response says little about what happens on a real VPS with
  real network latency and real response sizes.
- **The meaningful number is relative overhead**: how much the edge adds
  compared to hitting the backend directly, and compared to a featureless Go
  reverse proxy, *on the same machine in the same conditions*. That comparison
  is machine-independent in a way absolute numbers are not.
- The backend is trivially fast (128-byte static response). Real backends
  spend milliseconds in application code and databases, which dilutes proxy
  overhead proportionally. **The percentages below are close to worst-case
  for the edge, because the backend does almost nothing.**

## Cost decomposition

The matrix measures four scenarios so the cost is attributable, not bundled:

| scenario | what it is |
|---|---|
| `direct` | client straight to the trivial backend — the machine's ceiling |
| `bare-proxy` | a featureless `net/http/httputil` reverse proxy — the cost of *any* Go proxy hop |
| `edge-no-crs` | proxea-edge, full pipeline (scoring, honeypots, telemetry, ghost rendering), Coraza/CRS disabled |
| `edge-crs-pl1` | proxea-edge, full pipeline with OWASP CRS v4 at the default paranoia level 1 |

## Results — concurrency 10 (10s per round, 3 rounds, medians)

| scenario | req/s | p50 | p95 | p99 | peak RSS |
|---|---|---|---|---|---|
| direct | 67,535 | 0.00 ms | 0.57 ms | 0.74 ms | — |
| bare-proxy | 8,759 | 1.09 ms | 2.20 ms | 2.78 ms | 21 MB |
| edge-no-crs | 7,431 | 1.09 ms | 2.76 ms | 3.75 ms | 42 MB |
| edge-crs-pl1 | 5,687 | 1.60 ms | 3.96 ms | 5.78 ms | 137 MB |

Reading:

- **The proxy hop itself dominates.** Going through *any* Go reverse proxy —
  even a featureless one — costs ~1 ms p50 on this machine, because the
  request crosses the loopback twice. proxea's existence is not the cost;
  proxying is.
- **proxea's defensive pipeline adds ~0 ms p50 over a bare proxy** (scoring,
  honeypot matching, telemetry, header scrubbing — all of it), at ~15%
  throughput. That is the part we control and optimize.
- **CRS inspection is the real cost of a WAF** — at PL1, +0.5 ms p50 and
  roughly 23% throughput vs the edge without CRS. This is inherent to
  running the OWASP Core Rule Set on every request; any CRS deployment pays
  it. If your threat model doesn't need full CRS, it is configurable.
- **p99 stays single-digit milliseconds in every scenario** at this
  concurrency.

## Results — concurrency 100 (10s per round, 3 rounds, medians)

| scenario | req/s | p50 | p95 | p99 | peak RSS |
|---|---|---|---|---|---|
| direct | 109,190 | 0.55 ms | 3.36 ms | 5.26 ms | — |
| bare-proxy | 7,875 | 1.10 ms | 21.8 ms | 32.4 ms | 103 MB |
| edge-no-crs | 9,302 † | 10.2 ms | 13.2 ms | 22.0 ms | 525 MB ‡ |
| edge-crs-pl1 | 5,030 | 15.3 ms | 43.7 ms | 65.3 ms | 204 MB |

† One of the three `edge-no-crs` rounds collapsed to 947 req/s; the other two
ran at ~9,700. At 100 concurrent loopback connections on a desktop Windows
machine everything in this matrix is saturated and queueing dominates the
measurement — treat c100 numbers as stress noise, not capacity data. The c10
table above is the meaningful measurement. We publish the noisy numbers
anyway because cherry-picking the flattering half is how benchmark marketing
works.

‡ **Open question — memory growth under sustained load.** RSS of the no-CRS
edge grew monotonically during the c100 rounds (14 MB → 525 MB end-of-round).
Short runs never reach steady state and Go's runtime retains heap under
allocation pressure, so this may be benign — or it may be a real backpressure
issue in the audit pipeline when events are produced faster than they drain.
We don't know yet, and we're not going to pretend we do: it's tracked as a
public issue and investigation is queued. Note the artifact is
throughput-dependent: at c10 the same edge peaked at 42 MB.

## Methodology

- Machine: AMD Ryzen 7 5700G (8c/16t), 16 GB RAM, Windows 11 IoT Enterprise
  LTSC. Not a server, not Linux — which is exactly why we frame everything as
  relative overhead.
- proxea-edge built from commit `9bbcbde` plus unreleased benchmark harness
  (working tree). Harness and edge binary SHA256s are embedded in every
  result JSON.
- HTTP/1.1 persistent connections, no TLS (in production TLS terminates in
  front of the edge; measuring it here would benchmark the terminator, not
  proxea), 128-byte response body, closed-loop load model, one fixed client
  IP per connection.
- 10s measurement + 2s warmup per round, 3 rounds per scenario, medians
  reported. Zero transport errors in every round.
- Raw data: `bench/results/ryzen7-5700g-c10.json` and
  `bench/results/ryzen7-5700g-c100.json` — every round, every percentile.

## Reproduce it

```sh
go build -o proxea-bench ./bench/cmd/proxea-bench   # the harness
go build -o proxea-edge ./cmd/proxea-edge           # the edge
./proxea-bench run -edge-binary ./proxea-edge -runs 3
# add -connections 100 for the stress matrix
```

The harness is self-contained: it spawns the trivial backend, the bare
comparator proxy, and the edge with the committed configs
(`bench/config/edge-no-crs.yaml`, `bench/config/edge-crs-pl1.yaml`), then
writes the full result JSON. Run it on a Linux VPS and send us the numbers —
loopback measurements from real server hardware are exactly what we can't
produce on a Windows desktop, and the harness exists so the community can
hold us honest.

## What we deliberately did not measure

- **TLS overhead**: in the reference deployment TLS terminates in nginx (or
  Caddy, or Traefik) in front of the edge, so edge-side TLS cost is zero in
  production. Measuring it here would flatter no one and inform no one.
- **Production-traffic mix**: these are empty GETs against a trivial backend.
  POST bodies, large responses, and CRS body inspection change the picture —
  a deeper matrix is future work, and the harness is built to extend.

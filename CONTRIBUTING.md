# Contributing

Proxea is in public beta. The most valuable contributions right now:

1. **Attack it.** Run the demo (`demo/`), try to make the edge leak its
   presence — a header, a timing difference, a non-nginx response shape.
   If the fingerprint verdict is `invisible` and you can still tell it's
   there, that's a bug we want. Use GitHub private vulnerability reporting
   for anything security-sensitive (see SECURITY.md).
2. **False positives.** Run it in front of a real application in
   detection-only mode and report what legitimate traffic gets scored.
3. **Feedback on the operator experience** — config ergonomics, panel
   workflows, unclear errors.

## Development

```bash
# edge (Go)
go build ./...
go test ./...

# control plane (Python)
cd control
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt  # or .venv/bin/pip on Linux
python -m pytest test_control.py -q
```

Both suites must pass. The control plane dependencies are hash-pinned —
if you add one, regenerate `requirements.txt` with hashes.

## Ground rules

- Small, focused pull requests. One behavior change per PR.
- No new dependencies without a strong reason — the edge is a single
  static binary on purpose.
- Comments and commit messages in English or Spanish are both fine for
  now; interface and docs are English.
- Never commit secrets, tokens, or real infrastructure details. The repo
  is scanned with gitleaks in CI.

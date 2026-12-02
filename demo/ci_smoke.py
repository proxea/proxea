"""CI smoke assertions for the demo playground — run by the demo-smoke
workflow, usable locally too:

    python3 demo/ci_smoke.py phase1   # edge up, before attacks
    python3 demo/ci_smoke.py phase2   # after attack scenarios ran

Phase 1 proves the two halves of the product promise that fit in a single
HTTP exchange: legitimate traffic passes through to the app, and a hostile
probe is indistinguishable from a path that never existed — byte for byte,
exactly what the demo README claims.

Phase 2 proves the other side of the wall: the control plane recorded the
attack with decisions, reasons and accumulating scores. The attacker learns
nothing; the defender learns everything — asserted, not just claimed.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

EDGE = os.environ.get("EDGE", "http://127.0.0.1:8080")
CONTROL = os.environ.get("CONTROL", "http://127.0.0.1:8090")
TOKEN = os.environ.get("ADMIN_TOKEN", "demo-admin-token-change-me")

failures = []


def check(name, ok, detail=""):
    tag = "ok" if ok else "FAIL"
    print(f"  [{tag}] {name}" + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def fetch(url, timeout=15):
    """Status + raw body for any response, including error statuses."""
    req = urllib.request.Request(url, headers={"User-Agent": "ci-smoke/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return -1, str(e).encode()


def phase1():
    print("[phase1] legit traffic and ghost convergence")
    # order matters: the allow check runs before any hostile probe scores
    # the client IP — the gateway IP accumulates score like anyone else
    status, body = fetch(EDGE + "/")
    check("legit GET / passes through to the app",
          status == 200 and b"Acme Shop" in body,
          f"status={status}")

    status_deny, deny_body = fetch(EDGE + "/.env")
    status_missing, missing_body = fetch(EDGE + "/zzz-no-such-path-ci")
    check("honeypot /.env returns 404", status_deny == 404,
          f"status={status_deny}")
    check("never-existent path returns 404 too", status_missing == 404,
          f"status={status_missing}")
    check("denied honeypot and never-existent path are byte-identical",
          deny_body == missing_body and len(deny_body) > 0,
          f"len(deny)={len(deny_body)} len(missing)={len(missing_body)}")

    # the maze: hostile crawlers don't get a 404 — they get an infinite
    # poison labyrinth. assertions: the trap serves generated articles,
    # they link deeper into the maze, determinism holds, and robots.txt
    # carries the bait disallow. maze hits don't score by design, so
    # these probes don't interfere with the attack scenarios.
    status, maze_body = fetch(EDGE + "/articles/ci-smoke-probe")
    check("maze path serves a generated article (200)",
          status == 200 and b"<article>" in maze_body,
          f"status={status}")
    check("maze page links deeper into the maze",
          b'href="/articles/' in maze_body,
          "no maze links found")
    status2, maze_body2 = fetch(EDGE + "/articles/ci-smoke-probe")
    check("maze is deterministic — same path, same bytes",
          maze_body == maze_body2 and len(maze_body) > 2000,
          f"len1={len(maze_body)} len2={len(maze_body2)}")
    status, robots_body = fetch(EDGE + "/robots.txt")
    check("robots.txt carries the maze trap disallow",
          status == 200 and b"Disallow: /articles/" in robots_body,
          f"status={status} body={robots_body[:80]}")


def phase2():
    print("[phase2] defender visibility — control plane events")
    events = []
    for attempt in range(30):
        req = urllib.request.Request(
            f"{CONTROL}/v1/events?tenant=demo&limit=200",
            headers={"Authorization": f"Bearer {TOKEN}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.loads(r.read())
            events = data.get("events", data if isinstance(data, list) else [])
        except Exception as e:
            print(f"  … events fetch retry {attempt}: {e}")
        if len(events) >= 20:
            break
        time.sleep(2)

    check("control recorded >= 20 events", len(events) >= 20,
          f"got {len(events)}")
    check("at least one deny decision",
          any(e.get("decision") == "deny" for e in events))
    reasons = " ".join(str(e.get("reason") or "") for e in events)
    check("honeypot hits are tagged in the feed", "honeypot" in reasons,
          f"reasons sample: {sorted(set(str(e.get('reason')) for e in events))[:8]}")
    scores = [e.get("score") for e in events if isinstance(e.get("score"), (int, float))]
    check("scores accumulate past 40", bool(scores) and max(scores) >= 40,
          f"max={max(scores) if scores else 'n/a'}")


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else "phase1"
    {"phase1": phase1, "phase2": phase2}[phase]()
    if failures:
        print(f"\n{len(failures)} assertion(s) FAILED")
        sys.exit(1)
    print("\nall assertions green")


if __name__ == "__main__":
    main()

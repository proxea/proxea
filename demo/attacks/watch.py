"""Live tail of the defense events and bans feed — the other side of the wall.

Run this in a second terminal while attacks execute. Every probe you
fired shows up here: what the edge saw, how it scored you, when it
decided you were done.
"""
import json
import os
import time
import urllib.request

CONTROL = os.environ.get("CONTROL", "http://control:8090")
TOKEN = os.environ.get("ADMIN_TOKEN", "demo-admin-token-change-me")

COLORS = {
    "ban": "\033[91m", "tarpit": "\033[93m", "enum404": "\033[96m",
    "credstuff": "\033[95m", "waf": "\033[94m", "honeypot": "\033[92m",
}
RESET = "\033[0m"


def fetch_json(path: str):
    req = urllib.request.Request(
        CONTROL + path,
        headers={"Authorization": f"Bearer {TOKEN}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def fetch_events(limit: int = 50):
    data = fetch_json(f"/v1/events?tenant=demo&limit={limit}")
    return data.get("events", data if isinstance(data, list) else [])


def fetch_bans():
    data = fetch_json("/v1/bans?tenant=demo")
    return data.get("bans", [])


def fmt_ban(ban: dict) -> str:
    # Bans live in a separate control-plane table from request events. Merge
    # them into this tail instead of hiding the final escalation from the
    # operator; every field printed here came from GET /v1/bans.
    ts = time.strftime("%H:%M:%S", time.localtime(ban.get("created_at", time.time())))
    ip = ban.get("ip") or "?"
    reason = ban.get("reason") or "recorded"
    score = ban.get("score")
    score_s = f" score={score:.0f}" if isinstance(score, (int, float)) else ""
    return f"{COLORS['ban']}[{ts}] {reason} {ip:16} {'ban':8}{score_s}{RESET}"


def fmt(ev: dict) -> str:
    kind = str(ev.get("reason") or "event")
    color = next((c for k, c in COLORS.items() if k in kind.lower()), "\033[0m")
    ts = time.strftime("%H:%M:%S", time.localtime(ev.get("created_at", time.time())))
    ip = ev.get("ip") or "?"
    decision = ev.get("decision") or ""
    path = ev.get("path") or ""
    score = ev.get("score")
    score_s = f" score={score:.0f}" if isinstance(score, (int, float)) else ""
    return f"{color}[{ts}] {kind:14} {ip:16} {decision:8}{score_s} {path}{RESET}"


def main() -> None:
    print("\033[1m[*] live events + bans feed — ctrl-c to stop\033[0m")
    print("[*] this is what the control plane sees while you attack\n")
    seen = set()
    while True:
        try:
            rows = [("event", row) for row in fetch_events()]
            rows += [("ban", row) for row in fetch_bans()]
            for kind, row in rows:
                key = kind + ":" + json.dumps(row, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    print(fmt_ban(row) if kind == "ban" else fmt(row))
        except Exception as e:
            print(f"  (feed error: {e})")
        time.sleep(2)


if __name__ == "__main__":
    main()

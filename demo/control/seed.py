"""Demo bootstrap — seeds the `demo` tenant directly into the control
plane's SQLite DB so the edge's static demo tokens authenticate.

Why direct DB seeding: in production you create the tenant through the
API and paste the generated tokens into edge.yaml. In the demo the tokens
are fixed beforehand (so the compose stack is deterministic), which the
API deliberately does not allow — tokens are meant to be random. This is
demo scaffolding, not a product feature.

Idempotent: INSERT OR IGNORE, safe to re-run on every compose up.
"""
import hashlib
import os
import sqlite3
import time
import urllib.request

DB = os.environ.get("PROXEA_DB", "/data/proxea.db")
CONTROL = os.environ.get("CONTROL", "http://control:8090")

DEMO_TOKENS = {
    "edge": "demo-control-token-not-for-production",
    "enroll": "demo-enroll-token-not-for-production",
}


def token_hash(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def wait_for_control(timeout: int = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(f"{CONTROL}/health", timeout=2)
            return
        except Exception:
            time.sleep(1)
    raise SystemExit("control plane never became healthy")


def main() -> None:
    wait_for_control()
    con = sqlite3.connect(DB)
    con.execute(
        "INSERT OR IGNORE INTO tenants(id,name,edge_token_hash,enroll_token_hash,created_at)"
        " VALUES(?,?,?,?,?)",
        ("demo", "Demo tenant", token_hash(DEMO_TOKENS["edge"]),
         token_hash(DEMO_TOKENS["enroll"]), int(time.time())),
    )
    con.commit()
    con.close()
    print("demo tenant seeded")


if __name__ == "__main__":
    main()

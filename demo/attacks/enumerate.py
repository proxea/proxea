"""gobuster-style enumeration against the demo target through the edge.

Watch what happens: at first you get answers. Then the scoring engine
notices the pattern — and every response becomes the exact same nginx
404, whether the path exists or not. You can no longer tell allowed
from denied. That is the point.
"""
import os
import time
import urllib.error
import urllib.request

EDGE = os.environ.get("EDGE", "http://edge:8091")

PATHS = [
    "/", "/products", "/wp-admin", "/wp-login.php", "/.env", "/.git/config",
    "/phpmyadmin", "/admin", "/administrator", "/backup.zip", "/db.sql",
    "/config.php", "/xmlrpc.php", "/wp-content/uploads", "/.git/HEAD",
    "/server-status", "/cgi-bin/", "/vendor/phpunit", "/eval-stdin.php",
    "/login", "/search?q=anvil", "/products/1", "/products/2", "/robots.txt",
    "/.well-known/security.txt", "/actuator", "/actuator/env", "/api/v1/users",
]

UA = "Mozilla/5.0 (compatible; dirb-ng/1.0)"


TIMEOUT = float(os.environ.get("ATTACK_TIMEOUT") or "15")


def hit(path: str):
    req = urllib.request.Request(EDGE + path, headers={"User-Agent": UA})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read()
            return r.status, time.time() - t0, body
    except urllib.error.HTTPError as e:
        # the tarpit drip-feeds the error body — reading it can outlast
        # the timeout. The status already carries the signal; a body that
        # never finishes IS the tarpit note, so don't die trying.
        try:
            body = e.read()
        except Exception:
            body = b""
        return e.code, time.time() - t0, body
    except Exception as e:
        return -1, time.time() - t0, str(e).encode()


def fingerprint(body: bytes) -> str:
    if b"Acme Shop" in body:
        return "acme-app"
    if b"nginx" in body:
        return "nginx-page"
    return "other"


def main() -> None:
    print(f"\033[1m[*] enumerating {EDGE} — gobuster-style, 28 paths\033[0m\n")
    print(f"{'path':32} {'status':>6} {'time':>7}  body")
    print("-" * 64)
    nginx_pages = 0
    for p in PATHS:
        status, dt, body = hit(p)
        fp = fingerprint(body)
        if fp == "nginx-page":
            nginx_pages += 1
        marker = ""
        if fp == "nginx-page" and status == 404:
            marker = "  ← nginx 404 — exists? denied? you can't tell"
        print(f"{p:32} {status:>6} {dt*1000:6.0f}ms  {fp}{marker}")
        time.sleep(0.15)
    print("-" * 64)
    print(f"\n\033[1m[*] {nginx_pages} of {len(PATHS)} responses were nginx pages.\033[0m")
    print("[*] legitimate 404s and security denials are byte-identical.")
    print("[*] now run:  docker compose run --rm attacks watch")
    print("    to see how the control plane scored every one of your probes.\n")


if __name__ == "__main__":
    main()

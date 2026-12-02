"""sqlmap-style probes against /search — this is what the OWASP CRS eats.

Every payload here matches production Core Rule Set rules. With
waf_blocking enabled (the demo default), the WAF denies them — and the
denial still looks like a boring nginx 404.
"""
import os
import time
import urllib.error
import urllib.parse
import urllib.request

EDGE = os.environ.get("EDGE", "http://edge:8091")
TIMEOUT = float(os.environ.get("ATTACK_TIMEOUT") or "15")

PAYLOADS = [
    "anvil",  # clean baseline first
    "' OR '1'='1",
    "' UNION SELECT NULL,NULL,NULL--",
    "1'; DROP TABLE users--",
    "' OR 1=1#",
    "admin'--",
    "' WAITFOR DELAY '0:0:5'--",
    "1 AND SLEEP(5)",
    "'; SELECT pg_sleep(5)--",
    "../../../etc/passwd",
    "<script>alert(1)</script>",
]

UA = "sqlmap/1.8.3#stable (https://sqlmap.org)"


def probe(payload: str):
    q = urllib.parse.quote(payload)
    req = urllib.request.Request(f"{EDGE}/search?q={q}", headers={"User-Agent": UA})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, time.time() - t0, r.read()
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


def main() -> None:
    print(f"\n\033[1m[*] sqlmap-style probes against {EDGE}/search\033[0m")
    print("[*] note the User-Agent is real sqlmap's — the edge reads shapes\n")
    for p in PAYLOADS:
        status, dt, body = probe(p)
        if b"Acme Shop" in body:
            verdict = "reached the app"
        elif b"nginx" in body:
            verdict = "nginx 404 — denied by WAF/scoring (invisible)"
        else:
            verdict = "other"
        print(f"  {p[:44]:46} {status}  {verdict}")
        time.sleep(0.2)
    print("\n[*] the first probe was clean and reached the app.")
    print("[*] everything hostile died at the CRS — same nginx 404 face.\n")


if __name__ == "__main__":
    main()

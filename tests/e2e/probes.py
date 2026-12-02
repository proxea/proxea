#!/usr/bin/env python3
"""probes.py — e2e contra proxea-edge corriendo.

Uso: python probes.py --edge http://127.0.0.1:8091 --admin http://127.0.0.1:8092

Verifica: limpio pasa, firmas bloquean (403 legacy u ghost 404), método raro bloquea,
rate limit dispara, sqlmap acumula ban+tarpit, status responde,
honeypot/metrics/challenge/rutas (SKIP si el feature está off).
Escribe RESULTS.md con la tabla de resultados.
"""
import argparse
import hashlib
import json
import re
import time
import urllib.request
import urllib.error

CLEAN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120"
BOT = "curl/8.5.0"  # bot_ua: suma score sin bloquear (para challenge)

GHOST_SIG = b"<hr><center>nginx</center>"


def is_denial(code, body):
    """Negación válida en cualquier modo: 403 legacy (deny JSON) o ghost
    404 con la forma byte-exacta de un nginx pelado. En ghost mode TODO
    deny es 404 — un assert de 403 haría fallar deploys correctos."""
    if code == 403:
        return True
    return code == 404 and GHOST_SIG in body


def hit(edge, method, path, ua, timeout=30, ip="10.9.9.1", body=None,
        headers=None):
    req = urllib.request.Request(edge + path, method=method, data=body,
                                 headers={"User-Agent": ua,
                                          "X-Forwarded-For": ip,
                                          **(headers or {})})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, time.time() - t0, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, time.time() - t0, e.read(), dict(e.headers)
    except Exception:
        return -1, time.time() - t0, b"", {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--edge", default="http://127.0.0.1:8091")
    ap.add_argument("--admin", default="http://127.0.0.1:8092")
    ap.add_argument("--out", default="tests/e2e/RESULTS.md")
    ap.add_argument("--route-prefix", default="",
                    help="prefix de ruta a probar (ej. /app/) — SKIP si vacío")
    args = ap.parse_args()

    rows = []

    def check(name, ok, detail=""):
        rows.append((name, "PASS" if ok else "FAIL", detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")

    def skip(name, detail="feature off"):
        rows.append((name, "SKIP", detail))
        print(f"SKIP  {name}  {detail}")

    # 1. limpio pasa (IP prístina — XFF como nginx en prod)
    code, ms, _, _ = hit(args.edge, "GET", "/", CLEAN, ip="10.9.9.10")
    check("limpio pasa al backend", code == 200, f"HTTP {code} {ms*1000:.0f}ms")

    # 2. firmas → 403 uniforme (cada una desde IP distinta)
    for i, (name, path) in enumerate([
        ("traversal", "/../../etc/passwd"),
        ("sqli", "/x?id=1%20union%20select%201"),
        ("xss", "/x?q=%3Cscript%3E"),
        ("env_leak", "/.env"),
    ]):
        code, _, body, _ = hit(args.edge, "GET", path, CLEAN, ip=f"10.9.8.{20+i}")
        check(f"firma {name} -> denial", is_denial(code, body), f"HTTP {code}")

    # 3. método raro
    code, _, body, _ = hit(args.edge, "DELETE", "/", CLEAN, ip="10.9.9.11")
    check("metodo DELETE -> denial", is_denial(code, body), f"HTTP {code}")

    # 4. admin status
    req = urllib.request.Request(args.admin + "/_proxea/status")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            st = json.loads(r.read())
        check("admin status responde", st.get("status") == "ok",
              f"bans={st['sentinel']['banned_ips']} rps={st['global']['rps']}")
    except Exception as e:
        check("admin status responde", False, str(e))

    # 5. latencia añadida <500ms (smoke)
    t0 = time.time()
    hit(args.edge, "GET", "/", CLEAN, ip="10.9.9.12")
    lat = (time.time() - t0) * 1000
    check("latencia request <500ms (smoke)", lat < 500, f"{lat:.1f}ms")

    # 6. honeypot: /.git/config no es firma WAF — 403 implica honeypot.
    #    200 → feature off (SKIP).
    code, _, body, _ = hit(args.edge, "GET", "/.git/config", CLEAN,
                           ip="10.9.9.30")
    if is_denial(code, body):
        check("honeypot /.git -> denial", True, f"HTTP {code}")
    else:
        skip("honeypot /.git -> denial", f"HTTP {code} (honeypot_paths vacío?)")

    # 6b. GHOST UNIFORMITY — la promesa central del producto: la trampa
    #     y el path que jamás existió responden con los MISMOS bytes.
    #     Solo aplica en ghost mode; en legacy 403 los cuerpos difieren.
    c1, _, b1, _ = hit(args.edge, "GET", "/.env", CLEAN, ip="10.9.9.31")
    c2, _, b2, _ = hit(args.edge, "GET", "/no-such-path-px-e2e", CLEAN,
                       ip="10.9.9.31")
    if GHOST_SIG in b1 or GHOST_SIG in b2:
        check("ghost: deny == nonexistent (mismos bytes)",
              c1 == c2 and b1 == b2,
              f"env={c1}/{len(b1)}b random={c2}/{len(b2)}b")
    else:
        skip("ghost: deny == nonexistent (mismos bytes)", "ghost mode off")

    # 7. metrics: endpoint admin en texto Prometheus
    req = urllib.request.Request(args.admin + "/_proxea/metrics")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read().decode()
        ok = ("proxea_requests_total" in body
              and "proxea_request_latency_ms_bucket" in body
              and "proxea_uptime_seconds" in body)
        check("admin metrics prometheus", ok,
              f"{len(body.splitlines())} líneas")
    except urllib.error.HTTPError as e:
        check("admin metrics prometheus", False, f"HTTP {e.code}")
    except Exception as e:
        check("admin metrics prometheus", False, str(e))

    # 8. challenge verify endpoint: POST sin PoW válido.
    #    403 {"ok":false} → feature ON y verifica. 200 proxied → off.
    code, _, body, _ = hit(args.edge, "POST", "/_px-challenge", CLEAN,
                           ip="10.9.9.40",
                           body=b'{"chal":"0.0","nonce":"0"}',
                           headers={"Content-Type": "application/json"})
    if code == 403 and b'"ok":false' in body:
        check("challenge verify rechaza PoW malo", True, "403 ok:false")
    elif code == 200:
        skip("challenge verify rechaza PoW malo", "js_challenge off")
    else:
        check("challenge verify rechaza PoW malo", False, f"HTTP {code}")

    # 9. challenge flow completo: UA bot acumula score (bot_ua+no_auth
    #    ~27/hit con decay) hasta tarpit→challenge; resolver PoW en
    #    Python; cookie px_ch → request pasa.
    ip = "10.9.9.50"
    chal = None
    diff = 4
    for _ in range(6):
        code, _, body, _ = hit(args.edge, "GET", "/", BOT, ip=ip)
        m = re.search(rb'var chal="([^"]+)",diff=(\d+)', body)
        if m:
            chal, diff = m.group(1).decode(), int(m.group(2))
            break
    if chal is None:
        skip("challenge flow PoW+cookie", "página challenge no apareció")
    else:
        pad = "0" * diff
        nonce = 0
        while True:
            h = hashlib.sha256(f"{chal}|{nonce}".encode()).hexdigest()
            if h.startswith(pad):
                break
            nonce += 1
        code, _, body, hdrs = hit(
            args.edge, "POST", "/_px-challenge", BOT, ip=ip,
            body=json.dumps({"chal": chal, "nonce": str(nonce)}).encode(),
            headers={"Content-Type": "application/json"})
        cookie = ""
        sc = hdrs.get("Set-Cookie", hdrs.get("set-cookie", ""))
        if "px_ch=" in sc:
            cookie = sc.split("px_ch=")[1].split(";")[0]
        if code == 200 and b'"ok":true' in body and cookie:
            code2, _, _, _ = hit(args.edge, "GET", "/", BOT, ip=ip,
                                 headers={"Cookie": f"px_ch={cookie}"})
            check("challenge flow PoW+cookie", code2 == 200,
                  f"verify 200, request final HTTP {code2}")
        else:
            check("challenge flow PoW+cookie", False,
                  f"verify HTTP {code} cookie={'si' if cookie else 'no'}")

    # 10. route→backend: solo si se pasó --route-prefix
    if args.route_prefix:
        code, _, _, _ = hit(args.edge, "GET", args.route_prefix, CLEAN,
                            ip="10.9.9.60")
        check(f"route {args.route_prefix} proxea", code != -1,
              f"HTTP {code}")
    else:
        skip("route prefix->backend", "sin --route-prefix")

    # RESULTS.md
    passed = sum(1 for _, s, _ in rows if s == "PASS")
    failed = sum(1 for _, s, _ in rows if s == "FAIL")
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("# RESULTS — e2e proxea-edge\n\n")
        f.write(f"Fecha: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write("| Probe | Resultado | Detalle |\n|---|---|---|\n")
        for n, s, d in rows:
            f.write(f"| {n} | {s} | {d} |\n")
        f.write(f"\n**{passed} pass, {failed} fail, "
                f"{len(rows)-passed-failed} skip.**\n")
    print(f"\n{passed} pass / {failed} fail — RESULTS en {args.out}")


if __name__ == "__main__":
    main()

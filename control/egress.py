"""Egress guard — defensa SSRF para todo outbound que hace el control.

Dos consumidores:
  - verificación de dominios (method=file): el dominio lo controla un
    tenant — puede resolver a 127.0.0.1/169.254.169.254/red interna o
    redirigir ahí. Sin guard es SSRF completo sobre la red del control.
  - webhooks de alertas: URL que configura un operator. Menos hostil
    pero igual capaz de pegarle a servicios internos.

Modelo:
  - resolve_and_check(): resolución estricta — si CUALQUIER IP de la
    respuesta DNS no es pública, el host entero se rechaza (respuestas
    mixtas son olor a rebinding; un hostname público legítimo jamás
    resuelve a espacio privado).
  - http_get_pinned(): para la verificación (http plano) conecta a la
    IP ya validada con el Host header del dominio — elimina el TOCTOU
    entre chequear y conectar (no hay re-resolución posible). Sigue
    redirects manualmente re-validando cada salto; no sigue a https
    (la verificación es pre-cert por diseño).
  - check_webhook_url(): para webhooks valida esquema+resolución en
    config-time y en post-time. El post usa urllib normal — queda una
    ventana TOCTOU teórica documentada; el webhook es POST de un JSON
    fijo pequeño configurado por un operator, no por el tenant.

"Privado" = cualquier cosa no globalmente enrutable (is_global False):
RFC1918, loopback, link-local, CGNAT 100.64/10, multicast, reserved,
documentación, ULA v6, IPv4-mapped de todo lo anterior.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import urllib.parse


class EgressBlocked(Exception):
    """El destino no supera la validación de egress (IP no pública,
    esquema inválido, redirect prohibido)."""


def is_public_ip(ip_str: str) -> bool:
    """True solo si la IP es globalmente enrutable UNICAST.

    is_multicast se rechaza explícitamente: Python marca parte de
    224.0.0.0/4 como global (el bloque 224.0.1/24 sí es globalmente
    enrutable) pero ninguna IP multicast es destino HTTP legítimo.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_multicast:
        return False
    if ip.is_global:
        return True
    return False


def resolve_public(host: str) -> list[str]:
    """Resuelve host y devuelve las IPs — solo si TODAS son públicas.

    Rechaza (EgressBlocked) si no resuelve, si alguna IP no es pública
    o si el host es un literal IP no público. El strict-any es a propósito:
    un hostname legítimo nunca mezcla IPs públicas con privadas.
    """
    # literal IP: no hay DNS de por medio — validar directo
    try:
        ipaddress.ip_address(host)
        if is_public_ip(host):
            return [host]
        raise EgressBlocked(f"IP literal no pública: {host}")
    except ValueError:
        pass  # es hostname — resolver

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise EgressBlocked(f"no resuelve: {e}") from e
    ips: list[str] = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise EgressBlocked("sin registros A/AAAA")
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise EgressBlocked(
            f"resuelve a espacio no público ({bad[0]}) — posible SSRF/rebinding")
    return ips


def http_get_pinned(url: str, timeout: float = 6.0, max_redirects: int = 2,
                    max_bytes: int = 4096) -> tuple[int, bytes, str]:
    """GET http plano con pinning de IP validada. Devuelve (status, body, url_final).

    - resuelve+valida el host (strict), conecta a la primera IP pública
      con Host header del dominio — sin TOCTOU: no hay re-resolución.
    - redirects (301/302/303/307/308) se siguen a lo sumo max_redirects,
      re-validando cada salto con la misma vara. Redirect a https NO se
      sigue: la verificación de dominio corre pre-cert por diseño, y
      cerrar ese salto evita downgrade tricks hacia endpoints internos.
    - body capeado a max_bytes+1 (el caller detecta overflow).
    """
    current = url
    for hop in range(max_redirects + 1):
        p = urllib.parse.urlparse(current)
        if p.scheme != "http":
            raise EgressBlocked(
                f"esquema no permitido en verificación: {p.scheme or 'relativo'}")
        host = p.hostname
        if not host:
            raise EgressBlocked("URL sin host")
        if p.username or p.password:
            raise EgressBlocked("credenciales embebidas no permitidas")
        port = p.port or 80
        if port != 80:
            raise EgressBlocked(f"puerto no estándar no permitido: {port}")
        ips = resolve_public(host)
        path = p.path or "/"
        if p.query:
            path += "?" + p.query

        conn = http.client.HTTPConnection(ips[0], 80, timeout=timeout)
        try:
            conn.request("GET", path, headers={
                "Host": host,
                "User-Agent": "proxea-verify/1.0",
                "Accept": "text/plain, */*;q=0.1",
                "Connection": "close",
            })
            resp = conn.getresponse()
            status = resp.status
            if status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location") or ""
                resp.read()
                if not loc:
                    raise EgressBlocked(f"redirect {status} sin Location")
                nxt = urllib.parse.urljoin(current, loc)
                if hop == max_redirects:
                    raise EgressBlocked("demasiados redirects")
                current = nxt
                continue
            body = resp.read(max_bytes + 1)
            return status, body, current
        finally:
            conn.close()
    raise EgressBlocked("demasiados redirects")


def check_webhook_url(url: str, allow_private: bool = False) -> None:
    """Valida una webhook URL: esquema http(s), host resoluble y público.

    allow_private=True habilita destinos internos (automatización on-LAN
    legítima) — solo via opt-in explícito del deploy, nunca default.
    Lanza EgressBlocked si no pasa.
    """
    p = urllib.parse.urlparse((url or "").strip())
    if p.scheme not in ("http", "https"):
        raise EgressBlocked(f"webhook: esquema inválido {p.scheme!r} (http|https)")
    if not p.hostname:
        raise EgressBlocked("webhook: URL sin host")
    if allow_private:
        return
    resolve_public(p.hostname)

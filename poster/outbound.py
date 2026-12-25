"""公网地址校验并固定 DNS 结果的 HTTP 客户端。"""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
import threading
import time
import urllib.parse

DEFAULT_ALLOWED_OUTBOUND_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})
_DEFAULT_SSL_CTX = ssl.create_default_context()
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[tuple[str, int, bool], tuple[float, str]] = {}
_DNS_CACHE_TTL = 60.0


def allowed_outbound_ports() -> frozenset[int] | None:
    """读取允许的公网出站回调端口集合；配置为 '*' 或 'any' 时不限端口。"""
    raw = os.getenv("POSTER_WEBHOOK_ALLOWED_PORTS", "").strip()
    if not raw:
        return DEFAULT_ALLOWED_OUTBOUND_PORTS
    if raw.lower() in {"*", "any", "all"}:
        return None
    ports: set[int] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            p = int(item)
        except ValueError:
            continue
        if 1 <= p <= 65535:
            ports.add(p)
    return frozenset(ports) if ports else DEFAULT_ALLOWED_OUTBOUND_PORTS


def validate_outbound_port(port: int, *, allow_private: bool = False) -> None:
    """公网出站请求默认仅允许常见 Web 端口，防止 SSRF 探测内网/外部非 HTTP 服务（如 25/3306/6379）。"""
    if allow_private:
        return
    allowed = allowed_outbound_ports()
    if allowed is not None and port not in allowed:
        raise ValueError(f"禁止请求非允许的出站端口: {port}")


_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")


def _forbidden(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return not ip.ipv4_mapped.is_global
        if ip.sixtofour is not None:
            return not ip.sixtofour.is_global
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            return (not server_ip.is_global) or (not client_ip.is_global)
        if ip in _NAT64_WELL_KNOWN_NET:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return not embedded_v4.is_global
        if ip in _NAT64_LOCAL_NET or ip in _IPV4_COMPAT_NET:
            return True
    return not ip.is_global


def _resolve(url: str, allow_private: bool) -> tuple[urllib.parse.SplitResult, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("仅允许不含凭据的 http/https 地址")
    host = parsed.hostname.rstrip(".")
    port = parsed.port or (443 if scheme == "https" else 80)
    validate_outbound_port(port, allow_private=allow_private)
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        cache_key = (host.lower(), port, bool(allow_private))
        now = time.monotonic()
        with _DNS_CACHE_LOCK:
            cached = _DNS_CACHE.get(cache_key)
        if cached and (now - cached[0]) < _DNS_CACHE_TTL:
            return parsed, host, port, cached[1]
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        if not addresses:
            raise ValueError("目标域名无法解析")
        for address in addresses:
            if not allow_private and _forbidden(ipaddress.ip_address(address)):
                raise ValueError("禁止请求内网或保留地址")
        with _DNS_CACHE_LOCK:
            if len(_DNS_CACHE) > 256:
                _DNS_CACHE.clear()
            _DNS_CACHE[cache_key] = (now, addresses[0])
        return parsed, host, port, addresses[0]
    if not addresses:
        raise ValueError("目标域名无法解析")
    for address in addresses:
        if not allow_private and _forbidden(ipaddress.ip_address(address)):
            raise ValueError("禁止请求内网或保留地址")
    return parsed, host, port, addresses[0]


def request_pinned(url: str, *, method: str, data: bytes | None = None,
                   headers: dict[str, str] | None = None, timeout: float = 10.0,
                   allow_private: bool = False) -> tuple[int, bytes, dict[str, str]]:
    """只连接本次已校验的 DNS 地址；TLS 校验与 SNI 仍使用原主机名。"""
    parsed, host, port, address = _resolve(url, allow_private)

    class PinnedHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.create_connection((address, port), self.timeout, self.source_address)

    class PinnedHTTPS(http.client.HTTPSConnection):
        def connect(self):
            raw = socket.create_connection((address, port), self.timeout, self.source_address)
            self.sock = self._context.wrap_socket(raw, server_hostname=host)

    conn_cls = PinnedHTTPS if parsed.scheme.lower() == "https" else PinnedHTTP
    conn = conn_cls(host, port, timeout=timeout, context=_DEFAULT_SSL_CTX) if parsed.scheme.lower() == "https" else conn_cls(host, port, timeout=timeout)
    wire_host = host if ":" in host else host.encode("idna").decode("ascii")
    authority_host = f"[{wire_host}]" if ":" in wire_host else wire_host
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    authority = authority_host if port == default_port else f"{authority_host}:{port}"
    request_headers = dict(headers or {})
    request_headers.setdefault("Host", authority)
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    try:
        conn.request(method, path, body=data, headers=request_headers)
        response = conn.getresponse()
        # 回调响应内容不参与业务；限制读取量，避免恶意目标返回超大响应耗尽内存。
        return response.status, response.read(65536), {k.lower(): v for k, v in response.getheaders()}
    finally:
        conn.close()

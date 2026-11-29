"""公网地址校验并固定 DNS 结果的 HTTP 客户端。"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.parse


def _forbidden(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not ip.is_global


def _resolve(url: str, allow_private: bool) -> tuple[urllib.parse.SplitResult, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("仅允许不含凭据的 http/https 地址")
    host = parsed.hostname.rstrip(".")
    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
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
    conn = conn_cls(host, port, timeout=timeout, context=ssl.create_default_context()) if parsed.scheme.lower() == "https" else conn_cls(host, port, timeout=timeout)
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

"""HTTP / SSE / API server for Poster powered by Uvicorn + Starlette ASGI."""
from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import ipaddress
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
import json
import logging
import os
from pathlib import Path
import queue
import re
import secrets
import signal
import socket
import threading
import time
import traceback
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit
import zlib

from . import __version__
from .admin_ui import render_admin_console
from .app_passkey_page import APP_PASSKEY_REDIRECT_URI, render_app_passkey_page
from .apple_auth import AppleAuthError
from .asgi import UvicornServerRunner, create_asgi_app
from .auth import SessionPrincipal
from .db import PosterDB
from .http_utils import (
    DEFAULT_TRUSTED_PROXIES_FOR_DOMAIN,
    _FALLBACK_SESSION_SECRET,
    _RateLimiter,
    _normalize_rate_limit_key,
    _resolve_auth_mode_env,
    _resolve_trusted_proxies_env,
    _sanitize_log_text,
    _session_claims,
    _sign_session,
    _verify_session,
    normalize_poster_domain,
)
from .service import PosterService
from .webauthn import WebAuthnError

logger = logging.getLogger("poster.server")
from .handler_auth_media import AuthMediaHandlerMixin
from .handler_routes import RoutesHandlerMixin


class PosterHTTPServer:
    """Poster HTTP/SSE server powered by Uvicorn + Starlette ASGI (zero-thread async SSE)."""

    def __init__(
        self,
        server_address: tuple[str, int],
        service: PosterService,
        admin_password: str = "",
        trusted_proxies: str = "",
        *,
        max_concurrent_requests: int = 64,
        public_writes_enabled: bool | None = None,
    ):
        self.service = service
        self.admin_password = admin_password.strip()
        self.trusted_proxies = []
        for item in trusted_proxies.split(","):
            item = item.strip()
            if item:
                try:
                    self.trusted_proxies.append(ipaddress.ip_network(item, strict=False))
                except ValueError as exc:
                    raise ValueError(f"无效的 POSTER_TRUSTED_PROXIES 地址段: {item}") from exc
        env_secret = os.getenv("POSTER_SESSION_SECRET", "").strip()
        if env_secret and len(env_secret) < 16:
            logger.warning("POSTER_SESSION_SECRET 长度不足 16，已忽略并回退到数据库 session_secret")
            env_secret = ""
        raw_secret = env_secret or service.get_setting("session_secret", "")
        self.session_secret = raw_secret.encode("utf-8") if raw_secret else _FALLBACK_SESSION_SECRET
        # Keep AuthManager signing secret and hydrate signing key synchronized with PosterHTTPServer
        service.auth.session_secret = self.session_secret
        service._hydrate_secret = hmac.new(
            self.session_secret,
            b"poster-hydrate-signing-key-v2",
            hashlib.sha256,
        ).digest()
        self.poster_domain = normalize_poster_domain(os.getenv("POSTER_DOMAIN", ""))
        self.passkey_rp_id = (
            normalize_poster_domain(os.getenv("POSTER_PASSKEY_RP_ID", ""))
            or self.poster_domain
        )
        self.passkey_rp_name = os.getenv("POSTER_PASSKEY_RP_NAME", "Poster").strip() or "Poster"
        self.apple_app_ids = [
            x.strip() for x in os.getenv("POSTER_APPLE_APP_IDS", "").split(",") if x.strip()
        ]
        self.auth_mode = _resolve_auth_mode_env(self.poster_domain, self.admin_password)
        if public_writes_enabled is None:
            self.public_writes_enabled = os.getenv("POSTER_ALLOW_PUBLIC_WRITES", "").strip().lower() in (
                "1", "true", "yes", "on",
            )
        else:
            self.public_writes_enabled = bool(public_writes_enabled)
        self.login_limiter = _RateLimiter(max_attempts=10, window_seconds=60.0)
        self.passkey_options_limiter = _RateLimiter(max_attempts=30, window_seconds=60.0)
        self.token_exchange_limiter = _RateLimiter(max_attempts=15, window_seconds=60.0)
        self.push_key_limiter = _RateLimiter(max_attempts=30, window_seconds=60.0)
        self.read_key_limiter = _RateLimiter(max_attempts=30, window_seconds=60.0)
        try:
            push_rate_limit = max(10, int(os.getenv("POSTER_PUSH_RATE_LIMIT", "240")))
        except ValueError:
            push_rate_limit = 240
        try:
            media_rate_limit = max(20, int(os.getenv("POSTER_MEDIA_RATE_LIMIT", "600")))
        except ValueError:
            media_rate_limit = 600
        try:
            webhook_rate_limit = max(5, int(os.getenv("POSTER_WEBHOOK_RATE_LIMIT", "10")))
        except ValueError:
            webhook_rate_limit = 10
        self.valid_push_limiter = _RateLimiter(max_attempts=push_rate_limit, window_seconds=60.0)
        self.media_limiter = _RateLimiter(max_attempts=20, window_seconds=60.0)
        self.valid_media_limiter = _RateLimiter(max_attempts=media_rate_limit, window_seconds=60.0)
        self.webhook_limiter = _RateLimiter(max_attempts=webhook_rate_limit, window_seconds=60.0)
        self.test_push_limiter = _RateLimiter(max_attempts=5, window_seconds=30.0)
        self.require_password_for_register = os.getenv(
            "POSTER_REQUIRE_PASSWORD_FOR_REGISTER", ""
        ).strip().lower() in ("1", "true", "yes", "on")
        self._req_sem = threading.BoundedSemaphore(max(8, max_concurrent_requests))
        self._conn_sem = threading.BoundedSemaphore(max(64, max_concurrent_requests * 4))
        self._req_local = threading.local()

        self.asgi_app = create_asgi_app(self, PosterHandler)
        self._runner = UvicornServerRunner(
            self.asgi_app,
            str(server_address[0]),
            int(server_address[1]),
            on_shutdown=self.service.hub.close_all,
        )
        self.server_address = self._runner.server_address
        self.server_port = self.server_address[1]

    def serve_forever(self) -> None:
        self._runner.serve_forever()

    def shutdown(self) -> None:
        self._runner.shutdown()

    def server_close(self) -> None:
        self._runner.server_close()


class PosterHandler(AuthMediaHandlerMixin, RoutesHandlerMixin, BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Poster/1.1"
    timeout = 15
    # 开启 TCP_NODELAY：消除 Linux Nagle 算法与客户端 Delayed ACK 叠加带来的 40ms 响应/SSE 帧延迟。
    disable_nagle_algorithm = True

    def setup(self) -> None:
        super().setup()
        self._response_started = False

    def send_response(self, code: int, message: str | None = None) -> None:
        self._response_started = True
        super().send_response(code, message)

    def log_message(self, fmt: str, *args: Any) -> None:
        message = _sanitize_log_text(fmt % args)
        logger.info("%s - %s", self.client_address[0], message)

    @property
    def svc(self) -> PosterService:
        return self.server.service  # type: ignore[attr-defined]

    def _client_ip(self) -> str:
        peer = str(self.client_address[0])
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            return peer
        trusted = getattr(self.server, "trusted_proxies", [])
        if not any(peer_ip in network for network in trusted):
            return peer
        chain = [part.strip() for part in self.headers.get("X-Forwarded-For", "").split(",") if part.strip()]
        try:
            hops = [ipaddress.ip_address(item) for item in chain] + [peer_ip]
        except ValueError:
            return peer
        while len(hops) > 1 and any(hops[-1] in network for network in trusted):
            hops.pop()
        return str(hops[-1])

    def _is_trusted_proxy_peer(self) -> bool:
        try:
            peer = ipaddress.ip_address(str(self.client_address[0]))
        except ValueError:
            return False
        trusted = getattr(self.server, "trusted_proxies", [])
        return any(peer in network for network in trusted)

    def _trusted_forwarded_host(self) -> str:
        if not self._is_trusted_proxy_peer():
            return ""
        return self.headers.get("X-Forwarded-Host", "").split(",")[0].strip()

    def _is_https_request(self) -> bool:
        if not self._is_trusted_proxy_peer():
            return False
        proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
        return proto == "https"

    def _send_hsts_header_if_https(self) -> None:
        if self._is_https_request():
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def _accepts_gzip(self) -> bool:
        return "gzip" in self.headers.get("Accept-Encoding", "").lower()

    def _has_unconsumed_request_body(self) -> bool:
        """Detect unread request bodies so early 4xx/429/5xx responses never poison HTTP/1.1 keep-alive."""
        if getattr(self, "_body_consumed", False):
            return False
        if (self.headers.get("Transfer-Encoding") or "").strip():
            return True
        raw_len = (self.headers.get("Content-Length") or "").strip()
        if not raw_len:
            return False
        try:
            return int(raw_len) > 0
        except ValueError:
            return True

    def _send_connection_headers(self) -> None:
        conn_hdr = self.headers.get("Connection", "").strip().lower()
        if (
            self.request_version >= "HTTP/1.1"
            and "close" not in conn_hdr
            and not self._has_unconsumed_request_body()
        ):
            self.close_connection = False
            self.send_header("Connection", "keep-alive")
            self.send_header("Keep-Alive", "timeout=15, max=100")
        else:
            self.close_connection = True
            self.send_header("Connection", "close")

    _CSRF_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

    @staticmethod
    def _csrf_host_only(value: str) -> str:
        """Extract a bare hostname[:port] -> hostname, tolerating IPv6 literals."""
        value = (value or "").strip()
        if not value:
            return ""
        candidate = value if "://" in value else f"http://{value}"
        try:
            return (urlsplit(candidate).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""

    def _csrf_allowed_hosts(self) -> set[str]:
        hosts: set[str] = set()
        host = self._csrf_host_only(self.headers.get("Host", ""))
        if host:
            hosts.add(host)
        # 仅在来自可信反代时采信 X-Forwarded-Host，防止直连端口下的主机头投毒。
        fwd = self._trusted_forwarded_host()
        fwd_host = self._csrf_host_only(fwd)
        if fwd_host:
            hosts.add(fwd_host)
        return hosts

    def _csrf_rejected(self) -> bool:
        """Depth-in-depth CSRF guard for cookie-authenticated state changes.

        Only requests that carry a Cookie (i.e. ambient browser authority) are
        protected. Non-browser clients (shorthand push, Bearer-token API, curl,
        unittest) send neither Origin nor Sec-Fetch-Site and stay compatible.
        A mismatch in Origin, null Origin (sandboxed iframe), or explicit cross-site fetch is rejected.
        """
        if self.command not in self._CSRF_METHODS:
            return False
        if not self.headers.get("Cookie"):
            return False
        fetch_site = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if fetch_site in ("cross-site", "same-site"):
            return True
        allowed_hosts = self._csrf_allowed_hosts()
        origin = self.headers.get("Origin", "").strip()
        if origin:
            if origin.lower() == "null":
                return True
            origin_host = self._csrf_host_only(origin)
            if not origin_host:
                return True
            return origin_host not in allowed_hosts
        referer = self.headers.get("Referer", "").strip()
        if referer:
            ref_host = self._csrf_host_only(referer)
            if not ref_host:
                return True
            return ref_host not in allowed_hosts
        return False

    def _safe_dispatch(self, fn: Callable[[], None]) -> None:
        self._response_started = False
        self._body_consumed = False
        srv = getattr(self, "server", None)
        req_sem = getattr(srv, "_req_sem", None)
        req_local = getattr(srv, "_req_local", None)
        acquired = False
        released = [False]

        def release_once() -> None:
            if acquired and not released[0] and req_sem is not None:
                released[0] = True
                req_sem.release()

        if req_sem is not None:
            if not req_sem.acquire(timeout=5.0):
                self._respond_json(503, {"error": "server_busy", "message": "Server busy"})
                return
            acquired = True
            if req_local is not None:
                req_local.release_sem = release_once
        try:
            if self._csrf_rejected():
                self._respond_json(403, {"error": "csrf_rejected", "message": "跨站请求被拒绝"})
                return
            try:
                fn()
            except Exception:
                # 异常日志与访问日志共用脱敏路径，路径/查询串中的密钥绝不外泄。
                logger.error(
                    "Unhandled error while processing %s %s: %s",
                    self.command, _sanitize_log_text(self.path), _sanitize_log_text(traceback.format_exc()),
                )
                if not self._response_started:
                    try:
                        self._respond_json(500, {"error": "internal_error", "message": "服务器内部错误"})
                    except OSError:
                        pass
        finally:
            if req_local is not None:
                req_local.release_sem = None
            release_once()

    def _respond_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
        *,
        cache_control: str = "no-store",
        etag: bool = False,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag_val = ""
        if etag and status == 200 and self.command in ("GET", "HEAD"):
            etag_val = f'W/"{hashlib.blake2b(raw, digest_size=12).hexdigest()}"'
            inm = self.headers.get("If-None-Match", "").strip()
            if inm and (inm == etag_val or inm == "*" or etag_val in [p.strip() for p in inm.split(",")]):
                self.send_response(304)
                self.send_header("ETag", etag_val)
                self.send_header("Cache-Control", cache_control)
                self.send_header("Vary", "Accept-Encoding")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self._send_hsts_header_if_https()
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.send_header("Content-Length", "0")
                self._send_connection_headers()
                self.end_headers()
                return
        # compresslevel=1 在 JSON 载荷上压缩率与 level=5 接近（差 ~3%），但 CPU 耗时降低 3~4 倍。
        use_gz = len(raw) >= 512 and self._accepts_gzip()
        wire = gzip.compress(raw, compresslevel=1) if use_gz else raw
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self._send_hsts_header_if_https()
        if etag_val:
            self.send_header("ETag", etag_val)
        if use_gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(wire)))
        self._send_connection_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(wire)

    def _read_json_body(self, max_bytes: int = 1_500_000) -> dict[str, Any]:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            raise ValueError("暂不支持 chunked 传输编码")
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("无效的 Content-Length 请求头") from exc
        if length < 0:
            raise ValueError("无效的 Content-Length 请求头")
        if length == 0:
            self._body_consumed = True
            return {}
        if length > max_bytes:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("请求体不完整")
        self._body_consumed = True
        cenc = self.headers.get("Content-Encoding", "").strip().lower()
        if cenc == "gzip":
            try:
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                raw = decomp.decompress(raw, max_bytes + 1)
                if len(raw) > max_bytes or decomp.unconsumed_tail:
                    raise ValueError("解压后请求体过大")
                tail = decomp.flush()
                if len(raw) + len(tail) > max_bytes:
                    raise ValueError("解压后请求体过大")
                raw += tail
            except ValueError:
                raise
            except (zlib.error, EOFError) as exc:
                raise ValueError("无效的 gzip 请求体") from exc
        elif cenc and cenc != "identity":
            raise ValueError(f"不支持的请求压缩编码: {cenc}")
        ctype = self.headers.get("Content-Type", "").lower()
        if "application/x-www-form-urlencoded" in ctype:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("表单请求体须为 UTF-8 编码") from exc
            parsed = parse_qs(text, keep_blank_values=True)
            return {k: v[-1] if len(v) == 1 else v for k, v in parsed.items()}
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("请求体须为 UTF-8 编码") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("无效的 JSON 请求体") from exc
        if not isinstance(data, dict):
            raise ValueError("请求体必须为 JSON 对象")
        return data

    def _query_dict(self, query_str: str) -> dict[str, Any]:
        parsed = parse_qs(query_str, keep_blank_values=True)
        return {k: v[-1] if len(v) == 1 else v for k, v in parsed.items()}


    # AuthMediaHandlerMixin & RoutesHandlerMixin provide auth, media & HTTP route handlers.



def run_server() -> None:
    logging.basicConfig(
        level=os.getenv("POSTER_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    host = os.getenv("POSTER_HOST", "0.0.0.0")
    port = int(os.getenv("POSTER_PORT", "8095"))
    domain = normalize_poster_domain(os.getenv("POSTER_DOMAIN", ""))
    admin_pwd = os.getenv("POSTER_ADMIN_PASSWORD", "")
    auth_mode = _resolve_auth_mode_env(domain, admin_pwd)
    trusted_proxies = _resolve_trusted_proxies_env(domain)

    db = PosterDB()
    service = PosterService(db, start_background=True)
    has_passkey_auth = (auth_mode == "passkey_only") or (service.auth.user_count() > 0)

    if not admin_pwd and not has_passkey_auth:
        # 显式公开模式：由部署者确认以无管理密码方式对外提供服务（例如纯推送网关 / 已有反代鉴权）。
        # 未开启时仍强制校验，仅允许 loopback 无密码监听，避免误将管理接口暴露到公网。
        allow_public = os.getenv("POSTER_ALLOW_PUBLIC", "").strip().lower() in ("1", "true", "yes", "on")
        if not allow_public:
            try:
                bind_ips = {ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
            except (OSError, ValueError) as exc:
                service.shutdown()
                raise RuntimeError("无法确认监听地址安全性，请配置 POSTER_DOMAIN、POSTER_AUTH_MODE=passkey_only 或 POSTER_ADMIN_PASSWORD") from exc
            if not bind_ips or any(not ip.is_loopback for ip in bind_ips):
                service.shutdown()
                raise RuntimeError("对非本机地址监听时必须设置 POSTER_DOMAIN、POSTER_AUTH_MODE=passkey_only、POSTER_ADMIN_PASSWORD 或 POSTER_ALLOW_PUBLIC=1")
    server = PosterHTTPServer(
        (host, port), service, admin_password=admin_pwd,
        trusted_proxies=trusted_proxies,
    )

    def _stop(_sig, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    logger.info(
        "Poster server listening on http://%s:%d (domain=%s, auth=%s, apns=%s, db=%s)",
        host,
        port,
        domain or "auto",
        auth_mode or "default",
        service.apns_status().get("mode", "unconfigured"),
        db.path,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        service.shutdown()

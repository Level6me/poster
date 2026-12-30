"""HTTP / SSE / API server for Poster (with Gzip, rate-limiting & Poster push v1)."""
from __future__ import annotations

import base64
from collections import deque
import gzip
import hashlib
import hmac
import ipaddress
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from .auth import SessionPrincipal
from .db import PosterDB
from .service import PosterService
from .webauthn import WebAuthnError

logger = logging.getLogger("poster.server")

_FALLBACK_SESSION_SECRET = secrets.token_bytes(32)


def _normalize_rate_limit_key(key: str) -> str:
    """对非回环 IPv6 地址按 /64 网段归一，防止单子网无限换地址绕过限流。"""
    raw = str(key or "").strip()
    if ":" not in raw:
        return raw
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        if not addr.is_loopback:
            return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return raw


class _RateLimiter:
    """Thread-safe sliding-window rate limiter with bounded key memory."""

    def __init__(self, max_attempts: int, window_seconds: float, max_keys: int = 2048):
        self._max = max_attempts
        self._window = window_seconds
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def is_limited(self, key: str) -> bool:
        key = _normalize_rate_limit_key(key)
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.get(key)
            if not dq:
                return False
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._hits.pop(key, None)
                return False
            return len(dq) >= self._max

    def record(self, key: str) -> None:
        key = _normalize_rate_limit_key(key)
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if len(self._hits) >= self._max_keys and key not in self._hits:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    self._hits.pop(k, None)
                if len(self._hits) >= self._max_keys:
                    # 优先淘汰未达封禁阈值的最旧键，避免大量单次噪声 IP 挤出已触发封禁的攻击者记录。
                    evict_n = max(1, self._max_keys // 10)
                    oldest = sorted(
                        self._hits.items(),
                        key=lambda kv: (len(kv[1]) >= self._max, kv[1][-1] if kv[1] else 0.0),
                    )[:evict_n]
                    for k, _ in oldest:
                        self._hits.pop(k, None)
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)

    def clear(self, key: str) -> None:
        key = _normalize_rate_limit_key(key)
        with self._lock:
            self._hits.pop(key, None)

    def retry_after(self, key: str) -> int:
        """Return seconds until the oldest hit in the window expires (minimum 1s)."""
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.get(key)
            if not dq:
                return 1
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                return 1
            wait = (dq[0] + self._window) - now
            return max(1, int(wait) + (1 if wait > int(wait) else 0))


def _sign_session(exp: int, secret: bytes, epoch: int = 1, jti: str = "") -> str:
    """签发会话：新格式 exp.epoch.jti.sig；jti 为空时退化为旧 2 段格式。"""
    if not jti:
        msg = f"poster:{exp}".encode("ascii")
        return f"{exp}.{hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]}"
    msg = f"poster:{exp}:{epoch}:{jti}".encode("ascii")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]
    return f"{exp}.{epoch}.{jti}.{sig}"


def _session_claims(cookie_val: str) -> dict[str, Any] | None:
    """解析会话令牌（不校验签名），供 logout 撤销 jti 使用。"""
    if not cookie_val:
        return None
    parts = cookie_val.split(".")
    if len(parts) == 2:
        exp_s = parts[0]
        return {"exp": int(exp_s)} if exp_s.isdigit() else None
    if len(parts) == 4:
        exp_s, epoch_s, jti, _sig = parts
        if exp_s.isdigit() and epoch_s.isdigit() and jti:
            return {"exp": int(exp_s), "epoch": int(epoch_s), "jti": jti}
    return None


def _verify_session(
    cookie_val: str,
    secret: bytes,
    *,
    epoch: int = 1,
    revoked: Any = None,
) -> bool:
    """校验签名、过期时间、epoch 与 jti 撤销状态；兼容旧 2 段格式。"""
    if not cookie_val:
        return False
    parts = cookie_val.split(".")
    if len(parts) == 2:
        # 2 段旧格式默认拒绝。仅在全局 epoch 仍为 1（从未全局注销过）且部署者
        # 显式开启兼容开关时才接受，避免旧令牌绕过 jti 撤销 / 全局注销机制。
        if int(epoch) != 1:
            return False
        if os.getenv("POSTER_ALLOW_LEGACY_SESSION_TOKENS", "").strip().lower() not in (
            "1", "true", "yes", "on",
        ):
            return False
        exp_s, sig = parts
        if not exp_s.isdigit():
            return False
        exp = int(exp_s)
        if exp < int(time.time()):
            return False
        expected = _sign_session(exp, secret).split(".", 1)[1]
        return hmac.compare_digest(sig, expected)
    if len(parts) == 4:
        exp_s, epoch_s, jti, sig = parts
        if not (exp_s.isdigit() and epoch_s.isdigit()) or not jti:
            return False
        exp, epoch_val = int(exp_s), int(epoch_s)
        if exp < int(time.time()) or epoch_val != int(epoch):
            return False
        if revoked is not None and revoked(jti):
            return False
        expected = _sign_session(exp, secret, epoch_val, jti).rsplit(".", 1)[1]
        return hmac.compare_digest(sig, expected)
    return False


def _sanitize_log_text(text: str) -> str:
    """统一日志脱敏：短链路径密钥、查询串、pst_ 密钥都不得进日志。"""
    if not text:
        return ""
    text = re.sub(r"(/p/)[^/?\s]+", r"\1[已隐藏]", text, flags=re.IGNORECASE)
    text = re.sub(r"(\S+)\?[^\s\"]*", r"\1?[已隐藏]", text)
    text = re.sub(r"\bpst_[A-Za-z0-9_-]{6,}", "pst_[已隐藏]", text)
    return text


DEFAULT_TRUSTED_PROXIES_FOR_DOMAIN = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8"


def normalize_poster_domain(raw: str) -> str:
    """Normalize POSTER_DOMAIN input (e.g. 'https://poster.example.com:443/') into a bare lowercase hostname."""
    val = str(raw or "").strip()
    if not val:
        return ""
    candidate = val if "://" in val else f"https://{val}"
    try:
        host = (urlsplit(candidate).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""
    return host


def _resolve_trusted_proxies_env(domain: str) -> str:
    raw = os.getenv("POSTER_TRUSTED_PROXIES")
    if raw is not None:
        cleaned = raw.strip()
        if cleaned.lower() in ("none", "off", "false", "0"):
            return ""
        if cleaned:
            return cleaned
    return DEFAULT_TRUSTED_PROXIES_FOR_DOMAIN if domain else ""


def _resolve_auth_mode_env(domain: str, admin_pwd: str) -> str:
    explicit = os.getenv("POSTER_AUTH_MODE", "").strip().lower()
    if explicit:
        return explicit
    # 只配置了 POSTER_DOMAIN（未填管理密码）时，默认进入零配置安全的 passkey_only 无密码模式。
    if domain and not admin_pwd.strip():
        return "passkey_only"
    return ""


class PosterHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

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
        raw_secret = service.get_setting("session_secret", "")
        self.session_secret = raw_secret.encode("utf-8") if raw_secret else _FALLBACK_SESSION_SECRET
        # Keep AuthManager signing secret synchronized with PosterHTTPServer
        service.auth.session_secret = self.session_secret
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
        # 公开模式默认是只读的：写操作必须显式开启 POSTER_ALLOW_PUBLIC_WRITES，
        # 或由持有有效设备密钥 / 管理会话的调用方发起。None 表示读取环境变量。
        if public_writes_enabled is None:
            self.public_writes_enabled = os.getenv("POSTER_ALLOW_PUBLIC_WRITES", "").strip().lower() in (
                "1", "true", "yes", "on",
            )
        else:
            self.public_writes_enabled = bool(public_writes_enabled)
        self.login_limiter = _RateLimiter(max_attempts=10, window_seconds=60.0)
        self.passkey_options_limiter = _RateLimiter(max_attempts=30, window_seconds=60.0)
        self.token_exchange_limiter = _RateLimiter(max_attempts=15, window_seconds=60.0)
        # push_key_limiter 只服务于 push / shorthand / cards 的写推送；
        # 读路径的无效密钥尝试单独记到 read_key_limiter，避免读请求耗尽写限流额度。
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
        # 匿名免密模式保持 20/min/IP 防刷盘；已认证推送密钥与登录会话走 valid_media_limiter（默认 600/min，支持 POSTER_MEDIA_RATE_LIMIT）。
        self.media_limiter = _RateLimiter(max_attempts=20, window_seconds=60.0)
        self.valid_media_limiter = _RateLimiter(max_attempts=media_rate_limit, window_seconds=60.0)
        self.webhook_limiter = _RateLimiter(max_attempts=webhook_rate_limit, window_seconds=60.0)
        self.test_push_limiter = _RateLimiter(max_attempts=5, window_seconds=30.0)
        self.require_password_for_register = os.getenv(
            "POSTER_REQUIRE_PASSWORD_FOR_REGISTER", ""
        ).strip().lower() in ("1", "true", "yes", "on")
        self._req_sem = threading.BoundedSemaphore(max(8, max_concurrent_requests))
        # Keep-Alive 空闲等待不占用活跃请求槽位，外层连接池允许 4 倍并发连接以杜绝 15s 空闲保活饿死新请求。
        self._conn_sem = threading.BoundedSemaphore(max(64, max_concurrent_requests * 4))
        self._req_local = threading.local()
        super().__init__(server_address, PosterHandler)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def process_request(self, request, client_address) -> None:
        if not self._conn_sem.acquire(timeout=5.0):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"error":"server_busy","message":"Server busy"}'
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise


class PosterHandler(BaseHTTPRequestHandler):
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
        if fetch_site == "cross-site":
            return True
        origin = self.headers.get("Origin", "").strip()
        if not origin:
            return False
        if origin.lower() == "null":
            return True
        origin_host = self._csrf_host_only(origin)
        if not origin_host:
            return True
        return origin_host not in self._csrf_allowed_hosts()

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

    def _session_secret(self) -> bytes:
        return getattr(self.server, "session_secret", _FALLBACK_SESSION_SECRET)

    def _session_verify_kwargs(self) -> dict[str, Any]:
        return {"epoch": self.svc.session_epoch(), "revoked": self.svc.is_jti_revoked}

    def _issue_session(self, ttl_seconds: int) -> tuple[str, int]:
        exp = int(time.time()) + int(ttl_seconds)
        jti = secrets.token_hex(16)
        return _sign_session(exp, self._session_secret(), self.svc.session_epoch(), jti), exp

    def _is_app_authed(self) -> bool:
        pwd = getattr(self.server, "admin_password", "")
        if not pwd:
            return True
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
            if hmac.compare_digest(bearer, pwd) or _verify_session(bearer, self._session_secret(), **self._session_verify_kwargs()):
                return True
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
                if "poster_session" in c and _verify_session(c["poster_session"].value, self._session_secret(), **self._session_verify_kwargs()):
                    return True
            except Exception as exc:
                logger.debug("Malformed cookie ignored: %s", exc)
        return False

    def _admin_identity(self) -> bool:
        """是否持有可证明的管理身份（Bearer 管理密码 / 签名会话 / 会话 Cookie）。

        免密公开部署下没有任何可证明的管理身份，一律返回 False，避免匿名请求
        被当成管理端而读到全部信箱。
        """
        pwd = getattr(self.server, "admin_password", "")
        if not pwd:
            return False
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
            if hmac.compare_digest(bearer, pwd) or _verify_session(bearer, self._session_secret(), **self._session_verify_kwargs()):
                return True
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
                if "poster_session" in c and _verify_session(c["poster_session"].value, self._session_secret(), **self._session_verify_kwargs()):
                    return True
            except Exception as exc:
                logger.debug("Malformed cookie ignored: %s", exc)
        return False

    def _device_key(self) -> dict[str, Any] | None:
        """解析设备信箱身份：优先 X-Poster-Key，其次 Bearer pst_ 推送密钥，并强制执行读路径防爆破限流。"""
        self._read_key_rate_limited = False
        candidates: list[str] = []
        header_key = self.headers.get("X-Poster-Key", "").strip()
        if header_key:
            candidates.append(header_key)
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
            if bearer and bearer not in candidates:
                candidates.append(bearer)
        if not candidates:
            return None
        limiter: _RateLimiter = self.server.read_key_limiter  # type: ignore[attr-defined]
        ip = self._client_ip()
        if limiter.is_limited(ip):
            self._read_key_rate_limited = True
            return None
        for token in candidates:
            rec = self.svc.verify_push_key(token)
            if rec:
                return rec
        # 只有所有候选都无效才记录失败；有效密钥立即返回，不消耗读限流额度。
        limiter.record(ip)
        return None

    def _origin_device_id(self) -> str:
        return self.headers.get("X-Poster-Device-Id", "").strip()[:80]

    def _effective_rp_id(self) -> str:
        configured = str(getattr(self.server, "passkey_rp_id", "") or "").strip()
        if configured:
            return configured.lower()
        host = self._trusted_forwarded_host() or self.headers.get("Host", "").strip()
        if ":" in host and not host.startswith("["):
            host = host.rsplit(":", 1)[0]
        return (host or "localhost").lower()

    def _expected_origins(self) -> set[str]:
        origins: set[str] = set()
        rp = self._effective_rp_id()
        origins.add(f"https://{rp}")
        host = self._trusted_forwarded_host() or self.headers.get("Host", "").strip()
        if host:
            host_only = self._csrf_host_only(host)
            if self._is_https_request():
                origins.add(f"https://{host}")
            elif host_only in ("localhost", "127.0.0.1", "::1"):
                origins.add(f"http://{host}")
        req_origin = self.headers.get("Origin", "").strip()
        if req_origin:
            parsed = urlsplit(req_origin)
            ohost = (parsed.hostname or "").lower()
            # 生产域名仅放行 https；明文 http 仅允许本机回环开发调试，防协议降级。
            if parsed.scheme == "https" and ohost == rp:
                origins.add(req_origin.rstrip("/"))
            elif parsed.scheme == "http" and ohost in ("localhost", "127.0.0.1") and rp in ("localhost", "127.0.0.1"):
                origins.add(req_origin.rstrip("/"))
        return origins

    def _session_principal(self) -> SessionPrincipal | None:
        cached = getattr(self, "_cached_principal", ...)
        if cached is not ...:
            return cached  # type: ignore[return-value]
        token = ""
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            cand = auth[7:].strip()
            if cand.startswith("v2."):
                token = cand
        if not token:
            cookie_hdr = self.headers.get("Cookie", "")
            if cookie_hdr:
                c = SimpleCookie()
                try:
                    c.load(cookie_hdr)
                    if "poster_session" in c and str(c["poster_session"].value).startswith("v2."):
                        token = str(c["poster_session"].value)
                except Exception:
                    pass
        principal = self.svc.auth.verify_access_token(token) if token else None
        self._cached_principal = principal
        return principal

    def _require_user_principal(self) -> SessionPrincipal | None:
        principal = self._session_principal()
        if principal is None:
            self._respond_json(401, {"error": "unauthorized", "message": "请使用通行密钥登录"})
            return None
        return principal

    _ADMIN_ASSETS = {
        "/admin/assets/aui.bundle.css": ("aui.bundle.css", "text/css; charset=utf-8"),
        "/admin/assets/aui.bundle.js": ("aui.bundle.js", "application/javascript; charset=utf-8"),
    }

    def _serve_admin_asset(self, path: str) -> bool:
        entry = self._ADMIN_ASSETS.get(path)
        if not entry:
            return False
        fname, ctype = entry
        fpath = Path(__file__).resolve().parent / "assets" / fname
        if not fpath.is_file():
            self._respond_json(404, {"error": "not_found"})
            return True
        raw = fpath.read_bytes()
        etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
        if self.headers.get("If-None-Match", "").strip() == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=86400")
            self._send_connection_headers()
            self.end_headers()
            return True
        accept_enc = self.headers.get("Accept-Encoding", "").lower()
        body = raw
        use_gzip = "gzip" in accept_enc and len(raw) > 1024
        if use_gzip:
            body = gzip.compress(raw, compresslevel=6)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "public, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self._send_connection_headers()
        self.end_headers()
        self.wfile.write(body)
        return True

    def _respond_html(self, status: int, html_text: str, *, csp: str = "") -> None:
        raw = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self._send_hsts_header_if_https()
        self.send_header("Content-Length", str(len(raw)))
        self._send_connection_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _has_presented_v2_bearer(self) -> bool:
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip().startswith("v2.")
        return False

    def _mailbox_scope(self) -> tuple[int | None, bool] | None:
        """解析本次请求可见的信箱范围，返回 (owner_key_id, is_admin)。

        优先解析 Passkey 多用户会话（v2 Access Token），其次按设备密钥与旧管理身份兜底，
        完全兼容既有信箱隔离与推送密钥模型。
        """
        principal = self._session_principal()
        if principal is not None:
            self._device_key_present = True
            header_key = self.headers.get("X-Poster-Key", "").strip()
            if header_key:
                key_rec = self.svc.verify_push_key(header_key)
                # 个人 App 接口严格锁定在当前登录用户的自有密钥集合内，禁止管理员借 X-Poster-Key 横向切入他人信箱。
                if key_rec and int(key_rec["id"]) in principal.owned_key_ids:
                    return (self.svc.resolve_mailbox_owner_id(key_rec), principal.is_admin)
            if principal.primary_key_id > 0:
                owner_id: int | None = principal.primary_key_id
            elif principal.is_admin:
                owner_id = None
            else:
                self._respond_json(
                    403,
                    {"error": "mailbox_unavailable", "message": "当前账号未绑定有效信箱密钥"},
                )
                return None
            return (owner_id, principal.is_admin)

        # 若客户端显式携带了 Passkey v2 Bearer 令牌，但已过期或被吊销，严禁静默降级到 X-Poster-Key 返回 200：
        # 必须返回 401 强制客户端走无感刷新，否则 bootstrap / sync/delta / SSE 会丢失用户级偏好与历史同步。
        if self._has_presented_v2_bearer():
            self._respond_json(401, {"error": "token_expired", "message": "登录令牌已过期，请刷新会话"})
            return None

        # 已启用 Passkey 账号体系时，发件推送密钥 pst_ 严格降级为「只写不读（Write-Only）」：
        # 防止监控脚本或第三方服务泄露 pst_ 后绕过 Passkey 读取用户整箱历史消息与实时流。
        passkey_enforced = self._is_passkey_only_mode() or (self.svc.auth.user_count() > 0)
        if passkey_enforced:
            if not self._is_passkey_only_mode() and self._admin_identity():
                return (None, True)
            self._respond_json(
                401,
                {"error": "passkey_required", "message": "已启用通行密钥认证，请使用通行密钥会话访问收件箱"},
            )
            return None

        key_rec = self._device_key()
        if getattr(self, "_read_key_rate_limited", False):
            self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
            return None
        # 记录本次请求是否携带了有效推送密钥，供信箱级写权限判断使用。
        self._device_key_present = key_rec is not None
        if key_rec is not None:
            if str(key_rec.get("channel_scope") or "").strip():
                self._respond_json(
                    403,
                    {
                        "error": "scoped_push_key_write_only",
                        "message": "限定频道的推送密钥仅允许用于推送，不可访问收件箱",
                    },
                )
                return None
            return (self.svc.resolve_mailbox_owner_id(key_rec), False)
        if self._admin_identity():
            return (None, True)
        if self._is_app_authed():  # 免密公开部署：匿名请求落到默认信箱
            return (self.svc.default_owner_key_id(), False)
        self._respond_json(401, {"error": "unauthorized", "message": "请先登录"})
        return None

    @staticmethod
    def _parse_key_expires_at(body: dict[str, Any]) -> float:
        raw_exp = body.get("expires_at")
        if raw_exp is not None and str(raw_exp).strip() != "":
            try:
                val = float(raw_exp)
                return max(0.0, val)
            except (TypeError, ValueError):
                return 0.0
        raw_days = body.get("expires_in_days")
        if raw_days is not None and str(raw_days).strip() != "":
            try:
                days = float(raw_days)
                if days > 0:
                    return time.time() + min(3650.0, days) * 86400.0
            except (TypeError, ValueError):
                return 0.0
        return 0.0

    @staticmethod
    def _public_push_key(rec: dict[str, Any]) -> dict[str, Any]:
        """下发到客户端的密钥记录不可包含 device_secret_hash。"""
        return {k: v for k, v in rec.items() if k != "device_secret_hash"}

    def _generate_device_secret(self, key_id: int) -> str:
        """生成并落盘设备注册证明，明文仅在响应里返回一次。"""
        secret = "pds_" + secrets.token_urlsafe(24)
        digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        with self.svc.db.tx(write=True) as conn:
            conn.execute("UPDATE push_keys SET device_secret_hash=? WHERE id=?", (digest, int(key_id)))
        return secret

    def _require_admin_actor(self) -> tuple[bool, int | None]:
        """严格校验管理后台身份：仅 Passkey admin 用户或非 passkey_only 下的旧管理员放行。"""
        principal = self._session_principal()
        if principal is not None:
            if principal.is_admin:
                return True, principal.user_id
            self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限"})
            return False, None
        if not self._is_passkey_only_mode() and self._admin_identity():
            return True, None
        self._respond_json(401, {"error": "unauthorized", "message": "请使用管理员通行密钥登录"})
        return False, None

    def _passkey_session_cookie_header(self, access_token: str) -> dict[str, str]:
        secure_flag = "; Secure" if self._is_https_request() else ""
        cookie = (
            f"poster_session={access_token}; "
            f"Path=/; HttpOnly; SameSite=Strict{secure_flag}; Max-Age=1800"
        )
        return {"Set-Cookie": cookie}

    def _is_passkey_only_mode(self) -> bool:
        return getattr(self.server, "auth_mode", "") == "passkey_only"

    def _visible_push_keys(self, owner: int | None, is_admin: bool) -> list[dict[str, Any]]:
        """个人 App 视图严格仅返回当前账号/信箱名下的密钥，绝不混入其他用户密钥（全站密钥管理统一走 /api/admin/keys）。"""
        keys = [self._public_push_key(k) for k in self.svc.list_push_keys()]
        principal = self._session_principal()
        if principal is not None:
            allowed = set(principal.owned_key_ids)
            filtered = [k for k in keys if int(k.get("id") or 0) in allowed]
        elif is_admin:
            filtered = keys
        else:
            filtered = [k for k in keys if int(k.get("id") or 0) == owner]
        return self.svc.attach_push_key_usage_stats(filtered)

    def _require_admin(self, is_admin: bool) -> bool:
        """管理操作（密钥/设置/外发代理/设备测试）必须有可证明的管理身份。"""
        if is_admin or self._admin_identity():
            return True
        self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限"})
        return False

    def _public_write_allowed(self, owner: int | None) -> bool:
        """公开模式写开关：仅免密部署 + 显式开启 + 默认信箱才放行。"""
        return (
            not getattr(self.server, "admin_password", "")
            and bool(getattr(self.server, "public_writes_enabled", False))
            and owner is not None
            and int(owner) == self.svc.default_owner_key_id()
        )

    def _require_mailbox_write(self, owner: int | None, is_admin: bool) -> bool:
        """信箱级写操作：管理端 / 已登录用户会话 / 持有有效设备密钥 / 显式开启的公开默认信箱。"""
        if is_admin or self._session_principal() is not None or getattr(self, "_device_key_present", False) or self._public_write_allowed(owner):
            return True
        self._respond_json(403, {"error": "forbidden", "message": "该操作需要设备密钥或已开启公开写权限"})
        return False

    def _sync_app_session_device_from_bundle(
        self, bundle: dict[str, Any], *, device_id: str, device_name: str
    ) -> None:
        did = str(device_id or "").strip()[:80]
        if not did or did.startswith("web_") or str(device_name or "").strip() == "Web 管理后台":
            return
        keys = bundle.get("keys") or []
        owner_id = int(keys[0]["id"]) if keys and isinstance(keys[0], dict) and keys[0].get("id") else None
        if owner_id is None and bundle.get("push_key"):
            rec = self.svc.verify_push_key(str(bundle["push_key"]))
            if rec:
                owner_id = int(rec["id"])
        if owner_id is None:
            return
        name = str(device_name or "Poster 设备").strip()[:60] or "Poster 设备"
        low = name.lower()
        platform = "iPadOS" if "ipad" in low else ("iOS" if "iphone" in low else "App")
        try:
            self.svc.register_device(
                {
                    "channel_type": "app_session",
                    "device_id": did,
                    "name": name,
                    "platform": platform,
                },
                owner_key_id=owner_id,
            )
        except Exception:
            pass

    def _require_device_binding_proof(self, owner: int | None, is_admin: bool, body: dict[str, Any]) -> bool:
        """绑定新推送设备（APNs / WebPush / Live Activity）时校验 device_secret，
        防止仅泄露的发件 push_key 绕过 /api/v1/register 证明机制私自挂载窃听设备。
        """
        if is_admin or self._session_principal() is not None or self._public_write_allowed(owner):
            return True
        if owner is None:
            self._respond_json(403, {"error": "forbidden", "message": "缺少信箱身份"})
            return False
        with self.svc.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT device_secret_hash FROM push_keys WHERE id=?", (int(owner),)
            ).fetchone()
        stored_hash = str(row["device_secret_hash"] or "") if row else ""
        if not stored_hash:
            # 旧库未签发 device_secret_hash 的密钥保持向后兼容。
            return True
        supplied = (
            self.headers.get("X-Poster-Device-Secret", "").strip()
            or str(body.get("device_secret") or "").strip()
        )
        if supplied and hmac.compare_digest(
            hashlib.sha256(supplied.encode("utf-8")).hexdigest(), stored_hash
        ):
            return True
        self._respond_json(
            403,
            {
                "error": "device_binding_requires_proof",
                "message": "绑定设备需要提供有效的设备注册证明 (device_secret)",
            },
        )
        return False

    def _respond_rate_limited(
        self,
        limiter: _RateLimiter,
        bucket: str,
        message: str = "请求过于频繁，请稍后重试",
    ) -> None:
        retry_after = str(limiter.retry_after(bucket))
        self._respond_json(
            429,
            {"error": "rate_limited", "message": message, "retry_after": int(retry_after)},
            extra_headers={"Retry-After": retry_after},
        )

    def _check_valid_push_rate_limit(self, key_rec: dict[str, Any]) -> bool:
        """对有效密钥的推送请求施加每密钥+IP 频控，防单密钥刷爆 SQLite。返回 True 表示已超限并响应 429。"""
        limiter: _RateLimiter | None = getattr(self.server, "valid_push_limiter", None)
        if limiter is None:
            return False
        bucket = f"k:{int(key_rec['id'])}:{self._client_ip()}"
        if limiter.is_limited(bucket):
            self._respond_rate_limited(limiter, bucket, "推送频率超过上限，请稍后重试")
            return True
        limiter.record(bucket)
        return False

    def _has_verified_device_secret(self, owner: int | None) -> bool:
        """校验请求头 X-Poster-Device-Secret 是否与当前信箱匹配（区分已注册 App 设备与裸发件 push_key）。

        对于升级前注册、数据库尚未签发 device_secret_hash 的老设备密钥，保持与
        _require_device_binding_proof 一致的向后兼容（仍受 _channel_used_by_other_mailbox 跨信箱隔离保护）。
        """
        if not getattr(self, "_device_key_present", False) or owner is None:
            return False
        with self.svc.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT device_secret_hash FROM push_keys WHERE id=?", (int(owner),)
            ).fetchone()
        if not row:
            return False
        stored_hash = str(row["device_secret_hash"] or "")
        if not stored_hash:
            return True
        supplied = self.headers.get("X-Poster-Device-Secret", "").strip()
        if not supplied:
            return False
        return hmac.compare_digest(
            hashlib.sha256(supplied.encode("utf-8")).hexdigest(), stored_hash
        )

    def _channel_used_by_other_mailbox(self, channel_id: str, owner: int) -> bool:
        cid = str(channel_id or "").strip()
        if not cid:
            return False
        with self.svc.db.tx(write=False) as conn:
            subtree_ids = self.svc._channel_subtree_ids(conn, cid)
            ph = ",".join("?" for _ in subtree_ids)
            ch_other = conn.execute(
                f"SELECT 1 FROM channels WHERE id IN ({ph}) AND owner_key_id > 0 AND owner_key_id != ? LIMIT 1",
                (*subtree_ids, int(owner)),
            ).fetchone()
            if ch_other is not None:
                return True
            row = conn.execute(
                f"SELECT 1 FROM messages WHERE channel_id IN ({ph}) AND owner_key_id != ? LIMIT 1",
                (*subtree_ids, int(owner)),
            ).fetchone()
        return row is not None

    def _require_global_write(
        self, owner: int | None, is_admin: bool, *, channel_id: str = ""
    ) -> bool:
        """全局资源写操作（频道）：管理端 / 默认信箱密钥 / 已验证 device_secret 的自有频道设备 / 显式开启的公开默认信箱。

        - 携带有效管理 Bearer/Cookie 的管理员放行；
        - 持有默认信箱有效推送密钥的客户端放行；
        - 已注册 App 设备（同时携带 X-Poster-Key 与匹配的 X-Poster-Device-Secret）允许管理未有其他信箱使用的频道；
        - 仅持裸发件 push_key（无 device_secret）的非默认密钥仍拒绝，防止泄露的发件密钥篡改全局频道。
        """
        if (
            is_admin
            or self._admin_identity()
            or self._public_write_allowed(owner)
            or (
                getattr(self, "_device_key_present", False)
                and owner is not None
                and int(owner) == self.svc.default_owner_key_id()
            )
        ):
            return True
        if owner is not None and (self._session_principal() is not None or self._has_verified_device_secret(owner)):
            if channel_id and self._channel_used_by_other_mailbox(channel_id, int(owner)):
                self._respond_json(
                    403,
                    {"error": "forbidden", "message": "该频道正被其他信箱使用，仅管理员可修改或删除"},
                )
                return False
            return True
        self._respond_json(403, {"error": "forbidden", "message": "该操作仅限默认信箱或管理员"})
        return False

    @staticmethod
    def _safe_settings(apns_st: dict[str, Any]) -> dict[str, Any]:
        """设备 / 匿名可见的安全设置。"""
        return {
            "vapid_subject": "",
            "apns_configured": apns_st["configured"],
            "apns_default_env": apns_st["default_env"],
        }

    def _extract_push_key(self, path_key: str = "") -> str:
        if path_key:
            return path_key.strip()
        # 与 _device_key 保持一致：设备密钥头优先，其次 Bearer。
        header_key = self.headers.get("X-Poster-Key", "").strip()
        if header_key:
            return header_key
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _verify_push_key_with_limit(self, token: str) -> tuple[dict[str, Any] | None, bool]:
        """Returns (key_rec, rate_limited)."""
        limiter: _RateLimiter = self.server.push_key_limiter  # type: ignore[attr-defined]
        ip = self._client_ip()
        if limiter.is_limited(ip):
            return None, True
        rec = self.svc.verify_push_key(token)
        if not rec:
            limiter.record(ip)
            return None, False
        return rec, False

    @staticmethod
    def _derive_idem_card_key(header_value: str) -> str:
        """H1: map an untrusted Idempotency-Key to a stable, opaque card_key.

        The raw header is never written into business fields; only its SHA-256
        digest (first 32 hex chars) is used, prefixed with `idem-` so it stays a
        valid, lowercase slug within the 80-char card_key limit.
        """
        digest = hashlib.sha256(header_value.encode("utf-8")).hexdigest()[:32]
        return f"idem-{digest}"

    def _existing_message_for_idem(self, card_key: str, owner_key_id: int) -> dict[str, Any] | None:
        """Look up an already-stored message for an idempotent replay.

        Kept as a read-only lookup in the HTTP layer so the service push path is
        untouched; a replay returns the first result without re-writing or
        re-delivering.
        """
        with self.svc.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE card_key=? AND owner_key_id=? "
                "AND (expires_at=0 OR expires_at>?) ORDER BY id DESC LIMIT 1",
                (card_key, int(owner_key_id), time.time()),
            ).fetchone()
            return self.svc.db.row_to_message(row) if row else None

    def _serve_static_or_index(self, path: str, *, head_only: bool = False) -> bool:
        if path == "/":
            payload = {
                "ok": True,
                "service": "poster",
                "spec": "poster.push.v1",
                "api": "/api/v1/push",
                "schema": "/api/v1/schema",
                "health": "/health",
            }
            if head_only:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(raw)))
                self._send_connection_headers()
                self.end_headers()
            else:
                self._respond_json(200, payload)
            return True
        return False

    # ---------- Built-in Media Upload & Serving (/api/v1/media, /media/<file>) ----------
    _MEDIA_FILE_RE = re.compile(r"^/media/([a-f0-9]{16,64}\.(?:png|jpe?g|webp|gif|avif))$")
    _MEDIA_MIME_BY_EXT = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
        ".avif": "image/avif",
    }

    def _media_dir(self) -> Path:
        d = Path(self.svc.db.path).parent / "media"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @staticmethod
    def _detect_image_format(data: bytes) -> tuple[str, str] | None:
        if len(data) < 12:
            return None
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            return ".png", "image/png"
        if data.startswith(b"\xff\xd8\xff"):
            return ".jpg", "image/jpeg"
        if data[:6] in (b"GIF87a", b"GIF89a"):
            return ".gif", "image/gif"
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return ".webp", "image/webp"
        # AVIF (ISO Base Media File Format: ftyp box containing major or compatible brand avif/avis)
        if data[4:8] == b"ftyp":
            box_size = int.from_bytes(data[:4], "big")
            scan_end = min(len(data), max(16, min(box_size if box_size >= 16 else 64, 128)))
            major_brand = data[8:12]
            if major_brand in (b"avif", b"avis"):
                return ".avif", "image/avif"
            for off in range(16, scan_end - 3, 4):
                if data[off : off + 4] in (b"avif", b"avis"):
                    return ".avif", "image/avif"
        return None

    def _resolve_media_requester(self) -> tuple[bool, int | None, bool]:
        """校验 `/media/<hash>.<ext>` 访问权限，返回 (authorized, owner_key_id, is_legacy_admin)。"""
        auth_enabled = (
            self._is_passkey_only_mode()
            or self.svc.auth.user_count() > 0
            or bool(getattr(self.server, "admin_password", ""))
        )
        if not auth_enabled:
            return True, None, True
        principal = self._session_principal()
        if principal is not None:
            return True, (principal.primary_key_id if principal.primary_key_id > 0 else None), False
        key_rec = self._device_key()
        if key_rec is not None:
            if str(key_rec.get("channel_scope") or "").strip():
                return False, None, False
            return True, self.svc.resolve_mailbox_owner_id(key_rec), False
        if self._admin_identity():
            return True, None, True
        return False, None, False

    def _serve_media(self, path: str, *, head_only: bool = False) -> bool:
        m = self._MEDIA_FILE_RE.fullmatch(path)
        if not m:
            return False
        authorized, media_owner, is_legacy_admin = self._resolve_media_requester()
        if not authorized:
            if getattr(self, "_read_key_rate_limited", False):
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
            else:
                self._respond_json(401, {"error": "unauthorized", "message": "访问媒体资源需要登录或推送密钥"})
            return True
        fname = m.group(1)
        if not self.svc.can_access_media(fname, media_owner, is_legacy_admin=is_legacy_admin):
            self._respond_json(403, {"error": "forbidden", "message": "无权访问该媒体资源"})
            return True
        ext = os.path.splitext(fname)[1].lower()
        ctype = self._MEDIA_MIME_BY_EXT.get(ext, "application/octet-stream")
        fpath = self._media_dir() / fname
        if not fpath.is_file():
            self._respond_json(404, {"error": "not_found", "message": "媒体文件不存在"})
            return True
        etag = f'"{fname.split(".")[0][:16]}"'
        inm = self.headers.get("If-None-Match", "").strip()
        if inm == etag or (inm.startswith("W/") and inm[2:] == etag):
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-store")
            self._send_hsts_header_if_https()
            self._send_connection_headers()
            self.end_headers()
            return True
        if head_only:
            try:
                fsize = fpath.stat().st_size
            except OSError:
                self._respond_json(503, {"error": "media_unavailable"})
                return True
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self._send_hsts_header_if_https()
            self.send_header("Content-Length", str(fsize))
            self._send_connection_headers()
            self.end_headers()
            return True
        try:
            raw = fpath.read_bytes()
        except OSError:
            self._respond_json(503, {"error": "media_unavailable"})
            return True
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._send_hsts_header_if_https()
        self.send_header("Content-Length", str(len(raw)))
        self._send_connection_headers()
        self.end_headers()
        self.wfile.write(raw)
        return True

    def _handle_media_upload(self) -> None:
        from .schema import LIMITS

        principal = self._session_principal()
        uploader_owner: int | None = None
        media_bucket_prefix = ""
        if principal is not None:
            authed = True
            uploader_owner = principal.primary_key_id if principal.primary_key_id > 0 else None
            media_bucket_prefix = f"u:{int(principal.user_id)}"
        else:
            admin_ident = self._admin_identity()
            authed = self._is_app_authed()
            key_rec = None
            token = self._extract_push_key()
            if token:
                key_rec, limited = self._verify_push_key_with_limit(token)
                if limited:
                    self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                    return
                if key_rec:
                    authed = True
                    uploader_owner = self.svc.resolve_mailbox_owner_id(key_rec)
                    media_bucket_prefix = f"k:{int(key_rec['id'])}"
            if not media_bucket_prefix and admin_ident:
                media_bucket_prefix = "admin"
            if authed and uploader_owner is None:
                uploader_owner = self.svc.default_owner_key_id() or None
        if not authed:
            self._respond_json(401, {"error": "unauthorized", "message": "需要有效的推送密钥或已登录会话"})
            return
        # 持有有效推送密钥或登录会话走可配的高额度 valid_media_limiter（默认 600/min）；
        # 免密裸匿名模式保持严格的 media_limiter（20/min/IP）防刷盘。
        ip = self._client_ip()
        if media_bucket_prefix:
            media_limiter: _RateLimiter = getattr(self.server, "valid_media_limiter", self.server.media_limiter)  # type: ignore[attr-defined]
            media_bucket = f"{media_bucket_prefix}:{ip}"
        else:
            media_limiter = self.server.media_limiter  # type: ignore[attr-defined]
            media_bucket = ip
        if media_limiter.is_limited(media_bucket):
            self._respond_rate_limited(media_limiter, media_bucket, "图片上传频率超过上限，请稍后重试")
            return
        media_limiter.record(media_bucket)

        max_bytes = int(LIMITS["max_media_bytes"])
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._respond_json(400, {"error": "invalid_length", "message": "无效的 Content-Length"})
            return
        if length <= 0:
            self._body_consumed = True
            self._respond_json(400, {"error": "empty_body", "message": "上传内容为空"})
            return
        if length > max_bytes + 512 * 1024:
            self._respond_json(413, {"error": "payload_too_large", "message": "图片体积超过 5MB 上限"})
            return

        raw_body = self.rfile.read(length)
        if len(raw_body) == length:
            self._body_consumed = True
        ctype = (self.headers.get("Content-Type") or "").lower()
        img_bytes: bytes = b""

        if "application/json" in ctype:
            try:
                obj = json.loads(raw_body.decode("utf-8"))
                b64_val = str(obj.get("data") or obj.get("base64") or "").strip()
                if "," in b64_val and b64_val.lower().startswith("data:"):
                    b64_val = b64_val.split(",", 1)[1]
                img_bytes = base64.b64decode(b64_val, validate=True)
            except Exception:
                self._respond_json(400, {"error": "invalid_base64", "message": "无效的 JSON Base64 图片数据"})
                return
        elif "multipart/form-data" in ctype:
            m_b = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', self.headers.get("Content-Type") or "", re.IGNORECASE)
            if not m_b:
                self._respond_json(400, {"error": "invalid_multipart", "message": "缺少 multipart boundary"})
                return
            boundary = (m_b.group(1) or m_b.group(2)).encode("latin-1", errors="ignore")
            parts = raw_body.split(b"--" + boundary)
            for part in parts[1:]:
                if part.startswith(b"--"):
                    break
                sep = part.find(b"\r\n\r\n")
                if sep == -1:
                    continue
                body_part = part[sep + 4 :]
                if body_part.endswith(b"\r\n"):
                    body_part = body_part[:-2]
                if self._detect_image_format(body_part):
                    img_bytes = body_part
                    break
        else:
            img_bytes = raw_body

        if len(img_bytes) > max_bytes:
            self._respond_json(413, {"error": "payload_too_large", "message": "图片体积超过 5MB 上限"})
            return
        detected = self._detect_image_format(img_bytes)
        if not detected:
            self._respond_json(400, {"error": "unsupported_format", "message": "仅支持 PNG / JPEG / WebP / GIF / AVIF 图片"})
            return
        ext, mime = detected
        digest = hashlib.sha256(img_bytes).hexdigest()[:32]
        fname = f"{digest}{ext}"
        fpath = self._media_dir() / fname
        if not fpath.exists():
            # 写入前实时校验媒体目录配额，超限时先同步清理过期/最旧媒体，防止突发上传写爆磁盘。
            try:
                max_mb = max(0.0, float(os.getenv("POSTER_MEDIA_MAX_MB", "1024")))
            except ValueError:
                max_mb = 1024.0
            if max_mb > 0:
                quota_bytes = int(max_mb * 1024 * 1024)
                media_dir = self._media_dir()
                cur_bytes = 0
                try:
                    with os.scandir(media_dir) as it:
                        for entry in it:
                            if entry.is_file() and ".tmp." not in entry.name:
                                try:
                                    cur_bytes += entry.stat().st_size
                                except OSError:
                                    pass
                except OSError:
                    cur_bytes = 0
                if cur_bytes + len(img_bytes) > quota_bytes:
                    target_mb = max(0.0, (quota_bytes - len(img_bytes)) / (1024 * 1024))
                    self.svc.gc_orphan_media(min_age_seconds=0.0, max_mb=target_mb, media_dir=media_dir)
                    cur_bytes = 0
                    try:
                        with os.scandir(media_dir) as it:
                            for entry in it:
                                if entry.is_file() and ".tmp." not in entry.name:
                                    try:
                                        cur_bytes += entry.stat().st_size
                                    except OSError:
                                        pass
                    except OSError:
                        cur_bytes = 0
                    if cur_bytes + len(img_bytes) > quota_bytes:
                        self._respond_json(507, {"error": "storage_full", "message": "媒体存储已达配额上限"})
                        return
            tmp_path = fpath.with_suffix(ext + f".tmp.{secrets.token_hex(4)}")
            tmp_path.write_bytes(img_bytes)
            tmp_path.replace(fpath)
        self.svc.record_media_owner(fname, uploader_owner)
        self._respond_json(
            200,
            {
                "ok": True,
                "id": fname,
                "url": f"/media/{fname}",
                "content_type": mime,
                "size": len(img_bytes),
            },
        )

    def _handle_register(self) -> None:
        """免登录设备注册：限流 / 密钥上限 / 管理密码 / device_secret 证明。

        service.register_mobile_client 仍以 device_id 作为复用密钥时的绑定证明，
        但 service.py 不可修改，因此「证明」决策全部在 HTTP 层完成：
          - 有 key 且校验失败：直接 401，不再静默新建信箱；
          - 有 key 且要绑新 APNs token：必须提交正确 device_secret；旧库
            （device_secret_hash 为空）允许一次「device_id 已属于该 key」升级并
            签发新 device_secret；
          - 无证明：剥离绑定字段，仅返回密钥信息并标记
            device_binding_requires_proof；
          - 无 key 的新注册：正常注册并生成/写回 device_secret。
        """
        binding_fields = ("apns_token", "apns_env", "bundle_id", "app_version")

        limiter: _RateLimiter = self.server.login_limiter  # type: ignore[attr-defined]
        ip = self._client_ip()
        if limiter.is_limited(ip):
            self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
            return
        limiter.record(ip)  # 每次请求都计（成功也计）
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
            return
        with self.svc.db.tx(write=False) as conn:
            key_count = int(conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0])
        if key_count >= 5000:
            self._respond_json(429, {"error": "rate_limited", "message": "推送密钥数量已达上限"})
            return

        expected = getattr(self.server, "admin_password", "")
        principal = self._session_principal()
        # 纯 Passkey 模式下严禁匿名免登录注册新信箱，仅放行已登录 Passkey 用户绑定本机 APNs 令牌。
        if self._is_passkey_only_mode() and principal is None and not self._admin_identity():
            self._respond_json(
                403,
                {"error": "passkey_required", "message": "当前服务已开启纯通行密钥认证，请使用通行密钥登录"},
            )
            return
        # 只有已证明管理身份（或提交正确管理密码）的调用方才拿到会话 token。
        grant_session = self._admin_identity()
        if expected:
            supplied_pwd = str(body.get("password") or "")
            if supplied_pwd:
                if not hmac.compare_digest(supplied_pwd, expected):
                    self._respond_json(401, {"error": "unauthorized", "message": "访问密码错误"})
                    return
                grant_session = True

        existing_key = str(body.get("key") or "").strip()
        if (
            not existing_key
            and expected
            and getattr(self.server, "require_password_for_register", False)
            and not grant_session
        ):
            self._respond_json(
                403,
                {"error": "registration_restricted", "message": "当前服务已开启受限注册，需要提供管理员密码"},
            )
            return
        key_rec = self.svc.verify_push_key(existing_key) if existing_key else None
        if existing_key and not key_rec:
            # 携带 key 但校验失败：拒绝，避免静默创建新信箱造成误绑/枚举。
            self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
            return

        apns_token_present = bool(str(body.get("apns_token") or "").strip())
        call_body = {k: v for k, v in body.items() if k not in ("device_secret", "password")}

        bind_owner: int | None = None
        upgrade_secret_owner: int | None = None
        deny_binding = False
        if key_rec is not None and apns_token_present:
            owner = int(key_rec["id"])
            with self.svc.db.tx(write=False) as conn:
                row = conn.execute(
                    "SELECT device_secret_hash FROM push_keys WHERE id=?", (owner,)
                ).fetchone()
                stored_hash = str(row["device_secret_hash"] or "") if row else ""
                device_id = str(body.get("device_id") or "").strip()[:80]
                device_owned = bool(device_id) and bool(
                    conn.execute(
                        "SELECT 1 FROM devices WHERE owner_key_id=? AND device_id=?",
                        (owner, device_id),
                    ).fetchone()
                )
            supplied_secret = str(body.get("device_secret") or "").strip()
            secret_ok = bool(stored_hash) and bool(supplied_secret) and hmac.compare_digest(
                hashlib.sha256(supplied_secret.encode("utf-8")).hexdigest(), stored_hash
            )
            if principal is not None and (principal.is_admin or owner in principal.owned_key_ids):
                bind_owner = owner
            elif stored_hash:
                if secret_ok:
                    bind_owner = owner
                else:
                    deny_binding = True
            elif device_owned:
                # 旧库升级路径：device_id 已属于该 key，允许一次绑定并签发新证明。
                bind_owner = owner
                upgrade_secret_owner = owner
            else:
                deny_binding = True
            # 由 server 层接管绑定：剥离 apns 字段，service 只负责复用/创建密钥，
            # 不会再依据客户端自带的 device_id 做任何所有权判定。
            for field in binding_fields:
                call_body.pop(field, None)

        try:
            res = self.svc.register_mobile_client(call_body)
        except ValueError as exc:
            self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if bind_owner is not None:
            dev_payload = {
                k: v for k, v in body.items()
                if k not in ("device_secret", "password", "key")
            }
            dev_payload["channel_type"] = "apns"
            dev_payload.setdefault("name", str(body.get("name") or "iPhone"))
            try:
                # 走 register_device 的 apns 分支完成绑定；device_id 仅作展示字段。
                res["device"] = self.svc.register_device(dev_payload, owner_key_id=bind_owner)
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
        elif deny_binding:
            res["device_binding_requires_proof"] = True

        if key_rec is None:
            # 无 key 新注册：生成并写回 device_secret，仅此一次返回明文。
            res["device_secret"] = self._generate_device_secret(int(res["key_id"]))
        elif upgrade_secret_owner is not None:
            res["device_secret"] = self._generate_device_secret(upgrade_secret_owner)

        if expected and grant_session:
            res["token"], res["expires_at"] = self._issue_session(86400 * 90)
        else:
            res["token"] = ""
            res["expires_at"] = 0
        self._respond_json(200, res)

    @staticmethod
    def _assert_public_webhook_url(url: str) -> str:
        """强制公网校验：不受 POSTER_ALLOW_PRIVATE_WEBHOOKS 全局开关影响。

        proxy_webhook_action 内部会按全局开关决定是否跳过私网 DNS 拦截；这里在
        调用前再独立做一层（schema.safe_http_url + allow_private=False），确保
        Webhook 动作永远不能触达内网/回环/保留地址字面量与 .local/.internal 主机。
        """
        from .schema import safe_http_url

        safe = safe_http_url(url, allow_private=False)
        if not safe:
            raise ValueError("仅允许公网 http/https 回调地址")
        return safe

    def _webhook_url_allowed(self, owner: int | None, url: str) -> bool:
        """URL 是否出现在当前 owner 可见（未过期）消息的 webhook 动作里。"""
        now = time.time()
        with self.svc.db.tx(write=False) as conn:
            if owner is None:
                rows = conn.execute(
                    "SELECT actions_json FROM messages WHERE expires_at=0 OR expires_at>?",
                    (now,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT actions_json FROM messages WHERE owner_key_id=? "
                    "AND (expires_at=0 OR expires_at>?)",
                    (int(owner), now),
                ).fetchall()
        for row in rows:
            try:
                actions = json.loads(row["actions_json"] or "[]")
            except (ValueError, TypeError):
                continue
            if not isinstance(actions, list):
                continue
            for act in actions:
                if isinstance(act, dict) and str(act.get("type") or "").lower() == "webhook":
                    if str(act.get("url") or "").strip() == url:
                        return True
        return False

    def _handle_webhook_action(self, owner: int | None, is_admin: bool, body: dict[str, Any]) -> None:
        if not self._require_mailbox_write(owner, is_admin):
            return
        limiter: _RateLimiter = self.server.webhook_limiter  # type: ignore[attr-defined]
        ip = self._client_ip()
        if limiter.is_limited(ip):
            self._respond_rate_limited(limiter, ip, "请求过于频繁，请稍后重试")
            return
        limiter.record(ip)

        raw_url = str(body.get("url") or "").strip()
        try:
            url = self._assert_public_webhook_url(raw_url)
        except ValueError as exc:
            self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            return

        # 非管理端只能调用当前信箱可见消息里已经声明的 webhook action URL；
        # 管理端可放行任意公网 URL（仍受上面的私网禁止约束）。
        if not is_admin and not self._webhook_url_allowed(owner, url):
            self._respond_json(403, {"error": "forbidden", "message": "Webhook 地址不在当前信箱的可见动作中"})
            return

        try:
            res = self.svc.proxy_webhook_action(url, str(body.get("method") or "POST"))
            self._respond_json(200, res)
        except ValueError as exc:
            self._respond_json(400, {"error": "validation_error", "message": str(exc)})
        except RuntimeError as exc:
            self._respond_json(502, {"error": "webhook_failed", "message": str(exc)})

    # ---------- SSE Stream ----------
    def _handle_sse(self) -> None:
        scope = self._mailbox_scope()
        if scope is None:
            return
        owner = scope[0]
        principal = self._session_principal()
        uid = principal.user_id if principal is not None else None
        sid = principal.session_id if principal is not None else ""
        # Release short-request concurrency slot; SSE connections are bounded separately by SSEHub
        req_local = getattr(self.server, "_req_local", None)
        rel = getattr(req_local, "release_sem", None) if req_local is not None else None
        if callable(rel):
            rel()
        self.close_connection = True
        try:
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        sub = self.svc.hub.subscribe(owner, user_id=uid, session_id=sid)
        # EventSource / SSEClient 在重连时会自动回传 Last-Event-ID。
        # 若为合法数字游标，尝试直接从持久化 sync_events 补发漏掉的增量；超出窗口则通知 resync。
        last_event_id = self.headers.get("Last-Event-ID", "").strip()
        last_seq = int(last_event_id) if (last_event_id and re.fullmatch(r"[0-9]{1,20}", last_event_id)) else 0
        replay_events: list[dict[str, Any]] = []
        resync = False
        if last_seq > 0:
            delta = self.svc.auth.get_sync_delta(since_seq=last_seq, user_id=uid, owner_key_id=owner, limit=200)
            if delta["reset_required"] or delta["has_more"] or last_seq > delta["latest_seq"]:
                resync = True
            else:
                replay_events = delta["events"]
        latest_seq = self.svc.auth.latest_sync_seq(user_id=uid, owner_key_id=owner)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            init_id = int(latest_seq) if latest_seq > 0 else 0
            init_data = json.dumps(
                {"unread": self.svc.unread_count(owner_key_id=owner), "resync": resync, "latest_seq": latest_seq},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            self.wfile.write(f"id: {init_id}\nevent: connected\ndata: {init_data}\n\n".encode("utf-8"))
            for ev_obj in replay_events:
                wire = json.dumps(ev_obj, ensure_ascii=False, separators=(",", ":"))
                self.wfile.write(f"id: {ev_obj['seq']}\nevent: sync_delta\ndata: {wire}\n\n".encode("utf-8"))
            self.wfile.flush()
            while True:
                try:
                    ev, payload = sub.get(timeout=15.0)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                wire_bytes = getattr(payload, "_wire_bytes", None)
                if isinstance(wire_bytes, bytes):
                    self.wfile.write(wire_bytes)
                else:
                    wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                    # 仅持久化 sync_delta 事件推进 Last-Event-ID（使用真实 sync_events.seq），
                    # 普通实时广播帧不再写入内存自增的 hub.next_event_id()，彻底杜绝双序号体系串号污染游标。
                    if ev == "sync_delta" and isinstance(payload, dict) and payload.get("seq"):
                        event_id = int(payload["seq"])
                        frame = f"id: {event_id}\nevent: {ev}\ndata: {wire}\n\n"
                    else:
                        frame = f"event: {ev}\ndata: {wire}\n\n"
                    self.wfile.write(frame.encode("utf-8"))
                self.wfile.flush()
                if ev in ("close", "session_revoked"):
                    break
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.svc.hub.unsubscribe(sub)

    # ---------- Poster Shorthand Push URL (/p/<key>/...) ----------
    def _handle_shorthand_push(self, path: str, query_str: str, allow_body: bool = False) -> bool:
        m = re.match(r"^/p/([^/]+)(?:/(.*))?$", path)
        if not m:
            return False
        token = unquote(m.group(1))
        rest = m.group(2) or ""
        key_rec, limited = self._verify_push_key_with_limit(token)
        if limited:
            self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
            return True
        if not key_rec:
            self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
            return True
        if self._check_valid_push_rate_limit(key_rec):
            return True

        payload: dict[str, Any] = {}
        payload.update(self._query_dict(query_str))
        if allow_body:
            try:
                body_data = self._read_json_body()
                payload.update(body_data)
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return True

        segments = [unquote(seg) for seg in rest.split("/") if seg != ""]
        if len(segments) == 1 and "body" not in payload:
            payload["body"] = segments[0]
        elif len(segments) == 2:
            payload.setdefault("title", segments[0])
            payload.setdefault("body", segments[1])
        elif len(segments) >= 3:
            payload.setdefault("title", segments[0])
            payload.setdefault("subtitle", segments[1])
            payload.setdefault("body", "/".join(segments[2:]))

        scope = key_rec.get("channel_scope") or ""
        src = "shorthand"

        try:
            res = self.svc.push(
                payload,
                channel_scope=scope,
                source=src,
                owner_key_id=self.svc.resolve_mailbox_owner_id(key_rec),
                sent_key_id=int(key_rec["id"]),
            )
            self._respond_json(200, {"code": 200, "message": "success", **res})
        except PermissionError as exc:
            self._respond_json(403, {"code": 403, "error": "forbidden", "message": str(exc)})
        except ValueError as exc:
            self._respond_json(400, {"code": 400, "error": "validation_error", "message": str(exc)})
        return True

    # ---------- HTTP Methods ----------
    def do_HEAD(self) -> None:
        self._safe_dispatch(self._do_head_impl)

    def _do_head_impl(self) -> None:
        path = urlsplit(self.path).path
        if self._serve_static_or_index(path, head_only=True):
            return
        if self._serve_media(path, head_only=True):
            return
        if path in {"/health", "/api/v1/schema"}:
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Connection", "close")
        self.end_headers()

    def do_GET(self) -> None:
        self._safe_dispatch(self._do_get_impl)

    def _do_get_impl(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        if self._serve_static_or_index(path, head_only=False):
            return
        if self._serve_media(path, head_only=False):
            return

        if path == "/health":
            self._respond_json(
                200,
                {
                    "status": "ok",
                    "version": __version__,
                    "schema_version": 1,
                },
            )
            return

        if path == "/api/v1/schema":
            from .schema import PUSH_SCHEMA_V1

            self._respond_json(200, PUSH_SCHEMA_V1)
            return

        if self._handle_shorthand_push(path, parsed.query, allow_body=False):
            return

        if self._serve_admin_asset(path):
            return

        if path in ("/admin", "/admin/"):
            html_page = render_admin_console(
                rp_name=str(getattr(self.server, "passkey_rp_name", "Poster")),
                version=__version__,
                has_users=self.svc.auth.user_count() > 0,
                allow_public_registration=self.svc.auth.allow_public_registration(),
                allow_password_login=self.svc.auth.allow_password_login(),
            )
            admin_csp = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: https:; "
                "connect-src 'self'; "
                "base-uri 'none'; "
                "form-action 'self'; "
                "frame-ancestors 'none'; "
                "object-src 'none'"
            )
            self._respond_html(200, html_page, csp=admin_csp)
            return

        if path in ("/auth/app-passkey", "/auth/app-passkey/"):
            qs = parse_qs(parsed.query, keep_blank_values=False)
            mode = str((qs.get("mode") or ["login"])[0]).strip().lower()
            state = str((qs.get("state") or [""])[0]).strip()[:128]
            code_challenge = str((qs.get("code_challenge") or [""])[0]).strip()[:128]
            redirect_uri = str((qs.get("redirect_uri") or [APP_PASSKEY_REDIRECT_URI])[0]).strip()
            if redirect_uri != APP_PASSKEY_REDIRECT_URI:
                self._respond_json(400, {"error": "invalid_redirect_uri", "message": "不支持的回调地址"})
                return
            if not self.svc.auth._is_valid_pkce_challenge(code_challenge):
                self._respond_json(400, {"error": "invalid_pkce", "message": "缺少或无效的 code_challenge"})
                return
            bridge_html = render_app_passkey_page(
                mode=mode,
                state=state,
                code_challenge=code_challenge,
                rp_name=str(getattr(self.server, "passkey_rp_name", "Poster")),
                username=str((qs.get("username") or [""])[0]).strip()[:48],
                invite_code=str((qs.get("invite_code") or [""])[0]).strip()[:128],
                bind_ticket=str((qs.get("bind_ticket") or [""])[0]).strip()[:128],
                device_name=str((qs.get("device_name") or [""])[0]).strip()[:80],
                device_id=str((qs.get("device_id") or [""])[0]).strip()[:80],
            )
            bridge_csp = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "connect-src 'self'; "
                "base-uri 'none'; "
                "form-action 'self'; "
                "frame-ancestors 'none'; "
                "object-src 'none'"
            )
            self._respond_html(200, bridge_html, csp=bridge_csp)
            return

        if path.startswith("/api/admin/"):
            ok_adm, _actor_uid = self._require_admin_actor()
            if not ok_adm:
                return
            if path == "/api/admin/overview":
                apns_st = self.svc.apns_status()
                has_users = self.svc.auth.user_count() > 0
                passkey_only = self._is_passkey_only_mode() or has_users
                self._respond_json(
                    200,
                    {
                        "version": __version__,
                        "auth_mode": "passkey_only" if passkey_only else "legacy",
                        "allow_public_registration": self.svc.auth.allow_public_registration(),
                        "allow_password_login": self.svc.auth.allow_password_login(),
                        "rp_id": self._effective_rp_id(),
                        "apple_app_ids": list(getattr(self.server, "apple_app_ids", [])),
                        "apns": apns_st,
                        "stats": self.svc.auth.admin_overview(),
                    },
                )
                return
            if path == "/api/admin/settings":
                has_users = self.svc.auth.user_count() > 0
                passkey_only = self._is_passkey_only_mode() or has_users
                self._respond_json(
                    200,
                    {
                        "allow_public_registration": self.svc.auth.allow_public_registration(),
                        "allow_password_login": self.svc.auth.allow_password_login(),
                        "auth_mode": "passkey_only" if passkey_only else "legacy",
                    },
                )
                return
            if path == "/api/admin/users":
                self._respond_json(200, {"items": self.svc.auth.list_users_with_stats()})
                return
            if path == "/api/admin/devices":
                principal = self._session_principal()
                if principal is not None:
                    own_id = principal.primary_key_id if principal.primary_key_id > 0 else -1
                    self._respond_json(200, {"items": self.svc.list_devices(owner_key_id=own_id)})
                else:
                    self._respond_json(200, {"items": self.svc.list_devices()})
                return
            if path == "/api/admin/sessions":
                self._respond_json(200, {"items": self.svc.auth.list_all_sessions()})
                return
            if path == "/api/admin/invites":
                self._respond_json(200, {"items": self.svc.auth.list_active_invites()})
                return
            if path == "/api/admin/keys":
                principal = self._session_principal()
                keys = [self._public_push_key(k) for k in self.svc.list_push_keys()]
                if principal is not None:
                    allowed = set(principal.owned_key_ids)
                    keys = [k for k in keys if int(k.get("id") or 0) in allowed]
                self._respond_json(200, {"items": self.svc.attach_push_key_usage_stats(keys)})
                return
            self._respond_json(404, {"error": "not_found"})
            return

        if path in ("/.well-known/apple-app-site-association", "/apple-app-site-association"):
            apps = list(getattr(self.server, "apple_app_ids", []))
            applinks_details = (
                [
                    {
                        "appIDs": apps,
                        "components": [
                            {"/": "/m/*"},
                            {"/": "/message/*"},
                            {"/": "/card/*"},
                            {"/": "/channels"},
                            {"/": "/live"},
                        ],
                    }
                ]
                if apps
                else []
            )
            self._respond_json(
                200,
                {
                    "webcredentials": {"apps": apps},
                    "applinks": {"details": applinks_details},
                },
                cache_control="public, max-age=300",
            )
            return

        if path == "/api/app/stream":
            self._handle_sse()
            return

        if path == "/api/app/auth/status":
            principal = self._session_principal()
            has_users = self.svc.auth.user_count() > 0
            allow_reg = self.svc.auth.allow_public_registration()
            passkey_only = getattr(self.server, "auth_mode", "") == "passkey_only" or has_users
            auth_req = bool(getattr(self.server, "admin_password", "")) or passkey_only
            authed = (principal is not None) or (self._is_app_authed() if not passkey_only else self._admin_identity())
            self._respond_json(
                200,
                {
                    "auth_required": auth_req,
                    "authenticated": authed,
                    "auth_mode": "passkey_only" if passkey_only else "legacy",
                    "has_users": has_users,
                    "allow_public_registration": allow_reg,
                    "allow_password_login": self.svc.auth.allow_password_login(),
                    "can_register_without_invite": (not has_users) or allow_reg,
                    "passkey": {
                        "enabled": True,
                        "rp_id": self._effective_rp_id(),
                        "rp_name": str(getattr(self.server, "passkey_rp_name", "Poster")),
                        "native_associated_domains": bool(getattr(self.server, "apple_app_ids", [])),
                        "web_auth_bridge": True,
                    },
                    "apple_signin": {
                        "enabled": self.svc.auth.apple_signin_enabled(),
                    },
                    "user": (
                        {
                            "id": principal.user_id,
                            "username": principal.username,
                            "display_name": principal.display_name,
                            "role": principal.role,
                            "session_id": principal.session_id,
                        }
                        if principal
                        else None
                    ),
                },
            )
            return

        if path == "/api/app/auth/me":
            principal = self._require_user_principal()
            if principal is None:
                return
            user = self.svc.auth.get_user(principal.user_id)
            if not user:
                self._respond_json(401, {"error": "unauthorized"})
                return
            self._respond_json(
                200,
                {
                    "user": self.svc.auth.public_user(user),
                    "session_id": principal.session_id,
                    "allow_password_login": self.svc.auth.allow_password_login(),
                    "passkeys": self.svc.auth.list_passkeys(principal.user_id),
                    "apple_identities": self.svc.auth.list_apple_identities(principal.user_id),
                    "sessions": self.svc.auth.list_sessions(principal.user_id, current_session_id=principal.session_id),
                    "keys": self._visible_push_keys(principal.primary_key_id, principal.is_admin),
                },
            )
            return

        if path == "/api/app/auth/passkeys":
            principal = self._require_user_principal()
            if principal is None:
                return
            self._respond_json(200, {"items": self.svc.auth.list_passkeys(principal.user_id)})
            return

        if path == "/api/app/auth/apple":
            principal = self._require_user_principal()
            if principal is None:
                return
            self._respond_json(200, {"items": self.svc.auth.list_apple_identities(principal.user_id)})
            return

        if path == "/api/app/auth/sessions":
            principal = self._require_user_principal()
            if principal is None:
                return
            self._respond_json(
                200,
                {"items": self.svc.auth.list_sessions(principal.user_id, current_session_id=principal.session_id)},
            )
            return

        if path == "/api/app/auth/invites":
            principal = self._session_principal()
            if not ((principal and principal.is_admin) or self._admin_identity()):
                self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限"})
                return
            self._respond_json(200, {"items": self.svc.auth.list_active_invites()})
            return

        if path.startswith("/api/app/"):
            m_msg_hydrate = re.fullmatch(r"/api/app/messages/([0-9]+)", path)
            hydrate_tok = self.headers.get("X-Poster-Hydrate-Token", "").strip()
            if m_msg_hydrate and hydrate_tok:
                target_mid = int(m_msg_hydrate.group(1))
                tok_owner = self.svc.verify_hydrate_token(hydrate_tok, target_mid, consume=True)
                if tok_owner is None:
                    self._respond_json(401, {"error": "invalid_hydrate_token", "message": "回源令牌无效或已过期"})
                    return
                msg = self.svc.get_message(target_mid, owner_key_id=tok_owner)
                if not msg:
                    self._respond_json(404, {"error": "not_found"})
                    return
                if bool(msg.get("privacy")):
                    self._respond_json(403, {"error": "privacy_message", "message": "私密消息禁止通知扩展回源明文"})
                    return
                self._respond_json(
                    200,
                    {
                        "id": msg["id"],
                        "title": msg.get("title") or "",
                        "subtitle": msg.get("subtitle") or "",
                        "summary": msg.get("summary") or "",
                        "body": str(msg.get("body") or "")[:400],
                        "icon": msg.get("icon") or "",
                        "image": msg.get("image") or "",
                        "images": msg.get("images") or [],
                        "copy": msg.get("copy") or "",
                        "privacy": False,
                    },
                )
                return
            scope = self._mailbox_scope()
            if scope is None:
                return
            owner, is_admin = scope
            principal = self._session_principal()
            uid = principal.user_id if principal is not None else None
            q = self._query_dict(parsed.query)
            if path == "/api/app/sync/delta":
                try:
                    since_seq = int(q.get("since") or 0)
                    limit_val = int(q.get("limit") or 200)
                except (ValueError, TypeError):
                    self._respond_json(400, {"error": "validation_error", "message": "since/limit 须为整数"})
                    return
                res = self.svc.auth.get_sync_delta(
                    since_seq=since_seq,
                    user_id=uid,
                    owner_key_id=owner,
                    limit=limit_val,
                )
                self._respond_json(200, res)
                return
            if path == "/api/app/preferences":
                if principal is None:
                    self._respond_json(401, {"error": "unauthorized", "message": "请使用通行密钥登录"})
                    return
                self._respond_json(200, self.svc.auth.get_preferences(principal.user_id), etag=True)
                return
            if path == "/api/app/history":
                if principal is None:
                    self._respond_json(401, {"error": "unauthorized", "message": "请使用通行密钥登录"})
                    return
                self._respond_json(200, {"items": self.svc.auth.list_view_history(principal.user_id)}, etag=True)
                return
            if path == "/api/app/bootstrap":
                apns_st = self.svc.apns_status()
                payload_out: dict[str, Any] = {
                    "vapid_public_key": self.svc.get_setting("vapid_public_b64"),
                    "apns": apns_st,
                    "channels": self.svc.list_channels(owner_key_id=owner),
                    "devices": (
                        self.svc.list_devices(owner_key_id=owner)
                        if principal is not None
                        else (self.svc.list_devices() if is_admin else [])
                    ),
                    "keys": self._visible_push_keys(owner, is_admin),
                    "unread": self.svc.unread_count(owner_key_id=owner),
                    "latest_seq": self.svc.auth.latest_sync_seq(user_id=uid, owner_key_id=owner),
                    "settings": (
                        {
                            "vapid_subject": self.svc.get_setting("vapid_subject", "mailto:noreply@poster.app"),
                            "apns_configured": apns_st["configured"],
                            "apns_default_env": apns_st["default_env"],
                        }
                        if is_admin
                        else self._safe_settings(apns_st)
                    ),
                    "auth_required": bool(getattr(self.server, "admin_password", "")) or (self.svc.auth.user_count() > 0),
                    "mailbox": {"owner_key_id": owner, "is_admin": is_admin},
                }
                if principal is not None:
                    payload_out["user"] = {
                        "id": principal.user_id,
                        "username": principal.username,
                        "display_name": principal.display_name,
                        "role": principal.role,
                        "session_id": principal.session_id,
                    }
                    payload_out["preferences"] = self.svc.auth.get_preferences(principal.user_id)["preferences"]
                    payload_out["view_history"] = self.svc.auth.list_view_history(principal.user_id)
                if str(q.get("include_feed") or "") in {"1", "true"}:
                    try:
                        feed_limit = max(1, min(100, int(q.get("limit") or 25)))
                    except (ValueError, TypeError):
                        feed_limit = 25
                    payload_out["messages"] = self.svc.list_messages(
                        limit=feed_limit, offset=0, lite=True, owner_key_id=owner
                    )
                    payload_out["cards"] = self.svc.list_messages(
                        kind="live_card", limit=100, lite=False, owner_key_id=owner
                    )
                self._respond_json(200, payload_out, etag=True)
                return
            if path == "/api/app/messages":
                try:
                    limit_val = int(q.get("limit") or 30)
                    offset_val = int(q.get("offset") or 0)
                except (ValueError, TypeError):
                    self._respond_json(400, {"error": "validation_error", "message": "limit/offset 须为整数"})
                    return
                res = self.svc.list_messages(
                    channel=str(q.get("channel") or ""),
                    thread=str(q.get("thread") or ""),
                    tag=str(q.get("tag") or ""),
                    kind=str(q.get("kind") or ""),
                    unread_only=str(q.get("unread") or "") in {"1", "true"},
                    starred_only=str(q.get("starred") or "") in {"1", "true"},
                    read_later_only=str(q.get("read_later") or "") in {"1", "true"},
                    include_hidden=str(q.get("include_hidden") or "") in {"1", "true"},
                    query=str(q.get("q") or ""),
                    limit=limit_val,
                    offset=offset_val,
                    lite=str(q.get("lite") or "") in {"1", "true"},
                    owner_key_id=owner,
                )
                self._respond_json(200, res, etag=True)
                return
            if path == "/api/app/threads":
                try:
                    limit_val = int(q.get("limit") or 30)
                    offset_val = int(q.get("offset") or 0)
                except (ValueError, TypeError):
                    self._respond_json(400, {"error": "validation_error", "message": "limit/offset 须为整数"})
                    return
                res = self.svc.list_threads(
                    channel=str(q.get("channel") or ""),
                    tag=str(q.get("tag") or ""),
                    unread_only=str(q.get("unread") or "") in {"1", "true"},
                    starred_only=str(q.get("starred") or "") in {"1", "true"},
                    read_later_only=str(q.get("read_later") or "") in {"1", "true"},
                    include_hidden=str(q.get("include_hidden") or "") in {"1", "true"},
                    query=str(q.get("q") or ""),
                    limit=limit_val,
                    offset=offset_val,
                    owner_key_id=owner,
                )
                self._respond_json(200, res, etag=True)
                return
            if path == "/api/app/messages/batch":
                raw_ids = str(q.get("ids") or "").strip()
                parsed_ids: list[int] = []
                for part in raw_ids.split(","):
                    part = part.strip()
                    if not part:
                        continue
                    try:
                        parsed_ids.append(int(part))
                    except ValueError:
                        continue
                items = self.svc.get_messages_batch(parsed_ids, owner_key_id=owner)
                self._respond_json(200, {"items": items}, etag=True)
                return
            m_msg = re.fullmatch(r"/api/app/messages/([0-9]+)", path)
            if m_msg:
                msg = self.svc.get_message(int(m_msg.group(1)), owner_key_id=owner)
                if not msg:
                    self._respond_json(404, {"error": "not_found"})
                    return
                self._respond_json(200, msg, etag=True)
                return
            if path == "/api/app/cards":
                res = self.svc.list_messages(kind="live_card", limit=100, owner_key_id=owner)
                self._respond_json(200, res, etag=True)
                return
            if path == "/api/app/channels":
                self._respond_json(200, {"items": self.svc.list_channels(owner_key_id=owner)}, etag=True)
                return
            if path == "/api/app/devices":
                devices_out = (
                    self.svc.list_devices(owner_key_id=owner)
                    if principal is not None
                    else (self.svc.list_devices() if is_admin else [])
                )
                self._respond_json(200, {"items": devices_out}, etag=True)
                return
            if path == "/api/app/keys":
                self._respond_json(200, {"items": self._visible_push_keys(owner, is_admin)}, etag=True)
                return

        self._respond_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        self._safe_dispatch(self._do_post_impl)

    def _do_post_impl(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        if self._handle_shorthand_push(path, parsed.query, allow_body=True):
            return

        if path == "/api/v1/media":
            self._handle_media_upload()
            return

        if path == "/api/v1/register":
            self._handle_register()
            return

        if path == "/api/v1/push":
            key_rec, limited = self._verify_push_key_with_limit(self._extract_push_key())
            if limited:
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                return
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            if self._check_valid_push_rate_limit(key_rec):
                return
            try:
                payload = self._query_dict(parsed.query)
                payload.update(self._read_json_body())
                scope = key_rec.get("channel_scope") or ""
                owner = self.svc.resolve_mailbox_owner_id(key_rec)
                # H1: an Idempotency-Key turns a retry into a natural upsert.
                # Only the SHA-256 digest of the header reaches the business
                # layer; the raw header is never trusted or stored.
                idem_header = self.headers.get("Idempotency-Key", "").strip()
                has_card_key = any(
                    str(payload.get(k) or "").strip()
                    for k in ("card_key", "id", "collapse_key", "collapseKey")
                )
                is_scheduled = any(
                    k in payload for k in ("delay", "schedule_at", "scheduleAt")
                )
                if idem_header and not has_card_key:
                    idem_card_key = self._derive_idem_card_key(idem_header)
                    # A replay of an already-committed push is returned as-is:
                    # no second row, no second delivery, no revision bump.
                    if not is_scheduled:
                        existing = self._existing_message_for_idem(idem_card_key, owner)
                        if existing is not None:
                            self._respond_json(200, {
                                "ok": True,
                                "message": existing,
                                "idempotent_replay": True,
                                "notified": False,
                                "delivery": {"dispatched": 0},
                            })
                            return
                    # Derive a stable card_key so the service upserts on retry.
                    payload["card_key"] = idem_card_key
                res = self.svc.push(
                    payload,
                    channel_scope=scope,
                    owner_key_id=owner,
                    sent_key_id=int(key_rec["id"]),
                )
                self._respond_json(200, res)
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path.startswith("/api/admin/"):
            ok_adm, actor_uid = self._require_admin_actor()
            if not ok_adm:
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            m_rec = re.fullmatch(r"/api/admin/users/([0-9]+)/recover", path)
            if m_rec:
                target = self.svc.auth.get_user(int(m_rec.group(1)))
                if not target:
                    self._respond_json(404, {"error": "not_found", "message": "用户不存在"})
                    return
                try:
                    inv = self.svc.auth.create_invite(
                        purpose="recover_user",
                        role=target["role"],
                        target_user_id=target["id"],
                        ttl_seconds=int(body.get("ttl_seconds") or 600),
                        note=f"Admin recover {target['username']}",
                        created_by_user_id=actor_uid,
                    )
                    self._respond_json(200, inv)
                except (ValueError, TypeError) as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            m_dtest = re.fullmatch(r"/api/admin/devices/([^/]+)/test", path)
            if m_dtest:
                principal = self._session_principal()
                own_id = (principal.primary_key_id if principal.primary_key_id > 0 else -1) if principal is not None else None
                try:
                    self._respond_json(200, self.svc.send_device_test(unquote(m_dtest.group(1)), owner_key_id=own_id))
                except KeyError as exc:
                    self._respond_json(404, {"error": "not_found", "message": str(exc)})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/admin/sessions/cleanup":
                principal = self._session_principal()
                cur_sid = principal.session_id if principal is not None else ""
                cleaned = self.svc.auth.cleanup_duplicate_sessions(keep_session_id=cur_sid)
                self._respond_json(200, {"ok": True, "revoked": cleaned})
                return
            if path == "/api/admin/devices/prune":
                principal = self._session_principal()
                own_id = (principal.primary_key_id if principal.primary_key_id > 0 else -1) if principal is not None else None
                removed = self.svc.prune_stale_devices(owner_key_id=own_id)
                self._respond_json(200, {"ok": True, "removed": removed})
                return
            if path == "/api/admin/invites":
                try:
                    inv = self.svc.auth.create_invite(
                        purpose=str(body.get("purpose") or "invite_member").strip(),
                        role=str(body.get("role") or "member").strip(),
                        ttl_seconds=int(body.get("ttl_seconds") or 900),
                        note=str(body.get("note") or ""),
                        created_by_user_id=actor_uid,
                    )
                    self._respond_json(200, inv)
                except (ValueError, TypeError) as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/admin/keys":
                principal = self._session_principal()
                target_uid = int(body.get("user_id") or 0)
                if principal is not None:
                    if target_uid > 0 and target_uid != principal.user_id:
                        self._respond_json(403, {"error": "forbidden", "message": "不能为其他用户创建推送密钥"})
                        return
                    target_uid = principal.user_id
                rec = self.svc.create_push_key(
                    str(body.get("name") or "新密钥"),
                    str(body.get("channel_scope") or ""),
                    expires_at=self._parse_key_expires_at(body),
                )
                if target_uid > 0:
                    self.svc.auth.assign_push_key_to_user(int(rec["id"]), target_uid)
                    self.svc._invalidate_keys_cache()
                    rec["user_id"] = target_uid
                out = self._public_push_key(rec)
                out["device_secret"] = self._generate_device_secret(int(rec["id"]))
                self._respond_json(200, out)
                return
            self._respond_json(404, {"error": "not_found"})
            return

        if path == "/api/app/auth/password/login":
            limiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "登录尝试过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            try:
                bundle = self.svc.auth.login_with_password(
                    username=str(body.get("username") or ""),
                    password=str(body.get("password") or ""),
                    device_name=str(body.get("device_name") or ""),
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    ip=ip,
                    user_agent=self.headers.get("User-Agent", ""),
                )
                self._sync_app_session_device_from_bundle(
                    bundle,
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    device_name=str(body.get("device_name") or ""),
                )
                extra_hdrs = (
                    self._passkey_session_cookie_header(bundle["access_token"])
                    if bool(body.get("set_cookie"))
                    else None
                )
                self._respond_json(200, bundle, extra_headers=extra_hdrs)
            except PermissionError as exc:
                self._respond_json(403, {"error": "password_login_disabled", "message": str(exc)})
            except ValueError as exc:
                limiter.record(ip)
                self._respond_json(401, {"error": "invalid_credentials", "message": str(exc)})
            return

        if path == "/api/app/auth/passkey/bind-ticket":
            principal = self._require_user_principal()
            if principal is None:
                return
            self._respond_json(200, self.svc.auth.create_bind_ticket(principal.user_id, ttl_seconds=300))
            return

        if path == "/api/app/auth/passkey/register/options":
            limiter: _RateLimiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "操作过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            raw_invite = str(body.get("invite_code") or "").strip()
            raw_ticket = str(body.get("bind_ticket") or "").strip()
            raw_username = str(body.get("username") or "").strip()
            raw_flow = str(body.get("flow") or "").strip().lower()
            # 仅在明确追加通行密钥（无 bind_ticket 且未提供新用户名/邀请码，或显式 flow=add）时
            # 读取当前会话，避免浏览器残留的 poster_session Cookie 把新账号注册/恢复劫持为给旧账号追加密钥。
            current_user = None
            if not raw_ticket and raw_flow != "signup" and (
                raw_flow in ("add", "add_passkey") or (not raw_invite and not raw_username)
            ):
                principal = self._session_principal()
                current_user = self.svc.auth.get_user(principal.user_id) if principal else None
            try:
                opts = self.svc.auth.begin_passkey_registration(
                    rp_id=self._effective_rp_id(),
                    rp_name=str(getattr(self.server, "passkey_rp_name", "Poster")),
                    invite_code=raw_invite,
                    bind_ticket=raw_ticket,
                    current_user=current_user,
                    username=raw_username,
                    display_name=str(body.get("display_name") or ""),
                    authenticator_attachment=str(body.get("authenticator_attachment") or ""),
                )
                self._respond_json(200, opts)
            except (ValueError, WebAuthnError) as exc:
                limiter.record(ip)
                self._respond_json(400, {"error": "passkey_register_error", "message": str(exc)})
            return

        if path == "/api/app/auth/passkey/register/verify":
            limiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "操作过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            try:
                bundle = self.svc.auth.finish_passkey_registration(
                    challenge_id=str(body.get("challenge_id") or ""),
                    credential=body.get("credential") or {},
                    expected_origins=self._expected_origins(),
                    expected_rp_id=self._effective_rp_id(),
                    name=str(body.get("name") or ""),
                    device_name=str(body.get("device_name") or ""),
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    ip=ip,
                    user_agent=self.headers.get("User-Agent", ""),
                )
                self._sync_app_session_device_from_bundle(
                    bundle,
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    device_name=str(body.get("device_name") or ""),
                )
                app_cc = str(body.get("app_code_challenge") or "").strip()
                if app_cc:
                    app_redir = str(body.get("app_redirect_uri") or APP_PASSKEY_REDIRECT_URI).strip()
                    bundle["app_auth_code"] = self.svc.auth.issue_app_auth_code(
                        bundle,
                        pkce_challenge=app_cc,
                        redirect_uri=app_redir,
                    )
                self._respond_json(
                    200,
                    bundle,
                    extra_headers=self._passkey_session_cookie_header(bundle["access_token"]),
                )
            except (ValueError, WebAuthnError) as exc:
                limiter.record(ip)
                self._respond_json(400, {"error": "passkey_verify_failed", "message": str(exc)})
            return

        if path == "/api/app/auth/passkey/login/options":
            opt_limiter: _RateLimiter = self.server.passkey_options_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if opt_limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请 1 分钟后再试"})
                return
            opt_limiter.record(ip)
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            opts = self.svc.auth.begin_passkey_login(
                rp_id=self._effective_rp_id(),
                username=str(body.get("username") or ""),
            )
            self._respond_json(200, opts)
            return

        if path == "/api/app/auth/passkey/login/verify":
            limiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "登录尝试过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            try:
                bundle = self.svc.auth.finish_passkey_login(
                    challenge_id=str(body.get("challenge_id") or ""),
                    credential=body.get("credential") or {},
                    expected_origins=self._expected_origins(),
                    expected_rp_id=self._effective_rp_id(),
                    device_name=str(body.get("device_name") or ""),
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    ip=ip,
                    user_agent=self.headers.get("User-Agent", ""),
                )
                self._sync_app_session_device_from_bundle(
                    bundle,
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    device_name=str(body.get("device_name") or ""),
                )
                app_cc = str(body.get("app_code_challenge") or "").strip()
                if app_cc:
                    app_redir = str(body.get("app_redirect_uri") or APP_PASSKEY_REDIRECT_URI).strip()
                    bundle["app_auth_code"] = self.svc.auth.issue_app_auth_code(
                        bundle,
                        pkce_challenge=app_cc,
                        redirect_uri=app_redir,
                    )
                self._respond_json(
                    200,
                    bundle,
                    extra_headers=self._passkey_session_cookie_header(bundle["access_token"]),
                )
            except (ValueError, WebAuthnError) as exc:
                limiter.record(ip)
                self._respond_json(401, {"error": "passkey_login_failed", "message": str(exc)})
            return

        if path == "/api/app/auth/exchange":
            ex_limiter: _RateLimiter = self.server.token_exchange_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if ex_limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            try:
                bundle = self.svc.auth.exchange_app_auth_code(
                    str(body.get("code") or ""),
                    code_verifier=str(body.get("code_verifier") or ""),
                    redirect_uri=str(body.get("redirect_uri") or APP_PASSKEY_REDIRECT_URI),
                )
                self._respond_json(
                    200,
                    bundle,
                    extra_headers=self._passkey_session_cookie_header(bundle["access_token"]),
                )
            except ValueError as exc:
                ex_limiter.record(ip)
                self._respond_json(400, {"error": "exchange_failed", "message": str(exc)})
            return

        if path == "/api/app/auth/apple/verify":
            limiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "登录尝试过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            bind_mode = bool(body.get("bind"))
            bind_uid: int | None = None
            if bind_mode:
                principal = self._require_user_principal()
                if principal is None:
                    return
                bind_uid = principal.user_id
            try:
                result = self.svc.auth.authenticate_apple_id(
                    identity_token=str(body.get("identity_token") or ""),
                    raw_nonce=str(body.get("raw_nonce") or ""),
                    username=str(body.get("username") or ""),
                    display_name=str(body.get("display_name") or ""),
                    invite_code=str(body.get("invite_code") or ""),
                    bind_user_id=bind_uid,
                    require_username=bool(body.get("require_username")),
                    device_name=str(body.get("device_name") or ""),
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    ip=ip,
                    user_agent=self.headers.get("User-Agent", ""),
                )
                if bind_mode or bool(result.get("needs_username")):
                    self._respond_json(200, result)
                else:
                    self._sync_app_session_device_from_bundle(
                        result,
                        device_id=str(body.get("device_id") or self._origin_device_id()),
                        device_name=str(body.get("device_name") or ""),
                    )
                    self._respond_json(
                        200,
                        result,
                        extra_headers=self._passkey_session_cookie_header(result["access_token"]),
                    )
            except (ValueError, AppleAuthError) as exc:
                limiter.record(ip)
                self._respond_json(400 if bind_mode else 401, {"error": "apple_auth_failed", "message": str(exc)})
            return

        if path == "/api/app/auth/apple/complete":
            limiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "操作过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            try:
                bundle = self.svc.auth.complete_apple_signup(
                    signup_token=str(body.get("signup_token") or ""),
                    username=str(body.get("username") or ""),
                    display_name=str(body.get("display_name") or ""),
                    device_name=str(body.get("device_name") or ""),
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    ip=ip,
                    user_agent=self.headers.get("User-Agent", ""),
                )
                self._sync_app_session_device_from_bundle(
                    bundle,
                    device_id=str(body.get("device_id") or self._origin_device_id()),
                    device_name=str(body.get("device_name") or ""),
                )
                self._respond_json(
                    200,
                    bundle,
                    extra_headers=self._passkey_session_cookie_header(bundle["access_token"]),
                )
            except ValueError as exc:
                limiter.record(ip)
                self._respond_json(400, {"error": "apple_signup_failed", "message": str(exc)})
            return

        if path == "/api/app/auth/invites":
            principal = self._session_principal()
            if not ((principal and principal.is_admin) or self._admin_identity()):
                self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限"})
                return
            try:
                body = self._read_json_body()
                purpose = str(body.get("purpose") or "invite_member").strip()
                role = str(body.get("role") or "member").strip()
                target_uid = int(body.get("target_user_id") or 0) or None
                ttl = int(body.get("ttl_seconds") or 900)
                note = str(body.get("note") or "")
                inv = self.svc.auth.create_invite(
                    purpose=purpose,
                    role=role,
                    target_user_id=target_uid,
                    ttl_seconds=ttl,
                    note=note,
                    created_by_user_id=principal.user_id if principal else None,
                )
                self._respond_json(200, inv)
            except (ValueError, TypeError) as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path == "/api/app/auth/login":
            if self._is_passkey_only_mode():
                self._respond_json(403, {"error": "passkey_only_mode", "message": "当前服务已开启纯通行密钥登录，已禁用密码入口"})
                return
            expected = getattr(self.server, "admin_password", "")
            if not expected:
                self._respond_json(200, {"ok": True, "token": "", "expires_at": 0})
                return
            limiter: _RateLimiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "登录尝试过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            if hmac.compare_digest(str(body.get("password") or ""), expected):
                limiter.clear(ip)
                mobile_token, mobile_exp = self._issue_session(86400 * 90)
                cookie_token, _ = self._issue_session(86400 * 30)
                secure_flag = "; Secure" if self._is_https_request() else ""
                cookie = (
                    f"poster_session={cookie_token}; "
                    f"Path=/; HttpOnly; SameSite=Strict{secure_flag}; Max-Age={86400 * 30}"
                )
                self._respond_json(
                    200,
                    {"ok": True, "token": mobile_token, "expires_at": mobile_exp},
                    extra_headers={"Set-Cookie": cookie},
                )
            else:
                limiter.record(ip)
                self._respond_json(401, {"error": "invalid_password", "message": "密码错误"})
            return

        if path == "/api/app/auth/refresh":
            rf_limiter: _RateLimiter = self.server.token_exchange_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if rf_limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请 1 分钟后再试"})
                return
            try:
                body = self._read_json_body()
            except ValueError:
                body = {}
            rt = str(body.get("refresh_token") or "").strip()
            if rt:
                refreshed = self.svc.auth.refresh_session(
                    rt, ip=ip, user_agent=self.headers.get("User-Agent", "")
                )
                if not refreshed:
                    rf_limiter.record(ip)
                    self._respond_json(401, {"error": "invalid_refresh_token", "message": "会话已失效，请重新使用通行密钥登录"})
                    return
                self._respond_json(200, refreshed)
                return
            if not self._is_app_authed():
                rf_limiter.record(ip)
                self._respond_json(401, {"error": "unauthorized", "message": "请先登录"})
                return
            expected = getattr(self.server, "admin_password", "")
            if not expected:
                self._respond_json(200, {"ok": True, "token": "", "expires_at": 0})
                return
            mobile_token, mobile_exp = self._issue_session(86400 * 90)
            self._respond_json(200, {"ok": True, "token": mobile_token, "expires_at": mobile_exp})
            return

        if path == "/api/app/auth/logout":
            principal = self._session_principal()
            if principal is not None:
                self.svc.auth.revoke_session(principal.user_id, principal.session_id)
            # 撤销当前 Bearer 与 Cookie 的 jti，旧令牌立即失效，无需轮换全局密钥。
            auth = self.headers.get("Authorization", "").strip()
            tokens: list[str] = []
            if auth.lower().startswith("bearer "):
                tokens.append(auth[7:].strip())
            cookie_hdr = self.headers.get("Cookie", "")
            if cookie_hdr:
                c = SimpleCookie()
                try:
                    c.load(cookie_hdr)
                    if "poster_session" in c:
                        tokens.append(c["poster_session"].value)
                except Exception as exc:
                    logger.debug("Malformed cookie ignored: %s", exc)
            for token in tokens:
                # 撤销 jti 前必须先完整校验签名 / 过期 / epoch / 撤销状态，
                # 伪造签名的令牌不得触发任何 jti 撤销。
                if not _verify_session(token, self._session_secret(), **self._session_verify_kwargs()):
                    continue
                claims = _session_claims(token)
                if claims and claims.get("jti"):
                    self.svc.revoke_session_jti(str(claims["jti"]))
            secure_flag = "; Secure" if self._is_https_request() else ""
            self._respond_json(
                200,
                {"ok": True},
                extra_headers={"Set-Cookie": f"poster_session=; Path=/; HttpOnly; SameSite=Strict{secure_flag}; Max-Age=0"},
            )
            return

        if path == "/api/app/auth/revoke-all":
            principal = self._session_principal()
            if principal is not None:
                self.svc.auth.revoke_all_user_sessions(principal.user_id)
                secure_flag = "; Secure" if self._is_https_request() else ""
                self._respond_json(
                    200,
                    {"ok": True},
                    extra_headers={"Set-Cookie": f"poster_session=; Path=/; HttpOnly; SameSite=Strict{secure_flag}; Max-Age=0"},
                )
                return
            # 全局注销：自增 session_epoch，令所有已签发令牌立即失效并清 Cookie。
            if not self._admin_identity():
                self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限"})
                return
            self.svc.bump_session_epoch()
            secure_flag = "; Secure" if self._is_https_request() else ""
            self._respond_json(
                200,
                {"ok": True},
                extra_headers={"Set-Cookie": f"poster_session=; Path=/; HttpOnly; SameSite=Strict{secure_flag}; Max-Age=0"},
            )
            return

        if path.startswith("/api/app/"):
            scope = self._mailbox_scope()
            if scope is None:
                return
            owner, is_admin = scope
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return

            if path == "/api/app/push-test":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                limiter: _RateLimiter = self.server.test_push_limiter  # type: ignore[attr-defined]
                rate_key = f"push-test:{owner or 0}:{self._client_ip()}"
                if limiter.is_limited(rate_key):
                    self._respond_json(429, {"error": "rate_limited", "message": "测试推送过于频繁，请 30 秒后再试"})
                    return
                limiter.record(rate_key)
                try:
                    res = self.svc.push(body, source="webui", owner_key_id=owner)
                    self._respond_json(200, res)
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/history":
                principal = self._require_user_principal()
                if principal is None:
                    return
                try:
                    rec = self.svc.auth.record_view_history(
                        principal.user_id, body, origin_device_id=self._origin_device_id()
                    )
                    self._respond_json(200, {"ok": True, "item": rec})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/messages/read-all":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                self._respond_json(
                    200,
                    self.svc.mark_all_read(
                        str(body.get("channel") or ""),
                        owner_key_id=owner,
                        origin_device_id=self._origin_device_id(),
                    ),
                )
                return
            m_act = re.fullmatch(r"/api/app/messages/([0-9]+)/(read|unread|star|pin|read-later|read_later)", path)
            if m_act:
                if not self._require_mailbox_write(owner, is_admin):
                    return
                desired_val = body.get("read_later") if isinstance(body, dict) and isinstance(body.get("read_later"), bool) else None
                res = self.svc.mutate_message(
                    int(m_act.group(1)),
                    m_act.group(2),
                    owner_key_id=owner,
                    origin_device_id=self._origin_device_id(),
                    desired_value=desired_val,
                )
                if not res:
                    self._respond_json(404, {"error": "not_found"})
                    return
                self._respond_json(200, res)
                return
            if path == "/api/app/channels":
                target_cid = str(body.get("id") or "").strip()
                if not self._require_global_write(owner, is_admin, channel_id=target_cid):
                    return
                try:
                    self._respond_json(200, self.svc.upsert_channel(body, owner_key_id=owner))
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/channels/batch-delete":
                raw_ids = body.get("ids") if isinstance(body.get("ids"), list) else body.get("channel_ids")
                if not isinstance(raw_ids, list) or not raw_ids:
                    self._respond_json(400, {"error": "validation_error", "message": "请提供待删除频道 ID 列表"})
                    return
                clean_ids = [str(x or "").strip() for x in raw_ids if str(x or "").strip()]
                if not clean_ids:
                    self._respond_json(400, {"error": "validation_error", "message": "请提供待删除频道 ID 列表"})
                    return
                for target_cid in clean_ids:
                    if target_cid == "default":
                        continue
                    if not self._require_global_write(owner, is_admin, channel_id=target_cid):
                        return
                try:
                    res = self.svc.delete_channels_batch(clean_ids, owner_key_id=owner)
                    self._respond_json(200, res)
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            m_ch_clear = re.fullmatch(r"/api/app/channels/([^/]+)/clear", path)
            if m_ch_clear:
                if not self._require_mailbox_write(owner, is_admin):
                    return
                cid = unquote(m_ch_clear.group(1))
                try:
                    res = self.svc.clear_channel_messages(
                        cid,
                        owner_key_id=owner,
                        scope=body.get("scope"),
                        include_live_cards=bool(body.get("include_live_cards", False)),
                    )
                except ValueError as exc:
                    status_code = 404 if "不存在" in str(exc) else 400
                    self._respond_json(status_code, {"error": "validation_error", "message": str(exc)})
                    return
                self._respond_json(200, res)
                return
            if path == "/api/app/devices":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                if not self._require_device_binding_proof(owner, is_admin, body):
                    return
                # 客户端提交的 device_id 仅作展示字段，绝不当作设备所有权证明；
                # 设备归属完全由本次请求的信箱 (owner) 决定。device_secret 是注册
                # 接口的凭证，不应透传到设备表。
                dev_body = {k: v for k, v in body.items() if k != "device_secret"}
                try:
                    self._respond_json(200, self.svc.register_device(dev_body, owner_key_id=owner))
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/devices/unsubscribe":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                ep = str(body.get("endpoint") or "").strip()
                did = str(body.get("device_id") or "").strip()
                if ep:
                    deleted = self.svc.unregister_device_by_endpoint(ep, owner_key_id=owner)
                elif did:
                    deleted = self.svc.unregister_app_session_device(did, owner_key_id=owner)
                else:
                    deleted = False
                self._respond_json(200, {"ok": True, "deleted": deleted})
                return
            if path == "/api/app/devices/apns/unsubscribe":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                deleted = self.svc.unregister_apns_device(
                    str(body.get("apns_token") or ""), owner_key_id=owner
                )
                self._respond_json(200, {"ok": True, "deleted": deleted})
                return
            if path == "/api/app/devices/live-activity":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                if not self._require_device_binding_proof(owner, is_admin, body):
                    return
                try:
                    la_body = {k: v for k, v in body.items() if k != "device_secret"}
                    self._respond_json(200, self.svc.register_live_activity(la_body, owner_key_id=owner))
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/devices/live-activity/start-token":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                if not self._require_device_binding_proof(owner, is_admin, body):
                    return
                try:
                    la_body = {k: v for k, v in body.items() if k != "device_secret"}
                    la_body["token_kind"] = "start"
                    self._respond_json(200, self.svc.register_live_activity(la_body, owner_key_id=owner))
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/devices/live-activity/unregister":
                if not self._require_mailbox_write(owner, is_admin):
                    return
                deleted = self.svc.unregister_live_activity(
                    str(body.get("apns_token") or ""),
                    str(body.get("card_key") or ""),
                    owner_key_id=owner,
                )
                self._respond_json(200, {"ok": True, "deleted": deleted})
                return
            m_dev_test = re.fullmatch(r"/api/app/devices/([^/]+)/test", path)
            if m_dev_test:
                if self._session_principal() is None and not self._require_admin(is_admin):
                    return
                limiter: _RateLimiter = self.server.test_push_limiter  # type: ignore[attr-defined]
                rate_key = f"dev-test:{owner or 0}:{self._client_ip()}"
                if limiter.is_limited(rate_key):
                    self._respond_json(429, {"error": "rate_limited", "message": "测试推送过于频繁，请 30 秒后再试"})
                    return
                limiter.record(rate_key)
                self._respond_json(
                    200, self.svc.send_device_test(unquote(m_dev_test.group(1)), owner_key_id=owner)
                )
                return
            if path == "/api/app/keys":
                # 设备信箱持有者可自助创建「全新独立信箱」的接入密钥：新 key 不继承调用方
                # 的任何信箱可见性，也不会回写到当前信箱的 keys 列表，因此不扩大读权限。
                # 匿名 / 公开模式仍禁止（沿用 _require_admin 的 403 语义）。
                if not (is_admin or getattr(self, "_device_key_present", False)):
                    self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限或有效的设备密钥"})
                    return
                if not is_admin:
                    limiter: _RateLimiter = self.server.login_limiter  # type: ignore[attr-defined]
                    ip = self._client_ip()
                    if limiter.is_limited(ip):
                        self._respond_json(429, {"error": "rate_limited", "message": "创建密钥过于频繁，请稍后重试"})
                        return
                    limiter.record(ip)
                with self.svc.db.tx(write=False) as conn:
                    key_count = int(conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0])
                if key_count >= 5000:
                    self._respond_json(429, {"error": "rate_limited", "message": "推送密钥数量已达上限"})
                    return
                rec = self.svc.create_push_key(
                    str(body.get("name") or "新密钥"),
                    str(body.get("channel_scope") or ""),
                    expires_at=self._parse_key_expires_at(body),
                )
                principal = self._session_principal()
                if principal is not None:
                    self.svc.auth.assign_push_key_to_user(int(rec["id"]), principal.user_id)
                    self.svc._invalidate_keys_cache()
                    rec["user_id"] = principal.user_id
                out = self._public_push_key(rec)
                # 新建密钥同时下发一次设备注册证明；hash 绝不外发。
                out["device_secret"] = self._generate_device_secret(int(rec["id"]))
                self._respond_json(200, out)
                return
            if path == "/api/app/actions/webhook":
                self._handle_webhook_action(owner, is_admin, body)
                return

        self._respond_json(404, {"error": "not_found"})

    def do_PUT(self) -> None:
        self._safe_dispatch(self._do_put_impl)

    def _do_put_impl(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        m_card = re.fullmatch(r"/api/v1/cards/([^/]+)", path)
        if m_card:
            key_rec, limited = self._verify_push_key_with_limit(self._extract_push_key())
            if limited:
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                return
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            if self._check_valid_push_rate_limit(key_rec):
                return
            try:
                payload = self._query_dict(parsed.query)
                payload.update(self._read_json_body())
                payload["card_key"] = unquote(m_card.group(1))
                payload["mode"] = "upsert"
                payload["kind"] = "live_card"
                scope = key_rec.get("channel_scope") or ""
                self._respond_json(
                    200,
                    self.svc.push(
                        payload,
                        channel_scope=scope,
                        owner_key_id=self.svc.resolve_mailbox_owner_id(key_rec),
                        sent_key_id=int(key_rec["id"]),
                    ),
                )
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path == "/api/app/auth/password":
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                body = self._read_json_body()
                cur_pwd = str(body["current_password"]) if "current_password" in body else None
                self.svc.auth.set_user_password(
                    principal.user_id,
                    str(body.get("password") or ""),
                    current_password=cur_pwd,
                    except_session_id=principal.session_id,
                )
                self._respond_json(200, {"ok": True, "has_password": True})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path.startswith("/api/app/"):
            scope = self._mailbox_scope()
            if scope is None:
                return
            owner, is_admin = scope
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            m_dev = re.fullmatch(r"/api/app/devices/([^/]+)", path)
            if m_dev:
                if not self._require_mailbox_write(owner, is_admin):
                    return
                try:
                    self._respond_json(
                        200, self.svc.update_device(unquote(m_dev.group(1)), body, owner_key_id=owner)
                    )
                except KeyError as exc:
                    self._respond_json(404, {"error": "not_found", "message": str(exc)})
                return
            if path == "/api/app/settings":
                if not self._require_admin(is_admin):
                    return
                try:
                    if "vapid_subject" in body:
                        self.svc.set_setting(
                            "vapid_subject",
                            str(body["vapid_subject"] or "mailto:noreply@poster.app").strip(),
                        )
                    self._respond_json(200, {"ok": True})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return

        self._respond_json(404, {"error": "not_found"})

    def do_PATCH(self) -> None:
        self._safe_dispatch(self._do_patch_impl)

    def _do_patch_impl(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        m_card = re.fullmatch(r"/api/v1/cards/([^/]+)", path)
        if m_card:
            key_rec, limited = self._verify_push_key_with_limit(self._extract_push_key())
            if limited:
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                return
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            if self._check_valid_push_rate_limit(key_rec):
                return
            try:
                patch = self._query_dict(parsed.query)
                patch.update(self._read_json_body())
                scope = key_rec.get("channel_scope") or ""
                self._respond_json(
                    200,
                    self.svc.patch_card(
                        unquote(m_card.group(1)), patch,
                        channel_scope=scope,
                        owner_key_id=self.svc.resolve_mailbox_owner_id(key_rec),
                        sent_key_id=int(key_rec["id"]),
                    ),
                )
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path.startswith("/api/admin/"):
            ok_adm, actor_uid = self._require_admin_actor()
            if not ok_adm:
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            if path == "/api/admin/settings":
                if "allow_public_registration" in body:
                    val_reg = self.svc.auth.set_allow_public_registration(bool(body["allow_public_registration"]))
                else:
                    val_reg = self.svc.auth.allow_public_registration()
                if "allow_password_login" in body:
                    val_pwd = self.svc.auth.set_allow_password_login(bool(body["allow_password_login"]))
                else:
                    val_pwd = self.svc.auth.allow_password_login()
                self._respond_json(
                    200,
                    {
                        "ok": True,
                        "allow_public_registration": val_reg,
                        "allow_password_login": val_pwd,
                    },
                )
                return
            m_u = re.fullmatch(r"/api/admin/users/([0-9]+)", path)
            if m_u:
                try:
                    updated = self.svc.auth.update_user(
                        int(m_u.group(1)),
                        role=body.get("role") if "role" in body else None,
                        status=body.get("status") if "status" in body else None,
                        display_name=body.get("display_name") if "display_name" in body else None,
                        actor_user_id=actor_uid,
                    )
                    if updated is None:
                        self._respond_json(404, {"error": "not_found", "message": "用户不存在"})
                        return
                    self._respond_json(200, {"ok": True, "user": updated})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            m_dev = re.fullmatch(r"/api/admin/devices/([^/]+)", path)
            if m_dev:
                principal = self._session_principal()
                own_id = (principal.primary_key_id if principal.primary_key_id > 0 else -1) if principal is not None else None
                try:
                    self._respond_json(200, self.svc.update_device(unquote(m_dev.group(1)), body, owner_key_id=own_id))
                except KeyError as exc:
                    self._respond_json(404, {"error": "not_found", "message": str(exc)})
                return
            self._respond_json(404, {"error": "not_found"})
            return

        if path == "/api/app/preferences":
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                body = self._read_json_body()
                updates = body.get("preferences") if isinstance(body.get("preferences"), dict) else body
                res = self.svc.auth.patch_preferences(
                    principal.user_id, updates, origin_device_id=self._origin_device_id()
                )
                self._respond_json(200, res)
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        m_pk = re.fullmatch(r"/api/app/auth/passkeys/([^/]+)", path)
        if m_pk:
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                body = self._read_json_body()
                ok = self.svc.auth.rename_passkey(
                    principal.user_id, unquote(m_pk.group(1)), str(body.get("name") or "")
                )
                self._respond_json(200 if ok else 404, {"ok": ok})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        self._respond_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:
        self._safe_dispatch(self._do_delete_impl)

    def _do_delete_impl(self) -> None:
        path = urlsplit(self.path).path

        m_v1 = re.fullmatch(r"/api/v1/(?:cards|messages)/([^/]+)", path)
        if m_v1:
            key_rec, limited = self._verify_push_key_with_limit(self._extract_push_key())
            if limited:
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                return
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            scope = key_rec.get("channel_scope") or ""
            try:
                deleted = self.svc.delete_by_key_or_id(
                    unquote(m_v1.group(1)),
                    channel_scope=scope,
                    owner_key_id=self.svc.resolve_mailbox_owner_id(key_rec),
                )
                self._respond_json(200 if deleted else 404, {"ok": deleted, "deleted": deleted})
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            return

        if path.startswith("/api/admin/"):
            ok_adm, actor_uid = self._require_admin_actor()
            if not ok_adm:
                return
            m_u = re.fullmatch(r"/api/admin/users/([0-9]+)", path)
            if m_u:
                try:
                    deleted = self.svc.auth.delete_user(int(m_u.group(1)), actor_user_id=actor_uid)
                    self._respond_json(200 if deleted else 404, {"ok": deleted})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            m_sess = re.fullmatch(r"/api/admin/sessions/([^/]+)", path)
            if m_sess:
                ok = self.svc.auth.admin_revoke_session(unquote(m_sess.group(1)))
                self._respond_json(200 if ok else 404, {"ok": ok})
                return
            m_dev = re.fullmatch(r"/api/admin/devices/([^/]+)", path)
            if m_dev:
                principal = self._session_principal()
                own_id = (principal.primary_key_id if principal.primary_key_id > 0 else -1) if principal is not None else None
                deleted = self.svc.delete_device(unquote(m_dev.group(1)), owner_key_id=own_id)
                self._respond_json(200 if deleted else 404, {"ok": deleted})
                return
            m_inv = re.fullmatch(r"/api/admin/invites/([^/]+)", path)
            if m_inv:
                ok = self.svc.auth.revoke_invite(unquote(m_inv.group(1)))
                self._respond_json(200 if ok else 404, {"ok": ok})
                return
            m_key = re.fullmatch(r"/api/admin/keys/([0-9]+)", path)
            if m_key:
                principal = self._session_principal()
                try:
                    if principal is not None:
                        deleted = self.svc.delete_push_key(int(m_key.group(1)), user_id=principal.user_id)
                    else:
                        deleted = self.svc.delete_push_key(int(m_key.group(1)))
                    self._respond_json(200 if deleted else 404, {"ok": deleted})
                except PermissionError as exc:
                    self._respond_json(403, {"error": "forbidden", "message": str(exc)})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            self._respond_json(404, {"error": "not_found"})
            return

        if path in ("/api/app/account", "/api/app/auth/account"):
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                deleted = self.svc.auth.delete_self_account(principal.user_id)
                self._respond_json(200 if deleted else 404, {"ok": deleted})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path == "/api/app/auth/password":
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                self.svc.auth.clear_user_password(
                    principal.user_id,
                    except_session_id=principal.session_id,
                )
                self._respond_json(200, {"ok": True, "has_password": False})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        m_pk_del = re.fullmatch(r"/api/app/auth/passkeys/([^/]+)", path)
        if m_pk_del:
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                deleted = self.svc.auth.delete_passkey(
                    principal.user_id,
                    unquote(m_pk_del.group(1)),
                    except_session_id=principal.session_id,
                )
                self._respond_json(200 if deleted else 404, {"ok": deleted})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        m_apple_del = re.fullmatch(r"/api/app/auth/apple/(\d+)", path)
        if m_apple_del:
            principal = self._require_user_principal()
            if principal is None:
                return
            try:
                deleted = self.svc.auth.delete_apple_identity(
                    principal.user_id,
                    int(m_apple_del.group(1)),
                    except_session_id=principal.session_id,
                )
                self._respond_json(200 if deleted else 404, {"ok": deleted})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        m_sess_del = re.fullmatch(r"/api/app/auth/sessions/([^/]+)", path)
        if m_sess_del:
            principal = self._require_user_principal()
            if principal is None:
                return
            revoked = self.svc.auth.revoke_session(principal.user_id, unquote(m_sess_del.group(1)))
            self._respond_json(200 if revoked else 404, {"ok": revoked})
            return

        m_app_inv = re.fullmatch(r"/api/app/auth/invites/([^/]+)", path)
        if m_app_inv:
            principal = self._session_principal()
            if not ((principal and principal.is_admin) or self._admin_identity()):
                self._respond_json(403, {"error": "forbidden", "message": "该操作需要管理员权限"})
                return
            ok = self.svc.auth.revoke_invite(unquote(m_app_inv.group(1)))
            self._respond_json(200 if ok else 404, {"ok": ok})
            return

        if path == "/api/app/history":
            principal = self._require_user_principal()
            if principal is None:
                return
            cleared = self.svc.auth.clear_view_history(
                principal.user_id, origin_device_id=self._origin_device_id()
            )
            self._respond_json(200, {"ok": True, "cleared": cleared})
            return

        m_hist_del = re.fullmatch(r"/api/app/history/(.+)", path)
        if m_hist_del:
            principal = self._require_user_principal()
            if principal is None:
                return
            deleted = self.svc.auth.remove_view_history(
                principal.user_id, unquote(m_hist_del.group(1)), origin_device_id=self._origin_device_id()
            )
            self._respond_json(200 if deleted else 404, {"ok": deleted})
            return

        if path.startswith("/api/app/"):
            scope = self._mailbox_scope()
            if scope is None:
                return
            owner, is_admin = scope
            m_msg = re.fullmatch(r"/api/app/messages/([^/]+)", path)
            if m_msg:
                if not self._require_mailbox_write(owner, is_admin):
                    return
                deleted = self.svc.delete_by_key_or_id(unquote(m_msg.group(1)), owner_key_id=owner)
                self._respond_json(200 if deleted else 404, {"ok": deleted})
                return
            m_ch = re.fullmatch(r"/api/app/channels/([^/]+)", path)
            if m_ch:
                target_cid = unquote(m_ch.group(1))
                if target_cid == "default":
                    self._respond_json(400, {"error": "validation_error", "message": "不能删除默认综合频道"})
                    return
                if not self._require_global_write(owner, is_admin, channel_id=target_cid):
                    return
                try:
                    res = self.svc._delete_channels_core([target_cid], owner_key_id=owner)
                    if res["ok"]:
                        self._respond_json(
                            200,
                            {
                                "ok": True,
                                "deleted": target_cid,
                                "deleted_channels": res["deleted_channels"],
                                "purged_messages": res["purged_messages"],
                                "unread": res["unread"],
                                "channels": res["channels"],
                            },
                        )
                    else:
                        self._respond_json(404, {"ok": False})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            m_dev = re.fullmatch(r"/api/app/devices/([^/]+)", path)
            if m_dev:
                if not self._require_mailbox_write(owner, is_admin):
                    return
                deleted = self.svc.delete_device(unquote(m_dev.group(1)), owner_key_id=owner)
                self._respond_json(200 if deleted else 404, {"ok": deleted})
                return
            m_key = re.fullmatch(r"/api/app/keys/([0-9]+)", path)
            if m_key:
                principal = self._session_principal()
                if principal is not None:
                    try:
                        deleted = self.svc.delete_push_key(int(m_key.group(1)), user_id=principal.user_id)
                        self._respond_json(200 if deleted else 404, {"ok": deleted})
                    except PermissionError as exc:
                        self._respond_json(403, {"error": "forbidden", "message": str(exc)})
                    except ValueError as exc:
                        self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                    return
                if not self._require_admin(is_admin):
                    return
                try:
                    deleted = self.svc.delete_push_key(int(m_key.group(1)))
                    self._respond_json(200 if deleted else 404, {"ok": deleted})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return

        self._respond_json(404, {"error": "not_found"})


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

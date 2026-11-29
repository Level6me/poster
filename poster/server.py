"""HTTP / SSE / Static PWA server for Poster (with Gzip, ETag 304, cached index, rate-limiting & Bark compat)."""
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
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from .db import PosterDB
from .service import PosterService

logger = logging.getLogger("poster.server")
WEB_ROOT = Path(__file__).parent / "web"

_FALLBACK_SESSION_SECRET = secrets.token_bytes(32)
_INDEX_DEPS = (
    "assets/theme-init.js",
    "assets/aui.bundle.css",
    "assets/aui.bundle.js",
    "assets/poster.css",
    "assets/poster.js",
    "assets/app-icon.svg",
    "assets/apple-touch-icon.png",
    "assets/icon-192.png",
    "manifest.webmanifest",
)


class _RateLimiter:
    """Thread-safe sliding-window rate limiter with bounded key memory."""

    def __init__(self, max_attempts: int, window_seconds: float, max_keys: int = 2048):
        self._max = max_attempts
        self._window = window_seconds
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def is_limited(self, key: str) -> bool:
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
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if len(self._hits) >= self._max_keys and key not in self._hits:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    self._hits.pop(k, None)
                if len(self._hits) >= self._max_keys:
                    self._hits.clear()
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


def _asset_version(rel_path: str) -> str:
    try:
        return hashlib.sha256((WEB_ROOT / rel_path).read_bytes()).hexdigest()[:12]
    except OSError:
        return "0"


def _render_index_html() -> tuple[bytes, str]:
    html = (WEB_ROOT / "index.html").read_text(encoding="utf-8")
    inline_script = (WEB_ROOT / "assets/theme-init.js").read_text(encoding="utf-8").strip()
    script_hash = base64.b64encode(hashlib.sha256(inline_script.encode("utf-8")).digest()).decode("ascii")
    html = html.replace("{{inline:assets/theme-init.js}}", inline_script)
    for rel in _INDEX_DEPS:
        html = html.replace(f"{{{{v:{rel}}}}}", _asset_version(rel))
    return html.encode("utf-8"), f"'sha256-{script_hash}'"


def _sign_session(exp: int, secret: bytes) -> str:
    msg = f"poster:{exp}".encode("ascii")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]
    return f"{exp}.{sig}"


def _verify_session(cookie_val: str, secret: bytes) -> bool:
    if not cookie_val or "." not in cookie_val:
        return False
    exp_s, sig = cookie_val.split(".", 1)
    if not exp_s.isdigit():
        return False
    exp = int(exp_s)
    if exp < int(time.time()):
        return False
    expected = _sign_session(exp, secret).split(".", 1)[1]
    return hmac.compare_digest(sig, expected)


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
        self.login_limiter = _RateLimiter(max_attempts=10, window_seconds=60.0)
        self.push_key_limiter = _RateLimiter(max_attempts=30, window_seconds=60.0)
        self._req_sem = threading.BoundedSemaphore(max(8, max_concurrent_requests))
        self._req_local = threading.local()
        super().__init__(server_address, PosterHandler)

    def process_request_thread(self, request, client_address) -> None:
        released = [False]

        def release_once() -> None:
            if not released[0]:
                released[0] = True
                self._req_sem.release()

        self._req_local.release_sem = release_once
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._req_local.release_sem = None
            release_once()

    def process_request(self, request, client_address) -> None:
        if not self._req_sem.acquire(timeout=5.0):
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
            self._req_sem.release()
            raise


class PosterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Poster/1.1"
    timeout = 15

    _STATIC_MAP: dict[str, tuple[str, str, bool]] = {
        "/assets/aui.bundle.css": ("assets/aui.bundle.css", "text/css; charset=utf-8", True),
        "/assets/aui.bundle.js": ("assets/aui.bundle.js", "text/javascript; charset=utf-8", True),
        "/assets/poster.css": ("assets/poster.css", "text/css; charset=utf-8", True),
        "/assets/poster.js": ("assets/poster.js", "text/javascript; charset=utf-8", True),
        "/assets/theme-init.js": ("assets/theme-init.js", "text/javascript; charset=utf-8", True),
        "/assets/app-icon.svg": ("assets/app-icon.svg", "image/svg+xml", True),
        "/assets/apple-touch-icon.png": ("assets/apple-touch-icon.png", "image/png", True),
        "/apple-touch-icon.png": ("assets/apple-touch-icon.png", "image/png", True),
        "/apple-touch-icon-precomposed.png": ("assets/apple-touch-icon.png", "image/png", True),
        "/assets/icon-192.png": ("assets/icon-192.png", "image/png", True),
        "/assets/icon-512.png": ("assets/icon-512.png", "image/png", True),
        "/favicon.ico": ("assets/icon-192.png", "image/png", True),
        "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8", False),
        "/sw.js": ("sw.js", "text/javascript; charset=utf-8", False),
    }
    _CACHE: dict[str, tuple[int, int, str, bytes, bytes]] = {}
    _INDEX_CACHE: tuple[tuple[tuple[int, int], ...], str, bytes, bytes, str] | None = None
    _CACHE_LOCK = threading.Lock()

    def setup(self) -> None:
        super().setup()
        self._response_started = False

    def send_response(self, code: int, message: str | None = None) -> None:
        self._response_started = True
        super().send_response(code, message)

    def log_message(self, fmt: str, *args: Any) -> None:
        message = fmt % args
        # Bark 路径携带推送密钥；查询参数也可能包含敏感值。
        message = re.sub(r"(/(?:p|bark)/)[^/?\s]+", r"\1[已隐藏]", message, flags=re.IGNORECASE)
        message = re.sub(r"(\S+)\?[^\s\"]*", r"\1?[已隐藏]", message)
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

    def _is_https_request(self) -> bool:
        try:
            peer = ipaddress.ip_address(str(self.client_address[0]))
        except ValueError:
            return False
        trusted = getattr(self.server, "trusted_proxies", [])
        if not any(peer in network for network in trusted):
            return False
        proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
        return proto == "https"

    def _accepts_gzip(self) -> bool:
        return "gzip" in self.headers.get("Accept-Encoding", "").lower()

    def _send_connection_headers(self) -> None:
        conn_hdr = self.headers.get("Connection", "").strip().lower()
        if self.request_version >= "HTTP/1.1" and "close" not in conn_hdr:
            self.close_connection = False
            self.send_header("Connection", "keep-alive")
            self.send_header("Keep-Alive", "timeout=15, max=100")
        else:
            self.close_connection = True
            self.send_header("Connection", "close")

    def _safe_dispatch(self, fn: Callable[[], None]) -> None:
        self._response_started = False
        try:
            fn()
        except Exception:
            logger.exception("Unhandled error while processing %s %s", self.command, self.path)
            if not self._response_started:
                try:
                    self._respond_json(500, {"error": "internal_error", "message": "服务器内部错误"})
                except OSError:
                    pass

    def _respond_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        use_gz = len(raw) >= 1024 and self._accepts_gzip()
        wire = gzip.compress(raw, compresslevel=5) if use_gz else raw
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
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
            return {}
        if length > max_bytes:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("请求体不完整")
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

    def _is_app_authed(self) -> bool:
        pwd = getattr(self.server, "admin_password", "")
        if not pwd:
            return True
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            bearer = auth[7:].strip()
            if hmac.compare_digest(bearer, pwd) or _verify_session(bearer, self._session_secret()):
                return True
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
                if "poster_session" in c and _verify_session(c["poster_session"].value, self._session_secret()):
                    return True
            except Exception as exc:
                logger.debug("Malformed cookie ignored: %s", exc)
        return False

    def _extract_push_key(self, path_key: str = "") -> str:
        if path_key:
            return path_key.strip()
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return self.headers.get("X-Poster-Key", "").strip()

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

    def _get_cached_static(self, rel_path: str) -> tuple[str, bytes, bytes]:
        fp = WEB_ROOT / rel_path
        st = fp.stat()
        with self._CACHE_LOCK:
            hit = self._CACHE.get(rel_path)
            if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
                return hit[2], hit[3], hit[4]
            raw = fp.read_bytes()
            etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
            gz = gzip.compress(raw, compresslevel=6)
            self._CACHE[rel_path] = (st.st_mtime_ns, st.st_size, etag, raw, gz)
            return etag, raw, gz

    def _get_cached_index(self) -> tuple[str, bytes, bytes, str]:
        sig_parts: list[tuple[int, int]] = []
        for rel in ("index.html", *_INDEX_DEPS):
            try:
                st = (WEB_ROOT / rel).stat()
                sig_parts.append((st.st_mtime_ns, st.st_size))
            except OSError:
                sig_parts.append((0, 0))
        sig = tuple(sig_parts)
        with self._CACHE_LOCK:
            hit = PosterHandler._INDEX_CACHE
            if hit and hit[0] == sig:
                return hit[1], hit[2], hit[3], hit[4]
            raw, inline_hash = _render_index_html()
            etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
            gz = gzip.compress(raw, compresslevel=6)
            PosterHandler._INDEX_CACHE = (sig, etag, raw, gz, inline_hash)
            return etag, raw, gz, inline_hash

    def _serve_static_or_index(self, path: str, *, head_only: bool = False) -> bool:
        if path in self._STATIC_MAP:
            rel, ctype, immutable = self._STATIC_MAP[path]
            try:
                etag, raw, gz = self._get_cached_static(rel)
                cc = "public, max-age=31536000, immutable" if immutable else "no-cache"
                inm = self.headers.get("If-None-Match", "").strip()
                if inm == etag or (inm.startswith("W/") and inm[2:] == etag):
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", cc)
                    self.send_header("Vary", "Accept-Encoding")
                    self._send_connection_headers()
                    self.end_headers()
                    return True
                use_gz = len(raw) >= 512 and self._accepts_gzip()
                wire = gz if use_gz else raw
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", cc)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Vary", "Accept-Encoding")
                if path == "/sw.js":
                    self.send_header("Service-Worker-Allowed", "/")
                if use_gz:
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(wire)))
                self._send_connection_headers()
                self.end_headers()
                if not head_only:
                    self.wfile.write(wire)
            except OSError:
                self._respond_json(503, {"error": "asset_unavailable"})
            return True

        if path == "/":
            try:
                etag, raw, gz, inline_hash = self._get_cached_index()
                inm = self.headers.get("If-None-Match", "").strip()
                if inm == etag or (inm.startswith("W/") and inm[2:] == etag):
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Vary", "Accept-Encoding")
                    self._send_connection_headers()
                    self.end_headers()
                    return True
                use_gz = self._accepts_gzip()
                wire = gz if use_gz else raw
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-cache")
                self.send_header(
                    "Content-Security-Policy",
                    f"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
                    f"frame-src 'self'; form-action 'self'; manifest-src 'self'; style-src 'self' 'unsafe-inline'; "
                    f"script-src 'self' {inline_hash}; connect-src 'self'; img-src 'self' data: https: http:",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Vary", "Accept-Encoding")
                if use_gz:
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(wire)))
                self._send_connection_headers()
                self.end_headers()
                if not head_only:
                    self.wfile.write(wire)
            except OSError:
                self._respond_json(503, {"error": "ui_unavailable"})
            return True
        return False

    # ---------- Built-in Media Upload & Serving (/api/v1/media, /media/<file>) ----------
    _MEDIA_FILE_RE = re.compile(r"^/media/([a-f0-9]{16,64}\.(?:png|jpg|webp|gif))$")
    _MEDIA_MIME_BY_EXT = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".webp": "image/webp",
        ".gif": "image/gif",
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
        return None

    def _serve_media(self, path: str, *, head_only: bool = False) -> bool:
        m = self._MEDIA_FILE_RE.fullmatch(path)
        if not m:
            return False
        fname = m.group(1)
        ext = os.path.splitext(fname)[1].lower()
        ctype = self._MEDIA_MIME_BY_EXT.get(ext, "application/octet-stream")
        fpath = self._media_dir() / fname
        if not fpath.is_file():
            self._respond_json(404, {"error": "not_found", "message": "媒体文件不存在"})
            return True
        try:
            raw = fpath.read_bytes()
        except OSError:
            self._respond_json(503, {"error": "media_unavailable"})
            return True
        etag = f'"{fname.split(".")[0][:16]}"'
        inm = self.headers.get("If-None-Match", "").strip()
        if inm == etag or (inm.startswith("W/") and inm[2:] == etag):
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            self._send_connection_headers()
            self.end_headers()
            return True
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(raw)))
        self._send_connection_headers()
        self.end_headers()
        if not head_only:
            self.wfile.write(raw)
        return True

    def _handle_media_upload(self) -> None:
        from .schema import LIMITS

        authed = self._is_app_authed()
        if not authed:
            token = self._extract_push_key()
            if token:
                key_rec, limited = self._verify_push_key_with_limit(token)
                if limited:
                    self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                    return
                authed = bool(key_rec)
        if not authed:
            self._respond_json(401, {"error": "unauthorized", "message": "需要有效的推送密钥或已登录会话"})
            return

        max_bytes = int(LIMITS["max_media_bytes"])
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._respond_json(400, {"error": "invalid_length", "message": "无效的 Content-Length"})
            return
        if length <= 0:
            self._respond_json(400, {"error": "empty_body", "message": "上传内容为空"})
            return
        if length > max_bytes + 512 * 1024:
            self._respond_json(413, {"error": "payload_too_large", "message": "图片体积超过 5MB 上限"})
            return

        raw_body = self.rfile.read(length)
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
            self._respond_json(400, {"error": "unsupported_format", "message": "仅支持 PNG / JPEG / WebP / GIF 图片"})
            return
        ext, mime = detected
        digest = hashlib.sha256(img_bytes).hexdigest()[:32]
        fname = f"{digest}{ext}"
        fpath = self._media_dir() / fname
        if not fpath.exists():
            tmp_path = fpath.with_suffix(ext + f".tmp.{secrets.token_hex(4)}")
            tmp_path.write_bytes(img_bytes)
            tmp_path.replace(fpath)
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

    # ---------- SSE Stream ----------
    def _handle_sse(self) -> None:
        if not self._is_app_authed():
            self._respond_json(401, {"error": "unauthorized"})
            return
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
        sub = self.svc.hub.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            init_data = json.dumps({"unread": self.svc.unread_count()}, ensure_ascii=False)
            self.wfile.write(f"event: connected\ndata: {init_data}\n\n".encode("utf-8"))
            self.wfile.flush()
            while True:
                try:
                    ev, payload = sub.get(timeout=20.0)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                if ev == "close":
                    self.wfile.write(b"event: close\ndata: {}\n\n")
                    self.wfile.flush()
                    break
                wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                self.wfile.write(f"event: {ev}\ndata: {wire}\n\n".encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.svc.hub.unsubscribe(sub)

    # ---------- Bark-Compatible Shorthand Push URL (/p/<key>/... or /bark/<key>/...) ----------
    def _handle_shorthand_push(self, path: str, query_str: str, allow_body: bool = False) -> bool:
        m = re.match(r"^/(?:p|bark)/([^/]+)(?:/(.*))?$", path)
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
        if scope:
            payload["channel"] = scope
        src = "bark" if path.startswith("/bark/") else "shorthand"

        try:
            res = self.svc.push(payload, channel_scope=scope, source=src)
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
                    "version": "1.0.0",
                    "schema_version": 1,
                    "uptime_seconds": int(time.time() - self.svc.started_at),
                    "sse_clients": self.svc.hub.active_count(),
                    "unread": self.svc.unread_count(),
                },
            )
            return

        if path == "/api/v1/schema":
            from .schema import PUSH_SCHEMA_V1

            self._respond_json(200, PUSH_SCHEMA_V1)
            return

        if self._handle_shorthand_push(path, parsed.query, allow_body=False):
            return

        if path == "/api/app/stream":
            self._handle_sse()
            return

        if path == "/api/app/auth/status":
            self._respond_json(
                200,
                {
                    "auth_required": bool(getattr(self.server, "admin_password", "")),
                    "authenticated": self._is_app_authed(),
                },
            )
            return

        if path.startswith("/api/app/"):
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized", "message": "请先登录"})
                return
            q = self._query_dict(parsed.query)
            if path == "/api/app/bootstrap":
                keys = self.svc.list_push_keys()
                apns_st = self.svc.apns_status()
                payload_out: dict[str, Any] = {
                    "vapid_public_key": self.svc.get_setting("vapid_public_b64"),
                    "apns": apns_st,
                    "channels": self.svc.list_channels(),
                    "devices": self.svc.list_devices(),
                    "keys": keys,
                    "unread": self.svc.unread_count(),
                    "settings": {
                        "vapid_subject": self.svc.get_setting("vapid_subject", "mailto:noreply@poster.app"),
                        "critical_bark_url": self.svc.get_setting("critical_bark_url", ""),
                        "apns_configured": apns_st["configured"],
                        "apns_default_env": apns_st["default_env"],
                    },
                    "auth_required": bool(getattr(self.server, "admin_password", "")),
                }
                if str(q.get("include_feed") or "") in {"1", "true"}:
                    try:
                        feed_limit = max(1, min(100, int(q.get("limit") or 25)))
                    except (ValueError, TypeError):
                        feed_limit = 25
                    payload_out["messages"] = self.svc.list_messages(limit=feed_limit, offset=0, lite=True)
                    payload_out["cards"] = self.svc.list_messages(kind="live_card", limit=100, lite=True)
                self._respond_json(200, payload_out)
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
                    include_hidden=str(q.get("include_hidden") or "") in {"1", "true"},
                    query=str(q.get("q") or ""),
                    limit=limit_val,
                    offset=offset_val,
                    lite=str(q.get("lite") or "") in {"1", "true"},
                )
                self._respond_json(200, res)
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
                    include_hidden=str(q.get("include_hidden") or "") in {"1", "true"},
                    query=str(q.get("q") or ""),
                    limit=limit_val,
                    offset=offset_val,
                )
                self._respond_json(200, res)
                return
            m_msg = re.fullmatch(r"/api/app/messages/([0-9]+)", path)
            if m_msg:
                msg = self.svc.get_message(int(m_msg.group(1)))
                if not msg:
                    self._respond_json(404, {"error": "not_found"})
                    return
                self._respond_json(200, msg)
                return
            if path == "/api/app/cards":
                res = self.svc.list_messages(kind="live_card", limit=100)
                self._respond_json(200, res)
                return
            if path == "/api/app/channels":
                self._respond_json(200, {"items": self.svc.list_channels()})
                return
            if path == "/api/app/devices":
                self._respond_json(200, {"items": self.svc.list_devices()})
                return
            if path == "/api/app/keys":
                self._respond_json(200, {"items": self.svc.list_push_keys()})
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
            limiter: _RateLimiter = self.server.login_limiter  # type: ignore[attr-defined]
            ip = self._client_ip()
            if limiter.is_limited(ip):
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            expected = getattr(self.server, "admin_password", "")
            if expected:
                pwd_ok = hmac.compare_digest(str(body.get("password") or ""), expected)
                key_ok = bool(self.svc.verify_push_key(str(body.get("key") or "")))
                if not (self._is_app_authed() or pwd_ok or key_ok):
                    limiter.record(ip)
                    self._respond_json(401, {"error": "unauthorized", "message": "服务器已开启访问保护，请提供访问密码"})
                    return
            try:
                res = self.svc.register_mobile_client(body)
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if expected:
                mobile_exp = int(time.time()) + 86400 * 90
                res["token"] = _sign_session(mobile_exp, self._session_secret())
                res["expires_at"] = mobile_exp
            else:
                res["token"] = ""
                res["expires_at"] = 0
            self._respond_json(200, res)
            return

        if path == "/api/v1/push":
            key_rec, limited = self._verify_push_key_with_limit(self._extract_push_key())
            if limited:
                self._respond_json(429, {"error": "rate_limited", "message": "请求过于频繁，请稍后重试"})
                return
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            try:
                payload = self._query_dict(parsed.query)
                payload.update(self._read_json_body())
                scope = key_rec.get("channel_scope") or ""
                if scope:
                    payload["channel"] = scope
                res = self.svc.push(payload, channel_scope=scope)
                self._respond_json(200, res)
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path == "/api/app/auth/login":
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
                now_ts = int(time.time())
                cookie_exp = now_ts + 86400 * 30
                mobile_exp = now_ts + 86400 * 90
                secret = self._session_secret()
                mobile_token = _sign_session(mobile_exp, secret)
                secure_flag = "; Secure" if self._is_https_request() else ""
                cookie = (
                    f"poster_session={_sign_session(cookie_exp, secret)}; "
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
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized", "message": "请先登录"})
                return
            expected = getattr(self.server, "admin_password", "")
            if not expected:
                self._respond_json(200, {"ok": True, "token": "", "expires_at": 0})
                return
            mobile_exp = int(time.time()) + 86400 * 90
            mobile_token = _sign_session(mobile_exp, self._session_secret())
            self._respond_json(200, {"ok": True, "token": mobile_token, "expires_at": mobile_exp})
            return

        if path == "/api/app/auth/logout":
            secure_flag = "; Secure" if self._is_https_request() else ""
            self._respond_json(
                200,
                {"ok": True},
                extra_headers={"Set-Cookie": f"poster_session=; Path=/; HttpOnly; SameSite=Strict{secure_flag}; Max-Age=0"},
            )
            return

        if path.startswith("/api/app/"):
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized", "message": "请先登录"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return

            if path == "/api/app/push-test":
                try:
                    res = self.svc.push(body, source="webui")
                    self._respond_json(200, res)
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/messages/read-all":
                self._respond_json(200, self.svc.mark_all_read(str(body.get("channel") or "")))
                return
            m_act = re.fullmatch(r"/api/app/messages/([0-9]+)/(read|unread|star|pin)", path)
            if m_act:
                res = self.svc.mutate_message(int(m_act.group(1)), m_act.group(2))
                if not res:
                    self._respond_json(404, {"error": "not_found"})
                    return
                self._respond_json(200, res)
                return
            if path == "/api/app/channels":
                try:
                    self._respond_json(200, self.svc.upsert_channel(body))
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/devices":
                try:
                    self._respond_json(200, self.svc.register_device(body))
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            if path == "/api/app/devices/unsubscribe":
                deleted = self.svc.unregister_device_by_endpoint(str(body.get("endpoint") or ""))
                self._respond_json(200, {"ok": True, "deleted": deleted})
                return
            if path == "/api/app/devices/apns/unsubscribe":
                deleted = self.svc.unregister_apns_device(str(body.get("apns_token") or ""))
                self._respond_json(200, {"ok": True, "deleted": deleted})
                return
            m_dev_test = re.fullmatch(r"/api/app/devices/([^/]+)/test", path)
            if m_dev_test:
                self._respond_json(200, self.svc.send_device_test(unquote(m_dev_test.group(1))))
                return
            if path == "/api/app/keys":
                self._respond_json(
                    200,
                    self.svc.create_push_key(str(body.get("name") or "新密钥"), str(body.get("channel_scope") or "")),
                )
                return
            if path == "/api/app/actions/webhook":
                try:
                    res = self.svc.proxy_webhook_action(str(body.get("url") or ""), str(body.get("method") or "POST"))
                    self._respond_json(200, res)
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                except RuntimeError as exc:
                    self._respond_json(502, {"error": "webhook_failed", "message": str(exc)})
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
            try:
                payload = self._query_dict(parsed.query)
                payload.update(self._read_json_body())
                payload["card_key"] = unquote(m_card.group(1))
                payload["mode"] = "upsert"
                payload["kind"] = "live_card"
                scope = key_rec.get("channel_scope") or ""
                if scope:
                    payload["channel"] = scope
                self._respond_json(200, self.svc.push(payload, channel_scope=scope))
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path.startswith("/api/app/"):
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized"})
                return
            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            m_dev = re.fullmatch(r"/api/app/devices/([^/]+)", path)
            if m_dev:
                try:
                    self._respond_json(200, self.svc.update_device(unquote(m_dev.group(1)), body))
                except KeyError as exc:
                    self._respond_json(404, {"error": "not_found", "message": str(exc)})
                return
            if path == "/api/app/settings":
                try:
                    if "vapid_subject" in body:
                        self.svc.set_setting(
                            "vapid_subject",
                            str(body["vapid_subject"] or "mailto:noreply@poster.app").strip(),
                        )
                    if "critical_bark_url" in body:
                        self.svc.set_setting("critical_bark_url", str(body["critical_bark_url"] or "").strip())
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
            try:
                patch = self._query_dict(parsed.query)
                patch.update(self._read_json_body())
                scope = key_rec.get("channel_scope") or ""
                if scope:
                    patch["channel"] = scope
                self._respond_json(200, self.svc.patch_card(unquote(m_card.group(1)), patch, channel_scope=scope))
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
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
                deleted = self.svc.delete_by_key_or_id(unquote(m_v1.group(1)), channel_scope=scope)
                self._respond_json(200 if deleted else 404, {"ok": deleted, "deleted": deleted})
            except PermissionError as exc:
                self._respond_json(403, {"error": "forbidden", "message": str(exc)})
            return

        if path.startswith("/api/app/"):
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized"})
                return
            m_msg = re.fullmatch(r"/api/app/messages/([^/]+)", path)
            if m_msg:
                deleted = self.svc.delete_by_key_or_id(unquote(m_msg.group(1)))
                self._respond_json(200 if deleted else 404, {"ok": deleted})
                return
            m_ch = re.fullmatch(r"/api/app/channels/([^/]+)", path)
            if m_ch:
                try:
                    deleted = self.svc.delete_channel(unquote(m_ch.group(1)))
                    self._respond_json(200 if deleted else 404, {"ok": deleted})
                except ValueError as exc:
                    self._respond_json(400, {"error": "validation_error", "message": str(exc)})
                return
            m_dev = re.fullmatch(r"/api/app/devices/([^/]+)", path)
            if m_dev:
                deleted = self.svc.delete_device(unquote(m_dev.group(1)))
                self._respond_json(200 if deleted else 404, {"ok": deleted})
                return
            m_key = re.fullmatch(r"/api/app/keys/([0-9]+)", path)
            if m_key:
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
    admin_pwd = os.getenv("POSTER_ADMIN_PASSWORD", "")

    if not admin_pwd:
        try:
            bind_ips = {ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        except (OSError, ValueError) as exc:
            raise RuntimeError("无法确认监听地址安全性，请配置 POSTER_ADMIN_PASSWORD") from exc
        if not bind_ips or any(not ip.is_loopback for ip in bind_ips):
            raise RuntimeError("对非本机地址监听时必须设置 POSTER_ADMIN_PASSWORD")
    db = PosterDB()
    service = PosterService(db, start_background=True)
    server = PosterHTTPServer(
        (host, port), service, admin_password=admin_pwd,
        trusted_proxies=os.getenv("POSTER_TRUSTED_PROXIES", ""),
    )

    def _stop(_sig, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    logger.info("Poster server listening on http://%s:%d (db=%s)", host, port, db.path)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        service.shutdown()

"""HTTP / SSE / Static PWA server for Poster (with Gzip, ETag 304, HEAD & Bark compat)."""
from __future__ import annotations

import gzip
import hashlib
import hmac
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
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .db import PosterDB
from .service import PosterService

logger = logging.getLogger("poster.server")
WEB_ROOT = Path(__file__).parent / "web"

_SESSION_SECRET = secrets.token_bytes(32)


def _asset_version(rel_path: str) -> str:
    try:
        return hashlib.sha256((WEB_ROOT / rel_path).read_bytes()).hexdigest()[:12]
    except OSError:
        return "0"


def _render_index_html() -> bytes:
    html = (WEB_ROOT / "index.html").read_text(encoding="utf-8")
    for rel in (
        "assets/theme-init.js",
        "assets/aui.bundle.css",
        "assets/aui.bundle.js",
        "assets/poster.css",
        "assets/poster.js",
        "assets/app-icon.svg",
        "assets/apple-touch-icon.png",
        "assets/icon-192.png",
        "manifest.webmanifest",
    ):
        html = html.replace(f"{{{{v:{rel}}}}}", _asset_version(rel))
    return html.encode("utf-8")


def _sign_session(exp: int) -> str:
    msg = f"poster:{exp}".encode("ascii")
    sig = hmac.new(_SESSION_SECRET, msg, hashlib.sha256).hexdigest()[:32]
    return f"{exp}.{sig}"


def _verify_session(cookie_val: str) -> bool:
    if not cookie_val or "." not in cookie_val:
        return False
    exp_s, sig = cookie_val.split(".", 1)
    if not exp_s.isdigit():
        return False
    exp = int(exp_s)
    if exp < int(time.time()):
        return False
    expected = _sign_session(exp).split(".", 1)[1]
    return hmac.compare_digest(sig, expected)


class PosterHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], service: PosterService, admin_password: str = ""):
        self.service = service
        self.admin_password = admin_password.strip()
        super().__init__(server_address, PosterHandler)


class PosterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Poster/1.0"
    timeout = 30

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
    _CACHE_LOCK = threading.Lock()

    def log_message(self, fmt: str, *args: Any) -> None:
        logger.info("%s - %s", self.client_address[0], fmt % args)

    @property
    def svc(self) -> PosterService:
        return self.server.service  # type: ignore[attr-defined]

    def _accepts_gzip(self) -> bool:
        return "gzip" in self.headers.get("Accept-Encoding", "").lower()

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
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(wire)

    def _read_json_body(self, max_bytes: int = 1_500_000) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        if length > max_bytes:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "").lower()
        if "application/x-www-form-urlencoded" in ctype:
            parsed = parse_qs(raw.decode("utf-8", errors="ignore"), keep_blank_values=True)
            return {k: v[-1] if len(v) == 1 else v for k, v in parsed.items()}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("请求体必须为 JSON 对象")
        return data

    def _query_dict(self, query_str: str) -> dict[str, Any]:
        parsed = parse_qs(query_str, keep_blank_values=True)
        return {k: v[-1] if len(v) == 1 else v for k, v in parsed.items()}

    def _is_app_authed(self) -> bool:
        pwd = getattr(self.server, "admin_password", "")
        if not pwd:
            return True
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer ") and hmac.compare_digest(auth[7:].strip(), pwd):
            return True
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
                if "poster_session" in c and _verify_session(c["poster_session"].value):
                    return True
            except Exception:
                pass
        return False

    def _extract_push_key(self, path_key: str = "") -> str:
        if path_key:
            return path_key.strip()
        auth = self.headers.get("Authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return self.headers.get("X-Poster-Key", "").strip()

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
        with self._CACHE_LOCK:
            self._CACHE[rel_path] = (st.st_mtime_ns, st.st_size, etag, raw, gz)
        return etag, raw, gz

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
                    self.send_header("Connection", "close")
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
                self.send_header("Connection", "close")
                self.end_headers()
                if not head_only:
                    self.wfile.write(wire)
            except OSError:
                self._respond_json(503, {"error": "asset_unavailable"})
            return True

        if path == "/":
            try:
                raw = _render_index_html()
                etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
                inm = self.headers.get("If-None-Match", "").strip()
                if inm == etag or (inm.startswith("W/") and inm[2:] == etag):
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Vary", "Accept-Encoding")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return True
                use_gz = self._accepts_gzip()
                wire = gzip.compress(raw, compresslevel=6) if use_gz else raw
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-store")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
                    "form-action 'self'; manifest-src 'self'; style-src 'self' 'unsafe-inline'; "
                    "script-src 'self'; connect-src 'self'; img-src 'self' data: https:",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Vary", "Accept-Encoding")
                if use_gz:
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(wire)))
                self.send_header("Connection", "close")
                self.end_headers()
                if not head_only:
                    self.wfile.write(wire)
            except OSError:
                self._respond_json(503, {"error": "ui_unavailable"})
            return True
        return False

    # ---------- SSE Stream ----------
    def _handle_sse(self) -> None:
        if not self._is_app_authed():
            self._respond_json(401, {"error": "unauthorized"})
            return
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
        key_rec = self.svc.verify_push_key(token)
        if not key_rec:
            self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
            return True

        payload: dict[str, Any] = {}
        payload.update(self._query_dict(query_str))
        if allow_body:
            try:
                body_data = self._read_json_body()
                payload.update(body_data)
            except Exception as exc:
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

        if key_rec.get("channel_scope"):
            payload["channel"] = key_rec["channel_scope"]

        try:
            res = self.svc.push(payload)
            self._respond_json(200, {"code": 200, "message": "success", **res})
        except ValueError as exc:
            self._respond_json(400, {"code": 400, "error": "validation_error", "message": str(exc)})
        return True

    # ---------- HTTP Methods ----------
    def do_HEAD(self) -> None:
        path = urlsplit(self.path).path
        if self._serve_static_or_index(path, head_only=True):
            return
        if path == "/health":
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
        parsed = urlsplit(self.path)
        path = parsed.path
        if self._serve_static_or_index(path, head_only=False):
            return

        if path == "/health":
            self._respond_json(
                200,
                {
                    "status": "ok",
                    "version": "1.0.0",
                    "uptime_seconds": int(time.time() - self.svc.started_at),
                    "sse_clients": self.svc.hub.active_count(),
                    "unread": self.svc.unread_count(),
                },
            )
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
                self._respond_json(
                    200,
                    {
                        "vapid_public_key": self.svc.db.get_setting("vapid_public_b64"),
                        "channels": self.svc.list_channels(),
                        "devices": self.svc.list_devices(),
                        "keys": keys,
                        "unread": self.svc.unread_count(),
                        "settings": {
                            "vapid_subject": self.svc.db.get_setting("vapid_subject", "mailto:noreply@poster.app"),
                            "critical_bark_url": self.svc.db.get_setting("critical_bark_url", ""),
                        },
                        "auth_required": bool(getattr(self.server, "admin_password", "")),
                    },
                )
                return
            if path == "/api/app/messages":
                res = self.svc.list_messages(
                    channel=str(q.get("channel") or ""),
                    thread=str(q.get("thread") or ""),
                    tag=str(q.get("tag") or ""),
                    kind=str(q.get("kind") or ""),
                    unread_only=str(q.get("unread") or "") in {"1", "true"},
                    starred_only=str(q.get("starred") or "") in {"1", "true"},
                    query=str(q.get("q") or ""),
                    limit=int(q.get("limit") or 30),
                    offset=int(q.get("offset") or 0),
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
        parsed = urlsplit(self.path)
        path = parsed.path

        if self._handle_shorthand_push(path, parsed.query, allow_body=True):
            return

        if path == "/api/v1/push":
            key_rec = self.svc.verify_push_key(self._extract_push_key())
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            try:
                payload = self._query_dict(parsed.query)
                payload.update(self._read_json_body())
                if key_rec.get("channel_scope"):
                    payload["channel"] = key_rec["channel_scope"]
                res = self.svc.push(payload)
                self._respond_json(200, res)
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path == "/api/app/auth/login":
            expected = getattr(self.server, "admin_password", "")
            if not expected:
                self._respond_json(200, {"ok": True})
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return
            if hmac.compare_digest(str(body.get("password") or ""), expected):
                exp = int(time.time()) + 86400 * 30
                cookie = f"poster_session={_sign_session(exp)}; Path=/; HttpOnly; SameSite=Strict; Max-Age={86400 * 30}"
                self._respond_json(200, {"ok": True}, extra_headers={"Set-Cookie": cookie})
            else:
                self._respond_json(401, {"error": "invalid_password", "message": "密码错误"})
            return

        if path == "/api/app/auth/logout":
            self._respond_json(
                200,
                {"ok": True},
                extra_headers={"Set-Cookie": "poster_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"},
            )
            return

        if path.startswith("/api/app/"):
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized", "message": "请先登录"})
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._respond_json(400, {"error": "invalid_body", "message": str(exc)})
                return

            if path == "/api/app/push-test":
                try:
                    res = self.svc.push(body)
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
                except Exception as exc:
                    self._respond_json(400, {"error": "webhook_failed", "message": str(exc)})
                return

        self._respond_json(404, {"error": "not_found"})

    def do_PUT(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        m_card = re.fullmatch(r"/api/v1/cards/([^/]+)", path)
        if m_card:
            key_rec = self.svc.verify_push_key(self._extract_push_key())
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            try:
                payload = self._query_dict(parsed.query)
                payload.update(self._read_json_body())
                payload["card_key"] = unquote(m_card.group(1))
                payload["mode"] = "upsert"
                payload["kind"] = "live_card"
                if key_rec.get("channel_scope"):
                    payload["channel"] = key_rec["channel_scope"]
                self._respond_json(200, self.svc.push(payload))
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        if path.startswith("/api/app/"):
            if not self._is_app_authed():
                self._respond_json(401, {"error": "unauthorized"})
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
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
                if "vapid_subject" in body:
                    self.svc.db.set_setting("vapid_subject", str(body["vapid_subject"] or "mailto:noreply@poster.app").strip())
                if "critical_bark_url" in body:
                    self.svc.db.set_setting("critical_bark_url", str(body["critical_bark_url"] or "").strip())
                self._respond_json(200, {"ok": True})
                return

        self._respond_json(404, {"error": "not_found"})

    def do_PATCH(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        m_card = re.fullmatch(r"/api/v1/cards/([^/]+)", path)
        if m_card:
            key_rec = self.svc.verify_push_key(self._extract_push_key())
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            try:
                patch = self._query_dict(parsed.query)
                patch.update(self._read_json_body())
                if key_rec.get("channel_scope"):
                    patch["channel"] = key_rec["channel_scope"]
                self._respond_json(200, self.svc.patch_card(unquote(m_card.group(1)), patch))
            except ValueError as exc:
                self._respond_json(400, {"error": "validation_error", "message": str(exc)})
            return

        self._respond_json(404, {"error": "not_found"})

    def do_DELETE(self) -> None:
        path = urlsplit(self.path).path

        m_v1 = re.fullmatch(r"/api/v1/(?:cards|messages)/([^/]+)", path)
        if m_v1:
            key_rec = self.svc.verify_push_key(self._extract_push_key())
            if not key_rec:
                self._respond_json(401, {"error": "invalid_push_key", "message": "无效的推送密钥"})
                return
            deleted = self.svc.delete_by_key_or_id(unquote(m_v1.group(1)))
            self._respond_json(200 if deleted else 404, {"ok": deleted, "deleted": deleted})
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

    db = PosterDB()
    service = PosterService(db, start_background=True)
    server = PosterHTTPServer((host, port), service, admin_password=admin_pwd)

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

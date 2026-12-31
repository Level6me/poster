"""Authentication, CSRF, mailbox isolation, media upload/serve, registration & webhook mixin."""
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

class AuthMediaHandlerMixin:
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
            return True, (principal.primary_key_id if principal.primary_key_id > 0 else -1), False
        # 显式携带了已失效的 Passkey v2 Bearer 令牌时，严禁静默降级到 X-Poster-Key。
        if self._has_presented_v2_bearer():
            return False, None, False
        passkey_enforced = self._is_passkey_only_mode() or (self.svc.auth.user_count() > 0)
        strict_media_passkey = os.getenv("POSTER_MEDIA_REQUIRE_PASSKEY", "").strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
        if not (passkey_enforced and strict_media_passkey):
            key_rec = self._device_key()
            if key_rec is not None:
                if str(key_rec.get("channel_scope") or "").strip():
                    return False, None, False
                resolved_owner = self.svc.resolve_mailbox_owner_id(key_rec)
                # Passkey 多用户模式下，仅允许账号主密钥（供 iOS 通知扩展拉取配图）访问媒体；
                # 其余分配给脚本/第三方服务的副密钥严格保持只写不读。
                if passkey_enforced and int(key_rec.get("id") or 0) != int(resolved_owner):
                    return False, None, False
                return True, resolved_owner, False
        if not passkey_enforced and self._admin_identity():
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

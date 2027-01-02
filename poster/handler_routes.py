"""HTTP route dispatch mixin (HEAD/GET read routes + inherited write routes) for PosterHandler."""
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

from .handler_write_routes import WriteRoutesHandlerMixin


class RoutesHandlerMixin(WriteRoutesHandlerMixin):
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


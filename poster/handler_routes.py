"""HTTP route dispatch mixin (HEAD/GET/POST/PUT/PATCH/DELETE) for PosterHandler."""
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

class RoutesHandlerMixin:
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
            if self._is_passkey_only_mode() or self.svc.auth.user_count() > 0:
                self._respond_json(403, {"error": "passkey_only_mode", "message": "当前服务已开启通行密钥账号认证，已禁用旧管理密码入口"})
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
            if self._is_passkey_only_mode() or self.svc.auth.user_count() > 0:
                rf_limiter.record(ip)
                self._respond_json(403, {"error": "passkey_only_mode", "message": "已启用通行密钥认证，请提供有效的 refresh_token 刷新会话"})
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

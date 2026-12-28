"""Passwordless Passkey Authentication, Multi-Device Sessions, Preferences & Delta Sync."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Any

from .apple_auth import AppleAuthError, verify_apple_identity_token
from .db import PosterDB
from .device_models import normalize_device_name
from .webauthn import (
    WebAuthnError,
    b64url_decode,
    b64url_encode,
    verify_authentication_response,
    verify_registration_response,
)

logger = logging.getLogger("poster.auth")

ACCESS_TOKEN_TTL_SECONDS = 1800          # 30 minutes
REFRESH_TOKEN_TTL_SECONDS = 86400 * 90   # 90 days
CHALLENGE_TTL_SECONDS = 180              # 3 minutes
SYNC_EVENT_RETENTION_SECONDS = 86400 * 2  # 48 hours (older gaps fall back to fast bootstrap)
SYNC_EVENT_MAX_PER_USER = 500
VIEW_HISTORY_MAX_ENTRIES = 120

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")

# Account-level preference keys allowed for cross-device sync.
# Hardware/privacy-local settings (Face ID appLock, mediaCacheLimit, wifiOnlyImages,
# device-specific page sizes) intentionally stay local to each device.
SYNCABLE_PREFERENCE_KEYS = frozenset({
    "quiet_hours_enabled",
    "quiet_hours_start",
    "quiet_hours_end",
    "timezone",
    "badge_mode",
    "auto_pin_live_activity",
    "auto_mark_read_on_open",
    "open_links_in_app",
    "appearance",
    "accent_theme",
    "accent_custom_hex",
    "font_scale",
    "list_density",
    "show_list_thumbnails",
    "bilingual_mode",
    "swipe_right_action",
    "swipe_right_deep_action",
    "swipe_left_action",
    "detail_swipe_message_enabled",
    "detail_swipe_live_card_enabled",
    "detail_long_content_paging",
    "haptics_enabled",
    "default_start_tab",
    "inbox_channel_order",
    "live_card_channel_order",
})


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _normalize_username(raw: str) -> str:
    return str(raw or "").strip().lower()


@dataclass(frozen=True)
class SessionPrincipal:
    user_id: int
    username: str
    display_name: str
    role: str
    session_id: str
    primary_key_id: int
    owned_key_ids: tuple[int, ...]

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class AuthManager:
    """Passwordless Passkey auth + dual-token sessions + multi-device delta sync."""

    def __init__(self, db: PosterDB, session_secret: bytes, hub: Any = None, on_keys_changed: Any = None):
        self.db = db
        self.session_secret = session_secret
        self.hub = hub
        self._on_keys_changed = on_keys_changed
        # 热路径内存缓存：消除每次 HTTP 请求对 users / user_sessions / push_keys / user_preferences 的重复 SQLite 读。
        self._cache_lock = threading.Lock()
        self._user_cache: dict[int, tuple[float, dict[str, Any], tuple[int, ...]]] = {}
        self._session_cache: dict[str, tuple[float, int, float]] = {}
        self._user_count_cache: tuple[float, int] | None = None
        self._prefs_cache: dict[int, tuple[float, dict[str, Any]]] = {}
        self._owner_uid_cache: dict[int, tuple[float, int | None]] = {}
        self._cache_ttl = 60.0

    def invalidate_user_cache(self, user_id: int) -> None:
        with self._cache_lock:
            self._user_cache.pop(int(user_id), None)
            self._prefs_cache.pop(int(user_id), None)
            self._user_count_cache = None
            dead_owners = [oid for oid, (_, uid) in self._owner_uid_cache.items() if uid == int(user_id)]
            for oid in dead_owners:
                self._owner_uid_cache.pop(oid, None)
            dead_sids = [sid for sid, (_, uid, _) in self._session_cache.items() if uid == int(user_id)]
            for sid in dead_sids:
                self._session_cache.pop(sid, None)

    def invalidate_session_cache(self, session_id: str) -> None:
        with self._cache_lock:
            self._session_cache.pop(str(session_id), None)

    def assign_push_key_to_user(self, key_id: int, user_id: int) -> None:
        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE push_keys SET user_id=? WHERE id=?", (int(user_id), int(key_id)))
        with self._cache_lock:
            self._owner_uid_cache.pop(int(key_id), None)
        self.invalidate_user_cache(int(user_id))

    # ------------------------------------------------------------------
    # Users & Push-Key Ownership
    # ------------------------------------------------------------------

    def user_count(self) -> int:
        now = time.monotonic()
        with self._cache_lock:
            cached = self._user_count_cache
            if cached is not None and (now - cached[0]) < self._cache_ttl:
                return cached[1]
        with self.db.tx(write=False) as conn:
            cnt = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        with self._cache_lock:
            self._user_count_cache = (now, cnt)
        return cnt

    def allow_public_registration(self) -> bool:
        val = str(self.db.get_setting("allow_public_registration", "0") or "").strip().lower()
        return val in ("1", "true", "yes", "on")

    def set_allow_public_registration(self, enabled: bool) -> bool:
        flag = bool(enabled)
        self.db.set_setting("allow_public_registration", "1" if flag else "0")
        return flag

    def allow_password_login(self) -> bool:
        val = str(self.db.get_setting("allow_password_login", "0") or "").strip().lower()
        return val in ("1", "true", "yes", "on")

    def set_allow_password_login(self, enabled: bool) -> bool:
        flag = bool(enabled)
        self.db.set_setting("allow_password_login", "1" if flag else "0")
        return flag

    @staticmethod
    def _hash_password(password: str) -> str:
        raw = str(password or "")
        if len(raw) < 8 or len(raw) > 128:
            raise ValueError("密码长度须为 8 到 128 位")
        salt = secrets.token_bytes(16)
        dk = hashlib.scrypt(raw.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return f"scrypt${b64url_encode(salt)}${b64url_encode(dk)}"

    @staticmethod
    def _verify_password(password: str, stored_hash: str) -> bool:
        raw = str(password or "")
        stored = str(stored_hash or "").strip()
        if not raw or not stored:
            return False
        parts = stored.split("$")
        if len(parts) != 3 or parts[0] != "scrypt":
            return False
        try:
            salt = b64url_decode(parts[1])
            expected = b64url_decode(parts[2])
            actual = hashlib.scrypt(raw.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False

    def set_user_password(
        self,
        user_id: int,
        new_password: str,
        *,
        current_password: str | None = None,
        except_session_id: str = "",
    ) -> None:
        hashed = self._hash_password(new_password)
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT id, password_hash FROM users WHERE id=?",
                (int(user_id),),
            ).fetchone()
            if not row:
                raise ValueError("用户不存在")
            existing_hash = str(row["password_hash"] or "")
            if current_password is not None and existing_hash:
                if not self._verify_password(current_password, existing_hash):
                    raise ValueError("当前登录密码不正确")
            conn.execute(
                "UPDATE users SET password_hash=?, updated_at=? WHERE id=?",
                (hashed, time.time(), int(user_id)),
            )
        self.revoke_all_user_sessions(int(user_id), except_session_id=except_session_id)

    def clear_user_password(self, user_id: int, *, except_session_id: str = "") -> None:
        with self.db.tx(write=True) as conn:
            pk_cnt = int(
                conn.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (int(user_id),)).fetchone()[0]
            )
            if pk_cnt <= 0:
                raise ValueError("请先绑定至少一把通行密钥后再移除登录密码")
            conn.execute(
                "UPDATE users SET password_hash='', updated_at=? WHERE id=?",
                (time.time(), int(user_id)),
            )
        self.revoke_all_user_sessions(int(user_id), except_session_id=except_session_id)

    def login_with_password(
        self,
        *,
        username: str,
        password: str,
        device_name: str = "",
        device_id: str = "",
        ip: str = "",
        user_agent: str = "",
    ) -> dict[str, Any]:
        if not self.allow_password_login():
            raise PermissionError("当前服务端未开启用户名密码登录")
        uname = _normalize_username(username)
        pwd = str(password or "")
        if not uname or not pwd:
            raise ValueError("请输入用户名和密码")
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
        if not row:
            raise ValueError("用户名或密码错误")
        if str(row["status"] or "active") != "active":
            raise ValueError("账号已停用")
        stored_hash = str(row["password_hash"] or "")
        if not stored_hash or not self._verify_password(pwd, stored_hash):
            raise ValueError("用户名或密码错误")
        user = self._user_row_to_dict(row)
        return self.issue_session(
            user,
            auth_method="password",
            device_name=device_name or "Poster 客户端",
            device_id=device_id,
            ip=ip,
            user_agent=user_agent,
        )

    def get_user(self, user_id: int) -> dict[str, Any] | None:
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (int(user_id),)).fetchone()
            return self._user_row_to_dict(row) if row else None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        uname = _normalize_username(username)
        if not uname:
            return None
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
            return self._user_row_to_dict(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
            return [self._user_row_to_dict(r) for r in rows]

    def owned_key_ids(self, user_id: int) -> list[int]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT id FROM push_keys WHERE user_id=? ORDER BY id ASC",
                (int(user_id),),
            ).fetchall()
            return [int(r["id"]) for r in rows]

    def user_id_for_owner_key(self, owner_key_id: int | None) -> int | None:
        if owner_key_id is None or int(owner_key_id) <= 0:
            return None
        oid = int(owner_key_id)
        now = time.monotonic()
        with self._cache_lock:
            cached = self._owner_uid_cache.get(oid)
            if cached is not None and (now - cached[0]) < self._cache_ttl:
                return cached[1]
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT user_id FROM push_keys WHERE id=?",
                (oid,),
            ).fetchone()
            uid = int(row["user_id"] or 0) if row else 0
            resolved = uid if uid > 0 else None
        with self._cache_lock:
            if len(self._owner_uid_cache) > 512:
                self._owner_uid_cache.clear()
            self._owner_uid_cache[oid] = (now, resolved)
        return resolved

    def _notify_keys_changed(self) -> None:
        if callable(self._on_keys_changed):
            try:
                self._on_keys_changed()
            except Exception:
                pass

    def _ensure_user_primary_key(
        self,
        conn,
        user_id: int,
        username: str,
        *,
        adopt_unowned: bool = False,
        mutated: list[bool] | None = None,
    ) -> int:
        existing = conn.execute(
            "SELECT id FROM push_keys WHERE user_id=? ORDER BY id ASC LIMIT 1",
            (int(user_id),),
        ).fetchone()
        if existing:
            return int(existing["id"])
        if adopt_unowned:
            unowned = conn.execute(
                "SELECT id FROM push_keys WHERE user_id=0 ORDER BY id ASC"
            ).fetchall()
            if unowned:
                conn.execute("UPDATE push_keys SET user_id=? WHERE user_id=0", (int(user_id),))
                if mutated is not None:
                    mutated.append(True)
                return int(unowned[0]["id"])
        token = "pst_" + secrets.token_urlsafe(18)
        init_secret_hash = _sha256_hex(secrets.token_urlsafe(32))
        cur = conn.execute(
            "INSERT INTO push_keys(name, token, channel_scope, device_secret_hash, created_at, user_id) VALUES (?,?,?,?,?,?)",
            (f"{username} 默认密钥", token, "", init_secret_hash, time.time(), int(user_id)),
        )
        if mutated is not None:
            mutated.append(True)
        return int(cur.lastrowid)

    def create_user(
        self,
        username: str,
        *,
        display_name: str = "",
        role: str = "member",
        adopt_unowned_keys: bool = False,
    ) -> dict[str, Any]:
        uname = _normalize_username(username)
        if not _USERNAME_RE.fullmatch(uname):
            raise ValueError("用户名需为 2-32 位小写字母、数字或 ._- 且以字母或数字开头")
        clean_role = "admin" if role == "admin" else "member"
        clean_display = str(display_name or uname).strip()[:48] or uname
        handle = b64url_encode(secrets.token_bytes(32))
        now = time.time()
        key_mutated: list[bool] = []
        with self.db.tx(write=True) as conn:
            if conn.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
                raise ValueError(f"用户名已存在: {uname}")
            cur = conn.execute(
                "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (uname, clean_display, clean_role, "active", handle, 1, now, now),
            )
            uid = int(cur.lastrowid)
            self._ensure_user_primary_key(
                conn, uid, uname, adopt_unowned=adopt_unowned_keys, mutated=key_mutated
            )
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            created = self._user_row_to_dict(row)
        with self._cache_lock:
            self._user_count_cache = None
            self._owner_uid_cache.clear()
        if key_mutated:
            self._notify_keys_changed()
        return created

    @staticmethod
    def _user_row_to_dict(row) -> dict[str, Any]:
        keys = row.keys() if hasattr(row, "keys") else ()
        has_pwd = bool(row["password_hash"]) if "password_hash" in keys else False
        return {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "display_name": str(row["display_name"] or row["username"]),
            "role": str(row["role"] or "member"),
            "status": str(row["status"] or "active"),
            "webauthn_user_handle": str(row["webauthn_user_handle"]),
            "has_password": has_pwd,
            "token_version": int(row["token_version"] or 1),
            "created_at": float(row["created_at"] or 0),
            "updated_at": float(row["updated_at"] or 0),
        }

    @staticmethod
    def public_user(user: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": user["id"],
            "username": user["username"],
            "display_name": user["display_name"],
            "role": user["role"],
            "status": user["status"],
            "has_password": bool(user.get("has_password", False)),
            "created_at": user["created_at"],
        }

    # ------------------------------------------------------------------
    # Invites / Bootstrap / Recovery Tokens (Passwordless onboarding)
    # ------------------------------------------------------------------

    def create_invite(
        self,
        *,
        purpose: str = "invite_member",
        role: str = "member",
        target_user_id: int | None = None,
        ttl_seconds: int = 900,
        note: str = "",
        created_by_user_id: int | None = None,
    ) -> dict[str, Any]:
        if purpose not in {"bootstrap_admin", "invite_member", "recover_user", "bind_passkey"}:
            raise ValueError("不支持的邀请类型")
        if purpose == "bootstrap_admin":
            role = "admin"
        if purpose in {"recover_user", "bind_passkey"} and not target_user_id:
            raise ValueError("该令牌必须指定目标用户")
        ttl = max(30, min(86400 * 7, int(ttl_seconds)))
        now = time.time()
        exp = now + ttl
        inv_id = secrets.token_hex(12)
        prefix = "pbt_" if purpose == "bind_passkey" else "pinv_"
        code = prefix + secrets.token_urlsafe(24)
        code_hash = _sha256_hex(code)
        with self.db.tx(write=True) as conn:
            conn.execute(
                "INSERT INTO auth_invites(id, code_hash, purpose, target_user_id, role, note, created_by_user_id, expires_at, used_at, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,0,?)",
                (
                    inv_id,
                    code_hash,
                    purpose,
                    int(target_user_id or 0),
                    "admin" if role == "admin" else "member",
                    str(note or "").strip()[:80],
                    int(created_by_user_id or 0),
                    exp,
                    now,
                ),
            )
        return {
            "id": inv_id,
            "code": code,
            "purpose": purpose,
            "role": "admin" if role == "admin" else "member",
            "target_user_id": int(target_user_id or 0),
            "note": str(note or "").strip()[:80],
            "expires_at": exp,
            "created_at": now,
        }

    def create_bind_ticket(self, user_id: int, ttl_seconds: int = 90) -> dict[str, Any]:
        """为已登录用户签发短效一次性 Passkey 绑定票据（供 ASWebAuthenticationSession 增绑新密钥）。"""
        inv = self.create_invite(
            purpose="bind_passkey",
            role="member",
            target_user_id=int(user_id),
            ttl_seconds=ttl_seconds,
            note="bind_passkey",
            created_by_user_id=int(user_id),
        )
        return {"ticket": inv["code"], "expires_at": inv["expires_at"]}

    def list_active_invites(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT id, purpose, target_user_id, role, note, created_by_user_id, expires_at, created_at "
                "FROM auth_invites WHERE used_at=0 AND expires_at>? AND purpose!='bind_passkey' ORDER BY created_at DESC LIMIT 50",
                (now,),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                out.append(item)
            return out

    def peek_invite(self, code: str) -> dict[str, Any] | None:
        raw = str(code or "").strip()
        if not raw:
            return None
        code_hash = _sha256_hex(raw)
        now = time.time()
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT * FROM auth_invites WHERE code_hash=? AND used_at=0 AND expires_at>?",
                (code_hash, now),
            ).fetchone()
            return dict(row) if row else None

    def _consume_invite_tx(self, conn, invite_id: str) -> bool:
        now = time.time()
        cur = conn.execute(
            "UPDATE auth_invites SET used_at=? WHERE id=? AND used_at=0 AND expires_at>?",
            (now, invite_id, now),
        )
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Dual-Token Sessions (Access Token + Rotating Refresh Token)
    # ------------------------------------------------------------------

    def _sign_access_token(self, user: dict[str, Any], session_id: str, auth_method: str, ttl: int = ACCESS_TOKEN_TTL_SECONDS) -> tuple[str, int]:
        exp = int(time.time()) + max(60, int(ttl))
        payload = {
            "uid": int(user["id"]),
            "role": str(user["role"]),
            "ver": int(user["token_version"]),
            "sid": session_id,
            "amr": auth_method,
            "exp": exp,
        }
        body_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = hmac.new(self.session_secret, f"v2.{body_b64}".encode("ascii"), hashlib.sha256).hexdigest()[:32]
        return f"v2.{body_b64}.{sig}", exp

    def verify_access_token(self, token: str) -> SessionPrincipal | None:
        raw = str(token or "").strip()
        if not raw.startswith("v2."):
            return None
        parts = raw.split(".")
        if len(parts) != 3:
            return None
        _, body_b64, sig = parts
        expected = hmac.new(self.session_secret, f"v2.{body_b64}".encode("ascii"), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            claims = json.loads(b64url_decode(body_b64).decode("utf-8"))
        except Exception:
            return None
        exp = int(claims.get("exp") or 0)
        if exp < int(time.time()):
            return None
        uid = int(claims.get("uid") or 0)
        ver = int(claims.get("ver") or 0)
        sid = str(claims.get("sid") or "")
        if uid <= 0 or not sid:
            return None

        now_mono = time.monotonic()
        now_wall = time.time()
        cached_user: dict[str, Any] | None = None
        cached_keys: tuple[int, ...] = ()
        session_valid = False
        with self._cache_lock:
            u_entry = self._user_cache.get(uid)
            if u_entry and (now_mono - u_entry[0]) < self._cache_ttl:
                cached_user, cached_keys = u_entry[1], u_entry[2]
            s_entry = self._session_cache.get(sid)
            if s_entry and (now_mono - s_entry[0]) < self._cache_ttl and s_entry[1] == uid and s_entry[2] >= now_wall:
                session_valid = True

        if cached_user is not None and session_valid:
            if str(cached_user["status"]) != "active" or int(cached_user["token_version"]) != ver:
                return None
            return SessionPrincipal(
                user_id=uid,
                username=str(cached_user["username"]),
                display_name=str(cached_user["display_name"] or cached_user["username"]),
                role=str(cached_user["role"] or "member"),
                session_id=sid,
                primary_key_id=cached_keys[0] if cached_keys else 0,
                owned_key_ids=cached_keys,
            )

        with self.db.tx(write=False) as conn:
            user_row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not user_row or str(user_row["status"]) != "active":
                return None
            if int(user_row["token_version"] or 1) != ver:
                return None
            sess = conn.execute(
                "SELECT id, revoked_at, expires_at FROM user_sessions WHERE id=? AND user_id=?",
                (sid, uid),
            ).fetchone()
            if not sess or float(sess["revoked_at"] or 0) > 0 or float(sess["expires_at"] or 0) < now_wall:
                return None
            key_rows = conn.execute(
                "SELECT id FROM push_keys WHERE user_id=? ORDER BY id ASC",
                (uid,),
            ).fetchall()
            key_ids = tuple(int(r["id"]) for r in key_rows)
            user_dict = self._user_row_to_dict(user_row)
            sess_exp = float(sess["expires_at"] or 0)

        with self._cache_lock:
            self._user_cache[uid] = (now_mono, user_dict, key_ids)
            self._session_cache[sid] = (now_mono, uid, sess_exp)

        primary_key = key_ids[0] if key_ids else 0
        return SessionPrincipal(
            user_id=uid,
            username=str(user_dict["username"]),
            display_name=str(user_dict["display_name"] or user_dict["username"]),
            role=str(user_dict["role"] or "member"),
            session_id=sid,
            primary_key_id=primary_key,
            owned_key_ids=key_ids,
        )

    def issue_session(
        self,
        user: dict[str, Any],
        *,
        auth_method: str = "passkey",
        device_name: str = "",
        device_id: str = "",
        ip: str = "",
        user_agent: str = "",
    ) -> dict[str, Any]:
        sid = "sid_" + secrets.token_urlsafe(16)
        refresh_token = "prt_" + secrets.token_urlsafe(32)
        refresh_hash = _sha256_hex(refresh_token)
        now = time.time()
        refresh_exp = now + REFRESH_TOKEN_TTL_SECONDS
        clean_dev_name = normalize_device_name(str(device_name or ""))[:80]
        clean_dev_id = str(device_id or "").strip()[:80]
        clean_ip = str(ip or "").strip()[:64]
        clean_ua = str(user_agent or "").strip()[:180]
        replaced_sids: list[str] = []
        key_mutated: list[bool] = []

        with self.db.tx(write=True) as conn:
            self._ensure_user_primary_key(conn, int(user["id"]), str(user["username"]), mutated=key_mutated)
            # 同设备重登去重：相同 (user_id, device_id) 仅保留最新会话；
            # 若 Web 端旧客户端未传 device_id，则按 (user_id, device_name, ip, user_agent) 合并旧会话，防止重复堆积。
            if clean_dev_id:
                dup_rows = conn.execute(
                    "SELECT id FROM user_sessions WHERE user_id=? AND device_id=? AND revoked_at=0",
                    (int(user["id"]), clean_dev_id),
                ).fetchall()
                replaced_sids = [str(r["id"]) for r in dup_rows]
                if replaced_sids:
                    conn.execute(
                        "UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND device_id=? AND revoked_at=0",
                        (now, int(user["id"]), clean_dev_id),
                    )
            elif clean_dev_name == "Web 管理后台" and clean_ip:
                dup_rows = conn.execute(
                    "SELECT id FROM user_sessions WHERE user_id=? AND device_id='' AND device_name=? AND ip=? AND user_agent=? AND revoked_at=0",
                    (int(user["id"]), clean_dev_name, clean_ip, clean_ua),
                ).fetchall()
                replaced_sids = [str(r["id"]) for r in dup_rows]
                if replaced_sids:
                    conn.execute(
                        "UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND device_id='' AND device_name=? AND ip=? AND user_agent=? AND revoked_at=0",
                        (now, int(user["id"]), clean_dev_name, clean_ip, clean_ua),
                    )
            conn.execute(
                "INSERT INTO user_sessions(id, user_id, refresh_hash, prev_refresh_hash, auth_method, device_name, device_id, ip, user_agent, expires_at, revoked_at, created_at, last_seen_at) "
                "VALUES (?,?,?,'',?,?,?,?,?,?,0,?,?)",
                (
                    sid,
                    int(user["id"]),
                    refresh_hash,
                    auth_method,
                    clean_dev_name,
                    clean_dev_id,
                    clean_ip,
                    clean_ua,
                    refresh_exp,
                    now,
                    now,
                ),
            )
            keys = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, name, token, channel_scope, created_at, last_used_at FROM push_keys WHERE user_id=? ORDER BY id ASC",
                    (int(user["id"]),),
                ).fetchall()
            ]

        for old_sid in replaced_sids:
            self.invalidate_session_cache(old_sid)
        if key_mutated:
            self.invalidate_user_cache(int(user["id"]))
            self._notify_keys_changed()

        access_token, access_exp = self._sign_access_token(user, sid, auth_method)
        return {
            "ok": True,
            "access_token": access_token,
            "token": access_token,
            "expires_at": access_exp,
            "refresh_token": refresh_token,
            "refresh_expires_at": int(refresh_exp),
            "session_id": sid,
            "user": self.public_user(user),
            "push_key": keys[0]["token"] if keys else "",
            "keys": keys,
        }

    def refresh_session(
        self,
        refresh_token: str,
        *,
        ip: str = "",
        user_agent: str = "",
    ) -> dict[str, Any] | None:
        raw = str(refresh_token or "").strip()
        if not raw.startswith("prt_"):
            return None
        rhash = _sha256_hex(raw)
        now = time.time()
        with self.db.tx(write=True) as conn:
            sess = conn.execute(
                "SELECT * FROM user_sessions WHERE refresh_hash=?",
                (rhash,),
            ).fetchone()
            if not sess:
                # Replay detection: if a previously rotated refresh token is reused, revoke the whole session.
                replayed = conn.execute(
                    "SELECT id, user_id FROM user_sessions WHERE prev_refresh_hash=?",
                    (rhash,),
                ).fetchone()
                if replayed:
                    conn.execute(
                        "UPDATE user_sessions SET revoked_at=? WHERE id=?",
                        (now, str(replayed["id"])),
                    )
                    self.invalidate_session_cache(str(replayed["id"]))
                    logger.warning("Refresh token replay detected for session %s; revoked.", replayed["id"])
                    self._notify_session_revoked(int(replayed["user_id"]), str(replayed["id"]))
                return None

            if float(sess["revoked_at"] or 0) > 0 or float(sess["expires_at"] or 0) < now:
                return None

            user_row = conn.execute("SELECT * FROM users WHERE id=?", (int(sess["user_id"]),)).fetchone()
            if not user_row or str(user_row["status"]) != "active":
                return None

            new_refresh = "prt_" + secrets.token_urlsafe(32)
            new_hash = _sha256_hex(new_refresh)
            new_exp = now + REFRESH_TOKEN_TTL_SECONDS
            conn.execute(
                "UPDATE user_sessions SET prev_refresh_hash=?, refresh_hash=?, expires_at=?, last_seen_at=?, ip=?, user_agent=? WHERE id=?",
                (
                    rhash,
                    new_hash,
                    new_exp,
                    now,
                    str(ip or sess["ip"] or "")[:64],
                    str(user_agent or sess["user_agent"] or "")[:180],
                    str(sess["id"]),
                ),
            )
            user = self._user_row_to_dict(user_row)
            sid = str(sess["id"])
            auth_method = str(sess["auth_method"] or "passkey")

        access_token, access_exp = self._sign_access_token(user, sid, auth_method)
        return {
            "ok": True,
            "access_token": access_token,
            "token": access_token,
            "expires_at": access_exp,
            "refresh_token": new_refresh,
            "refresh_expires_at": int(new_exp),
            "session_id": sid,
            "user": self.public_user(user),
        }

    def list_sessions(self, user_id: int, *, current_session_id: str = "") -> list[dict[str, Any]]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT id, auth_method, device_name, device_id, ip, created_at, last_seen_at, expires_at "
                "FROM user_sessions WHERE user_id=? AND revoked_at=0 AND expires_at>? ORDER BY last_seen_at DESC",
                (int(user_id), now),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                item["is_current"] = (str(r["id"]) == current_session_id)
                out.append(item)
            return out

    def _mark_app_session_device_offline_tx(self, conn, user_id: int, device_id: str, now: float) -> None:
        did = str(device_id or "").strip()
        if not did:
            return
        still_active = conn.execute(
            "SELECT 1 FROM user_sessions WHERE user_id=? AND device_id=? AND revoked_at=0 AND expires_at>? LIMIT 1",
            (int(user_id), did, now),
        ).fetchone()
        if still_active is None:
            conn.execute(
                "UPDATE devices SET active=0 WHERE channel_type='app_session' AND device_id=?",
                (did,),
            )

    def revoke_session(self, user_id: int, session_id: str) -> bool:
        now = time.time()
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT device_id FROM user_sessions WHERE id=? AND user_id=? AND revoked_at=0",
                (str(session_id), int(user_id)),
            ).fetchone()
            if not row:
                return False
            cur = conn.execute(
                "UPDATE user_sessions SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at=0",
                (now, str(session_id), int(user_id)),
            )
            revoked = cur.rowcount > 0
            if revoked:
                self._mark_app_session_device_offline_tx(conn, int(user_id), str(row["device_id"] or ""), now)
        if revoked:
            self.invalidate_session_cache(str(session_id))
            self._notify_session_revoked(int(user_id), str(session_id))
        return revoked

    def revoke_all_user_sessions(self, user_id: int, *, except_session_id: str = "") -> int:
        now = time.time()
        with self.db.tx(write=True) as conn:
            rows = conn.execute(
                "SELECT id FROM user_sessions WHERE user_id=? AND revoked_at=0",
                (int(user_id),),
            ).fetchall()
            target_sids = [str(r["id"]) for r in rows if str(r["id"]) != except_session_id]
            if except_session_id:
                conn.execute(
                    "UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND id!=? AND revoked_at=0",
                    (now, int(user_id), except_session_id),
                )
            else:
                conn.execute(
                    "UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND revoked_at=0",
                    (now, int(user_id)),
                )
                conn.execute(
                    "UPDATE users SET token_version=token_version+1, updated_at=? WHERE id=?",
                    (now, int(user_id)),
                )
        self.invalidate_user_cache(int(user_id))
        for sid in target_sids:
            self._notify_session_revoked(int(user_id), sid)
        return len(target_sids)

    def _notify_session_revoked(self, user_id: int, session_id: str) -> None:
        if self.hub is None:
            return
        try:
            self.hub.publish(
                "session_revoked",
                {"session_id": session_id, "user_id": int(user_id)},
                user_id=int(user_id),
                session_id=session_id,
            )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Passkey Ceremonies (WebAuthn Level 2/3)
    # ------------------------------------------------------------------

    def _create_challenge(self, purpose: str, user_id: int | None, meta: dict[str, Any]) -> tuple[str, str]:
        cid = "chg_" + secrets.token_urlsafe(16)
        challenge = b64url_encode(secrets.token_bytes(32))
        now = time.time()
        with self.db.tx(write=True) as conn:
            conn.execute("DELETE FROM auth_challenges WHERE expires_at<?", (now - 60,))
            conn.execute(
                "INSERT INTO auth_challenges(id, purpose, user_id, challenge, meta_json, expires_at, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    cid,
                    purpose,
                    int(user_id or 0),
                    challenge,
                    json.dumps(meta, ensure_ascii=False, separators=(",", ":")),
                    now + CHALLENGE_TTL_SECONDS,
                    now,
                ),
            )
        return cid, challenge

    def _consume_challenge(self, challenge_id: str, expected_purpose: str) -> dict[str, Any]:
        now = time.time()
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM auth_challenges WHERE id=? AND purpose=? AND expires_at>?",
                (str(challenge_id or "").strip(), expected_purpose, now),
            ).fetchone()
            if not row:
                raise WebAuthnError("认证挑战已过期或无效，请重试")
            conn.execute("DELETE FROM auth_challenges WHERE id=?", (row["id"],))
            data = dict(row)
            data["meta"] = json.loads(str(row["meta_json"] or "{}"))
            return data

    def begin_passkey_registration(
        self,
        *,
        rp_id: str,
        rp_name: str = "Poster",
        invite_code: str = "",
        bind_ticket: str = "",
        current_user: dict[str, Any] | None = None,
        username: str = "",
        display_name: str = "",
        authenticator_attachment: str = "",
    ) -> dict[str, Any]:
        exclude_ids: list[dict[str, Any]] = []
        meta: dict[str, Any] = {"rp_id": rp_id}
        user_id: int | None = None

        raw_ticket = str(bind_ticket or "").strip()
        raw_invite = str(invite_code or "").strip()
        raw_username = str(username or "").strip()

        resolved_user: dict[str, Any] | None = None
        if raw_ticket:
            tk = self.peek_invite(raw_ticket)
            if not tk or tk.get("purpose") != "bind_passkey":
                raise ValueError("通行密钥绑定票据无效或已过期")
            resolved_user = self.get_user(int(tk["target_user_id"]))
            if not resolved_user or resolved_user.get("status") != "active":
                raise ValueError("目标账号不可用")
            meta["bind_ticket_id"] = tk["id"]
        elif current_user is not None and not raw_invite and not raw_username:
            resolved_user = current_user

        if resolved_user is not None:
            user_id = int(resolved_user["id"])
            webauthn_uid = str(resolved_user["webauthn_user_handle"])
            uname = str(resolved_user["username"])
            dname = str(resolved_user["display_name"] or uname)
            with self.db.tx(write=False) as conn:
                for r in conn.execute("SELECT credential_id, transports FROM passkeys WHERE user_id=?", (user_id,)).fetchall():
                    exclude_ids.append({
                        "type": "public-key",
                        "id": str(r["credential_id"]),
                        "transports": json.loads(str(r["transports"] or '["internal"]')),
                    })
            meta["flow"] = "add_passkey"
        else:
            if raw_invite:
                inv = self.peek_invite(raw_invite)
                if not inv or inv.get("purpose") == "bind_passkey":
                    raise ValueError("邀请码无效或已过期")
                meta["invite_id"] = inv["id"]
                meta["invite_purpose"] = inv["purpose"]
                meta["invite_role"] = inv["role"]

                if inv["purpose"] == "recover_user":
                    target = self.get_user(int(inv["target_user_id"]))
                    if not target:
                        raise ValueError("待恢复账号不存在")
                    user_id = int(target["id"])
                    webauthn_uid = str(target["webauthn_user_handle"])
                    uname = str(target["username"])
                    dname = str(target["display_name"] or uname)
                    meta["flow"] = "recover"
                else:
                    uname = _normalize_username(username)
                    if not _USERNAME_RE.fullmatch(uname):
                        raise ValueError("用户名需为 2-32 位小写字母、数字或 ._- 且以字母或数字开头")
                    if self.get_user_by_username(uname):
                        raise ValueError(f"用户名已存在: {uname}")
                    dname = str(display_name or uname).strip()[:48] or uname
                    webauthn_uid = b64url_encode(secrets.token_bytes(32))
                    meta["flow"] = "signup"
                    meta["username"] = uname
                    meta["display_name"] = dname
                    meta["webauthn_user_handle"] = webauthn_uid
            else:
                is_first = self.user_count() == 0
                open_reg = self.allow_public_registration()
                if not is_first and not open_reg:
                    raise ValueError("当前未开放自主注册，请联系管理员获取邀请码")
                uname = _normalize_username(username)
                if not _USERNAME_RE.fullmatch(uname):
                    raise ValueError("用户名需为 2-32 位小写字母、数字或 ._- 且以字母或数字开头")
                if self.get_user_by_username(uname):
                    raise ValueError(f"用户名已存在: {uname}")
                dname = str(display_name or uname).strip()[:48] or uname
                webauthn_uid = b64url_encode(secrets.token_bytes(32))
                meta["flow"] = "signup_bootstrap" if is_first else "signup_open"
                meta["username"] = uname
                meta["display_name"] = dname
                meta["webauthn_user_handle"] = webauthn_uid

        auth_selection: dict[str, Any] = {
            "residentKey": "required",
            "requireResidentKey": True,
            "userVerification": "required",
        }
        att = str(authenticator_attachment or "").strip().lower()
        if att in ("platform", "cross-platform"):
            auth_selection["authenticatorAttachment"] = att

        meta["rp_id"] = str(rp_id or "").strip().lower()
        challenge_id, challenge = self._create_challenge("passkey_register", user_id, meta)
        return {
            "challenge_id": challenge_id,
            "publicKey": {
                "rp": {"id": rp_id, "name": rp_name or "Poster"},
                "user": {
                    "id": webauthn_uid,
                    "name": uname,
                    "displayName": dname,
                },
                "challenge": challenge,
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},    # ES256 (Apple Passkey default)
                    {"type": "public-key", "alg": -257},  # RS256 fallback
                ],
                "timeout": CHALLENGE_TTL_SECONDS * 1000,
                "attestation": "none",
                "excludeCredentials": exclude_ids,
                "authenticatorSelection": auth_selection,
            },
        }

    def finish_passkey_registration(
        self,
        *,
        challenge_id: str,
        credential: dict[str, Any],
        expected_origins: set[str],
        expected_rp_id: str,
        name: str = "",
        device_name: str = "",
        device_id: str = "",
        ip: str = "",
        user_agent: str = "",
        require_uv: bool = True,
    ) -> dict[str, Any]:
        chg = self._consume_challenge(challenge_id, "passkey_register")
        bound_rp_id = str((chg.get("meta") or {}).get("rp_id") or "").strip().lower()
        norm_expected_rp = str(expected_rp_id or "").strip().lower()
        if bound_rp_id and norm_expected_rp and bound_rp_id != norm_expected_rp:
            raise WebAuthnError("RP ID 与挑战签发域名不一致")
        effective_rp_id = bound_rp_id or norm_expected_rp
        resp = credential.get("response") or {}
        verified = verify_registration_response(
            client_data_json_b64=str(resp.get("clientDataJSON") or ""),
            attestation_object_b64=str(resp.get("attestationObject") or ""),
            expected_challenge=str(chg["challenge"]),
            expected_origins=expected_origins,
            expected_rp_id=effective_rp_id,
            require_uv=require_uv,
        )

        meta = chg["meta"]
        flow = str(meta.get("flow") or "")
        now = time.time()
        pk_id = "pk_" + secrets.token_urlsafe(12)
        pk_name = str(name or device_name or "Apple 通行密钥").strip()[:64] or "Apple 通行密钥"
        transports = credential.get("transports")
        if not isinstance(transports, list):
            transports = ["internal"]
        transports_json = json.dumps([str(t)[:24] for t in transports[:6]])
        reg_key_mutated: list[bool] = []

        with self.db.tx(write=True) as conn:
            if conn.execute("SELECT 1 FROM passkeys WHERE credential_id=?", (verified["credential_id"],)).fetchone():
                raise WebAuthnError("该通行密钥已绑定")

            if flow in ("signup", "signup_bootstrap", "signup_open"):
                is_first_user = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
                uname = str(meta["username"])
                dname = str(meta.get("display_name") or uname)
                handle = str(meta["webauthn_user_handle"])
                if conn.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
                    raise ValueError(f"用户名已存在: {uname}")
                if flow == "signup":
                    invite_id = str(meta.get("invite_id") or "")
                    if not self._consume_invite_tx(conn, invite_id):
                        raise ValueError("邀请码已被使用或已过期")
                    role = "admin" if (is_first_user or meta.get("invite_role") == "admin") else "member"
                else:
                    if is_first_user:
                        role = "admin"
                    else:
                        row_set = conn.execute(
                            "SELECT value FROM settings WHERE key='allow_public_registration'"
                        ).fetchone()
                        open_now = bool(
                            row_set and str(row_set["value"] or "").strip().lower() in ("1", "true", "yes", "on")
                        )
                        if not open_now:
                            msg = (
                                "管理员已完成初始化，当前未开放自主注册"
                                if flow == "signup_bootstrap"
                                else "管理员已关闭自主注册，请联系管理员获取邀请码"
                            )
                            raise ValueError(msg)
                        role = "member"
                cur = conn.execute(
                    "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (uname, dname, role, "active", handle, 1, now, now),
                )
                uid = int(cur.lastrowid)
                self._ensure_user_primary_key(conn, uid, uname, adopt_unowned=is_first_user, mutated=reg_key_mutated)
            elif flow == "recover":
                invite_id = str(meta.get("invite_id") or "")
                if not self._consume_invite_tx(conn, invite_id):
                    raise ValueError("恢复码已被使用或已过期")
                uid = int(chg["user_id"])
            elif flow == "add_passkey":
                bind_ticket_id = str(meta.get("bind_ticket_id") or "")
                if bind_ticket_id and not self._consume_invite_tx(conn, bind_ticket_id):
                    raise ValueError("通行密钥绑定票据已被使用或已过期")
                uid = int(chg["user_id"])
            else:
                raise WebAuthnError("未知注册流程")

            conn.execute(
                "INSERT INTO passkeys(id, user_id, name, credential_id, public_key_cose, sign_count, transports, backup_eligible, backup_state, aaguid, created_at, last_used_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    pk_id,
                    uid,
                    pk_name,
                    verified["credential_id"],
                    verified["public_key_cose"],
                    int(verified["sign_count"]),
                    transports_json,
                    1 if verified["backup_eligible"] else 0,
                    1 if verified["backup_state"] else 0,
                    verified["aaguid"],
                    now,
                    now,
                ),
            )
            user_row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            user = self._user_row_to_dict(user_row)

        if reg_key_mutated:
            with self._cache_lock:
                self._user_count_cache = None
                self._owner_uid_cache.clear()
            self._notify_keys_changed()

        if flow == "recover":
            self.revoke_all_user_sessions(user["id"])
            user = self.get_user(user["id"]) or user

        bundle = self.issue_session(
            user,
            auth_method="passkey",
            device_name=device_name or pk_name,
            device_id=device_id,
            ip=ip,
            user_agent=user_agent,
        )
        bundle["passkey"] = {
            "id": pk_id,
            "name": pk_name,
            "credential_id": verified["credential_id"],
            "backup_state": bool(verified["backup_state"]),
            "created_at": now,
        }
        return bundle

    def begin_passkey_login(self, *, rp_id: str, username: str = "") -> dict[str, Any]:
        # 始终签发无用户名可发现通行密钥（Discoverable Passkey）挑战，
        # 不再按匿名传入的 username 查库返回 allowCredentials，彻底杜绝用户名与 credential_id 枚举。
        _ = username
        challenge_id, challenge = self._create_challenge("passkey_login", None, {"rp_id": rp_id})
        pub: dict[str, Any] = {
            "challenge": challenge,
            "rpId": rp_id,
            "timeout": CHALLENGE_TTL_SECONDS * 1000,
            "userVerification": "required",
        }
        return {"challenge_id": challenge_id, "publicKey": pub}

    def finish_passkey_login(
        self,
        *,
        challenge_id: str,
        credential: dict[str, Any],
        expected_origins: set[str],
        expected_rp_id: str,
        device_name: str = "",
        device_id: str = "",
        ip: str = "",
        user_agent: str = "",
        require_uv: bool = True,
    ) -> dict[str, Any]:
        chg = self._consume_challenge(challenge_id, "passkey_login")
        cred_id = str(credential.get("rawId") or credential.get("id") or "").strip()
        if not cred_id:
            raise WebAuthnError("缺少 credential id")

        with self.db.tx(write=False) as conn:
            pk_row = conn.execute(
                "SELECT * FROM passkeys WHERE credential_id=?",
                (cred_id,),
            ).fetchone()
            if not pk_row:
                raise WebAuthnError("未找到对应的通行密钥")
            user_row = conn.execute(
                "SELECT * FROM users WHERE id=?",
                (int(pk_row["user_id"]),),
            ).fetchone()
            if not user_row or str(user_row["status"]) != "active":
                raise WebAuthnError("账号已停用或不存在")

        bound_rp_id = str((chg.get("meta") or {}).get("rp_id") or "").strip().lower()
        norm_expected_rp = str(expected_rp_id or "").strip().lower()
        if bound_rp_id and norm_expected_rp and bound_rp_id != norm_expected_rp:
            raise WebAuthnError("RP ID 与挑战签发域名不一致")
        effective_rp_id = bound_rp_id or norm_expected_rp
        resp = credential.get("response") or {}
        verified = verify_authentication_response(
            client_data_json_b64=str(resp.get("clientDataJSON") or ""),
            authenticator_data_b64=str(resp.get("authenticatorData") or ""),
            signature_b64=str(resp.get("signature") or ""),
            public_key_cose=bytes(pk_row["public_key_cose"]),
            stored_sign_count=int(pk_row["sign_count"] or 0),
            expected_challenge=str(chg["challenge"]),
            expected_origins=expected_origins,
            expected_rp_id=effective_rp_id,
            require_uv=require_uv,
        )

        now = time.time()
        with self.db.tx(write=True) as conn:
            conn.execute(
                "UPDATE passkeys SET sign_count=?, backup_eligible=?, backup_state=?, last_used_at=? WHERE id=?",
                (
                    int(verified["sign_count"]),
                    1 if verified["backup_eligible"] else 0,
                    1 if verified["backup_state"] else 0,
                    now,
                    str(pk_row["id"]),
                ),
            )

        user = self._user_row_to_dict(user_row)
        return self.issue_session(
            user,
            auth_method="passkey",
            device_name=device_name or str(pk_row["name"] or ""),
            device_id=device_id,
            ip=ip,
            user_agent=user_agent,
        )

    def list_passkeys(self, user_id: int) -> list[dict[str, Any]]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT id, name, credential_id, transports, backup_eligible, backup_state, aaguid, created_at, last_used_at "
                "FROM passkeys WHERE user_id=? ORDER BY created_at ASC",
                (int(user_id),),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                item["transports"] = json.loads(str(r["transports"] or "[]"))
                item["backup_eligible"] = bool(r["backup_eligible"])
                item["backup_state"] = bool(r["backup_state"])
                out.append(item)
            return out

    def rename_passkey(self, user_id: int, passkey_id: str, name: str) -> bool:
        clean = str(name or "").strip()[:64]
        if not clean:
            raise ValueError("通行密钥名称不能为空")
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "UPDATE passkeys SET name=? WHERE id=? AND user_id=?",
                (clean, str(passkey_id), int(user_id)),
            )
            return cur.rowcount > 0

    def delete_passkey(self, user_id: int, passkey_id: str, *, except_session_id: str = "") -> bool:
        with self.db.tx(write=True) as conn:
            cnt = int(conn.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (int(user_id),)).fetchone()[0])
            apple_cnt = int(
                conn.execute("SELECT COUNT(*) FROM apple_identities WHERE user_id=?", (int(user_id),)).fetchone()[0]
            )
            if cnt <= 1 and apple_cnt <= 0:
                raise ValueError("至少需要保留一把通行密钥或已绑定的 Apple ID，防止账号无法登录")
            cur = conn.execute(
                "DELETE FROM passkeys WHERE id=? AND user_id=?",
                (str(passkey_id), int(user_id)),
            )
            deleted = cur.rowcount > 0
        if deleted:
            self.revoke_all_user_sessions(int(user_id), except_session_id=except_session_id)
        return deleted

    # ------------------------------------------------------------------
    # Universal App Passkey Bridge (PKCE One-Time Auth Codes)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_valid_pkce_challenge(challenge: str) -> bool:
        c = str(challenge or "").strip()
        return 43 <= len(c) <= 128 and bool(re.fullmatch(r"[A-Za-z0-9_-]+", c))

    def issue_app_auth_code(
        self,
        bundle: dict[str, Any],
        *,
        pkce_challenge: str,
        redirect_uri: str = "poster://auth/callback",
        ttl_seconds: int = 60,
    ) -> str:
        """Issue a single-use PKCE-bound auth code for ASWebAuthenticationSession callback."""
        clean_challenge = str(pkce_challenge or "").strip()
        if not self._is_valid_pkce_challenge(clean_challenge):
            raise ValueError("无效的 PKCE code_challenge")
        clean_redirect = str(redirect_uri or "").strip()
        if clean_redirect != "poster://auth/callback":
            raise ValueError("不支持的回调地址")
        user_obj = bundle.get("user") if isinstance(bundle, dict) else None
        uid = int((user_obj or {}).get("id") or 0)
        sid = str((bundle or {}).get("session_id") or "").strip()
        if uid <= 0 or not sid:
            raise ValueError("无效的会话数据，无法签发授权码")
        raw_code = "pac_" + secrets.token_urlsafe(32)
        code_hash = _sha256_hex(raw_code)
        now = time.time()
        exp = now + max(15, min(int(ttl_seconds), 180))
        bundle_json = json.dumps(bundle, ensure_ascii=False)
        with self.db.tx(write=True) as conn:
            conn.execute("DELETE FROM auth_codes WHERE expires_at < ? OR used_at > 0", (now - 300,))
            conn.execute(
                "INSERT INTO auth_codes(code_hash, user_id, session_id, bundle_json, pkce_challenge, redirect_uri, expires_at, used_at, created_at) "
                "VALUES (?,?,?,?,?,?,?,0,?)",
                (code_hash, uid, sid, bundle_json, clean_challenge, clean_redirect, exp, now),
            )
        return raw_code

    def exchange_app_auth_code(
        self,
        code: str,
        *,
        code_verifier: str,
        redirect_uri: str = "poster://auth/callback",
    ) -> dict[str, Any]:
        """Atomically redeem a PKCE one-time auth code into its full PosterAuthBundle."""
        clean_code = str(code or "").strip()
        clean_verifier = str(code_verifier or "").strip()
        clean_redirect = str(redirect_uri or "poster://auth/callback").strip()
        if not clean_code or not (43 <= len(clean_verifier) <= 128):
            raise ValueError("授权码或 PKCE 校验参数无效")
        expected_challenge = b64url_encode(hashlib.sha256(clean_verifier.encode("ascii")).digest())
        code_hash = _sha256_hex(clean_code)
        now = time.time()
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT user_id, session_id, bundle_json, pkce_challenge, redirect_uri, expires_at, used_at "
                "FROM auth_codes WHERE code_hash=?",
                (code_hash,),
            ).fetchone()
            if not row:
                raise ValueError("一次性授权码无效或已失效")
            if float(row["used_at"] or 0) > 0:
                raise ValueError("一次性授权码已被使用")
            if float(row["expires_at"] or 0) <= now:
                conn.execute("DELETE FROM auth_codes WHERE code_hash=?", (code_hash,))
                raise ValueError("一次性授权码已过期，请重新验证")
            if str(row["redirect_uri"] or "") != clean_redirect:
                raise ValueError("回调地址不匹配")
            if not hmac.compare_digest(str(row["pkce_challenge"] or ""), expected_challenge):
                raise ValueError("PKCE 校验失败")
            conn.execute("UPDATE auth_codes SET used_at=? WHERE code_hash=?", (now, code_hash))
            bundle_raw = str(row["bundle_json"] or "")
        try:
            bundle = json.loads(bundle_raw)
        except Exception as exc:
            raise ValueError("授权会话数据损坏") from exc
        if not isinstance(bundle, dict):
            raise ValueError("授权会话数据无效")
        return bundle

    # ------------------------------------------------------------------
    # Zero-Config Sign in with Apple (RS256 JWKS)
    # ------------------------------------------------------------------

    @staticmethod
    def apple_signin_enabled() -> bool:
        raw = os.getenv("POSTER_APPLE_SIGNIN_ENABLED", "1").strip().lower()
        return raw not in {"0", "false", "no", "off", "disabled"}

    def list_apple_identities(self, user_id: int) -> list[dict[str, Any]]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT id, apple_sub, email, display_name, created_at, last_used_at "
                "FROM apple_identities WHERE user_id=? ORDER BY id ASC",
                (int(user_id),),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for r in rows:
            sub = str(r["apple_sub"] or "")
            masked_sub = (sub[:6] + "..." + sub[-4:]) if len(sub) > 12 else sub
            result.append({
                "id": int(r["id"]),
                "apple_sub_hint": masked_sub,
                "email": str(r["email"] or ""),
                "display_name": str(r["display_name"] or ""),
                "created_at": float(r["created_at"] or 0),
                "last_used_at": float(r["last_used_at"] or 0),
            })
        return result

    def delete_apple_identity(self, user_id: int, identity_id: int, *, except_session_id: str = "") -> bool:
        uid = int(user_id)
        with self.db.tx(write=True) as conn:
            apple_cnt = int(conn.execute("SELECT COUNT(*) FROM apple_identities WHERE user_id=?", (uid,)).fetchone()[0])
            pk_cnt = int(conn.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (uid,)).fetchone()[0])
            row = conn.execute("SELECT password_hash FROM users WHERE id=?", (uid,)).fetchone()
            has_pwd = bool(row and str(row["password_hash"] or "").strip()) and self.allow_password_login()
            if apple_cnt <= 1 and pk_cnt <= 0 and not has_pwd:
                raise ValueError("解绑 Apple ID 前请先绑定一把通行密钥，防止账号无法登录")
            cur = conn.execute(
                "DELETE FROM apple_identities WHERE id=? AND user_id=?",
                (int(identity_id), uid),
            )
            deleted = cur.rowcount > 0
        if deleted:
            self.revoke_all_user_sessions(uid, except_session_id=except_session_id)
        return deleted

    def _derive_unique_apple_username_tx(self, conn, preferred_username: str, email: str) -> str:
        raw_pref = _normalize_username(preferred_username)
        if raw_pref:
            if not _USERNAME_RE.fullmatch(raw_pref):
                raise ValueError("用户名需为 2-32 位小写字母、数字或 ._- 且以字母或数字开头")
            if conn.execute("SELECT 1 FROM users WHERE username=?", (raw_pref,)).fetchone():
                raise ValueError(f"用户名已存在: {raw_pref}")
            return raw_pref
        base = ""
        if email and "@" in email:
            local = email.split("@", 1)[0].lower()
            cleaned = re.sub(r"[^a-z0-9._-]+", "", local).strip("._-")
            if len(cleaned) >= 2 and cleaned[0].isalnum():
                base = cleaned[:24]
        if not base:
            base = "apple_" + secrets.token_hex(3)
        candidate = base[:32]
        for idx in range(1, 50):
            if _USERNAME_RE.fullmatch(candidate) and not conn.execute("SELECT 1 FROM users WHERE username=?", (candidate,)).fetchone():
                return candidate
            suffix = f"_{secrets.token_hex(2)}" if idx > 1 else f"_{secrets.token_hex(2)}"
            candidate = (base[: 32 - len(suffix)] + suffix)
        return "apple_" + secrets.token_hex(6)

    def authenticate_apple_id(
        self,
        *,
        identity_token: str,
        raw_nonce: str,
        username: str = "",
        display_name: str = "",
        invite_code: str = "",
        bind_user_id: int | None = None,
        require_username: bool = False,
        device_name: str = "",
        device_id: str = "",
        ip: str = "",
        user_agent: str = "",
    ) -> dict[str, Any]:
        if not self.apple_signin_enabled():
            raise ValueError("当前服务端已关闭 Apple 登录")
        claims = verify_apple_identity_token(identity_token, raw_nonce=raw_nonce)
        apple_sub = str(claims["sub"])
        email = str(claims.get("email") or "").strip()[:160]
        clean_dname = str(display_name or "").strip()[:48]
        now = time.time()

        # 已登录用户主动绑定 Apple ID
        if bind_user_id is not None:
            uid = int(bind_user_id)
            with self.db.tx(write=True) as conn:
                user_row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                if not user_row or str(user_row["status"]) != "active":
                    raise ValueError("当前账号不可用")
                existing = conn.execute(
                    "SELECT id, user_id FROM apple_identities WHERE apple_sub=?",
                    (apple_sub,),
                ).fetchone()
                if existing:
                    if int(existing["user_id"]) != uid:
                        raise ValueError("该 Apple ID 已绑定其他账号")
                    conn.execute(
                        "UPDATE apple_identities SET email=CASE WHEN ?!='' THEN ? ELSE email END, "
                        "display_name=CASE WHEN ?!='' THEN ? ELSE display_name END, last_used_at=? WHERE id=?",
                        (email, email, clean_dname, clean_dname, now, int(existing["id"])),
                    )
                else:
                    conn.execute(
                        "INSERT INTO apple_identities(user_id, apple_sub, email, display_name, created_at, last_used_at) "
                        "VALUES (?,?,?,?,?,?)",
                        (uid, apple_sub, email, clean_dname, now, now),
                    )
            return {
                "ok": True,
                "bound": True,
                "apple_identities": self.list_apple_identities(uid),
            }

        # 检查是否已绑定现有账号 → 直接登录
        with self.db.tx(write=True) as conn:
            ident = conn.execute(
                "SELECT id, user_id FROM apple_identities WHERE apple_sub=?",
                (apple_sub,),
            ).fetchone()
            if ident:
                user_row = conn.execute("SELECT * FROM users WHERE id=?", (int(ident["user_id"]),)).fetchone()
                if not user_row or str(user_row["status"]) != "active":
                    raise ValueError("该账号已被停用或不存在")
                conn.execute(
                    "UPDATE apple_identities SET email=CASE WHEN ?!='' THEN ? ELSE email END, last_used_at=? WHERE id=?",
                    (email, email, now, int(ident["id"])),
                )
                user_dict = self._user_row_to_dict(user_row)
            else:
                user_dict = None

        if user_dict is not None:
            bundle = self.issue_session(
                user_dict,
                auth_method="apple",
                device_name=device_name,
                device_id=device_id,
                ip=ip,
                user_agent=user_agent,
            )
            bundle["is_new_user"] = False
            return bundle

        # 未绑定的 Apple ID：按服务端注册准入规则创建、签发待起名票据或恢复账号
        raw_invite = str(invite_code or "").strip()
        clean_username_input = _normalize_username(username)
        apple_key_mutated: list[bool] = []
        with self.db.tx(write=True) as conn:
            if raw_invite:
                inv = conn.execute(
                    "SELECT * FROM auth_invites WHERE code_hash=? AND used_at=0 AND expires_at>?",
                    (_sha256_hex(raw_invite), now),
                ).fetchone()
                if not inv or str(inv["purpose"]) == "bind_passkey":
                    raise ValueError("邀请码无效或已过期")
                if str(inv["purpose"]) == "recover_user":
                    if not self._consume_invite_tx(conn, str(inv["id"])):
                        raise ValueError("邀请码已被使用或已过期")
                    target = conn.execute("SELECT * FROM users WHERE id=?", (int(inv["target_user_id"]),)).fetchone()
                    if not target or str(target["status"]) != "active":
                        raise ValueError("待恢复账号不可用")
                    target_uid = int(target["id"])
                    conn.execute(
                        "INSERT INTO apple_identities(user_id, apple_sub, email, display_name, created_at, last_used_at) "
                        "VALUES (?,?,?,?,?,?)",
                        (target_uid, apple_sub, email, clean_dname, now, now),
                    )
                    user_dict = self._user_row_to_dict(target)
                    is_new_user = False
                elif require_username and not clean_username_input:
                    role = "admin" if str(inv["role"]) == "admin" else "member"
                    suggested = self._derive_unique_apple_username_tx(conn, "", email)
                    signup_token = "ast_" + secrets.token_urlsafe(24)
                    meta = {
                        "apple_sub": apple_sub,
                        "email": email,
                        "display_name": clean_dname,
                        "role": role,
                        "adopt_unowned": (role == "admin"),
                        "is_first_admin": False,
                        "invite_id": str(inv["id"]),
                    }
                    conn.execute("DELETE FROM auth_challenges WHERE purpose='apple_signup' AND expires_at<=?", (now,))
                    conn.execute(
                        "INSERT INTO auth_challenges(id, purpose, user_id, challenge, meta_json, expires_at, created_at) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (signup_token, "apple_signup", 0, _sha256_hex(signup_token), json.dumps(meta, ensure_ascii=False), now + 300.0, now),
                    )
                    return {
                        "ok": True,
                        "needs_username": True,
                        "signup_token": signup_token,
                        "suggested_username": suggested,
                        "display_name": clean_dname,
                        "is_first_admin": False,
                    }
                else:
                    if not self._consume_invite_tx(conn, str(inv["id"])):
                        raise ValueError("邀请码已被使用或已过期")
                    role = "admin" if str(inv["role"]) == "admin" else "member"
                    uname = self._derive_unique_apple_username_tx(conn, username, email)
                    eff_dname = clean_dname or uname
                    handle = b64url_encode(secrets.token_bytes(32))
                    cur = conn.execute(
                        "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                        "VALUES (?,?,?,'active',?,1,?,?)",
                        (uname, eff_dname, role, handle, now, now),
                    )
                    new_uid = int(cur.lastrowid)
                    self._ensure_user_primary_key(conn, new_uid, uname, adopt_unowned=(role == "admin"), mutated=apple_key_mutated)
                    conn.execute(
                        "INSERT INTO apple_identities(user_id, apple_sub, email, display_name, created_at, last_used_at) "
                        "VALUES (?,?,?,?,?,?)",
                        (new_uid, apple_sub, email, eff_dname, now, now),
                    )
                    user_dict = self._user_row_to_dict(
                        conn.execute("SELECT * FROM users WHERE id=?", (new_uid,)).fetchone()
                    )
                    is_new_user = True
            else:
                existing_users = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
                if existing_users == 0:
                    role = "admin"
                    adopt_unowned = True
                    is_first_admin = True
                elif self.allow_public_registration():
                    role = "member"
                    adopt_unowned = False
                    is_first_admin = False
                else:
                    raise ValueError("该 Apple ID 尚未绑定账号，请联系管理员或先在账号设置中绑定")

                if require_username and not clean_username_input:
                    suggested = self._derive_unique_apple_username_tx(conn, "", email)
                    signup_token = "ast_" + secrets.token_urlsafe(24)
                    meta = {
                        "apple_sub": apple_sub,
                        "email": email,
                        "display_name": clean_dname,
                        "role": role,
                        "adopt_unowned": adopt_unowned,
                        "is_first_admin": is_first_admin,
                        "invite_id": "",
                    }
                    conn.execute("DELETE FROM auth_challenges WHERE purpose='apple_signup' AND expires_at<=?", (now,))
                    conn.execute(
                        "INSERT INTO auth_challenges(id, purpose, user_id, challenge, meta_json, expires_at, created_at) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (signup_token, "apple_signup", 0, _sha256_hex(signup_token), json.dumps(meta, ensure_ascii=False), now + 300.0, now),
                    )
                    return {
                        "ok": True,
                        "needs_username": True,
                        "signup_token": signup_token,
                        "suggested_username": suggested,
                        "display_name": clean_dname,
                        "is_first_admin": is_first_admin,
                    }

                uname = self._derive_unique_apple_username_tx(conn, username, email)
                eff_dname = clean_dname or uname
                handle = b64url_encode(secrets.token_bytes(32))
                cur = conn.execute(
                    "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                    "VALUES (?,?,?,'active',?,1,?,?)",
                    (uname, eff_dname, role, handle, now, now),
                )
                new_uid = int(cur.lastrowid)
                self._ensure_user_primary_key(conn, new_uid, uname, adopt_unowned=adopt_unowned, mutated=apple_key_mutated)
                conn.execute(
                    "INSERT INTO apple_identities(user_id, apple_sub, email, display_name, created_at, last_used_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (new_uid, apple_sub, email, eff_dname, now, now),
                )
                user_dict = self._user_row_to_dict(
                    conn.execute("SELECT * FROM users WHERE id=?", (new_uid,)).fetchone()
                )
                is_new_user = True

        if is_new_user or apple_key_mutated:
            with self._cache_lock:
                self._user_count_cache = None
                self._owner_uid_cache.clear()
            self._notify_keys_changed()

        bundle = self.issue_session(
            user_dict,
            auth_method="apple",
            device_name=device_name,
            device_id=device_id,
            ip=ip,
            user_agent=user_agent,
        )
        bundle["is_new_user"] = is_new_user
        return bundle

    def complete_apple_signup(
        self,
        *,
        signup_token: str,
        username: str,
        display_name: str = "",
        device_name: str = "",
        device_id: str = "",
        ip: str = "",
        user_agent: str = "",
    ) -> dict[str, Any]:
        """Finish two-step Apple Sign In registration after the user picks a username."""
        if not self.apple_signin_enabled():
            raise ValueError("当前服务端已关闭 Apple 登录")
        clean_token = str(signup_token or "").strip()
        if not clean_token:
            raise ValueError("缺少注册票据，请重新通过 Apple 登录")
        uname = _normalize_username(username)
        if not _USERNAME_RE.fullmatch(uname):
            raise ValueError("用户名需为 2-32 位小写字母、数字或 ._- 且以字母或数字开头")
        now = time.time()
        signup_key_mutated: list[bool] = []
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT id, meta_json, expires_at FROM auth_challenges WHERE id=? AND purpose='apple_signup'",
                (clean_token,),
            ).fetchone()
            if not row:
                raise ValueError("注册票据无效或已使用，请重新通过 Apple 登录")
            if float(row["expires_at"] or 0) <= now:
                conn.execute("DELETE FROM auth_challenges WHERE id=?", (clean_token,))
                raise ValueError("注册票据已过期，请重新通过 Apple 登录")
            meta = json.loads(str(row["meta_json"] or "{}"))
            apple_sub = str(meta.get("apple_sub") or "").strip()
            email = str(meta.get("email") or "").strip()[:160]
            saved_dname = str(meta.get("display_name") or "").strip()[:48]
            eff_dname = str(display_name or "").strip()[:48] or saved_dname or uname
            invite_id = str(meta.get("invite_id") or "").strip()
            role = "admin" if str(meta.get("role") or "") == "admin" else "member"
            adopt_unowned = bool(meta.get("adopt_unowned"))

            if not apple_sub:
                conn.execute("DELETE FROM auth_challenges WHERE id=?", (clean_token,))
                raise ValueError("注册票据损坏，请重新通过 Apple 登录")

            # 用户名已被占用时不销毁票据，允许用户直接更换用户名重试
            if conn.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
                raise ValueError(f"用户名已存在: {uname}")

            if conn.execute("SELECT 1 FROM apple_identities WHERE apple_sub=?", (apple_sub,)).fetchone():
                conn.execute("DELETE FROM auth_challenges WHERE id=?", (clean_token,))
                raise ValueError("该 Apple ID 已完成绑定，请直接重新登录")

            if invite_id:
                if not self._consume_invite_tx(conn, invite_id):
                    conn.execute("DELETE FROM auth_challenges WHERE id=?", (clean_token,))
                    raise ValueError("邀请码已被使用或已过期")
            else:
                existing_users = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
                if existing_users == 0:
                    role = "admin"
                    adopt_unowned = True
                elif self.allow_public_registration():
                    role = "member"
                    adopt_unowned = False
                else:
                    conn.execute("DELETE FROM auth_challenges WHERE id=?", (clean_token,))
                    raise ValueError("服务端已关闭自助注册，请联系管理员")

            handle = b64url_encode(secrets.token_bytes(32))
            cur = conn.execute(
                "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                "VALUES (?,?,?,'active',?,1,?,?)",
                (uname, eff_dname, role, handle, now, now),
            )
            new_uid = int(cur.lastrowid)
            self._ensure_user_primary_key(conn, new_uid, uname, adopt_unowned=adopt_unowned, mutated=signup_key_mutated)
            conn.execute(
                "INSERT INTO apple_identities(user_id, apple_sub, email, display_name, created_at, last_used_at) "
                "VALUES (?,?,?,?,?,?)",
                (new_uid, apple_sub, email, eff_dname, now, now),
            )
            conn.execute("DELETE FROM auth_challenges WHERE id=?", (clean_token,))
            user_dict = self._user_row_to_dict(
                conn.execute("SELECT * FROM users WHERE id=?", (new_uid,)).fetchone()
            )

        with self._cache_lock:
            self._user_count_cache = None
            self._owner_uid_cache.clear()
        if signup_key_mutated:
            self._notify_keys_changed()

        bundle = self.issue_session(
            user_dict,
            auth_method="apple",
            device_name=device_name,
            device_id=device_id,
            ip=ip,
            user_agent=user_agent,
        )
        bundle["is_new_user"] = True
        return bundle

    # ------------------------------------------------------------------
    # Multi-Device Preferences Sync (including global Quiet Hours)
    # ------------------------------------------------------------------

    def get_preferences(self, user_id: int) -> dict[str, Any]:
        uid = int(user_id)
        now = time.monotonic()
        with self._cache_lock:
            cached = self._prefs_cache.get(uid)
            if cached is not None and (now - cached[0]) < self._cache_ttl:
                return {"preferences": dict(cached[1]["preferences"]), "revs": dict(cached[1]["revs"])}
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT pref_key, value_json, rev, updated_at FROM user_preferences WHERE user_id=?",
                (uid,),
            ).fetchall()
            prefs: dict[str, Any] = {}
            revs: dict[str, int] = {}
            for r in rows:
                try:
                    prefs[str(r["pref_key"])] = json.loads(str(r["value_json"]))
                except Exception:
                    continue
                revs[str(r["pref_key"])] = int(r["rev"] or 1)
            snap = {"preferences": prefs, "revs": revs}
        with self._cache_lock:
            if len(self._prefs_cache) > 256:
                self._prefs_cache.clear()
            self._prefs_cache[uid] = (now, snap)
        return {"preferences": dict(prefs), "revs": dict(revs)}

    def patch_preferences(
        self,
        user_id: int,
        updates: dict[str, Any],
        *,
        origin_device_id: str = "",
    ) -> dict[str, Any]:
        if not isinstance(updates, dict):
            raise ValueError("preferences 须为 JSON 对象")
        clean_updates: dict[str, Any] = {}
        for k, v in updates.items():
            key = str(k).strip()
            if key not in SYNCABLE_PREFERENCE_KEYS:
                continue
            clean_updates[key] = v
        if not clean_updates:
            return self.get_preferences(user_id)

        now = time.time()
        changed: dict[str, Any] = {}
        with self.db.tx(write=True) as conn:
            for key, val in clean_updates.items():
                val_json = json.dumps(val, ensure_ascii=False, separators=(",", ":"))
                existing = conn.execute(
                    "SELECT value_json, rev FROM user_preferences WHERE user_id=? AND pref_key=?",
                    (int(user_id), key),
                ).fetchone()
                if existing and str(existing["value_json"]) == val_json:
                    continue
                next_rev = (int(existing["rev"]) + 1) if existing else 1
                conn.execute(
                    "INSERT INTO user_preferences(user_id, pref_key, value_json, rev, updated_at, updated_by_device) "
                    "VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(user_id, pref_key) DO UPDATE SET value_json=excluded.value_json, "
                    "rev=excluded.rev, updated_at=excluded.updated_at, updated_by_device=excluded.updated_by_device",
                    (int(user_id), key, val_json, next_rev, now, str(origin_device_id or "")[:80]),
                )
                changed[key] = val

        if changed:
            with self._cache_lock:
                self._prefs_cache.pop(int(user_id), None)
            self.append_sync_event(
                user_id=int(user_id),
                owner_key_id=0,
                entity_type="preference",
                entity_id="preferences",
                op="upsert",
                payload={"preferences": changed},
                origin_device_id=origin_device_id,
            )
        return self.get_preferences(user_id)

    def get_global_quiet_hours(self, user_id: int) -> tuple[bool, str, str]:
        prefs = self.get_preferences(user_id)["preferences"]
        enabled = bool(prefs.get("quiet_hours_enabled", False))
        start = str(prefs.get("quiet_hours_start") or "").strip()
        end = str(prefs.get("quiet_hours_end") or "").strip()
        return enabled, start, end

    def get_user_timezone(self, user_id: int) -> str:
        prefs = self.get_preferences(user_id)["preferences"]
        return str(prefs.get("timezone") or "").strip()[:64]

    # ------------------------------------------------------------------
    # Multi-Device Viewing History Sync
    # ------------------------------------------------------------------

    def list_view_history(self, user_id: int, limit: int = VIEW_HISTORY_MAX_ENTRIES) -> list[dict[str, Any]]:
        cap = max(1, min(VIEW_HISTORY_MAX_ENTRIES, int(limit)))
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT item_id AS id, message_id, kind, card_key, channel, title, subtitle, summary, image, starred, viewed_at, "
                "read_page, read_ratio, read_full_text, read_anchor, read_updated_at "
                "FROM user_view_history WHERE user_id=? ORDER BY viewed_at DESC LIMIT ?",
                (int(user_id), cap),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                item["starred"] = bool(r["starred"])
                item["read_page"] = int(r["read_page"] or 0)
                item["read_ratio"] = float(r["read_ratio"] or 0.0)
                item["read_full_text"] = bool(r["read_full_text"])
                item["read_anchor"] = str(r["read_anchor"] or "")
                item["read_updated_at"] = float(r["read_updated_at"] or 0.0)
                out.append(item)
            return out

    def record_view_history(
        self,
        user_id: int,
        item: dict[str, Any],
        *,
        origin_device_id: str = "",
    ) -> dict[str, Any]:
        kind = "live_card" if str(item.get("kind") or "") == "live_card" else "message"
        msg_id = int(item.get("message_id") or 0)
        card_key = str(item.get("card_key") or "").strip()[:80]
        item_id = str(item.get("id") or "").strip()
        if not item_id:
            item_id = f"card:{card_key}" if (kind == "live_card" and card_key) else f"msg:{msg_id}"
        if not item_id or item_id in ("msg:0", "card:"):
            raise ValueError("无效的查看历史条目")
        viewed_at = float(item.get("viewed_at") or time.time())
        has_progress = any(
            k in item and item[k] is not None
            for k in ("read_page", "read_ratio", "read_full_text", "read_anchor", "read_updated_at")
        )
        try:
            read_page = max(0, min(999, int(item.get("read_page") or 0)))
        except (TypeError, ValueError):
            read_page = 0
        try:
            read_ratio = round(max(0.0, min(1.0, float(item.get("read_ratio") or 0.0))), 4)
        except (TypeError, ValueError):
            read_ratio = 0.0
        read_full_text = bool(item.get("read_full_text", False))
        read_anchor = str(item.get("read_anchor") or "").strip()[:64]
        try:
            raw_read_ts = float(item.get("read_updated_at") or 0.0)
        except (TypeError, ValueError):
            raw_read_ts = 0.0
        read_updated_at = raw_read_ts if raw_read_ts > 0 else (viewed_at if has_progress else 0.0)
        record = {
            "id": item_id[:96],
            "message_id": msg_id,
            "kind": kind,
            "card_key": card_key,
            "channel": str(item.get("channel") or "")[:64],
            "title": str(item.get("title") or "")[:160],
            "subtitle": str(item.get("subtitle") or "")[:160],
            "summary": str(item.get("summary") or "")[:160],
            "image": str(item.get("image") or "")[:300],
            "starred": bool(item.get("starred", False)),
            "viewed_at": viewed_at,
            "read_page": read_page,
            "read_ratio": read_ratio,
            "read_full_text": read_full_text,
            "read_anchor": read_anchor,
            "read_updated_at": read_updated_at,
        }
        with self.db.tx(write=True) as conn:
            if has_progress:
                # 仅当新上报的 read_updated_at 不早于库中已有进度时间时才覆写，彻底防多端并发/乱序回退。
                progress_update = (
                    "read_page=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_page ELSE user_view_history.read_page END, "
                    "read_ratio=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_ratio ELSE user_view_history.read_ratio END, "
                    "read_full_text=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_full_text ELSE user_view_history.read_full_text END, "
                    "read_anchor=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_anchor ELSE user_view_history.read_anchor END, "
                    "read_updated_at=MAX(user_view_history.read_updated_at, excluded.read_updated_at)"
                )
            else:
                progress_update = (
                    "read_page=user_view_history.read_page, read_ratio=user_view_history.read_ratio, "
                    "read_full_text=user_view_history.read_full_text, "
                    "read_anchor=user_view_history.read_anchor, read_updated_at=user_view_history.read_updated_at"
                )
            conn.execute(
                "INSERT INTO user_view_history(user_id, item_id, message_id, kind, card_key, channel, title, subtitle, summary, image, starred, viewed_at, read_page, read_ratio, read_full_text, read_anchor, read_updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(user_id, item_id) DO UPDATE SET "
                "message_id=excluded.message_id, kind=excluded.kind, card_key=excluded.card_key, channel=excluded.channel, "
                "title=excluded.title, subtitle=excluded.subtitle, summary=excluded.summary, image=excluded.image, "
                f"starred=excluded.starred, viewed_at=MAX(user_view_history.viewed_at, excluded.viewed_at), {progress_update}",
                (
                    int(user_id),
                    record["id"],
                    record["message_id"],
                    record["kind"],
                    record["card_key"],
                    record["channel"],
                    record["title"],
                    record["subtitle"],
                    record["summary"],
                    record["image"],
                    1 if record["starred"] else 0,
                    record["viewed_at"],
                    record["read_page"],
                    record["read_ratio"],
                    1 if record["read_full_text"] else 0,
                    record["read_anchor"],
                    record["read_updated_at"],
                ),
            )
            saved = conn.execute(
                "SELECT read_page, read_ratio, read_full_text, read_anchor, read_updated_at, viewed_at "
                "FROM user_view_history WHERE user_id=? AND item_id=?",
                (int(user_id), record["id"]),
            ).fetchone()
            if saved is not None:
                record["read_page"] = int(saved["read_page"] or 0)
                record["read_ratio"] = float(saved["read_ratio"] or 0.0)
                record["read_full_text"] = bool(saved["read_full_text"])
                record["read_anchor"] = str(saved["read_anchor"] or "")
                record["read_updated_at"] = float(saved["read_updated_at"] or 0.0)
                record["viewed_at"] = float(saved["viewed_at"])
            conn.execute(
                "DELETE FROM user_view_history WHERE user_id=? AND item_id NOT IN ("
                "SELECT item_id FROM user_view_history WHERE user_id=? ORDER BY viewed_at DESC LIMIT ?)",
                (int(user_id), int(user_id), VIEW_HISTORY_MAX_ENTRIES),
            )
        self.append_sync_event(
            user_id=int(user_id),
            owner_key_id=0,
            entity_type="view_history",
            entity_id=record["id"],
            op="upsert",
            payload={"item": record},
            origin_device_id=origin_device_id,
        )
        return record

    def remove_view_history(self, user_id: int, item_id: str, *, origin_device_id: str = "") -> bool:
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM user_view_history WHERE user_id=? AND item_id=?",
                (int(user_id), str(item_id)),
            )
            deleted = cur.rowcount > 0
        if deleted:
            self.append_sync_event(
                user_id=int(user_id),
                owner_key_id=0,
                entity_type="view_history",
                entity_id=str(item_id),
                op="delete",
                payload={"id": str(item_id)},
                origin_device_id=origin_device_id,
            )
        return deleted

    def clear_view_history(self, user_id: int, *, origin_device_id: str = "") -> int:
        with self.db.tx(write=True) as conn:
            cur = conn.execute("DELETE FROM user_view_history WHERE user_id=?", (int(user_id),))
            deleted = cur.rowcount
        self.append_sync_event(
            user_id=int(user_id),
            owner_key_id=0,
            entity_type="view_history",
            entity_id="all",
            op="clear",
            payload={},
            origin_device_id=origin_device_id,
        )
        return deleted

    def purge_view_history_for_message(self, message_id: int = 0, card_key: str = "") -> int:
        """删除消息或实时卡时级联清理服务端查看历史，防止其他设备拉回僵尸记录。"""
        mid = int(message_id or 0)
        ck = str(card_key or "").strip()
        if mid <= 0 and not ck:
            return 0
        with self.db.tx(write=True) as conn:
            if mid > 0 and ck:
                cur = conn.execute(
                    "DELETE FROM user_view_history WHERE message_id=? OR card_key=?",
                    (mid, ck),
                )
            elif mid > 0:
                cur = conn.execute("DELETE FROM user_view_history WHERE message_id=?", (mid,))
            else:
                cur = conn.execute("DELETE FROM user_view_history WHERE card_key=?", (ck,))
            return cur.rowcount

    def purge_view_history_for_channels(
        self,
        channel_ids: list[str],
        *,
        user_id: int | None = None,
        clear_messages: bool = True,
        clear_live_cards: bool = True,
    ) -> int:
        if not channel_ids or (not clear_messages and not clear_live_cards):
            return 0
        ph = ",".join("?" for _ in channel_ids)
        params: list[Any] = list(channel_ids)
        if clear_messages and clear_live_cards:
            kind_clause = ""
        elif clear_messages:
            kind_clause = " AND kind='message'"
        else:
            kind_clause = " AND kind='live_card'"
        user_clause = ""
        if user_id is not None and int(user_id) > 0:
            user_clause = " AND user_id=?"
            params.append(int(user_id))
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                f"DELETE FROM user_view_history WHERE channel IN ({ph}){kind_clause}{user_clause}",
                params,
            )
            return cur.rowcount

    # ------------------------------------------------------------------
    # Persistent Delta Sync Log (sync_events)
    # ------------------------------------------------------------------

    def latest_sync_seq(self, *, user_id: int | None = None, owner_key_id: int | None = None) -> int:
        with self.db.tx(write=False) as conn:
            if user_id and int(user_id) > 0:
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM sync_events WHERE user_id=? OR (user_id=0 AND entity_type='channel')",
                    (int(user_id),),
                ).fetchone()
            elif owner_key_id is not None and int(owner_key_id) > 0:
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM sync_events WHERE owner_key_id=? OR (owner_key_id=0 AND entity_type='channel')",
                    (int(owner_key_id),),
                ).fetchone()
            else:
                row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM sync_events").fetchone()
            return int(row[0] if row else 0)

    def publish_sync_event(
        self,
        event_obj: dict[str, Any],
        *,
        user_id: int = 0,
        owner_key_id: int = 0,
    ) -> None:
        if self.hub is None or not event_obj:
            return
        uid = int(user_id or 0)
        oid = int(owner_key_id or 0)
        try:
            is_global_channel = (str(event_obj.get("entity_type") or "") == "channel" and uid == 0 and oid == 0)
            self.hub.publish(
                "sync_delta",
                event_obj,
                owner_key_id=(oid if oid > 0 else None),
                user_id=(uid if uid > 0 else None),
                broadcast=is_global_channel,
            )
        except Exception:
            pass

    def append_sync_event(
        self,
        *,
        user_id: int = 0,
        owner_key_id: int = 0,
        entity_type: str,
        entity_id: str,
        op: str,
        payload: dict[str, Any],
        origin_device_id: str = "",
        conn: Any = None,
        defer_publish: bool = False,
    ) -> Any:
        uid = int(user_id or 0)
        oid = int(owner_key_id or 0)
        if uid == 0 and oid > 0:
            uid = int(self.user_id_for_owner_key(oid) or 0)
        now = time.time()
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

        def _insert(c: Any) -> int:
            cur = c.execute(
                "INSERT INTO sync_events(user_id, owner_key_id, entity_type, entity_id, op, payload_json, origin_device_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    uid,
                    oid,
                    str(entity_type),
                    str(entity_id),
                    str(op),
                    payload_json,
                    str(origin_device_id or "")[:80],
                    now,
                ),
            )
            s = int(cur.lastrowid)
            if s % 50 == 0:
                c.execute(
                    "DELETE FROM sync_events WHERE created_at<?",
                    (now - SYNC_EVENT_RETENTION_SECONDS,),
                )
                if uid > 0:
                    c.execute(
                        "DELETE FROM sync_events WHERE user_id=? AND seq NOT IN ("
                        "SELECT seq FROM sync_events WHERE user_id=? ORDER BY seq DESC LIMIT ?)",
                        (uid, uid, SYNC_EVENT_MAX_PER_USER),
                    )
                elif oid > 0:
                    c.execute(
                        "DELETE FROM sync_events WHERE user_id=0 AND owner_key_id=? AND seq NOT IN ("
                        "SELECT seq FROM sync_events WHERE user_id=0 AND owner_key_id=? ORDER BY seq DESC LIMIT ?)",
                        (oid, oid, SYNC_EVENT_MAX_PER_USER),
                    )
            return s

        if conn is not None:
            seq = _insert(conn)
        else:
            with self.db.tx(write=True) as c:
                seq = _insert(c)

        event_obj = {
            "seq": seq,
            "entity_type": str(entity_type),
            "entity_id": str(entity_id),
            "op": str(op),
            "payload": payload,
            "origin_device_id": str(origin_device_id or ""),
            "created_at": now,
        }
        if defer_publish:
            return seq, event_obj, uid, oid
        self.publish_sync_event(event_obj, user_id=uid, owner_key_id=oid)
        return seq

    def get_sync_delta(
        self,
        *,
        since_seq: int,
        user_id: int | None = None,
        owner_key_id: int | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        cap = max(1, min(500, int(limit)))
        since = max(0, int(since_seq))
        with self.db.tx(write=False) as conn:
            if user_id and int(user_id) > 0:
                where = "(user_id=? OR (user_id=0 AND entity_type='channel'))"
                params: list[Any] = [int(user_id)]
            elif owner_key_id is not None and int(owner_key_id) > 0:
                where = "(owner_key_id=? OR (owner_key_id=0 AND entity_type='channel'))"
                params = [int(owner_key_id)]
            else:
                where = "1=1"
                params = []

            bounds = conn.execute(
                f"SELECT COALESCE(MIN(seq), 0) AS min_seq, COALESCE(MAX(seq), 0) AS max_seq FROM sync_events WHERE {where}",
                params,
            ).fetchone()
            min_seq = int(bounds["min_seq"] or 0)
            latest_seq = int(bounds["max_seq"] or 0)

            if since > 0 and min_seq > 0 and since < min_seq - 1:
                return {
                    "events": [],
                    "latest_seq": latest_seq,
                    "min_seq": min_seq,
                    "reset_required": True,
                    "has_more": False,
                }

            rows = conn.execute(
                f"SELECT seq, entity_type, entity_id, op, payload_json, origin_device_id, created_at "
                f"FROM sync_events WHERE {where} AND seq>? ORDER BY seq ASC LIMIT ?",
                params + [since, cap + 1],
            ).fetchall()

        has_more = len(rows) > cap
        rows = rows[:cap]
        events = []
        for r in rows:
            try:
                payload = json.loads(str(r["payload_json"] or "{}"))
            except Exception:
                payload = {}
            events.append({
                "seq": int(r["seq"]),
                "entity_type": str(r["entity_type"]),
                "entity_id": str(r["entity_id"]),
                "op": str(r["op"]),
                "payload": payload,
                "origin_device_id": str(r["origin_device_id"] or ""),
                "created_at": float(r["created_at"] or 0),
            })

        return {
            "events": events,
            "latest_seq": latest_seq,
            "min_seq": min_seq,
            "reset_required": False,
            "has_more": has_more,
        }

    # ------------------------------------------------------------------
    # Admin Console Management APIs
    # ------------------------------------------------------------------

    def admin_overview(self) -> dict[str, Any]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            users_total = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
            users_active = int(conn.execute("SELECT COUNT(*) FROM users WHERE status='active'").fetchone()[0])
            admins_active = int(
                conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").fetchone()[0]
            )
            passkeys_total = int(conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0])
            sessions_active = int(
                conn.execute("SELECT COUNT(*) FROM user_sessions WHERE revoked_at=0 AND expires_at>?", (now,)).fetchone()[0]
            )
            invites_active = int(
                conn.execute(
                    "SELECT COUNT(*) FROM auth_invites WHERE used_at=0 AND expires_at>? AND purpose!='bind_passkey'",
                    (now,),
                ).fetchone()[0]
            )
            keys_total = int(conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0])
            devices_active = int(conn.execute("SELECT COUNT(*) FROM devices WHERE active=1").fetchone()[0])
            messages_total = int(conn.execute("SELECT COUNT(*) FROM messages WHERE kind='message'").fetchone()[0])
            live_cards_total = int(conn.execute("SELECT COUNT(*) FROM messages WHERE kind='live_card'").fetchone()[0])
            channels_total = int(conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0])
        return {
            "users_total": users_total,
            "users_active": users_active,
            "admins_active": admins_active,
            "passkeys_total": passkeys_total,
            "sessions_active": sessions_active,
            "invites_active": invites_active,
            "keys_total": keys_total,
            "devices_active": devices_active,
            "messages_total": messages_total,
            "live_cards_total": live_cards_total,
            "channels_total": channels_total,
        }

    def list_users_with_stats(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                """
                SELECT
                    u.id, u.username, u.display_name, u.role, u.status, u.created_at, u.updated_at,
                    (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count,
                    (SELECT COUNT(*) FROM user_sessions s WHERE s.user_id = u.id AND s.revoked_at = 0 AND s.expires_at > ?) AS active_session_count,
                    (SELECT COUNT(*) FROM push_keys k WHERE k.user_id = u.id) AS key_count,
                    (SELECT COUNT(*) FROM devices d JOIN push_keys k ON d.owner_key_id = k.id WHERE k.user_id = u.id AND d.active = 1) AS device_count,
                    (SELECT MAX(last_seen_at) FROM user_sessions s WHERE s.user_id = u.id) AS last_active_at
                FROM users u
                ORDER BY u.id ASC
                """,
                (now,),
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "id": int(r["id"]),
                    "username": str(r["username"]),
                    "display_name": str(r["display_name"] or r["username"]),
                    "role": str(r["role"] or "member"),
                    "status": str(r["status"] or "active"),
                    "passkey_count": int(r["passkey_count"] or 0),
                    "active_session_count": int(r["active_session_count"] or 0),
                    "key_count": int(r["key_count"] or 0),
                    "device_count": int(r["device_count"] or 0),
                    "last_active_at": float(r["last_active_at"] or 0),
                    "created_at": float(r["created_at"] or 0),
                    "updated_at": float(r["updated_at"] or 0),
                })
            return out

    def update_user(
        self,
        user_id: int,
        *,
        role: str | None = None,
        status: str | None = None,
        display_name: str | None = None,
        actor_user_id: int | None = None,
    ) -> dict[str, Any] | None:
        uid = int(user_id)
        now = time.time()
        revoke_all = False
        bump_ver = False
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                return None
            cur_role = str(row["role"] or "member")
            cur_status = str(row["status"] or "active")
            cur_display = str(row["display_name"] or row["username"])

            next_role = cur_role
            if role is not None:
                clean_role = str(role).strip().lower()
                if clean_role not in {"admin", "member"}:
                    raise ValueError("角色仅支持 admin 或 member")
                next_role = clean_role

            next_status = cur_status
            if status is not None:
                clean_status = str(status).strip().lower()
                if clean_status not in {"active", "disabled"}:
                    raise ValueError("状态仅支持 active 或 disabled")
                next_status = clean_status

            next_display = cur_display
            if display_name is not None:
                trimmed = str(display_name).strip()[:48]
                if not trimmed:
                    raise ValueError("展示名不能为空")
                next_display = trimmed

            if actor_user_id is not None and int(actor_user_id) == uid:
                if next_role != cur_role or next_status == "disabled":
                    raise ValueError("不能降级或停用当前登录的管理员账号")

            losing_admin = (cur_role == "admin" and cur_status == "active") and (
                next_role != "admin" or next_status != "active"
            )
            if losing_admin:
                active_admins = int(
                    conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").fetchone()[0]
                )
                if active_admins <= 1:
                    raise ValueError("系统至少需要保留一名启用中的管理员")

            if next_status == "disabled" and cur_status != "disabled":
                revoke_all = True
                bump_ver = True
            elif next_role != cur_role:
                bump_ver = True

            next_ver = int(row["token_version"] or 1) + (1 if bump_ver else 0)
            conn.execute(
                "UPDATE users SET role=?, status=?, display_name=?, token_version=?, updated_at=? WHERE id=?",
                (next_role, next_status, next_display, next_ver, now, uid),
            )
            updated = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

        if revoke_all:
            self.revoke_all_user_sessions(uid)
        else:
            self.invalidate_user_cache(uid)
        return self.public_user(self._user_row_to_dict(updated))

    def delete_user(self, user_id: int, *, actor_user_id: int | None = None) -> bool:
        uid = int(user_id)
        if actor_user_id is not None and int(actor_user_id) == uid:
            raise ValueError("不能删除当前登录的管理员账号")
        return self._purge_user(uid)

    def delete_self_account(self, user_id: int) -> bool:
        """账号持有人自助注销：删除本人账号及其全部数据。

        与管理员删除不同：允许删除自己，也允许删除服务器上最后一名管理员
        （删空后服务器回到「尚未初始化」状态，可重新注册）。
        """
        return self._purge_user(int(user_id), allow_last_admin=True)

    def _purge_user(self, uid: int, *, allow_last_admin: bool = False) -> bool:
        uid = int(uid)
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                return False
            if not allow_last_admin and str(row["role"]) == "admin" and str(row["status"]) == "active":
                active_admins = int(
                    conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").fetchone()[0]
                )
                if active_admins <= 1:
                    raise ValueError("不能删除最后一名管理员")
            sids = [
                str(r["id"])
                for r in conn.execute("SELECT id FROM user_sessions WHERE user_id=? AND revoked_at=0", (uid,)).fetchall()
            ]
            key_ids = [
                int(r["id"])
                for r in conn.execute("SELECT id FROM push_keys WHERE user_id=?", (uid,)).fetchall()
            ]
            conn.execute("DELETE FROM passkeys WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM apple_identities WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM user_sessions WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM user_preferences WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM user_view_history WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM sync_events WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM auth_challenges WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM auth_codes WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM auth_invites WHERE target_user_id=?", (uid,))
            for kid in key_ids:
                msg_ids = [
                    int(r[0])
                    for r in conn.execute("SELECT id FROM messages WHERE owner_key_id=?", (kid,)).fetchall()
                ]
                conn.execute("DELETE FROM messages WHERE owner_key_id=?", (kid,))
                for mid in msg_ids:
                    conn.execute("DELETE FROM messages_fts WHERE rowid=?", (mid,))
                for table in ("card_history", "devices", "live_activity_tokens", "media_owners", "scheduled_pushes"):
                    conn.execute(f"DELETE FROM {table} WHERE owner_key_id=?", (kid,))
                conn.execute("DELETE FROM channels WHERE owner_key_id=? AND id != 'default'", (kid,))
                conn.execute("DELETE FROM push_keys WHERE id=?", (kid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
        self.invalidate_user_cache(uid)
        self._notify_keys_changed()
        for sid in sids:
            self._notify_session_revoked(uid, sid)
        return True

    def list_all_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        now = time.time()
        cap = max(1, min(300, int(limit)))
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.user_id, u.username, u.display_name, u.role,
                       s.auth_method, s.device_name, s.device_id, s.ip, s.created_at, s.last_seen_at, s.expires_at
                FROM user_sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.revoked_at = 0 AND s.expires_at > ?
                ORDER BY s.last_seen_at DESC
                LIMIT ?
                """,
                (now, cap),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                out.append(item)
            return out

    def admin_revoke_session(self, session_id: str) -> bool:
        now = time.time()
        sid = str(session_id or "").strip()
        if not sid:
            return False
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT user_id, device_id FROM user_sessions WHERE id=? AND revoked_at=0", (sid,)).fetchone()
            if not row:
                return False
            uid = int(row["user_id"])
            did = str(row["device_id"] or "")
            conn.execute("UPDATE user_sessions SET revoked_at=? WHERE id=?", (now, sid))
            self._mark_app_session_device_offline_tx(conn, uid, did, now)
        self.invalidate_session_cache(sid)
        self._notify_session_revoked(uid, sid)
        return True

    def cleanup_duplicate_sessions(self, *, keep_session_id: str = "") -> int:
        """按 (user_id, device_id) 与 (user_id, device_name) 清理重复活跃会话，仅保留最新一条及当前会话。"""
        now = time.time()
        revoked: list[tuple[int, str]] = []
        with self.db.tx(write=True) as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, device_name, device_id, last_seen_at
                FROM user_sessions
                WHERE revoked_at = 0 AND expires_at > ?
                ORDER BY last_seen_at DESC, created_at DESC
                """,
                (now,),
            ).fetchall()
            seen_keys: set[tuple[int, str, str]] = set()
            for r in rows:
                sid = str(r["id"])
                uid = int(r["user_id"])
                did = str(r["device_id"] or "").strip()
                dname = str(r["device_name"] or "").strip()
                group_key = (uid, "did", did) if did else (uid, "name", dname or "unknown")
                if sid == keep_session_id:
                    seen_keys.add(group_key)
                    continue
                if group_key in seen_keys:
                    conn.execute("UPDATE user_sessions SET revoked_at=? WHERE id=?", (now, sid))
                    revoked.append((uid, sid))
                else:
                    seen_keys.add(group_key)
        for uid, sid in revoked:
            self.invalidate_session_cache(sid)
            self._notify_session_revoked(uid, sid)
        return len(revoked)

    def revoke_invite(self, invite_id: str) -> bool:
        now = time.time()
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "UPDATE auth_invites SET used_at=? WHERE id=? AND used_at=0",
                (now, str(invite_id or "").strip()),
            )
            return cur.rowcount > 0


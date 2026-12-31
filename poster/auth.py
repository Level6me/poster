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
# 固定合法 scrypt 占位哈希，用于用户名不存在/未设密码/已停用时平衡响应耗时、消除枚举侧信道。
_DUMMY_SCRYPT_HASH = (
    "scrypt$"
    + b64url_encode(b"poster-dummy-slt")
    + "$"
    + b64url_encode(hashlib.scrypt(b"poster-dummy-pwd", salt=b"poster-dummy-slt", n=16384, r=8, p=1, dklen=32))
)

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



from .auth_passkey_apple import PasskeyAppleAuthMixin  # noqa: E402
from .auth_sync_admin import SyncAdminAuthMixin  # noqa: E402


class AuthManager(PasskeyAppleAuthMixin, SyncAdminAuthMixin):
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
            self._verify_password(pwd, _DUMMY_SCRYPT_HASH)
            raise ValueError("用户名或密码错误")
        stored_hash = str(row["password_hash"] or "")
        if str(row["status"] or "active") != "active" or not stored_hash:
            self._verify_password(pwd, _DUMMY_SCRYPT_HASH)
            raise ValueError("用户名或密码错误")
        if not self._verify_password(pwd, stored_hash):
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


    # PasskeyAppleAuthMixin & SyncAdminAuthMixin provide Passkey/Apple, sync & admin methods.

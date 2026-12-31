"""WebAuthn Passkey, App PKCE auth code & Sign in with Apple authentication mixin."""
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

from .auth import (
    CHALLENGE_TTL_SECONDS,
    _USERNAME_RE,
    _normalize_username,
    _sha256_hex,
)

class PasskeyAppleAuthMixin:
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
        replay_id = "aplr_" + _sha256_hex(str(identity_token or "").strip())[:32]
        replay_exp = max(now + 600.0, float(claims.get("exp") or 0) + 60.0)

        def _consume_apple_replay_tx(conn) -> None:
            conn.execute("DELETE FROM auth_challenges WHERE purpose='apple_replay' AND expires_at<=?", (now,))
            cur_rep = conn.execute(
                "INSERT OR IGNORE INTO auth_challenges(id, purpose, user_id, challenge, meta_json, expires_at, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (replay_id, "apple_replay", 0, replay_id, "{}", replay_exp, now),
            )
            if cur_rep.rowcount == 0:
                raise AppleAuthError("该 Apple 身份令牌已使用，请重新发起 Apple 登录")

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
                    _consume_apple_replay_tx(conn)
                    conn.execute(
                        "UPDATE apple_identities SET email=CASE WHEN ?!='' THEN ? ELSE email END, "
                        "display_name=CASE WHEN ?!='' THEN ? ELSE display_name END, last_used_at=? WHERE id=?",
                        (email, email, clean_dname, clean_dname, now, int(existing["id"])),
                    )
                else:
                    _consume_apple_replay_tx(conn)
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
                _consume_apple_replay_tx(conn)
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
                    _consume_apple_replay_tx(conn)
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
                    _consume_apple_replay_tx(conn)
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
                    _consume_apple_replay_tx(conn)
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
                    _consume_apple_replay_tx(conn)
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
                _consume_apple_replay_tx(conn)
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

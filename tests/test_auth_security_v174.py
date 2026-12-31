"""Security regression tests for v1.7.4 authentication & isolation hardening."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from poster.apple_auth import AppleAuthError, set_apple_jwks_override
from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_apple_jwt(priv_key: rsa.RSAPrivateKey, kid: str, *, sub: str, raw_nonce: str, aud: str = "me.level6.poster.ios") -> str:
    now = int(time.time())
    hdr = {"alg": "RS256", "kid": kid, "typ": "JWT"}
    claims = {
        "iss": "https://appleid.apple.com",
        "aud": aud,
        "exp": now + 600,
        "iat": now - 5,
        "sub": sub,
        "nonce": hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest(),
        "email": f"{sub}@privaterelay.appleid.com",
        "email_verified": "true",
        "is_private_email": "true",
    }
    h_b64 = _b64u(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = priv_key.sign(f"{h_b64}.{p_b64}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


class TestAuthSecurityV174(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "poster.db")
        self.db = PosterDB(self.db_path)

    def tearDown(self) -> None:
        set_apple_jwks_override(None)
        self.db.close()
        self._tmp.cleanup()

    def _start_server(self, *, admin_password: str = "", env_patch: dict[str, str] | None = None):
        ctx = patch.dict(os.environ, env_patch or {}, clear=False)
        ctx.start()
        svc = PosterService(self.db, start_background=False)
        srv = PosterHTTPServer(("127.0.0.1", 0), svc, admin_password=admin_password)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_port}"
        return ctx, svc, srv, base

    def _stop_server(self, ctx, svc, srv) -> None:
        srv.shutdown()
        srv.server_close()
        svc.shutdown()
        ctx.stop()

    def _raw_req(self, base: str, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        req = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=headers or {})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def test_env_session_secret_preserved_by_http_server(self) -> None:
        custom_secret = "env-session-secret-0123456789abcdef"
        ctx, svc, srv, _base = self._start_server(env_patch={"POSTER_SESSION_SECRET": custom_secret})
        try:
            self.assertEqual(srv.session_secret, custom_secret.encode("utf-8"))
            self.assertEqual(svc.auth.session_secret, custom_secret.encode("utf-8"))
            # DB session_secret must NOT override POSTER_SESSION_SECRET
            db_secret = svc.get_setting("session_secret", "")
            self.assertNotEqual(db_secret, custom_secret)

            user = svc.auth.create_user("sec_admin", role="admin")
            bundle = svc.auth.issue_session(user, device_name="iPhone")
            self.assertIsNotNone(svc.auth.verify_access_token(bundle["access_token"]))
            # Hydrate secret matches canonical session_secret
            tok = svc.issue_hydrate_token(1, 1)
            self.assertEqual(svc.verify_hydrate_token(tok, 1, consume=True), 1)
        finally:
            self._stop_server(ctx, svc, srv)

    def test_media_secondary_key_write_only_and_strict_mode(self) -> None:
        ctx, svc, srv, base = self._start_server()
        try:
            user = svc.auth.create_user("media_alice", role="admin")
            bundle = svc.auth.issue_session(user, device_name="iPhone")
            primary_key = bundle["push_key"]
            bearer = bundle["access_token"]

            sec_rec = svc.create_push_key("script-secondary", "")
            svc.auth.assign_push_key_to_user(int(sec_rec["id"]), int(user["id"]))
            svc._invalidate_keys_cache()
            secondary_key = sec_rec["token"]

            # Upload media using primary key
            png = b"\x89PNG\r\n\x1a\n" + b"\x01" * 32
            st_up, _, raw_up = self._raw_req(
                base,
                "POST",
                "/api/v1/media",
                body=png,
                headers={"X-Poster-Key": primary_key, "Content-Type": "image/png"},
            )
            self.assertEqual(st_up, 200, raw_up)
            media_url = json.loads(raw_up.decode("utf-8"))["url"]

            # Primary key (iOS NSE) allowed by default
            st_pri, _, _ = self._raw_req(base, "GET", media_url, headers={"X-Poster-Key": primary_key})
            self.assertEqual(st_pri, 200)

            # Secondary push key strictly write-only even on /media/*
            st_sec, _, _ = self._raw_req(base, "GET", media_url, headers={"X-Poster-Key": secondary_key})
            self.assertEqual(st_sec, 401)

            # Invalid/expired v2 Bearer must NOT downgrade to X-Poster-Key
            st_downgrade, _, _ = self._raw_req(
                base,
                "GET",
                media_url,
                headers={"Authorization": "Bearer v2.invalid.token", "X-Poster-Key": primary_key},
            )
            self.assertEqual(st_downgrade, 401)

            # Strict env mode blocks even primary key on /media/* while Passkey Bearer works
            with patch.dict(os.environ, {"POSTER_MEDIA_REQUIRE_PASSKEY": "1"}, clear=False):
                st_strict_key, _, _ = self._raw_req(base, "GET", media_url, headers={"X-Poster-Key": primary_key})
                self.assertEqual(st_strict_key, 401)
                st_strict_bearer, _, _ = self._raw_req(
                    base, "GET", media_url, headers={"Authorization": f"Bearer {bearer}"}
                )
                self.assertEqual(st_strict_bearer, 200)
        finally:
            self._stop_server(ctx, svc, srv)

    def test_legacy_login_and_refresh_blocked_when_passkey_users_exist(self) -> None:
        ctx, svc, srv, base = self._start_server(admin_password="legacy-admin-password-123")
        try:
            svc.auth.create_user("pk_owner", role="admin")

            st_login, _, raw_login = self._raw_req(
                base,
                "POST",
                "/api/app/auth/login",
                body=json.dumps({"password": "legacy-admin-password-123"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st_login, 403)
            self.assertEqual(json.loads(raw_login.decode("utf-8")).get("error"), "passkey_only_mode")

            st_ref, _, raw_ref = self._raw_req(
                base,
                "POST",
                "/api/app/auth/refresh",
                body=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer legacy-admin-password-123",
                },
            )
            self.assertEqual(st_ref, 403)
            self.assertEqual(json.loads(raw_ref.decode("utf-8")).get("error"), "passkey_only_mode")
        finally:
            self._stop_server(ctx, svc, srv)

    def test_apple_identity_token_replay_rejected(self) -> None:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = priv.public_key().public_numbers()
        n_b = pub_nums.n.to_bytes((pub_nums.n.bit_length() + 7) // 8, "big")
        e_b = pub_nums.e.to_bytes((pub_nums.e.bit_length() + 7) // 8, "big")
        set_apple_jwks_override([{"kty": "RSA", "kid": "k_test_1", "n": _b64u(n_b), "e": _b64u(e_b)}])

        svc = PosterService(self.db, start_background=False)
        try:
            raw_nonce = "nonce-unique-123456"
            jwt_tok = _make_apple_jwt(priv, "k_test_1", sub="apple_user_001", raw_nonce=raw_nonce)
            res1 = svc.auth.authenticate_apple_id(
                identity_token=jwt_tok,
                raw_nonce=raw_nonce,
                username="appleadmin",
                device_name="iPhone",
            )
            self.assertTrue(res1["ok"])

            # Replaying the exact same Apple identity token must be rejected
            with self.assertRaises(AppleAuthError):
                svc.auth.authenticate_apple_id(
                    identity_token=jwt_tok,
                    raw_nonce=raw_nonce,
                    device_name="Attacker",
                )
        finally:
            svc.shutdown()

    def test_admin_without_primary_key_gets_403_not_global_mailbox(self) -> None:
        ctx, svc, srv, base = self._start_server()
        try:
            admin = svc.auth.create_user("adm_nokey", role="admin")
            victim = svc.auth.create_user("victim_u", role="member")
            victim_bundle = svc.auth.issue_session(victim, device_name="VictimPhone")
            # Push a private message into victim's mailbox
            st_p, _, _ = self._raw_req(
                base,
                "POST",
                "/api/v1/push",
                body=json.dumps({"title": "Victim Secret"}).encode("utf-8"),
                headers={"X-Poster-Key": victim_bundle["push_key"], "Content-Type": "application/json"},
            )
            self.assertEqual(st_p, 200)

            admin_bundle = svc.auth.issue_session(admin, device_name="AdminPhone")
            # Simulate anomalous state where admin has no bound push_keys
            with self.db.tx(write=True) as conn:
                conn.execute("UPDATE push_keys SET user_id=0 WHERE user_id=?", (int(admin["id"]),))
            svc.auth.invalidate_user_cache(int(admin["id"]))

            st_msg, _, raw_msg = self._raw_req(
                base,
                "GET",
                "/api/app/messages",
                headers={"Authorization": f"Bearer {admin_bundle['access_token']}"},
            )
            self.assertEqual(st_msg, 403)
            self.assertEqual(json.loads(raw_msg.decode("utf-8")).get("error"), "mailbox_unavailable")
        finally:
            self._stop_server(ctx, svc, srv)

    def test_csrf_blocks_same_site_and_cross_host_referer(self) -> None:
        ctx, svc, srv, base = self._start_server()
        try:
            st_ss, _, raw_ss = self._raw_req(
                base,
                "POST",
                "/api/app/auth/logout",
                body=b"{}",
                headers={
                    "Cookie": "poster_session=dummy",
                    "Sec-Fetch-Site": "same-site",
                    "Content-Type": "application/json",
                },
            )
            self.assertEqual(st_ss, 403)
            self.assertEqual(json.loads(raw_ss.decode("utf-8")).get("error"), "csrf_rejected")

            st_ref, _, raw_ref = self._raw_req(
                base,
                "POST",
                "/api/app/auth/logout",
                body=b"{}",
                headers={
                    "Cookie": "poster_session=dummy",
                    "Referer": "https://evil.example.com/attack",
                    "Content-Type": "application/json",
                },
            )
            self.assertEqual(st_ref, 403)
            self.assertEqual(json.loads(raw_ref.decode("utf-8")).get("error"), "csrf_rejected")
        finally:
            self._stop_server(ctx, svc, srv)

    def test_password_login_unified_error_for_disabled_and_missing_users(self) -> None:
        svc = PosterService(self.db, start_background=False)
        try:
            svc.auth.set_allow_password_login(True)
            admin = svc.auth.create_user("pwd_adm", role="admin")
            mem = svc.auth.create_user("pwd_disabled", role="member")
            svc.auth.set_user_password(int(mem["id"]), "StrongPass123!")
            svc.auth.update_user(int(mem["id"]), status="disabled", actor_user_id=int(admin["id"]))

            with self.assertRaises(ValueError) as e_missing:
                svc.auth.login_with_password(username="does_not_exist", password="StrongPass123!")
            with self.assertRaises(ValueError) as e_disabled:
                svc.auth.login_with_password(username="pwd_disabled", password="StrongPass123!")
            self.assertEqual(str(e_missing.exception), str(e_disabled.exception))
            self.assertEqual(str(e_disabled.exception), "用户名或密码错误")
        finally:
            svc.shutdown()


if __name__ == "__main__":
    unittest.main()

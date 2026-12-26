"""Tests for v1.5.0: universal ASWebAuthenticationSession Passkey PKCE bridge & zero-config Sign in with Apple."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from poster.app_passkey_page import APP_PASSKEY_REDIRECT_URI, render_app_passkey_page
from poster.apple_auth import AppleAuthError, set_apple_jwks_override, verify_apple_identity_token
from poster.db import PosterDB
from poster.service import PosterService


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64u(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64u(val.to_bytes(length, "big"))


def _make_rsa_jwk_and_signer(kid: str = "test-apple-key-1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": _int_to_b64u(pub_nums.n),
        "e": _int_to_b64u(pub_nums.e),
    }

    def sign(claims: dict, *, alg: str = "RS256", header_kid: str = kid) -> str:
        header = {"alg": alg, "kid": header_kid, "typ": "JWT"}
        h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64u(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{h_b64}.{p_b64}.{_b64u(sig)}"

    return jwk, sign


class TestUniversalPasskeyAndAppleSignInV150(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.jwk, self.sign_jwt = _make_rsa_jwk_and_signer("apple-k1")
        set_apple_jwks_override([self.jwk])

    def tearDown(self) -> None:
        set_apple_jwks_override(None)
        self.svc.shutdown()
        self._tmp.cleanup()

    def _valid_apple_token(
        self,
        *,
        sub: str = "001234.abcdef123456.0001",
        raw_nonce: str = "nonce_value_1234567890_abcdef",
        aud: str = "me.level6.poster.ios",
        email: str = "alice@privaterelay.appleid.com",
        exp_offset: int = 300,
    ) -> str:
        now = int(time.time())
        claims = {
            "iss": "https://appleid.apple.com",
            "aud": aud,
            "exp": now + exp_offset,
            "iat": now,
            "sub": sub,
            "nonce": hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest(),
            "email": email,
            "email_verified": "true",
            "is_private_email": "true",
        }
        return self.sign_jwt(claims)

    def test_pkce_auth_code_issue_exchange_and_replay_protection(self) -> None:
        admin = self.svc.auth.create_user("alice", role="admin")
        bundle = self.svc.auth.issue_session(admin, auth_method="passkey", device_name="iPhone", device_id="ins_1")
        verifier = "v" * 64
        challenge = _b64u(hashlib.sha256(verifier.encode("ascii")).digest())

        code = self.svc.auth.issue_app_auth_code(
            bundle,
            pkce_challenge=challenge,
            redirect_uri=APP_PASSKEY_REDIRECT_URI,
        )
        self.assertTrue(code.startswith("pac_"))

        # Wrong verifier must fail
        with self.assertRaises(ValueError):
            self.svc.auth.exchange_app_auth_code(code, code_verifier="x" * 64)

        # Wrong redirect_uri must fail
        with self.assertRaises(ValueError):
            self.svc.auth.exchange_app_auth_code(code, code_verifier=verifier, redirect_uri="https://evil.example/cb")

        # Valid exchange succeeds once
        redeemed = self.svc.auth.exchange_app_auth_code(code, code_verifier=verifier)
        self.assertEqual(redeemed["session_id"], bundle["session_id"])
        self.assertEqual(redeemed["user"]["username"], "alice")

        # Replay must be rejected
        with self.assertRaises(ValueError):
            self.svc.auth.exchange_app_auth_code(code, code_verifier=verifier)

        # Illegal redirect_uri during issuance must be rejected
        with self.assertRaises(ValueError):
            self.svc.auth.issue_app_auth_code(bundle, pkce_challenge=challenge, redirect_uri="https://evil.example/cb")

    def test_app_passkey_bridge_page_renders_safely(self) -> None:
        html = render_app_passkey_page(
            mode="login",
            state="st_123",
            code_challenge="c" * 43,
            rp_name="Poster <Test>",
            username="</script><script>alert(1)</script>",
        )
        self.assertIn("Poster &lt;Test&gt;", html)
        self.assertNotIn("</script><script>alert(1)</script>", html)
        self.assertIn("/api/app/auth/passkey/login/options", html)
        self.assertIn("poster://auth/callback", html)

    def test_apple_jwt_verification_guards(self) -> None:
        nonce = "raw_nonce_for_security_test_001"
        tok = self._valid_apple_token(raw_nonce=nonce)
        claims = verify_apple_identity_token(tok, raw_nonce=nonce)
        self.assertEqual(claims["sub"], "001234.abcdef123456.0001")
        self.assertEqual(claims["aud"], "me.level6.poster.ios")

        # Wrong nonce rejected
        with self.assertRaises(AppleAuthError):
            verify_apple_identity_token(tok, raw_nonce="wrong_nonce")

        # Wrong audience rejected
        bad_aud = self._valid_apple_token(raw_nonce=nonce, aud="com.evil.app")
        with self.assertRaises(AppleAuthError):
            verify_apple_identity_token(bad_aud, raw_nonce=nonce)

        # Expired token rejected
        expired = self._valid_apple_token(raw_nonce=nonce, exp_offset=-120)
        with self.assertRaises(AppleAuthError):
            verify_apple_identity_token(expired, raw_nonce=nonce)

        # Tampered payload rejected
        parts = tok.split(".")
        tampered_claims = json.loads(base64.urlsafe_b64decode(parts[1] + "==").decode("utf-8"))
        tampered_claims["sub"] = "hijacked_sub"
        tampered = f"{parts[0]}.{_b64u(json.dumps(tampered_claims).encode('utf-8'))}.{parts[2]}"
        with self.assertRaises(AppleAuthError):
            verify_apple_identity_token(tampered, raw_nonce=nonce)

    def test_apple_signin_first_admin_login_invite_bind_and_delete(self) -> None:
        # 1. First user on fresh server auto-initializes as admin via Apple ID
        nonce1 = "nonce_first_admin_001"
        tok1 = self._valid_apple_token(sub="apple.sub.admin1", raw_nonce=nonce1, email="owner@example.com")
        b1 = self.svc.auth.authenticate_apple_id(
            identity_token=tok1,
            raw_nonce=nonce1,
            display_name="Owner",
            device_name="iPhone",
            device_id="ins_admin_1",
        )
        self.assertTrue(b1["ok"])
        self.assertTrue(b1["is_new_user"])
        self.assertEqual(b1["user"]["role"], "admin")
        admin_id = int(b1["user"]["id"])

        # 2. Returning login with same Apple sub signs into existing admin
        nonce2 = "nonce_first_admin_002"
        tok2 = self._valid_apple_token(sub="apple.sub.admin1", raw_nonce=nonce2, email="owner@example.com")
        b2 = self.svc.auth.authenticate_apple_id(
            identity_token=tok2,
            raw_nonce=nonce2,
            device_name="iPhone",
            device_id="ins_admin_1",
        )
        self.assertFalse(b2["is_new_user"])
        self.assertEqual(int(b2["user"]["id"]), admin_id)

        # 3. Unknown Apple sub rejected without invite when public registration is off
        nonce3 = "nonce_stranger_003"
        tok3 = self._valid_apple_token(sub="apple.sub.member2", raw_nonce=nonce3, email="bob@example.com")
        with self.assertRaises(ValueError):
            self.svc.auth.authenticate_apple_id(identity_token=tok3, raw_nonce=nonce3)

        # 4. With valid invite code, creates member and binds Apple sub
        inv = self.svc.auth.create_invite(created_by_user_id=admin_id, role="member")
        b3 = self.svc.auth.authenticate_apple_id(
            identity_token=tok3,
            raw_nonce=nonce3,
            invite_code=inv["code"],
            username="bob",
            display_name="Bob",
        )
        self.assertTrue(b3["is_new_user"])
        self.assertEqual(b3["user"]["username"], "bob")
        self.assertEqual(b3["user"]["role"], "member")
        bob_id = int(b3["user"]["id"])

        # 5. Cannot unlink sole Apple ID without passkey/password
        idents = self.svc.auth.list_apple_identities(bob_id)
        self.assertEqual(len(idents), 1)
        with self.assertRaises(ValueError):
            self.svc.auth.delete_apple_identity(bob_id, idents[0]["id"])

        # 6. Deleting self account cleans up apple_identities too
        self.assertTrue(self.svc.auth.delete_self_account(bob_id))
        self.assertEqual(self.svc.auth.list_apple_identities(bob_id), [])

    def test_apple_two_step_username_selection_flow(self) -> None:
        # 1. Fresh server + require_username=True -> returns needs_username + signup_token without creating user yet
        nonce1 = "nonce_twostep_001"
        tok1 = self._valid_apple_token(sub="apple.sub.twostep1", raw_nonce=nonce1, email="jiang@example.com")
        step1 = self.svc.auth.authenticate_apple_id(
            identity_token=tok1,
            raw_nonce=nonce1,
            display_name="Jiang",
            require_username=True,
        )
        self.assertTrue(step1["ok"])
        self.assertTrue(step1["needs_username"])
        self.assertTrue(step1["is_first_admin"])
        self.assertTrue(step1["signup_token"].startswith("ast_"))
        self.assertEqual(step1["suggested_username"], "jiang")
        self.assertEqual(self.svc.auth.user_count(), 0)

        # 2. Invalid username rejected without consuming signup_token
        with self.assertRaises(ValueError):
            self.svc.auth.complete_apple_signup(signup_token=step1["signup_token"], username="!")

        # 3. Valid username completes signup as admin and consumes token
        bundle = self.svc.auth.complete_apple_signup(
            signup_token=step1["signup_token"],
            username="myadmin",
            device_name="iPhone",
            device_id="ins_two_1",
        )
        self.assertTrue(bundle["ok"])
        self.assertTrue(bundle["is_new_user"])
        self.assertEqual(bundle["user"]["username"], "myadmin")
        self.assertEqual(bundle["user"]["role"], "admin")

        # 4. Reusing signup_token is rejected
        with self.assertRaises(ValueError):
            self.svc.auth.complete_apple_signup(signup_token=step1["signup_token"], username="another")

        # 5. Next login with same Apple ID enters directly without asking username again
        nonce2 = "nonce_twostep_002"
        tok2 = self._valid_apple_token(sub="apple.sub.twostep1", raw_nonce=nonce2, email="jiang@example.com")
        direct = self.svc.auth.authenticate_apple_id(
            identity_token=tok2,
            raw_nonce=nonce2,
            require_username=True,
        )
        self.assertFalse(direct.get("needs_username", False))
        self.assertEqual(direct["user"]["username"], "myadmin")

        # 6. Public registration enabled -> second Apple user gets duplicate check without burning token
        self.svc.auth.set_allow_public_registration(True)
        nonce3 = "nonce_twostep_003"
        tok3 = self._valid_apple_token(sub="apple.sub.twostep2", raw_nonce=nonce3, email="second@example.com")
        step2 = self.svc.auth.authenticate_apple_id(identity_token=tok3, raw_nonce=nonce3, require_username=True)
        self.assertTrue(step2["needs_username"])
        self.assertFalse(step2["is_first_admin"])
        # Duplicate username fails but preserves signup_token
        with self.assertRaises(ValueError):
            self.svc.auth.complete_apple_signup(signup_token=step2["signup_token"], username="myadmin")
        bundle2 = self.svc.auth.complete_apple_signup(signup_token=step2["signup_token"], username="member2")
        self.assertEqual(bundle2["user"]["username"], "member2")
        self.assertEqual(bundle2["user"]["role"], "member")

    def test_apple_new_user_key_immediately_valid_after_warm_keys_cache(self):
        """Regression for v1.5.2: new Apple ID / admin users' push keys must invalidate _keys_cache immediately."""
        # 1. Pre-warm _keys_cache (simulates running server before new user signs up)
        self.assertGreaterEqual(len(self.svc._load_keys_cache()), 1)
        self.svc.auth.create_user("existing_admin", role="admin", adopt_unowned_keys=True)
        self.svc.auth.set_allow_public_registration(True)

        # Warm cache again so it holds existing_admin's key only
        warm_before = self.svc._load_keys_cache()
        self.assertGreaterEqual(len(warm_before), 1)

        # 2. Register a brand-new user via two-step Apple ID signup
        nonce = "nonce_cache_invalidation_001"
        tok = self._valid_apple_token(sub="apple.sub.freshkey1", raw_nonce=nonce, email="fresh@example.com")
        step1 = self.svc.auth.authenticate_apple_id(identity_token=tok, raw_nonce=nonce, require_username=True)
        self.assertTrue(step1["needs_username"])
        bundle = self.svc.auth.complete_apple_signup(signup_token=step1["signup_token"], username="freshuser")
        self.assertTrue(bundle["ok"])
        fresh_token = str(bundle.get("push_key") or "")
        self.assertTrue(fresh_token.startswith("pst_"))

        # 3. Without restarting service, verify_push_key must immediately find the new key (no 401!)
        verified = self.svc.verify_push_key(fresh_token)
        self.assertIsNotNone(verified)
        self.assertEqual(int(verified["user_id"]), int(bundle["user"]["id"]))

        # 4. Direct Apple signup (require_username=False) also immediately invalidates _keys_cache
        nonce2 = "nonce_cache_invalidation_002"
        tok2 = self._valid_apple_token(sub="apple.sub.freshkey2", raw_nonce=nonce2, email="fresh2@example.com")
        bundle2 = self.svc.auth.authenticate_apple_id(identity_token=tok2, raw_nonce=nonce2, require_username=False)
        fresh_token2 = str(bundle2.get("push_key") or "")
        self.assertTrue(fresh_token2.startswith("pst_"))
        verified2 = self.svc.verify_push_key(fresh_token2)
        self.assertIsNotNone(verified2)
        self.assertEqual(int(verified2["user_id"]), int(bundle2["user"]["id"]))


if __name__ == "__main__":
    unittest.main()

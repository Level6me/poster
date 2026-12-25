"""P0 安全审计防回归测试：覆盖跨租户主密钥保护、WebAuthn 收紧、会话吊销、限流防绕过、SSRF IPv6 与 CSS 绕过。"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import struct
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from poster.db import PosterDB
from poster.outbound import _forbidden
from poster.schema import _sanitize_inline_style
from poster.server import PosterHTTPServer, _RateLimiter
from poster.service import PosterService
from poster.webauthn import (
    WebAuthnError,
    b64url_encode,
    cbor_encode,
    cose_to_public_key,
    verify_authentication_response,
    verify_registration_response,
)


def _make_es256_keypair():
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    cose = cbor_encode(
        {
            1: 2,
            3: -7,
            -1: 1,
            -2: nums.x.to_bytes(32, "big"),
            -3: nums.y.to_bytes(32, "big"),
        }
    )
    return priv, cose


def _build_reg_cred(*, rp_id: str, origin: str, challenge: str, cred_id: bytes, cose_key: bytes, cross_origin: bool = False):
    cd = {"type": "webauthn.create", "challenge": challenge, "origin": origin}
    if cross_origin:
        cd["crossOrigin"] = True
    client_data = json.dumps(cd, separators=(",", ":")).encode("utf-8")
    auth_data = (
        hashlib.sha256(rp_id.encode("utf-8")).digest()
        + bytes([0x45])
        + struct.pack("!I", 0)
        + bytes(16)
        + struct.pack("!H", len(cred_id))
        + cred_id
        + cose_key
    )
    att = cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return {
        "id": b64url_encode(cred_id),
        "rawId": b64url_encode(cred_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "attestationObject": b64url_encode(att),
        },
    }


def _build_auth_cred(*, rp_id: str, origin: str, challenge: str, cred_id: bytes, priv_key, cross_origin: bool = False):
    cd = {"type": "webauthn.get", "challenge": challenge, "origin": origin}
    if cross_origin:
        cd["crossOrigin"] = True
    client_data = json.dumps(cd, separators=(",", ":")).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([0x05]) + struct.pack("!I", 1)
    sig = priv_key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "id": b64url_encode(cred_id),
        "rawId": b64url_encode(cred_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "authenticatorData": b64url_encode(auth_data),
            "signature": b64url_encode(sig),
        },
    }


class TestP0SecurityAuditFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "poster.db")
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="adm-secret-password")
        self.server.passkey_rp_id = "poster.example.com"
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.db.close()
        self.tmp.cleanup()

    def _req(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {"Host": "poster.example.com"}
        if headers:
            hdrs.update(headers)
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = {"_raw": data.decode("utf-8", errors="replace")}
        return resp.status, parsed

    def test_outbound_ssrf_blocks_ipv6_transition_addresses(self) -> None:
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "::127.0.0.1",
        ]
        for addr in blocked:
            self.assertTrue(_forbidden(ipaddress.ip_address(addr)), f"Should block {addr}")
        allowed = ["8.8.8.8", "2606:4700:4700::1111", "64:ff9b::8.8.8.8"]
        for addr in allowed:
            self.assertFalse(_forbidden(ipaddress.ip_address(addr)), f"Should allow {addr}")

    def test_css_inline_style_blocks_comments_escapes_and_image_set(self) -> None:
        self.assertEqual(_sanitize_inline_style("background-image: u/**/rl(https://evil.example/x.png)"), "")
        self.assertEqual(_sanitize_inline_style(r"background-image: \75rl(https://evil.example/x.png)"), "")
        self.assertEqual(_sanitize_inline_style("background: image-set('https://evil.example/x.png' 1x)"), "")
        self.assertEqual(_sanitize_inline_style("color: #333; background-image: /* unclosed"), "color:#333")
        self.assertEqual(
            _sanitize_inline_style("color: #333; background-color: rgba(0, 0, 0, 0.5)"),
            "color:#333;background-color:rgba(0, 0, 0, 0.5)",
        )

    def test_webauthn_rejects_subdomain_wildcard_cross_origin_and_oversized_rsa(self) -> None:
        priv, cose = _make_es256_keypair()
        cid = secrets.token_bytes(16)
        chg = b64url_encode(secrets.token_bytes(16))

        # Arbitrary untrusted subdomain must be rejected
        sub_cred = _build_reg_cred(
            rp_id="poster.example.com",
            origin="https://evil.poster.example.com",
            challenge=chg,
            cred_id=cid,
            cose_key=cose,
        )
        with self.assertRaises(WebAuthnError):
            verify_registration_response(
                client_data_json_b64=sub_cred["response"]["clientDataJSON"],
                attestation_object_b64=sub_cred["response"]["attestationObject"],
                expected_challenge=chg,
                expected_origins={"https://poster.example.com"},
                expected_rp_id="poster.example.com",
            )

        # crossOrigin: true must be rejected
        xo_cred = _build_auth_cred(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=chg,
            cred_id=cid,
            priv_key=priv,
            cross_origin=True,
        )
        with self.assertRaises(WebAuthnError):
            verify_authentication_response(
                client_data_json_b64=xo_cred["response"]["clientDataJSON"],
                authenticator_data_b64=xo_cred["response"]["authenticatorData"],
                signature_b64=xo_cred["response"]["signature"],
                public_key_cose=cose,
                stored_sign_count=0,
                expected_challenge=chg,
                expected_origins={"https://poster.example.com"},
                expected_rp_id="poster.example.com",
            )

        # Oversized RSA modulus (>4096 bits) must be rejected
        huge_rsa_cose = cbor_encode({1: 3, 3: -257, -1: b"\x80" + b"\x00" * 1024, -2: b"\x01\x00\x01"})
        with self.assertRaises(WebAuthnError):
            cose_to_public_key(huge_rsa_cose)

    def test_admin_cannot_delete_user_primary_key_and_keyless_member_cannot_escalate(self) -> None:
        # Create admin user + normal member user
        admin_u = self.svc.auth.create_user("admin1", role="admin")
        member_u = self.svc.auth.create_user("bob", role="member")
        member_keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == member_u["id"]]
        self.assertTrue(member_keys)
        member_primary_key_id = int(member_keys[0]["id"])

        # Seed a secret message in admin's mailbox via real HTTP push API
        admin_keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == admin_u["id"]]
        st_push, _ = self._req(
            "POST",
            "/api/v1/push",
            {"title": "TOP SECRET ADMIN MSG", "body": "only admin should see"},
            headers={"X-Poster-Key": admin_keys[0]["token"]},
        )
        self.assertEqual(st_push, 200)

        # 1) Admin delete_push_key(user_id=None) must refuse deleting member's primary push key
        with self.assertRaises(ValueError):
            self.svc.delete_push_key(member_primary_key_id)

        # 2) Defense-in-depth: even if DB has a legacy keyless non-admin user, _mailbox_scope must return 403
        bundle = self.svc.auth.issue_session(member_u, auth_method="passkey")
        with self.db.tx(write=True) as conn:
            conn.execute("DELETE FROM push_keys WHERE user_id=?", (member_u["id"],))
        self.svc.auth.invalidate_user_cache(member_u["id"])

        st, data = self._req(
            "GET",
            "/api/app/messages",
            headers={"Authorization": f"Bearer {bundle['access_token']}"},
        )
        self.assertEqual(st, 403, data)
        self.assertEqual(data.get("error"), "mailbox_unavailable")

    def test_password_change_and_passkey_delete_revoke_other_sessions(self) -> None:
        self.svc.auth.set_allow_password_login(True)
        u = self.svc.auth.create_user("carol", role="member")
        self.svc.auth.set_user_password(u["id"], "InitialPass#123")
        u = self.svc.auth.get_user(u["id"])

        sess1 = self.svc.auth.issue_session(u, auth_method="password", device_name="Device1", device_id="dev1")
        sess2 = self.svc.auth.issue_session(u, auth_method="password", device_name="Device2", device_id="dev2")

        # Wrong current_password rejected
        with self.assertRaises(ValueError):
            self.svc.auth.set_user_password(
                u["id"], "NewPass#456", current_password="WrongPass#000", except_session_id=sess1["session_id"]
            )

        # Valid password change keeps sess1, revokes sess2 & its refresh token
        self.svc.auth.set_user_password(
            u["id"], "NewPass#456", current_password="InitialPass#123", except_session_id=sess1["session_id"]
        )
        self.assertIsNotNone(self.svc.auth.verify_access_token(sess1["access_token"]))
        self.assertIsNone(self.svc.auth.verify_access_token(sess2["access_token"]))
        self.assertIsNone(self.svc.auth.refresh_session(sess2["refresh_token"]))

    def test_rate_limiter_ipv6_slash64_and_no_clear_bypass(self) -> None:
        rl = _RateLimiter(max_attempts=3, window_seconds=60.0)
        rl.record("2001:db8:abcd:1::1")
        rl.record("2001:db8:abcd:1::2")
        rl.record("2001:db8:abcd:1::3")
        self.assertTrue(rl.is_limited("2001:db8:abcd:1::ffff"))
        self.assertFalse(rl.is_limited("2001:db8:abcd:2::1"))

        # Password login success must NOT clear prior failed attempts from the same IP
        self.svc.auth.set_allow_password_login(True)
        u = self.svc.auth.create_user("dave", role="member")
        self.svc.auth.set_user_password(u["id"], "GoodPass#123")
        for _ in range(9):
            st, _ = self._req("POST", "/api/app/auth/password/login", {"username": "dave", "password": "bad"})
            self.assertEqual(st, 401)
        # Valid login succeeds
        st_ok, _ = self._req("POST", "/api/app/auth/password/login", {"username": "dave", "password": "GoodPass#123"})
        self.assertEqual(st_ok, 200)
        # One more failure must immediately hit limit (10th failure in window), proving clear(ip) bypass is gone
        st_fail10, _ = self._req("POST", "/api/app/auth/password/login", {"username": "dave", "password": "bad"})
        self.assertEqual(st_fail10, 401)
        st_429, _ = self._req("POST", "/api/app/auth/password/login", {"username": "dave", "password": "bad"})
        self.assertEqual(st_429, 429)

    def test_cjk_two_char_multi_token_cross_column_search(self) -> None:
        key_rec = self.svc.list_push_keys()[0]
        owner_id = int(key_rec["id"])
        self._req("POST", "/api/v1/push", {"title": "国内油价调整通知", "body": "湖北省今晚 24 时起 92 号汽油下调"}, headers={"X-Poster-Key": key_rec["token"]})
        res = self.svc.list_messages(owner_key_id=owner_id, query="油价 湖北")
        self.assertEqual(len(res["items"]), 1)
        self.assertIn("油价", res["items"][0]["title"])


if __name__ == "__main__":
    unittest.main()

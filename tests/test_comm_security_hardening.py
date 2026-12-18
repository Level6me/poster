"""Security hardening tests for client-server communication, Passkey auth, CBOR, CSRF, and media access."""
from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService
from poster.webauthn import CBORDecodeError, cbor_decode, sanitize_redirect_uri


class CommSecurityHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db)
        self.server = PosterHTTPServer(
            ("127.0.0.1", 0),
            self.svc,
            admin_password="",
            trusted_proxies="",
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.db.close()
        self.tmp.cleanup()

    def _raw_req(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        port: int | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, raw
        finally:
            conn.close()

    def test_passkey_page_escapes_script_context_and_sets_csp_nonce(self) -> None:
        status, hdrs, raw = self._raw_req(
            "GET",
            "/auth/passkey?mode=login&state=%3C%2Fscript%3E%3Cimg%20src%3Dx%3E&device_name=a%26b%3Cc%3E",
        )
        self.assertEqual(status, 200)
        html_text = raw.decode("utf-8")
        self.assertNotIn("</script><img", html_text)
        self.assertIn("\\u003c/script\\u003e", html_text)
        self.assertIn('id="pk-cfg" type="application/json"', html_text)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("'nonce-", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")

    def test_redirect_uri_strict_allowlist_blocks_hijacking(self) -> None:
        self.assertEqual(sanitize_redirect_uri(""), "poster://auth-callback")
        self.assertEqual(sanitize_redirect_uri("poster://auth-callback"), "poster://auth-callback")
        for bad in (
            "https://attacker.example/steal",
            "http://attacker.example/steal",
            "javascript:alert(1)",
            "poster://other-host",
            "poster://auth-callback?extra=1",
        ):
            with self.assertRaises(ValueError):
                sanitize_redirect_uri(bad)
            st, _, _ = self._raw_req("GET", f"/auth/passkey?redirect_uri={bad}")
            self.assertEqual(st, 400, f"Expected 400 for redirect_uri={bad}")

    def test_auth_code_wipes_bundle_after_exchange_and_verifies_redirect_uri(self) -> None:
        user = self.svc.auth.create_user("alice", role="admin")
        bundle = self.svc.auth.issue_session(user, device_name="iPhone")
        code = self.svc.auth.create_auth_code(
            bundle,
            pkce_challenge="",
            redirect_uri="poster://auth-callback",
        )
        # Mismatched redirect_uri fails without consuming
        self.assertIsNone(
            self.svc.auth.exchange_auth_code(code, redirect_uri="https://attacker.example")
        )
        exchanged = self.svc.auth.exchange_auth_code(code, redirect_uri="poster://auth-callback")
        self.assertIsNotNone(exchanged)
        assert exchanged is not None
        self.assertEqual(exchanged["session_id"], bundle["session_id"])
        # Replay fails and stored bundle_json is wiped
        self.assertIsNone(self.svc.auth.exchange_auth_code(code))
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT bundle_json, used_at FROM auth_codes").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(str(row["bundle_json"]), "")
            self.assertGreater(float(row["used_at"]), 0)

    def test_untrusted_x_forwarded_host_ignored_and_trusted_proxy_hsts(self) -> None:
        # Untrusted peer: X-Forwarded-Host must NOT poison rp_id
        st, hdrs, raw = self._raw_req(
            "GET",
            "/api/app/auth/status",
            headers={
                "Host": "poster.local",
                "X-Forwarded-Host": "evil.example.com",
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(st, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["passkey"]["rp_id"], "poster.local")
        self.assertNotIn("strict-transport-security", hdrs)

        # Trusted proxy peer: X-Forwarded-Host & HSTS honored
        trusted_srv = PosterHTTPServer(
            ("127.0.0.1", 0),
            self.svc,
            admin_password="",
            trusted_proxies="127.0.0.1/32",
        )
        t_port = trusted_srv.server_address[1]
        t_thread = threading.Thread(target=trusted_srv.serve_forever, daemon=True)
        t_thread.start()
        try:
            st2, hdrs2, raw2 = self._raw_req(
                "GET",
                "/api/app/auth/status",
                headers={
                    "Host": "internal:8080",
                    "X-Forwarded-Host": "poster.example.com",
                    "X-Forwarded-Proto": "https",
                },
                port=t_port,
            )
            self.assertEqual(st2, 200)
            data2 = json.loads(raw2.decode("utf-8"))
            self.assertEqual(data2["passkey"]["rp_id"], "poster.example.com")
            self.assertIn("max-age=31536000", hdrs2.get("strict-transport-security", ""))
        finally:
            trusted_srv.shutdown()
            trusted_srv.server_close()

    def test_csrf_rejects_null_origin_on_cookie_post(self) -> None:
        st, _, raw = self._raw_req(
            "POST",
            "/api/app/messages/read-all",
            body=b"{}",
            headers={
                "Cookie": "poster_session=dummy",
                "Origin": "null",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(raw.decode("utf-8")).get("error"), "csrf_rejected")

    def test_media_requires_auth_when_users_exist(self) -> None:
        user = self.svc.auth.create_user("mediauser", role="admin")
        bundle = self.svc.auth.issue_session(user, device_name="iPhone")
        token = bundle["access_token"]
        push_key = bundle["push_key"]

        # Create a valid PNG file in media dir
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        media_dir = self.db_path.parent / "media"
        media_dir.mkdir(parents=True, exist_ok=True)
        fname = "a" * 32 + ".png"
        (media_dir / fname).write_bytes(png_bytes)

        # Anonymous request rejected with 401
        st_anon, _, _ = self._raw_req("GET", f"/media/{fname}")
        self.assertEqual(st_anon, 401)

        # Authenticated via Passkey Bearer succeeds
        st_bearer, _, body_b = self._raw_req(
            "GET", f"/media/{fname}", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(st_bearer, 200)
        self.assertEqual(body_b, png_bytes)

        # Authenticated via X-Poster-Key (used by iOS NSE) succeeds
        st_key, _, body_k = self._raw_req(
            "GET", f"/media/{fname}", headers={"X-Poster-Key": push_key}
        )
        self.assertEqual(st_key, 200)
        self.assertEqual(body_k, png_bytes)

    def test_cbor_decoder_bounds_depth_and_length(self) -> None:
        # Deeply nested arrays (30 levels > 16)
        deep = b"\x81" * 30 + b"\x00"
        with self.assertRaises(CBORDecodeError):
            cbor_decode(deep)

        # Oversized declared array length (0x9a + 1,000,000)
        huge_array = b"\x9a\x00\x0f\x42\x40\x00"
        with self.assertRaises(CBORDecodeError):
            cbor_decode(huge_array)

        # Oversized declared map length
        huge_map = b"\xba\x00\x0f\x42\x40\x00"
        with self.assertRaises(CBORDecodeError):
            cbor_decode(huge_map)

    def test_passkey_login_options_rate_limited(self) -> None:
        # Exhaust 30/min limit
        for _ in range(30):
            st, _, _ = self._raw_req(
                "POST",
                "/api/app/auth/passkey/login/options",
                body=b"{}",
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st, 200)
        st_lim, _, _ = self._raw_req(
            "POST",
            "/api/app/auth/passkey/login/options",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_lim, 429)


if __name__ == "__main__":
    unittest.main()

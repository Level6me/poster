"""Security audit v1.4.4 regression tests (key lifecycle, scoped key isolation, ZK hydrate token, PKCE, worker LA ZK)."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from poster.apns import redact_apns_payload_for_relay
from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


class TestKeySystemAndZeroKnowledgeV144(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_delete_user_revokes_push_keys_and_data(self) -> None:
        admin = self.svc.auth.create_user("admin1", role="admin")
        member = self.svc.auth.create_user("member1", role="member")
        m_keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == int(member["id"])]
        self.assertTrue(m_keys)
        token = m_keys[0]["token"]
        self.assertIsNotNone(self.svc.verify_push_key(token))
        # Push a message into member's mailbox
        self.svc.push({"title": "m1", "body": "hello"}, owner_key_id=int(m_keys[0]["id"]))
        # Delete member
        deleted = self.svc.auth.delete_user(int(member["id"]), actor_user_id=int(admin["id"]))
        self.assertTrue(deleted)
        # Key must be completely removed and immediately rejected
        self.assertIsNone(self.svc.verify_push_key(token))
        remaining = [k for k in self.svc.list_push_keys() if k["token"] == token]
        self.assertEqual(remaining, [])

    def test_create_push_key_initializes_non_empty_device_secret_hash(self) -> None:
        rec = self.svc.create_push_key("ci-bot", channel_scope="ops")
        self.assertTrue(str(rec.get("device_secret_hash") or ""))
        self.assertEqual(len(str(rec["device_secret_hash"])), 64)

    def test_env_session_secret_override(self) -> None:
        custom = "env-session-secret-0123456789abcdef"
        with patch.dict(os.environ, {"POSTER_SESSION_SECRET": custom}, clear=False):
            svc2 = PosterService(self.db, start_background=False)
            try:
                self.assertEqual(svc2.auth.session_secret, custom.encode("utf-8"))
            finally:
                svc2.shutdown()

    def test_can_access_media_blocks_orphan_in_multi_user_mode(self) -> None:
        # Single-user deployment (<= 1 Passkey user): unowned legacy media allowed for sole owner
        self.assertTrue(self.svc.can_access_media("a" * 32 + ".png", owner_key_id=1))
        self.svc.auth.create_user("owner1", role="admin")
        self.assertTrue(self.svc.can_access_media("a" * 32 + ".png", owner_key_id=1))
        # Multi-user deployment (> 1 Passkey users): unowned orphan media denied unless global channel icon
        self.svc.auth.create_user("owner2", role="member")
        self.assertFalse(self.svc.can_access_media("a" * 32 + ".png", owner_key_id=1))
        self.svc.record_media_owner("a" * 32 + ".png", 1)
        self.assertTrue(self.svc.can_access_media("a" * 32 + ".png", owner_key_id=1))
        self.assertFalse(self.svc.can_access_media("a" * 32 + ".png", owner_key_id=2))

    def test_hydrate_token_roundtrip_and_relay_redaction(self) -> None:
        tok = self.svc.issue_hydrate_token(42, 7, ttl_seconds=120)
        self.assertTrue(tok.startswith("pht_"))
        self.assertEqual(self.svc.verify_hydrate_token(tok, 42), 7)
        self.assertIsNone(self.svc.verify_hydrate_token(tok, 43))
        self.assertIsNone(self.svc.verify_hydrate_token(tok + "x", 42))

        redacted = redact_apns_payload_for_relay(
            {
                "aps": {"alert": {"title": "Secret", "body": "OTP 123456"}},
                "poster": {"v": 1, "id": 42, "hydrate_token": tok, "copy": "123456"},
            },
            push_type="alert",
        )
        self.assertEqual(redacted["aps"]["alert"]["body"], "收到一条新消息")
        self.assertEqual(redacted["poster"]["hydrate_token"], tok)
        self.assertNotIn("copy", redacted["poster"])

    def test_worker_js_redacts_liveactivity_and_keeps_hydrate_token(self) -> None:
        worker_src = (Path(__file__).resolve().parents[1] / "apns-relay" / "worker.js").read_text(encoding="utf-8")
        self.assertIn('if (pushType === "liveactivity")', worker_src)
        self.assertIn('"hydrate_token"', worker_src)


class TestHTTPHardeningV144(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="strong-admin-password")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="ignore")
        conn.close()
        try:
            return resp.status, json.loads(data)
        except Exception:
            return resp.status, {"raw": data}

    def test_scoped_push_key_blocked_from_app_inbox_and_devices(self) -> None:
        scoped = self.svc.create_push_key("ci-ops", channel_scope="ops")
        status, obj = self._req("GET", "/api/app/messages", headers={"X-Poster-Key": scoped["token"]})
        self.assertEqual(status, 403)
        self.assertEqual(obj.get("error"), "scoped_push_key_write_only")

        # Unscoped freshly created key without device_secret cannot bind APNs device directly
        unscoped = self.svc.create_push_key("server-only")
        status2, obj2 = self._req(
            "POST",
            "/api/app/devices",
            body={"channel_type": "apns", "apns_token": "ab" * 32},
            headers={"X-Poster-Key": unscoped["token"]},
        )
        self.assertEqual(status2, 403)
        self.assertEqual(obj2.get("error"), "device_binding_requires_proof")

    def test_hydrate_token_works_in_passkey_only_mode_and_blocks_privacy(self) -> None:
        admin = self.svc.auth.create_user("alice", role="admin")
        user_keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == int(admin["id"])]
        key_id = int(user_keys[0]["id"])
        key_tok = str(user_keys[0]["token"])
        normal = self.svc.push({"title": "正常通知", "body": "内容A"}, owner_key_id=key_id)
        secret = self.svc.push({"title": "私密通知", "body": "验证码9999", "privacy": True}, owner_key_id=key_id)
        mid_normal = int((normal.get("message") or normal)["id"])
        mid_secret = int((secret.get("message") or secret)["id"])

        # Bare X-Poster-Key rejected in Passkey mode
        st_raw, _ = self._req("GET", f"/api/app/messages/{mid_normal}", headers={"X-Poster-Key": key_tok})
        self.assertEqual(st_raw, 401)

        # Valid single-message hydrate token succeeds ONLY for that exact non-private message
        htok_normal = self.svc.issue_hydrate_token(mid_normal, key_id)
        st_ok, obj_ok = self._req(
            "GET", f"/api/app/messages/{mid_normal}", headers={"X-Poster-Hydrate-Token": htok_normal}
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(obj_ok.get("title"), "正常通知")

        # Cannot use mid_normal's hydrate token to read mid_secret
        st_cross, _ = self._req(
            "GET", f"/api/app/messages/{mid_secret}", headers={"X-Poster-Hydrate-Token": htok_normal}
        )
        self.assertEqual(st_cross, 401)

        # Even a token minted for a privacy=True message must be rejected with 403
        htok_priv = self.svc.issue_hydrate_token(mid_secret, key_id)
        st_priv, obj_priv = self._req(
            "GET", f"/api/app/messages/{mid_secret}", headers={"X-Poster-Hydrate-Token": htok_priv}
        )
        self.assertEqual(st_priv, 403)
        self.assertEqual(obj_priv.get("error"), "privacy_message")

    def test_http_auth_exchange_removed(self) -> None:
        admin = self.svc.auth.create_user("bob", role="admin")
        bundle = self.svc.auth.issue_session(admin, auth_method="passkey")
        st, _ = self._req(
            "POST",
            "/api/app/auth/exchange",
            body={"code": "pac_test"},
            headers={"Authorization": f"Bearer {bundle['access_token']}"},
        )
        self.assertEqual(st, 400)


if __name__ == "__main__":
    unittest.main()

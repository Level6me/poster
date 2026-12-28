"""Unit tests for Apple iPhone/iPad hardware model mapping & session device-name sync (v1.5.3)."""
from __future__ import annotations

import os
import tempfile
import unittest

from poster.db import PosterDB
from poster.device_models import is_specific_device_name, normalize_device_name, resolve_apple_model_id
from poster.service import PosterService


class TestDeviceModelsV153(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "poster.db")
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_resolve_and_normalize_apple_models(self) -> None:
        self.assertEqual(resolve_apple_model_id("iPhone17,2"), "iPhone 16 Pro Max")
        self.assertEqual(resolve_apple_model_id("iPad16,6"), 'iPad Pro 13" (M4)')
        self.assertEqual(resolve_apple_model_id("iPhone99,9"), "iPhone99,9")
        self.assertEqual(normalize_device_name("iPhone17,1"), "iPhone 16 Pro")
        self.assertEqual(normalize_device_name("Alice (iPad16,4)"), 'Alice (iPad Pro 11" (M4))')
        self.assertEqual(normalize_device_name("Web 管理后台"), "Web 管理后台")
        self.assertFalse(is_specific_device_name("iPhone"))
        self.assertFalse(is_specific_device_name("iPad"))
        self.assertTrue(is_specific_device_name("iPhone 16 Pro Max"))
        self.assertTrue(is_specific_device_name('iPad Pro 13" (M4)'))

    def test_register_device_normalizes_model_and_updates_session_name(self) -> None:
        owner = self.svc.default_owner_key_id()
        # Create a user + session initially named generic "iPhone"
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                "VALUES ('alice','Alice','admin','active','h',1,1000,1000)"
            )
            uid = int(cur.lastrowid)
        self.svc.auth.issue_session(
            self.svc.auth.get_user(uid),
            auth_method="apple",
            device_name="iPhone",
            device_id="ins_test_device_01",
        )
        initial_sessions = self.svc.auth.list_sessions(uid)
        self.assertEqual(initial_sessions[0]["device_name"], "iPhone")

        # Register APNs device reporting hardware identifier iPhone17,2
        dev = self.svc.register_device(
            {
                "channel_type": "apns",
                "apns_token": "a" * 64,
                "apns_env": "production",
                "name": "iPhone17,2",
                "platform": "iOS 18.4",
                "device_id": "ins_test_device_01",
            },
            owner_key_id=owner,
        )
        self.assertEqual(dev["name"], "iPhone 16 Pro Max")

        # Session device_name should automatically upgrade from generic "iPhone" to "iPhone 16 Pro Max"
        sessions = self.svc.auth.list_all_sessions()
        matched = [s for s in sessions if s["device_id"] == "ins_test_device_01"]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["device_name"], "iPhone 16 Pro Max")

    def test_issue_session_normalizes_raw_ipad_identifier(self) -> None:
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "INSERT INTO users(username, display_name, role, status, webauthn_user_handle, token_version, created_at, updated_at) "
                "VALUES ('bob','Bob','member','active','h2',1,1000,1000)"
            )
            uid = int(cur.lastrowid)
        self.svc.auth.issue_session(
            self.svc.auth.get_user(uid),
            auth_method="apple",
            device_name="iPad16,6",
            device_id="ins_ipad_01",
        )
        bob_sessions = self.svc.auth.list_sessions(uid)
        self.assertEqual(bob_sessions[0]["device_name"], 'iPad Pro 13" (M4)')


if __name__ == "__main__":
    unittest.main()

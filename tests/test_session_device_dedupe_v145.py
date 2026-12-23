"""Regression tests for v1.4.5 session deduplication and stale device cleanup."""
from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from poster.db import PosterDB
from poster.service import PosterService


class TestSessionAndDeviceDedupeV145(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self._tmp.name) / "poster.db")
        self.svc = PosterService(self.db, start_background=False)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_issue_session_replaces_same_device_id_and_web_admin_duplicates(self) -> None:
        user = self.svc.auth.create_user("alice", role="admin")
        s1 = self.svc.auth.issue_session(user, device_name="iPhone", device_id="ins_device_1", ip="1.2.3.4")
        s2 = self.svc.auth.issue_session(user, device_name="iPhone", device_id="ins_device_1", ip="1.2.3.4")
        active = [s for s in self.svc.auth.list_all_sessions() if s["user_id"] == int(user["id"])]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["id"], s2["session_id"])
        self.assertNotEqual(s1["session_id"], s2["session_id"])

        # Web Admin without device_id deduplicates by (user, device_name, ip, ua)
        self.svc.auth.issue_session(user, device_name="Web 管理后台", device_id="", ip="5.6.7.8", user_agent="Chrome")
        w2 = self.svc.auth.issue_session(user, device_name="Web 管理后台", device_id="", ip="5.6.7.8", user_agent="Chrome")
        active2 = [s for s in self.svc.auth.list_all_sessions() if s["user_id"] == int(user["id"])]
        web_sessions = [s for s in active2 if s["device_name"] == "Web 管理后台"]
        self.assertEqual(len(web_sessions), 1)
        self.assertEqual(web_sessions[0]["id"], w2["session_id"])

    def test_cleanup_duplicate_sessions_and_revoke_marks_device_offline(self) -> None:
        user = self.svc.auth.create_user("bob", role="admin")
        uid = int(user["id"])
        keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == uid]
        owner_id = int(keys[0]["id"])

        # Simulate legacy multiple Web Admin sessions from different IPs
        self.svc.auth.issue_session(user, device_name="Web 管理后台", device_id="", ip="1.1.1.1")
        self.svc.auth.issue_session(user, device_name="Web 管理后台", device_id="", ip="2.2.2.2")
        latest_web = self.svc.auth.issue_session(user, device_name="Web 管理后台", device_id="", ip="3.3.3.3")
        revoked = self.svc.auth.cleanup_duplicate_sessions(keep_session_id=latest_web["session_id"])
        self.assertEqual(revoked, 2)
        self.assertEqual(len([s for s in self.svc.auth.list_all_sessions() if s["user_id"] == uid]), 1)

        # Revoking an app device's session marks its app_session device inactive
        app_sess = self.svc.auth.issue_session(user, device_name="iPhone", device_id="ins_phone_a")
        self.svc.register_device(
            {"channel_type": "app_session", "device_id": "ins_phone_a", "name": "iPhone", "platform": "iOS 27", "app_version": "2.5.13"},
            owner_key_id=owner_id,
        )
        self.svc.auth.revoke_session(uid, app_sess["session_id"])
        devs = self.svc.list_devices(owner_key_id=owner_id)
        self.assertEqual(len(devs), 1)
        self.assertFalse(devs[0]["active"])
        self.assertFalse(devs[0]["online"])

    def test_device_online_flag_and_stale_old_version_cleanup(self) -> None:
        user = self.svc.auth.create_user("carol", role="admin")
        uid = int(user["id"])
        owner_id = [int(k["id"]) for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == uid][0]

        old_dev = self.svc.register_device(
            {"channel_type": "app_session", "device_id": "ins_old_phone", "name": "iPhone", "platform": "iOS 27", "app_version": "2.4.0"},
            owner_key_id=owner_id,
        )
        # Age the old device by 2 days -> online must be False
        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE devices SET last_seen_at=? WHERE id=?", (time.time() - 172800, old_dev["id"]))
        devs_before = self.svc.list_devices(owner_key_id=owner_id)
        self.assertFalse(devs_before[0]["online"])

        # New version registers with a new device_id -> old ghost row auto-cleaned
        new_dev = self.svc.register_device(
            {"channel_type": "app_session", "device_id": "ins_new_phone", "name": "iPhone", "platform": "iOS 27", "app_version": "2.5.14"},
            owner_key_id=owner_id,
        )
        devs_after = self.svc.list_devices(owner_key_id=owner_id)
        self.assertEqual(len(devs_after), 1)
        self.assertEqual(devs_after[0]["id"], new_dev["id"])
        self.assertEqual(devs_after[0]["app_version"], "2.5.14")
        self.assertTrue(devs_after[0]["online"])

        # Prune removes inactive / stale devices
        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE devices SET active=0 WHERE id=?", (new_dev["id"],))
        removed = self.svc.prune_stale_devices(owner_key_id=owner_id)
        self.assertEqual(removed, 1)
        self.assertEqual(self.svc.list_devices(owner_key_id=owner_id), [])


if __name__ == "__main__":
    unittest.main()

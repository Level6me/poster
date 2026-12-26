"""v1.4.19: self-service account deletion (DELETE /api/app/auth/account via auth.delete_self_account)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from poster.db import PosterDB
from poster.service import PosterService


class TestSelfAccountDeletionV1419(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_admin_can_still_not_delete_self_via_admin_api(self) -> None:
        admin = self.svc.auth.create_user("admin1", role="admin")
        with self.assertRaises(ValueError):
            self.svc.auth.delete_user(int(admin["id"]), actor_user_id=int(admin["id"]))

    def test_last_admin_can_delete_own_account(self) -> None:
        admin = self.svc.auth.create_user("admin1", role="admin")
        keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == int(admin["id"])]
        self.assertTrue(keys)
        token = keys[0]["token"]
        self.svc.push({"title": "m1", "body": "hello"}, owner_key_id=int(keys[0]["id"]))
        self.assertTrue(self.svc.auth.delete_self_account(int(admin["id"])))
        self.assertEqual(self.svc.auth.user_count(), 0)
        self.assertIsNone(self.svc.verify_push_key(token))

    def test_member_can_delete_own_account(self) -> None:
        self.svc.auth.create_user("admin1", role="admin")
        member = self.svc.auth.create_user("member1", role="member")
        self.assertTrue(self.svc.auth.delete_self_account(int(member["id"])))
        self.assertEqual(self.svc.auth.user_count(), 1)

    def test_delete_self_unknown_user_returns_false(self) -> None:
        self.assertFalse(self.svc.auth.delete_self_account(424242))


if __name__ == "__main__":
    unittest.main()

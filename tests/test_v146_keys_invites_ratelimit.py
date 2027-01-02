"""v1.4.6 tests: multi-channel push key scope, key expiration, test push rate limiting, and app invite revocation."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

_NO_PROXY_OPENER = build_opener(ProxyHandler({}))

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


class TestV146KeysInvitesAndRateLimit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self._tmp.name) / "poster.db")
        self.svc = PosterService(self.db)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret")
        self.port = self.server.server_address[1]
        self._th = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._th.start()
        self.base = f"http://127.0.0.1:{self.port}"
        _, login = self._req("POST", "/api/app/auth/login", {"password": "secret"})
        self.admin_token = login["token"]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body=None, headers=None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with _NO_PROXY_OPENER.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as err:
            raw = err.read().decode("utf-8")
            try:
                return err.code, json.loads(raw)
            except Exception:
                return err.code, {"raw": raw}

    def test_multi_channel_scope_push_and_isolation(self) -> None:
        auth = {"Authorization": f"Bearer {self.admin_token}"}
        st, created = self._req(
            "POST",
            "/api/app/keys",
            {"name": "Ops+CI", "channel_scope": "ops, ci, ops"},
            headers=auth,
        )
        self.assertEqual(st, 200)
        self.assertEqual(created["channel_scope"], "ops,ci")
        token = created["token"]

        # Allowed channels 'ops' and 'ci' stay as requested
        st1, res1 = self._req(
            "POST",
            "/api/v1/push",
            {"channel": "ci", "title": "Build OK", "card_key": "ci-card-1"},
            headers={"X-Poster-Key": token},
        )
        self.assertEqual(st1, 200)
        self.assertEqual(res1["message"]["channel"], "ci")

        st2, res2 = self._req(
            "POST",
            "/api/v1/push",
            {"channel": "ops", "title": "CPU OK"},
            headers={"X-Poster-Key": token},
        )
        self.assertEqual(st2, 200)
        self.assertEqual(res2["message"]["channel"], "ops")

        # Unrelated channel is forced to first allowed scope ('ops')
        st3, res3 = self._req(
            "POST",
            "/api/v1/push",
            {"channel": "finance", "title": "Blocked Channel"},
            headers={"X-Poster-Key": token},
        )
        self.assertEqual(st3, 200)
        self.assertEqual(res3["message"]["channel"], "ops")

        # Deleting a message outside scope via this key is forbidden
        other_key = self.svc.create_push_key("AdminAll", "")
        other_owner = self.svc.resolve_mailbox_owner_id(other_key)
        self.svc.push(
            {"channel": "finance", "title": "Private", "card_key": "fin-1"},
            owner_key_id=self.svc.resolve_mailbox_owner_id(created),
        )
        st_del, _ = self._req(
            "DELETE",
            "/api/v1/cards/fin-1",
            headers={"X-Poster-Key": token},
        )
        self.assertEqual(st_del, 403)
        self.assertGreater(other_owner, 0)

    def test_push_key_expiration(self) -> None:
        auth = {"Authorization": f"Bearer {self.admin_token}"}
        expired_ts = time.time() - 60
        st, created = self._req(
            "POST",
            "/api/app/keys",
            {"name": "ExpiredKey", "expires_at": expired_ts},
            headers=auth,
        )
        self.assertEqual(st, 200)
        self.assertAlmostEqual(created["expires_at"], expired_ts, delta=1.0)

        st_push, _ = self._req(
            "POST",
            "/api/v1/push",
            {"title": "Should Fail"},
            headers={"X-Poster-Key": created["token"]},
        )
        self.assertEqual(st_push, 401)

        st_valid, valid_key = self._req(
            "POST",
            "/api/app/keys",
            {"name": "7dKey", "expires_in_days": 7},
            headers=auth,
        )
        self.assertEqual(st_valid, 200)
        self.assertGreater(valid_key["expires_at"], time.time() + 6 * 86400)
        st_ok, _ = self._req(
            "POST",
            "/api/v1/push",
            {"title": "Should Succeed"},
            headers={"X-Poster-Key": valid_key["token"]},
        )
        self.assertEqual(st_ok, 200)

    def test_app_invite_list_and_revoke(self) -> None:
        auth = {"Authorization": f"Bearer {self.admin_token}"}
        st_c, inv = self._req(
            "POST",
            "/api/app/auth/invites",
            {"purpose": "invite_member", "role": "member", "ttl_seconds": 600},
            headers=auth,
        )
        self.assertEqual(st_c, 200)
        inv_id = inv["id"]

        st_l, listed = self._req("GET", "/api/app/auth/invites", headers=auth)
        self.assertEqual(st_l, 200)
        self.assertTrue(any(item["id"] == inv_id for item in listed["items"]))

        st_d, res_d = self._req("DELETE", f"/api/app/auth/invites/{inv_id}", headers=auth)
        self.assertEqual(st_d, 200)
        self.assertTrue(res_d["ok"])

        st_l2, listed2 = self._req("GET", "/api/app/auth/invites", headers=auth)
        self.assertEqual(st_l2, 200)
        self.assertFalse(any(item["id"] == inv_id for item in listed2["items"]))

    def test_push_test_rate_limit(self) -> None:
        auth = {"Authorization": f"Bearer {self.admin_token}"}
        statuses = []
        for idx in range(6):
            st, _ = self._req(
                "POST",
                "/api/app/push-test",
                {"title": f"Ping {idx}", "body": "test"},
                headers=auth,
            )
            statuses.append(st)
        self.assertEqual(statuses[:5], [200, 200, 200, 200, 200])
        self.assertEqual(statuses[5], 429)


if __name__ == "__main__":
    unittest.main()

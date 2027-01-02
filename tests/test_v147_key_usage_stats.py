"""v1.4.7 tests: per-key sent_key_id tracking and accurate used_channels / sent_count aggregation."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

_NO_PROXY_OPENER = build_opener(ProxyHandler({}))

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


class TestV147PerKeyUsageStats(unittest.TestCase):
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

    def test_distinct_keys_same_user_report_separate_used_channels_and_counts(self) -> None:
        auth = {"Authorization": f"Bearer {self.admin_token}"}
        # Create two full-channel keys and assign both to the same user mailbox (user_id=7)
        _, key_a = self._req("POST", "/api/app/keys", {"name": "Key A", "channel_scope": ""}, headers=auth)
        _, key_b = self._req("POST", "/api/app/keys", {"name": "Key B", "channel_scope": ""}, headers=auth)
        _, key_c = self._req("POST", "/api/app/keys", {"name": "Key C Unused", "channel_scope": ""}, headers=auth)
        with self.db.tx(write=True) as conn:
            conn.execute(
                "UPDATE push_keys SET user_id=7 WHERE id IN (?,?,?)",
                (key_a["id"], key_b["id"], key_c["id"]),
            )
        self.svc._invalidate_keys_cache()

        # Key A sends 2 messages to 'ops' and 1 live card to 'ci'
        st1, _ = self._req("POST", "/api/v1/push", {"channel": "ops", "title": "A1"}, headers={"X-Poster-Key": key_a["token"]})
        st2, _ = self._req("POST", "/api/v1/push", {"channel": "ops", "title": "A2"}, headers={"X-Poster-Key": key_a["token"]})
        st3, _ = self._req("PUT", "/api/v1/cards/ci-card", {"channel": "ci", "title": "CI"}, headers={"X-Poster-Key": key_a["token"]})
        self.assertEqual((st1, st2, st3), (200, 200, 200))

        # Key B sends 1 message to 'social' via shorthand
        st4, _ = self._req("GET", f"/p/{key_b['token']}/Hello/World?channel=social")
        self.assertEqual(st4, 200)

        # Fetch /api/app/keys and verify completely separate per-key usage stats
        st_k, res_k = self._req("GET", "/api/app/keys", headers=auth)
        self.assertEqual(st_k, 200)
        by_id = {int(item["id"]): item for item in res_k["items"]}

        info_a = by_id[int(key_a["id"])]
        self.assertEqual(info_a["sent_count"], 3)
        a_channels = {c["channel_id"]: c["count"] for c in info_a["used_channels"]}
        self.assertEqual(a_channels, {"ops": 2, "ci": 1})

        info_b = by_id[int(key_b["id"])]
        self.assertEqual(info_b["sent_count"], 1)
        b_channels = {c["channel_id"]: c["count"] for c in info_b["used_channels"]}
        self.assertEqual(b_channels, {"social": 1})

        info_c = by_id[int(key_c["id"])]
        self.assertEqual(info_c["sent_count"], 0)
        self.assertEqual(info_c["used_channels"], [])


if __name__ == "__main__":
    unittest.main()

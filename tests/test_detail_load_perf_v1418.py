"""Tests for v1.4.18 smart non-lite short messages and batch full-message prefetch endpoint."""
from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


class TestDetailLoadPerfV1418(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "detail_perf.db")
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.owner1 = self.svc.default_owner_key_id()
        self.key1 = self.svc.list_push_keys()[0]["token"]
        key2_rec = self.svc.create_push_key("other-box")
        self.owner2 = int(key2_rec["id"])
        self.key2 = str(key2_rec["token"])

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _get(self, path: str, key: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = {"X-Poster-Key": key}
            if headers:
                hdrs.update(headers)
            conn.request("GET", path, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            rh = {k.lower(): v for k, v in resp.getheaders()}
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, rh, parsed
        finally:
            conn.close()

    def test_smart_lite_keeps_short_messages_full_and_trims_heavy_ones(self) -> None:
        short_res = self.svc.push(
            {"channel": "alerts", "title": "验证码", "body": "您的登录验证码是 884210，5 分钟内有效。", "notify": False},
            owner_key_id=self.owner1,
        )
        long_res = self.svc.push(
            {"channel": "alerts", "title": "长文报告", "body": "详细正文内容 " * 200, "notify": False},
            owner_key_id=self.owner1,
        )
        html_res = self.svc.push(
            {
                "channel": "alerts",
                "title": "HTML 邮件",
                "body": "",
                "blocks": [{"type": "html", "html": "<div><p>Rich newsletter content</p></div>"}],
                "notify": False,
            },
            owner_key_id=self.owner1,
        )

        st, _, data = self._get("/api/app/messages?lite=1&limit=10", self.key1)
        self.assertEqual(st, 200)
        by_id = {m["id"]: m for m in data["items"]}

        short_msg = by_id[short_res["message"]["id"]]
        self.assertFalse(short_msg["lite"])
        self.assertEqual(short_msg["body"], "您的登录验证码是 884210，5 分钟内有效。")

        long_msg = by_id[long_res["message"]["id"]]
        self.assertTrue(long_msg["lite"])
        self.assertEqual(long_msg["body"], "")

        html_msg = by_id[html_res["message"]["id"]]
        self.assertTrue(html_msg["lite"])

    def test_batch_full_messages_order_isolation_cap_and_etag(self) -> None:
        m1 = self.svc.push({"title": "M1", "body": "Long 1 " * 150, "notify": False}, owner_key_id=self.owner1)["message"]["id"]
        m2 = self.svc.push({"title": "M2", "body": "Long 2 " * 150, "notify": False}, owner_key_id=self.owner1)["message"]["id"]
        m_other = self.svc.push({"title": "Other", "body": "Secret " * 150, "notify": False}, owner_key_id=self.owner2)["message"]["id"]

        st, hdrs, data = self._get(f"/api/app/messages/batch?ids={m2},{m1},{m_other},{m2}", self.key1)
        self.assertEqual(st, 200)
        items = data["items"]
        # Preserves order, deduplicates, and strictly excludes other mailbox's message
        self.assertEqual([it["id"] for it in items], [m2, m1])
        self.assertIn("Long 2", items[0]["body"])
        self.assertIn("Long 1", items[1]["body"])
        self.assertFalse(items[0].get("lite", False))
        etag = hdrs.get("etag", "")
        self.assertTrue(etag.startswith('W/"'))

        st_304, _, _ = self._get(
            f"/api/app/messages/batch?ids={m2},{m1},{m_other},{m2}",
            self.key1,
            headers={"If-None-Match": etag},
        )
        self.assertEqual(st_304, 304)


if __name__ == "__main__":
    unittest.main()

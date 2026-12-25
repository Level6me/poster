"""Tests for v1.4.17 server <-> client communication pipeline optimizations."""
from __future__ import annotations

import gzip
import http.client
import json
import os
import tempfile
import threading
import unittest

from poster.db import PosterDB
from poster.server import PosterHandler, PosterHTTPServer
from poster.service import PosterService


class TestCommsPerfV1417(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "comms.db")
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        keys = self.svc.list_push_keys()
        self.key_token = keys[0]["token"]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _raw(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = {"X-Poster-Key": self.key_token}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, raw
        finally:
            conn.close()

    def test_tcp_nodelay_enabled(self) -> None:
        self.assertTrue(PosterHandler.disable_nagle_algorithm)

    def test_etag_304_and_invalidation_on_bootstrap_channels_and_message(self) -> None:
        pushed = self.svc.push(
            {"channel": "ops", "title": "Hello Comms", "body": "B" * 800, "notify": False},
            owner_key_id=self.svc.default_owner_key_id(),
        )
        msg_id = int(pushed["message"]["id"])

        for path in ("/api/app/bootstrap?include_feed=1", "/api/app/channels", f"/api/app/messages/{msg_id}"):
            st1, h1, raw1 = self._raw("GET", path, headers={"Accept-Encoding": "gzip"})
            self.assertEqual(st1, 200)
            etag1 = h1.get("etag", "")
            self.assertTrue(etag1.startswith('W/"'), f"Missing weak ETag on {path}: {h1}")
            if len(raw1) > 0 and h1.get("content-encoding") == "gzip":
                parsed = json.loads(gzip.decompress(raw1).decode("utf-8"))
                self.assertIsInstance(parsed, dict)

            st2, h2, raw2 = self._raw("GET", path, headers={"If-None-Match": etag1, "Accept-Encoding": "gzip"})
            self.assertEqual(st2, 304)
            self.assertEqual(raw2, b"")
            self.assertEqual(h2.get("etag"), etag1)

        # Mutate message -> bootstrap & message ETag MUST change and return 200
        st_m, h_m, _ = self._raw("GET", f"/api/app/messages/{msg_id}")
        old_msg_etag = h_m["etag"]
        self.svc.mutate_message(msg_id, "read", owner_key_id=self.svc.default_owner_key_id())
        st3, h3, raw3 = self._raw("GET", f"/api/app/messages/{msg_id}", headers={"If-None-Match": old_msg_etag})
        self.assertEqual(st3, 200)
        self.assertNotEqual(h3.get("etag"), old_msg_etag)
        self.assertTrue(json.loads(raw3.decode("utf-8"))["is_read"])

    def test_inbound_gzip_push_and_zip_bomb_protection(self) -> None:
        payload = json.dumps({"title": "Gzip Push", "body": "Compressed body " * 50, "notify": False}).encode("utf-8")
        gz_body = gzip.compress(payload)
        st, _, raw = self._raw(
            "POST",
            "/api/v1/push",
            body=gz_body,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )
        self.assertEqual(st, 200, raw)
        res = json.loads(raw.decode("utf-8"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["message"]["title"], "Gzip Push")

        # Zip bomb (> 1.5MB decompressed from tiny gzip payload) must be rejected with 400
        bomb = gzip.compress(b'{"body":"' + (b"A" * 2_000_000) + b'"}')
        self.assertLess(len(bomb), 50_000)
        st_bomb, _, _ = self._raw(
            "POST",
            "/api/v1/push",
            body=bomb,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )
        self.assertEqual(st_bomb, 400)


if __name__ == "__main__":
    unittest.main()

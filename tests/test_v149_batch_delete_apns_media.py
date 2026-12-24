"""Regression tests for v1.4.9: batch channel delete, fast bulk purge, APNs retry/logging, and media quota cleanup."""
from __future__ import annotations

import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from poster.apns import APNsConfig, send_apns_push
from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService


def _gen_p8_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


class _FakeResp:
    def __init__(self, status_code: int, text: str = "", headers: dict[str, str] | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.reason_phrase = "OK" if status_code == 200 else "Error"


class _FlakyClient:
    def __init__(self, actions):
        self._actions = list(actions)
        self.calls = 0

    def post(self, *args, **kwargs):
        self.calls += 1
        act = self._actions.pop(0)
        if isinstance(act, Exception):
            raise act
        return act


class TestV149BatchDeleteApnsAndMedia(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db)
        self.key_info = self.svc.create_push_key("owner-a")
        self.key_b = self.svc.create_push_key("owner-b")
        self.owner_a = int(self.key_info["id"])
        self.owner_b = int(self.key_b["id"])

    def tearDown(self) -> None:
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_batch_delete_channels_atomic_and_isolated(self) -> None:
        # Build 3-level hierarchy under alpha & beta + messages
        self.svc.upsert_channel({"id": "alpha", "name": "Alpha"}, owner_key_id=self.owner_a)
        self.svc.upsert_channel({"id": "alpha.sub", "name": "Alpha Sub", "parent_id": "alpha"}, owner_key_id=self.owner_a)
        self.svc.upsert_channel({"id": "alpha.sub.leaf", "name": "Alpha Leaf", "parent_id": "alpha.sub"}, owner_key_id=self.owner_a)
        self.svc.upsert_channel({"id": "beta", "name": "Beta"}, owner_key_id=self.owner_a)
        self.svc.upsert_channel({"id": "gamma", "name": "Gamma"}, owner_key_id=self.owner_a)

        for i in range(12):
            self.svc.push(
                {"channel": "alpha.sub.leaf", "title": f"a-{i}", "body": f"body-{i}", "card_key": f"ck-a-{i}"},
                owner_key_id=self.owner_a,
            )
        for i in range(5):
            self.svc.push(
                {"channel": "beta", "title": f"b-{i}", "body": f"body-{i}"},
                owner_key_id=self.owner_a,
            )
        # Owner B also has a message in gamma; deleting gamma as owner A must keep owner B's message
        self.svc.push({"channel": "gamma", "title": "b-keep", "body": "keep"}, owner_key_id=self.owner_b)
        self.svc.push({"channel": "gamma", "title": "a-drop", "body": "drop"}, owner_key_id=self.owner_a)

        res = self.svc.delete_channels_batch(
            ["alpha", "beta", "gamma", "default", "already-gone"],
            owner_key_id=self.owner_a,
        )
        self.assertTrue(res["ok"])
        self.assertIn("default", res["skipped"])
        self.assertIn("already-gone", res["not_found"])
        self.assertEqual(res["purged_messages"], 18)
        self.assertEqual(res["unread"], 0)
        self.assertIsInstance(res["channels"], list)

        # Verify owner A messages & FTS purged, owner B message intact
        with self.db.tx(write=False) as conn:
            cnt_a = conn.execute("SELECT COUNT(*) FROM messages WHERE owner_key_id=?", (self.owner_a,)).fetchone()[0]
            cnt_b = conn.execute("SELECT COUNT(*) FROM messages WHERE owner_key_id=?", (self.owner_b,)).fetchone()[0]
            fts_cnt = conn.execute("SELECT COUNT(*) FROM messages_fts").fetchone()[0]
            self.assertEqual(cnt_a, 0)
            self.assertEqual(cnt_b, 1)
            self.assertEqual(fts_cnt, 1)
            # alpha & beta removed, gamma reassigned to owner_b
            self.assertIsNone(conn.execute("SELECT id FROM channels WHERE id='alpha'").fetchone())
            self.assertIsNone(conn.execute("SELECT id FROM channels WHERE id='alpha.sub.leaf'").fetchone())
            self.assertIsNone(conn.execute("SELECT id FROM channels WHERE id='beta'").fetchone())
            g_row = conn.execute("SELECT owner_key_id FROM channels WHERE id='gamma'").fetchone()
            self.assertIsNotNone(g_row)
            self.assertEqual(int(g_row["owner_key_id"]), self.owner_b)

    def test_apns_direct_retries_on_transport_error_and_5xx(self) -> None:
        cfg = APNsConfig(
            key_id="KEY1234567",
            team_id="TEAM123456",
            bundle_id="me.level6.poster.ios",
            private_key_pem=_gen_p8_pem(),
            default_env="sandbox",
        )
        token = "a" * 64
        payload = {"aps": {"alert": {"title": "t", "body": "b"}}}

        flaky_net = _FlakyClient([ConnectionResetError("GOAWAY"), _FakeResp(200, headers={"apns-id": "id-1"})])
        res1 = send_apns_push(token, payload, config=cfg, client=flaky_net)
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["apns_id"], "id-1")
        self.assertEqual(flaky_net.calls, 2)

        flaky_5xx = _FlakyClient([_FakeResp(503, '{"reason":"ServiceUnavailable"}'), _FakeResp(200, headers={"apns-id": "id-2"})])
        res2 = send_apns_push(token, payload, config=cfg, client=flaky_5xx)
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["apns_id"], "id-2")
        self.assertEqual(flaky_5xx.calls, 2)

    def test_apns_relay_retries_on_transport_error(self) -> None:
        cfg = APNsConfig(relay_url="https://relay.example.com/v1/apns", default_env="production")
        token = "b" * 64
        payload = {"aps": {"alert": {"title": "t", "body": "b"}}}
        flaky = _FlakyClient([TimeoutError("read timed out"), _FakeResp(200, '{"ok":true,"status":200,"apns_id":"r-1"}')])
        res = send_apns_push(token, payload, config=cfg, client=flaky)
        self.assertTrue(res["ok"])
        self.assertEqual(res["apns_id"], "r-1")
        self.assertEqual(flaky.calls, 2)

    def test_http_media_quota_cleanup_and_batch_delete_endpoint(self) -> None:
        server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret")
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            # Login admin to obtain bearer token for global channel management
            conn_auth = HTTPConnection("127.0.0.1", port, timeout=5)
            conn_auth.request(
                "POST",
                "/api/app/auth/login",
                body=json.dumps({"password": "secret"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            admin_token = json.loads(conn_auth.getresponse().read().decode("utf-8"))["token"]
            conn_auth.close()

            # 1) Create an oversized old media file and set tiny quota so upload triggers cleanup_media_files / gc_orphan_media
            media_dir = Path(self.tmp.name) / "media"
            media_dir.mkdir(parents=True, exist_ok=True)
            old_file = media_dir / "00000000000000000000000000000001.png"
            old_file.write_bytes(b"\x89PNG\r\n\x1a\n" + (b"x" * 200_000))
            os.utime(old_file, (time.time() - 7200, time.time() - 7200))

            png_1x1 = base64.b64decode(
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2dIAAAAASUVORK5CYII="
            )
            with patch.dict(os.environ, {"POSTER_MEDIA_MAX_MB": "0.1"}):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/v1/media",
                    body=png_1x1,
                    headers={
                        "Authorization": f"Bearer {self.key_info['token']}",
                        "Content-Type": "image/png",
                    },
                )
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
            self.assertEqual(resp.status, 200)
            self.assertTrue(data["ok"])
            self.assertFalse(old_file.exists())

            # 2) Test POST /api/app/channels/batch-delete + DELETE /api/app/channels/default -> 400
            self.svc.upsert_channel({"id": "c1", "name": "C1"}, owner_key_id=self.owner_a)
            self.svc.upsert_channel({"id": "c2", "name": "C2"}, owner_key_id=self.owner_a)
            conn2 = HTTPConnection("127.0.0.1", port, timeout=5)
            conn2.request(
                "POST",
                "/api/app/channels/batch-delete",
                body=json.dumps({"ids": ["c1", "c2", "default"]}).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {admin_token}",
                    "X-Poster-Key": self.key_info["token"],
                    "Content-Type": "application/json",
                },
            )
            resp2 = conn2.getresponse()
            body2 = json.loads(resp2.read().decode("utf-8"))
            conn2.close()
            self.assertEqual(resp2.status, 200)
            self.assertTrue(body2["ok"])
            self.assertEqual(body2["deleted_count"], 2)
            self.assertIn("default", body2["skipped"])

            conn3 = HTTPConnection("127.0.0.1", port, timeout=5)
            conn3.request(
                "DELETE",
                "/api/app/channels/default",
                headers={
                    "Authorization": f"Bearer {admin_token}",
                    "X-Poster-Key": self.key_info["token"],
                },
            )
            resp3 = conn3.getresponse()
            resp3.read()
            conn3.close()
            self.assertEqual(resp3.status, 400)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

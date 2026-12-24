"""Regression tests for v1.4.10: configurable media rate limit, global Keep-Alive body desync protection, Retry-After header, and AVIF support."""
from __future__ import annotations

import base64
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from poster.db import PosterDB
from poster.schema import safe_media_url
from poster.server import PosterHTTPServer, _RateLimiter
from poster.service import PosterService


_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2dIAAAAASUVORK5CYII="
)
# Minimal valid ISO BMFF ftyp box with major brand 'avif'
_AVIF_MAJOR = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00mif1avifmiaf" + b"\x00" * 16
# Minimal valid ISO BMFF ftyp box with major brand 'mif1' and compatible brand 'avif'
_AVIF_COMPAT = b"\x00\x00\x00\x1cftypmif1\x00\x00\x00\x00miafavifMA1B" + b"\x00" * 16


class TestV1410MediaRateLimitKeepAliveAndAvif(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self.tmp.name) / "poster.db")
        self.svc = PosterService(self.db)
        self.key_info = self.svc.create_push_key("feedhub")
        self.owner_id = int(self.key_info["id"])
        self.token = str(self.key_info["token"])

    def tearDown(self) -> None:
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_authenticated_media_upload_uses_higher_configurable_limit_and_retry_after(self) -> None:
        with patch.dict(os.environ, {"POSTER_MEDIA_RATE_LIMIT": "25"}):
            server = PosterHTTPServer(("127.0.0.1", 0), self.svc)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            # 25 authenticated uploads succeed (old hard-coded limit was 20/min)
            for i in range(25):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/v1/media",
                    body=_PNG_1X1,
                    headers={
                        "Authorization": f"Bearer {self.token}",
                        "Content-Type": "image/png",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 200, f"upload #{i+1} should succeed")

            # 26th triggers 429 with Retry-After and Connection: close (unread body protection)
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/media",
                body=_PNG_1X1,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "image/png",
                    "Connection": "keep-alive",
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            conn_hdr = (resp.getheader("Connection") or "").lower()
            retry_after = resp.getheader("Retry-After")
            conn.close()
            self.assertEqual(resp.status, 429)
            self.assertEqual(conn_hdr, "close")
            self.assertIsNotNone(retry_after)
            self.assertGreaterEqual(int(retry_after), 1)
            data = json.loads(raw.decode("utf-8"))
            self.assertEqual(data.get("error"), "rate_limited")
            self.assertGreaterEqual(int(data.get("retry_after", 0)), 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_early_rejection_on_push_and_media_forces_connection_close(self) -> None:
        server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret")
        server.valid_push_limiter = _RateLimiter(max_attempts=1, window_seconds=60.0)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            # 1) Unauthenticated media upload with body -> 401 + Connection: close
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/api/v1/media",
                body=_PNG_1X1,
                headers={"Content-Type": "image/png", "Connection": "keep-alive"},
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
            self.assertEqual((resp.getheader("Connection") or "").lower(), "close")
            conn.close()

            # 2) Valid push succeeds and keeps keep-alive; 2nd push hits 429 -> Connection: close + Retry-After
            body = json.dumps({"title": "t", "body": "b"}).encode("utf-8")
            conn2 = HTTPConnection("127.0.0.1", port, timeout=5)
            conn2.request(
                "POST",
                "/api/v1/push",
                body=body,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                    "Connection": "keep-alive",
                },
            )
            r1 = conn2.getresponse()
            r1.read()
            self.assertEqual(r1.status, 200)
            self.assertEqual((r1.getheader("Connection") or "").lower(), "keep-alive")

            conn2.request(
                "POST",
                "/api/v1/push",
                body=body,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                    "Connection": "keep-alive",
                },
            )
            r2 = conn2.getresponse()
            r2.read()
            self.assertEqual(r2.status, 429)
            self.assertEqual((r2.getheader("Connection") or "").lower(), "close")
            self.assertIsNotNone(r2.getheader("Retry-After"))
            conn2.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_avif_upload_serve_schema_and_gc_reference_protection(self) -> None:
        server = PosterHTTPServer(("127.0.0.1", 0), self.svc)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            for sample in (_AVIF_MAJOR, _AVIF_COMPAT):
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/api/v1/media",
                    body=sample,
                    headers={
                        "Authorization": f"Bearer {self.token}",
                        "Content-Type": "image/avif",
                    },
                )
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200, data)
                self.assertTrue(data["url"].endswith(".avif"))
                self.assertEqual(data["content_type"], "image/avif")
                self.assertEqual(safe_media_url(data["url"]), data["url"])

                # Serve back via GET /media/<hash>.avif
                conn_get = HTTPConnection("127.0.0.1", port, timeout=5)
                conn_get.request("GET", data["url"], headers={"X-Poster-Key": self.token})
                r_get = conn_get.getresponse()
                raw_get = r_get.read()
                self.assertEqual(r_get.status, 200)
                self.assertEqual(r_get.getheader("Content-Type"), "image/avif")
                self.assertEqual(raw_get, sample)
                conn_get.close()

            # Reference the uploaded AVIF in a message and verify GC does NOT delete it
            avif_url = data["url"]
            self.svc.push({"title": "AVIF test", "image": avif_url}, owner_key_id=self.owner_id)
            removed = self.svc.gc_orphan_media(min_age_seconds=0.0)
            # Only the unreferenced first sample can be GC'd; the referenced one must survive
            self.assertEqual(removed, 1)
            self.assertTrue((Path(self.tmp.name) / "media" / Path(avif_url).name).is_file())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

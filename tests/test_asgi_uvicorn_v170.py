"""Tests for v1.7.0 Uvicorn + Starlette ASGI engine, zero-thread async SSE, and modular split."""
from __future__ import annotations

import asyncio
import http.client
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest

from starlette.applications import Starlette

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService

ROOT_DIR = Path(__file__).resolve().parents[1]


class TestUvicornStarletteASGIAndZeroThreadSSE(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self._tmp.name) / "asgi.db")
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

    def test_server_runs_real_starlette_asgi_app(self) -> None:
        self.assertIsInstance(self.server.asgi_app, Starlette)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/health")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(resp.status, 200)
            self.assertEqual(body.get("status"), "ok")
        finally:
            conn.close()

    def test_concurrent_async_sse_uses_zero_extra_server_threads_and_fans_out(self) -> None:
        key_rec = self.svc.list_push_keys()[0]
        push_key = str(key_rec["token"])
        key_id = int(key_rec["id"])

        # Measure baseline threads before opening 20 concurrent SSE connections
        # Warm up 1 HTTP call first so AnyIO worker pool threads are already accounted for
        warm = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        warm.request("GET", "/health")
        warm.getresponse().read()
        warm.close()
        baseline_threads = threading.active_count()

        num_clients = 20
        sockets: list[socket.socket] = []
        try:
            req_bytes = (
                f"GET /api/app/stream HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"X-Poster-Key: {push_key}\r\n"
                f"Accept: text/event-stream\r\n\r\n"
            ).encode("ascii")

            for _ in range(num_clients):
                s = socket.create_connection(("127.0.0.1", self.port), timeout=5.0)
                s.sendall(req_bytes)
                s.settimeout(3.0)
                # Read until initial `connected` frame arrives
                buf = b""
                while b"event: connected" not in buf:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                self.assertIn(b"event: connected", buf)
                sockets.append(s)

            # Wait briefly for hub registration to settle
            self.assertEqual(self.svc.hub.active_count(), num_clients)
            threads_with_sse = threading.active_count()
            # Zero OS thread per SSE connection: 20 SSE streams must NOT spawn 20 server threads
            self.assertLess(
                threads_with_sse - baseline_threads,
                10,
                f"Expected zero-thread async SSE, got delta={threads_with_sse - baseline_threads}",
            )

            # Publish a live push and verify all 20 async SSE clients receive it immediately
            self.svc.push({"title": "ASGI SSE 扇出测试", "body": "20路协程同时收到"}, owner_key_id=key_id)
            for s in sockets:
                buf = b""
                deadline = time.monotonic() + 3.0
                while b"ASGI SSE" not in buf and time.monotonic() < deadline:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                self.assertIn(b"ASGI SSE", buf)

            # Graceful shutdown wakes and closes all active SSE streams quickly without hanging
            t0 = time.monotonic()
            self.server.shutdown()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 3.0)
        finally:
            for s in sockets:
                try:
                    s.close()
                except OSError:
                    pass

    def test_async_sse_hub_direct_unit(self) -> None:
        async def _run() -> None:
            sub = self.svc.hub.subscribe_async(owner_key_id=1)
            try:
                self.svc.hub.publish("message_new", {"id": 123}, owner_key_id=1)
                ev, data = await asyncio.wait_for(sub.queue.get(), timeout=2.0)
                self.assertEqual(ev, "message_new")
                self.assertEqual(data["id"], 123)
            finally:
                self.svc.hub.unsubscribe(sub)

        asyncio.run(_run())


class TestModularSplitContract(unittest.TestCase):
    def test_core_monoliths_split_into_focused_modules(self) -> None:
        poster_dir = ROOT_DIR / "poster"
        for mod in (
            "sse.py",
            "channels_service.py",
            "devices_service.py",
            "delivery_service.py",
            "http_utils.py",
            "asgi.py",
            "handler_auth_media.py",
            "handler_routes.py",
            "html_sanitizer.py",
            "surface.py",
            "auth_passkey_apple.py",
            "auth_sync_admin.py",
        ):
            self.assertTrue((poster_dir / mod).is_file(), f"Missing extracted module poster/{mod}")

        service_lines = len((poster_dir / "service.py").read_text(encoding="utf-8").splitlines())
        server_lines = len((poster_dir / "server.py").read_text(encoding="utf-8").splitlines())
        auth_lines = len((poster_dir / "auth.py").read_text(encoding="utf-8").splitlines())
        schema_lines = len((poster_dir / "schema.py").read_text(encoding="utf-8").splitlines())
        read_routes_lines = len((poster_dir / "handler_routes.py").read_text(encoding="utf-8").splitlines())
        write_routes_lines = len((poster_dir / "handler_write_routes.py").read_text(encoding="utf-8").splitlines())
        self.assertLess(service_lines, 2700)
        self.assertLess(server_lines, 600)
        self.assertLess(auth_lines, 1000)
        self.assertLess(schema_lines, 2200)
        self.assertLess(read_routes_lines, 1000)
        self.assertLess(write_routes_lines, 1500)

    def test_golden_payloads_snapshot_in_sync(self) -> None:
        import subprocess
        import sys

        proc = subprocess.run(
            [sys.executable, str(ROOT_DIR / "tools" / "export_golden_payloads.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Golden payloads drift: {proc.stdout}\n{proc.stderr}")
        self.assertIn("GOLDEN_OK: 106 block types verified", proc.stdout)


if __name__ == "__main__":
    unittest.main()

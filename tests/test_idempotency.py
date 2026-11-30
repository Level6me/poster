"""Second-round Web/deploy regression tests: server-side idempotency (H1) and
CSRF depth-in-depth (M5), plus the integration client's stable card_key.

Run with: .venv/bin/python -m unittest discover -s tests -q
"""
from __future__ import annotations

import base64
import concurrent.futures
import http.client
import json
import os
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from poster.db import PosterDB
from poster.server import PosterHTTPServer, PosterHandler
from poster.service import PosterService


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _fake_subscription() -> dict[str, str]:
    ua_priv = ec.generate_private_key(ec.SECP256R1())
    ua_pub = ua_priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return {"p256dh": _b64u(ua_pub), "auth": _b64u(os.urandom(16))}


class _InlineExecutor:
    """Runs submitted work inline so Web Push deliveries are deterministic.

    Replaces PosterService._pool in tests; a single registered device keeps
    _deliver_web_push on its synchronous single-device branch.
    """

    def submit(self, fn, *args, **kwargs):
        fut: concurrent.futures.Future = concurrent.futures.Future()
        try:
            fut.set_result(fn(*args, **kwargs))
        except BaseException as exc:  # noqa: BLE001 - mirror Future semantics
            fut.set_exception(exc)
        return fut

    def shutdown(self, *args, **kwargs) -> None:
        return None


class _Harness:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(f"{self.tmp.name}/idem.db")
        self.deliveries: list[dict] = []

        def spy(**kwargs):
            self.deliveries.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        self.svc = PosterService(self.db, start_background=False, web_push_sender=spy)
        # Make async dispatch synchronous so we can count deliveries exactly.
        self.svc._pool = _InlineExecutor()
        self.push_key = self.svc.list_push_keys()[0]["token"]
        self.default_owner = self.svc.default_owner_key_id()
        sub = _fake_subscription()
        self.svc.register_device(
            {
                "name": "idempotency-test-device",
                "subscription": {
                    "endpoint": "https://web.push.apple.com/idem-test",
                    "keys": sub,
                },
            },
            owner_key_id=self.default_owner,
        )
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmp.cleanup()

    def request(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {"Content-Type": "application/json"}
            hdrs.update(headers or {})
            raw = None if body is None else json.dumps(body).encode("utf-8")
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = {}
            return resp.status, parsed
        finally:
            conn.close()


class TestServerIdempotency(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()

    def _push(self, idem: str, title: str = "幂等消息") -> tuple[int, dict]:
        return self.h.request(
            "POST",
            "/api/v1/push",
            {"title": title, "body": "重试不应产生第二条消息"},
            {"Authorization": f"Bearer {self.h.push_key}", "Idempotency-Key": idem},
        )

    def test_same_idempotency_key_one_message_one_delivery(self) -> None:
        # 1st request: derived card_key is written, one message, one delivery.
        st1, r1 = self._push("integration-retry-key-001")
        self.assertEqual(st1, 200, r1)
        self.assertTrue(r1.get("ok"))
        self.assertTrue(r1["message"]["card_key"].startswith("idem-"))
        self.assertEqual(len(self.h.deliveries), 1)

        # 2nd request (same Idempotency-Key): replay is short-circuited, no new
        # message, no second delivery.
        st2, r2 = self._push("integration-retry-key-001")
        self.assertEqual(st2, 200, r2)
        self.assertTrue(r2.get("idempotent_replay"))
        self.assertEqual(r2["message"]["id"], r1["message"]["id"])
        self.assertEqual(r2["delivery"], {"dispatched": 0})

        with self.h.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE card_key=?", (r1["message"]["card_key"],)
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(self.h.deliveries), 1)

    def test_raw_header_is_not_written_into_business_fields(self) -> None:
        secret = "ATTACKER-CONTROLLED-<script>|collapse|value"
        st, r = self._push(secret)
        self.assertEqual(st, 200, r)
        card_key = r["message"]["card_key"]
        self.assertTrue(card_key.startswith("idem-"))
        self.assertEqual(len(card_key), 37)  # "idem-" + 32 hex chars
        self.assertNotIn("script", card_key)
        self.assertNotIn("|", card_key)
        self.assertNotIn(secret, json.dumps(r, ensure_ascii=False))

    def test_different_idempotency_keys_produce_distinct_messages(self) -> None:
        self._push("key-A")
        self._push("key-B")
        with self.h.db.tx(write=False) as conn:
            total = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        self.assertEqual(total, 2)
        self.assertEqual(len(self.h.deliveries), 2)

    def test_derive_idem_card_key_is_stable(self) -> None:
        a = PosterHandler._derive_idem_card_key("stable-key")
        b = PosterHandler._derive_idem_card_key("stable-key")
        c = PosterHandler._derive_idem_card_key("other-key")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("idem-"))
        self.assertEqual(len(a), 37)


class TestCsrfGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()

    def _state_change(self, extra_headers: dict) -> int:
        st, _ = self.h.request(
            "POST",
            "/api/v1/push",
            {"title": "csrf-probe", "body": "x"},
            {"Authorization": f"Bearer {self.h.push_key}", **extra_headers},
        )
        return st

    def test_mismatched_origin_with_cookie_is_rejected(self) -> None:
        st = self._state_change({"Cookie": "poster_session=fake", "Origin": "https://evil.example.com"})
        self.assertEqual(st, 403)

    def test_cross_site_fetch_is_rejected(self) -> None:
        st = self._state_change(
            {"Cookie": "poster_session=fake", "Sec-Fetch-Site": "cross-site",
             "Origin": f"http://127.0.0.1:{self.h.port}"}
        )
        self.assertEqual(st, 403)

    def test_no_origin_no_fetch_site_stays_compatible(self) -> None:
        # Non-browser API client (Bark / unittest) carries a Cookie but no
        # Origin / Sec-Fetch-Site: must NOT be rejected.
        st = self._state_change({"Cookie": "poster_session=fake"})
        self.assertEqual(st, 200)

    def test_same_origin_is_allowed(self) -> None:
        st = self._state_change(
            {"Cookie": "poster_session=fake", "Sec-Fetch-Site": "same-origin",
             "Origin": f"http://127.0.0.1:{self.h.port}"}
        )
        self.assertEqual(st, 200)


class TestIntegrationStableCardKey(unittest.TestCase):
    def test_push_always_injects_stable_card_key(self) -> None:
        from integrations.x_bark_notifier_poster_plugin import PosterClient

        client = PosterClient("http://127.0.0.1:1", "pst_test")
        p1 = {"title": "同一条", "body": "内容", "channel": "ops"}
        p2 = {"channel": "ops", "body": "内容", "title": "同一条"}  # 键序不同
        k1 = client._stable_card_key(p1)
        k2 = client._stable_card_key(p2)
        different = client._stable_card_key({"title": "另一条", "body": "内容"})
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, different)
        self.assertTrue(k1.startswith("auto-"))
        self.assertEqual(len(k1), 37)

        # push() injects the key into the payload (does not rely on the header).
        captured = {}

        def fake_request(method, path, payload=None):
            captured.update({"method": method, "path": path, "payload": payload})
            return {"ok": True}

        client._request = fake_request
        client.push(p1)
        self.assertTrue(str(captured["payload"].get("card_key", "")).startswith("auto-"))
        self.assertEqual(captured["payload"]["card_key"], k1)


if __name__ == "__main__":
    unittest.main()

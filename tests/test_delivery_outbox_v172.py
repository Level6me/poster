"""Tests for v1.7.2 persistent delivery outbox, crash recovery & device diagnostics."""
from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from poster.apns import APNsConfig
from poster.db import PosterDB
from poster.service import PosterService
from poster.webpush import b64url_encode


class TestDeliveryOutboxAndDiagnosticsV172(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def _apns_cfg(self, e2e_mode: str = "auto") -> APNsConfig:
        return APNsConfig(
            relay_url="https://relay.example.com/v1/apns",
            e2e_mode=e2e_mode,
        )

    def test_transient_failure_enqueues_outbox_and_succeeds_on_retry(self) -> None:
        attempts: list[dict] = []

        def flaky_apns(**kwargs):
            attempts.append(kwargs)
            if len(attempts) == 1:
                return {"ok": False, "status": 503, "gone": False, "reason": "ServiceUnavailable", "error": "APNs 503"}
            return {"ok": True, "status": 200, "gone": False, "reason": "", "apns_id": "ok-retry-1", "error": ""}

        svc = PosterService(self.db, apns_sender=flaky_apns, apns_config=self._apns_cfg(), start_background=False)
        try:
            dev = svc.register_device({"channel_type": "apns", "apns_token": "a" * 64, "name": "iPhone 16 Pro Max", "apns_env": "production"})
            res = svc.push({"title": "瞬时故障测试", "body": "敏感内容-不应落盘outbox"}, sync_delivery=True)
            self.assertEqual(res["delivery"]["failed"], 1)
            self.assertEqual(len(attempts), 1)

            # Device diagnostics reflect retrying state
            devs = svc.list_devices()
            d_rec = next(d for d in devs if d["id"] == dev["id"])
            self.assertEqual(d_rec["last_push_status"], "retrying")
            self.assertGreater(d_rec["last_push_error_at"], 0)
            self.assertIn("APNs 503", d_rec["last_error"])

            # Outbox has 1 pending row and stores NO plaintext message body
            summary = svc.outbox_summary()
            self.assertEqual(summary["pending"], 1)
            self.assertEqual(summary["retrying"], 1)
            with self.db.tx(write=False) as conn:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(delivery_outbox)").fetchall()}
                self.assertNotIn("payload_json", cols)
                self.assertNotIn("body", cols)
                row = conn.execute("SELECT * FROM delivery_outbox LIMIT 1").fetchone()
                self.assertEqual(row["status"], "pending")
                self.assertGreater(row["next_retry_at"], time.time())

            # Fast-forward next_retry_at and run outbox processor
            with self.db.tx(write=True) as conn:
                conn.execute("UPDATE delivery_outbox SET next_retry_at=? WHERE status='pending'", (time.time() - 1.0,))
            out = svc.process_due_outbox()
            self.assertEqual(out["retried"], 1)
            self.assertEqual(out["succeeded"], 1)
            self.assertEqual(len(attempts), 2)

            # Outbox cleaned on success; device marked ok with last_push_ok_at
            self.assertEqual(svc.outbox_summary()["pending"], 0)
            d_after = next(d for d in svc.list_devices() if d["id"] == dev["id"])
            self.assertEqual(d_after["last_push_status"], "ok")
            self.assertGreater(d_after["last_push_ok_at"], 0)
            self.assertEqual(d_after["last_error"], "")
        finally:
            svc.shutdown()

    def test_crash_recovery_requeues_in_flight_and_expires_stale_ttl(self) -> None:
        sent_tokens: list[str] = []

        def ok_apns(**kwargs):
            sent_tokens.append(kwargs["device_token"])
            return {"ok": True, "status": 200, "gone": False, "reason": "", "apns_id": "rec-1", "error": ""}

        svc1 = PosterService(self.db, apns_sender=ok_apns, apns_config=self._apns_cfg(), start_background=False)
        dev = svc1.register_device({"channel_type": "apns", "apns_token": "b" * 64, "name": "iPad", "apns_env": "production"})
        m_fresh = svc1.push({"title": "未过期崩溃任务", "body": "应该补投", "notify": False})
        m_stale = svc1.push({"title": "已过期崩溃任务", "body": "不应半夜补炸", "notify": False})
        now = time.time()
        with self.db.tx(write=True) as conn:
            # Simulate process crash leaving two `processing` rows: one valid, one past TTL
            conn.execute(
                """
                INSERT INTO delivery_outbox
                    (msg_id, owner_key_id, device_id, channel_type, channel_name, status, attempts, next_retry_at, expires_at, last_error, created_at, updated_at)
                VALUES (?, 1, ?, 'apns', 'default', 'processing', 1, ?, ?, '', ?, ?)
                """,
                (m_fresh["message"]["id"], dev["id"], now, now + 300.0, now, now),
            )
            conn.execute(
                """
                INSERT INTO delivery_outbox
                    (msg_id, owner_key_id, device_id, channel_type, channel_name, status, attempts, next_retry_at, expires_at, last_error, created_at, updated_at)
                VALUES (?, 1, ?, 'apns', 'default', 'processing', 1, ?, ?, '', ?, ?)
                """,
                (m_stale["message"]["id"], dev["id"], now - 900.0, now - 60.0, now - 900.0, now - 900.0),
            )
        svc1.shutdown()

        # Reopen SQLite & restart PosterService -> auto recovers stuck rows
        db2 = PosterDB(self.db_path)
        svc2 = PosterService(db2, apns_sender=ok_apns, apns_config=self._apns_cfg(), start_background=False)
        try:
            self.assertEqual(svc2.outbox_summary()["pending"], 1)
            self.assertEqual(svc2.outbox_summary()["expired_24h"], 1)
            out = svc2.process_due_outbox()
            self.assertEqual(out["succeeded"], 1)
            self.assertEqual(len(sent_tokens), 1)
        finally:
            svc2.shutdown()
            db2.close()

    def test_permanent_errors_stop_immediately_and_overview_counts_e2e(self) -> None:
        def gone_apns(**kwargs):
            return {"ok": False, "status": 410, "gone": True, "reason": "Unregistered", "error": "APNs HTTP 410: Unregistered"}

        # 1. strict E2E missing key -> permanent e2e_key_missing, no retry
        svc = PosterService(self.db, apns_sender=gone_apns, apns_config=self._apns_cfg("strict"), start_background=False)
        try:
            dev_plain = svc.register_device({"channel_type": "apns", "apns_token": "c" * 64, "name": "Old Build 190"})
            pub_raw = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            pub_b64 = b64url_encode(pub_raw)
            dev_e2e = svc.register_device({
                "channel_type": "apns",
                "apns_token": "d" * 64,
                "name": "New Build 192",
                "enc_pub_key": pub_b64,
                "enc_key_id": "kid_192",
            })

            ov = svc.auth.admin_overview()
            self.assertEqual(ov["e2e_ready_devices"], 1)

            svc.push({"title": "Strict 检验", "body": "测试永久错误"}, sync_delivery=True)
            # Neither missing-key nor HTTP 410 should stay pending in outbox
            summary = svc.outbox_summary()
            self.assertEqual(summary["pending"], 0)
            self.assertEqual(summary["failed_24h"], 2)

            devs = {d["id"]: d for d in svc.list_devices()}
            self.assertEqual(devs[dev_plain["id"]]["last_push_status"], "e2e_key_missing")
            self.assertTrue(devs[dev_plain["id"]]["active"])
            self.assertEqual(devs[dev_e2e["id"]]["last_push_status"], "gone")
            self.assertFalse(devs[dev_e2e["id"]]["active"])
        finally:
            svc.shutdown()

    def test_admin_ui_devices_renderer_uses_defined_time_helper(self) -> None:
        from poster.admin_ui import render_admin_console

        html = render_admin_console(version="1.7.3")
        self.assertNotIn("relTime(", html)
        self.assertIn("function formatLocalDateTime(", html)
        self.assertIn("formatLocalDateTime(d.last_push_ok_at)", html)


if __name__ == "__main__":
    unittest.main()

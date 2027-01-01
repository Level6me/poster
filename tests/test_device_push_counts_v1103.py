import tempfile
import unittest
from pathlib import Path

from poster.admin_ui import render_admin_console
from poster.apns import APNsConfig
from poster.db import PosterDB
from poster.service import PosterService


class TestDevicePushCountsV1103(unittest.TestCase):
    def test_apns_device_push_sent_and_failed_counts(self) -> None:
        outcomes = iter([
            {"ok": True, "status": 200, "gone": False, "error": ""},
            {"ok": True, "status": 200, "gone": False, "error": ""},
            {"ok": False, "status": 400, "gone": False, "reason": "E2EPublicKeyMissing", "error": "missing key"},
            {"ok": False, "status": 410, "gone": True, "reason": "Unregistered", "error": "Unregistered"},
        ])

        def fake_apns(*args, **kwargs):
            return next(outcomes)

        with tempfile.TemporaryDirectory() as tmp:
            db = PosterDB(Path(tmp) / "poster.db")
            svc = PosterService(
                db,
                start_background=False,
                apns_config=APNsConfig(relay_url="https://relay.example.com/push", relay_token="sec"),
                apns_sender=fake_apns,
            )
            try:
                owner_id = svc.default_owner_key_id()
                dev = svc.register_device(
                    {
                        "channel_type": "apns",
                        "apns_token": "a" * 64,
                        "name": "iPhone 17 Pro",
                        "platform": "iOS 26.0",
                        "apns_env": "production",
                        "bundle_id": "me.level6.poster",
                        "app_version": "1.2.1",
                        "device_id": "dev-apns-1",
                    },
                    owner_key_id=owner_id,
                )
                dev_id = dev["id"]
                self.assertEqual(dev["push_sent_count"], 0)
                self.assertEqual(dev["push_failed_count"], 0)
                self.assertEqual(dev["apns_sent_count"], 0)

                r1 = svc.send_device_test(dev_id, owner_key_id=owner_id)
                self.assertEqual(r1["sent"], 1)
                r2 = svc.send_device_test(dev_id, owner_key_id=owner_id)
                self.assertEqual(r2["sent"], 1)
                r3 = svc.send_device_test(dev_id, owner_key_id=owner_id)
                self.assertEqual(r3["failed"], 1)
                r4 = svc.send_device_test(dev_id, owner_key_id=owner_id)
                self.assertEqual(r4["pruned"], 1)

                devs = svc.list_devices(owner_key_id=owner_id)
                target = next(d for d in devs if d["id"] == dev_id)
                self.assertEqual(target["push_sent_count"], 2)
                self.assertEqual(target["push_failed_count"], 2)
                self.assertEqual(target["apns_sent_count"], 2)
                self.assertEqual(target["apns_failed_count"], 2)

                sess_dev = svc.register_device(
                    {
                        "channel_type": "app_session",
                        "device_id": "dev-sess-1",
                        "name": "Mac Safari",
                        "platform": "macOS",
                    },
                    owner_key_id=owner_id,
                )
                self.assertEqual(sess_dev["push_sent_count"], 0)
                self.assertEqual(sess_dev["apns_sent_count"], 0)
            finally:
                svc.shutdown()

    def test_admin_ui_renders_apns_forward_column(self) -> None:
        html = render_admin_console(version="1.10.3")
        self.assertIn("<th>APNs 转发</th>", html)
        self.assertIn("d.push_sent_count", html)
        self.assertIn("d.push_failed_count", html)


if __name__ == "__main__":
    unittest.main()

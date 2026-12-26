"""Regression tests for v1.4.20 APNs same-device token deduplication and heartbeat routing."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from poster.db import PosterDB
from poster.service import PosterService


class TestAPNsDeviceDedupeV1420(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_new_apns_token_for_same_device_prunes_stale_tokens_and_preserves_prefs(self) -> None:
        tok_old_prod = "a" * 64
        tok_old_sandbox = "b" * 64
        tok_new_prod = "c" * 64
        tok_other_device = "d" * 64

        dev1 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone",
                "platform": "iOS 27.3",
                "apns_token": tok_old_prod,
                "apns_env": "production",
                "bundle_id": "me.level6.poster.ios",
                "app_version": "1.0 (179)",
                "device_id": "ins_phone_main",
                "subscribed_channels": ["default", "ops"],
            }
        )
        # Mark muted on old record to verify preference inheritance
        self.svc.update_device(dev1["id"], {"muted": True})

        # Different physical device must remain untouched
        other = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPad",
                "platform": "iOS 27.3",
                "apns_token": tok_other_device,
                "apns_env": "production",
                "bundle_id": "me.level6.poster.ios",
                "app_version": "1.0 (180)",
                "device_id": "ins_ipad_main",
            }
        )

        # Switching same device to sandbox replaces old production token
        dev2 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone",
                "platform": "iOS 27.3",
                "apns_token": tok_old_sandbox,
                "apns_env": "sandbox",
                "bundle_id": "me.level6.poster.ios",
                "app_version": "1.0 (180)",
                "device_id": "ins_phone_main",
            }
        )
        self.assertEqual(dev2["apns_env"], "sandbox")
        self.assertEqual(dev2["subscribed_channels"], ["default", "ops"])
        self.assertTrue(dev2["muted"])

        # Switching same device back to TestFlight production replaces sandbox token
        dev3 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone",
                "platform": "iOS 27.3",
                "apns_token": tok_new_prod,
                "apns_env": "production",
                "bundle_id": "me.level6.poster.ios",
                "app_version": "1.0 (180)",
                "device_id": "ins_phone_main",
            }
        )
        self.assertEqual(dev3["apns_env"], "production")
        self.assertEqual(dev3["token_suffix"], tok_new_prod[-8:])
        self.assertEqual(dev3["subscribed_channels"], ["default", "ops"])
        self.assertTrue(dev3["muted"])

        devices = self.svc.list_devices()
        ids = {d["id"] for d in devices}
        self.assertEqual(ids, {dev3["id"], other["id"]})

    def test_empty_device_id_does_not_prune_other_apns_devices(self) -> None:
        d1 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "Device A",
                "apns_token": "1" * 64,
                "apns_env": "production",
            }
        )
        d2 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "Device B",
                "apns_token": "2" * 64,
                "apns_env": "production",
            }
        )
        ids = {d["id"] for d in self.svc.list_devices()}
        self.assertEqual(ids, {d1["id"], d2["id"]})

    def test_app_session_heartbeat_prefers_production_over_legacy_sandbox(self) -> None:
        # Simulate pre-v1.4.20 legacy DB state where both production and newer sandbox exist for one device_id
        owner = self.svc.default_owner_key_id()
        with self.svc.db.tx(write=True) as conn:
            conn.execute(
                "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, muted, active, "
                "created_at, last_seen_at) VALUES "
                "('apns_legacy_prod', ?, 'iPhone', 'iOS 27.3', 'apns://production/' || ?, '', '', 'apns', ?, 'production', 'me.level6.poster.ios', '1.0 (180)', 'ins_legacy', '', 0, 1, 1000, 1000), "
                "('apns_legacy_sand', ?, 'iPhone', 'iOS 27.3', 'apns://sandbox/' || ?, '', '', 'apns', ?, 'sandbox', 'me.level6.poster.ios', '1.0 (180)', 'ins_legacy', '', 0, 1, 2000, 2000)",
                (owner, "e" * 64, "e" * 64, owner, "f" * 64, "f" * 64),
            )

        res = self.svc.register_device(
            {
                "channel_type": "app_session",
                "device_id": "ins_legacy",
                "name": "iPhone",
                "platform": "iOS 27.3",
                "app_version": "1.0 (180)",
            }
        )
        self.assertEqual(res["id"], "apns_legacy_prod")
        self.assertEqual(res["apns_env"], "production")

    def test_same_device_id_across_different_mailboxes_isolated(self) -> None:
        key2 = self.svc.create_push_key("Mailbox 2")
        owner2 = int(key2["id"])
        d1 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone",
                "apns_token": "5" * 64,
                "apns_env": "production",
                "device_id": "ins_shared_hw",
            }
        )
        d2 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone",
                "apns_token": "6" * 64,
                "apns_env": "production",
                "device_id": "ins_shared_hw",
            },
            owner_key_id=owner2,
        )
        owner1 = self.svc.default_owner_key_id()
        self.assertEqual([d["id"] for d in self.svc.list_devices(owner_key_id=owner1)], [d1["id"]])
        self.assertEqual([d["id"] for d in self.svc.list_devices(owner_key_id=owner2)], [d2["id"]])


if __name__ == "__main__":
    unittest.main()

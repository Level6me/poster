"""Unit tests for APNs Relay client mode and zero-knowledge payload redaction."""
from __future__ import annotations

import json
import unittest
from typing import Any

from poster.apns import (
    APNsConfig,
    redact_apns_payload_for_relay,
    send_apns_push,
)


class _FakeResponse:
    def __init__(self, status_code: int, body: dict[str, Any] | str = "", headers: dict[str, str] | None = None):
        self.status_code = status_code
        self.text = json.dumps(body) if isinstance(body, dict) else str(body)
        self.headers = headers or {}


class _FakeClient:
    def __init__(self, responses: list[_FakeResponse]):
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def post(self, url: str, *, content: bytes, headers: dict[str, str], timeout: float) -> _FakeResponse:
        self.calls.append(
            {
                "url": url,
                "body": json.loads(content.decode("utf-8")),
                "headers": dict(headers),
                "timeout": timeout,
            }
        )
        return self._responses.pop(0)


class TestAPNsRelayMode(unittest.TestCase):
    def test_config_modes(self) -> None:
        unconf = APNsConfig()
        self.assertFalse(unconf.is_configured)
        self.assertEqual(unconf.delivery_mode, "unconfigured")

        relay_only = APNsConfig(relay_url="https://apns.level6.me/v1/apns")
        self.assertTrue(relay_only.is_configured)
        self.assertTrue(relay_only.is_relay_configured)
        self.assertFalse(relay_only.is_direct_configured)
        self.assertEqual(relay_only.delivery_mode, "relay")

        # Non-HTTPS external relay URL must be rejected
        insecure = APNsConfig(relay_url="http://evil.example.com/v1/apns")
        self.assertFalse(insecure.is_relay_configured)
        self.assertFalse(insecure.is_configured)

        # Direct credentials always take precedence when both are set
        both = APNsConfig(
            key_id="K1",
            team_id="T1",
            bundle_id="me.level6.poster.ios",
            private_key_pem="-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
            relay_url="https://apns.level6.me/v1/apns",
        )
        self.assertEqual(both.delivery_mode, "direct")

    def test_relay_delivery_auth_liveactivity_and_gone(self) -> None:
        token_hex = "a" * 64
        cfg = APNsConfig(
            relay_url="https://apns.level6.me/v1/apns",
            relay_token="secret-relay-tok",
            default_env="production",
        )
        fake = _FakeClient(
            [
                _FakeResponse(200, {"ok": True, "status": 200, "apns_id": "apns-123"}),
                _FakeResponse(410, {"ok": False, "status": 410, "gone": True, "reason": "Unregistered", "error": "APNs HTTP 410: Unregistered"}),
                _FakeResponse(429, {"ok": False, "status": 429, "gone": False, "reason": "RelayRateLimited", "error": "rate limited"}),
            ]
        )

        r1 = send_apns_push(
            token_hex,
            {"aps": {"event": "update", "timestamp": 1700000000, "content-state": {"percent": 42, "status": "running"}}},
            config=cfg,
            push_type="liveactivity",
            collapse_id="card-1",
            client=fake,
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["apns_id"], "apns-123")
        self.assertEqual(fake.calls[0]["url"], "https://apns.level6.me/v1/apns")
        self.assertEqual(fake.calls[0]["headers"]["authorization"], "Bearer secret-relay-tok")
        self.assertEqual(fake.calls[0]["body"]["push_type"], "liveactivity")
        self.assertEqual(fake.calls[0]["body"]["device_token"], token_hex)
        self.assertEqual(fake.calls[0]["body"]["collapse_id"], "card-1")

        r2 = send_apns_push(token_hex, {"aps": {"alert": {"title": "Hi"}}}, config=cfg, client=fake)
        self.assertFalse(r2["ok"])
        self.assertTrue(r2["gone"])
        self.assertEqual(r2["status"], 410)
        self.assertEqual(r2["reason"], "Unregistered")

        r3 = send_apns_push(token_hex, {"aps": {"alert": {"title": "Hi"}}}, config=cfg, client=fake)
        self.assertFalse(r3["ok"])
        self.assertFalse(r3["gone"])
        self.assertEqual(r3["status"], 429)

    def test_zero_knowledge_redaction(self) -> None:
        raw_payload = {
            "aps": {
                "alert": {"title": "验证码 123456", "subtitle": "银行", "body": "千万不要泄露"},
                "badge": 5,
                "sound": "default",
                "thread-id": "finance",
            },
            "poster": {
                "v": 1,
                "id": 99,
                "kind": "message",
                "channel": "finance",
                "copy": "123456",
                "image": "https://secret.example/img.png",
                "url": "https://secret.example/detail",
            },
        }
        redacted = redact_apns_payload_for_relay(raw_payload, push_type="alert")
        self.assertEqual(redacted["aps"]["mutable-content"], 1)
        self.assertEqual(redacted["aps"]["badge"], 5)
        self.assertNotIn("123456", json.dumps(redacted))
        self.assertNotIn("secret.example", json.dumps(redacted))
        self.assertEqual(redacted["poster"]["id"], 99)
        self.assertEqual(redacted["poster"]["channel"], "finance")

        # Live Activity content-state is preserved even when zero_knowledge is enabled
        la = {"aps": {"event": "update", "content-state": {"percent": 80}}}
        self.assertEqual(redact_apns_payload_for_relay(la, push_type="liveactivity"), la)

        fake = _FakeClient([_FakeResponse(200, {"ok": True, "status": 200, "apns_id": "zk-1"})])
        cfg = APNsConfig(relay_url="https://apns.level6.me/v1/apns", relay_zero_knowledge=True)
        res = send_apns_push("b" * 64, raw_payload, config=cfg, client=fake)
        self.assertTrue(res["ok"])
        sent_body = json.dumps(fake.calls[0]["body"])
        self.assertNotIn("123456", sent_body)
        self.assertNotIn("千万不要泄露", sent_body)


if __name__ == "__main__":
    unittest.main()

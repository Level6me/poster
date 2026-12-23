"""Security audit v1.4.3 regression tests (SSRF port guard, WebAuthn, Admin UI, APNs Relay)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from poster import outbound
from poster.admin_ui import render_admin_console
from poster.service import _validate_outbound_url
from poster.webauthn import WebAuthnError, _parse_auth_data_header, _parse_client_data, b64url_encode


class TestOutboundSSRFPortRestriction(unittest.TestCase):
    def test_blocks_non_web_ports_by_default(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("POSTER_WEBHOOK_ALLOWED_PORTS", None)
            os.environ.pop("POSTER_ALLOW_PRIVATE_WEBHOOKS", None)
            for port in (22, 25, 3306, 6379, 9200):
                with self.assertRaises(ValueError, msg=f"port {port} should be blocked"):
                    outbound._resolve(f"https://93.184.216.34:{port}/hook", allow_private=False)
                with self.assertRaises(ValueError, msg=f"service validator should block port {port}"):
                    _validate_outbound_url(f"https://93.184.216.34:{port}/hook")

    def test_allows_standard_web_ports(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("POSTER_WEBHOOK_ALLOWED_PORTS", None)
            os.environ.pop("POSTER_ALLOW_PRIVATE_WEBHOOKS", None)
            for url, expected_port in (
                ("http://93.184.216.34/hook", 80),
                ("https://93.184.216.34/hook", 443),
                ("http://93.184.216.34:8080/hook", 8080),
                ("https://93.184.216.34:8443/hook", 8443),
            ):
                _parsed, _host, port, addr = outbound._resolve(url, allow_private=False)
                self.assertEqual(port, expected_port)
                self.assertEqual(addr, "93.184.216.34")

    def test_env_override_wildcard_and_private_bypass(self) -> None:
        with patch.dict(os.environ, {"POSTER_WEBHOOK_ALLOWED_PORTS": "443,9443"}, clear=False):
            _parsed, _host, port, _addr = outbound._resolve("https://93.184.216.34:9443/hook", allow_private=False)
            self.assertEqual(port, 9443)
            with self.assertRaises(ValueError):
                outbound._resolve("http://93.184.216.34:8080/hook", allow_private=False)
        with patch.dict(os.environ, {"POSTER_WEBHOOK_ALLOWED_PORTS": "*"}, clear=False):
            _parsed, _host, port, _addr = outbound._resolve("https://93.184.216.34:9999/hook", allow_private=False)
            self.assertEqual(port, 9999)
        _parsed, _host, port, _addr = outbound._resolve("http://127.0.0.1:18432/hook", allow_private=True)
        self.assertEqual(port, 18432)

    def test_blocks_ipv4_mapped_ipv6_private_address(self) -> None:
        with self.assertRaises(ValueError):
            outbound._resolve("http://[::ffff:127.0.0.1]/hook", allow_private=False)
        with self.assertRaises(ValueError):
            outbound._resolve("http://[::ffff:169.254.169.254]/latest/meta-data/", allow_private=False)


class TestWebAuthnAndAdminHardening(unittest.TestCase):
    def test_webauthn_challenge_and_rpid_constant_time_rejection(self) -> None:
        client_data = b64url_encode(
            json.dumps(
                {
                    "type": "webauthn.get",
                    "challenge": "expected-challenge-123",
                    "origin": "https://push.level6.me",
                }
            ).encode("utf-8")
        )
        raw = _parse_client_data(
            client_data,
            expected_type="webauthn.get",
            expected_challenge="expected-challenge-123",
            expected_origins={"https://push.level6.me"},
            expected_rp_id="push.level6.me",
        )
        self.assertIn(b"expected-challenge-123", raw)
        with self.assertRaises(WebAuthnError):
            _parse_client_data(
                client_data,
                expected_type="webauthn.get",
                expected_challenge="wrong-challenge",
                expected_origins={"https://push.level6.me"},
                expected_rp_id="push.level6.me",
            )
        bad_auth_data = (b"\x00" * 32) + bytes([0x05]) + (b"\x00" * 4)
        with self.assertRaises(WebAuthnError):
            _parse_auth_data_header(bad_auth_data, "push.level6.me", require_uv=True)

    def test_admin_ui_encodes_single_quotes_in_onclick_attrs(self) -> None:
        html_doc = render_admin_console(rp_name="Poster", version="1.4.3")
        self.assertIn("encodeJsAttr", html_doc)
        self.assertIn(".replace(/'/g, '%27')", html_doc)
        self.assertNotIn("encodeURIComponent(d.id)", html_doc)
        self.assertNotIn("encodeURIComponent(s.id)", html_doc)
        self.assertNotIn("encodeURIComponent(i.id)", html_doc)


class TestApnsRelaySecurityControls(unittest.TestCase):
    def test_worker_contains_p0_p1_security_controls(self) -> None:
        worker_path = Path(__file__).resolve().parents[1] / "apns-relay" / "worker.js"
        source = worker_path.read_text(encoding="utf-8")
        for marker in (
            "entitlement_tx_devices",
            "tx_device_limit_exceeded",
            'environment !== "Production"',
            "GlobalDailyQuotaExceeded",
            "bindIpBuckets",
            "parseDerTimeMs",
            "cert.end !== certBytes.length",
            "offset + 2 > bytes.length",
            "MAX_RATE_LIMIT_BUCKETS",
        ):
            self.assertIn(marker, source, msg=f"Missing security control in worker.js: {marker}")


if __name__ == "__main__":
    unittest.main()

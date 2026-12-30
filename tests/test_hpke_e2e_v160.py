"""Tests for RFC 9180 HPKE end-to-end APNs notification encryption & disabled Live Activity relay (v1.6.0)."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from poster.apns import APNsConfig, redact_apns_payload_for_relay
from poster.db import PosterDB
from poster.hpke_crypto import (
    HPKE_ALG_ID,
    HPKE_MAX_APNS_BYTES,
    _AEAD_ID_AES_128_GCM,
    b64url_encode,
    decrypt_apns_alert_payload,
    encrypt_apns_alert_payload,
    hpke_open_base,
    hpke_seal_base,
)
from poster.service import PosterService

ROOT_DIR = Path(__file__).resolve().parents[1]


class TestRFC9180HPKEVectorsAndPayload(unittest.TestCase):
    def test_rfc9180_appendix_a11_official_vector(self) -> None:
        """Verify byte-for-byte compliance with RFC 9180 Appendix A.1.1
        (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, Base Mode, seq=0).
        """
        sk_em = bytes.fromhex("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736")
        pk_em_expected = bytes.fromhex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
        sk_rm = bytes.fromhex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
        pk_rm = bytes.fromhex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
        info = bytes.fromhex("4f6465206f6e2061204772656369616e2055726e")
        aad = bytes.fromhex("436f756e742d30")
        pt = bytes.fromhex("4265617574792069732074727574682c20747275746820626561757479")
        ct_expected = bytes.fromhex(
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
        )

        enc, ct = hpke_seal_base(
            pk_rm,
            pt,
            info=info,
            aad=aad,
            ephemeral_priv_raw=sk_em,
            aead_id=_AEAD_ID_AES_128_GCM,
        )
        self.assertEqual(enc, pk_em_expected)
        self.assertEqual(ct, ct_expected)

        opened = hpke_open_base(
            sk_rm,
            enc,
            ct,
            info=info,
            aad=aad,
            aead_id=_AEAD_ID_AES_128_GCM,
        )
        self.assertEqual(opened, pt)

    def test_apns_alert_e2e_roundtrip_and_4kb_trimming(self) -> None:
        sk = x25519.X25519PrivateKey.generate()
        sk_raw = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pk_raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pk_b64 = b64url_encode(pk_raw)

        # Oversized notification with Chinese body to verify trimming keeps encrypted envelope <= 4096B
        inner = {
            "aps": {
                "alert": {
                    "title": "敏感银行验证码 884812",
                    "subtitle": "财务通道",
                    "body": "这是一条包含机密信息的超长通知正文。" * 200,
                },
                "badge": 7,
                "sound": "default",
                "thread-id": "secret-finance-ch",
                "interruption-level": "time-sensitive",
                "mutable-content": 1,
            },
            "poster": {
                "v": 1,
                "id": 987654321,
                "kind": "message",
                "channel": "secret-finance-ch",
                "card_key": "card-secret-01",
                "copy": "884812",
                "privacy": False,
            },
        }
        outer = encrypt_apns_alert_payload(inner, recipient_pub_b64u=pk_b64, key_id="k1")
        wire = json.dumps(outer, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.assertLessEqual(len(wire), HPKE_MAX_APNS_BYTES)

        # Outer envelope leaks zero plaintext or metadata
        outer_str = wire.decode("utf-8")
        for forbidden in ("884812", "敏感银行", "财务通道", "secret-finance-ch", "card-secret-01", "thread-id", "987654321"):
            self.assertNotIn(forbidden, outer_str)
        self.assertEqual(outer["aps"]["alert"], {"title": "Poster", "body": "收到一条新消息"})
        self.assertEqual(outer["aps"]["badge"], 7)
        self.assertEqual(outer["poster"]["e2e"], 1)
        self.assertEqual(outer["poster"]["alg"], HPKE_ALG_ID)
        self.assertEqual(outer["poster"]["kid"], "k1")

        # Relay ZK redaction preserves encrypted envelope intact
        self.assertEqual(redact_apns_payload_for_relay(outer, push_type="alert"), outer)

        # Recipient decrypts exact content (oversized body trimmed safely under 4KB)
        decrypted = decrypt_apns_alert_payload(outer, recipient_priv_raw=sk_raw)
        self.assertEqual(decrypted["aps"]["alert"]["title"], "敏感银行验证码 884812")
        self.assertEqual(decrypted["aps"]["thread-id"], "secret-finance-ch")
        self.assertEqual(decrypted["poster"]["id"], 987654321)

        # Normal-sized notification preserves copy & full fields inside ciphertext
        normal_inner = dict(inner)
        normal_inner["aps"] = dict(inner["aps"], alert={"title": "验证码", "body": "您的验证码是 884812"})
        outer_norm = encrypt_apns_alert_payload(normal_inner, recipient_pub_b64u=pk_b64, key_id="k1")
        dec_norm = decrypt_apns_alert_payload(outer_norm, recipient_priv_raw=sk_raw)
        self.assertEqual(dec_norm["poster"]["copy"], "884812")

        # Wrong key or tampered AAD/kid must fail authentication
        wrong_sk = x25519.X25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        with self.assertRaises(Exception):
            decrypt_apns_alert_payload(outer, recipient_priv_raw=wrong_sk)

        tampered = json.loads(json.dumps(outer))
        tampered["poster"]["kid"] = "k2"
        with self.assertRaises(Exception):
            decrypt_apns_alert_payload(tampered, recipient_priv_raw=sk_raw)


class TestServiceE2EDeliveryAndLiveActivityOff(unittest.TestCase):
    def _gen_keypair(self) -> tuple[bytes, str]:
        sk = x25519.X25519PrivateKey.generate()
        return (
            sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()),
            b64url_encode(sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        )

    def test_multi_device_per_device_encryption_and_key_rotation(self) -> None:
        sk1, pk1 = self._gen_keypair()
        sk2, pk2 = self._gen_keypair()
        sk1_rot, pk1_rot = self._gen_keypair()
        sent_by_token: dict[str, list[dict]] = {}

        def _capture(*args, **kwargs):
            tok = kwargs["device_token"]
            sent_by_token.setdefault(tok, []).append(kwargs["payload"])
            return {"ok": True, "status": 200, "gone": False, "reason": ""}

        with tempfile.TemporaryDirectory() as td:
            db = PosterDB(Path(td) / "e2e.db")
            svc = PosterService(
                db,
                start_background=False,
                apns_sender=_capture,
                apns_config=APNsConfig(relay_url="https://relay.example/v1/apns", e2e_mode="auto"),
            )
            try:
                key_id = int(svc.list_push_keys()[0]["id"])
                tok1 = "1" * 64
                tok2 = "2" * 64
                tok_legacy = "3" * 64

                d1 = svc.register_device(
                    {"channel_type": "apns", "apns_token": tok1, "device_id": "dev-1", "enc_pub_key": pk1, "enc_key_id": "k1"},
                    owner_key_id=key_id,
                )
                self.assertTrue(d1["e2e_enabled"])
                self.assertEqual(d1["enc_key_id"], "k1")

                svc.register_device(
                    {"channel_type": "apns", "apns_token": tok2, "device_id": "dev-2", "enc_pub_key": pk2, "enc_key_id": "k2"},
                    owner_key_id=key_id,
                )
                d_leg = svc.register_device(
                    {"channel_type": "apns", "apns_token": tok_legacy, "device_id": "dev-3"},
                    owner_key_id=key_id,
                )
                self.assertFalse(d_leg["e2e_enabled"])

                svc.push({"title": "机密部署告警", "body": "Token=XYZ-SECRET", "channel": "ops-sec"}, owner_key_id=key_id)
                svc._pool.shutdown(wait=True)

                # Device 1 & Device 2 each receive distinct ciphertexts decryptable only by their own private key
                p1 = sent_by_token[tok1][0]
                p2 = sent_by_token[tok2][0]
                p_leg = sent_by_token[tok_legacy][0]

                self.assertNotEqual(p1["poster"]["ct"], p2["poster"]["ct"])
                self.assertNotIn("XYZ-SECRET", json.dumps(p1))
                self.assertNotIn("XYZ-SECRET", json.dumps(p2))
                self.assertNotIn("hydrate_token", json.dumps(p1))

                dec1 = decrypt_apns_alert_payload(p1, recipient_priv_raw=sk1)
                dec2 = decrypt_apns_alert_payload(p2, recipient_priv_raw=sk2)
                self.assertEqual(dec1["aps"]["alert"]["body"], "Token=XYZ-SECRET")
                self.assertEqual(dec2["aps"]["alert"]["body"], "Token=XYZ-SECRET")
                with self.assertRaises(Exception):
                    decrypt_apns_alert_payload(p1, recipient_priv_raw=sk2)

                # Legacy device in auto mode still receives plaintext for smooth migration
                self.assertEqual(p_leg["aps"]["alert"]["body"], "Token=XYZ-SECRET")

                # Key rotation on device 1
                d1_rot = svc.register_device(
                    {"channel_type": "apns", "apns_token": tok1, "device_id": "dev-1", "enc_pub_key": pk1_rot, "enc_key_id": "k1-r2"},
                    owner_key_id=key_id,
                )
                self.assertEqual(d1_rot["enc_key_id"], "k1-r2")
            finally:
                svc.shutdown()

    def test_strict_mode_blocks_plaintext_fallback_and_live_activity_disabled_by_default(self) -> None:
        calls: list[dict] = []

        def _capture(*args, **kwargs):
            calls.append(kwargs)
            return {"ok": True, "status": 200, "gone": False, "reason": ""}

        with tempfile.TemporaryDirectory() as td:
            db = PosterDB(Path(td) / "strict.db")
            svc = PosterService(
                db,
                start_background=False,
                apns_sender=_capture,
                apns_config=APNsConfig(relay_url="https://relay.example/v1/apns", e2e_mode="strict"),
            )
            try:
                key_id = int(svc.list_push_keys()[0]["id"])
                # Unencrypted device must NOT receive plaintext in strict mode
                svc.register_device({"channel_type": "apns", "apns_token": "4" * 64, "device_id": "dev-plain"}, owner_key_id=key_id)
                svc.push({"title": "绝密", "body": "严禁明文发出"}, owner_key_id=key_id)
                svc._pool.shutdown(wait=True)
                self.assertEqual(len(calls), 0)

                # Live Activity remote APNs dispatch is disabled by default
                svc.register_live_activity({"apns_token": "5" * 64, "card_key": "job-1"}, owner_key_id=key_id)
                res = svc.push(
                    {"kind": "live_card", "card_key": "job-1", "title": "进度", "body": "50%"},
                    owner_key_id=key_id,
                )
                self.assertTrue(res.get("live_activity", {}).get("disabled"))
                self.assertEqual(len(calls), 0)
            finally:
                svc.shutdown()

    def test_worker_js_enforces_live_activity_disable_and_strict_e2e(self) -> None:
        worker_src = (ROOT_DIR / "apns-relay" / "worker.js").read_text(encoding="utf-8")
        self.assertIn("ALLOW_LIVE_ACTIVITY", worker_src)
        self.assertIn("LiveActivityDisabled", worker_src)
        self.assertIn("STRICT_ENCRYPTED_ONLY", worker_src)
        self.assertIn("PlaintextAlertRejected", worker_src)
        self.assertIn("ALERT_E2E_POSTER_KEYS", worker_src)


if __name__ == "__main__":
    unittest.main()

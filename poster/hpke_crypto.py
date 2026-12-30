"""RFC 9180 HPKE Base Mode (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM)
for end-to-end encrypted APNs alert payloads.

Zero extra third-party dependencies beyond `cryptography`, byte-for-byte compatible with
Apple iOS 17+ `CryptoKit.HPKE` (`HPKE.Ciphersuite.X25519_SHA256_AES_GCM_256`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
from typing import Any

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HPKE_ALG_ID = "hpke-x25519-sha256-aes256gcm"
HPKE_INFO = b"poster-apns-e2e-v1"
HPKE_E2E_MAX_PLAINTEXT_BYTES = 2700
HPKE_MAX_APNS_BYTES = 4096

_KEM_ID_X25519_HKDF_SHA256 = 0x0020
_KDF_ID_HKDF_SHA256 = 0x0001
_AEAD_ID_AES_128_GCM = 0x0001
_AEAD_ID_AES_256_GCM = 0x0002

_SUITE_ID_KEM = b"KEM" + struct.pack(">H", _KEM_ID_X25519_HKDF_SHA256)
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_OUTER_SAFE_APS_KEYS = ("badge", "sound", "interruption-level", "relevance-score")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(raw: str) -> bytes:
    s = str(raw or "").strip()
    if not s:
        raise ValueError("empty base64url string")
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def normalize_e2e_public_key(raw: str) -> str:
    """Validate and canonicalize a 32-byte raw X25519 public key (base64url without padding)."""
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    try:
        key_bytes = b64url_decode(cleaned)
    except Exception as exc:
        raise ValueError("无效的设备加密公钥编码") from exc
    if len(key_bytes) != 32:
        raise ValueError("无效的 X25519 公钥长度（须为 32 字节）")
    # Validate curve point usability via cryptography
    try:
        x25519.X25519PublicKey.from_public_bytes(key_bytes)
    except Exception as exc:
        raise ValueError("无效的 X25519 公钥") from exc
    return b64url_encode(key_bytes)


def normalize_e2e_key_id(raw: str) -> str:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return ""
    if not _KEY_ID_RE.fullmatch(cleaned):
        raise ValueError("无效的设备加密密钥标识 (enc_key_id)")
    return cleaned


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    key = salt if salt else b"\x00" * 32
    return hmac.new(key, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError("invalid HKDF expand length")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def _labeled_extract(salt: bytes, label: bytes, ikm: bytes, suite_id: bytes) -> bytes:
    labeled_ikm = b"HPKE-v1" + suite_id + label + ikm
    return _hkdf_extract(salt, labeled_ikm)


def _labeled_expand(prk: bytes, label: bytes, info: bytes, length: int, suite_id: bytes) -> bytes:
    labeled_info = struct.pack(">H", length) + b"HPKE-v1" + suite_id + label + info
    return _hkdf_expand(prk, labeled_info, length)


def _extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    eae_prk = _labeled_extract(b"", b"eae_prk", dh, _SUITE_ID_KEM)
    return _labeled_expand(eae_prk, b"shared_secret", kem_context, 32, _SUITE_ID_KEM)


def _key_schedule_base(shared_secret: bytes, info: bytes, *, aead_id: int) -> tuple[bytes, bytes]:
    if aead_id == _AEAD_ID_AES_256_GCM:
        nk = 32
    elif aead_id == _AEAD_ID_AES_128_GCM:
        nk = 16
    else:
        raise ValueError(f"unsupported HPKE AEAD id: {aead_id}")
    suite_id = b"HPKE" + struct.pack(">HHH", _KEM_ID_X25519_HKDF_SHA256, _KDF_ID_HKDF_SHA256, aead_id)
    psk_id_hash = _labeled_extract(b"", b"psk_id_hash", b"", suite_id)
    info_hash = _labeled_extract(b"", b"info_hash", info, suite_id)
    ks_ctx = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(shared_secret, b"secret", b"", suite_id)
    key = _labeled_expand(secret, b"key", ks_ctx, nk, suite_id)
    base_nonce = _labeled_expand(secret, b"base_nonce", ks_ctx, 12, suite_id)
    return key, base_nonce


def hpke_seal_base(
    recipient_pub_raw: bytes,
    plaintext: bytes,
    *,
    info: bytes = HPKE_INFO,
    aad: bytes = b"",
    ephemeral_priv_raw: bytes | None = None,
    aead_id: int = _AEAD_ID_AES_256_GCM,
) -> tuple[bytes, bytes]:
    """RFC 9180 HPKE Base Mode single-shot Seal. Returns (enc_32b, ciphertext_with_tag)."""
    if len(recipient_pub_raw) != 32:
        raise ValueError("recipient X25519 public key must be 32 bytes")
    pk_r = x25519.X25519PublicKey.from_public_bytes(recipient_pub_raw)
    if ephemeral_priv_raw is not None:
        if len(ephemeral_priv_raw) != 32:
            raise ValueError("ephemeral X25519 private key must be 32 bytes")
        sk_e = x25519.X25519PrivateKey.from_private_bytes(ephemeral_priv_raw)
    else:
        sk_e = x25519.X25519PrivateKey.generate()
    enc = sk_e.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    dh = sk_e.exchange(pk_r)
    if dh == b"\x00" * 32:
        raise ValueError("invalid low-order X25519 public key")
    shared_secret = _extract_and_expand(dh, enc + recipient_pub_raw)
    key, base_nonce = _key_schedule_base(shared_secret, info, aead_id=aead_id)
    ciphertext = AESGCM(key).encrypt(base_nonce, plaintext, aad)
    return enc, ciphertext


def hpke_open_base(
    recipient_priv_raw: bytes,
    enc: bytes,
    ciphertext: bytes,
    *,
    info: bytes = HPKE_INFO,
    aad: bytes = b"",
    aead_id: int = _AEAD_ID_AES_256_GCM,
) -> bytes:
    """RFC 9180 HPKE Base Mode single-shot Open. Returns decrypted plaintext bytes."""
    if len(recipient_priv_raw) != 32 or len(enc) != 32:
        raise ValueError("X25519 key material must be 32 bytes")
    sk_r = x25519.X25519PrivateKey.from_private_bytes(recipient_priv_raw)
    pk_r_raw = sk_r.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pk_e = x25519.X25519PublicKey.from_public_bytes(enc)
    dh = sk_r.exchange(pk_e)
    if dh == b"\x00" * 32:
        raise ValueError("invalid low-order X25519 ephemeral key")
    shared_secret = _extract_and_expand(dh, enc + pk_r_raw)
    key, base_nonce = _key_schedule_base(shared_secret, info, aead_id=aead_id)
    return AESGCM(key).decrypt(base_nonce, ciphertext, aad)


def make_e2e_aad(key_id: str, push_type: str = "alert") -> bytes:
    return f"poster-e2e-v1|{key_id}|{push_type}".encode("ascii")


def encrypt_apns_alert_payload(
    apns_payload: dict[str, Any],
    *,
    recipient_pub_b64u: str,
    key_id: str,
    ephemeral_priv_raw: bytes | None = None,
) -> dict[str, Any]:
    """Encrypt an APNs alert payload for a single device using RFC 9180 HPKE.

    All sensitive fields (title, subtitle, body, thread-id, channel, message id,
    card_key, copy, media URLs, etc.) are placed inside the authenticated ciphertext.
    The outer APNs envelope carries only a generic placeholder and decryption header.
    """
    from .apns import serialize_apns_payload

    clean_kid = normalize_e2e_key_id(key_id)
    if not clean_kid:
        raise ValueError("missing enc_key_id")
    clean_pub = normalize_e2e_public_key(recipient_pub_b64u)
    if not clean_pub:
        raise ValueError("missing enc_pub_key")
    pub_raw = b64url_decode(clean_pub)

    # Trim inner plaintext JSON first so outer base64url envelope stays strictly under 4096 bytes
    inner_bytes = serialize_apns_payload(apns_payload, max_bytes=HPKE_E2E_MAX_PLAINTEXT_BYTES)
    aad = make_e2e_aad(clean_kid, "alert")
    enc, ct = hpke_seal_base(
        pub_raw,
        inner_bytes,
        info=HPKE_INFO,
        aad=aad,
        ephemeral_priv_raw=ephemeral_priv_raw,
    )

    aps = apns_payload.get("aps") if isinstance(apns_payload.get("aps"), dict) else {}
    outer_aps: dict[str, Any] = {
        "alert": {"title": "Poster", "body": "收到一条新消息"},
        "mutable-content": 1,
    }
    for key in _OUTER_SAFE_APS_KEYS:
        if key in aps:
            outer_aps[key] = aps[key]

    outer: dict[str, Any] = {
        "aps": outer_aps,
        "poster": {
            "v": 2,
            "e2e": 1,
            "alg": HPKE_ALG_ID,
            "kid": clean_kid,
            "enc": b64url_encode(enc),
            "ct": b64url_encode(ct),
        },
    }
    wire = json.dumps(outer, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(wire) > HPKE_MAX_APNS_BYTES:
        raise ValueError(f"encrypted APNs payload exceeds {HPKE_MAX_APNS_BYTES} bytes ({len(wire)}B)")
    return outer


def decrypt_apns_alert_payload(
    outer_payload: dict[str, Any],
    *,
    recipient_priv_raw: bytes,
) -> dict[str, Any]:
    """Decrypt an outer HPKE APNs alert payload using the device's 32-byte X25519 private key."""
    poster_ext = outer_payload.get("poster")
    if not isinstance(poster_ext, dict) or int(poster_ext.get("e2e") or 0) != 1:
        raise ValueError("payload is not HPKE E2E encrypted")
    if str(poster_ext.get("alg") or "") != HPKE_ALG_ID:
        raise ValueError("unsupported E2E algorithm")
    kid = normalize_e2e_key_id(str(poster_ext.get("kid") or ""))
    if not kid:
        raise ValueError("missing kid")
    enc = b64url_decode(str(poster_ext.get("enc") or ""))
    ct = b64url_decode(str(poster_ext.get("ct") or ""))
    aad = make_e2e_aad(kid, "alert")
    pt = hpke_open_base(recipient_priv_raw, enc, ct, info=HPKE_INFO, aad=aad)
    parsed = json.loads(pt.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("decrypted payload must be a JSON object")
    return parsed

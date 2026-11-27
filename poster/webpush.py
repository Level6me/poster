"""Pure RFC 8291 (aes128gcm) + RFC 8292 (VAPID ES256) Web Push implementation."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import struct
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

_SAFE_TOPIC_RE = re.compile(r"[^A-Za-z0-9-]")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    cleaned = data.strip()
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + pad)


def generate_vapid_keypair() -> tuple[str, str]:
    """Generate a P-256 VAPID key pair. Returns (private_pem, public_b64url_uncompressed)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return private_pem, b64url_encode(public_bytes)


def load_private_key(private_pem: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("VAPID private key must be an EC key")
    return key


def build_vapid_headers(
    endpoint: str,
    private_pem: str,
    public_b64: str,
    subject: str = "mailto:noreply@poster.app",
    expiration_seconds: int = 43200,
) -> dict[str, str]:
    """Create RFC 8292 VAPID Authorization header for a push endpoint."""
    parsed = urllib.parse.urlsplit(endpoint)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("Invalid push endpoint URL")
    audience = f"{parsed.scheme}://{parsed.netloc}"
    cleaned_sub = (subject or "").strip()
    if not cleaned_sub or cleaned_sub.endswith("@localhost"):
        cleaned_sub = "mailto:noreply@poster.app"
    header = {"typ": "JWT", "alg": "ES256"}
    claims = {
        "aud": audience,
        "exp": int(time.time()) + max(60, min(86400, expiration_seconds)),
        "sub": cleaned_sub,
    }
    signing_input = (
        b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        + "."
        + b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    ).encode("ascii")
    private_key = load_private_key(private_pem)
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    token = signing_input.decode("ascii") + "." + b64url_encode(raw_sig)
    return {"Authorization": f"vapid t={token}, k={public_b64}"}


def encrypt_payload_aes128gcm(
    plaintext: bytes,
    ua_public_b64: str,
    auth_secret_b64: str,
    *,
    salt: bytes | None = None,
    as_private_key: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    """Encrypt plaintext per RFC 8291 (Web Push) + RFC 8188 (aes128gcm)."""
    ua_pub_bytes = b64url_decode(ua_public_b64)
    if len(ua_pub_bytes) != 65 or ua_pub_bytes[0] != 0x04:
        raise ValueError("Invalid p256dh public key")
    auth_secret = b64url_decode(auth_secret_b64)
    if len(auth_secret) != 16:
        raise ValueError("Invalid auth secret")

    ua_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub_bytes)
    as_priv = as_private_key or ec.generate_private_key(ec.SECP256R1())
    as_pub_bytes = as_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )

    ecdh_secret = as_priv.exchange(ec.ECDH(), ua_pub)
    key_info = b"WebPush: info\x00" + ua_pub_bytes + as_pub_bytes
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(ecdh_secret)

    used_salt = salt if salt is not None else os.urandom(16)
    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=used_salt,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)
    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=used_salt,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)

    # RFC 8188 final record delimiter 0x02
    record = plaintext + b"\x02"
    ciphertext = AESGCM(cek).encrypt(nonce, record, None)
    header = used_salt + struct.pack("!I", 4096) + bytes([len(as_pub_bytes)]) + as_pub_bytes
    return header + ciphertext


def decrypt_payload_aes128gcm(
    body: bytes,
    ua_private_key: ec.EllipticCurvePrivateKey,
    auth_secret_b64: str,
) -> bytes:
    """Decrypt RFC 8291 aes128gcm payload (used for verification & tests)."""
    if len(body) < 21:
        raise ValueError("Truncated aes128gcm header")
    salt = body[:16]
    _rs = struct.unpack("!I", body[16:20])[0]
    keylen = body[20]
    if len(body) < 21 + keylen + 17:
        raise ValueError("Truncated aes128gcm body")
    as_pub_bytes = body[21 : 21 + keylen]
    ciphertext = body[21 + keylen :]

    ua_pub_bytes = ua_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    as_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_pub_bytes)
    ecdh_secret = ua_private_key.exchange(ec.ECDH(), as_pub)
    auth_secret = b64url_decode(auth_secret_b64)
    key_info = b"WebPush: info\x00" + ua_pub_bytes + as_pub_bytes
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(ecdh_secret)
    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=salt,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)
    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=salt,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)
    padded = AESGCM(cek).decrypt(nonce, ciphertext, None)
    idx = len(padded) - 1
    while idx >= 0 and padded[idx] == 0:
        idx -= 1
    if idx < 0 or padded[idx] != 0x02:
        raise ValueError("Invalid RFC 8188 delimiter")
    return padded[:idx]


def sanitize_topic(raw: str | None) -> str:
    """Convert an arbitrary card_key into an APNs/FCM-safe RFC 8030 Topic (24 hex chars, never len%4==1)."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:24]


def send_web_push(
    *,
    endpoint: str,
    p256dh: str,
    auth: str,
    payload: dict[str, Any],
    vapid_private_pem: str,
    vapid_public_b64: str,
    vapid_subject: str = "mailto:noreply@poster.app",
    ttl: int = 86400,
    urgency: str = "normal",
    topic: str = "",
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Encrypt and deliver a Web Push notification to a browser/Apple Push endpoint."""
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    # Keep Web Push encrypted payload safely under APNs 4096-byte ceiling
    if len(raw_json) > 3600:
        slim = {
            "id": payload.get("id"),
            "title": str(payload.get("title") or "")[:120],
            "body": str(payload.get("body") or "")[:180],
            "channel": payload.get("channel", ""),
            "url": payload.get("url", ""),
            "tag": payload.get("tag", ""),
            "badge": payload.get("badge"),
            "icon": payload.get("icon", ""),
            "delete": payload.get("delete", False),
        }
        raw_json = json.dumps(slim, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    encrypted = encrypt_payload_aes128gcm(raw_json, p256dh, auth)
    headers = build_vapid_headers(endpoint, vapid_private_pem, vapid_public_b64, vapid_subject)
    headers.update(
        {
            "Content-Type": "application/octet-stream",
            "Content-Encoding": "aes128gcm",
            "TTL": str(max(0, min(2419200, int(ttl)))),
            "Urgency": urgency if urgency in {"very-low", "low", "normal", "high"} else "normal",
        }
    )
    safe_topic = sanitize_topic(topic)
    if safe_topic:
        headers["Topic"] = safe_topic

    req = urllib.request.Request(endpoint, data=encrypted, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 201)
            return {"ok": True, "status": status, "gone": False, "error": ""}
    except urllib.error.HTTPError as exc:
        body_snippet = ""
        try:
            body_snippet = exc.read(300).decode("utf-8", errors="ignore").strip()
        except Exception:
            pass
        return {
            "ok": False,
            "status": exc.code,
            "gone": exc.code in (404, 410),
            "error": f"HTTP {exc.code}: {body_snippet or exc.reason}",
        }
    except Exception as exc:
        return {"ok": False, "status": 0, "gone": False, "error": f"{type(exc).__name__}: {exc}"}

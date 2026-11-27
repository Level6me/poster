"""Pure RFC 8291 (aes128gcm) + RFC 8292 (VAPID ES256) Web Push implementation."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import queue
import re
import ssl
import struct
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

try:
    import httpx as _httpx
except ImportError:
    _httpx = None  # type: ignore[assignment]

try:
    import h2 as _h2  # noqa: F401
    _HAS_HTTP2 = True
except ImportError:
    _HAS_HTTP2 = False

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

_SAFE_TOPIC_RE = re.compile(r"[^A-Za-z0-9-]")
_MAX_APNS_PAYLOAD_BYTES = 4096

_KEY_CACHE_LOCK = threading.Lock()
_KEY_CACHE: dict[str, ec.EllipticCurvePrivateKey] = {}
_JWT_CACHE_LOCK = threading.Lock()
_JWT_CACHE: dict[tuple[str, str, str], tuple[int, dict[str, str]]] = {}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 3xx redirects on push delivery to prevent SSRF via redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_HTTP_CLIENT_LOCK = threading.Lock()
_HTTPX_CLIENT: Any = None
_SSL_CTX = ssl.create_default_context()
_STDLIB_CONN_POOLS: dict[tuple[str, str, int], queue.LifoQueue[http.client.HTTPConnection]] = {}


def _get_httpx_client() -> Any:
    global _HTTPX_CLIENT
    if _httpx is None:
        return None
    with _HTTP_CLIENT_LOCK:
        if _HTTPX_CLIENT is None:
            _HTTPX_CLIENT = _httpx.Client(
                http2=_HAS_HTTP2,
                follow_redirects=False,
                limits=_httpx.Limits(
                    max_connections=32,
                    max_keepalive_connections=16,
                    keepalive_expiry=120.0,
                ),
            )
        return _HTTPX_CLIENT


def _post_push_pooled(endpoint: str, data: bytes, headers: dict[str, str], timeout: float) -> dict[str, Any]:
    """Deliver encrypted Web Push via HTTP/2 multiplexing (httpx) or TLS Keep-Alive pool."""
    client = _get_httpx_client()
    if client is not None:
        try:
            resp = client.post(endpoint, content=data, headers=headers, timeout=timeout)
            status = int(resp.status_code)
            if 200 <= status < 300:
                return {"ok": True, "status": status, "gone": False, "error": ""}
            if 300 <= status < 400:
                return {"ok": False, "status": status, "gone": False, "error": f"HTTP {status}: Redirect blocked"}
            snippet = (resp.text or "")[:300].strip()
            return {
                "ok": False,
                "status": status,
                "gone": status in (404, 410),
                "error": f"HTTP {status}: {snippet or resp.reason_phrase}",
            }
        except Exception as exc:
            return {"ok": False, "status": 0, "gone": False, "error": f"{type(exc).__name__}: {exc}"}

    # Fallback: thread-safe stdlib TLS Keep-Alive connection pool
    parsed = urllib.parse.urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    pool_key = (scheme, host, port)

    with _HTTP_CLIENT_LOCK:
        q = _STDLIB_CONN_POOLS.setdefault(pool_key, queue.LifoQueue(maxsize=8))

    for attempt in range(2):
        conn: http.client.HTTPConnection | None = None
        reused = False
        try:
            conn = q.get_nowait()
            reused = True
        except queue.Empty:
            conn = (
                http.client.HTTPSConnection(host, port, timeout=timeout, context=_SSL_CTX)
                if scheme == "https"
                else http.client.HTTPConnection(host, port, timeout=timeout)
            )
        try:
            conn.timeout = timeout
            req_headers = dict(headers)
            req_headers.setdefault("Connection", "keep-alive")
            conn.request("POST", path, body=data, headers=req_headers)
            resp = conn.getresponse()
            body_raw = resp.read(512)
            status = int(resp.status)
            if not resp.will_close:
                try:
                    q.put_nowait(conn)
                    conn = None
                except queue.Full:
                    pass
            if 200 <= status < 300:
                return {"ok": True, "status": status, "gone": False, "error": ""}
            if 300 <= status < 400:
                return {"ok": False, "status": status, "gone": False, "error": f"HTTP {status}: Redirect blocked"}
            snippet = body_raw.decode("utf-8", errors="ignore")[:300].strip()
            return {
                "ok": False,
                "status": status,
                "gone": status in (404, 410),
                "error": f"HTTP {status}: {snippet or resp.reason}",
            }
        except Exception as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            if reused and attempt == 0:
                continue
            return {"ok": False, "status": 0, "gone": False, "error": f"{type(exc).__name__}: {exc}"}
    return {"ok": False, "status": 0, "gone": False, "error": "Connection retry exhausted"}


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    cleaned = data.strip()
    pad = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + pad)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate string cleanly on UTF-8 character boundaries."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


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
    pem_hash = hashlib.sha256(private_pem.encode("ascii")).hexdigest()
    with _KEY_CACHE_LOCK:
        cached = _KEY_CACHE.get(pem_hash)
        if cached is not None:
            return cached
    key = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("VAPID private key must be an EC key")
    with _KEY_CACHE_LOCK:
        if len(_KEY_CACHE) >= 16:
            _KEY_CACHE.clear()
        _KEY_CACHE[pem_hash] = key
    return key


def is_valid_vapid_subject(subject: str) -> bool:
    s = (subject or "").strip()
    if not s:
        return False
    if s.startswith("mailto:"):
        addr = s[7:]
        return "@" in addr and "." in addr.split("@", 1)[1] and not s.endswith("@localhost")
    parsed = urllib.parse.urlsplit(s)
    return parsed.scheme.lower() == "https" and bool(parsed.netloc)


def build_vapid_headers(
    endpoint: str,
    private_pem: str,
    public_b64: str,
    subject: str = "mailto:noreply@poster.app",
    expiration_seconds: int = 43200,
) -> dict[str, str]:
    """Create RFC 8292 VAPID Authorization header for a push endpoint (with JWT caching)."""
    parsed = urllib.parse.urlsplit(endpoint)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("Invalid push endpoint URL")
    audience = f"{parsed.scheme}://{parsed.netloc}"
    cleaned_sub = (subject or "").strip()
    if not is_valid_vapid_subject(cleaned_sub):
        cleaned_sub = "mailto:noreply@poster.app"

    now = int(time.time())
    exp_window = max(60, min(86400, expiration_seconds))
    cache_key = (audience, cleaned_sub, public_b64)
    if exp_window >= 600:
        with _JWT_CACHE_LOCK:
            hit = _JWT_CACHE.get(cache_key)
            if hit and now < hit[0] - 300:
                return dict(hit[1])

    exp_ts = now + exp_window
    header = {"typ": "JWT", "alg": "ES256"}
    claims = {
        "aud": audience,
        "exp": exp_ts,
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
    result = {"Authorization": f"vapid t={token}, k={public_b64}"}

    if exp_window >= 600:
        with _JWT_CACHE_LOCK:
            if len(_JWT_CACHE) >= 64:
                _JWT_CACHE.clear()
            _JWT_CACHE[cache_key] = (exp_ts, result)
    return dict(result)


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


def _encode_bounded_payload(payload: dict[str, Any]) -> bytes:
    """Serialize push payload to valid UTF-8 JSON guaranteed to fit within 4096B after aes128gcm."""
    # aes128gcm overhead = 86B header + 1B delimiter + 16B GCM tag = 103B -> max plaintext 3993B
    max_plain = _MAX_APNS_PAYLOAD_BYTES - 103
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_json) <= min(3600, max_plain):
        return raw_json

    msg_id = payload.get("id") if isinstance(payload.get("id"), int) else 0
    badge = payload.get("badge") if isinstance(payload.get("badge"), int) else None
    slim: dict[str, Any] = {
        "id": msg_id,
        "title": _truncate_utf8(str(payload.get("title") or ""), 240),
        "body": _truncate_utf8(str(payload.get("body") or ""), 480),
        "channel": _truncate_utf8(str(payload.get("channel") or ""), 64),
        "url": _truncate_utf8(str(payload.get("url") or ""), 256),
        "tag": _truncate_utf8(str(payload.get("tag") or ""), 64),
        "badge": badge,
        "icon": _truncate_utf8(str(payload.get("icon") or ""), 256),
        "level": str(payload.get("level") or "active")[:24],
        "delete": bool(payload.get("delete", False)),
    }
    raw_json = json.dumps(slim, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw_json) <= max_plain:
        return raw_json

    # Guaranteed-valid ultra-compact fallback preserving deep link and badge
    minimal = {
        "id": msg_id,
        "title": _truncate_utf8(str(payload.get("title") or ""), 120),
        "body": _truncate_utf8(str(payload.get("body") or ""), 180),
        "url": f"/#m={msg_id}" if msg_id else "/",
        "tag": _truncate_utf8(str(payload.get("tag") or ""), 48),
        "badge": badge,
    }
    return json.dumps(minimal, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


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
    raw_json = _encode_bounded_payload(payload)
    encrypted = encrypt_payload_aes128gcm(raw_json, p256dh, auth)
    if len(encrypted) > _MAX_APNS_PAYLOAD_BYTES:
        return {
            "ok": False,
            "status": 0,
            "gone": False,
            "error": f"Encrypted payload exceeds {_MAX_APNS_PAYLOAD_BYTES} bytes",
        }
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

    return _post_push_pooled(endpoint, encrypted, headers, timeout)

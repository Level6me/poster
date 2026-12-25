"""Pure-Python WebAuthn / Passkey verification (ES256 & RS256 via cryptography)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


# ---------------------------------------------------------------------------
# Base64URL helpers
# ---------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    raw = str(text or "").strip()
    if not raw:
        return b""
    pad = (-len(raw)) % 4
    return base64.urlsafe_b64decode(raw + ("=" * pad))


# ---------------------------------------------------------------------------
# Minimal RFC 8949 CBOR decoder (covers WebAuthn attestationObject & COSE keys)
# ---------------------------------------------------------------------------

class CBORDecodeError(ValueError):
    """Raised when CBOR binary payload is malformed."""


_CBOR_MAX_DEPTH = 16
_CBOR_MAX_ITEMS = 256
_CBOR_MAX_BYTES = 65536


def _cbor_read_uint(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        if pos + 1 > len(data):
            raise CBORDecodeError("truncated 1-byte uint")
        return data[pos], pos + 1
    if ai == 25:
        if pos + 2 > len(data):
            raise CBORDecodeError("truncated 2-byte uint")
        return struct.unpack("!H", data[pos : pos + 2])[0], pos + 2
    if ai == 26:
        if pos + 4 > len(data):
            raise CBORDecodeError("truncated 4-byte uint")
        return struct.unpack("!I", data[pos : pos + 4])[0], pos + 4
    if ai == 27:
        if pos + 8 > len(data):
            raise CBORDecodeError("truncated 8-byte uint")
        return struct.unpack("!Q", data[pos : pos + 8])[0], pos + 8
    raise CBORDecodeError(f"unsupported CBOR additional info: {ai}")


def cbor_decode_one(data: bytes, pos: int = 0, _depth: int = 0) -> tuple[Any, int]:
    if _depth > _CBOR_MAX_DEPTH:
        raise CBORDecodeError("CBOR nesting depth limit exceeded")
    if pos >= len(data):
        raise CBORDecodeError("unexpected EOF in CBOR")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F

    if major == 0:  # unsigned integer
        return _cbor_read_uint(data, pos, ai)
    if major == 1:  # negative integer
        val, pos = _cbor_read_uint(data, pos, ai)
        return -1 - val, pos
    if major == 2:  # byte string
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_BYTES or length > len(data) - pos:
            raise CBORDecodeError("truncated or oversized byte string")
        end = pos + length
        return data[pos:end], end
    if major == 3:  # text string
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_BYTES or length > len(data) - pos:
            raise CBORDecodeError("truncated or oversized text string")
        end = pos + length
        return data[pos:end].decode("utf-8"), end
    if major == 4:  # array
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_ITEMS or length > len(data) - pos:
            raise CBORDecodeError("CBOR array length exceeds limit")
        items = []
        for _ in range(length):
            val, pos = cbor_decode_one(data, pos, _depth + 1)
            items.append(val)
        return items, pos
    if major == 5:  # map
        length, pos = _cbor_read_uint(data, pos, ai)
        if length > _CBOR_MAX_ITEMS or length * 2 > len(data) - pos:
            raise CBORDecodeError("CBOR map length exceeds limit")
        mapping: dict[Any, Any] = {}
        for _ in range(length):
            k, pos = cbor_decode_one(data, pos, _depth + 1)
            v, pos = cbor_decode_one(data, pos, _depth + 1)
            mapping[k] = v
        return mapping, pos
    if major == 6:  # semantic tag -> unwrap value
        _, pos = _cbor_read_uint(data, pos, ai)
        return cbor_decode_one(data, pos, _depth + 1)
    if major == 7:  # simple / float
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai in (22, 23):
            return None, pos
        if ai == 24:
            if pos + 1 > len(data):
                raise CBORDecodeError("truncated simple value")
            return data[pos], pos + 1
        if ai == 25:
            if pos + 2 > len(data):
                raise CBORDecodeError("truncated float16")
            return struct.unpack("!e", data[pos : pos + 2])[0], pos + 2
        if ai == 26:
            if pos + 4 > len(data):
                raise CBORDecodeError("truncated float32")
            return struct.unpack("!f", data[pos : pos + 4])[0], pos + 4
        if ai == 27:
            if pos + 8 > len(data):
                raise CBORDecodeError("truncated float64")
            return struct.unpack("!d", data[pos : pos + 8])[0], pos + 8
    raise CBORDecodeError(f"unsupported CBOR major={major} ai={ai}")


def cbor_decode(data: bytes) -> Any:
    if len(data) > _CBOR_MAX_BYTES:
        raise CBORDecodeError("CBOR payload exceeds maximum size")
    val, _ = cbor_decode_one(data, 0, 0)
    return val


def cbor_encode(obj: Any) -> bytes:
    """Minimal CBOR encoder (for tests and canonical COSE serialization)."""
    def _head(major: int, n: int) -> bytes:
        prefix = major << 5
        if n < 24:
            return bytes([prefix | n])
        if n < 0x100:
            return bytes([prefix | 24, n])
        if n < 0x10000:
            return bytes([prefix | 25]) + struct.pack("!H", n)
        if n < 0x100000000:
            return bytes([prefix | 26]) + struct.pack("!I", n)
        return bytes([prefix | 27]) + struct.pack("!Q", n)

    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        if obj >= 0:
            return _head(0, obj)
        return _head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        return _head(2, len(raw)) + raw
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(obj, (list, tuple)):
        return _head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        return _head(5, len(obj)) + b"".join(
            cbor_encode(k) + cbor_encode(v) for k, v in obj.items()
        )
    raise TypeError(f"unsupported CBOR encode type: {type(obj).__name__}")


# ---------------------------------------------------------------------------
# COSE public key parsing & WebAuthn verification
# ---------------------------------------------------------------------------

class WebAuthnError(ValueError):
    """Raised when a WebAuthn registration or assertion fails verification."""


def cose_to_public_key(cose_bytes: bytes) -> tuple[int, Any]:
    """Decode COSE_Key CBOR into (alg, cryptography public key)."""
    try:
        cose = cbor_decode(cose_bytes)
    except Exception as exc:
        raise WebAuthnError(f"无法解析 COSE 公钥: {exc}") from exc
    if not isinstance(cose, dict):
        raise WebAuthnError("COSE 公钥格式非法")

    kty = cose.get(1)
    alg = cose.get(3)

    # EC2 / ES256 (P-256) - Apple Passkey primary algorithm
    if kty == 2 and alg == -7:
        crv = cose.get(-1)
        x = cose.get(-2)
        y = cose.get(-3)
        if crv != 1 or not isinstance(x, bytes) or not isinstance(y, bytes):
            raise WebAuthnError("仅支持 P-256 (ES256) 椭圆曲线公钥")
        if len(x) != 32 or len(y) != 32:
            raise WebAuthnError("P-256 坐标长度非法")
        pub_numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"),
            int.from_bytes(y, "big"),
            ec.SECP256R1(),
        )
        return -7, pub_numbers.public_key()

    # RSA / RS256
    if kty == 3 and alg == -257:
        n = cose.get(-1)
        e = cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes) or len(n) < 128 or len(n) > 512:
            raise WebAuthnError("RS256 公钥参数非法")
        pub_numbers = rsa.RSAPublicNumbers(
            int.from_bytes(e, "big"),
            int.from_bytes(n, "big"),
        )
        return -257, pub_numbers.public_key()

    raise WebAuthnError(f"不支持的 Passkey 公钥算法 (kty={kty}, alg={alg})")


def _origin_matches(actual_origin: str, expected_origins: set[str], rp_id: str) -> bool:
    actual = actual_origin.strip().rstrip("/").lower()
    if actual in {o.strip().rstrip("/").lower() for o in expected_origins if o}:
        return True
    # Allow https://<rp_id> (with optional port) and http://localhost for local dev
    parsed = urlsplit(actual)
    host = (parsed.hostname or "").lower()
    rp = rp_id.strip().lower()
    if parsed.scheme == "https" and host == rp:
        return True
    if parsed.scheme == "http" and host in ("localhost", "127.0.0.1") and rp in ("localhost", "127.0.0.1"):
        return True
    return False


def _parse_client_data(
    client_data_json_b64: str,
    *,
    expected_type: str,
    expected_challenge: str,
    expected_origins: set[str],
    expected_rp_id: str,
) -> bytes:
    try:
        raw = b64url_decode(client_data_json_b64)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise WebAuthnError(f"clientDataJSON 解析失败: {exc}") from exc

    if data.get("type") != expected_type:
        raise WebAuthnError(f"clientDataJSON.type 不匹配: {data.get('type')}")
    if not hmac.compare_digest(str(data.get("challenge") or ""), expected_challenge):
        raise WebAuthnError("WebAuthn challenge 校验失败")
    if data.get("crossOrigin") is True:
        raise WebAuthnError("拒绝跨源 iframe 发起的 WebAuthn 认证")
    origin = str(data.get("origin") or "")
    if not _origin_matches(origin, expected_origins, expected_rp_id):
        raise WebAuthnError(f"WebAuthn origin 不匹配: {origin}")
    return raw


def _parse_auth_data_header(auth_data: bytes, expected_rp_id: str, require_uv: bool) -> dict[str, Any]:
    if len(auth_data) < 37:
        raise WebAuthnError("authenticatorData 长度不足")
    rp_id_hash = auth_data[:32]
    flags = auth_data[32]
    sign_count = struct.unpack("!I", auth_data[33:37])[0]

    expected_hash = hashlib.sha256(expected_rp_id.strip().lower().encode("utf-8")).digest()
    if not hmac.compare_digest(rp_id_hash, expected_hash):
        raise WebAuthnError("rpIdHash 校验失败")

    up = bool(flags & 0x01)
    uv = bool(flags & 0x04)
    be = bool(flags & 0x08)
    bs = bool(flags & 0x10)
    at = bool(flags & 0x40)

    if not up:
        raise WebAuthnError("缺少用户到场标志 (UP)")
    if require_uv and not uv:
        raise WebAuthnError("缺少用户生物识别/PIN验证标志 (UV)")

    return {
        "flags": flags,
        "sign_count": sign_count,
        "backup_eligible": be,
        "backup_state": bs,
        "attested_credential_data": at,
    }


def verify_registration_response(
    *,
    client_data_json_b64: str,
    attestation_object_b64: str,
    expected_challenge: str,
    expected_origins: set[str],
    expected_rp_id: str,
    require_uv: bool = True,
) -> dict[str, Any]:
    """Verify WebAuthn registration response and extract credential material."""
    _parse_client_data(
        client_data_json_b64,
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        expected_origins=expected_origins,
        expected_rp_id=expected_rp_id,
    )
    try:
        att_obj = cbor_decode(b64url_decode(attestation_object_b64))
    except Exception as exc:
        raise WebAuthnError(f"attestationObject 解析失败: {exc}") from exc
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
        raise WebAuthnError("attestationObject 缺少 authData")

    auth_data: bytes = att_obj["authData"]
    hdr = _parse_auth_data_header(auth_data, expected_rp_id, require_uv=require_uv)
    if not hdr["attested_credential_data"]:
        raise WebAuthnError("注册响应缺少 attestedCredentialData (AT)")
    if len(auth_data) < 55:
        raise WebAuthnError("attestedCredentialData 截断")

    aaguid_bytes = auth_data[37:53]
    cred_len = struct.unpack("!H", auth_data[53:55])[0]
    cred_end = 55 + cred_len
    if cred_len == 0 or cred_end > len(auth_data):
        raise WebAuthnError("credentialId 长度非法")
    cred_id_bytes = auth_data[55:cred_end]

    # Parse COSE public key and validate it is a supported ES256 / RS256 key
    cose_start = cred_end
    _, cose_end = cbor_decode_one(auth_data, cose_start)
    public_key_cose = auth_data[cose_start:cose_end]
    cose_to_public_key(public_key_cose)

    aaguid_hex = aaguid_bytes.hex()
    aaguid = (
        f"{aaguid_hex[0:8]}-{aaguid_hex[8:12]}-{aaguid_hex[12:16]}-"
        f"{aaguid_hex[16:20]}-{aaguid_hex[20:32]}"
    )

    return {
        "credential_id": b64url_encode(cred_id_bytes),
        "public_key_cose": public_key_cose,
        "sign_count": int(hdr["sign_count"]),
        "backup_eligible": bool(hdr["backup_eligible"]),
        "backup_state": bool(hdr["backup_state"]),
        "aaguid": aaguid,
    }


def verify_authentication_response(
    *,
    client_data_json_b64: str,
    authenticator_data_b64: str,
    signature_b64: str,
    public_key_cose: bytes,
    stored_sign_count: int,
    expected_challenge: str,
    expected_origins: set[str],
    expected_rp_id: str,
    require_uv: bool = True,
) -> dict[str, Any]:
    """Verify WebAuthn authentication assertion against stored COSE public key."""
    client_data_raw = _parse_client_data(
        client_data_json_b64,
        expected_type="webauthn.get",
        expected_challenge=expected_challenge,
        expected_origins=expected_origins,
        expected_rp_id=expected_rp_id,
    )
    auth_data = b64url_decode(authenticator_data_b64)
    signature = b64url_decode(signature_b64)
    hdr = _parse_auth_data_header(auth_data, expected_rp_id, require_uv=require_uv)

    alg, pub_key = cose_to_public_key(public_key_cose)
    signed_data = auth_data + hashlib.sha256(client_data_raw).digest()

    try:
        if alg == -7:
            pub_key.verify(signature, signed_data, ec.ECDSA(hashes.SHA256()))
        elif alg == -257:
            pub_key.verify(signature, signed_data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise WebAuthnError(f"不支持的签名算法: {alg}")
    except InvalidSignature as exc:
        raise WebAuthnError("Passkey 签名验证失败") from exc

    new_count = int(hdr["sign_count"])
    # WebAuthn L3: synced passkeys (like iCloud Keychain) often report signCount == 0.
    # Only fail rollback if either stored or new counter is non-zero and new <= stored.
    if (stored_sign_count > 0 or new_count > 0) and new_count <= stored_sign_count:
        raise WebAuthnError("检测到异常 Passkey 计数器回退，已拒绝登录")

    return {
        "sign_count": new_count,
        "backup_eligible": bool(hdr["backup_eligible"]),
        "backup_state": bool(hdr["backup_state"]),
    }

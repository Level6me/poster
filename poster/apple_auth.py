"""Zero-config Sign in with Apple (SIWA) RS256 identity token verification via Apple's public JWKS."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from typing import Any

try:
    import httpx as _httpx
except ImportError:
    _httpx = None  # type: ignore[assignment]

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

logger = logging.getLogger("poster.apple_auth")

APPLE_ISSUER = "https://appleid.apple.com"
APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys"
DEFAULT_APPLE_CLIENT_IDS = ("me.level6.poster.ios",)
APPLE_JWKS_TTL_SECONDS = 3600.0
APPLE_CLOCK_SKEW_SECONDS = 60.0

_JWKS_LOCK = threading.Lock()
_JWKS_CACHE: dict[str, Any] = {"fetched_at": 0.0, "keys": []}
_JWKS_TEST_OVERRIDE: list[dict[str, Any]] | None = None


class AppleAuthError(ValueError):
    """Raised when an Apple identity token fails cryptographic or claim validation."""


def _b64url_decode(data: str) -> bytes:
    raw = str(data or "").strip()
    if not raw:
        return b""
    pad = "=" * ((4 - len(raw) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(raw + pad)
    except Exception as exc:
        raise AppleAuthError("无效的 Base64URL 编码") from exc


def set_apple_jwks_override(keys: list[dict[str, Any]] | None) -> None:
    """Test hook: inject synthetic JWKS keys without making external HTTP calls."""
    global _JWKS_TEST_OVERRIDE
    with _JWKS_LOCK:
        _JWKS_TEST_OVERRIDE = list(keys) if keys is not None else None


def allowed_apple_client_ids() -> set[str]:
    """Return allowed Apple JWT audiences (defaults to official Poster iOS Bundle ID)."""
    raw = os.getenv("POSTER_APPLE_CLIENT_IDS", "").strip()
    ids = set(DEFAULT_APPLE_CLIENT_IDS)
    if raw:
        for item in raw.split(","):
            cleaned = item.strip()
            if cleaned:
                ids.add(cleaned)
    bundle = os.getenv("POSTER_APNS_BUNDLE_ID", "").strip()
    if bundle:
        ids.add(bundle)
    return ids


def _fetch_apple_jwks(*, force_refresh: bool = False) -> list[dict[str, Any]]:
    with _JWKS_LOCK:
        if _JWKS_TEST_OVERRIDE is not None:
            return list(_JWKS_TEST_OVERRIDE)
        now = time.monotonic()
        if not force_refresh and _JWKS_CACHE["keys"] and (now - float(_JWKS_CACHE["fetched_at"])) < APPLE_JWKS_TTL_SECONDS:
            return list(_JWKS_CACHE["keys"])

    if _httpx is None:
        raise AppleAuthError("服务端缺少 httpx 依赖，无法拉取 Apple 公钥")
    try:
        resp = _httpx.get(APPLE_JWKS_URL, timeout=10.0)
        resp.raise_for_status()
        payload = resp.json()
    except Exception as exc:
        logger.warning("Failed to fetch Apple JWKS: %s", exc)
        with _JWKS_LOCK:
            if _JWKS_CACHE["keys"]:
                return list(_JWKS_CACHE["keys"])
        raise AppleAuthError("无法连接 Apple 公钥服务，请确认服务器可访问 appleid.apple.com") from exc

    keys = payload.get("keys") if isinstance(payload, dict) else None
    if not isinstance(keys, list) or not keys:
        raise AppleAuthError("Apple 公钥响应格式异常")

    with _JWKS_LOCK:
        _JWKS_CACHE["keys"] = keys
        _JWKS_CACHE["fetched_at"] = time.monotonic()
    return list(keys)


def _jwk_to_rsa_public_key(jwk: dict[str, Any]) -> rsa.RSAPublicKey:
    if str(jwk.get("kty") or "").upper() != "RSA":
        raise AppleAuthError("不支持的 Apple 公钥算法类型")
    n_bytes = _b64url_decode(str(jwk.get("n") or ""))
    e_bytes = _b64url_decode(str(jwk.get("e") or ""))
    if not n_bytes or not e_bytes:
        raise AppleAuthError("Apple RSA 公钥参数不完整")
    n_int = int.from_bytes(n_bytes, "big")
    e_int = int.from_bytes(e_bytes, "big")
    return rsa.RSAPublicNumbers(e_int, n_int).public_key()


def verify_apple_identity_token(
    identity_token: str,
    *,
    raw_nonce: str,
    allowed_audiences: set[str] | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Verify an Apple Sign In identity JWT (RS256) and return normalized claims."""
    token = str(identity_token or "").strip()
    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise AppleAuthError("Apple 身份令牌格式无效")
    header_b64, payload_b64, sig_b64 = parts

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except AppleAuthError:
        raise
    except Exception as exc:
        raise AppleAuthError("Apple 身份令牌解析失败") from exc

    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise AppleAuthError("Apple 身份令牌结构无效")

    alg = str(header.get("alg") or "").strip()
    kid = str(header.get("kid") or "").strip()
    if alg != "RS256" or not kid:
        raise AppleAuthError("Apple 身份令牌签名算法不受支持")

    keys = _fetch_apple_jwks(force_refresh=False)
    matched = next((k for k in keys if isinstance(k, dict) and str(k.get("kid") or "") == kid), None)
    if matched is None:
        keys = _fetch_apple_jwks(force_refresh=True)
        matched = next((k for k in keys if isinstance(k, dict) and str(k.get("kid") or "") == kid), None)
    if matched is None:
        raise AppleAuthError("未找到匹配的 Apple 签名公钥")

    pub_key = _jwk_to_rsa_public_key(matched)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)
    try:
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise AppleAuthError("Apple 身份令牌签名校验失败") from exc
    except Exception as exc:
        raise AppleAuthError("Apple 身份令牌验签异常") from exc

    iss = str(claims.get("iss") or "").strip()
    if iss != APPLE_ISSUER:
        raise AppleAuthError("Apple 身份令牌签发者不匹配")

    audiences = allowed_audiences if allowed_audiences is not None else allowed_apple_client_ids()
    raw_aud = claims.get("aud")
    aud_list = [str(raw_aud)] if isinstance(raw_aud, str) else ([str(x) for x in raw_aud] if isinstance(raw_aud, list) else [])
    matched_aud = next((a for a in aud_list if a in audiences), "")
    if not matched_aud:
        raise AppleAuthError("Apple 身份令牌受众（Bundle ID）不在允许范围内")

    now = float(time.time() if now_ts is None else now_ts)
    try:
        exp = float(claims.get("exp") or 0)
        iat = float(claims.get("iat") or 0)
    except (TypeError, ValueError) as exc:
        raise AppleAuthError("Apple 身份令牌时间戳无效") from exc
    if exp <= (now - APPLE_CLOCK_SKEW_SECONDS):
        raise AppleAuthError("Apple 身份令牌已过期，请重试")
    if iat > (now + 300.0):
        raise AppleAuthError("Apple 身份令牌签发时间异常")

    sub = str(claims.get("sub") or "").strip()
    if not sub or len(sub) > 128:
        raise AppleAuthError("Apple 身份令牌缺少用户标识")

    clean_raw_nonce = str(raw_nonce or "").strip()
    claim_nonce = str(claims.get("nonce") or "").strip()
    if not clean_raw_nonce or not claim_nonce:
        raise AppleAuthError("缺少防重放 nonce 校验参数")
    expected_nonce = hashlib.sha256(clean_raw_nonce.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(claim_nonce.lower(), expected_nonce.lower()):
        raise AppleAuthError("Apple 登录防重放校验失败，请重试")

    email = str(claims.get("email") or "").strip()[:160]
    email_verified = str(claims.get("email_verified") or "").lower() in {"true", "1"} or claims.get("email_verified") is True
    is_private_email = str(claims.get("is_private_email") or "").lower() in {"true", "1"} or claims.get("is_private_email") is True

    return {
        "sub": sub,
        "aud": matched_aud,
        "exp": exp,
        "email": email,
        "email_verified": email_verified,
        "is_private_email": is_private_email,
    }

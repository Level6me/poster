"""Native Apple Push Notification service (APNs) HTTP/2 + ES256 JWT delivery client."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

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

from .webpush import _truncate_utf8, b64url_encode

logger = logging.getLogger(__name__)

APNS_PRODUCTION_HOST = "https://api.push.apple.com"
APNS_SANDBOX_HOST = "https://api.sandbox.push.apple.com"
DEFAULT_APNS_RELAY_URL = "https://poster-apns.012343210.xyz/v1/apns"
APNS_RELAY_DISABLE_VALUES = {"off", "none", "false", "0", "disabled"}
APNS_MAX_PAYLOAD_BYTES = 4096
APNS_JWT_REFRESH_SECONDS = 2700  # 45 minutes (Apple allows up to 60 minutes)
APNS_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{32,256}$")
VALID_APNS_ENVS = {"production", "sandbox"}
APNS_GONE_REASONS = {
    "Unregistered",
    "BadDeviceToken",
    "DeviceTokenNotForTopic",
    "TopicDisallowed",
}

_KEY_CACHE_LOCK = threading.Lock()
_KEY_CACHE: dict[str, ec.EllipticCurvePrivateKey] = {}
_JWT_CACHE_LOCK = threading.Lock()
_JWT_CACHE: dict[tuple[str, str, str], tuple[int, str]] = {}
_CLIENT_LOCK = threading.Lock()
_CLIENTS: dict[str, Any] = {}


@dataclass(frozen=True)
class APNsConfig:
    key_id: str = ""
    team_id: str = ""
    bundle_id: str = ""
    private_key_pem: str = ""
    default_env: str = "production"
    critical_alerts_enabled: bool = False
    relay_url: str = ""
    relay_token: str = ""
    relay_zero_knowledge: bool = False
    e2e_mode: str = "auto"  # auto | strict | off
    live_activity_enabled: bool = False

    @property
    def is_direct_configured(self) -> bool:
        return bool(self.key_id and self.team_id and self.bundle_id and self.private_key_pem)

    @property
    def is_relay_configured(self) -> bool:
        url = self.relay_url.strip().lower()
        return url.startswith("https://") or url.startswith("http://127.0.0.1") or url.startswith("http://localhost")

    @property
    def is_configured(self) -> bool:
        return self.is_direct_configured or self.is_relay_configured

    @property
    def delivery_mode(self) -> str:
        if self.is_direct_configured:
            return "direct"
        if self.is_relay_configured:
            return "relay"
        return "unconfigured"

    @classmethod
    def from_env(cls) -> "APNsConfig":
        key_id = os.getenv("POSTER_APNS_KEY_ID", "").strip()
        team_id = os.getenv("POSTER_APNS_TEAM_ID", "").strip()
        bundle_id = os.getenv("POSTER_APNS_BUNDLE_ID", "").strip()
        raw_p8 = os.getenv("POSTER_APNS_KEY_P8", "").strip()
        if raw_p8:
            private_key_pem = raw_p8.replace("\\n", "\n")
        else:
            key_path = os.getenv("POSTER_APNS_KEY_PATH", "/data/apns_auth_key.p8").strip()
            private_key_pem = ""
            if key_path:
                fp = Path(key_path)
                if fp.is_file():
                    try:
                        private_key_pem = fp.read_text(encoding="utf-8").strip()
                    except OSError as exc:
                        logger.warning("Failed to read APNs key file %s: %s", key_path, exc)
        use_sandbox = os.getenv("POSTER_APNS_USE_SANDBOX", "").strip().lower() in {"1", "true", "yes"}
        critical_alerts = os.getenv("POSTER_APNS_CRITICAL_ALERTS", "").strip().lower() in {"1", "true", "yes"}
        raw_relay_env = os.getenv("POSTER_APNS_RELAY_URL")
        if raw_relay_env is None:
            relay_url = DEFAULT_APNS_RELAY_URL
        else:
            cleaned_relay = raw_relay_env.strip()
            if not cleaned_relay:
                relay_url = DEFAULT_APNS_RELAY_URL
            elif cleaned_relay.lower() in APNS_RELAY_DISABLE_VALUES:
                relay_url = ""
            else:
                relay_url = cleaned_relay
        relay_token = os.getenv("POSTER_APNS_RELAY_TOKEN", "").strip()
        relay_zk = os.getenv("POSTER_APNS_RELAY_ZERO_KNOWLEDGE", "").strip().lower() in {"1", "true", "yes", "on"}
        raw_e2e = os.getenv("POSTER_APNS_E2E_MODE", "auto").strip().lower()
        e2e_mode = raw_e2e if raw_e2e in {"auto", "strict", "off"} else "auto"
        live_activity_enabled = os.getenv("POSTER_APNS_LIVE_ACTIVITY_ENABLED", "0").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        return cls(
            key_id=key_id,
            team_id=team_id,
            bundle_id=bundle_id,
            private_key_pem=private_key_pem,
            default_env="sandbox" if use_sandbox else "production",
            critical_alerts_enabled=critical_alerts,
            relay_url=relay_url,
            relay_token=relay_token,
            relay_zero_knowledge=relay_zk,
            e2e_mode=e2e_mode,
            live_activity_enabled=live_activity_enabled,
        )


def normalize_apns_token(token: str) -> str:
    """Clean and validate an APNs hex device token."""
    cleaned = re.sub(r"[\s<>-]+", "", str(token or "")).lower()
    if not APNS_TOKEN_RE.fullmatch(cleaned):
        raise ValueError("无效的 APNs Device Token（须为 32~256 位十六进制字符串）")
    return cleaned


def normalize_apns_env(env: str, default: str = "production") -> str:
    val = str(env or "").strip().lower()
    if val in {"sandbox", "dev", "development", "debug"}:
        return "sandbox"
    if val in {"production", "prod", "release"}:
        return "production"
    return default if default in VALID_APNS_ENVS else "production"


def load_apns_private_key(private_pem: str) -> ec.EllipticCurvePrivateKey:
    pem_bytes = private_pem.strip().encode("ascii")
    pem_hash = hashlib.sha256(pem_bytes).hexdigest()
    with _KEY_CACHE_LOCK:
        cached = _KEY_CACHE.get(pem_hash)
        if cached is not None:
            return cached
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("APNs Auth Key (.p8) 须为 EC P-256 私钥")
    with _KEY_CACHE_LOCK:
        if len(_KEY_CACHE) >= 16:
            _KEY_CACHE.clear()
        _KEY_CACHE[pem_hash] = key
    return key


def invalidate_apns_jwt_cache() -> None:
    with _JWT_CACHE_LOCK:
        _JWT_CACHE.clear()


def build_apns_jwt(
    key_id: str,
    team_id: str,
    private_pem: str,
    *,
    now: int | None = None,
    force_refresh: bool = False,
) -> str:
    """Build and cache an Apple APNs ES256 provider JWT (refreshed every 45 min)."""
    if not key_id or not team_id or not private_pem:
        raise ValueError("APNs JWT 签发缺少 key_id / team_id / private_pem")
    ts = int(time.time()) if now is None else int(now)
    pem_fp = hashlib.sha256(private_pem.strip().encode("ascii")).hexdigest()[:16]
    cache_key = (key_id.strip(), team_id.strip(), pem_fp)

    if not force_refresh and now is None:
        with _JWT_CACHE_LOCK:
            hit = _JWT_CACHE.get(cache_key)
            if hit is not None and (ts - hit[0]) < APNS_JWT_REFRESH_SECONDS:
                return hit[1]

    header = {"alg": "ES256", "kid": key_id.strip()}
    claims = {"iss": team_id.strip(), "iat": ts}
    signing_input = (
        b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        + "."
        + b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    ).encode("ascii")

    private_key = load_apns_private_key(private_pem)
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    token = signing_input.decode("ascii") + "." + b64url_encode(raw_sig)

    if now is None:
        with _JWT_CACHE_LOCK:
            if len(_JWT_CACHE) >= 16:
                _JWT_CACHE.clear()
            _JWT_CACHE[cache_key] = (ts, token)
    return token


def serialize_apns_payload(payload: dict[str, Any], max_bytes: int = APNS_MAX_PAYLOAD_BYTES) -> bytes:
    """Serialize APNs JSON payload while guaranteeing UTF-8 byte length <= max_bytes (4096)."""

    def _encode(obj: dict[str, Any]) -> bytes:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    raw = _encode(payload)
    if len(raw) <= max_bytes:
        return raw

    trimmed: dict[str, Any] = json.loads(raw.decode("utf-8"))
    poster_ext = trimmed.get("poster") if isinstance(trimmed.get("poster"), dict) else None
    aps = trimmed.get("aps") if isinstance(trimmed.get("aps"), dict) else None
    alert = aps.get("alert") if isinstance(aps, dict) and isinstance(aps.get("alert"), dict) else None

    # Step 1: trim or drop copy field
    if poster_ext and poster_ext.get("copy"):
        poster_ext["copy"] = _truncate_utf8(str(poster_ext["copy"]), 256)
        raw = _encode(trimmed)
        if len(raw) <= max_bytes:
            return raw
        poster_ext["copy"] = ""
        raw = _encode(trimmed)
        if len(raw) <= max_bytes:
            return raw

    # Step 2: trim media_urls from the tail
    if poster_ext and isinstance(poster_ext.get("media_urls"), list):
        urls = poster_ext["media_urls"]
        while urls and len(raw) > max_bytes:
            urls.pop()
            if not urls:
                poster_ext.pop("media_urls", None)
            raw = _encode(trimmed)
        if len(raw) <= max_bytes:
            return raw

    # Step 3: trim alert body
    if alert and isinstance(alert.get("body"), str) and alert["body"]:
        over = len(raw) - max_bytes
        body_bytes = len(alert["body"].encode("utf-8"))
        keep = max(0, body_bytes - over - 6)
        alert["body"] = (_truncate_utf8(alert["body"], keep) + "…") if keep > 0 else ""
        raw = _encode(trimmed)
        if len(raw) <= max_bytes:
            return raw

    # Step 4: trim subtitle, url, icon/image, and title as last resort
    if alert and isinstance(alert.get("subtitle"), str) and alert["subtitle"]:
        alert["subtitle"] = ""
        raw = _encode(trimmed)
        if len(raw) <= max_bytes:
            return raw

    if poster_ext:
        for drop_key in ("url", "icon", "image"):
            if poster_ext.get(drop_key):
                poster_ext[drop_key] = ""
                raw = _encode(trimmed)
                if len(raw) <= max_bytes:
                    return raw

    if alert and isinstance(alert.get("title"), str) and alert["title"]:
        over = len(raw) - max_bytes
        title_bytes = len(alert["title"].encode("utf-8"))
        keep = max(12, title_bytes - over - 6)
        alert["title"] = _truncate_utf8(alert["title"], keep) + "…"
        raw = _encode(trimmed)

    return raw


def _get_apns_httpx_client(apns_env: str) -> Any:
    if _httpx is None:
        raise RuntimeError("未安装 httpx，无法发送 APNs 推送")
    if not _HAS_HTTP2:
        raise RuntimeError("未安装 h2（请安装 httpx[http2]），Apple APNs 强制要求 HTTP/2")
    env_key = normalize_apns_env(apns_env)
    with _CLIENT_LOCK:
        client = _CLIENTS.get(env_key)
        if client is None:
            client = _httpx.Client(
                http2=True,
                follow_redirects=False,
                limits=_httpx.Limits(
                    max_connections=16,
                    max_keepalive_connections=8,
                    keepalive_expiry=120.0,
                ),
            )
            _CLIENTS[env_key] = client
        return client


def close_apns_clients() -> None:
    with _CLIENT_LOCK:
        clients = list(_CLIENTS.values())
        _CLIENTS.clear()
    for client in clients:
        try:
            client.close()
        except Exception as exc:
            logger.debug("Failed to close APNs httpx client: %s", exc)


def _reset_cached_httpx_client(cache_key: str) -> None:
    """Close and evict a cached httpx client so the next retry opens a fresh TCP/HTTP2 connection."""
    with _CLIENT_LOCK:
        old = _CLIENTS.pop(cache_key, None)
    if old is not None:
        try:
            old.close()
        except Exception as exc:
            logger.debug("Failed to close reset httpx client (%s): %s", cache_key, exc)


def _sanitize_collapse_id(collapse_id: str) -> str:
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", "", str(collapse_id or "")).strip()
    if not cleaned:
        return ""
    return _truncate_utf8(cleaned, 64)


def _parse_apns_reason(text: str) -> str:
    if not text:
        return ""
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return str(data.get("reason") or "").strip()
    except Exception as exc:
        logger.debug("Failed to parse APNs reason JSON: %s", exc)
    return ""


def _get_relay_httpx_client() -> Any:
    if _httpx is None:
        raise RuntimeError("未安装 httpx，无法访问 APNs Relay")
    with _CLIENT_LOCK:
        client = _CLIENTS.get("relay")
        if client is None:
            client = _httpx.Client(
                http2=_HAS_HTTP2,
                follow_redirects=False,
                limits=_httpx.Limits(
                    max_connections=16,
                    max_keepalive_connections=8,
                    keepalive_expiry=120.0,
                ),
            )
            _CLIENTS["relay"] = client
        return client


_ALERT_ZK_APS_KEYS = ("badge", "sound", "interruption-level", "relevance-score")
_ALERT_ZK_POSTER_KEYS = ("v", "id", "kind", "level", "privacy", "delete", "sync_badge", "hydrate_token")
_BACKGROUND_ZK_POSTER_KEYS = ("v", "id", "kind", "delete", "sync_badge")


def redact_apns_payload_for_relay(payload: dict[str, Any], *, push_type: str = "alert") -> dict[str, Any]:
    """Strictly whitelist non-plaintext APNs fields across all push types in zero-knowledge relay mode."""
    if not isinstance(payload, dict):
        return payload
    if push_type == "liveactivity":
        from .schema import redact_live_activity_payload_for_relay
        return redact_live_activity_payload_for_relay(payload)

    aps = payload.get("aps") if isinstance(payload.get("aps"), dict) else {}
    poster_ext = payload.get("poster") if isinstance(payload.get("poster"), dict) else None

    if push_type == "background":
        bg_aps: dict[str, Any] = {"content-available": 1}
        if isinstance(aps.get("badge"), int) and not isinstance(aps.get("badge"), bool):
            bg_aps["badge"] = aps["badge"]
        out_bg: dict[str, Any] = {"aps": bg_aps}
        if poster_ext is not None:
            clean_poster = {k: poster_ext[k] for k in _BACKGROUND_ZK_POSTER_KEYS if k in poster_ext}
            if clean_poster:
                out_bg["poster"] = clean_poster
        return out_bg

    if push_type != "alert":
        # Default-deny for any unknown/future push types
        return {"aps": {}}

    # Already HPKE end-to-end encrypted payloads carry no plaintext and must stay intact
    if poster_ext is not None and int(poster_ext.get("e2e") or 0) == 1:
        next_aps_e2e: dict[str, Any] = {
            "alert": {"title": "Poster", "body": "收到一条新消息"},
            "mutable-content": 1,
        }
        for key in _ALERT_ZK_APS_KEYS:
            if key in aps:
                next_aps_e2e[key] = aps[key]
        return {
            "aps": next_aps_e2e,
            "poster": {
                k: poster_ext[k]
                for k in ("v", "e2e", "alg", "kid", "enc", "ct")
                if k in poster_ext
            },
        }

    next_aps: dict[str, Any] = {
        "alert": {"title": "Poster", "body": "收到一条新消息"},
        "mutable-content": 1,
    }
    for key in _ALERT_ZK_APS_KEYS:
        if key in aps:
            next_aps[key] = aps[key]
    out: dict[str, Any] = {"aps": next_aps}
    if poster_ext is not None:
        clean_alert_poster = {k: poster_ext[k] for k in _ALERT_ZK_POSTER_KEYS if k in poster_ext}
        if clean_alert_poster:
            out["poster"] = clean_alert_poster
    return out


def _send_apns_via_relay(
    clean_token: str,
    payload: dict[str, Any],
    *,
    config: APNsConfig,
    apns_env: str,
    push_type: str,
    priority: int,
    collapse_id: str,
    expiration: int | None,
    timeout: float,
    client: Any,
) -> dict[str, Any]:
    eff_payload = (
        redact_apns_payload_for_relay(payload, push_type=push_type)
        if config.relay_zero_knowledge
        else payload
    )
    # Guarantee serialized APNs payload conforms to Apple's 4096-byte limit before forwarding
    trimmed_payload = json.loads(serialize_apns_payload(eff_payload, max_bytes=APNS_MAX_PAYLOAD_BYTES).decode("utf-8"))

    relay_body: dict[str, Any] = {
        "device_token": clean_token,
        "apns_env": apns_env,
        "push_type": push_type,
        "priority": priority,
        "payload": trimmed_payload,
    }
    if collapse_id:
        relay_body["collapse_id"] = collapse_id
    if expiration is not None:
        relay_body["expiration"] = max(0, int(expiration))

    headers: dict[str, str] = {"content-type": "application/json"}
    if config.relay_token:
        headers["authorization"] = f"Bearer {config.relay_token}"

    wire = json.dumps(relay_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    token_hint = clean_token[:8]
    last_exc: Exception | None = None
    resp = None
    for attempt in range(2):
        try:
            http_client = client if client is not None else _get_relay_httpx_client()
        except RuntimeError as exc:
            logger.warning("APNs Relay client unavailable (token=%s...): %s", token_hint, exc)
            return {
                "ok": False,
                "status": 0,
                "gone": False,
                "reason": "RelayClientUnavailable",
                "apns_id": "",
                "error": str(exc),
            }
        try:
            resp = http_client.post(config.relay_url.strip(), content=wire, headers=headers, timeout=timeout)
            last_exc = None
            if int(resp.status_code) >= 500 and attempt == 0:
                logger.warning(
                    "APNs Relay HTTP %s (token=%s..., attempt=1), resetting client and retrying",
                    resp.status_code,
                    token_hint,
                )
                if client is None:
                    _reset_cached_httpx_client("relay")
                continue
            break
        except Exception as exc:
            last_exc = exc
            if attempt == 0:
                logger.warning(
                    "APNs Relay transport error (token=%s..., attempt=1): %s: %s; resetting client and retrying",
                    token_hint,
                    type(exc).__name__,
                    exc,
                )
                if client is None:
                    _reset_cached_httpx_client("relay")
                continue
    if last_exc is not None or resp is None:
        exc = last_exc or RuntimeError("empty relay response")
        logger.warning(
            "APNs Relay delivery failed after retry (token=%s...): %s: %s",
            token_hint,
            type(exc).__name__,
            exc,
        )
        return {
            "ok": False,
            "status": 0,
            "gone": False,
            "reason": type(exc).__name__,
            "apns_id": "",
            "error": f"APNs Relay 请求异常: {type(exc).__name__}: {exc}",
        }

    status = int(resp.status_code)
    resp_text = (resp.text or "")[:400].strip()
    data: dict[str, Any] = {}
    if resp_text:
        try:
            parsed = json.loads(resp_text)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            pass

    if status == 200 and data.get("ok", True):
        return {
            "ok": True,
            "status": int(data.get("status") or 200),
            "gone": False,
            "reason": "",
            "apns_id": str(data.get("apns_id") or "").strip(),
            "error": "",
        }

    eff_status = int(data.get("status") or status)
    reason = str(data.get("reason") or _parse_apns_reason(resp_text) or "").strip()
    gone = bool(data.get("gone")) or (eff_status == 410) or (eff_status == 400 and reason in APNS_GONE_REASONS)
    err_detail = str(data.get("error") or reason or resp_text or "APNs Relay error")
    return {
        "ok": False,
        "status": eff_status,
        "gone": gone,
        "reason": reason,
        "apns_id": str(data.get("apns_id") or "").strip(),
        "error": err_detail,
    }


def send_apns_push(
    device_token: str,
    payload: dict[str, Any],
    *,
    config: APNsConfig,
    apns_env: str = "",
    bundle_id: str = "",
    push_type: str = "alert",
    priority: int | None = None,
    collapse_id: str = "",
    expiration: int | None = None,
    timeout: float = 10.0,
    client: Any = None,
) -> dict[str, Any]:
    """Send a push notification via Apple APNs HTTP/2 API (or configured APNs Relay)."""
    if not config.is_configured:
        return {
            "ok": False,
            "status": 0,
            "gone": False,
            "reason": "APNsNotConfigured",
            "apns_id": "",
            "error": "服务端未配置 APNs 凭据（POSTER_APNS_KEY_ID / TEAM_ID / BUNDLE_ID / KEY_PATH 或 POSTER_APNS_RELAY_URL）",
        }
    try:
        clean_token = normalize_apns_token(device_token)
    except ValueError as exc:
        return {
            "ok": False,
            "status": 400,
            "gone": True,
            "reason": "BadDeviceToken",
            "apns_id": "",
            "error": str(exc),
        }

    env = normalize_apns_env(apns_env, default=config.default_env)
    ptype = push_type if push_type in {"alert", "background", "liveactivity"} else "alert"
    if ptype == "background":
        eff_priority = 5
    else:
        eff_priority = 5 if priority == 5 else 10
    cid = _sanitize_collapse_id(collapse_id)

    # 直连凭据优先；仅在未配置本地 .p8 凭据时走 Relay 转发。
    if not config.is_direct_configured and config.is_relay_configured:
        return _send_apns_via_relay(
            clean_token,
            payload,
            config=config,
            apns_env=env,
            push_type=ptype,
            priority=eff_priority,
            collapse_id=cid,
            expiration=expiration,
            timeout=timeout,
            client=client,
        )

    host = APNS_SANDBOX_HOST if env == "sandbox" else APNS_PRODUCTION_HOST
    url = f"{host}/3/device/{clean_token}"

    base_topic = (bundle_id or config.bundle_id).strip()
    topic = f"{base_topic}.push-type.liveactivity" if ptype == "liveactivity" else base_topic

    body = serialize_apns_payload(payload, max_bytes=APNS_MAX_PAYLOAD_BYTES)
    token_hint = clean_token[:8]
    force_refresh_jwt = False

    for attempt in range(2):
        try:
            http_client = client if client is not None else _get_apns_httpx_client(env)
        except RuntimeError as exc:
            logger.warning("APNs HTTP/2 client unavailable (env=%s, token=%s...): %s", env, token_hint, exc)
            return {
                "ok": False,
                "status": 0,
                "gone": False,
                "reason": "HTTP2Unavailable",
                "apns_id": "",
                "error": str(exc),
            }

        try:
            jwt_token = build_apns_jwt(
                config.key_id,
                config.team_id,
                config.private_key_pem,
                force_refresh=force_refresh_jwt,
            )
        except Exception as exc:
            logger.warning("APNs JWT build failed (env=%s, token=%s...): %s", env, token_hint, exc)
            return {
                "ok": False,
                "status": 0,
                "gone": False,
                "reason": "JWTBuildFailed",
                "apns_id": "",
                "error": f"APNs JWT 签发失败: {exc}",
            }

        headers: dict[str, str] = {
            "authorization": f"bearer {jwt_token}",
            "apns-topic": topic,
            "apns-push-type": ptype,
            "apns-priority": str(eff_priority),
            "content-type": "application/json",
        }
        if cid:
            headers["apns-collapse-id"] = cid
        if expiration is not None:
            headers["apns-expiration"] = str(max(0, int(expiration)))

        try:
            resp = http_client.post(url, content=body, headers=headers, timeout=timeout)
        except Exception as exc:
            if attempt == 0:
                logger.warning(
                    "APNs HTTP/2 transport error (env=%s, type=%s, token=%s..., attempt=1): %s: %s; resetting client and retrying",
                    env,
                    ptype,
                    token_hint,
                    type(exc).__name__,
                    exc,
                )
                if client is None:
                    _reset_cached_httpx_client(env)
                continue
            logger.warning(
                "APNs HTTP/2 delivery failed after retry (env=%s, type=%s, token=%s...): %s: %s",
                env,
                ptype,
                token_hint,
                type(exc).__name__,
                exc,
            )
            return {
                "ok": False,
                "status": 0,
                "gone": False,
                "reason": type(exc).__name__,
                "apns_id": "",
                "error": f"APNs 请求异常: {type(exc).__name__}: {exc}",
            }

        status = int(resp.status_code)
        apns_id = str(resp.headers.get("apns-id", "") or "").strip()
        if status == 200:
            return {
                "ok": True,
                "status": 200,
                "gone": False,
                "reason": "",
                "apns_id": apns_id,
                "error": "",
            }

        resp_text = (resp.text or "")[:300].strip()
        reason = _parse_apns_reason(resp_text)
        if status == 403 and reason == "ExpiredProviderToken" and attempt == 0:
            invalidate_apns_jwt_cache()
            force_refresh_jwt = True
            continue
        if status >= 500 and attempt == 0:
            logger.warning(
                "APNs transient HTTP %s (env=%s, type=%s, token=%s..., reason=%s); resetting client and retrying",
                status,
                env,
                ptype,
                token_hint,
                reason or "server_error",
            )
            if client is None:
                _reset_cached_httpx_client(env)
            continue

        gone = (status == 410) or (status == 400 and reason in APNS_GONE_REASONS)
        err_detail = reason or resp_text or getattr(resp, "reason_phrase", "") or "APNs error"
        logger.warning(
            "APNs rejected push (env=%s, type=%s, token=%s..., status=%s, gone=%s, reason=%s): %s",
            env,
            ptype,
            token_hint,
            status,
            gone,
            reason,
            err_detail,
        )
        return {
            "ok": False,
            "status": status,
            "gone": gone,
            "reason": reason,
            "apns_id": apns_id,
            "error": f"APNs HTTP {status}: {err_detail}",
        }

    return {
        "ok": False,
        "status": 403,
        "gone": False,
        "reason": "ExpiredProviderToken",
        "apns_id": "",
        "error": "APNs HTTP 403: ExpiredProviderToken",
    }

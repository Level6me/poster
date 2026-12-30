"""Shared HTTP utilities: sliding-window rate limiter, session signing, log redaction & proxy helpers."""
from __future__ import annotations

from collections import deque
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlsplit

_FALLBACK_SESSION_SECRET = secrets.token_bytes(32)
DEFAULT_TRUSTED_PROXIES_FOR_DOMAIN = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8"


def _normalize_rate_limit_key(key: str) -> str:
    """对非回环 IPv6 地址按 /64 网段归一，防止单子网无限换地址绕过限流。"""
    raw = str(key or "").strip()
    if ":" not in raw:
        return raw
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        if not addr.is_loopback:
            return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return raw


class _RateLimiter:
    """Thread-safe sliding-window rate limiter with bounded key memory."""

    def __init__(self, max_attempts: int, window_seconds: float, max_keys: int = 2048):
        self._max = max_attempts
        self._window = window_seconds
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def is_limited(self, key: str) -> bool:
        key = _normalize_rate_limit_key(key)
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.get(key)
            if not dq:
                return False
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._hits.pop(key, None)
                return False
            return len(dq) >= self._max

    def record(self, key: str) -> None:
        key = _normalize_rate_limit_key(key)
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if len(self._hits) >= self._max_keys and key not in self._hits:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    self._hits.pop(k, None)
                if len(self._hits) >= self._max_keys:
                    evict_n = max(1, self._max_keys // 10)
                    oldest = sorted(
                        self._hits.items(),
                        key=lambda kv: (len(kv[1]) >= self._max, kv[1][-1] if kv[1] else 0.0),
                    )[:evict_n]
                    for k, _ in oldest:
                        self._hits.pop(k, None)
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)

    def clear(self, key: str) -> None:
        key = _normalize_rate_limit_key(key)
        with self._lock:
            self._hits.pop(key, None)

    def retry_after(self, key: str) -> int:
        """Return seconds until the oldest hit in the window expires (minimum 1s)."""
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.get(key)
            if not dq:
                return 1
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                return 1
            wait = (dq[0] + self._window) - now
            return max(1, int(wait) + (1 if wait > int(wait) else 0))


def _sign_session(exp: int, secret: bytes, epoch: int = 1, jti: str = "") -> str:
    """签发会话：新格式 exp.epoch.jti.sig；jti 为空时退化为旧 2 段格式。"""
    if not jti:
        msg = f"poster:{exp}".encode("ascii")
        return f"{exp}.{hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]}"
    msg = f"poster:{exp}:{epoch}:{jti}".encode("ascii")
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]
    return f"{exp}.{epoch}.{jti}.{sig}"


def _session_claims(cookie_val: str) -> dict[str, Any] | None:
    """解析会话令牌（不校验签名），供 logout 撤销 jti 使用。"""
    if not cookie_val:
        return None
    parts = cookie_val.split(".")
    if len(parts) == 2:
        exp_s = parts[0]
        return {"exp": int(exp_s)} if exp_s.isdigit() else None
    if len(parts) == 4:
        exp_s, epoch_s, jti, _sig = parts
        if exp_s.isdigit() and epoch_s.isdigit() and jti:
            return {"exp": int(exp_s), "epoch": int(epoch_s), "jti": jti}
    return None


def _verify_session(
    cookie_val: str,
    secret: bytes,
    *,
    epoch: int = 1,
    revoked: Any = None,
) -> bool:
    """校验签名、过期时间、epoch 与 jti 撤销状态；兼容旧 2 段格式。"""
    if not cookie_val:
        return False
    parts = cookie_val.split(".")
    if len(parts) == 2:
        if int(epoch) != 1:
            return False
        if os.getenv("POSTER_ALLOW_LEGACY_SESSION_TOKENS", "").strip().lower() not in (
            "1", "true", "yes", "on",
        ):
            return False
        exp_s, sig = parts
        if not exp_s.isdigit():
            return False
        exp = int(exp_s)
        if exp < int(time.time()):
            return False
        expected = _sign_session(exp, secret).split(".", 1)[1]
        return hmac.compare_digest(sig, expected)
    if len(parts) == 4:
        exp_s, epoch_s, jti, sig = parts
        if not (exp_s.isdigit() and epoch_s.isdigit()) or not jti:
            return False
        exp, epoch_val = int(exp_s), int(epoch_s)
        if exp < int(time.time()) or epoch_val != int(epoch):
            return False
        if revoked is not None and revoked(jti):
            return False
        expected = _sign_session(exp, secret, epoch_val, jti).rsplit(".", 1)[1]
        return hmac.compare_digest(sig, expected)
    return False


def _sanitize_log_text(text: str) -> str:
    """统一日志脱敏：短链路径密钥、查询串、pst_ 密钥都不得进日志。"""
    if not text:
        return ""
    text = re.sub(r"(/p/)[^/?\s]+", r"\1[已隐藏]", text, flags=re.IGNORECASE)
    text = re.sub(r"(\S+)\?[^\s\"]*", r"\1?[已隐藏]", text)
    text = re.sub(r"\bpst_[A-Za-z0-9_-]{6,}", "pst_[已隐藏]", text)
    return text


def normalize_poster_domain(raw: str) -> str:
    """Normalize POSTER_DOMAIN input (e.g. 'https://poster.example.com:443/') into a bare lowercase hostname."""
    val = str(raw or "").strip()
    if not val:
        return ""
    candidate = val if "://" in val else f"https://{val}"
    try:
        host = (urlsplit(candidate).hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""
    return host


def _resolve_trusted_proxies_env(domain: str) -> str:
    raw = os.getenv("POSTER_TRUSTED_PROXIES")
    if raw is not None:
        cleaned = raw.strip()
        if cleaned.lower() in ("none", "off", "false", "0"):
            return ""
        if cleaned:
            return cleaned
    return DEFAULT_TRUSTED_PROXIES_FOR_DOMAIN if domain else ""


def _resolve_auth_mode_env(domain: str, admin_pwd: str) -> str:
    explicit = os.getenv("POSTER_AUTH_MODE", "").strip().lower()
    if explicit:
        return explicit
    if domain and not admin_pwd.strip():
        return "passkey_only"
    return ""

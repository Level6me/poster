"""Core domain service: Bark-compatible push parsing, Live Cards, SSE hub & async delivery."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, wait
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import socket
import threading
import time
from typing import Any
import urllib.parse

from .apns import (
    APNsConfig,
    close_apns_clients,
    normalize_apns_env,
    normalize_apns_token,
    send_apns_push,
)
from .db import PosterDB
from .outbound import request_pinned
from .schema import (
    HHMM_RE as _HHMM_RE,
    LEVEL_TO_URGENCY,
    LIMITS,
    NUM_RE as _NUM_RE,
    PUSH_SCHEMA_V1,
    SAFE_SLUG_RE as _SAFE_SLUG_RE,
    VALID_LEVELS,
    VALID_TONES,
    allow_private_outbound as _allow_private_outbound,
    append_timeline_entries as _append_timeline_entries,
    build_apns_payload,
    build_bark_fallback_payload,
    build_web_push_payload,
    derive_summary as _derive_summary,
    is_forbidden_ip as _is_forbidden_ip,
    normalize_actions as _normalize_actions,
    normalize_bilingual_block as _normalize_bilingual_block,
    normalize_blocks as _normalize_blocks,
    normalize_gallery_images as _normalize_gallery_images,
    normalize_html_block as _normalize_html_block,
    normalize_level as _normalize_level,
    normalize_meta as _normalize_meta,
    normalize_metrics_items as _normalize_metrics_items,
    normalize_progress_block as _normalize_progress_block,
    normalize_push_payload,
    normalize_slug as _normalize_slug,
    normalize_tags as _normalize_tags,
    normalize_thread as _normalize_thread,
    normalize_timeline_items as _normalize_timeline_items,
    normalize_tone as _normalize_tone,
    resolve_body_field as _resolve_body_field,
    safe_http_url as _safe_http_url,
    safe_media_url as _safe_media_url,
    sanitize_multiline as _sanitize_multiline,
    sanitize_single_line as _sanitize_single_line,
    strip_markdown as _strip_markdown,
    to_bool as _to_bool,
    to_int as _to_int,
    to_scalar_str as _to_scalar_str,
    to_str_list as _to_str_list,
)
from .webpush import is_valid_vapid_subject, send_web_push

logger = logging.getLogger(__name__)

_MAX_BODY_CHARS = LIMITS["body"]
_KEY_LAST_USED_FLUSH_INTERVAL = 60.0
_DNS_CACHE_TTL = 300.0
_DNS_CACHE_LOCK = threading.Lock()
_DNS_SAFE_HOST_CACHE: dict[tuple[str, int], float] = {}
_MEDIA_REF_RE = re.compile(r"/media/([a-f0-9]{16,64}\.(?:png|jpe?g|webp|gif))")


def _slim_blocks_for_list(blocks: list[dict[str, Any]] | None) -> tuple[list[dict[str, Any]], bool]:
    """Project only lightweight preview blocks (up to 3 metrics + 1 progress) for lite=1 list responses."""
    if not blocks:
        return [], False
    slim: list[dict[str, Any]] = []
    truncated = False
    has_metrics = False
    has_progress = False
    for blk in blocks:
        btype = blk.get("type")
        if btype == "metrics" and not has_metrics and isinstance(blk.get("items"), list):
            items = blk["items"]
            if len(items) > 3:
                truncated = True
            slim.append({"type": "metrics", "items": items[:3]})
            has_metrics = True
        elif btype == "progress" and not has_progress:
            slim.append(blk)
            has_progress = True
        else:
            truncated = True
    return slim, truncated


def _validate_outbound_url(url: Any) -> str:
    """Strict outbound SSRF check (syntax + cached DNS resolution against private/loopback ranges)."""
    safe = _safe_http_url(url)
    if not safe:
        raise ValueError("仅允许公网 http/https 回调地址")
    if _allow_private_outbound():
        return safe
    parsed = urllib.parse.urlsplit(safe)
    host = (parsed.hostname or "").strip().lower()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    cache_key = (host, port)
    now_mono = time.monotonic()
    with _DNS_CACHE_LOCK:
        exp = _DNS_SAFE_HOST_CACHE.get(cache_key)
        if exp is not None and now_mono < exp:
            return safe
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("回调目标域名无法解析") from exc
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            if _is_forbidden_ip(ipaddress.ip_address(ip_str)):
                raise ValueError("禁止请求内网或保留地址")
        except ValueError as exc:
            if "禁止请求" in str(exc):
                raise
    with _DNS_CACHE_LOCK:
        if len(_DNS_SAFE_HOST_CACHE) >= 512:
            _DNS_SAFE_HOST_CACHE.clear()
        _DNS_SAFE_HOST_CACHE[cache_key] = now_mono + _DNS_CACHE_TTL
    return safe


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _in_quiet_window(start_hhmm: str, end_hhmm: str, now_ts: float | None = None) -> bool:
    if not (_HHMM_RE.match(start_hhmm or "") and _HHMM_RE.match(end_hhmm or "")):
        return False
    if start_hhmm == end_hhmm:
        return False
    now_hm = time.strftime("%H:%M", time.localtime(now_ts or time.time()))
    if start_hhmm < end_hhmm:
        return start_hhmm <= now_hm < end_hhmm
    return now_hm >= start_hhmm or now_hm < end_hhmm


def _extract_numeric(val: Any) -> float | None:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    m = _NUM_RE.search(str(val or ""))
    if not m:
        return None
    try:
        return float(m.group(0))
    except ValueError:
        return None


class SSEHub:
    def __init__(self, max_subscribers: int = 64):
        self._lock = threading.Lock()
        self._subs: list[queue.Queue[tuple[str, dict[str, Any]]]] = []
        self._max = max_subscribers

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=64)
        with self._lock:
            while len(self._subs) >= self._max:
                old = self._subs.pop(0)
                try:
                    old.put_nowait(("close", {}))
                except queue.Full:
                    pass
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def publish(self, event: str, data: dict[str, Any]) -> None:
        with self._lock:
            targets = list(self._subs)
        for q in targets:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((event, data))
                except Exception as exc:
                    logger.debug("SSE queue drop failed: %s", exc)

    def close_all(self) -> None:
        with self._lock:
            targets = list(self._subs)
        for q in targets:
            try:
                q.put_nowait(("close", {}))
            except queue.Full:
                pass

    def active_count(self) -> int:
        with self._lock:
            return len(self._subs)


class PosterService:
    def __init__(
        self,
        db: PosterDB,
        *,
        start_background: bool = True,
        web_push_sender=None,
        apns_sender=None,
        apns_config: APNsConfig | None = None,
    ):
        self.db = db
        self.hub = SSEHub()
        self.started_at = time.time()
        self._send_web_push = web_push_sender or send_web_push
        self._send_apns_push = apns_sender or send_apns_push
        self._apns_config = apns_config if apns_config is not None else APNsConfig.from_env()
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="poster-push")
        self._http_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="poster-http")
        self._settings_lock = threading.Lock()
        self._settings_cache: dict[str, str] = {}
        self._keys_lock = threading.Lock()
        self._keys_cache: dict[str, dict[str, Any]] | None = None
        self._key_last_flushed: dict[int, float] = {}
        self._stop = threading.Event()
        self._bg_cond = threading.Condition()
        self._bg_gen = 0
        self._last_media_gc = 0.0
        self._read_grace: dict[int, float] = {}
        self._bg_thread: threading.Thread | None = None

        self._recover_stuck_scheduled_pushes()

        if start_background:
            self._bg_thread = threading.Thread(target=self._background_loop, name="poster-bg", daemon=True)
            self._bg_thread.start()

    def _recover_stuck_scheduled_pushes(self) -> None:
        try:
            with self.db.tx(write=True) as conn:
                cur = conn.execute(
                    "UPDATE scheduled_pushes SET status='pending' WHERE status='processing'"
                )
                if cur.rowcount:
                    logger.info("Recovered %d interrupted scheduled push(es)", cur.rowcount)
        except Exception:
            logger.exception("Failed to recover stuck scheduled pushes")

    def _wake_bg(self) -> None:
        with self._bg_cond:
            self._bg_gen += 1
            self._bg_cond.notify_all()

    def get_setting(self, key: str, default: str = "") -> str:
        with self._settings_lock:
            if key in self._settings_cache:
                return self._settings_cache[key] or default
        val = self.db.get_setting(key, "")
        with self._settings_lock:
            self._settings_cache[key] = val
        return val or default

    def set_setting(self, key: str, value: str) -> None:
        if key == "vapid_subject" and value and not is_valid_vapid_subject(value):
            raise ValueError("VAPID Subject 须为 mailto:邮箱 或 https:// 网址")
        if key == "critical_bark_url" and value:
            if not _safe_http_url(value):
                raise ValueError("Bark 兜底地址须为有效的公网 http/https URL")
        self.db.set_setting(key, value)
        with self._settings_lock:
            self._settings_cache[key] = value

    def apns_status(self) -> dict[str, Any]:
        return {
            "configured": self._apns_config.is_configured,
            "default_env": self._apns_config.default_env,
            "critical_alerts": self._apns_config.critical_alerts_enabled,
        }

    def shutdown(self) -> None:
        self._stop.set()
        self._wake_bg()
        self.hub.close_all()
        if self._bg_thread and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=2.0)
        self._pool.shutdown(wait=True, cancel_futures=True)
        self._http_pool.shutdown(wait=True, cancel_futures=True)
        close_apns_clients()
        self.db.close()

    # ---------- Auth & Push Keys ----------
    def _invalidate_keys_cache(self) -> None:
        with self._keys_lock:
            self._keys_cache = None

    def _load_keys_cache(self) -> dict[str, dict[str, Any]]:
        with self._keys_lock:
            if self._keys_cache is not None:
                return self._keys_cache
        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM push_keys ORDER BY id ASC").fetchall()
            mapping = {str(r["token"]): dict(r) for r in rows}
        with self._keys_lock:
            self._keys_cache = mapping
            return mapping

    def verify_push_key(self, token: str) -> dict[str, Any] | None:
        cleaned = (token or "").strip()
        if not cleaned:
            return None
        cache = self._load_keys_cache()
        rec = cache.get(cleaned)
        if not rec:
            return None
        now = time.time()
        key_id = int(rec["id"])
        should_flush = False
        with self._keys_lock:
            last_flushed = self._key_last_flushed.get(key_id, 0.0)
            if now - last_flushed >= _KEY_LAST_USED_FLUSH_INTERVAL:
                self._key_last_flushed[key_id] = now
                should_flush = True
        if should_flush:
            try:
                with self.db.tx(write=True) as conn:
                    conn.execute("UPDATE push_keys SET last_used_at=? WHERE id=?", (now, key_id))
            except Exception as exc:
                logger.debug("Failed to flush push_key last_used_at: %s", exc)
        return dict(rec)

    def list_push_keys(self) -> list[dict[str, Any]]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM push_keys ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def create_push_key(self, name: str, channel_scope: str = "") -> dict[str, Any]:
        token = "pst_" + secrets.token_urlsafe(18)
        now = time.time()
        clean_scope = _SAFE_SLUG_RE.sub("-", channel_scope.strip()).strip("-").lower()[:48] if channel_scope.strip() else ""
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "INSERT INTO push_keys(name, token, channel_scope, created_at) VALUES (?,?,?,?)",
                ((name or "新密钥").strip()[:60] or "新密钥", token, clean_scope, now),
            )
            row = dict(conn.execute("SELECT * FROM push_keys WHERE id=?", (cur.lastrowid,)).fetchone())
        self._invalidate_keys_cache()
        return row

    def delete_push_key(self, key_id: int) -> bool:
        with self.db.tx(write=True) as conn:
            if conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0] <= 1:
                raise ValueError("至少需要保留一个推送密钥")
            cur = conn.execute("DELETE FROM push_keys WHERE id=?", (key_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self._invalidate_keys_cache()
        return deleted

    # ---------- Channels ----------
    def ensure_channel(self, conn, channel_id: str, display_name: str = "") -> dict[str, Any]:
        row = conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone()
        if row:
            return dict(row)
        now = time.time()
        name = (display_name or channel_id).strip()[:48]
        conn.execute(
            "INSERT OR IGNORE INTO channels(id, name, icon, color, sort_order, created_at) VALUES (?,?,?,?,?,?)",
            (channel_id, name, "📌", "accent", 50, now),
        )
        return dict(conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone())

    def list_channels(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                """
                SELECT
                    c.*,
                    COALESCE(SUM(CASE WHEN m.is_read=0 AND m.kind='message' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS unread,
                    COALESCE(SUM(CASE WHEN m.id IS NOT NULL AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS total,
                    COALESCE(SUM(CASE WHEN m.kind='live_card' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS live_cards
                FROM channels c
                LEFT JOIN messages m ON m.channel_id = c.id
                GROUP BY c.id
                ORDER BY c.sort_order ASC, c.created_at ASC
                """,
                (now, now, now),
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_channel(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_id = str(payload.get("id") or payload.get("name") or "").strip()
        cid = _SAFE_SLUG_RE.sub("-", raw_id).strip("-").lower()[:48]
        if not cid:
            cid = "ch-" + secrets.token_hex(3)
        name = str(payload.get("name") or cid).strip()[:48]
        icon = str(payload.get("icon") or "📌").strip()[:8]
        color = str(payload.get("color") or "accent").strip()
        if color not in VALID_TONES:
            color = "accent"
        q_start = str(payload.get("quiet_start") or "").strip()
        q_end = str(payload.get("quiet_end") or "").strip()
        if q_start and not _HHMM_RE.match(q_start):
            raise ValueError("免打扰开始时间格式须为 HH:MM")
        if q_end and not _HHMM_RE.match(q_end):
            raise ValueError("免打扰结束时间格式须为 HH:MM")
        retention = max(0, min(3650, _to_int(payload.get("retention_days"), 0)))
        sort_order = max(-1000, min(1000, _to_int(payload.get("sort_order"), 50)))
        if "show_in_inbox" in payload:
            raw_show = payload.get("show_in_inbox")
            if isinstance(raw_show, bool):
                show_in_inbox = 1 if raw_show else 0
            elif isinstance(raw_show, (int, float)):
                show_in_inbox = 1 if int(raw_show) != 0 else 0
            else:
                show_in_inbox = 0 if str(raw_show).strip().lower() in {"0", "false", "no", "off", ""} else 1
        else:
            show_in_inbox = 1
        now = time.time()
        with self.db.tx(write=True) as conn:
            if "show_in_inbox" not in payload:
                existing_ch = conn.execute("SELECT show_in_inbox FROM channels WHERE id=?", (cid,)).fetchone()
                if existing_ch is not None:
                    show_in_inbox = int(existing_ch["show_in_inbox"])
            conn.execute(
                "INSERT INTO channels(id, name, icon, color, quiet_start, quiet_end, retention_days, show_in_inbox, sort_order, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, icon=excluded.icon, color=excluded.color, "
                "quiet_start=excluded.quiet_start, quiet_end=excluded.quiet_end, retention_days=excluded.retention_days, "
                "show_in_inbox=excluded.show_in_inbox, sort_order=excluded.sort_order",
                (cid, name, icon, color, q_start, q_end, retention, show_in_inbox, sort_order, now),
            )
            row = dict(conn.execute("SELECT * FROM channels WHERE id=?", (cid,)).fetchone())
            unread = self.unread_count(conn)
        if retention > 0:
            self._wake_bg()
        self.hub.publish("channel_update", {"channel": row, "unread": unread, "channels": self.list_channels()})
        return row

    def delete_channel(self, channel_id: str) -> bool:
        if channel_id == "default":
            raise ValueError("不能删除默认综合频道")
        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE messages SET channel_id='default' WHERE channel_id=?", (channel_id,))
            cur = conn.execute("DELETE FROM channels WHERE id=?", (channel_id,))
            deleted = cur.rowcount > 0
            unread = self.unread_count(conn) if deleted else -1
        if deleted:
            self.hub.publish(
                "channel_update",
                {"deleted": channel_id, "fallback": "default", "unread": unread, "channels": self.list_channels()},
            )
        return deleted

    # ---------- Devices (Web Push & APNs Subscriptions) ----------
    def register_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        ch_type = str(payload.get("channel_type") or "").strip().lower()
        if ch_type == "apns" or (not ch_type and payload.get("apns_token")):
            return self._register_apns_device(payload)

        sub = payload.get("subscription") if isinstance(payload.get("subscription"), dict) else payload
        endpoint = _safe_http_url(sub.get("endpoint"))
        keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
        p256dh = str(keys.get("p256dh") or payload.get("p256dh") or "").strip()
        auth = str(keys.get("auth") or payload.get("auth") or "").strip()
        if not endpoint or not p256dh or not auth:
            raise ValueError("无效的 Web Push 订阅参数")
        name = str(payload.get("name") or "当前设备").strip()[:60] or "当前设备"
        platform = str(payload.get("platform") or "").strip()[:48]
        has_subs = "subscribed_channels" in payload
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute("SELECT id, subscribed_channels FROM devices WHERE endpoint=?", (endpoint,)).fetchone()
            if existing:
                dev_id = existing["id"]
                eff_subs = channels_str if has_subs else existing["subscribed_channels"]
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, p256dh=?, auth=?, channel_type='webpush', "
                    "subscribed_channels=?, active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (name, platform, p256dh, auth, eff_subs, now, dev_id),
                )
            else:
                dev_id = "dev_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, name, platform, endpoint, p256dh, auth, channel_type, apns_token, apns_env, "
                    "bundle_id, app_version, subscribed_channels, muted, active, created_at, last_seen_at) "
                    "VALUES (?,?,?,?,?,?,'webpush','','','','',?,0,1,?,?)",
                    (dev_id, name, platform, endpoint, p256dh, auth, channels_str, now, now),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _register_apns_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        apns_token = normalize_apns_token(str(payload.get("apns_token") or ""))
        apns_env = normalize_apns_env(str(payload.get("apns_env") or ""), default=self._apns_config.default_env)
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        app_version = str(payload.get("app_version") or "").strip()[:48]
        name = str(payload.get("name") or "iPhone").strip()[:60] or "iPhone"
        platform = str(payload.get("platform") or "iOS").strip()[:48] or "iOS"
        has_subs = "subscribed_channels" in payload
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        endpoint = f"apns://{apns_env}/{apns_token}"
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id, subscribed_channels FROM devices WHERE endpoint=? OR (channel_type='apns' AND apns_token=?)",
                (endpoint, apns_token),
            ).fetchone()
            if existing:
                dev_id = existing["id"]
                eff_subs = channels_str if has_subs else existing["subscribed_channels"]
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, endpoint=?, p256dh='', auth='', channel_type='apns', "
                    "apns_token=?, apns_env=?, bundle_id=?, app_version=?, subscribed_channels=?, "
                    "active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (name, platform, endpoint, apns_token, apns_env, bundle_id, app_version, eff_subs, now, dev_id),
                )
            else:
                dev_id = "apns_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, name, platform, endpoint, p256dh, auth, channel_type, apns_token, apns_env, "
                    "bundle_id, app_version, subscribed_channels, muted, active, created_at, last_seen_at) "
                    "VALUES (?,?,?,?,'','','apns',?,?,?,?,?,0,1,?,?)",
                    (dev_id, name, platform, endpoint, apns_token, apns_env, bundle_id, app_version, channels_str, now, now),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _sanitize_device(self, row: dict[str, Any]) -> dict[str, Any]:
        ch_type = str(row.get("channel_type") or "webpush")
        apns_env = str(row.get("apns_env") or "") if ch_type == "apns" else ""
        apns_token = str(row.get("apns_token") or "") if ch_type == "apns" else ""
        endpoint_host = f"apns.{apns_env or 'production'}" if ch_type == "apns" else urllib.parse.urlsplit(row["endpoint"]).netloc
        return {
            "id": row["id"],
            "name": row["name"],
            "platform": row["platform"],
            "channel_type": ch_type,
            "apns_env": apns_env,
            "app_version": str(row.get("app_version") or ""),
            "token_suffix": apns_token[-8:] if apns_token else "",
            "endpoint_host": endpoint_host,
            "subscribed_channels": _to_str_list(row["subscribed_channels"]),
            "muted": bool(row["muted"]),
            "active": bool(row["active"]),
            "created_at": row["created_at"],
            "last_seen_at": row["last_seen_at"],
            "last_error": row["last_error"],
        }

    def list_devices(self) -> list[dict[str, Any]]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY active DESC, last_seen_at DESC").fetchall()
            return [self._sanitize_device(dict(r)) for r in rows]

    def update_device(self, dev_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
            if not row:
                raise KeyError("设备不存在")
            name = str(payload.get("name", row["name"]) or row["name"]).strip()[:60]
            muted = int(_to_bool(payload.get("muted", row["muted"]), bool(row["muted"])))
            subs = (
                ",".join(_to_str_list(payload.get("subscribed_channels")))
                if "subscribed_channels" in payload
                else row["subscribed_channels"]
            )
            conn.execute(
                "UPDATE devices SET name=?, muted=?, subscribed_channels=? WHERE id=?",
                (name, muted, subs, dev_id),
            )
            updated = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(updated)

    def delete_device(self, dev_id: str) -> bool:
        with self.db.tx(write=True) as conn:
            cur = conn.execute("DELETE FROM devices WHERE id=?", (dev_id,))
            return cur.rowcount > 0

    def unregister_device_by_endpoint(self, endpoint: str) -> bool:
        cleaned = str(endpoint or "").strip()
        if not cleaned:
            return False
        with self.db.tx(write=True) as conn:
            cur = conn.execute("DELETE FROM devices WHERE endpoint=?", (cleaned,))
            return cur.rowcount > 0

    def unregister_apns_device(self, apns_token: str) -> bool:
        raw = str(apns_token or "").strip()
        if not raw:
            return False
        try:
            cleaned = normalize_apns_token(raw)
        except ValueError:
            return False
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE channel_type='apns' AND apns_token=?",
                (cleaned,),
            )
            return cur.rowcount > 0

    def register_mobile_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Bark-style server registration: auto-generate or reuse a random push key and optionally bind APNs token."""
        name = str(payload.get("name") or "iPhone").strip()[:60] or "iPhone"
        existing_key = str(payload.get("key") or "").strip()
        key_rec = self.verify_push_key(existing_key) if existing_key else None
        if not key_rec:
            key_rec = self.create_push_key(name=name, channel_scope=str(payload.get("channel_scope") or ""))

        device: dict[str, Any] | None = None
        if str(payload.get("apns_token") or "").strip():
            dev_payload = dict(payload)
            dev_payload["channel_type"] = "apns"
            dev_payload.setdefault("name", name)
            device = self._register_apns_device(dev_payload)

        return {
            "ok": True,
            "key": key_rec["token"],
            "key_id": key_rec["id"],
            "device": device,
        }

    # ---------- Push / Upsert / Patch / Retract ----------
    def unread_count(self, conn=None) -> int:
        now = time.time()
        sql = (
            "SELECT COUNT(*) FROM messages m "
            "WHERE m.is_read=0 AND m.kind='message' AND (m.expires_at=0 OR m.expires_at>?) "
            "AND COALESCE((SELECT c.show_in_inbox FROM channels c WHERE c.id = m.channel_id), 1) = 1"
        )
        if conn is not None:
            return int(conn.execute(sql, (now,)).fetchone()[0])
        with self.db.tx(write=False) as c:
            return int(c.execute(sql, (now,)).fetchone()[0])

    def _record_card_metrics(
        self,
        conn,
        card_key: str,
        blocks: list[dict[str, Any]],
        now: float,
        *,
        only_keys: set[str] | None = None,
    ) -> None:
        if not card_key:
            return
        for blk in blocks:
            if blk.get("type") != "metrics":
                continue
            for item in blk.get("items") or []:
                mkey = str(item.get("key") or item.get("label") or "")[:48]
                if not mkey:
                    continue
                if only_keys is not None and mkey not in only_keys:
                    continue
                num = _extract_numeric(item.get("value"))
                if num is None:
                    continue
                conn.execute(
                    "INSERT INTO card_history(card_key, metric_key, value_num, recorded_at) VALUES (?,?,?,?)",
                    (card_key, mkey, num, now),
                )
                conn.execute(
                    "DELETE FROM card_history WHERE card_key=? AND metric_key=? AND id NOT IN ("
                    "SELECT id FROM card_history WHERE card_key=? AND metric_key=? ORDER BY recorded_at DESC, id DESC LIMIT 24)",
                    (card_key, mkey, card_key, mkey),
                )

    def _load_card_histories(self, conn, card_keys: list[str]) -> dict[str, dict[str, list[float]]]:
        if not card_keys:
            return {}
        placeholders = ",".join("?" for _ in card_keys)
        rows = conn.execute(
            f"SELECT card_key, metric_key, value_num FROM card_history "
            f"WHERE card_key IN ({placeholders}) ORDER BY recorded_at ASC, id ASC",
            card_keys,
        ).fetchall()
        out: dict[str, dict[str, list[float]]] = {}
        for r in rows:
            out.setdefault(r["card_key"], {}).setdefault(r["metric_key"], []).append(float(r["value_num"]))
        return out

    def push(
        self,
        raw_payload: dict[str, Any],
        *,
        sync_delivery: bool = False,
        channel_scope: str = "",
        source: str = "api",
    ) -> dict[str, Any]:
        p = normalize_push_payload(raw_payload, default_source=source)
        if channel_scope:
            p["channel"] = channel_scope
        now = time.time()

        # Retract / Delete existing message by card_key / id
        if p["delete"]:
            if not p["card_key"]:
                raise ValueError("撤回通知需要提供 id 或 collapse_key")
            deleted = self.delete_by_key_or_id(
                p["card_key"],
                channel_scope=channel_scope,
                sync_delivery=sync_delivery,
            )
            return {"ok": True, "deleted": deleted, "card_key": p["card_key"]}

        # Delayed / Scheduled Push (preserve channel_scope & source in envelope)
        if p["schedule_at"] > now + 1.0:
            sched_payload = dict(raw_payload)
            sched_payload.pop("delay", None)
            sched_payload.pop("schedule_at", None)
            sched_payload.pop("scheduleAt", None)
            if channel_scope:
                sched_payload["channel"] = channel_scope
            envelope = {
                "__poster_meta__": {"channel_scope": channel_scope, "source": source},
                "payload": sched_payload,
            }
            with self.db.tx(write=True) as conn:
                cur = conn.execute(
                    "INSERT INTO scheduled_pushes(payload_json, run_at, status, created_at) VALUES (?,?,'pending',?)",
                    (json.dumps(envelope, ensure_ascii=False), p["schedule_at"], now),
                )
            self._wake_bg()
            return {"ok": True, "scheduled": True, "schedule_id": cur.lastrowid, "run_at": p["schedule_at"]}

        if p["mode"] == "patch" and p["card_key"]:
            return self.patch_card(
                p["card_key"],
                raw_payload,
                sync_delivery=sync_delivery,
                channel_scope=channel_scope,
                source=source,
            )

        if p["timeline_append"]:
            p["blocks"] = _append_timeline_entries(p["blocks"], p["timeline_append"], now_ts=now)
            if not p["summary"]:
                p["summary"] = _derive_summary(body=p["body"], blocks=p["blocks"], images=p["images"])

        if not (p["title"] or p["body"] or p["blocks"] or p["summary"] or p["image"]):
            raise ValueError("消息内容不能为空（需至少提供 title / body / blocks / image 之一）")

        expires_at = (now + p["ttl"]) if p["ttl"] > 0 else 0.0
        # Non-archived ephemeral message: still push Web Push without storing in inbox
        if not p["is_archive"] and p["kind"] != "live_card":
            ephemeral = {
                "id": 0,
                "kind": "message",
                "card_key": p["card_key"],
                "channel": p["channel"],
                "thread": p["thread"],
                "title": p["title"],
                "subtitle": p["subtitle"],
                "summary": p["summary"],
                "body": p["body"],
                "icon": p["icon"],
                "image": p["image"],
                "url": p["url"],
                "copy": p["copy"],
                "level": p["level"],
                "privacy": p["privacy"],
                "badge": p["badge"],
                "meta": p["meta"],
            }
            delivery = self._dispatch_push_async(
                ephemeral,
                p["devices"],
                p["fallback"],
                sync_delivery=sync_delivery,
                channel_name=p["channel_display"],
            )
            return {"ok": True, "archived": False, "delivery": delivery}

        with self.db.tx(write=True) as conn:
            ch = self.ensure_channel(conn, p["channel"], p["channel_display"])
            effective_level = p["level"]
            if effective_level == "active" and _in_quiet_window(ch["quiet_start"], ch["quiet_end"], now):
                effective_level = "passive"

            existing = None
            if p["card_key"]:
                existing = conn.execute("SELECT * FROM messages WHERE card_key=?", (p["card_key"],)).fetchone()
                if existing and channel_scope and existing["channel_id"] != channel_scope:
                    raise PermissionError("密钥无权修改其他频道的卡片或消息")

            if existing:
                existing_msg = self.db.row_to_message(existing)
                new_rev = int(existing["revision"]) + 1
                pinned_val = int(p["pinned"]) if p["pinned_explicit"] else int(existing["pinned"])
                blocks_to_save = list(p["blocks"])
                # Preserve existing timeline history when upserting with timeline_append and no explicit timeline replacement
                if p["timeline_append"] and "timeline" not in raw_payload and "blocks" not in raw_payload:
                    prev_tl = next((b for b in (existing_msg["blocks"] or []) if b.get("type") == "timeline"), None)
                    cur_tl = next((b for b in blocks_to_save if b.get("type") == "timeline"), None)
                    if prev_tl and cur_tl:
                        cur_tl["items"] = (list(cur_tl.get("items") or []) + list(prev_tl.get("items") or []))[: LIMITS["max_timeline"]]
                merged_meta = _normalize_meta(raw_payload, default_source=source, existing_meta=existing_msg.get("meta"))
                conn.execute(
                    """
                    UPDATE messages SET
                        kind=?, channel_id=?, thread=?, title=?, subtitle=?, summary=?, body=?,
                        blocks_json=?, actions_json=?, tags_json=?, icon=?, image=?, images_json=?,
                        url=?, copy_text=?, auto_copy=?, tone=?, level=?, privacy=?, pinned=?,
                        revision=?, expires_at=?, footer=?, raw_meta_json=?, updated_at=?, is_read=?
                    WHERE id=?
                    """,
                    (
                        p["kind"],
                        p["channel"],
                        p["thread"],
                        p["title"] or existing["title"],
                        p["subtitle"],
                        p["summary"],
                        p["body"],
                        json.dumps(blocks_to_save, ensure_ascii=False),
                        json.dumps(p["actions"], ensure_ascii=False),
                        json.dumps(p["tags"], ensure_ascii=False),
                        p["icon"] or existing["icon"],
                        p["image"],
                        json.dumps(p["images"], ensure_ascii=False),
                        p["url"],
                        p["copy"],
                        int(p["auto_copy"]),
                        p["tone"],
                        effective_level,
                        int(p["privacy"]),
                        pinned_val,
                        new_rev,
                        expires_at,
                        p["footer"],
                        json.dumps(merged_meta, ensure_ascii=False),
                        now,
                        1 if p["kind"] == "live_card" else 0,
                        existing["id"],
                    ),
                )
                msg_id = existing["id"]
                event_name = "card_patch" if p["kind"] == "live_card" else "message_update"
            else:
                conn_meta = json.dumps(p["meta"], ensure_ascii=False)
                cur = conn.execute(
                    """
                    INSERT INTO messages(
                        kind, card_key, channel_id, thread, title, subtitle, summary, body,
                        blocks_json, actions_json, tags_json, icon, image, images_json,
                        url, copy_text, auto_copy, tone, level, privacy, pinned, is_read,
                        revision, expires_at, footer, raw_meta_json, created_at, updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?)
                    """,
                    (
                        p["kind"],
                        p["card_key"] or None,
                        p["channel"],
                        p["thread"],
                        p["title"],
                        p["subtitle"],
                        p["summary"],
                        p["body"],
                        json.dumps(p["blocks"], ensure_ascii=False),
                        json.dumps(p["actions"], ensure_ascii=False),
                        json.dumps(p["tags"], ensure_ascii=False),
                        p["icon"],
                        p["image"],
                        json.dumps(p["images"], ensure_ascii=False),
                        p["url"],
                        p["copy"],
                        int(p["auto_copy"]),
                        p["tone"],
                        effective_level,
                        int(p["privacy"]),
                        int(p["pinned"]),
                        1 if p["kind"] == "live_card" else 0,
                        expires_at,
                        p["footer"],
                        conn_meta,
                        now,
                        now,
                    ),
                )
                msg_id = int(cur.lastrowid)
                event_name = "card_patch" if p["kind"] == "live_card" else "message_new"

            msg = self.db.row_to_message(conn.execute("SELECT * FROM messages WHERE id=?", (msg_id,)).fetchone())
            self.db.sync_fts(conn, msg_id, msg)
            if msg["card_key"]:
                self._record_card_metrics(conn, msg["card_key"], msg["blocks"], now)
                msg["history"] = self._load_card_histories(conn, [msg["card_key"]]).get(msg["card_key"], {})
            unread = self.unread_count(conn)

        if expires_at > 0 or ch.get("retention_days", 0) > 0:
            self._wake_bg()

        self.hub.publish(event_name, {"message": msg, "unread": unread, "channels": self.list_channels()})
        should_notify = p["notify"] and effective_level != "passive"
        delivery = {"dispatched": 0}
        if should_notify:
            push_msg = dict(msg)
            push_msg["badge"] = p["badge"] if p["badge"] is not None else unread
            delivery = self._dispatch_push_async(
                push_msg,
                p["devices"],
                p["fallback"],
                sync_delivery=sync_delivery,
                channel_name=ch.get("name") or p["channel_display"],
            )
        return {"ok": True, "message": msg, "unread": unread, "notified": should_notify, "delivery": delivery}

    def patch_card(
        self,
        card_key: str,
        raw_patch: dict[str, Any],
        *,
        sync_delivery: bool = False,
        channel_scope: str = "",
        source: str = "api",
    ) -> dict[str, Any]:
        """Data-only in-place incremental refresh for a Live Card (no duplicate message, silent by default)."""
        if not isinstance(raw_patch, dict):
            raise ValueError("更新载荷必须为 JSON 对象")
        clean_key = _normalize_slug(card_key, LIMITS["card_key"], lower=False)
        if not clean_key:
            raise ValueError("card_key 不能为空")

        def pick_patch(*keys: str) -> tuple[bool, Any]:
            for k in keys:
                if k in raw_patch and raw_patch[k] is not None:
                    return True, raw_patch[k]
            return False, None

        now = time.time()
        notify_flag = _to_bool(raw_patch.get("notify"), False)
        changed_metric_keys: list[str] = []
        need_create = False

        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT * FROM messages WHERE card_key=?", (clean_key,)).fetchone()
            if not row or (row["expires_at"] > 0 and row["expires_at"] <= now):
                if row and channel_scope and row["channel_id"] != channel_scope:
                    raise PermissionError("密钥无权操作其他频道的卡片")
                if row:
                    conn.execute("DELETE FROM messages WHERE id=?", (row["id"],))
                    conn.execute("DELETE FROM messages_fts WHERE rowid=?", (row["id"],))
                need_create = True
            else:
                if channel_scope and row["channel_id"] != channel_scope:
                    raise PermissionError("密钥无权更新其他频道的实时卡片")

                msg = self.db.row_to_message(row)
                ch = self.ensure_channel(conn, msg["channel"])
                has_tone, raw_tone = pick_patch("tone", "color")
                tone = _normalize_tone(raw_tone, default=msg["tone"]) if has_tone else msg["tone"]
                blocks: list[dict[str, Any]] = list(msg["blocks"] or [])

                # 1. Replace full blocks first if explicitly supplied, then apply shorthand overlays
                full_blocks_replaced = False
                if isinstance(raw_patch.get("blocks"), list):
                    blocks = _normalize_blocks(raw_patch["blocks"], default_tone=tone)
                    full_blocks_replaced = True

                # 2. Deep-merge metrics block
                if "metrics" in raw_patch and raw_patch["metrics"]:
                    incoming_items = _normalize_metrics_items(raw_patch["metrics"], with_label_flag=True)
                    if incoming_items:
                        m_blk = next((b for b in blocks if b.get("type") == "metrics"), None)
                        if m_blk is None:
                            m_blk = {"type": "metrics", "items": []}
                            blocks.insert(0, m_blk)
                        existing_items: list[dict[str, Any]] = list(m_blk.get("items") or [])
                        by_key = {str(it.get("key") or it.get("label")): idx for idx, it in enumerate(existing_items)}
                        for inc in incoming_items:
                            has_explicit_label = bool(inc.pop("_explicit_label", False))
                            k = str(inc.get("key") or inc.get("label"))
                            changed_metric_keys.append(k)
                            if k in by_key:
                                cur_it = dict(existing_items[by_key[k]])
                                for field in ("label", "value", "unit", "delta", "tone"):
                                    if field == "label":
                                        if has_explicit_label and inc.get("label"):
                                            cur_it["label"] = inc["label"]
                                    elif inc.get(field) not in (None, "") or field == "delta":
                                        if field in inc:
                                            cur_it[field] = inc[field]
                                existing_items[by_key[k]] = cur_it
                            elif len(existing_items) < LIMITS["max_metrics"]:
                                existing_items.append(inc)
                                by_key[k] = len(existing_items) - 1
                        m_blk["items"] = existing_items

                def _replace_or_remove_block(btype: str, new_blk: dict[str, Any] | None) -> None:
                    nonlocal blocks
                    idx = next((i for i, b in enumerate(blocks) if b.get("type") == btype), -1)
                    if new_blk is None:
                        blocks = [b for b in blocks if b.get("type") != btype]
                    elif idx >= 0:
                        blocks[idx] = new_blk
                        blocks = [b for i, b in enumerate(blocks) if i == idx or b.get("type") != btype]
                    else:
                        blocks.append(new_blk)

                # 3. Update or remove progress block (preserving visual slot order)
                if "progress" in raw_patch:
                    p_blk = _normalize_progress_block(raw_patch["progress"], default_tone=tone)
                    _replace_or_remove_block("progress", p_blk)

                # 4. Update or remove bilingual block
                if "bilingual" in raw_patch:
                    bi_blk = _normalize_bilingual_block(raw_patch["bilingual"])
                    _replace_or_remove_block("bilingual", bi_blk)

                # 5. Replace full timeline or prepend timeline_append
                if "timeline" in raw_patch:
                    tl_items = _normalize_timeline_items(raw_patch["timeline"]) if isinstance(raw_patch["timeline"], list) else []
                    _replace_or_remove_block("timeline", {"type": "timeline", "items": tl_items} if tl_items else None)

                has_tl_append, tl_append = pick_patch("timeline_append", "timelineAppend")
                if has_tl_append:
                    blocks = _append_timeline_entries(blocks, tl_append, now_ts=now)

                # 6. Update or remove html block
                if "html" in raw_patch:
                    h_mode = _sanitize_single_line(raw_patch.get("html_mode") or raw_patch.get("htmlMode") or "inline", 16).lower() or "inline"
                    h_blk = _normalize_html_block(raw_patch["html"], default_mode=h_mode) if raw_patch["html"] else None
                    _replace_or_remove_block("html", h_blk)

                has_title, raw_title = pick_patch("title")
                title = _sanitize_single_line(raw_title, LIMITS["title"]) if has_title else msg["title"]
                has_sub, raw_sub = pick_patch("subtitle")
                subtitle = _sanitize_single_line(raw_sub, LIMITS["subtitle"]) if has_sub else msg["subtitle"]
                new_body, has_body = _resolve_body_field(raw_patch)
                body = new_body if has_body else msg["body"]
                has_footer, raw_footer = pick_patch("footer")
                footer = _sanitize_single_line(raw_footer, LIMITS["footer"]) if has_footer else msg["footer"]
                has_thread, raw_thread = pick_patch("thread", "topic")
                thread = _normalize_thread(raw_thread) if has_thread else msg["thread"]
                tags = _normalize_tags(raw_patch["tags"]) if "tags" in raw_patch and raw_patch["tags"] is not None else msg["tags"]
                actions = _normalize_actions(raw_patch["actions"]) if "actions" in raw_patch and raw_patch["actions"] is not None else msg["actions"]
                icon = _safe_media_url(raw_patch["icon"]) if "icon" in raw_patch and raw_patch["icon"] is not None else msg["icon"]
                url_val = _safe_http_url(raw_patch["url"], allow_private=True) if "url" in raw_patch and raw_patch["url"] is not None else msg["url"]

                images = list(msg["images"] or [])
                image = msg["image"]
                if "images" in raw_patch and raw_patch["images"] is not None:
                    images = _normalize_gallery_images(raw_patch["images"])
                    image = images[0] if images else ""
                if "image" in raw_patch and raw_patch["image"] is not None:
                    image = _safe_media_url(raw_patch["image"])
                    if image and image not in images:
                        images.insert(0, image)
                        images = images[: LIMITS["max_images"]]
                    elif not image and "images" not in raw_patch:
                        images = []

                has_copy, raw_copy = pick_patch("copy", "copy_text")
                copy_val = _sanitize_multiline(raw_copy, LIMITS["copy"]) if has_copy else msg["copy"]
                has_autocopy, raw_autocopy = pick_patch("autoCopy", "auto_copy")
                auto_copy = _to_bool(raw_autocopy, msg["auto_copy"]) if has_autocopy else msg["auto_copy"]
                privacy = _to_bool(raw_patch["privacy"], msg["privacy"]) if "privacy" in raw_patch and raw_patch["privacy"] is not None else msg["privacy"]
                pinned = _to_bool(raw_patch["pinned"], msg["pinned"]) if "pinned" in raw_patch and raw_patch["pinned"] is not None else msg["pinned"]

                has_level_field = ("level" in raw_patch and raw_patch["level"] is not None) or ("silent" in raw_patch and raw_patch["silent"] is not None)
                card_level = (
                    _normalize_level(
                        raw_patch.get("level"),
                        silent=raw_patch.get("silent", False),
                        call=raw_patch.get("call", False),
                        default=msg["level"] or "active",
                    )
                    if has_level_field
                    else (msg["level"] or "active")
                )

                expires_at = msg["expires_at"]
                if "ttl" in raw_patch and raw_patch["ttl"] is not None:
                    ttl_val = max(0, _to_int(raw_patch["ttl"], 0))
                    expires_at = (now + ttl_val) if ttl_val > 0 else 0.0

                has_summary, raw_summary = pick_patch("summary")
                summary = _sanitize_single_line(raw_summary, LIMITS["summary"]) if has_summary else ""
                if not summary:
                    summary = _derive_summary(body=body, blocks=blocks, images=images) or msg["summary"]

                merged_meta = _normalize_meta(raw_patch, default_source=source, existing_meta=msg.get("meta"))
                new_rev = int(msg["revision"]) + 1
                conn.execute(
                    """
                    UPDATE messages SET
                        thread=?, title=?, subtitle=?, summary=?, body=?, blocks_json=?,
                        actions_json=?, tags_json=?, icon=?, image=?, images_json=?, url=?,
                        copy_text=?, auto_copy=?, tone=?, level=?, privacy=?, pinned=?,
                        footer=?, expires_at=?, raw_meta_json=?, revision=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        thread,
                        title,
                        subtitle,
                        summary,
                        body,
                        json.dumps(blocks, ensure_ascii=False),
                        json.dumps(actions, ensure_ascii=False),
                        json.dumps(tags, ensure_ascii=False),
                        icon,
                        image,
                        json.dumps(images, ensure_ascii=False),
                        url_val,
                        copy_val,
                        int(auto_copy),
                        tone,
                        card_level,
                        int(privacy),
                        int(pinned),
                        footer,
                        expires_at,
                        json.dumps(merged_meta, ensure_ascii=False),
                        new_rev,
                        now,
                        msg["id"],
                    ),
                )
                updated = self.db.row_to_message(conn.execute("SELECT * FROM messages WHERE id=?", (msg["id"],)).fetchone())
                self.db.sync_fts(conn, updated["id"], updated)
                # Only record history for metrics actually updated (or all metrics if full blocks were replaced)
                only_keys = None if full_blocks_replaced else set(changed_metric_keys)
                if full_blocks_replaced or changed_metric_keys:
                    self._record_card_metrics(conn, clean_key, updated["blocks"], now, only_keys=only_keys)
                updated["history"] = self._load_card_histories(conn, [clean_key]).get(clean_key, {})
                unread = self.unread_count(conn)

        # Call push() outside the write transaction so SSE/WebPush never fire pre-COMMIT
        if need_create:
            init_payload = dict(raw_patch)
            init_payload["card_key"] = clean_key
            init_payload["mode"] = "upsert"
            init_payload["kind"] = "live_card"
            init_payload.setdefault("notify", False)
            init_payload.setdefault("title", clean_key)
            if channel_scope:
                init_payload["channel"] = channel_scope
            return self.push(init_payload, sync_delivery=sync_delivery, channel_scope=channel_scope, source=source)

        if expires_at > 0:
            self._wake_bg()

        self.hub.publish(
            "card_patch",
            {"message": updated, "changed_metrics": changed_metric_keys, "unread": unread, "channels": self.list_channels()},
        )
        effective_level = _normalize_level(
            raw_patch.get("level"),
            silent=raw_patch.get("silent", False),
            call=raw_patch.get("call", False),
            default=updated["level"] or "active",
        )
        if effective_level == "active" and _in_quiet_window(ch["quiet_start"], ch["quiet_end"], now):
            effective_level = "passive"

        should_notify = notify_flag and effective_level != "passive"
        delivery = {"dispatched": 0}
        if should_notify:
            push_msg = dict(updated)
            has_badge, raw_badge = pick_patch("badge")
            if has_badge and str(raw_badge).strip().lower() not in {"", "auto"}:
                push_msg["badge"] = max(0, _to_int(raw_badge, 0))
            else:
                push_msg["badge"] = unread
            push_msg["level"] = effective_level
            has_devs, raw_devs = pick_patch("devices", "device_keys", "deviceKeys")
            allow_fb = _to_bool(raw_patch.get("fallback"), effective_level == "critical")
            delivery = self._dispatch_push_async(
                push_msg,
                _to_str_list(raw_devs) if has_devs else [],
                allow_fb,
                sync_delivery=sync_delivery,
                channel_name=ch.get("name") or updated["channel"],
            )
        return {
            "ok": True,
            "patched": True,
            "revision": updated["revision"],
            "changed_metrics": changed_metric_keys,
            "notified": should_notify,
            "message": updated,
            "delivery": delivery,
        }

    def delete_by_key_or_id(
        self,
        identifier: str,
        *,
        channel_scope: str = "",
        sync_delivery: bool = False,
    ) -> bool:
        with self.db.tx(write=True) as conn:
            row = None
            if identifier.isdigit():
                row = conn.execute("SELECT id, card_key, channel_id, kind FROM messages WHERE id=?", (int(identifier),)).fetchone()
            if row is None:
                row = conn.execute("SELECT id, card_key, channel_id, kind FROM messages WHERE card_key=?", (identifier,)).fetchone()
            if not row:
                return False
            if channel_scope and row["channel_id"] != channel_scope:
                raise PermissionError("密钥无权删除其他频道的消息或卡片")
            msg_id = int(row["id"])
            ck = str(row["card_key"] or "")
            ch_id = str(row["channel_id"] or "default")
            kind_val = str(row["kind"] or "message")
            conn.execute("DELETE FROM messages WHERE id=?", (msg_id,))
            conn.execute("DELETE FROM messages_fts WHERE rowid=?", (msg_id,))
            if ck:
                conn.execute("DELETE FROM card_history WHERE card_key=?", (ck,))
            unread = self.unread_count(conn)
        self.hub.publish(
            "message_delete",
            {"id": msg_id, "card_key": ck, "unread": unread, "channels": self.list_channels()},
        )
        # Dispatch silent Web Push retraction so mobile/desktop lockscreen notification closes automatically
        if kind_val == "message" or ck:
            retract_msg = {
                "id": msg_id,
                "card_key": ck,
                "channel": ch_id,
                "delete": True,
                "badge": unread,
                "level": "passive",
            }
            self._dispatch_push_async(retract_msg, [], False, sync_delivery=sync_delivery)
        return True

    # ---------- Queries & Client Mutations ----------
    def list_messages(
        self,
        *,
        channel: str = "",
        thread: str = "",
        tag: str = "",
        kind: str = "",
        unread_only: bool = False,
        starred_only: bool = False,
        include_hidden: bool = False,
        query: str = "",
        limit: int = 30,
        offset: int = 0,
        lite: bool = False,
    ) -> dict[str, Any]:
        limit = max(1, min(100, limit))
        offset = max(0, offset)
        now = time.time()
        where = ["(expires_at = 0 OR expires_at > ?)"]
        params: list[Any] = [now]

        if not include_hidden and kind != "live_card":
            where.append("COALESCE((SELECT c.show_in_inbox FROM channels c WHERE c.id = messages.channel_id), 1) = 1")
        if channel:
            where.append("channel_id = ?")
            params.append(channel)
        if thread:
            clean_thread = _normalize_thread(thread)
            if clean_thread:
                where.append("thread = ?")
                params.append(clean_thread)
        if kind:
            where.append("kind = ?")
            params.append(kind)
        if unread_only:
            where.append("is_read = 0")
        if starred_only:
            where.append("starred = 1")
        if tag:
            clean_tag = _sanitize_single_line(tag, LIMITS["tag_len"] + 4).lstrip("#").strip()[: LIMITS["tag_len"]]
            if clean_tag:
                where.append("tags_json LIKE ? ESCAPE '\\'")
                params.append(f'%"{_escape_like(clean_tag)}"%')

        q = query.strip()
        if q:
            tokens = re.findall(r"[\w\u4e00-\u9fff]+", q)[:6]
            is_pure_word_query = bool(re.fullmatch(r"[\w\u4e00-\u9fff\s]+", q))
            # Pure >=3-char queries use FTS5 trigram index exclusively (no OR LIKE full-table scan).
            if is_pure_word_query and tokens and all(len(t) >= 3 for t in tokens):
                fts_q = " ".join(f'"{t}"' for t in tokens)
                where.append("id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?)")
                params.append(fts_q)
            else:
                escaped_q = _escape_like(q)
                like = f"%{escaped_q}%"
                where.append(
                    "(title LIKE ? ESCAPE '\\' OR subtitle LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' "
                    "OR body LIKE ? ESCAPE '\\' OR blocks_json LIKE ? ESCAPE '\\' "
                    "OR thread LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')"
                )
                params.extend([like, like, like, like, like, like, like])

        where_sql = " AND ".join(where)
        select_cols = (
            "id, kind, card_key, channel_id, thread, title, subtitle, summary, "
            "CASE WHEN summary='' THEN substr(body, 1, 200) ELSE '' END AS body, "
            "blocks_json, actions_json, tags_json, icon, image, images_json, url, copy_text, "
            "auto_copy, tone, level, privacy, pinned, starred, is_read, revision, expires_at, "
            "footer, raw_meta_json, created_at, updated_at"
            if lite
            else "*"
        )
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                f"SELECT {select_cols} FROM messages WHERE {where_sql} ORDER BY pinned DESC, updated_at DESC, id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            if offset == 0 and len(rows) < limit:
                total = len(rows)
            else:
                total = int(conn.execute(f"SELECT COUNT(*) FROM messages WHERE {where_sql}", params).fetchone()[0])
            items = [self.db.row_to_message(r) for r in rows]
            if lite:
                for m in items:
                    slim_b, _ = _slim_blocks_for_list(m.get("blocks"))
                    m["blocks"] = slim_b
                    m["lite"] = True
            card_keys = [m["card_key"] for m in items if m["card_key"]]
            histories = self._load_card_histories(conn, card_keys)
            for m in items:
                if m["card_key"]:
                    m["history"] = histories.get(m["card_key"], {})
        return {"total": total, "items": items}

    def list_threads(
        self,
        *,
        channel: str = "",
        tag: str = "",
        unread_only: bool = False,
        starred_only: bool = False,
        include_hidden: bool = False,
        query: str = "",
        limit: int = 30,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Server-side cross-page thread aggregation with accurate unread & total counts."""
        limit = max(1, min(100, limit))
        offset = max(0, offset)
        now = time.time()
        where = ["(expires_at = 0 OR expires_at > ?)"]
        params: list[Any] = [now]

        if not include_hidden:
            where.append("COALESCE((SELECT c.show_in_inbox FROM channels c WHERE c.id = messages.channel_id), 1) = 1")
        if channel:
            where.append("channel_id = ?")
            params.append(channel)
        if unread_only:
            where.append("is_read = 0")
        if starred_only:
            where.append("starred = 1")
        if tag:
            clean_tag = _sanitize_single_line(tag, LIMITS["tag_len"] + 4).lstrip("#").strip()[: LIMITS["tag_len"]]
            if clean_tag:
                where.append("tags_json LIKE ? ESCAPE '\\'")
                params.append(f'%"{_escape_like(clean_tag)}"%')
        q = query.strip()
        if q:
            tokens = re.findall(r"[\w\u4e00-\u9fff]+", q)[:6]
            is_pure_word_query = bool(re.fullmatch(r"[\w\u4e00-\u9fff\s]+", q))
            if is_pure_word_query and tokens and all(len(t) >= 3 for t in tokens):
                fts_q = " ".join(f'"{t}"' for t in tokens)
                where.append("id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?)")
                params.append(fts_q)
            else:
                escaped_q = _escape_like(q)
                like = f"%{escaped_q}%"
                where.append(
                    "(title LIKE ? ESCAPE '\\' OR subtitle LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' "
                    "OR body LIKE ? ESCAPE '\\' OR blocks_json LIKE ? ESCAPE '\\' "
                    "OR thread LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')"
                )
                params.extend([like, like, like, like, like, like, like])

        where_sql = " AND ".join(where)
        group_expr = "CASE WHEN thread != '' THEN 'th:' || channel_id || ':' || thread ELSE 'msg:' || id END"
        with self.db.tx(write=False) as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(DISTINCT {group_expr}) FROM messages WHERE {where_sql}",
                    params,
                ).fetchone()[0]
            )
            agg_rows = conn.execute(
                f"""
                SELECT
                    {group_expr} AS gkey,
                    channel_id,
                    thread,
                    COUNT(*) AS msg_count,
                    SUM(CASE WHEN is_read=0 AND kind='message' THEN 1 ELSE 0 END) AS unread_cnt,
                    MAX(pinned) AS max_pinned,
                    MAX(updated_at) AS max_updated,
                    MAX(id) AS latest_id
                FROM messages
                WHERE {where_sql}
                GROUP BY gkey
                ORDER BY max_pinned DESC, max_updated DESC, latest_id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

            latest_ids = [int(r["latest_id"]) for r in agg_rows]
            msg_map: dict[int, dict[str, Any]] = {}
            if latest_ids:
                ph = ",".join("?" for _ in latest_ids)
                m_rows = conn.execute(
                    f"""
                    SELECT id, kind, card_key, channel_id, thread, title, subtitle, summary,
                           CASE WHEN summary='' THEN substr(body, 1, 200) ELSE '' END AS body,
                           blocks_json, actions_json, tags_json, icon, image, images_json, url, copy_text,
                           auto_copy, tone, level, privacy, pinned, starred, is_read, revision, expires_at,
                           footer, raw_meta_json, created_at, updated_at
                    FROM messages WHERE id IN ({ph})
                    """,
                    latest_ids,
                ).fetchall()
                card_keys: list[str] = []
                for mr in m_rows:
                    m = self.db.row_to_message(mr)
                    slim_b, _ = _slim_blocks_for_list(m.get("blocks"))
                    m["blocks"] = slim_b
                    m["lite"] = True
                    if m["card_key"]:
                        card_keys.append(m["card_key"])
                    msg_map[int(m["id"])] = m
                histories = self._load_card_histories(conn, card_keys)
                for m in msg_map.values():
                    if m["card_key"]:
                        m["history"] = histories.get(m["card_key"], {})

            out_items: list[dict[str, Any]] = []
            for r in agg_rows:
                lid = int(r["latest_id"])
                latest_msg = msg_map.get(lid)
                if not latest_msg:
                    continue
                is_group = bool(r["thread"])
                out_items.append(
                    {
                        "is_thread": is_group,
                        "channel": r["channel_id"],
                        "thread": r["thread"] or "",
                        "count": int(r["msg_count"]),
                        "unread": int(r["unread_cnt"] or 0),
                        "updated_at": float(r["max_updated"]),
                        "latest": latest_msg,
                    }
                )
        return {"total": total, "items": out_items}

    def get_message(self, msg_id: int) -> dict[str, Any] | None:
        now = time.time()
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE id=? AND (expires_at=0 OR expires_at>?)",
                (msg_id, now),
            ).fetchone()
            if not row:
                return None
            msg = self.db.row_to_message(row)
            if msg["card_key"]:
                msg["history"] = self._load_card_histories(conn, [msg["card_key"]]).get(msg["card_key"], {})
            return msg

    def mutate_message(self, msg_id: int, action: str) -> dict[str, Any] | None:
        now = time.time()
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE id=? AND (expires_at=0 OR expires_at>?)",
                (msg_id, now),
            ).fetchone()
            if not row:
                return None
            if action == "read":
                conn.execute("UPDATE messages SET is_read=1 WHERE id=?", (msg_id,))
                if hasattr(self, "_read_grace"):
                    self._read_grace[msg_id] = now
            elif action == "unread":
                conn.execute("UPDATE messages SET is_read=0 WHERE id=?", (msg_id,))
            elif action == "star":
                conn.execute("UPDATE messages SET starred=? WHERE id=?", (0 if row["starred"] else 1, msg_id))
            elif action == "pin":
                conn.execute("UPDATE messages SET pinned=? WHERE id=?", (0 if row["pinned"] else 1, msg_id))
            else:
                raise ValueError("未知操作")
            updated = self.db.row_to_message(conn.execute("SELECT * FROM messages WHERE id=?", (msg_id,)).fetchone())
            unread = self.unread_count(conn)
        self.hub.publish("message_update", {"message": updated, "unread": unread, "channels": self.list_channels()})
        return {"message": updated, "unread": unread}

    def mark_all_read(self, channel_id: str = "") -> dict[str, Any]:
        with self.db.tx(write=True) as conn:
            if channel_id:
                cur = conn.execute(
                    "UPDATE messages SET is_read=1 WHERE is_read=0 AND kind='message' AND channel_id=?",
                    (channel_id,),
                )
            else:
                cur = conn.execute("UPDATE messages SET is_read=1 WHERE is_read=0 AND kind='message'")
            unread = self.unread_count(conn)
            count = cur.rowcount
        if count > 0:
            self.hub.publish("badge_sync", {"unread": unread, "channel": channel_id, "channels": self.list_channels()})
        return {"ok": True, "updated": count, "unread": unread}

    def proxy_webhook_action(self, url: str, method: str = "POST") -> dict[str, Any]:
        safe_url = _validate_outbound_url(url)
        norm_method = str(method or "POST").strip().upper()
        if norm_method not in {"GET", "POST"}:
            norm_method = "POST"
        try:
            current_url, current_method = safe_url, norm_method
            current_data = b"{}" if norm_method == "POST" else None
            for hop in range(4):
                headers = {"User-Agent": "Poster/1.0"}
                if current_method == "POST":
                    headers["Content-Type"] = "application/json"
                status, _body, response_headers = request_pinned(
                    current_url, method=current_method, data=current_data, headers=headers,
                    timeout=10, allow_private=_allow_private_outbound(),
                )
                if status in {301, 302, 303, 307, 308}:
                    location = response_headers.get("location")
                    if not location or hop >= 3:
                        raise RuntimeError("Webhook 重定向次数超限或目标无效")
                    current_url = _validate_outbound_url(urllib.parse.urljoin(current_url, location))
                    if status in {301, 302, 303} and current_method == "POST":
                        current_method, current_data = "GET", None
                    continue
                if status >= 400:
                    raise RuntimeError(f"Webhook 目标返回 HTTP {status}")
                return {"ok": True, "status": status}
            raise RuntimeError("Webhook 重定向次数超限")
        except ValueError:
            raise
        except Exception as exc:
            logger.warning("Webhook proxy request failed (%s): %s", safe_url, exc)
            if isinstance(exc, RuntimeError) and str(exc).startswith("Webhook 目标返回 HTTP"):
                raise
            raise RuntimeError("Webhook 回调请求失败，请检查目标服务可达性") from exc

    # ---------- Web Push & Fallback Dispatch ----------
    @staticmethod
    def _log_future_error(fut: Future[Any]) -> None:
        if fut.cancelled():
            return
        exc = fut.exception()
        if exc is not None:
            logger.error("Async Web Push task failed", exc_info=(type(exc), exc, exc.__traceback__))

    def _dispatch_push_async(
        self,
        msg: dict[str, Any],
        target_devices: list[str],
        allow_fallback: bool,
        *,
        sync_delivery: bool = False,
        channel_name: str = "",
    ) -> dict[str, Any]:
        if sync_delivery:
            return self._deliver_web_push(msg, target_devices, allow_fallback, channel_name=channel_name)
        fut = self._pool.submit(self._deliver_web_push, msg, target_devices, allow_fallback, channel_name=channel_name)
        fut.add_done_callback(self._log_future_error)
        return {"queued": True}

    def _deliver_one_device(
        self,
        dev: dict[str, Any],
        push_payload: dict[str, Any],
        priv_pem: str,
        pub_b64: str,
        subject: str,
        urgency: str,
        topic: str,
        *,
        apns_payload: dict[str, Any] | None = None,
        apns_push_type: str = "alert",
        apns_priority: int = 10,
        apns_expiration: int | None = None,
    ) -> dict[str, Any]:
        if str(dev.get("channel_type") or "webpush") == "apns":
            return self._send_apns_push(
                device_token=str(dev.get("apns_token") or ""),
                payload=apns_payload if apns_payload is not None else push_payload,
                config=self._apns_config,
                apns_env=str(dev.get("apns_env") or self._apns_config.default_env),
                bundle_id=str(dev.get("bundle_id") or ""),
                push_type=apns_push_type,
                priority=apns_priority,
                collapse_id=topic,
                expiration=apns_expiration,
            )
        if self._send_web_push is send_web_push:
            try:
                _validate_outbound_url(dev["endpoint"])
            except ValueError as exc:
                return {"ok": False, "status": 0, "gone": False, "error": str(exc)}
        return self._send_web_push(
            endpoint=dev["endpoint"],
            p256dh=dev["p256dh"],
            auth=dev["auth"],
            payload=push_payload,
            vapid_private_pem=priv_pem,
            vapid_public_b64=pub_b64,
            vapid_subject=subject,
            urgency=urgency,
            topic=topic,
        )

    def _deliver_web_push(
        self,
        msg: dict[str, Any],
        target_devices: list[str],
        allow_fallback: bool,
        *,
        channel_name: str = "",
    ) -> dict[str, Any]:
        priv_pem = self.get_setting("vapid_private_pem")
        pub_b64 = self.get_setting("vapid_public_b64")
        subject = self.get_setting("vapid_subject", "mailto:noreply@poster.app")
        if not is_valid_vapid_subject(subject):
            subject = "mailto:noreply@poster.app"
        channel_id = msg.get("channel", "default")

        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM devices WHERE active=1 AND muted=0").fetchall()
            devices = [dict(r) for r in rows]
            if not channel_name:
                ch_row = conn.execute("SELECT name FROM channels WHERE id=?", (channel_id,)).fetchone()
                if ch_row:
                    channel_name = str(ch_row["name"] or "")

        matched_devices: list[dict[str, Any]] = []
        for dev in devices:
            if target_devices and dev["id"] not in target_devices:
                continue
            subs = _to_str_list(dev.get("subscribed_channels"))
            if subs and channel_id not in subs:
                continue
            matched_devices.append(dev)

        sent = 0
        failed = 0
        pruned = 0
        push_payload = build_web_push_payload(msg, channel_name=channel_name)
        urgency = LEVEL_TO_URGENCY.get(msg.get("level", "active"), "normal")
        topic = msg.get("card_key") or ""

        has_apns = any(str(d.get("channel_type") or "webpush") == "apns" for d in matched_devices)
        apns_payload: dict[str, Any] | None = None
        apns_push_type = "background" if msg.get("delete") else "alert"
        apns_priority = 5 if (apns_push_type == "background" or msg.get("level") == "passive") else 10
        apns_expiration: int | None = None
        if msg.get("expires_at"):
            try:
                exp_val = int(float(msg["expires_at"]))
                if exp_val > 0:
                    apns_expiration = exp_val
            except (ValueError, TypeError):
                apns_expiration = None
        if has_apns:
            apns_payload = build_apns_payload(
                msg,
                channel_name=channel_name,
                allow_critical=self._apns_config.critical_alerts_enabled,
            )

        outcomes: list[tuple[str, dict[str, Any]]] = []
        if len(matched_devices) <= 1:
            for dev in matched_devices:
                res = self._deliver_one_device(
                    dev,
                    push_payload,
                    priv_pem,
                    pub_b64,
                    subject,
                    urgency,
                    topic,
                    apns_payload=apns_payload,
                    apns_push_type=apns_push_type,
                    apns_priority=apns_priority,
                    apns_expiration=apns_expiration,
                )
                outcomes.append((dev["id"], res))
        else:
            future_map = {
                self._http_pool.submit(
                    self._deliver_one_device,
                    dev,
                    push_payload,
                    priv_pem,
                    pub_b64,
                    subject,
                    urgency,
                    topic,
                    apns_payload=apns_payload,
                    apns_push_type=apns_push_type,
                    apns_priority=apns_priority,
                    apns_expiration=apns_expiration,
                ): dev["id"]
                for dev in matched_devices
            }
            done, not_done = wait(future_map.keys(), timeout=20.0)
            for fut in done:
                dev_id = future_map[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {"ok": False, "status": 0, "gone": False, "error": f"{type(exc).__name__}: {exc}"}
                outcomes.append((dev_id, res))
            for fut in not_done:
                fut.cancel()
                dev_id = future_map[fut]
                outcomes.append((dev_id, {"ok": False, "status": 0, "gone": False, "error": "Web Push delivery timed out"}))

        if outcomes:
            now = time.time()
            with self.db.tx(write=True) as conn:
                for dev_id, res in outcomes:
                    if res["ok"]:
                        sent += 1
                        conn.execute("UPDATE devices SET last_seen_at=?, last_error='' WHERE id=?", (now, dev_id))
                    else:
                        failed += 1
                        err_msg = str(res.get("error") or "")[:240]
                        if res.get("gone"):
                            pruned += 1
                            conn.execute(
                                "UPDATE devices SET active=0, last_error=? WHERE id=?",
                                (err_msg, dev_id),
                            )
                        else:
                            conn.execute(
                                "UPDATE devices SET last_error=? WHERE id=?",
                                (err_msg, dev_id),
                            )

        # Optional Bark fallback for critical alerts (never skipped even if a Web Push device timed out)
        if allow_fallback and msg.get("level") == "critical":
            raw_bark = self.get_setting("critical_bark_url")
            if raw_bark:
                try:
                    bark_url = _validate_outbound_url(raw_bark)
                    bark_obj = build_bark_fallback_payload(msg, push_payload)
                    data = json.dumps(bark_obj, ensure_ascii=False).encode("utf-8")
                    bark_status, _bark_body, _bark_headers = request_pinned(
                        bark_url, method="POST", data=data,
                        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "Poster/1.0"},
                        timeout=8, allow_private=_allow_private_outbound(),
                    )
                    if bark_status >= 400:
                        raise RuntimeError(f"HTTP {bark_status}")
                except Exception as exc:
                    logger.warning("Critical Bark fallback failed: %s", exc)

        return {"sent": sent, "failed": failed, "pruned": pruned}

    def send_device_test(self, dev_id: str) -> dict[str, Any]:
        ch_type = "webpush"
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT channel_type FROM devices WHERE id=?", (dev_id,)).fetchone()
            if row and row["channel_type"]:
                ch_type = str(row["channel_type"])
        summary = (
            "APNs 原生推送通道连接正常，点开可查看实时富文本与数据卡片。"
            if ch_type == "apns"
            else "Web Push 通道连接正常，点开可查看实时富文本与数据卡片。"
        )
        test_msg = {
            "id": 0,
            "card_key": f"test-{dev_id}",
            "channel": "default",
            "title": "Poster 推送测试",
            "summary": summary,
            "icon": "/assets/icon-192.png",
            "level": "active",
            "badge": self.unread_count(),
        }
        return self._deliver_web_push(test_msg, [dev_id], False)

    # ---------- Background Scheduler, TTL, Retention & Orphan Media GC ----------
    def gc_orphan_media(
        self,
        *,
        min_age_seconds: float = 300.0,
        ttl_seconds: float | None = None,
        burn_after_read_seconds: float | None = None,
        max_mb: float | None = None,
    ) -> int:
        """Delete orphan, read-burned, TTL-expired, or over-quota /media/<hash>.<ext> files."""
        media_dir = self.db.path.parent / "media"
        if not media_dir.is_dir():
            return 0
        now = time.time()
        if ttl_seconds is None:
            try:
                ttl_seconds = max(0.0, float(os.getenv("POSTER_MEDIA_TTL_SECONDS", "0")))
            except ValueError:
                ttl_seconds = 0.0
        if burn_after_read_seconds is None:
            try:
                burn_after_read_seconds = max(0.0, float(os.getenv("POSTER_MEDIA_BURN_AFTER_READ_SECONDS", "0")))
            except ValueError:
                burn_after_read_seconds = 0.0
        if max_mb is None:
            try:
                max_mb = max(0.0, float(os.getenv("POSTER_MEDIA_MAX_MB", "1024")))
            except ValueError:
                max_mb = 1024.0

        entries: list[tuple[os.DirEntry[str], float, int]] = []
        try:
            with os.scandir(media_dir) as it:
                for entry in it:
                    if not entry.is_file() or ".tmp." in entry.name:
                        continue
                    try:
                        st = entry.stat()
                        entries.append((entry, float(st.st_mtime), int(st.st_size)))
                    except OSError:
                        continue
        except OSError:
            return 0
        if not entries:
            return 0

        referenced: set[str] = set()
        protected: set[str] = set()
        read_burn_ready: set[str] = set()
        read_blocked: set[str] = set()
        with self.db.tx(write=False) as conn:
            for r in conn.execute("SELECT id, is_read, pinned, starred, updated_at, icon, image, images_json, body, blocks_json FROM messages"):
                mid = int(r["id"])
                is_prot = bool(r["pinned"]) or bool(r["starred"])
                is_unread = not bool(r["is_read"])
                grace_start = self._read_grace.get(mid)
                in_read_grace = (grace_start is not None) and ((now - grace_start) < burn_after_read_seconds)
                found: set[str] = set()
                for col_val in (r["icon"], r["image"], r["images_json"], r["body"], r["blocks_json"]):
                    if col_val:
                        found.update(_MEDIA_REF_RE.findall(str(col_val)))
                for fname in found:
                    referenced.add(fname)
                    if is_prot:
                        protected.add(fname)
                    if is_unread or in_read_grace:
                        read_blocked.add(fname)
                    else:
                        read_burn_ready.add(fname)
            for sr in conn.execute("SELECT payload_json FROM scheduled_pushes WHERE status IN ('pending', 'processing')"):
                if sr[0]:
                    for fname in _MEDIA_REF_RE.findall(str(sr[0])):
                        referenced.add(fname)
                        protected.add(fname)

        if len(self._read_grace) > 512:
            self._read_grace = {k: v for k, v in self._read_grace.items() if (now - v) < 3600}

        removed = 0
        survivors: list[tuple[os.DirEntry[str], float, int]] = []
        for entry, mtime, fsize in entries:
            age = now - mtime
            if age < min_age_seconds:
                survivors.append((entry, mtime, fsize))
                continue
            fname = entry.name
            should_delete = False
            if fname not in referenced:
                should_delete = True
            elif fname not in protected:
                if ttl_seconds > 0 and age >= ttl_seconds:
                    should_delete = True
                elif (
                    burn_after_read_seconds > 0
                    and fname in read_burn_ready
                    and fname not in read_blocked
                    and age >= burn_after_read_seconds
                ):
                    should_delete = True

            if should_delete:
                try:
                    os.unlink(entry.path)
                    removed += 1
                    continue
                except OSError:
                    pass
            survivors.append((entry, mtime, fsize))

        if max_mb > 0 and survivors:
            max_bytes = int(max_mb * 1024 * 1024)
            total_bytes = sum(sz for _, _, sz in survivors)
            if total_bytes > max_bytes:
                evictable = sorted(
                    [(e, mt, sz) for (e, mt, sz) in survivors if e.name not in protected and (now - mt) >= min_age_seconds],
                    key=lambda x: x[1],
                )
                for entry, _, fsize in evictable:
                    if total_bytes <= max_bytes:
                        break
                    try:
                        os.unlink(entry.path)
                        total_bytes -= fsize
                        removed += 1
                    except OSError:
                        pass
        return removed

    def _delete_message_rows(self, conn, rows) -> int:
        purged = 0
        for r in rows:
            conn.execute("DELETE FROM messages WHERE id=?", (r["id"],))
            conn.execute("DELETE FROM messages_fts WHERE rowid=?", (r["id"],))
            if r["card_key"]:
                conn.execute("DELETE FROM card_history WHERE card_key=?", (r["card_key"],))
            purged += 1
        return purged

    def process_due_tasks(self) -> dict[str, int]:
        now = time.time()
        dispatched = 0
        purged = 0
        with self.db.tx(write=True) as conn:
            due = conn.execute(
                "SELECT * FROM scheduled_pushes WHERE status='pending' AND run_at<=? ORDER BY run_at ASC LIMIT 20",
                (now,),
            ).fetchall()
            due_list = [dict(r) for r in due]
            for item in due_list:
                conn.execute("UPDATE scheduled_pushes SET status='processing' WHERE id=?", (item["id"],))
        for item in due_list:
            try:
                raw_obj = json.loads(item["payload_json"])
                if isinstance(raw_obj, dict) and "__poster_meta__" in raw_obj and "payload" in raw_obj:
                    meta = raw_obj.get("__poster_meta__") or {}
                    scope = str(meta.get("channel_scope") or "")
                    sched_source = str(meta.get("source") or "scheduled")
                    payload = raw_obj["payload"]
                else:
                    scope = ""
                    sched_source = "scheduled"
                    payload = raw_obj
                self.push(payload, channel_scope=scope, source=sched_source)
                with self.db.tx(write=True) as conn:
                    conn.execute("UPDATE scheduled_pushes SET status='sent' WHERE id=?", (item["id"],))
                dispatched += 1
            except Exception as exc:
                with self.db.tx(write=True) as conn:
                    conn.execute(
                        "UPDATE scheduled_pushes SET status='failed', last_error=? WHERE id=?",
                        (str(exc)[:240], item["id"]),
                    )

        with self.db.tx(write=True) as conn:
            expired = conn.execute(
                "SELECT id, card_key FROM messages WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            ).fetchall()
            purged += self._delete_message_rows(conn, expired)

            ret_channels = conn.execute(
                "SELECT id, retention_days FROM channels WHERE retention_days > 0"
            ).fetchall()
            for ch in ret_channels:
                cutoff = now - int(ch["retention_days"]) * 86400
                stale = conn.execute(
                    "SELECT id, card_key FROM messages WHERE channel_id=? AND kind='message' AND pinned=0 AND created_at <= ?",
                    (ch["id"], cutoff),
                ).fetchall()
                purged += self._delete_message_rows(conn, stale)

            conn.execute(
                "DELETE FROM scheduled_pushes WHERE status IN ('sent', 'failed') AND created_at < ?",
                (now - 7 * 86400,),
            )

            unread = self.unread_count(conn) if purged else -1
        if purged:
            self.hub.publish("badge_sync", {"unread": unread, "channels": self.list_channels()})
        if purged or (now - self._last_media_gc >= 600.0):
            self._last_media_gc = now
            self.gc_orphan_media()
        return {"dispatched": dispatched, "purged": purged}

    def _next_wakeup_delay(self) -> float:
        now = time.time()
        next_ts: float | None = None
        try:
            with self.db.tx(write=False) as conn:
                r1 = conn.execute(
                    "SELECT MIN(run_at) FROM scheduled_pushes WHERE status='pending'"
                ).fetchone()[0]
                if r1 is not None:
                    next_ts = float(r1)
                r2 = conn.execute(
                    "SELECT MIN(expires_at) FROM messages WHERE expires_at > 0"
                ).fetchone()[0]
                if r2 is not None:
                    next_ts = min(next_ts, float(r2)) if next_ts is not None else float(r2)
                has_ret = conn.execute(
                    "SELECT 1 FROM channels WHERE retention_days > 0 LIMIT 1"
                ).fetchone()
                if has_ret:
                    ret_due = now + 60.0
                    next_ts = min(next_ts, ret_due) if next_ts is not None else ret_due
        except Exception:
            return 5.0
        if next_ts is None:
            return 60.0
        return max(0.2, min(60.0, next_ts - now))

    def _background_loop(self) -> None:
        while not self._stop.is_set():
            with self._bg_cond:
                gen_before = self._bg_gen
            try:
                self.process_due_tasks()
            except Exception:
                logger.exception("Background task loop error")
            if self._stop.is_set():
                break
            delay = self._next_wakeup_delay()
            with self._bg_cond:
                if not self._stop.is_set() and self._bg_gen == gen_before:
                    self._bg_cond.wait(timeout=delay)

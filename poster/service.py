"""Core domain service: Poster push v1 parsing, Live Cards, SSE hub & async delivery."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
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
try:
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None  # type: ignore[assignment]

from .apns import (
    APNsConfig,
    close_apns_clients,
    normalize_apns_env,
    normalize_apns_token,
    redact_apns_payload_for_relay,
    send_apns_push,
)
from .auth import AuthManager
from .db import PosterDB
from .device_models import is_specific_device_name, normalize_device_name
from .hpke_crypto import (
    HPKE_ALG_ID,
    encrypt_apns_alert_payload,
    normalize_e2e_key_id,
    normalize_e2e_public_key,
)
from .outbound import request_pinned, validate_outbound_port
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
    build_live_activity_payload,
    surface_state_hash,
    build_web_push_payload,
    derive_summary as _derive_summary,
    is_forbidden_ip as _is_forbidden_ip,
    normalize_actions as _normalize_actions,
    normalize_bilingual_block as _normalize_bilingual_block,
    normalize_blocks as _normalize_blocks,
    normalize_single_block as _normalize_single_block,
    VALID_LOG_LEVELS as _VALID_LOG_LEVELS,
    VALID_STATUS_POINTS as _VALID_STATUS_POINTS,
    normalize_channel_icon as _normalize_channel_icon,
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
_MEDIA_REF_RE = re.compile(r"/media/([a-f0-9]{16,64}\.(?:png|jpe?g|webp|gif|avif))")

# 定时任务两阶段投递：先认领为 processing，再投递、回写终态；last_error 暂存认领时间戳。
_SCHED_CLAIM_PREFIX = "processing:"
_STALE_PROCESSING_SECONDS = 60.0
# 撤销会话：按令牌 exp 过滤、按保留期清理，后台循环定期执行。
_REVOKED_RETENTION_DAYS = 90.0
_REVOKED_PRUNE_INTERVAL = 3600.0
_REVOKED_EXP_COLUMNS = ("exp", "expires_at", "exp_at")


_LITE_V2_PREVIEW_TYPES = frozenset({"hero_kpi", "rings", "stat_grid", "status_strip", "gauge", "bar_stack"})


def _slim_blocks_for_list(blocks: list[dict[str, Any]] | None) -> tuple[list[dict[str, Any]], bool]:
    """Project only lightweight preview blocks (up to 3 metrics + 1 progress, or up to 2 lightweight v2 blocks) for lite=1 list responses."""
    if not blocks:
        return [], False
    slim: list[dict[str, Any]] = []
    truncated = False
    has_metrics = False
    has_progress = False
    v2_preview_count = 0
    for blk in blocks:
        btype = blk.get("type")
        if blk.get("display") == "detail":
            truncated = True
            continue
        if btype == "metrics" and not has_metrics and isinstance(blk.get("items"), list):
            items = blk["items"]
            if len(items) > 3:
                truncated = True
            slim.append({"type": "metrics", "items": items[:3]})
            has_metrics = True
        elif btype == "progress" and not has_progress:
            slim.append(blk)
            has_progress = True
        elif btype in _LITE_V2_PREVIEW_TYPES and v2_preview_count < 2:
            slim.append(blk)
            v2_preview_count += 1
        else:
            truncated = True
    return slim, truncated


def _apply_single_block_patch(
    cur: dict[str, Any],
    patch: dict[str, Any],
    *,
    default_tone: str,
    allow_row: bool,
) -> dict[str, Any] | None:
    if _to_bool(patch.get("remove"), False):
        return None
    btype = str(cur.get("type") or "")
    # 1. chart 增量追加数据点（1Hz 滑动窗口，避免重传完整数组）
    if btype == "chart" and isinstance(patch.get("append"), dict):
        updated = dict(cur)
        append_map = patch["append"]
        latest_map = patch.get("latest") if isinstance(patch.get("latest"), dict) else {}
        new_series: list[dict[str, Any]] = []
        for sr in cur.get("series") or []:
            srec = dict(sr)
            skey = str(srec.get("key") or "")
            if skey in append_map:
                raw_v = append_map[skey]
                if not isinstance(raw_v, bool) and isinstance(raw_v, (int, float)):
                    vals = list(srec.get("values") or [])
                    vals.append(round(float(raw_v), 4))
                    if len(vals) > LIMITS["max_chart_points"]:
                        vals = vals[-LIMITS["max_chart_points"] :]
                    srec["values"] = vals
            if skey in latest_map and latest_map[skey] is not None:
                srec["latest"] = _sanitize_single_line(latest_map[skey], 24)
            new_series.append(srec)
        updated["series"] = new_series
        if isinstance(patch.get("footer_stats"), list):
            norm_tmp = _normalize_single_block(
                {"type": "stat_grid", "items": patch["footer_stats"]},
                default_tone=default_tone,
                allow_row=False,
            )
            if norm_tmp and norm_tmp.get("items"):
                updated["footer_stats"] = norm_tmp["items"][:4]
        return updated

    # 2. log_tail 增量追加日志行
    if btype == "log_tail" and isinstance(patch.get("append_lines"), list):
        updated = dict(cur)
        lines = list(cur.get("lines") or [])
        for ln in patch["append_lines"]:
            if isinstance(ln, str):
                txt = _sanitize_single_line(ln, 240)
                if txt:
                    lines.append({"level": "info", "text": txt})
            elif isinstance(ln, dict):
                txt = _sanitize_single_line(ln.get("text") or "", 240)
                if not txt:
                    continue
                lv = _sanitize_single_line(ln.get("level") or "info", 10).lower()
                if lv not in _VALID_LOG_LEVELS:
                    lv = "info"
                lrec: dict[str, Any] = {"level": lv, "text": txt}
                ts = _sanitize_single_line(ln.get("ts") or "", 20)
                if ts:
                    lrec["ts"] = ts
                lines.append(lrec)
        updated["lines"] = lines[-LIMITS["max_log_lines"] :]
        return updated

    # 3. status_strip 增量追加单个心跳点
    if btype == "status_strip" and patch.get("append_point") is not None:
        updated = dict(cur)
        pt = _sanitize_single_line(patch.get("append_point"), 12).lower()
        pt = pt if pt in _VALID_STATUS_POINTS else "empty"
        pts = list(cur.get("points") or [])
        pts.append(pt)
        updated["points"] = pts[-LIMITS["max_status_points"] :]
        if patch.get("uptime") is not None:
            updated["uptime"] = _sanitize_single_line(patch.get("uptime"), 24)
        if patch.get("latency") is not None:
            updated["latency"] = _sanitize_single_line(patch.get("latency"), 24)
        return updated

    # 4. 整块字段合并 / 替换（保留原有 type 与 id）
    merged_raw = dict(cur)
    for k, v in patch.items():
        if k not in ("remove",):
            merged_raw[k] = v
    merged_raw.setdefault("type", btype)
    norm = _normalize_single_block(merged_raw, default_tone=default_tone, allow_row=allow_row)
    return norm if norm is not None else cur


def _apply_block_patches(
    blocks: list[dict[str, Any]],
    raw_patches: Any,
    *,
    default_tone: str,
) -> list[dict[str, Any]]:
    if not isinstance(raw_patches, list) or not raw_patches:
        return blocks
    result = [dict(b) for b in blocks]
    for raw_p in raw_patches[: LIMITS["max_blocks"]]:
        if not isinstance(raw_p, dict):
            continue
        pid = _sanitize_single_line(raw_p.get("id") or "", LIMITS["block_id"])
        if not pid:
            continue
        matched = False
        for i, cur in enumerate(result):
            if cur.get("id") == pid:
                updated = _apply_single_block_patch(cur, raw_p, default_tone=default_tone, allow_row=True)
                if updated is None:
                    result.pop(i)
                else:
                    result[i] = updated
                matched = True
                break
            if cur.get("type") == "row" and isinstance(cur.get("items"), list):
                row_items = list(cur["items"])
                for j, child in enumerate(row_items):
                    if isinstance(child, dict) and child.get("id") == pid:
                        updated_child = _apply_single_block_patch(child, raw_p, default_tone=default_tone, allow_row=False)
                        if updated_child is None:
                            row_items.pop(j)
                            if not row_items:
                                result.pop(i)
                            else:
                                new_row = dict(cur)
                                new_row["items"] = row_items
                                result[i] = new_row
                        else:
                            row_items[j] = updated_child
                            new_row = dict(cur)
                            new_row["items"] = row_items
                            result[i] = new_row
                        matched = True
                        break
                if matched:
                    break
        if not matched and not _to_bool(raw_p.get("remove"), False) and len(result) < LIMITS["max_blocks"]:
            norm_new = _normalize_single_block(raw_p, default_tone=default_tone, allow_row=True)
            if norm_new is not None:
                result.append(norm_new)
    return result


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
    validate_outbound_port(port, allow_private=False)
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


_NAMED_TZ_FALLBACK_OFFSETS: dict[str, int] = {
    "Asia/Shanghai": 8 * 3600,
    "Asia/Chongqing": 8 * 3600,
    "Asia/Hong_Kong": 8 * 3600,
    "Asia/Taipei": 8 * 3600,
    "Asia/Singapore": 8 * 3600,
    "Asia/Tokyo": 9 * 3600,
    "Asia/Seoul": 9 * 3600,
    "UTC": 0,
    "Etc/UTC": 0,
}


def _resolve_quiet_tz(tz_override: str = ""):
    tz_name = (tz_override or os.getenv("POSTER_TZ") or os.getenv("TZ") or "").strip()
    if not tz_name:
        return None
    if ZoneInfo is not None:
        try:
            return ZoneInfo(tz_name)
        except Exception as exc:
            logger.debug("Invalid ZoneInfo %r, falling back: %s", tz_name, exc)
    if tz_name in _NAMED_TZ_FALLBACK_OFFSETS:
        return timezone(timedelta(seconds=_NAMED_TZ_FALLBACK_OFFSETS[tz_name]))
    m = re.fullmatch(r"(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?", tz_name, flags=re.IGNORECASE)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hrs = int(m.group(2))
        mins = int(m.group(3) or 0)
        if hrs <= 14 and mins < 60:
            return timezone(timedelta(seconds=sign * (hrs * 3600 + mins * 60)))
    return None


def _in_quiet_window(
    start_hhmm: str,
    end_hhmm: str,
    now_ts: float | None = None,
    *,
    tz_name: str = "",
) -> bool:
    if not (_HHMM_RE.match(start_hhmm or "") and _HHMM_RE.match(end_hhmm or "")):
        return False
    if start_hhmm == end_hhmm:
        return False
    ts = now_ts or time.time()
    tz = _resolve_quiet_tz(tz_name)
    if tz is not None:
        now_hm = datetime.fromtimestamp(ts, tz=tz).strftime("%H:%M")
    else:
        now_hm = time.strftime("%H:%M", time.localtime(ts))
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


# 队列满时这些事件必须保留（删除/关闭/会话吊销关系到客户端状态一致性）。
_CRITICAL_SSE_EVENTS = frozenset({"close", "message_delete", "session_revoked"})


class SSEHub:
    # 满队列淘汰必须串行化：多个生产者同时淘汰会互相覆盖队列内容。
    # 仅使用 queue.Queue 的公开 API，不再触碰 mutex/_queue/unfinished_tasks/not_empty。
    _evict_lock = threading.Lock()

    def __init__(self, max_subscribers: int = 64, queue_size: int = 64):
        self._lock = threading.Lock()
        self._subs: list[queue.Queue[tuple[str, dict[str, Any]]]] = []
        self._owners: dict[int, int | None] = {}
        self._users: dict[int, int | None] = {}
        self._sessions: dict[int, str] = {}
        self._max = max_subscribers
        self._queue_size = queue_size
        self._seq = 0

    def next_event_id(self) -> int:
        """Return a process-wide monotonic SSE event id (used by Last-Event-ID resync)."""
        with self._lock:
            self._seq += 1
            return self._seq

    def subscribe(
        self,
        owner_key_id: int | None = None,
        *,
        user_id: int | None = None,
        session_id: str = "",
    ) -> queue.Queue[tuple[str, dict[str, Any]]]:
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=self._queue_size)
        with self._lock:
            while len(self._subs) >= self._max:
                old = self._subs.pop(0)
                self._owners.pop(id(old), None)
                self._users.pop(id(old), None)
                self._sessions.pop(id(old), None)
                self._put(old, "close", {})
            self._subs.append(q)
            self._owners[id(q)] = owner_key_id
            self._users[id(q)] = int(user_id) if user_id and int(user_id) > 0 else None
            if session_id:
                self._sessions[id(q)] = str(session_id)
        return q

    def unsubscribe(self, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)
            self._owners.pop(id(q), None)
            self._users.pop(id(q), None)
            self._sessions.pop(id(q), None)

    def owner_ids(self) -> list[int]:
        """当前订阅者涉及的所有信箱 owner（管理端订阅者不计入）。"""
        with self._lock:
            return sorted({int(o) for o in self._owners.values() if o is not None})

    @staticmethod
    def _put(q: queue.Queue[tuple[str, dict[str, Any]]], event: str, data: dict[str, Any]) -> bool:
        item = (event, data)
        try:
            q.put_nowait(item)
            return True
        except queue.Full:
            pass
        # 队列已满：在 SSEHub 级锁的保护下，只用公开 API 淘汰最旧的非关键事件。
        # close / message_delete 为关键事件，优先保留；满队列且全为关键事件时
        # 只能丢弃最旧的关键事件，并记录 warning 便于排查丢事件。
        with SSEHub._evict_lock:
            try:
                q.put_nowait(item)
                return True
            except queue.Full:
                pass
            drained: list[tuple[str, dict[str, Any]]] = []
            while True:
                try:
                    it = q.get_nowait()
                except queue.Empty:
                    break
                q.task_done()
                drained.append(it)
            if not drained:
                # 订阅者刚好取空了队列，直接投递即可。
                try:
                    q.put_nowait(item)
                    return True
                except queue.Full:
                    return False
            drop_idx: int | None = None
            for i, (ev, _) in enumerate(drained):
                if ev not in _CRITICAL_SSE_EVENTS:
                    drop_idx = i
                    break
            if drop_idx is None:
                if event not in _CRITICAL_SSE_EVENTS:
                    # 队列全为关键事件时，普通事件不能挤掉它们：原样放回并丢弃新事件。
                    for it in drained:
                        try:
                            q.put_nowait(it)
                        except queue.Full:
                            break
                    return False
                logger.warning(
                    "SSE subscriber queue full of critical events; dropping oldest critical event to admit %s",
                    event,
                )
                drop_idx = 0
            del drained[drop_idx]
            for it in drained:
                try:
                    q.put_nowait(it)
                except queue.Full:  # 理论上不会发生：净腾出了一个槽位。
                    break
            try:
                q.put_nowait(item)
                return True
            except queue.Full:
                return False

    def publish(
        self,
        event: str,
        data: dict[str, Any],
        owner_key_id: int | None = None,
        *,
        user_id: int | None = None,
        session_id: str = "",
        admin_only: bool = False,
        broadcast: bool = False,
    ) -> None:
        """支持按 session_id、user_id、owner_key_id 与全量广播定向推送。"""
        with self._lock:
            if session_id:
                targets = [q for q in self._subs if self._sessions.get(id(q)) == session_id]
            elif broadcast:
                targets = list(self._subs)
            elif user_id is not None and int(user_id) > 0:
                uid = int(user_id)
                targets = [
                    q for q in self._subs
                    if self._users.get(id(q)) == uid
                    or (owner_key_id is not None and self._owners.get(id(q)) == int(owner_key_id))
                    or (self._owners.get(id(q)) is None and self._users.get(id(q)) is None)
                ]
            elif admin_only or owner_key_id is None:
                targets = [q for q in self._subs if self._owners.get(id(q)) is None]
            else:
                # 定向事件同时发给管理端订阅者（管理端本就可见全部信箱）。
                # 对 v2 Passkey 会话连接，跳过已被 sync_delta 覆盖的重复 message_* 旧帧（带宽与解码减半）。
                skip_v2_dup = event in ("message_new", "message_update", "message_delete")
                targets = [
                    q for q in self._subs
                    if self._owners.get(id(q)) in (None, int(owner_key_id))
                    and not (skip_v2_dup and self._sessions.get(id(q)))
                ]
        if not targets:
            return
        if isinstance(data, dict) and not isinstance(data, _EncodedSSEPayload):
            data = _EncodedSSEPayload(data, _encode_sse_frame(event, data))
        for q in targets:
            self._put(q, event, data)

    def close_all(self) -> None:
        with self._lock:
            targets = list(self._subs)
        for q in targets:
            self._put(q, "close", {})

    def active_count(self) -> int:
        with self._lock:
            return len(self._subs)


class _EncodedSSEPayload(dict):
    """dict 子类：携带一次性预编码的 SSE wire bytes，多设备扇出零重复 json.dumps 且完全兼容 dict 读取。"""

    __slots__ = ("_wire_bytes",)

    def __init__(self, data: dict[str, Any], wire_bytes: bytes):
        super().__init__(data)
        self._wire_bytes = wire_bytes


def _encode_sse_frame(event: str, payload: dict[str, Any]) -> bytes:
    wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if event == "sync_delta" and payload.get("seq"):
        event_id = int(payload["seq"])
        return f"id: {event_id}\nevent: {event}\ndata: {wire}\n\n".encode("utf-8")
    return f"event: {event}\ndata: {wire}\n\n".encode("utf-8")


class _BoundedThreadPool:
    """Bounded wrapper around ThreadPoolExecutor that caps total in-flight + queued tasks."""

    def __init__(self, *, max_workers: int, max_pending: int, thread_name_prefix: str):
        self.max_workers = max(1, int(max_workers))
        self.max_pending = max(self.max_workers, int(max_pending))
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix=thread_name_prefix,
        )
        self._sem = threading.BoundedSemaphore(self.max_pending)
        self._lock = threading.Lock()
        self._in_flight = 0
        self._dropped = 0
        self._prefix = thread_name_prefix

    def submit(self, fn, /, *args, **kwargs) -> Future:
        if not self._sem.acquire(blocking=False):
            with self._lock:
                self._dropped += 1
                dropped_cnt = self._dropped
            logger.warning(
                "Thread pool %s overloaded (limit=%d, dropped=%d); rejecting background task",
                self._prefix,
                self.max_pending,
                dropped_cnt,
            )
            fut: Future = Future()
            fut.set_exception(RuntimeError(f"Thread pool {self._prefix} overloaded"))
            return fut

        with self._lock:
            self._in_flight += 1

        def _wrapped():
            try:
                return fn(*args, **kwargs)
            finally:
                with self._lock:
                    self._in_flight = max(0, self._in_flight - 1)
                self._sem.release()

        try:
            return self._executor.submit(_wrapped)
        except Exception:
            with self._lock:
                self._in_flight = max(0, self._in_flight - 1)
            self._sem.release()
            raise

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "max_workers": self.max_workers,
                "max_pending": self.max_pending,
                "in_flight": self._in_flight,
                "dropped": self._dropped,
            }

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self._executor.shutdown(wait=wait, cancel_futures=cancel_futures)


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
        env_secret = os.getenv("POSTER_SESSION_SECRET", "").strip()
        if env_secret and len(env_secret) < 16:
            logger.warning("POSTER_SESSION_SECRET 长度不足 16，已忽略并回退到数据库 session_secret")
            env_secret = ""
        raw_secret = env_secret or db.get_setting("session_secret", "")
        self.auth = AuthManager(
            db,
            raw_secret.encode("utf-8") if raw_secret else b"poster-fallback-secret",
            hub=self.hub,
            on_keys_changed=self._invalidate_keys_cache,
        )
        # 独立派生回源令牌签名密钥，与用户会话 Cookie / JWT 密钥密码学隔离
        self._hydrate_secret = hmac.new(
            self.auth.session_secret,
            b"poster-hydrate-signing-key-v2",
            hashlib.sha256,
        ).digest()
        self._hydrate_lock = threading.Lock()
        self._consumed_hydrate_tokens: dict[str, int] = {}
        self._badge_sync_lock = threading.Lock()
        self._badge_sync_pending: dict[int, tuple[int, str]] = {}
        self._badge_sync_timers: dict[int, threading.Timer] = {}
        self.started_at = time.time()
        self._send_web_push = web_push_sender or send_web_push
        self._send_apns_push = apns_sender or send_apns_push
        self._apns_config = apns_config if apns_config is not None else APNsConfig.from_env()
        self._pool = _BoundedThreadPool(max_workers=4, max_pending=128, thread_name_prefix="poster-push")
        self._http_pool = _BoundedThreadPool(max_workers=8, max_pending=256, thread_name_prefix="poster-http")
        self._settings_lock = threading.Lock()
        self._settings_cache: dict[str, str] = {}
        self._channels_cache_lock = threading.Lock()
        self._channels_cache: dict[int | None, tuple[float, list[dict[str, Any]]]] = {}
        self._keys_lock = threading.Lock()
        self._keys_cache: dict[str, dict[str, Any]] | None = None
        self._key_last_flushed: dict[int, float] = {}
        self._device_seen_lock = threading.Lock()
        self._device_seen_flushed: dict[str, float] = {}
        self._stop = threading.Event()
        self._bg_cond = threading.Condition()
        self._bg_gen = 0
        self._last_media_gc = 0.0
        self._read_grace: dict[int, float] = {}
        self._read_grace_lock = threading.Lock()
        self._revoked_lock = threading.Lock()
        self._revoked_jtis: set[str] = set()
        self._revoked_exp_col: str = ""
        self._last_revoked_prune = time.time()
        self._bg_thread: threading.Thread | None = None

        try:
            self.consolidate_user_secondary_key_mailboxes()
        except Exception as exc:
            logger.warning("Failed to consolidate user secondary key mailboxes: %s", exc)

        try:
            with self.db.tx(write=False) as _conn:
                cols = {str(r[1]) for r in _conn.execute("PRAGMA table_info(revoked_sessions)").fetchall()}
                self._revoked_exp_col = next((c for c in _REVOKED_EXP_COLUMNS if c in cols), "")
                now = time.time()
                cutoff = now - _REVOKED_RETENTION_DAYS * 86400.0
                if self._revoked_exp_col:
                    col = self._revoked_exp_col
                    rows = _conn.execute(
                        f"SELECT jti FROM revoked_sessions WHERE ({col} > 0 AND {col} > ?) "
                        f"OR ({col} <= 0 AND revoked_at >= ?)",
                        (now, cutoff),
                    ).fetchall()
                else:
                    # 旧库没有 exp 列：用撤销时间 + 保留期近似令牌有效期来过滤。
                    rows = _conn.execute(
                        "SELECT jti FROM revoked_sessions WHERE revoked_at >= ?", (cutoff,)
                    ).fetchall()
                self._revoked_jtis = {str(r[0]) for r in rows}
        except Exception as exc:
            logger.debug("Failed to load revoked sessions: %s", exc)
        self._recover_stuck_scheduled_pushes()

        if start_background:
            self._bg_thread = threading.Thread(target=self._background_loop, name="poster-bg", daemon=True)
            self._bg_thread.start()

    def _recover_stuck_scheduled_pushes(self, *, stale_only: bool = False) -> None:
        """把卡在 processing 的超时任务恢复为 pending（绝不永久标 sent）。

        启动调用（stale_only=False）无条件恢复：此时所有 processing 必然是上一进程
        崩溃残留，哪怕认领时间戳很新也必须重投。后台循环调用（stale_only=True）只
        恢复超过 _STALE_PROCESSING_SECONDS 的任务，避免碰正在投递中的任务。

        恢复时保留/补写认领标记，使 process_due_tasks 对这些任务做幂等检测：崩溃可能
        发生在 push() 成功之后、状态回写 sent 之前，此时重启不能重复通知。
        """
        now = time.time()
        if self._stop.is_set() or getattr(self.db, "_closed", False):
            return 0
        try:
            with self.db.tx(write=True) as conn:
                stuck = conn.execute(
                    "SELECT id, last_error FROM scheduled_pushes WHERE status='processing'"
                ).fetchall()
                recovered = 0
                for row in stuck:
                    claim = str(row["last_error"] or "")
                    started = 0.0
                    if claim.startswith(_SCHED_CLAIM_PREFIX):
                        try:
                            started = float(claim[len(_SCHED_CLAIM_PREFIX):])
                        except (TypeError, ValueError):
                            started = 0.0
                    if stale_only and started and now - started < _STALE_PROCESSING_SECONDS:
                        continue
                    conn.execute(
                        "UPDATE scheduled_pushes SET status='pending', last_error=? "
                        "WHERE id=? AND status='processing'",
                        (
                            claim if claim.startswith(_SCHED_CLAIM_PREFIX)
                            else f"{_SCHED_CLAIM_PREFIX}{now}",
                            row["id"],
                        ),
                    )
                    recovered += 1
                if recovered:
                    logger.info("Recovered %d interrupted scheduled push(es) to pending", recovered)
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
        self.db.set_setting(key, value)
        with self._settings_lock:
            self._settings_cache[key] = value

    def apns_status(self) -> dict[str, Any]:
        return {
            "configured": self._apns_config.is_configured,
            "mode": self._apns_config.delivery_mode,
            "default_env": self._apns_config.default_env,
            "critical_alerts": self._apns_config.critical_alerts_enabled,
        }

    # ---------- Session epoch & revocation ----------
    def session_epoch(self) -> int:
        try:
            return max(1, int(self.get_setting("session_epoch", "1")))
        except (TypeError, ValueError):
            return 1

    def bump_session_epoch(self) -> int:
        """自增 settings.session_epoch，令所有已签发会话令牌立即失效，返回新 epoch。

        与逐条撤销 jti 不同，这是全局注销：不依赖令牌 exp，也无需枚举 jti。
        """
        with self._settings_lock:
            raw = self.db.get_setting("session_epoch", "1")
            try:
                cur = max(1, int(raw))
            except (TypeError, ValueError):
                cur = 1
            new_epoch = cur + 1
            self.db.set_setting("session_epoch", str(new_epoch))
            self._settings_cache["session_epoch"] = str(new_epoch)
        return new_epoch

    def is_jti_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        with self._revoked_lock:
            if jti in self._revoked_jtis:
                return True
        now = time.time()
        cutoff = now - _REVOKED_RETENTION_DAYS * 86400.0
        try:
            with self.db.tx(write=False) as conn:
                if self._revoked_exp_col:
                    col = self._revoked_exp_col
                    hit = conn.execute(
                        f"SELECT 1 FROM revoked_sessions WHERE jti=? "
                        f"AND (({col} > 0 AND {col} > ?) OR ({col} <= 0 AND revoked_at >= ?))",
                        (jti, now, cutoff),
                    ).fetchone()
                else:
                    hit = conn.execute(
                        "SELECT 1 FROM revoked_sessions WHERE jti=? AND revoked_at >= ?",
                        (jti, cutoff),
                    ).fetchone()
        except Exception as exc:
            logger.debug("Failed to check revoked session: %s", exc)
            return False
        if hit:
            with self._revoked_lock:
                self._revoked_jtis.add(jti)
            return True
        return False

    def revoke_session_jti(self, jti: str, exp: float | None = None) -> None:
        """撤销单个会话 jti；exp 为令牌过期时间（可选），供按 exp 过滤/清理。"""
        if not jti:
            return
        now = time.time()
        with self.db.tx(write=True) as conn:
            if self._revoked_exp_col:
                col = self._revoked_exp_col
                conn.execute(
                    f"INSERT OR IGNORE INTO revoked_sessions(jti, revoked_at, {col}) VALUES (?,?,?)",
                    (jti, now, float(exp) if exp else 0.0),
                )
            else:
                conn.execute(
                    "INSERT OR IGNORE INTO revoked_sessions(jti, revoked_at) VALUES (?,?)",
                    (jti, now),
                )
        with self._revoked_lock:
            self._revoked_jtis.add(jti)

    def prune_revoked_sessions(self, max_age_days: float = _REVOKED_RETENTION_DAYS) -> int:
        """清理令牌已过期或超过保留期的撤销记录，并同步内存集合；返回删除条数。"""
        now = time.time()
        cutoff = now - max(0.0, float(max_age_days)) * 86400.0
        try:
            with self.db.tx(write=True) as conn:
                if self._revoked_exp_col:
                    col = self._revoked_exp_col
                    where = f"({col} > 0 AND {col} <= ?) OR ({col} <= 0 AND revoked_at < ?)"
                    params: tuple[Any, ...] = (now, cutoff)
                else:
                    where = "revoked_at < ?"
                    params = (cutoff,)
                stale = [
                    str(r[0])
                    for r in conn.execute(
                        f"SELECT jti FROM revoked_sessions WHERE {where}", params
                    ).fetchall()
                ]
                conn.execute(f"DELETE FROM revoked_sessions WHERE {where}", params)
        except Exception:
            logger.exception("Failed to prune revoked sessions")
            return 0
        if stale:
            with self._revoked_lock:
                self._revoked_jtis.difference_update(stale)
        return len(stale)

    def shutdown(self) -> None:
        self._stop.set()
        with self._badge_sync_lock:
            for t in self._badge_sync_timers.values():
                t.cancel()
            self._badge_sync_timers.clear()
            self._badge_sync_pending.clear()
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
        exp = float(rec.get("expires_at") or 0)
        if exp > 0 and now > exp:
            return None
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

    def resolve_mailbox_owner_id(self, key_rec: dict[str, Any] | None) -> int:
        """将同一 Passkey 账号下创建的多个推送密钥统一路由至该账号主信箱（primary_key_id）。

        - Passkey 用户（push_keys.user_id > 0）在「设置 → 密钥管理」创建的任意副密钥，
          推送内容均归属该用户主信箱，确保本人 App 收件箱/实时卡/SSE/APNs 实时可见，
          且删除副密钥时仅吊销令牌、不会误删主信箱消息；
        - 未绑定账号的传统设备密钥（user_id == 0）保持按自身 key_id 独立隔离，完全兼容旧语义。
        """
        if not key_rec:
            return self.default_owner_key_id()
        key_id = int(key_rec["id"])
        uid = int(key_rec.get("user_id") or 0)
        if uid <= 0:
            return key_id
        cache = self._load_keys_cache()
        same_user_ids = [
            int(k["id"])
            for k in cache.values()
            if int(k.get("user_id") or 0) == uid
        ]
        return min(same_user_ids) if same_user_ids else key_id

    def consolidate_user_secondary_key_mailboxes(self) -> int:
        """一次性归并 Passkey 用户副密钥历史遗留的孤立消息/实时卡到该用户主信箱。"""
        moved = 0
        with self.db.tx(write=True) as conn:
            rows = conn.execute(
                "SELECT id, user_id FROM push_keys WHERE user_id > 0 ORDER BY user_id ASC, id ASC"
            ).fetchall()
            primary_by_user: dict[int, int] = {}
            secondary_pairs: list[tuple[int, int]] = []
            for r in rows:
                uid = int(r["user_id"])
                kid = int(r["id"])
                if uid not in primary_by_user:
                    primary_by_user[uid] = kid
                elif kid != primary_by_user[uid]:
                    secondary_pairs.append((kid, primary_by_user[uid]))
            for sec_id, pri_id in secondary_pairs:
                cur = conn.execute(
                    "UPDATE messages SET owner_key_id=? "
                    "WHERE owner_key_id=? AND ("
                    "card_key IS NULL OR card_key='' OR card_key NOT IN ("
                    "SELECT card_key FROM messages WHERE owner_key_id=? AND card_key IS NOT NULL AND card_key!=''"
                    "))",
                    (pri_id, sec_id, pri_id),
                )
                moved += int(cur.rowcount or 0)
                conn.execute("UPDATE card_history SET owner_key_id=? WHERE owner_key_id=?", (pri_id, sec_id))
                conn.execute("UPDATE OR IGNORE devices SET owner_key_id=? WHERE owner_key_id=?", (pri_id, sec_id))
                conn.execute(
                    "UPDATE OR IGNORE live_activity_tokens SET owner_key_id=? WHERE owner_key_id=?",
                    (pri_id, sec_id),
                )
                conn.execute("UPDATE sync_events SET owner_key_id=? WHERE owner_key_id=?", (pri_id, sec_id))
        if moved > 0:
            logger.info("Consolidated %d messages/cards from secondary user keys into primary mailboxes", moved)
        return moved

    def list_push_keys(self) -> list[dict[str, Any]]:
        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM push_keys ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]

    def attach_push_key_usage_stats(self, keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """为每把推送密钥附带按实际发件密钥（sent_key_id）统计的发送总数与使用过的频道明细。"""
        if not keys:
            return []
        key_ids = [int(k.get("id") or 0) for k in keys if int(k.get("id") or 0) > 0]
        by_key: dict[int, list[dict[str, Any]]] = {}
        totals: dict[int, int] = {}
        if key_ids:
            placeholders = ",".join("?" for _ in key_ids)
            now = time.time()
            with self.db.tx(write=False) as conn:
                rows = conn.execute(
                    f"""
                    SELECT
                        sent_key_id,
                        channel_id,
                        COUNT(*) AS total_count,
                        SUM(CASE WHEN kind='message' AND is_read=0 AND level != 'passive' THEN 1 ELSE 0 END) AS unread_count,
                        MAX(updated_at) AS last_sent_at
                    FROM messages
                    WHERE sent_key_id IN ({placeholders})
                      AND (expires_at = 0 OR expires_at > ?)
                    GROUP BY sent_key_id, channel_id
                    ORDER BY last_sent_at DESC, total_count DESC
                    """,
                    [*key_ids, now],
                ).fetchall()
            for r in rows:
                kid = int(r["sent_key_id"] or 0)
                cnt = int(r["total_count"] or 0)
                totals[kid] = totals.get(kid, 0) + cnt
                by_key.setdefault(kid, []).append({
                    "channel_id": str(r["channel_id"] or "default"),
                    "count": cnt,
                    "unread": int(r["unread_count"] or 0),
                    "last_sent_at": float(r["last_sent_at"] or 0.0),
                })
        out: list[dict[str, Any]] = []
        for k in keys:
            item = dict(k)
            kid = int(item.get("id") or 0)
            item["sent_count"] = totals.get(kid, 0)
            item["used_channels"] = by_key.get(kid, [])
            out.append(item)
        return out

    @staticmethod
    def normalize_channel_scope(raw_scope: str) -> str:
        raw = str(raw_scope or "").strip()
        if not raw:
            return ""
        seen: set[str] = set()
        parts: list[str] = []
        for piece in raw.split(","):
            slug = _SAFE_SLUG_RE.sub("-", piece.strip()).strip("-").lower()[:48]
            if slug and slug not in seen:
                seen.add(slug)
                parts.append(slug)
            if len(parts) >= 20:
                break
        return ",".join(parts)[:240]

    @classmethod
    def parse_channel_scopes(cls, raw_scope: str) -> list[str]:
        norm = cls.normalize_channel_scope(raw_scope)
        return [p for p in norm.split(",") if p] if norm else []

    @classmethod
    def scope_allows_channel(cls, channel_scope: str, channel: str, parent_channel: str = "") -> bool:
        scopes = cls.parse_channel_scopes(channel_scope)
        if not scopes:
            return True
        ch = (channel or "").strip().lower()
        pch = (parent_channel or "").strip().lower()
        return (ch in scopes) or (bool(pch) and pch in scopes)

    @classmethod
    def scope_allows_channel_tx(cls, conn, channel_scope: str, channel_id: str) -> bool:
        scopes = cls.parse_channel_scopes(channel_scope)
        if not scopes:
            return True
        cur_id = (channel_id or "").strip().lower()
        visited: set[str] = set()
        while cur_id and cur_id not in visited:
            visited.add(cur_id)
            if cur_id in scopes:
                return True
            row = conn.execute("SELECT parent_id FROM channels WHERE id=?", (cur_id,)).fetchone()
            cur_id = str(row["parent_id"] or "").strip().lower() if row else ""
        return False

    def create_push_key(self, name: str, channel_scope: str = "", expires_at: float = 0.0) -> dict[str, Any]:
        token = "pst_" + secrets.token_urlsafe(18)
        init_secret_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        now = time.time()
        clean_scope = self.normalize_channel_scope(channel_scope)
        exp_val = max(0.0, float(expires_at or 0.0))
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "INSERT INTO push_keys(name, token, channel_scope, device_secret_hash, created_at, expires_at) VALUES (?,?,?,?,?,?)",
                ((name or "新密钥").strip()[:60] or "新密钥", token, clean_scope, init_secret_hash, now, exp_val),
            )
            row = dict(conn.execute("SELECT * FROM push_keys WHERE id=?", (cur.lastrowid,)).fetchone())
        self._invalidate_keys_cache()
        return row

    def issue_hydrate_token(self, message_id: int, owner_key_id: int, *, ttl_seconds: int = 90) -> str:
        """签发单消息短期零知识回源令牌（使用独立派生密钥，默认 90s、上限 300s，支持单次核销）。"""
        mid = int(message_id)
        owner = int(owner_key_id)
        if mid <= 0 or owner <= 0:
            return ""
        exp = int(time.time()) + max(30, min(300, int(ttl_seconds)))
        nonce = secrets.token_hex(4)
        body = f"{exp:x}.{mid:x}.{owner:x}.{nonce}"
        sig = hmac.new(
            self._hydrate_secret,
            f"poster-hydrate-v2:{body}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()[:24]
        return f"pht_{body}.{sig}"

    def verify_hydrate_token(self, token: str, expected_message_id: int, *, consume: bool = False) -> int | None:
        """核验单消息短期零知识回源令牌，成功返回 owner_key_id，失败返回 None。consume=True 时单次核销防重放。"""
        raw = str(token or "").strip()
        if not raw.startswith("pht_"):
            return None
        parts = raw[4:].split(".")
        if len(parts) != 5:
            return None
        exp_hex, mid_hex, owner_hex, nonce_hex, provided_sig = parts
        if not nonce_hex or len(nonce_hex) > 16:
            return None
        try:
            exp = int(exp_hex, 16)
            mid = int(mid_hex, 16)
            owner = int(owner_hex, 16)
        except ValueError:
            return None
        now_i = int(time.time())
        if mid <= 0 or owner <= 0 or mid != int(expected_message_id) or exp < now_i:
            return None
        body = f"{exp_hex}.{mid_hex}.{owner_hex}.{nonce_hex}"
        expected_sig = hmac.new(
            self._hydrate_secret,
            f"poster-hydrate-v2:{body}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()[:24]
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None
        if consume:
            with self._hydrate_lock:
                if len(self._consumed_hydrate_tokens) >= 4096:
                    self._consumed_hydrate_tokens = {
                        k: v for k, v in self._consumed_hydrate_tokens.items() if v >= now_i
                    }
                    if len(self._consumed_hydrate_tokens) >= 4096:
                        # Drop oldest entries if still saturated under burst
                        for k in list(self._consumed_hydrate_tokens.keys())[:1024]:
                            self._consumed_hydrate_tokens.pop(k, None)
                if raw in self._consumed_hydrate_tokens:
                    return None
                self._consumed_hydrate_tokens[raw] = exp
        return owner

    def delete_push_key(self, key_id: int, *, user_id: int | None = None) -> bool:
        key_owner_uid = 0
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT id, user_id FROM push_keys WHERE id=?", (key_id,)).fetchone()
            if not row:
                return False
            key_owner_uid = int(row["user_id"] or 0)
            if user_id is not None:
                if key_owner_uid != int(user_id):
                    raise PermissionError("无权删除他人密钥")
                user_primary = conn.execute(
                    "SELECT id FROM push_keys WHERE user_id=? ORDER BY id ASC LIMIT 1",
                    (int(user_id),),
                ).fetchone()
                if user_primary and int(key_id) == int(user_primary["id"]):
                    raise ValueError("不能删除默认推送密钥")
            else:
                if conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0] <= 1:
                    raise ValueError("至少需要保留一个推送密钥")
                default_id = int(
                    conn.execute("SELECT id FROM push_keys ORDER BY id ASC LIMIT 1").fetchone()[0]
                )
                if int(key_id) == default_id:
                    raise ValueError("不能删除默认推送密钥")
                if key_owner_uid > 0:
                    user_primary = conn.execute(
                        "SELECT id FROM push_keys WHERE user_id=? ORDER BY id ASC LIMIT 1",
                        (key_owner_uid,),
                    ).fetchone()
                    if user_primary and int(key_id) == int(user_primary["id"]):
                        raise ValueError("不能删除用户的默认主推送密钥，请先删除或注销该用户")
            # 删除信箱前先清理其全部数据，避免孤儿消息，以及默认 key 改指后历史泄露。
            msg_ids = [
                int(r[0])
                for r in conn.execute("SELECT id FROM messages WHERE owner_key_id=?", (key_id,)).fetchall()
            ]
            conn.execute("DELETE FROM messages WHERE owner_key_id=?", (key_id,))
            for mid in msg_ids:
                conn.execute("DELETE FROM messages_fts WHERE rowid=?", (mid,))
            for table in ("card_history", "devices", "live_activity_tokens", "media_owners"):
                conn.execute(f"DELETE FROM {table} WHERE owner_key_id=?", (key_id,))
            conn.execute("DELETE FROM channels WHERE owner_key_id=? AND id != 'default'", (key_id,))
            # 优先走 owner_key_id 索引直删（O(log N)），仅对旧库 owner_key_id=0 遗留行做兼容兜底。
            conn.execute("DELETE FROM scheduled_pushes WHERE owner_key_id=?", (key_id,))
            for sr in conn.execute("SELECT id, payload_json FROM scheduled_pushes WHERE owner_key_id=0").fetchall():
                try:
                    obj = json.loads(str(sr["payload_json"] or "{}"))
                    meta = obj.get("__poster_meta__") if isinstance(obj, dict) else None
                    if isinstance(meta, dict) and int(meta.get("owner_key_id") or 0) == int(key_id):
                        conn.execute("DELETE FROM scheduled_pushes WHERE id=?", (sr["id"],))
                except (TypeError, ValueError):
                    continue
            conn.execute("DELETE FROM push_keys WHERE id=?", (key_id,))
        self._invalidate_keys_cache()
        if key_owner_uid > 0:
            self.auth.invalidate_user_cache(key_owner_uid)
        return True

    _MEDIA_URL_RE = re.compile(r"/media/([a-f0-9]{16,64}\.(?:png|jpg|webp|gif))")

    def record_media_owner(self, filename: str, owner_key_id: int | None) -> None:
        if not filename or owner_key_id is None or int(owner_key_id) <= 0:
            return
        with self.db.tx(write=True) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO media_owners(filename, owner_key_id, created_at) VALUES (?,?,?)",
                (str(filename), int(owner_key_id), time.time()),
            )

    def _record_message_media_owners_tx(
        self,
        conn,
        msg: dict[str, Any],
        owner_key_id: int,
        *,
        images_json: str | None = None,
        blocks_json: str | None = None,
    ) -> None:
        mid = int(msg.get("id") or 0)
        parts = [
            str(msg.get("icon") or ""),
            str(msg.get("image") or ""),
            str(msg.get("body") or ""),
            images_json if images_json is not None else json.dumps(msg.get("images") or [], ensure_ascii=False),
            blocks_json if blocks_json is not None else json.dumps(msg.get("blocks") or [], ensure_ascii=False),
        ]
        fnames = set(_MEDIA_REF_RE.findall("\n".join(parts)))
        if mid > 0:
            conn.execute("DELETE FROM message_media WHERE message_id=?", (mid,))
            if fnames:
                conn.executemany(
                    "INSERT OR IGNORE INTO message_media(filename, message_id) VALUES (?,?)",
                    [(fn, mid) for fn in fnames],
                )
        if owner_key_id <= 0 or not fnames:
            return
        now = time.time()
        conn.executemany(
            "INSERT OR IGNORE INTO media_owners(filename, owner_key_id, created_at) VALUES (?,?,?)",
            [(fn, int(owner_key_id), now) for fn in fnames],
        )

    def can_access_media(
        self,
        filename: str,
        owner_key_id: int | None,
        *,
        is_legacy_admin: bool = False,
    ) -> bool:
        if is_legacy_admin:
            return True
        with self.db.tx(write=False) as conn:
            owners = [
                int(r[0])
                for r in conn.execute(
                    "SELECT owner_key_id FROM media_owners WHERE filename=?",
                    (str(filename),),
                ).fetchall()
            ]
            if not owners:
                # 公共全局频道图标允许所有已登录用户读取；多用户 Passkey 模式下拒绝无归属孤儿媒体跨信箱访问。
                ch_row = conn.execute(
                    "SELECT 1 FROM channels WHERE owner_key_id=0 AND icon=? LIMIT 1",
                    (f"/media/{filename}",),
                ).fetchone()
                if ch_row is not None:
                    return True
                return self.auth.user_count() <= 1
            if owner_key_id is not None and int(owner_key_id) in owners:
                return True
            # 若作为公共全局频道（owner_key_id=0）图标引用，允许所有已登录用户读取。
            ch_row = conn.execute(
                "SELECT 1 FROM channels WHERE owner_key_id=0 AND icon=? LIMIT 1",
                (f"/media/{filename}",),
            ).fetchone()
            return ch_row is not None

    # ---------- Channels ----------
    @staticmethod
    def _rollup_channel_stats(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach direct_unread/direct_active_unread/direct_total/direct_live_cards and roll up sub-channel counts up to all ancestors (up to 3 levels)."""
        by_id: dict[str, dict[str, Any]] = {}
        out: list[dict[str, Any]] = []
        for raw in items:
            item = dict(raw)
            item.setdefault("parent_id", "")
            item.setdefault("icon_locked", 0)
            u = int(item.get("unread") or 0)
            au = int(item.get("active_unread") or 0)
            t = int(item.get("total") or 0)
            lc = int(item.get("live_cards") or 0)
            item["direct_unread"] = u
            item["direct_active_unread"] = au
            item["direct_total"] = t
            item["direct_live_cards"] = lc
            item["unread"] = u
            item["active_unread"] = au
            item["total"] = t
            item["live_cards"] = lc
            out.append(item)
            by_id[str(item["id"])] = item
        for item in out:
            seen = {str(item["id"])}
            pid = str(item.get("parent_id") or "")
            while pid and pid in by_id and pid not in seen:
                seen.add(pid)
                ancestor = by_id[pid]
                ancestor["unread"] += item["direct_unread"]
                ancestor["active_unread"] += item["direct_active_unread"]
                ancestor["total"] += item["direct_total"]
                ancestor["live_cards"] += item["direct_live_cards"]
                pid = str(ancestor.get("parent_id") or "")
        return out

    _MAX_GLOBAL_CHANNELS = 200
    _MAX_CHANNEL_DEPTH = 3

    def _load_channel_parent_map(self, conn) -> dict[str, str]:
        rows = conn.execute("SELECT id, parent_id FROM channels").fetchall()
        return {str(r["id"]): str(r["parent_id"] or "") for r in rows}

    def _channel_depth(self, parent_map: dict[str, str], cid: str) -> int:
        depth = 1
        seen = {cid}
        cur = parent_map.get(cid, "")
        while cur and cur in parent_map and cur not in seen:
            seen.add(cur)
            depth += 1
            cur = parent_map.get(cur, "")
        return depth

    def _channel_subtree_height(self, parent_map: dict[str, str], cid: str) -> int:
        children_by_parent: dict[str, list[str]] = {}
        for node, pid in parent_map.items():
            if pid:
                children_by_parent.setdefault(pid, []).append(node)
        max_h = 1
        stack = [(cid, 1)]
        seen = {cid}
        while stack:
            node, h = stack.pop()
            if h > max_h:
                max_h = h
            for child in children_by_parent.get(node, ()):
                if child not in seen:
                    seen.add(child)
                    stack.append((child, h + 1))
        return max_h

    def _channel_subtree_ids(self, conn, channel_id: str) -> list[str]:
        parent_map = self._load_channel_parent_map(conn)
        children_by_parent: dict[str, list[str]] = {}
        for node, pid in parent_map.items():
            if pid:
                children_by_parent.setdefault(pid, []).append(node)
        result = [channel_id]
        seen = {channel_id}
        queue = [channel_id]
        while queue:
            cur = queue.pop(0)
            for child in children_by_parent.get(cur, ()):
                if child not in seen:
                    seen.add(child)
                    result.append(child)
                    queue.append(child)
        return result

    def ensure_channel(
        self,
        conn,
        channel_id: str,
        display_name: str = "",
        *,
        parent_id: str = "",
        parent_display: str = "",
        parent_icon: str = "",
        parent_color: str = "",
        icon: str = "",
        icon_force: bool = False,
        color: str = "",
        allow_mutate_existing: bool = True,
        owner_key_id: int | None = None,
        default_show_in_inbox: bool = True,
    ) -> dict[str, Any]:
        clean_parent = ""
        parent_row: dict[str, Any] | None = None
        if parent_id and parent_id != channel_id and channel_id != "default":
            clean_parent = _SAFE_SLUG_RE.sub("-", parent_id.strip()).strip("-").lower()[:48]
            if clean_parent and clean_parent != channel_id:
                parent_row = self.ensure_channel(
                    conn,
                    clean_parent,
                    parent_display or clean_parent,
                    icon=parent_icon,
                    icon_force=icon_force,
                    color=parent_color,
                    allow_mutate_existing=allow_mutate_existing,
                    owner_key_id=owner_key_id,
                    default_show_in_inbox=default_show_in_inbox,
                )
                parent_map = self._load_channel_parent_map(conn)
                # 最多三级分类：若父级本身已是三级分类，则回退至其父级（作为三级兄弟）。
                if self._channel_depth(parent_map, clean_parent) >= self._MAX_CHANNEL_DEPTH:
                    fallback_parent = str(parent_row.get("parent_id") or "")
                    if fallback_parent and fallback_parent != channel_id:
                        clean_parent = fallback_parent
                        parent_row = self.ensure_channel(
                            conn,
                            clean_parent,
                            clean_parent,
                            allow_mutate_existing=allow_mutate_existing,
                            owner_key_id=owner_key_id,
                            default_show_in_inbox=default_show_in_inbox,
                        )
                    else:
                        clean_parent = ""
                        parent_row = None
            else:
                clean_parent = ""

        clean_display = (display_name or "").strip()[:48]
        norm_icon = _normalize_channel_icon(icon, default="") if icon else ""
        norm_color = color if color in VALID_TONES else ""

        row = conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone()
        if row:
            rec = dict(row)
            updates: list[str] = []
            params: list[Any] = []
            can_fill_defaults = allow_mutate_existing
            if (
                not can_fill_defaults
                and owner_key_id is not None
                and not int(rec.get("icon_locked") or 0)
                and channel_id != "default"
            ):
                # 非默认密钥仅可为「无人共享且仍为默认占位」的自有频道补齐首次中文名/图标，
                # 绝不覆写已配置的非默认名称/图标，也绝不修改其他信箱在用的频道。
                subtree = self._channel_subtree_ids(conn, channel_id)
                ph = ",".join("?" for _ in subtree)
                other_row = conn.execute(
                    f"SELECT 1 FROM messages WHERE channel_id IN ({ph}) AND owner_key_id != ? LIMIT 1",
                    (*subtree, int(owner_key_id)),
                ).fetchone()
                can_fill_defaults = other_row is None

            # 仅允许管理员或默认信箱密钥在推送时覆写已有全局频道的父级/图标，
            # 防止任意自注册或普通推送密钥篡改全局频道图标或强行解锁 icon_locked。
            if allow_mutate_existing:
                if clean_parent and not str(rec.get("parent_id") or "") and channel_id != "default":
                    pmap = self._load_channel_parent_map(conn)
                    if self._channel_depth(pmap, clean_parent) + self._channel_subtree_height(pmap, channel_id) <= self._MAX_CHANNEL_DEPTH:
                        updates.append("parent_id=?")
                        params.append(clean_parent)
                if norm_icon and (icon_force or not int(rec.get("icon_locked") or 0)) and rec.get("icon") != norm_icon:
                    updates.append("icon=?")
                    params.append(norm_icon)
                    if icon_force:
                        updates.append("icon_locked=0")
            elif can_fill_defaults:
                if norm_icon and rec.get("icon") in ("", "📌") and rec.get("icon") != norm_icon:
                    updates.append("icon=?")
                    params.append(norm_icon)

            if can_fill_defaults and channel_id != "default":
                default_names = {"", channel_id}
                if "." in channel_id:
                    default_names.add(channel_id.rsplit(".", 1)[-1])
                if clean_display and clean_display not in default_names and rec.get("name") in default_names:
                    updates.append("name=?")
                    params.append(clean_display)
                if (
                    norm_color
                    and not int(rec.get("icon_locked") or 0)
                    and rec.get("color") in ("", "accent")
                    and rec.get("color") != norm_color
                ):
                    updates.append("color=?")
                    params.append(norm_color)
            if (
                default_show_in_inbox
                and not int(rec.get("show_in_inbox", 1))
                and not int(rec.get("inbox_locked") or 0)
            ):
                # 实时卡自动创建的隐藏频道（inbox_locked=0）在首次收到普通消息时自动恢复收件箱可见，
                # 用户手工关闭的隐藏频道（inbox_locked=1）绝不覆写。
                updates.append("show_in_inbox=1")
            if updates:
                params.append(channel_id)
                conn.execute(f"UPDATE channels SET {', '.join(updates)} WHERE id=?", params)
                rec = dict(conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone())
            if default_show_in_inbox and rec.get("parent_id"):
                seen_inb = {channel_id}
                anc_pid = str(rec.get("parent_id") or "")
                while anc_pid and anc_pid not in seen_inb:
                    seen_inb.add(anc_pid)
                    a_row = conn.execute(
                        "SELECT id, parent_id, show_in_inbox, inbox_locked FROM channels WHERE id=?",
                        (anc_pid,),
                    ).fetchone()
                    if not a_row:
                        break
                    if not int(a_row["show_in_inbox"]) and not int(a_row["inbox_locked"] or 0):
                        conn.execute("UPDATE channels SET show_in_inbox=1 WHERE id=?", (anc_pid,))
                    anc_pid = str(a_row["parent_id"] or "")
            # 子分类未配置免打扰时段时沿父链向上继承最近祖先的免打扰配置（三级 → 二级 → 一级）。
            if not rec.get("quiet_start") and not rec.get("quiet_end") and rec.get("parent_id"):
                seen_anc = {channel_id}
                cur_pid = str(rec.get("parent_id") or "")
                while cur_pid and cur_pid not in seen_anc:
                    seen_anc.add(cur_pid)
                    p_rec = (
                        parent_row
                        if parent_row and str(parent_row.get("id") or "") == cur_pid
                        else conn.execute("SELECT * FROM channels WHERE id=?", (cur_pid,)).fetchone()
                    )
                    if not p_rec:
                        break
                    if p_rec["quiet_start"] or p_rec["quiet_end"]:
                        rec["effective_quiet_start"] = p_rec["quiet_start"]
                        rec["effective_quiet_end"] = p_rec["quiet_end"]
                        break
                    cur_pid = str(p_rec["parent_id"] or "")
            return rec

        # 全局频道总数上限防护，防止恶意密钥批量推送随机频道名污染全局列表。
        ch_count = int(conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0])
        if ch_count >= self._MAX_GLOBAL_CHANNELS and channel_id != "default":
            fallback = conn.execute("SELECT * FROM channels WHERE id='default'").fetchone()
            if fallback:
                return dict(fallback)

        now = time.time()
        name = (display_name or channel_id).strip()[:48]
        init_icon = norm_icon or "📌"
        init_color = norm_color or (str(parent_row["color"]) if parent_row and parent_row.get("color") in VALID_TONES else "accent")
        init_show_in_inbox = 1 if (default_show_in_inbox or channel_id == "default") else 0
        init_owner = 0 if channel_id == "default" else int(owner_key_id or 0)
        conn.execute(
            "INSERT OR IGNORE INTO channels(id, name, icon, color, show_in_inbox, sort_order, parent_id, icon_locked, inbox_locked, owner_key_id, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,0,?,?)",
            (channel_id, name, init_icon, init_color, init_show_in_inbox, 50, clean_parent, 0, init_owner, now),
        )
        rec = dict(conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone())
        if default_show_in_inbox and rec.get("parent_id"):
            seen_inb = {channel_id}
            anc_pid = str(rec.get("parent_id") or "")
            while anc_pid and anc_pid not in seen_inb:
                seen_inb.add(anc_pid)
                a_row = conn.execute(
                    "SELECT id, parent_id, show_in_inbox, inbox_locked FROM channels WHERE id=?",
                    (anc_pid,),
                ).fetchone()
                if not a_row:
                    break
                if not int(a_row["show_in_inbox"]) and not int(a_row["inbox_locked"] or 0):
                    conn.execute("UPDATE channels SET show_in_inbox=1 WHERE id=?", (anc_pid,))
                anc_pid = str(a_row["parent_id"] or "")
        if not rec.get("quiet_start") and not rec.get("quiet_end") and parent_row:
            rec["effective_quiet_start"] = parent_row.get("quiet_start", "")
            rec["effective_quiet_end"] = parent_row.get("quiet_end", "")
        return rec

    def default_owner_key_id(self) -> int:
        """Mailbox owner used for admin-originated pushes and anonymous reads."""
        cache = self._load_keys_cache()
        if cache:
            return min(int(rec["id"]) for rec in cache.values())
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT id FROM push_keys ORDER BY id ASC LIMIT 1").fetchone()
        return int(row[0]) if row else 0

    def _owner_scoped_snapshot(self, owner_ids: list[int]) -> dict[str, Any]:
        """两次聚合查询构造所有订阅 owner 的未读/频道快照。

        替代原先每个 owner 各做 unread_count() + list_channels() 的 2N 次 DB 查询；
        频道统计按 (channel_id, owner_key_id) 分组，各 owner 只累加自己的消息，
        不会串数据。admin 视图为所有 owner 分组之和，等价于无 owner 过滤的全量查询。
        """
        now = time.time()
        with self.db.tx(write=False) as conn:
            unread_rows = conn.execute(
                "SELECT m.owner_key_id AS owner, COUNT(*) AS n FROM messages m "
                "WHERE m.is_read=0 AND m.kind='message' AND m.level != 'passive' AND (m.expires_at=0 OR m.expires_at>?) "
                "AND COALESCE((SELECT c.show_in_inbox FROM channels c WHERE c.id = m.channel_id), 1) = 1 "
                "GROUP BY m.owner_key_id",
                (now,),
            ).fetchall()
            ch_rows = conn.execute(
                """
                SELECT c.*, m.owner_key_id AS _owner,
                    COALESCE(SUM(CASE WHEN m.is_read=0 AND m.kind='message' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS unread,
                    COALESCE(SUM(CASE WHEN m.is_read=0 AND m.kind='message' AND m.level != 'passive' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS active_unread,
                    COALESCE(SUM(CASE WHEN m.id IS NOT NULL AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS total,
                    COALESCE(SUM(CASE WHEN m.kind='live_card' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS live_cards
                FROM channels c
                LEFT JOIN messages m ON m.channel_id = c.id
                GROUP BY c.id, m.owner_key_id
                ORDER BY c.sort_order ASC, c.created_at ASC
                """,
                (now, now, now, now),
            ).fetchall()

        unread_by_owner = {
            int(r["owner"]): int(r["n"]) for r in unread_rows if r["owner"] is not None
        }
        wanted = {int(o) for o in owner_ids}
        zeros: dict[str, int] = {"unread": 0, "active_unread": 0, "total": 0, "live_cards": 0}
        channel_base: dict[str, dict[str, Any]] = {}
        owner_stats: dict[int, dict[str, dict[str, int]]] = {o: {} for o in wanted}
        admin_stats: dict[str, dict[str, int]] = {}
        for r in ch_rows:
            base = dict(r)
            cid = str(base["id"])
            owner_raw = base.pop("_owner", None)
            stats = {k: int(base.pop(k, 0) or 0) for k in ("unread", "active_unread", "total", "live_cards")}
            channel_base.setdefault(cid, base)
            agg_admin = admin_stats.setdefault(cid, dict(zeros))
            for k, v in stats.items():
                agg_admin[k] += v
            if owner_raw is not None and int(owner_raw) in owner_stats:
                agg_owner = owner_stats[int(owner_raw)].setdefault(cid, dict(zeros))
                for k, v in stats.items():
                    agg_owner[k] += v
        ordered = sorted(
            channel_base.items(),
            key=lambda kv: (
                int(kv[1].get("sort_order") or 0),
                float(kv[1].get("created_at") or 0),
                kv[0],
            ),
        )

        def build(
            stat_map: dict[str, dict[str, int]],
            *,
            isolate_other_owners: bool = False,
            target_owner: int | None = None,
        ) -> list[dict[str, Any]]:
            rolled = self._rollup_channel_stats([dict(base, **stat_map.get(cid, zeros)) for cid, base in ordered])
            if not isolate_other_owners:
                return rolled
            by_id = {str(it["id"]): it for it in rolled}
            other_rolled: dict[str, int] = {}
            for cid, _ in ordered:
                admin_tot = int(admin_stats.get(cid, zeros).get("total", 0))
                own_tot = int(stat_map.get(cid, zeros).get("total", 0))
                other_rolled[cid] = max(0, admin_tot - own_tot)
            for it in rolled:
                cid = str(it["id"])
                direct_other = other_rolled.get(cid, 0)
                if direct_other <= 0:
                    continue
                seen = {cid}
                pid = str(it.get("parent_id") or "")
                while pid and pid in by_id and pid not in seen:
                    seen.add(pid)
                    other_rolled[pid] = other_rolled.get(pid, 0) + direct_other
                    pid = str(by_id[pid].get("parent_id") or "")
            return [
                it
                for it in rolled
                if str(it["id"]) == "default"
                or int(it.get("total") or 0) > 0
                or (target_owner is not None and int(it.get("owner_key_id") or 0) == int(target_owner))
                or (int(it.get("owner_key_id") or 0) == 0 and other_rolled.get(str(it["id"]), 0) == 0)
            ]

        return {
            "unread": {o: unread_by_owner.get(o, 0) for o in wanted},
            "admin_unread": sum(unread_by_owner.values()),
            "channels": {o: build(st, isolate_other_owners=True, target_owner=o) for o, st in owner_stats.items()},
            "admin_channels": build(admin_stats),
        }

    def _publish_owner_scoped(self, event: str, extra: dict[str, Any] | None = None) -> None:
        """全局事件按订阅 owner 分别计算数据后投递；管理端单独收到一份全局事件。"""
        shared = dict(extra or {})
        owners = self.hub.owner_ids()
        snap = self._owner_scoped_snapshot(owners)
        for owner in owners:
            payload = {
                "unread": snap["unread"].get(owner, 0),
                "channels": snap["channels"].get(owner, []),
                **shared,
            }
            self.hub.publish(event, payload, owner_key_id=owner)
        self.hub.publish(
            event,
            {"unread": snap["admin_unread"], "channels": snap["admin_channels"], **shared},
            admin_only=True,
        )

    def _invalidate_channels_cache(self, owner_key_id: int | None = None) -> None:
        with self._channels_cache_lock:
            if owner_key_id is None:
                self._channels_cache.clear()
            else:
                self._channels_cache.pop(int(owner_key_id), None)
                self._channels_cache.pop(None, None)

    def _bump_channels_cache_on_new_message(
        self,
        owner_key_id: int,
        channel_id: str,
        *,
        level: str,
    ) -> list[dict[str, Any]] | None:
        """O(depth<=3) in-memory incremental rollup for high-frequency message inserts without full SQL GROUP BY."""
        now = time.time()
        is_active = level != "passive"
        with self._channels_cache_lock:
            entry = self._channels_cache.get(owner_key_id)
            if not entry or (now - entry[0]) > 30.0:
                self._channels_cache.pop(None, None)
                return None
            cached_list = entry[1]
            by_id = {str(it["id"]): it for it in cached_list}
            if channel_id not in by_id:
                self._channels_cache.pop(owner_key_id, None)
                self._channels_cache.pop(None, None)
                return None
            # Update direct counters on the target channel and rolled-up counters along its ancestor chain.
            target = by_id[channel_id]
            target["direct_total"] = int(target.get("direct_total") or 0) + 1
            target["direct_unread"] = int(target.get("direct_unread") or 0) + 1
            if is_active:
                target["direct_active_unread"] = int(target.get("direct_active_unread") or 0) + 1
            seen: set[str] = set()
            cur_id = channel_id
            while cur_id and cur_id in by_id and cur_id not in seen:
                seen.add(cur_id)
                node = by_id[cur_id]
                node["total"] = int(node.get("total") or 0) + 1
                node["unread"] = int(node.get("unread") or 0) + 1
                if is_active:
                    node["active_unread"] = int(node.get("active_unread") or 0) + 1
                cur_id = str(node.get("parent_id") or "")
            self._channels_cache[owner_key_id] = (now, cached_list)
            self._channels_cache.pop(None, None)
            return [dict(it) for it in cached_list]

    def _bump_channels_cache_on_read_toggle(
        self,
        owner_key_id: int,
        channel_id: str,
        *,
        level: str,
        delta: int,
    ) -> list[dict[str, Any]] | None:
        """O(depth<=3) in-memory unread rollup for read/unread mutations without full SQL GROUP BY."""
        if delta == 0:
            return None
        now = time.time()
        is_active = level != "passive"
        with self._channels_cache_lock:
            entry = self._channels_cache.get(owner_key_id)
            if not entry or (now - entry[0]) > 30.0:
                self._channels_cache.pop(None, None)
                return None
            cached_list = entry[1]
            by_id = {str(it["id"]): it for it in cached_list}
            if channel_id not in by_id:
                self._channels_cache.pop(owner_key_id, None)
                self._channels_cache.pop(None, None)
                return None
            target = by_id[channel_id]
            target["direct_unread"] = max(0, int(target.get("direct_unread") or 0) + delta)
            if is_active:
                target["direct_active_unread"] = max(0, int(target.get("direct_active_unread") or 0) + delta)
            seen: set[str] = set()
            cur_id = channel_id
            while cur_id and cur_id in by_id and cur_id not in seen:
                seen.add(cur_id)
                node = by_id[cur_id]
                node["unread"] = max(0, int(node.get("unread") or 0) + delta)
                if is_active:
                    node["active_unread"] = max(0, int(node.get("active_unread") or 0) + delta)
                cur_id = str(node.get("parent_id") or "")
            self._channels_cache[owner_key_id] = (now, cached_list)
            self._channels_cache.pop(None, None)
            return [dict(it) for it in cached_list]

    def _cached_unread_count(self, owner_key_id: int) -> int | None:
        now = time.time()
        with self._channels_cache_lock:
            entry = self._channels_cache.get(owner_key_id)
            if not entry or (now - entry[0]) > 30.0:
                return None
            return sum(
                int(c.get("direct_active_unread") or 0)
                for c in entry[1]
                if int(c.get("show_in_inbox", 1)) == 1
            )

    @staticmethod
    def _slim_message_for_sync(msg: dict[str, Any]) -> dict[str, Any]:
        """Shrink ordinary message payload for SSE/sync_events to avoid 38KB+ HTML bloat; keep live_card intact."""
        if str(msg.get("kind") or "message") == "live_card":
            return msg
        slim = dict(msg)
        slim_blocks, _ = _slim_blocks_for_list(msg.get("blocks"))
        body_str = str(msg.get("body") or "")
        body_truncated = len(body_str) > 400
        if body_truncated:
            slim["body"] = body_str[:400] + "…"
        if body_truncated or slim_blocks != (msg.get("blocks") or []):
            slim["blocks"] = slim_blocks
            slim["lite"] = True
        slim.pop("history", None)
        return slim

    def list_channels(self, owner_key_id: int | None = None) -> list[dict[str, Any]]:
        now = time.time()
        cache_key = None if owner_key_id is None else int(owner_key_id)
        with self._channels_cache_lock:
            hit = self._channels_cache.get(cache_key)
            if hit is not None and (now - hit[0]) <= 30.0:
                return [dict(it) for it in hit[1]]
        with self.db.tx(write=False) as conn:
            if owner_key_id is None:
                rows = conn.execute(
                    """
                    SELECT
                        c.*,
                        COALESCE(agg.unread, 0) AS unread,
                        COALESCE(agg.active_unread, 0) AS active_unread,
                        COALESCE(agg.total, 0) AS total,
                        COALESCE(agg.live_cards, 0) AS live_cards
                    FROM channels c
                    LEFT JOIN (
                        SELECT
                            channel_id,
                            SUM(CASE WHEN is_read=0 AND kind='message' THEN 1 ELSE 0 END) AS unread,
                            SUM(CASE WHEN is_read=0 AND kind='message' AND level != 'passive' THEN 1 ELSE 0 END) AS active_unread,
                            COUNT(*) AS total,
                            SUM(CASE WHEN kind='live_card' THEN 1 ELSE 0 END) AS live_cards
                        FROM messages
                        WHERE expires_at=0 OR expires_at>?
                        GROUP BY channel_id
                    ) agg ON agg.channel_id = c.id
                    ORDER BY c.sort_order ASC, c.created_at ASC
                    """,
                    [now],
                ).fetchall()
                result = self._rollup_channel_stats([dict(r) for r in rows])
                with self._channels_cache_lock:
                    self._channels_cache[None] = (now, [dict(it) for it in result])
                return result

            rows = conn.execute(
                """
                SELECT
                    c.*,
                    COALESCE(agg.unread, 0) AS unread,
                    COALESCE(agg.active_unread, 0) AS active_unread,
                    COALESCE(agg.total, 0) AS total,
                    COALESCE(agg.live_cards, 0) AS live_cards,
                    COALESCE(agg._other_total, 0) AS _other_total
                FROM channels c
                LEFT JOIN (
                    SELECT
                        channel_id,
                        SUM(CASE WHEN owner_key_id = ? AND is_read=0 AND kind='message' THEN 1 ELSE 0 END) AS unread,
                        SUM(CASE WHEN owner_key_id = ? AND is_read=0 AND kind='message' AND level != 'passive' THEN 1 ELSE 0 END) AS active_unread,
                        SUM(CASE WHEN owner_key_id = ? THEN 1 ELSE 0 END) AS total,
                        SUM(CASE WHEN owner_key_id = ? AND kind='live_card' THEN 1 ELSE 0 END) AS live_cards,
                        SUM(CASE WHEN owner_key_id != ? THEN 1 ELSE 0 END) AS _other_total
                    FROM messages
                    WHERE expires_at=0 OR expires_at>?
                    GROUP BY channel_id
                ) agg ON agg.channel_id = c.id
                ORDER BY c.sort_order ASC, c.created_at ASC
                """,
                [owner_key_id, owner_key_id, owner_key_id, owner_key_id, owner_key_id, now],
            ).fetchall()
            raw_items = [dict(r) for r in rows]
            rolled = self._rollup_channel_stats(raw_items)
            # 同步上卷其他信箱在各频道及子频道下的有效记录数，隐藏仅属于其他信箱的专属频道（含纯实时卡频道）。
            by_id = {str(it["id"]): it for it in rolled}
            other_rolled: dict[str, int] = {str(it["id"]): int(it.pop("_other_total", 0) or 0) for it in rolled}
            for it in rolled:
                cid = str(it["id"])
                direct_other = other_rolled.get(cid, 0)
                if direct_other <= 0:
                    continue
                seen = {cid}
                pid = str(it.get("parent_id") or "")
                while pid and pid in by_id and pid not in seen:
                    seen.add(pid)
                    other_rolled[pid] = other_rolled.get(pid, 0) + direct_other
                    pid = str(by_id[pid].get("parent_id") or "")
            result = [
                it
                for it in rolled
                if str(it["id"]) == "default"
                or int(it.get("total") or 0) > 0
                or int(it.get("owner_key_id") or 0) == int(owner_key_id)
                or (int(it.get("owner_key_id") or 0) == 0 and other_rolled.get(str(it["id"]), 0) == 0)
            ]
            with self._channels_cache_lock:
                self._channels_cache[cache_key] = (now, [dict(it) for it in result])
            return result

    def upsert_channel(
        self,
        payload: dict[str, Any],
        *,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        raw_id = str(payload.get("id") or payload.get("name") or "").strip()
        cid = _SAFE_SLUG_RE.sub("-", raw_id).strip("-").lower()[:48]
        if not cid:
            cid = "ch-" + secrets.token_hex(3)
        name = str(payload.get("name") or cid).strip()[:48]
        icon = _normalize_channel_icon(payload.get("icon"), default="📌")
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

        has_parent_field = "parent_id" in payload
        raw_parent = str(payload.get("parent_id") or "").strip()
        parent_id = _SAFE_SLUG_RE.sub("-", raw_parent).strip("-").lower()[:48] if raw_parent else ""
        if parent_id == cid or cid == "default":
            parent_id = ""

        has_icon_locked_field = "icon_locked" in payload
        icon_locked_explicit = _to_bool(payload.get("icon_locked"), False) if has_icon_locked_field else None

        now = time.time()
        with self.db.tx(write=True) as conn:
            existing_ch = conn.execute(
                "SELECT show_in_inbox, parent_id, icon, icon_locked, inbox_locked, owner_key_id FROM channels WHERE id=?",
                (cid,),
            ).fetchone()
            if cid == "default":
                resolved_owner = 0
            elif existing_ch is not None and int(existing_ch["owner_key_id"] or 0) > 0:
                resolved_owner = int(existing_ch["owner_key_id"])
            elif owner_key_id is not None and int(owner_key_id) > 0:
                resolved_owner = int(owner_key_id)
            else:
                resolved_owner = 0
            if "show_in_inbox" in payload:
                inbox_locked = 1
            elif existing_ch is not None:
                show_in_inbox = int(existing_ch["show_in_inbox"])
                inbox_locked = int(existing_ch["inbox_locked"] or 0)
            else:
                inbox_locked = 0
            if not has_parent_field and existing_ch is not None:
                parent_id = str(existing_ch["parent_id"] or "")

            if parent_id:
                parent_map = self._load_channel_parent_map(conn)
                if parent_id not in parent_map:
                    raise ValueError("指定的父分类不存在")
                # 防环校验：不能将当前分类自身或其任意子孙设为父分类。
                cur = parent_id
                seen_anc = set()
                while cur and cur in parent_map and cur not in seen_anc:
                    if cur == cid:
                        raise ValueError("不能将当前分类的子分类设为父分类")
                    seen_anc.add(cur)
                    cur = parent_map.get(cur, "")
                parent_depth = self._channel_depth(parent_map, parent_id)
                if parent_depth >= self._MAX_CHANNEL_DEPTH:
                    raise ValueError("最多支持三级分类，三级子分类下不能再嵌套")
                sub_height = self._channel_subtree_height(parent_map, cid) if cid in parent_map else 1
                if parent_depth + sub_height > self._MAX_CHANNEL_DEPTH:
                    raise ValueError("该分类下已有子分类，移动后将超过最大三级分类深度")

            if icon_locked_explicit is not None:
                icon_locked = 1 if icon_locked_explicit else 0
            elif "icon" in payload and (existing_ch is None or str(existing_ch["icon"] or "") != icon):
                # 客户端显式修改了频道图标，锁定以防后续外部推送覆盖。
                icon_locked = 1
            elif existing_ch is not None:
                icon_locked = int(existing_ch["icon_locked"] or 0)
            else:
                icon_locked = 0

            conn.execute(
                "INSERT INTO channels(id, name, icon, color, quiet_start, quiet_end, retention_days, show_in_inbox, sort_order, parent_id, icon_locked, inbox_locked, owner_key_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, icon=excluded.icon, color=excluded.color, "
                "quiet_start=excluded.quiet_start, quiet_end=excluded.quiet_end, retention_days=excluded.retention_days, "
                "show_in_inbox=excluded.show_in_inbox, sort_order=excluded.sort_order, parent_id=excluded.parent_id, "
                "icon_locked=excluded.icon_locked, inbox_locked=excluded.inbox_locked, owner_key_id=excluded.owner_key_id",
                (cid, name, icon, color, q_start, q_end, retention, show_in_inbox, sort_order, parent_id, icon_locked, inbox_locked, resolved_owner, now),
            )
            if resolved_owner > 0 and icon.startswith("/media/"):
                for fname in set(self._MEDIA_URL_RE.findall(icon)):
                    conn.execute(
                        "INSERT OR IGNORE INTO media_owners(filename, owner_key_id, created_at) VALUES (?,?,?)",
                        (fname, resolved_owner, now),
                    )
            row = dict(conn.execute("SELECT * FROM channels WHERE id=?", (cid,)).fetchone())
        if retention > 0:
            self._wake_bg()
        self._invalidate_channels_cache(resolved_owner if resolved_owner > 0 else None)
        if resolved_owner > 0:
            self.hub.publish(
                "channel_update",
                {
                    "channel": row,
                    "unread": self.unread_count(owner_key_id=resolved_owner),
                    "channels": self.list_channels(owner_key_id=resolved_owner),
                },
                owner_key_id=resolved_owner,
            )
            self._emit_sync_event(
                owner_key_id=resolved_owner,
                entity_type="channel",
                entity_id=cid,
                op="upsert",
                payload={"channel": row},
            )
        else:
            self._publish_owner_scoped("channel_update", {"channel": row})
            self._emit_sync_event(
                owner_key_id=0,
                entity_type="channel",
                entity_id=cid,
                op="upsert",
                payload={"channel": row},
            )
        return row

    def _delete_channels_core(
        self,
        channel_ids: list[str],
        *,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        """Atomically delete one or more channels (and their full descendant subtrees) in a single transaction."""
        normalized: list[str] = []
        skipped: list[str] = []
        seen_in: set[str] = set()
        for raw_cid in channel_ids:
            cid = str(raw_cid or "").strip()
            if not cid or cid in seen_in:
                continue
            seen_in.add(cid)
            if cid == "default":
                skipped.append("default")
                continue
            normalized.append(cid)

        if not normalized:
            return {
                "ok": True,
                "deleted_roots": [],
                "deleted_channels": [],
                "not_found": [],
                "skipped": skipped,
                "purged_messages": 0,
                "unread": None,
                "channels": None,
            }

        with self.db.tx(write=True) as conn:
            existing_rows = conn.execute(
                f"SELECT id, owner_key_id FROM channels WHERE id IN ({','.join('?' for _ in normalized)})",
                tuple(normalized),
            ).fetchall()
            existing_set = {str(r["id"]) for r in existing_rows}
            found_roots = [cid for cid in normalized if cid in existing_set]
            not_found = [cid for cid in normalized if cid not in existing_set]

            subtree_ids: list[str] = []
            seen_sub: set[str] = set()
            if found_roots:
                parent_map = self._load_channel_parent_map(conn)
                children_by_parent: dict[str, list[str]] = {}
                for node, pid in parent_map.items():
                    if pid:
                        children_by_parent.setdefault(pid, []).append(node)
                for root_cid in found_roots:
                    queue = [root_cid]
                    while queue:
                        cur = queue.pop(0)
                        if cur == "default" or cur in seen_sub:
                            continue
                        seen_sub.add(cur)
                        subtree_ids.append(cur)
                        for child in children_by_parent.get(cur, ()):
                            if child not in seen_sub:
                                queue.append(child)

            purged_messages = 0
            deleted_any = False
            if subtree_ids:
                if owner_key_id is not None and int(owner_key_id) > 0:
                    own_int = int(owner_key_id)
                    msg_rows = []
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        msg_rows.extend(
                            conn.execute(
                                f"SELECT id, card_key, owner_key_id FROM messages WHERE channel_id IN ({ph}) AND owner_key_id=?",
                                (*chunk, own_int),
                            ).fetchall()
                        )
                    purged_messages = self._delete_message_rows(conn, msg_rows)

                    # 一次性批量查出仍被其他信箱占用的子频道，避免 O(N) 逐频道查询。
                    other_holders: dict[str, int] = {}
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        for hr in conn.execute(
                            f"SELECT channel_id, MIN(owner_key_id) AS other_owner FROM messages "
                            f"WHERE channel_id IN ({ph}) AND owner_key_id != ? GROUP BY channel_id",
                            (*chunk, own_int),
                        ).fetchall():
                            other_holders[str(hr["channel_id"])] = int(hr["other_owner"])

                    removable: list[str] = []
                    for sub_cid in subtree_ids:
                        if sub_cid in other_holders:
                            conn.execute(
                                "UPDATE channels SET owner_key_id=? WHERE id=? AND owner_key_id IN (0, ?)",
                                (other_holders[sub_cid], sub_cid, own_int),
                            )
                        else:
                            removable.append(sub_cid)

                    removed_count = 0
                    for i in range(0, len(removable), 400):
                        chunk = removable[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        cur = conn.execute(
                            f"DELETE FROM channels WHERE id IN ({ph}) AND owner_key_id IN (0, ?)",
                            (*chunk, own_int),
                        )
                        removed_count += max(0, int(cur.rowcount or 0))
                    deleted_any = (removed_count > 0) or (purged_messages > 0)
                else:
                    msg_rows = []
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        msg_rows.extend(
                            conn.execute(
                                f"SELECT id, card_key, owner_key_id FROM messages WHERE channel_id IN ({ph})",
                                tuple(chunk),
                            ).fetchall()
                        )
                    purged_messages = self._delete_message_rows(conn, msg_rows)
                    removed_count = 0
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        cur = conn.execute(f"DELETE FROM channels WHERE id IN ({ph})", tuple(chunk))
                        removed_count += max(0, int(cur.rowcount or 0))
                    deleted_any = removed_count > 0

        own_unread: int | None = None
        own_chs: list[dict[str, Any]] | None = None
        if deleted_any:
            self._invalidate_channels_cache(owner_key_id)
            primary_id = found_roots[0] if len(found_roots) == 1 else ",".join(found_roots[:5])
            if owner_key_id is not None and int(owner_key_id) > 0:
                own_int = int(owner_key_id)
                own_unread = self.unread_count(owner_key_id=own_int)
                own_chs = self.list_channels(owner_key_id=own_int)
                self.hub.publish(
                    "channel_update",
                    {
                        "deleted": primary_id,
                        "deleted_channels": subtree_ids,
                        "purged_messages": purged_messages,
                        "unread": own_unread,
                        "channels": own_chs,
                    },
                    owner_key_id=own_int,
                )
                if purged_messages > 0:
                    self.hub.publish(
                        "badge_sync",
                        {
                            "channel": primary_id,
                            "cleared": purged_messages,
                            "unread": own_unread,
                            "channels": own_chs,
                        },
                        owner_key_id=own_int,
                    )
                own_uid = self.auth.user_id_for_owner_key(own_int)
                self.auth.purge_view_history_for_channels(
                    subtree_ids,
                    user_id=own_uid,
                    clear_messages=True,
                    clear_live_cards=True,
                )
                self._emit_sync_event(
                    owner_key_id=own_int,
                    entity_type="channel",
                    entity_id=primary_id,
                    op="delete",
                    payload={"deleted": primary_id, "deleted_channels": subtree_ids, "purged_messages": purged_messages},
                )
            else:
                self._publish_owner_scoped(
                    "channel_update",
                    {
                        "deleted": primary_id,
                        "deleted_channels": subtree_ids,
                        "purged_messages": purged_messages,
                    },
                )
                if purged_messages > 0:
                    self._publish_owner_scoped(
                        "badge_sync", {"channel": primary_id, "cleared": purged_messages}
                    )
                self.auth.purge_view_history_for_channels(subtree_ids, clear_messages=True, clear_live_cards=True)
                self._emit_sync_event(
                    owner_key_id=0,
                    entity_type="channel",
                    entity_id=primary_id,
                    op="delete",
                    payload={"deleted": primary_id, "deleted_channels": subtree_ids, "purged_messages": purged_messages},
                )
        elif owner_key_id is not None and int(owner_key_id) > 0:
            own_int = int(owner_key_id)
            own_unread = self.unread_count(owner_key_id=own_int)
            own_chs = self.list_channels(owner_key_id=own_int)

        return {
            "ok": deleted_any,
            "deleted_roots": found_roots if deleted_any else [],
            "deleted_channels": subtree_ids if deleted_any else [],
            "not_found": not_found,
            "skipped": skipped,
            "purged_messages": purged_messages,
            "unread": own_unread,
            "channels": own_chs,
        }

    def delete_channel(self, channel_id: str, *, owner_key_id: int | None = None) -> bool:
        if channel_id == "default":
            raise ValueError("不能删除默认综合频道")
        res = self._delete_channels_core([channel_id], owner_key_id=owner_key_id)
        return bool(res["ok"])

    def delete_channels_batch(
        self,
        channel_ids: list[str],
        *,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        """Batch-delete multiple channels and all their descendant subtrees in a single atomic transaction."""
        if not isinstance(channel_ids, list):
            raise ValueError("ids 必须为频道 ID 列表")
        cleaned = [str(x or "").strip() for x in channel_ids if str(x or "").strip()]
        if not cleaned:
            raise ValueError("请至少选择一个待删除频道")
        if len(cleaned) > 200:
            raise ValueError("单次最多批量删除 200 个频道")
        res = self._delete_channels_core(cleaned, owner_key_id=owner_key_id)
        # 批量删除对“目标频道已被删除（not_found）”保持幂等成功，避免并发/重复操作报假错。
        return {
            "ok": True,
            "deleted_roots": res["deleted_roots"],
            "deleted_channels": res["deleted_channels"],
            "deleted_count": len(res["deleted_channels"]),
            "not_found": res["not_found"],
            "skipped": res["skipped"],
            "purged_messages": res["purged_messages"],
            "unread": res["unread"],
            "channels": res["channels"],
        }

    def clear_channel_messages(
        self,
        channel_id: str,
        *,
        owner_key_id: int | None = None,
        scope: str | None = None,
        include_live_cards: bool = False,
    ) -> dict[str, Any]:
        """清空指定频道（含其下全部多级子分类）在当前信箱中指定范围的内容。

        scope 取值：
        - "inbox" / "messages": 仅清空普通收件箱消息（kind='message'）
        - "live_cards" / "live" / "live_card": 仅清空实时卡及其历史（kind='live_card'）
        - "all": 清空普通消息与实时卡全部内容
        未显式传 scope 时回退到 include_live_cards 兼容旧调用方。
        """
        cid = str(channel_id or "").strip()
        if not cid:
            raise ValueError("缺少频道标识")
        raw_scope = "" if scope is None else str(scope).strip().lower()
        if not raw_scope:
            resolved_scope = "all" if include_live_cards else "inbox"
        elif raw_scope in ("inbox", "message", "messages"):
            resolved_scope = "inbox"
        elif raw_scope in ("live_cards", "live_card", "live"):
            resolved_scope = "live_cards"
        elif raw_scope == "all":
            resolved_scope = "all"
        else:
            raise ValueError(f"无效的清空范围: {raw_scope}")

        if resolved_scope == "inbox":
            kind_clause = "AND kind='message'"
        elif resolved_scope == "live_cards":
            kind_clause = "AND kind='live_card'"
        else:
            kind_clause = ""

        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            ch_row = conn.execute("SELECT id FROM channels WHERE id=?", (cid,)).fetchone()
            if not ch_row:
                raise ValueError("频道不存在")
            subtree_ids = self._channel_subtree_ids(conn, cid)
            ph = ",".join("?" for _ in subtree_ids)
            rows = conn.execute(
                f"SELECT id, card_key, owner_key_id FROM messages "
                f"WHERE channel_id IN ({ph}) "
                f"AND owner_key_id=? {kind_clause}",
                (*subtree_ids, owner),
            ).fetchall()
            deleted = self._delete_message_rows(conn, rows)
            unread = self.unread_count(conn, owner_key_id=owner)
        if deleted > 0:
            self._invalidate_channels_cache(owner)
        channels = self.list_channels(owner_key_id=owner)
        if deleted > 0:
            self.hub.publish(
                "badge_sync",
                {
                    "unread": unread,
                    "channels": channels,
                    "channel": cid,
                    "scope": resolved_scope,
                    "cleared": deleted,
                },
                owner_key_id=owner,
            )
            own_uid = self.auth.user_id_for_owner_key(owner)
            self.auth.purge_view_history_for_channels(
                subtree_ids,
                user_id=own_uid,
                clear_messages=(resolved_scope in ("inbox", "all")),
                clear_live_cards=(resolved_scope in ("live_cards", "all")),
            )
            self._emit_sync_event(
                owner_key_id=owner,
                entity_type="channel",
                entity_id=cid,
                op="clear",
                payload={"channel": cid, "scope": resolved_scope, "deleted": deleted, "unread": unread},
            )
            self._dispatch_silent_badge_sync(owner, unread)
        return {
            "ok": True,
            "channel": cid,
            "scope": resolved_scope,
            "deleted": deleted,
            "unread": unread,
            "channels": channels,
        }

    # ---------- Devices (Web Push, APNs & App Online Sessions) ----------
    def register_device(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        ch_type = str(payload.get("channel_type") or "").strip().lower()
        if ch_type == "apns" or (not ch_type and payload.get("apns_token")):
            return self._register_apns_device(payload, owner_key_id=owner)
        if ch_type == "app_session":
            return self._register_app_session_device(payload, owner_key_id=owner)

        sub = payload.get("subscription") if isinstance(payload.get("subscription"), dict) else payload
        endpoint = _safe_http_url(sub.get("endpoint"))
        keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
        p256dh = str(keys.get("p256dh") or payload.get("p256dh") or "").strip()
        auth = str(keys.get("auth") or payload.get("auth") or "").strip()
        if not endpoint or not p256dh or not auth:
            raise ValueError("无效的 Web Push 订阅参数")
        name = str(payload.get("name") or "当前设备").strip()[:60] or "当前设备"
        platform = str(payload.get("platform") or "").strip()[:48]
        device_id = str(payload.get("device_id") or "").strip()[:80]
        has_subs = "subscribed_channels" in payload
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id, owner_key_id, subscribed_channels, device_id FROM devices WHERE endpoint=?",
                (endpoint,),
            ).fetchone()
            if existing and int(existing["owner_key_id"] or 0) != owner:
                raise ValueError("该推送端点已属于其他信箱，不能跨信箱绑定")
            if existing:
                dev_id = existing["id"]
                eff_subs = channels_str if has_subs else existing["subscribed_channels"]
                eff_did = device_id or str(existing["device_id"] or "")
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, p256dh=?, auth=?, channel_type='webpush', "
                    "device_id=?, subscribed_channels=?, active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (name, platform, p256dh, auth, eff_did, eff_subs, now, dev_id),
                )
            else:
                dev_id = "dev_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                    "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, muted, active, "
                    "created_at, last_seen_at) "
                    "VALUES (?,?,?,?,?,?,?,'webpush','','','','',?,?,0,1,?,?)",
                    (dev_id, owner, name, platform, endpoint, p256dh, auth, device_id, channels_str, now, now),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _register_app_session_device(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        device_id = str(payload.get("device_id") or "").strip()[:80]
        if not device_id:
            raise ValueError("登记应用设备缺少 device_id")
        name = normalize_device_name(str(payload.get("name") or ""), fallback="Poster 设备")[:60] or "Poster 设备"
        platform = str(payload.get("platform") or "iOS").strip()[:48] or "iOS"
        app_version = str(payload.get("app_version") or "").strip()[:48]
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        endpoint = f"app://{owner}/{device_id}"
        now = time.time()
        with self.db.tx(write=True) as conn:
            # 若同一设备已登记 APNs，仅刷新在线状态与元信息，绝不降级 APNs 通道；
            # 若历史遗留同 device_id 多条记录，优先匹配 production，避免误绑到旧 sandbox 僵尸记录。
            existing_apns = conn.execute(
                "SELECT id FROM devices WHERE owner_key_id=? AND channel_type='apns' AND device_id=? "
                "ORDER BY CASE WHEN apns_env='production' THEN 0 ELSE 1 END, last_seen_at DESC LIMIT 1",
                (owner, device_id),
            ).fetchone()
            if existing_apns:
                dev_id = str(existing_apns["id"])
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, bundle_id=CASE WHEN ?!='' THEN ? ELSE bundle_id END, "
                    "app_version=CASE WHEN ?!='' THEN ? ELSE app_version END, active=1, last_seen_at=? WHERE id=?",
                    (name, platform, bundle_id, bundle_id, app_version, app_version, now, dev_id),
                )
            else:
                existing = conn.execute(
                    "SELECT id, owner_key_id FROM devices WHERE endpoint=? OR (owner_key_id=? AND channel_type='app_session' AND device_id=?)",
                    (endpoint, owner, device_id),
                ).fetchone()
                if existing and int(existing["owner_key_id"] or 0) != owner:
                    raise ValueError("该设备已属于其他信箱")
                if existing:
                    dev_id = str(existing["id"])
                    conn.execute(
                        "UPDATE devices SET name=?, platform=?, bundle_id=CASE WHEN ?!='' THEN ? ELSE bundle_id END, "
                        "app_version=CASE WHEN ?!='' THEN ? ELSE app_version END, active=1, last_seen_at=?, last_error='' WHERE id=?",
                        (name, platform, bundle_id, bundle_id, app_version, app_version, now, dev_id),
                    )
                else:
                    dev_id = "app_" + secrets.token_hex(6)
                    conn.execute(
                        "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                        "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, muted, active, "
                        "created_at, last_seen_at) "
                        "VALUES (?,?,?,?,?,'','','app_session','','',?,?,?,'',0,1,?,?)",
                        (dev_id, owner, name, platform, endpoint, bundle_id, app_version, device_id, now, now),
                    )
            self._cleanup_stale_same_name_app_sessions_tx(conn, owner, name, device_id, dev_id, now)
            if device_id and is_specific_device_name(name):
                conn.execute(
                    "UPDATE user_sessions SET device_name=? WHERE device_id=? AND revoked_at=0 AND device_name!=?",
                    (name, device_id, name),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    @staticmethod
    def _cleanup_stale_same_name_app_sessions_tx(
        conn, owner: int, name: str, current_device_id: str, keep_id: str, now: float
    ) -> None:
        """同信箱同名设备升级/重装生成新 device_id 后，自动清理已无活跃会话或超 24h 未心跳的旧版 app_session 幽灵记录。"""
        clean_name = str(name or "").strip()
        if not clean_name:
            return
        candidates = conn.execute(
            "SELECT id, device_id, last_seen_at FROM devices "
            "WHERE owner_key_id=? AND channel_type='app_session' AND name=? AND id!=?",
            (int(owner), clean_name, str(keep_id)),
        ).fetchall()
        for c in candidates:
            cid = str(c["id"])
            cdid = str(c["device_id"] or "")
            if cdid == current_device_id:
                continue
            last_seen = float(c["last_seen_at"] or 0)
            has_live_sess = bool(
                cdid
                and conn.execute(
                    "SELECT 1 FROM user_sessions WHERE device_id=? AND revoked_at=0 AND expires_at>? LIMIT 1",
                    (cdid, now),
                ).fetchone()
            )
            if (not has_live_sess) or (last_seen > 0 and (now - last_seen) > 86400):
                conn.execute("DELETE FROM devices WHERE id=?", (cid,))

    def _register_apns_device(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        apns_token = normalize_apns_token(str(payload.get("apns_token") or ""))
        apns_env = normalize_apns_env(str(payload.get("apns_env") or ""), default=self._apns_config.default_env)
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        app_version = str(payload.get("app_version") or "").strip()[:48]
        name = normalize_device_name(str(payload.get("name") or ""), fallback="iPhone")[:60] or "iPhone"
        platform = str(payload.get("platform") or "iOS").strip()[:48] or "iOS"
        device_id = str(payload.get("device_id") or "").strip()[:80]
        has_subs = "subscribed_channels" in payload
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        has_enc_key = "enc_pub_key" in payload
        enc_pub_key = normalize_e2e_public_key(str(payload.get("enc_pub_key") or "")) if has_enc_key else ""
        enc_key_id = normalize_e2e_key_id(str(payload.get("enc_key_id") or "")) if has_enc_key else ""
        enc_alg = str(payload.get("enc_alg") or HPKE_ALG_ID).strip()[:48] if enc_pub_key else ""
        if enc_pub_key and not enc_key_id:
            enc_key_id = hashlib.sha256(enc_pub_key.encode("ascii")).hexdigest()[:12]
        if enc_pub_key and enc_alg != HPKE_ALG_ID:
            raise ValueError(f"不支持的设备加密算法：{enc_alg}")
        endpoint = f"apns://{apns_env}/{apns_token}"
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id, owner_key_id, subscribed_channels, device_id, enc_pub_key, enc_key_id, enc_alg FROM devices "
                "WHERE endpoint=? OR (channel_type='apns' AND apns_token=?)",
                (endpoint, apns_token),
            ).fetchone()
            if existing and int(existing["owner_key_id"] or 0) != owner:
                raise ValueError("该 APNs token 已属于其他信箱，不能跨信箱绑定")
            if not existing and device_id:
                # 同一台设备之前仅以 app_session 在线登记过时，原地升级为 apns 通道避免产生重复记录。
                existing = conn.execute(
                    "SELECT id, owner_key_id, subscribed_channels, device_id, enc_pub_key, enc_key_id, enc_alg FROM devices "
                    "WHERE owner_key_id=? AND channel_type='app_session' AND device_id=?",
                    (owner, device_id),
                ).fetchone()
            if existing:
                dev_id = existing["id"]
                eff_subs = channels_str if has_subs else existing["subscribed_channels"]
                eff_did = device_id or str(existing["device_id"] or "")
                eff_pub = enc_pub_key if has_enc_key else str(existing["enc_pub_key"] or "")
                eff_kid = enc_key_id if has_enc_key else str(existing["enc_key_id"] or "")
                eff_alg = enc_alg if has_enc_key else str(existing["enc_alg"] or "")
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, endpoint=?, p256dh='', auth='', channel_type='apns', "
                    "apns_token=?, apns_env=?, bundle_id=?, app_version=?, device_id=?, subscribed_channels=?, "
                    "enc_pub_key=?, enc_key_id=?, enc_alg=?, active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (
                        name, platform, endpoint, apns_token, apns_env, bundle_id, app_version,
                        eff_did, eff_subs, eff_pub, eff_kid, eff_alg, now, dev_id,
                    ),
                )
            else:
                eff_subs = channels_str
                inherited_muted = 0
                eff_pub = enc_pub_key
                eff_kid = enc_key_id
                eff_alg = enc_alg
                if device_id:
                    prev_same_dev = conn.execute(
                        "SELECT subscribed_channels, muted, enc_pub_key, enc_key_id, enc_alg FROM devices "
                        "WHERE owner_key_id=? AND channel_type='apns' AND device_id=? "
                        "ORDER BY last_seen_at DESC LIMIT 1",
                        (owner, device_id),
                    ).fetchone()
                    if prev_same_dev:
                        if not has_subs:
                            eff_subs = str(prev_same_dev["subscribed_channels"] or "")
                        inherited_muted = int(prev_same_dev["muted"] or 0)
                        if not has_enc_key and prev_same_dev["enc_pub_key"]:
                            eff_pub = str(prev_same_dev["enc_pub_key"] or "")
                            eff_kid = str(prev_same_dev["enc_key_id"] or "")
                            eff_alg = str(prev_same_dev["enc_alg"] or "")
                eff_did = device_id
                dev_id = "apns_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                    "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, "
                    "enc_pub_key, enc_key_id, enc_alg, muted, active, created_at, last_seen_at) "
                    "VALUES (?,?,?,?,?,'','','apns',?,?,?,?,?,?,?,?,?,?,1,?,?)",
                    (
                        dev_id, owner, name, platform, endpoint, apns_token, apns_env, bundle_id, app_version,
                        device_id, eff_subs, eff_pub, eff_kid, eff_alg, inherited_muted, now, now,
                    ),
                )
            if eff_did:
                # 同一信箱同一物理设备（device_id）换发新 APNs 令牌或切换环境（sandbox <-> production）后，
                # 立即清理旧 APNs 与占位 app_session 记录，防止旧令牌黑洞堆积与重复投递。
                conn.execute(
                    "DELETE FROM devices WHERE owner_key_id=? AND device_id=? "
                    "AND channel_type IN ('apns', 'app_session') AND id!=?",
                    (owner, eff_did, dev_id),
                )
                if is_specific_device_name(name):
                    conn.execute(
                        "UPDATE user_sessions SET device_name=? WHERE device_id=? AND revoked_at=0 AND device_name!=?",
                        (name, eff_did, name),
                    )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _sanitize_device(self, row: dict[str, Any]) -> dict[str, Any]:
        ch_type = str(row.get("channel_type") or "webpush")
        apns_env = str(row.get("apns_env") or "") if ch_type == "apns" else ""
        apns_token = str(row.get("apns_token") or "") if ch_type == "apns" else ""
        if ch_type == "apns":
            endpoint_host = f"apns.{apns_env or 'production'}"
        elif ch_type == "app_session":
            endpoint_host = "app.sse"
        else:
            endpoint_host = urllib.parse.urlsplit(row["endpoint"]).netloc
        now = time.time()
        last_seen = float(row.get("last_seen_at") or 0)
        is_active = bool(row["active"])
        # app_session 仅在 10 分钟内有心跳视为真实在线，避免离线数天的旧版设备仍显示绿色“在线”。
        if ch_type == "app_session":
            is_online = is_active and last_seen > 0 and (now - last_seen) <= 600
        else:
            is_online = is_active and last_seen > 0 and (now - last_seen) <= 600
        return {
            "id": row["id"],
            "name": normalize_device_name(str(row["name"] or ""), fallback=str(row["name"] or "")),
            "platform": row["platform"],
            "channel_type": ch_type,
            "apns_env": apns_env,
            "app_version": str(row.get("app_version") or ""),
            "device_id": str(row.get("device_id") or ""),
            "token_suffix": apns_token[-8:] if apns_token else "",
            "e2e_enabled": bool(row.get("enc_pub_key")) if ch_type == "apns" else False,
            "enc_key_id": str(row.get("enc_key_id") or "") if ch_type == "apns" else "",
            "endpoint_host": endpoint_host,
            "subscribed_channels": _to_str_list(row["subscribed_channels"]),
            "muted": bool(row["muted"]),
            "active": is_active,
            "online": is_online,
            "created_at": row["created_at"],
            "last_seen_at": row["last_seen_at"],
            "last_error": row["last_error"],
        }

    def prune_stale_devices(self, *, owner_key_id: int | None = None, max_idle_seconds: float = 86400.0) -> int:
        """清理已失效设备以及超过 max_idle_seconds 未心跳（或无活跃会话）的旧 app_session 记录。"""
        now = time.time()
        cutoff = now - max(300.0, float(max_idle_seconds))
        clause = "" if owner_key_id is None else " WHERE owner_key_id=?"
        params: tuple[Any, ...] = () if owner_key_id is None else (int(owner_key_id),)
        removed = 0
        with self.db.tx(write=True) as conn:
            rows = conn.execute("SELECT id, channel_type, device_id, active, last_seen_at FROM devices" + clause, params).fetchall()
            for r in rows:
                did = str(r["id"])
                ch = str(r["channel_type"] or "")
                dev_id = str(r["device_id"] or "")
                active = int(r["active"] or 0)
                last_seen = float(r["last_seen_at"] or 0)
                should_drop = (active == 0)
                if not should_drop and ch == "app_session":
                    has_sess = bool(
                        dev_id
                        and conn.execute(
                            "SELECT 1 FROM user_sessions WHERE device_id=? AND revoked_at=0 AND expires_at>? LIMIT 1",
                            (dev_id, now),
                        ).fetchone()
                    )
                    if (not has_sess) or (last_seen > 0 and last_seen < cutoff):
                        should_drop = True
                if should_drop:
                    conn.execute("DELETE FROM devices WHERE id=?", (did,))
                    removed += 1
        return removed

    def list_devices(self, owner_key_id: int | None = None) -> list[dict[str, Any]]:
        clause = "" if owner_key_id is None else " WHERE owner_key_id=?"
        params: tuple[Any, ...] = () if owner_key_id is None else (int(owner_key_id),)
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT * FROM devices" + clause + " ORDER BY active DESC, last_seen_at DESC", params
            ).fetchall()
            return [self._sanitize_device(dict(r)) for r in rows]

    def update_device(self, dev_id: str, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        with self.db.tx(write=True) as conn:
            if owner_key_id is None:
                row = conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM devices WHERE id=? AND owner_key_id=?", (dev_id, int(owner_key_id))
                ).fetchone()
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

    def delete_device(self, dev_id: str, owner_key_id: int | None = None) -> bool:
        with self.db.tx(write=True) as conn:
            if owner_key_id is None:
                cur = conn.execute("DELETE FROM devices WHERE id=?", (dev_id,))
            else:
                cur = conn.execute(
                    "DELETE FROM devices WHERE id=? AND owner_key_id=?", (dev_id, int(owner_key_id))
                )
            return cur.rowcount > 0

    def unregister_app_session_device(self, device_id: str, owner_key_id: int | None = None) -> bool:
        cleaned = str(device_id or "").strip()[:80]
        if not cleaned:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE channel_type='app_session' AND device_id=? AND owner_key_id=?",
                (cleaned, owner),
            )
            return cur.rowcount > 0

    def unregister_device_by_endpoint(self, endpoint: str, owner_key_id: int | None = None) -> bool:
        cleaned = str(endpoint or "").strip()
        if not cleaned:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE endpoint=? AND owner_key_id=?", (cleaned, owner)
            )
            return cur.rowcount > 0

    def unregister_apns_device(self, apns_token: str, owner_key_id: int | None = None) -> bool:
        raw = str(apns_token or "").strip()
        if not raw:
            return False
        try:
            cleaned = normalize_apns_token(raw)
        except ValueError:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE channel_type='apns' AND apns_token=? AND owner_key_id=?",
                (cleaned, owner),
            )
            return cur.rowcount > 0

    # ---------- Live Activity (ActivityKit push tokens) ----------
    def register_live_activity(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        """Bind a per-activity update token or global push-to-start token (iOS 17.2+)."""
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        token = normalize_apns_token(str(payload.get("apns_token") or ""))
        raw_kind = str(payload.get("token_kind") or "update").strip().lower()
        token_kind = "start" if raw_kind == "start" else "update"
        if token_kind == "start":
            card_key = "__start__"
        else:
            card_key = _normalize_slug(str(payload.get("card_key") or ""), LIMITS["card_key"], lower=False)
            if not card_key:
                raise ValueError("card_key 不能为空")
        env = normalize_apns_env(str(payload.get("apns_env") or ""), default=self._apns_config.default_env)
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        device_id = str(payload.get("device_id") or "").strip()[:80]
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id FROM live_activity_tokens WHERE owner_key_id=? AND apns_token=? AND card_key=?",
                (owner, token, card_key),
            ).fetchone()
            if existing:
                token_id = str(existing["id"])
                conn.execute(
                    "UPDATE live_activity_tokens SET apns_env=?, bundle_id=?, device_id=?, token_kind=?, "
                    "active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (env, bundle_id, device_id, token_kind, now, token_id),
                )
            else:
                token_id = "lat_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO live_activity_tokens(id, owner_key_id, apns_token, apns_env, bundle_id, card_key, "
                    "device_id, token_kind, active, created_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,1,?,?)",
                    (token_id, owner, token, env, bundle_id, card_key, device_id, token_kind, now, now),
                )
            if token_kind == "start" and device_id:
                # 同一设备只保留最新一条 push-to-start token。
                conn.execute(
                    "UPDATE live_activity_tokens SET active=0 WHERE owner_key_id=? AND token_kind='start' "
                    "AND device_id=? AND id<>?",
                    (owner, device_id, token_id),
                )
            else:
                # ActivityKit 的 update token 只对应一个活动；同一 token 改绑其它卡片时旧绑定失效。
                conn.execute(
                    "UPDATE live_activity_tokens SET active=0 WHERE owner_key_id=? AND apns_token=? AND card_key<>?",
                    (owner, token, card_key),
                )
        return {"ok": True, "id": token_id, "card_key": card_key, "token_kind": token_kind, "apns_env": env}

    def unregister_live_activity(
        self, apns_token: str, card_key: str = "", owner_key_id: int | None = None
    ) -> bool:
        raw = str(apns_token or "").strip()
        if not raw:
            return False
        try:
            token = normalize_apns_token(raw)
        except ValueError:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        clean_key = _normalize_slug(str(card_key or ""), LIMITS["card_key"], lower=False)
        with self.db.tx(write=True) as conn:
            if clean_key:
                cur = conn.execute(
                    "DELETE FROM live_activity_tokens WHERE owner_key_id=? AND apns_token=? AND card_key=?",
                    (owner, token, clean_key),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM live_activity_tokens WHERE owner_key_id=? AND apns_token=?",
                    (owner, token),
                )
            return cur.rowcount > 0

    def _dispatch_live_activity_updates(
        self, msg: dict[str, Any], *, sync_delivery: bool, owner_key_id: int | None = None
    ) -> dict[str, Any]:
        """Send Live Activity start/update/end pushes (disabled by default to eliminate plaintext relay exposure)."""
        if not getattr(self._apns_config, "live_activity_enabled", False):
            return {"dispatched": 0, "sent": 0, "failed": 0, "gone": 0, "skipped": 0, "disabled": True}
        card_key = str(msg.get("card_key") or "")
        if not card_key:
            return {"dispatched": 0, "sent": 0, "failed": 0, "gone": 0, "skipped": 0}
        meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
        surf_cfg = msg.get("surface") if isinstance(msg.get("surface"), dict) else (
            meta.get("surface") if isinstance(meta.get("surface"), dict) else {}
        )
        la_mode = str(surf_cfg.get("live_activity") or "auto").strip().lower()
        surface_disabled = (surf_cfg.get("enabled") is False) or (la_mode == "none")
        is_privacy = bool(msg.get("privacy"))
        is_delete = bool(msg.get("delete"))
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)

        def work() -> dict[str, Any]:
            with self.db.tx(write=False) as conn:
                rows = conn.execute(
                    "SELECT * FROM live_activity_tokens WHERE owner_key_id=? AND card_key=? AND token_kind='update' AND active=1",
                    (owner, card_key),
                ).fetchall()
                tokens = [dict(r) for r in rows]

                # 若当前卡片无活跃 update token，且非私密/未禁用，允许在显式 start 时通过 push-to-start 远端拉起。
                use_start_tokens = False
                if not tokens and not is_delete and not is_privacy and not surface_disabled and la_mode == "start":
                    start_rows = conn.execute(
                        "SELECT * FROM live_activity_tokens WHERE owner_key_id=? AND token_kind='start' AND active=1",
                        (owner,),
                    ).fetchall()
                    tokens = [dict(r) for r in start_rows]
                    use_start_tokens = bool(tokens)

            if not tokens:
                return {"dispatched": 0, "sent": 0, "failed": 0, "gone": 0, "skipped": 0}

            if is_delete or is_privacy or surface_disabled or la_mode == "end":
                event = "end"
            elif use_start_tokens:
                event = "start"
            else:
                event = "update"

            now_ts = time.time()
            payload = build_live_activity_payload(msg, event=event, now=now_ts)
            cs = payload.get("aps", {}).get("content-state") or {}
            state_hash = surface_state_hash(cs)
            is_terminal = event in {"start", "end"} or str(cs.get("state") or "") in {"completed", "failed"}
            priority = 10 if is_terminal else 5

            sent = failed = gone = skipped = 0
            gone_tokens: list[str] = []
            updated_ids: list[tuple[str, float, str]] = []
            to_send: list[dict[str, Any]] = []
            for row in tokens:
                if event == "update" and not is_terminal:
                    if str(row.get("last_state_hash") or "") == state_hash:
                        skipped += 1
                        continue
                to_send.append(row)

            def _send_one_la(r: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
                res = self._send_apns_push(
                    device_token=str(r["apns_token"]),
                    payload=payload,
                    config=self._apns_config,
                    apns_env=str(r.get("apns_env") or self._apns_config.default_env),
                    bundle_id=str(r.get("bundle_id") or ""),
                    push_type="liveactivity",
                    priority=priority,
                    collapse_id=f"la-{card_key}",
                )
                return r, res

            la_outcomes: list[tuple[dict[str, Any], dict[str, Any]]] = []
            if len(to_send) <= 1:
                for row in to_send:
                    la_outcomes.append(_send_one_la(row))
            else:
                fut_map = {self._http_pool.submit(_send_one_la, row): row for row in to_send}
                done_futs, not_done_futs = wait(fut_map.keys(), timeout=15.0)
                for fut in done_futs:
                    row = fut_map[fut]
                    try:
                        la_outcomes.append(fut.result())
                    except Exception as exc:
                        la_outcomes.append((row, {"ok": False, "gone": False, "error": str(exc)}))
                for fut in not_done_futs:
                    fut.cancel()
                    la_outcomes.append((fut_map[fut], {"ok": False, "gone": False, "error": "timeout"}))

            for row, result in la_outcomes:
                if result.get("ok"):
                    sent += 1
                    if not use_start_tokens:
                        updated_ids.append((state_hash, now_ts, str(row["id"])))
                else:
                    failed += 1
                    if result.get("gone"):
                        gone += 1
                        gone_tokens.append(str(row["apns_token"]))
            if updated_ids or gone_tokens:
                with self.db.tx(write=True) as conn:
                    if updated_ids:
                        conn.executemany(
                            "UPDATE live_activity_tokens SET last_state_hash=?, last_pushed_at=? WHERE id=?",
                            updated_ids,
                        )
                    if gone_tokens:
                        conn.executemany(
                            "UPDATE live_activity_tokens SET active=0, last_error='APNsGone' "
                            "WHERE owner_key_id=? AND apns_token=?",
                            [(owner, t) for t in gone_tokens],
                        )
            return {"dispatched": len(tokens), "sent": sent, "failed": failed, "gone": gone, "skipped": skipped}

        if sync_delivery:
            return work()
        fut = self._pool.submit(work)
        fut.add_done_callback(self._log_future_error)
        return {"queued": True}

    def register_mobile_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Zero-login server registration: auto-generate or reuse a random push key and optionally bind APNs token."""
        name = str(payload.get("name") or "iPhone").strip()[:60] or "iPhone"
        existing_key = str(payload.get("key") or "").strip()
        key_rec = self.verify_push_key(existing_key) if existing_key else None
        reusing_key = key_rec is not None
        if not key_rec:
            key_rec = self.create_push_key(name=name, channel_scope=str(payload.get("channel_scope") or ""))
        owner = int(key_rec["id"])

        device: dict[str, Any] | None = None
        requires_proof = False
        if str(payload.get("apns_token") or "").strip():
            can_bind = True
            if reusing_key:
                # 复用已有 key 时，绑定新 APNs token 必须提供属于该 key 的证明：
                # 要么 token 已属于该 key，要么提交已属于该 key 的客户端安装标识 device_id。
                try:
                    token = normalize_apns_token(str(payload.get("apns_token") or ""))
                except ValueError:
                    token = ""
                device_id = str(payload.get("device_id") or "").strip()[:80]
                with self.db.tx(write=False) as conn:
                    token_owned = bool(token) and bool(
                        conn.execute(
                            "SELECT 1 FROM devices WHERE owner_key_id=? AND channel_type='apns' AND apns_token=?",
                            (owner, token),
                        ).fetchone()
                    )
                    device_owned = bool(device_id) and bool(
                        conn.execute(
                            "SELECT 1 FROM devices WHERE owner_key_id=? AND device_id=?",
                            (owner, device_id),
                        ).fetchone()
                    )
                can_bind = token_owned or device_owned
            if can_bind:
                dev_payload = dict(payload)
                dev_payload["channel_type"] = "apns"
                dev_payload.setdefault("name", name)
                device = self._register_apns_device(dev_payload, owner_key_id=owner)
            else:
                requires_proof = True

        result: dict[str, Any] = {
            "ok": True,
            "key": key_rec["token"],
            "key_id": key_rec["id"],
            "device": device,
        }
        if requires_proof:
            result["device_binding_requires_proof"] = True
        return result

    # ---------- Push / Upsert / Patch / Retract ----------
    @staticmethod
    def _hidden_channel_ids(conn) -> list[str]:
        return [
            str(r[0])
            for r in conn.execute("SELECT id FROM channels WHERE show_in_inbox = 0").fetchall()
        ]

    def unread_count(self, conn=None, *, owner_key_id: int | None = None) -> int:
        now = time.time()

        def _query(c) -> int:
            hidden = self._hidden_channel_ids(c)
            where = ["m.is_read=0", "m.kind='message'", "m.level != 'passive'", "(m.expires_at=0 OR m.expires_at>?)"]
            params: list[Any] = [now]
            if owner_key_id is not None:
                where.insert(0, "m.owner_key_id = ?")
                params.insert(0, owner_key_id)
            if hidden:
                ph = ",".join("?" for _ in hidden)
                where.append(f"m.channel_id NOT IN ({ph})")
                params.extend(hidden)
            sql = "SELECT COUNT(*) FROM messages m WHERE " + " AND ".join(where)
            return int(c.execute(sql, params).fetchone()[0])

        if conn is not None:
            return _query(conn)
        with self.db.tx(write=False) as c:
            return _query(c)

    def _record_card_metrics(
        self,
        conn,
        card_key: str,
        blocks: list[dict[str, Any]],
        now: float,
        *,
        owner_key_id: int,
        only_keys: set[str] | None = None,
    ) -> None:
        if not card_key:
            return
        owner = int(owner_key_id)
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
                    "INSERT INTO card_history(owner_key_id, card_key, metric_key, value_num, recorded_at) "
                    "VALUES (?,?,?,?,?)",
                    (owner, card_key, mkey, num, now),
                )
                cutoff = conn.execute(
                    "SELECT id FROM card_history WHERE owner_key_id=? AND card_key=? AND metric_key=? "
                    "ORDER BY recorded_at DESC, id DESC LIMIT 1 OFFSET 23",
                    (owner, card_key, mkey),
                ).fetchone()
                if cutoff is not None:
                    conn.execute(
                        "DELETE FROM card_history WHERE owner_key_id=? AND card_key=? AND metric_key=? AND id < ?",
                        (owner, card_key, mkey, int(cutoff[0])),
                    )

    def _load_card_histories(
        self, conn, card_keys: list[str], *, owner_key_id: int | None = None
    ) -> dict[str, dict[str, list[float]]]:
        if not card_keys:
            return {}
        placeholders = ",".join("?" for _ in card_keys)
        clause = "" if owner_key_id is None else " AND owner_key_id=?"
        params: list[Any] = list(card_keys) + ([] if owner_key_id is None else [int(owner_key_id)])
        rows = conn.execute(
            f"SELECT card_key, metric_key, value_num FROM card_history "
            f"WHERE card_key IN ({placeholders}){clause} ORDER BY recorded_at ASC, id ASC",
            params,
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
        owner_key_id: int | None = None,
        sent_key_id: int | None = None,
    ) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        sender_key = owner if sent_key_id is None or int(sent_key_id) <= 0 else int(sent_key_id)
        p = normalize_push_payload(raw_payload, default_source=source)
        if channel_scope:
            scopes = self.parse_channel_scopes(channel_scope)
            # 密钥限定到单/多频道（或父分类）时，目标频道或其父分类命中允许列表即放行，否则回退到首个限定频道。
            if scopes and not self.scope_allows_channel(channel_scope, p["channel"], p.get("parent_channel") or ""):
                p["channel"] = scopes[0]
                p["parent_channel"] = ""
        now = time.time()

        # Retract / Delete existing message by card_key / id
        if p["delete"]:
            if not p["card_key"]:
                raise ValueError("撤回通知需要提供 id 或 collapse_key")
            deleted = self.delete_by_key_or_id(
                p["card_key"],
                channel_scope=channel_scope,
                sync_delivery=sync_delivery,
                owner_key_id=owner,
            )
            live_activity = self._dispatch_live_activity_updates(
                {"card_key": p["card_key"], "delete": True, "updatedAt": now},
                sync_delivery=sync_delivery, owner_key_id=owner,
            )
            return {
                "ok": True,
                "deleted": deleted,
                "card_key": p["card_key"],
                "live_activity": live_activity,
            }

        # Delayed / Scheduled Push (preserve channel_scope & source in envelope)
        if p["schedule_at"] > now + 1.0:
            sched_payload = dict(raw_payload)
            sched_payload.pop("delay", None)
            sched_payload.pop("schedule_at", None)
            sched_payload.pop("scheduleAt", None)
            if channel_scope:
                scopes = self.parse_channel_scopes(channel_scope)
                if scopes and not self.scope_allows_channel(channel_scope, str(sched_payload.get("channel") or ""), str(sched_payload.get("parent_channel") or "")):
                    sched_payload["channel"] = scopes[0]
            envelope = {
                "__poster_meta__": {
                    "channel_scope": channel_scope,
                    "source": source,
                    "owner_key_id": owner,
                    "sent_key_id": sender_key,
                },
                "payload": sched_payload,
            }
            with self.db.tx(write=True) as conn:
                cur = conn.execute(
                    "INSERT INTO scheduled_pushes(payload_json, run_at, status, created_at, owner_key_id) VALUES (?,?,'pending',?,?)",
                    (json.dumps(envelope, ensure_ascii=False), p["schedule_at"], now, int(owner)),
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
                owner_key_id=owner,
            )

        if p["timeline_append"]:
            p["blocks"] = _append_timeline_entries(p["blocks"], p["timeline_append"], now_ts=now)
            if not p["summary"]:
                p["summary"] = _derive_summary(body=p["body"], blocks=p["blocks"], images=p["images"])

        if not (p["title"] or p["body"] or p["blocks"] or p["summary"] or p["image"]):
            raise ValueError("消息内容不能为空（需至少提供 title / body / blocks / image 之一）")

        expires_at = (now + p["ttl"]) if p["ttl"] > 0 else 0.0
        # 零知识中继盲盒回源依赖真实入库 message_id：若开启了零知识中继且 is_archive=False，
        # 自动转为 120s 短命暂存，避免 NSE 拿 id=0 回源 404 导致正文丢失。
        zk_relay_ephemeral = (
            not p["is_archive"]
            and p["kind"] != "live_card"
            and self._apns_config.delivery_mode == "relay"
            and self._apns_config.relay_zero_knowledge
        )
        if zk_relay_ephemeral and expires_at <= 0:
            expires_at = now + 120.0
        # Non-archived ephemeral message: still push Web Push without storing in inbox
        if not p["is_archive"] and p["kind"] != "live_card" and not zk_relay_ephemeral:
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
                False,
                sync_delivery=sync_delivery,
                channel_name=p["channel_display"],
                owner_key_id=owner,
            )
            return {"ok": True, "archived": False, "delivery": delivery}

        is_privileged_channel_owner = (owner_key_id is None) or (owner == self.default_owner_key_id())
        # 在进入 SQLite 写锁前预查用户偏好与时区（走内存缓存），避免在 BEGIN IMMEDIATE 内触发嵌套 SAVEPOINT。
        uid = self.auth.user_id_for_owner_key(owner)
        user_tz = self.auth.get_user_timezone(uid) if uid else ""
        g_quiet_enabled, g_quiet_start, g_quiet_end = (
            self.auth.get_global_quiet_hours(uid) if uid else (False, "", "")
        )
        deferred_sync: tuple[int, dict[str, Any], int, int] | None = None
        with self.db.tx(write=True) as conn:
            ch = self.ensure_channel(
                conn,
                p["channel"],
                p["channel_display"],
                parent_id=p.get("parent_channel", ""),
                parent_display=p.get("parent_channel_display", ""),
                parent_icon=p.get("parent_channel_icon", ""),
                parent_color=p.get("parent_channel_color", ""),
                icon=p.get("channel_icon", ""),
                icon_force=bool(p.get("channel_icon_force")),
                color=p.get("channel_color", ""),
                allow_mutate_existing=is_privileged_channel_owner,
                owner_key_id=owner,
                default_show_in_inbox=(p["kind"] != "live_card"),
            )
            p["channel"] = str(ch.get("id") or p["channel"])
            effective_level = p["level"]
            q_start = ch.get("effective_quiet_start", ch.get("quiet_start", ""))
            q_end = ch.get("effective_quiet_end", ch.get("quiet_end", ""))
            if not q_start and not q_end and g_quiet_enabled and g_quiet_start and g_quiet_end:
                q_start, q_end = g_quiet_start, g_quiet_end
            if effective_level == "active" and _in_quiet_window(q_start, q_end, now, tz_name=user_tz):
                effective_level = "passive"

            existing = None
            if p["card_key"]:
                existing = conn.execute(
                    "SELECT * FROM messages WHERE card_key=? AND owner_key_id=?",
                    (p["card_key"], owner),
                ).fetchone()
                if existing and channel_scope and not self.scope_allows_channel_tx(conn, channel_scope, str(existing["channel_id"] or "")):
                    raise PermissionError("密钥无权修改其他频道的卡片或消息")

            images_json_str = json.dumps(p["images"], ensure_ascii=False)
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
                has_explicit_state_upsert = any(
                    k in raw_payload and raw_payload[k] is not None for k in ("card_state", "cardState")
                )
                if (
                    merged_meta.get("card_mode") == "process"
                    and not has_explicit_state_upsert
                    and str(merged_meta.get("card_state") or "live") == "live"
                ):
                    for blk in blocks_to_save:
                        if blk.get("type") == "progress" and float(blk.get("percent") or 0) >= 100:
                            merged_meta["card_state"] = "completed"
                            merged_meta["finished_at"] = round(now, 3)
                            break
                blocks_json_str = json.dumps(blocks_to_save, ensure_ascii=False)
                slim_blocks_preview, blocks_trimmed = _slim_blocks_for_list(blocks_to_save)
                lite_blocks_json_str = json.dumps(slim_blocks_preview, ensure_ascii=False, separators=(",", ":"))
                lite_trimmed_flag = 1 if blocks_trimmed else 0
                conn.execute(
                    """
                    UPDATE messages SET
                        sent_key_id=?, kind=?, channel_id=?, thread=?, title=?, subtitle=?, summary=?, body=?,
                        blocks_json=?, lite_blocks_json=?, lite_trimmed=?, actions_json=?, tags_json=?, icon=?, image=?, images_json=?,
                        url=?, copy_text=?, auto_copy=?, tone=?, level=?, privacy=?, pinned=?,
                        revision=?, expires_at=?, footer=?, raw_meta_json=?, updated_at=?, is_read=?
                    WHERE id=?
                    """,
                    (
                        sender_key,
                        p["kind"],
                        p["channel"],
                        p["thread"],
                        p["title"] or existing["title"],
                        p["subtitle"],
                        p["summary"],
                        p["body"],
                        blocks_json_str,
                        lite_blocks_json_str,
                        lite_trimmed_flag,
                        json.dumps(p["actions"], ensure_ascii=False),
                        json.dumps(p["tags"], ensure_ascii=False),
                        p["icon"] or existing["icon"],
                        p["image"],
                        images_json_str,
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
                new_meta = dict(p["meta"])
                has_explicit_state_new = any(
                    k in raw_payload and raw_payload[k] is not None for k in ("card_state", "cardState")
                )
                if (
                    new_meta.get("card_mode") == "process"
                    and not has_explicit_state_new
                    and str(new_meta.get("card_state") or "live") == "live"
                ):
                    for blk in p["blocks"]:
                        if blk.get("type") == "progress" and float(blk.get("percent") or 0) >= 100:
                            new_meta["card_state"] = "completed"
                            new_meta["finished_at"] = round(now, 3)
                            break
                conn_meta = json.dumps(new_meta, ensure_ascii=False)
                blocks_json_str = json.dumps(p["blocks"], ensure_ascii=False)
                slim_blocks_preview, blocks_trimmed = _slim_blocks_for_list(p["blocks"])
                lite_blocks_json_str = json.dumps(slim_blocks_preview, ensure_ascii=False, separators=(",", ":"))
                lite_trimmed_flag = 1 if blocks_trimmed else 0
                cur = conn.execute(
                    """
                    INSERT INTO messages(
                        owner_key_id, sent_key_id, kind, card_key, channel_id, thread, title, subtitle, summary, body,
                        blocks_json, lite_blocks_json, lite_trimmed, actions_json, tags_json, icon, image, images_json,
                        url, copy_text, auto_copy, tone, level, privacy, pinned, is_read,
                        revision, expires_at, footer, raw_meta_json, created_at, updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?)
                    """,
                    (
                        owner,
                        sender_key,
                        p["kind"],
                        p["card_key"] or None,
                        p["channel"],
                        p["thread"],
                        p["title"],
                        p["subtitle"],
                        p["summary"],
                        p["body"],
                        blocks_json_str,
                        lite_blocks_json_str,
                        lite_trimmed_flag,
                        json.dumps(p["actions"], ensure_ascii=False),
                        json.dumps(p["tags"], ensure_ascii=False),
                        p["icon"],
                        p["image"],
                        images_json_str,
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
            self._record_message_media_owners_tx(
                conn, msg, owner, images_json=images_json_str, blocks_json=blocks_json_str
            )
            self.db.sync_fts(conn, msg_id, msg)
            if msg["card_key"]:
                self._record_card_metrics(conn, msg["card_key"], msg["blocks"], now, owner_key_id=owner)
                msg["history"] = self._load_card_histories(
                    conn, [msg["card_key"]], owner_key_id=owner
                ).get(msg["card_key"], {})
            unread = self.unread_count(conn, owner_key_id=owner)
            broadcast_msg = self._slim_message_for_sync(msg)
            try:
                deferred_sync = self.auth.append_sync_event(
                    user_id=int(uid or 0),
                    owner_key_id=int(owner or 0),
                    entity_type="live_card" if p["kind"] == "live_card" else "message",
                    entity_id=str(msg.get("card_key") or msg_id),
                    op="upsert",
                    payload={"message": broadcast_msg, "unread": unread, "channel": str(msg.get("channel") or p["channel"])},
                    conn=conn,
                    defer_publish=True,
                )
            except Exception as exc:
                logger.debug("inline sync_event skipped: %s", exc)

        if expires_at > 0 or ch.get("retention_days", 0) > 0:
            self._wake_bg()

        # 新增普通消息直接走 O(depth<=3) 内存增量上卷，免去每条推送触发全表 SQL GROUP BY；
        # 覆盖更新、实时卡或首次新建频道时失效重算保证 100% 精确。
        channels_snap: list[dict[str, Any]] | None = None
        if existing is None and p["kind"] == "message":
            channels_snap = self._bump_channels_cache_on_new_message(
                owner,
                str(msg.get("channel") or p["channel"]),
                level=effective_level,
            )
        if channels_snap is None:
            self._invalidate_channels_cache(owner)
            channels_snap = self.list_channels(owner_key_id=owner)

        self.hub.publish(
            event_name,
            {"message": broadcast_msg, "unread": unread, "channels": channels_snap},
            owner_key_id=owner,
        )
        if deferred_sync is not None:
            _, sync_ev_obj, sync_uid, sync_oid = deferred_sync
            self.auth.publish_sync_event(sync_ev_obj, user_id=sync_uid, owner_key_id=sync_oid)
        should_notify = p["notify"] and effective_level != "passive"
        delivery = {"dispatched": 0}
        if should_notify:
            push_msg = dict(msg)
            push_msg["badge"] = p["badge"] if p["badge"] is not None else unread
            delivery = self._dispatch_push_async(
                push_msg,
                p["devices"],
                False,
                sync_delivery=sync_delivery,
                channel_name=ch.get("name") or p["channel_display"],
                owner_key_id=owner,
            )
        live_activity = {"dispatched": 0}
        if p["kind"] == "live_card" and msg.get("card_key"):
            live_activity = self._dispatch_live_activity_updates(
                msg, sync_delivery=sync_delivery, owner_key_id=owner
            )
        return {
            "ok": True,
            "message": msg,
            "unread": unread,
            "notified": should_notify,
            "delivery": delivery,
            "live_activity": live_activity,
        }

    def patch_card(
        self,
        card_key: str,
        raw_patch: dict[str, Any],
        *,
        sync_delivery: bool = False,
        channel_scope: str = "",
        source: str = "api",
        owner_key_id: int | None = None,
        sent_key_id: int | None = None,
    ) -> dict[str, Any]:
        """Data-only in-place incremental refresh for a Live Card (no duplicate message, silent by default)."""
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        sender_key = owner if sent_key_id is None or int(sent_key_id) <= 0 else int(sent_key_id)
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
            row = conn.execute(
                "SELECT * FROM messages WHERE card_key=? AND owner_key_id=?", (clean_key, owner)
            ).fetchone()
            if not row or (row["expires_at"] > 0 and row["expires_at"] <= now):
                if row and channel_scope and not self.scope_allows_channel_tx(conn, channel_scope, str(row["channel_id"] or "")):
                    raise PermissionError("密钥无权操作其他频道的卡片")
                if row:
                    conn.execute("DELETE FROM messages WHERE id=?", (row["id"],))
                    conn.execute("DELETE FROM messages_fts WHERE rowid=?", (row["id"],))
                need_create = True
            else:
                if channel_scope and not self.scope_allows_channel_tx(conn, channel_scope, str(row["channel_id"] or "")):
                    raise PermissionError("密钥无权更新其他频道的实时卡片")

                msg = self.db.row_to_message(row)
                ch = self.ensure_channel(conn, msg["channel"], default_show_in_inbox=False)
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

                # 7. Blocks v2: 按 block.id 定向原地补丁（支持 chart.append / log_tail.append_lines / status_strip.append_point / 整块替换或移除）
                has_bp, raw_bp = pick_patch("patch_blocks", "patchBlocks")
                if has_bp and raw_bp:
                    blocks = _apply_block_patches(blocks, raw_bp, default_tone=tone)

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
                has_autocopy, raw_autocopy = pick_patch("auto_copy")
                auto_copy = _to_bool(raw_autocopy, msg["auto_copy"]) if has_autocopy else msg["auto_copy"]
                privacy = _to_bool(raw_patch["privacy"], msg["privacy"]) if "privacy" in raw_patch and raw_patch["privacy"] is not None else msg["privacy"]
                pinned = _to_bool(raw_patch["pinned"], msg["pinned"]) if "pinned" in raw_patch and raw_patch["pinned"] is not None else msg["pinned"]

                has_level_field = ("level" in raw_patch and raw_patch["level"] is not None) or ("silent" in raw_patch and raw_patch["silent"] is not None)
                card_level = (
                    _normalize_level(
                        raw_patch.get("level"),
                        silent=raw_patch.get("silent", False),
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

                prev_meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
                prev_state = str(prev_meta.get("card_state") or "live")
                merged_meta = _normalize_meta(raw_patch, default_source=source, existing_meta=prev_meta)
                # 过程型卡片：进度达到 100% 且未显式指定状态时，自动流转为 completed 并记录结束时间。
                has_explicit_state = any(
                    k in raw_patch and raw_patch[k] is not None for k in ("card_state", "cardState")
                )
                if (
                    merged_meta.get("card_mode") == "process"
                    and not has_explicit_state
                    and str(merged_meta.get("card_state") or "live") == "live"
                ):
                    for blk in blocks:
                        if blk.get("type") == "progress" and float(blk.get("percent") or 0) >= 100:
                            merged_meta["card_state"] = "completed"
                            merged_meta["finished_at"] = round(now, 3)
                            break
                # 主动恢复为 live 时，若未显式指定 ttl，自动撤销之前由 complete_ttl 写入的过期时间，避免恢复后又被静默清理。
                has_explicit_ttl = "ttl" in raw_patch and raw_patch["ttl"] is not None
                if str(merged_meta.get("card_state") or "live") == "live":
                    was_complete_ttl = bool(merged_meta.pop("_complete_ttl_applied", False))
                    if not has_explicit_ttl and (
                        was_complete_ttl
                        or (prev_state in {"completed", "failed"} and int(merged_meta.get("complete_ttl") or 0) > 0)
                    ):
                        expires_at = 0.0
                # 终态自动过期：配置了 complete_ttl 且本次未显式传 ttl 时，在 completed 后定时清理。
                if (
                    str(merged_meta.get("card_state") or "") == "completed"
                    and int(merged_meta.get("complete_ttl") or 0) > 0
                    and not has_explicit_ttl
                    and expires_at <= 0
                ):
                    expires_at = now + int(merged_meta["complete_ttl"])
                    merged_meta["_complete_ttl_applied"] = True
                new_rev = int(msg["revision"]) + 1
                blocks_json_str = json.dumps(blocks, ensure_ascii=False)
                images_json_str = json.dumps(images, ensure_ascii=False)
                slim_blocks_preview, blocks_trimmed = _slim_blocks_for_list(blocks)
                lite_blocks_json_str = json.dumps(slim_blocks_preview, ensure_ascii=False, separators=(",", ":"))
                lite_trimmed_flag = 1 if blocks_trimmed else 0
                conn.execute(
                    """
                    UPDATE messages SET
                        sent_key_id=?, thread=?, title=?, subtitle=?, summary=?, body=?, blocks_json=?, lite_blocks_json=?, lite_trimmed=?,
                        actions_json=?, tags_json=?, icon=?, image=?, images_json=?, url=?,
                        copy_text=?, auto_copy=?, tone=?, level=?, privacy=?, pinned=?,
                        footer=?, expires_at=?, raw_meta_json=?, revision=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        sender_key,
                        thread,
                        title,
                        subtitle,
                        summary,
                        body,
                        blocks_json_str,
                        lite_blocks_json_str,
                        lite_trimmed_flag,
                        json.dumps(actions, ensure_ascii=False),
                        json.dumps(tags, ensure_ascii=False),
                        icon,
                        image,
                        images_json_str,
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
                if full_blocks_replaced:
                    self._record_message_media_owners_tx(
                        conn, updated, owner, images_json=images_json_str, blocks_json=blocks_json_str
                    )
                # 1Hz 高频指标/图表增量刷新未改动可检索文本时跳过 FTS5 trigram 重建，避免无谓写放大与 WAL 锁竞争。
                # 注意：自动从数值指标派生的 summary 变化不应触发 FTS5 全文索引重建，仅显式传入 summary 变更时才重建。
                fts_dirty = (
                    full_blocks_replaced
                    or title != msg["title"]
                    or subtitle != msg["subtitle"]
                    or body != msg["body"]
                    or (has_summary and summary != msg["summary"])
                    or tags != msg["tags"]
                    or thread != msg["thread"]
                    or updated["channel"] != msg["channel"]
                    or "bilingual" in raw_patch
                    or "html" in raw_patch
                    or "timeline" in raw_patch
                    or has_tl_append
                )
                if fts_dirty:
                    self.db.sync_fts(conn, updated["id"], updated)
                # Only record history for metrics actually updated (or all metrics if full blocks were replaced)
                only_keys = None if full_blocks_replaced else set(changed_metric_keys)
                has_metrics_block = any(b.get("type") == "metrics" for b in (updated.get("blocks") or []))
                if has_metrics_block and (full_blocks_replaced or changed_metric_keys):
                    self._record_card_metrics(
                        conn, clean_key, updated["blocks"], now, owner_key_id=owner, only_keys=only_keys
                    )
                updated["history"] = (
                    self._load_card_histories(conn, [clean_key], owner_key_id=owner).get(clean_key, {})
                    if has_metrics_block
                    else {}
                )
                cached_u = self._cached_unread_count(owner)
                unread = cached_u if cached_u is not None else self.unread_count(conn, owner_key_id=owner)

        # Call push() outside the write transaction so SSE/WebPush never fire pre-COMMIT
        if need_create:
            init_payload = dict(raw_patch)
            init_payload["card_key"] = clean_key
            init_payload["mode"] = "upsert"
            init_payload["kind"] = "live_card"
            init_payload.setdefault("notify", False)
            init_payload.setdefault("title", clean_key)
            if channel_scope:
                scopes = self.parse_channel_scopes(channel_scope)
                if scopes and not self.scope_allows_channel(channel_scope, str(init_payload.get("channel") or "")):
                    init_payload["channel"] = scopes[0]
            return self.push(
                init_payload, sync_delivery=sync_delivery, channel_scope=channel_scope,
                source=source, owner_key_id=owner, sent_key_id=sender_key,
            )

        if expires_at > 0:
            self._wake_bg()

        channel_changed = (updated["channel"] != msg["channel"]) or (bool(pinned) != bool(msg["pinned"]))
        state_changed = str(updated.get("card_state") or "live") != str(prev_state or "live")
        patch_payload: dict[str, Any] = {
            "message": updated,
            "changed_metrics": changed_metric_keys,
            "unread": unread,
        }
        # 仅在频道或置顶变化时才附带全量 channels 统计，彻底消除 1Hz 实时卡刷新导致的每秒全表聚合扫描与带宽膨胀。
        channels_snap: list[dict[str, Any]] | None = None
        if channel_changed:
            self._invalidate_channels_cache(owner)
            channels_snap = self.list_channels(owner_key_id=owner)
            patch_payload["channels"] = channels_snap
        self.hub.publish("card_patch", patch_payload, owner_key_id=owner)
        # 仅在关键状态切换（live/paused/completed/failed）或频道/置顶变更时写入持久化 sync_events，
        # 既不污染 1Hz 增量表，又保证断线重连通过 Last-Event-ID 补拉不会丢失实时卡终态切换。
        if state_changed or channel_changed:
            sync_payload: dict[str, Any] = {"message": updated, "unread": unread}
            if channels_snap is not None:
                sync_payload["channels"] = channels_snap
            self._emit_sync_event(
                owner_key_id=owner,
                entity_type="live_card",
                entity_id=clean_key,
                op="upsert",
                payload=sync_payload,
            )
        should_notify = False
        effective_level = _normalize_level(
            raw_patch.get("level"),
            silent=raw_patch.get("silent", False),
            default=updated["level"] or "active",
        )
        if notify_flag:
            q_start = ch.get("effective_quiet_start", ch.get("quiet_start", ""))
            q_end = ch.get("effective_quiet_end", ch.get("quiet_end", ""))
            uid = self.auth.user_id_for_owner_key(owner)
            user_tz = self.auth.get_user_timezone(uid) if uid else ""
            if not q_start and not q_end and uid:
                g_enabled, g_start, g_end = self.auth.get_global_quiet_hours(uid)
                if g_enabled and g_start and g_end:
                    q_start, q_end = g_start, g_end
            if effective_level == "active" and _in_quiet_window(q_start, q_end, now, tz_name=user_tz):
                effective_level = "passive"
            should_notify = effective_level != "passive"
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
            delivery = self._dispatch_push_async(
                push_msg,
                _to_str_list(raw_devs) if has_devs else [],
                False,
                sync_delivery=sync_delivery,
                channel_name=ch.get("name") or updated["channel"],
                owner_key_id=owner,
            )
        return {
            "ok": True,
            "patched": True,
            "revision": updated["revision"],
            "changed_metrics": changed_metric_keys,
            "notified": should_notify,
            "message": updated,
            "delivery": delivery,
            "live_activity": self._dispatch_live_activity_updates(
                updated, sync_delivery=sync_delivery, owner_key_id=owner
            ),
        }

    def delete_by_key_or_id(
        self,
        identifier: str,
        *,
        channel_scope: str = "",
        sync_delivery: bool = False,
        owner_key_id: int | None = None,
    ) -> bool:
        owner_clause = "" if owner_key_id is None else " AND owner_key_id = ?"
        owner_tail: list[Any] = [] if owner_key_id is None else [owner_key_id]
        with self.db.tx(write=True) as conn:
            row = None
            if identifier.isdigit():
                row = conn.execute(
                    "SELECT id, owner_key_id, card_key, channel_id, kind FROM messages WHERE id=?" + owner_clause,
                    [int(identifier), *owner_tail],
                ).fetchone()
            if row is None:
                row = conn.execute(
                    "SELECT id, owner_key_id, card_key, channel_id, kind FROM messages WHERE card_key=?" + owner_clause,
                    [identifier, *owner_tail],
                ).fetchone()
            if not row:
                return False
            if channel_scope and not self.scope_allows_channel_tx(conn, channel_scope, str(row["channel_id"] or "")):
                raise PermissionError("密钥无权删除其他频道的消息或卡片")
            msg_id = int(row["id"])
            ck = str(row["card_key"] or "")
            ch_id = str(row["channel_id"] or "default")
            kind_val = str(row["kind"] or "message")
            eff_owner = owner_key_id if owner_key_id is not None else int(row["owner_key_id"] or 0)
            conn.execute("DELETE FROM messages WHERE id=?", (msg_id,))
            conn.execute("DELETE FROM messages_fts WHERE rowid=?", (msg_id,))
            if ck:
                conn.execute(
                    "DELETE FROM card_history WHERE card_key=? AND owner_key_id=?", (ck, eff_owner)
                )
            unread = self.unread_count(conn, owner_key_id=eff_owner)
        self._invalidate_channels_cache(eff_owner)
        channels_snap = self.list_channels(owner_key_id=eff_owner)
        self.hub.publish(
            "message_delete",
            {"id": msg_id, "card_key": ck, "unread": unread, "channels": channels_snap},
            owner_key_id=eff_owner,
        )
        self.auth.purge_view_history_for_message(message_id=msg_id, card_key=ck)
        self._emit_sync_event(
            owner_key_id=eff_owner,
            entity_type="live_card" if kind_val == "live_card" else "message",
            entity_id=str(ck or msg_id),
            op="delete",
            payload={"id": msg_id, "card_key": ck, "unread": unread},
        )
        self._dispatch_silent_badge_sync(eff_owner, unread)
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
            self._dispatch_push_async(retract_msg, [], False, sync_delivery=sync_delivery, owner_key_id=eff_owner)
        # 删除实时卡时同步向所有设备的灵动岛 / 锁屏实时活动发送 APNs end 事件，防止僵尸岛残留。
        if kind_val == "live_card" and ck:
            self._dispatch_live_activity_updates(
                {"card_key": ck, "delete": True, "updatedAt": time.time()},
                sync_delivery=sync_delivery,
                owner_key_id=eff_owner,
            )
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
        read_later_only: bool = False,
        include_hidden: bool = False,
        query: str = "",
        limit: int = 30,
        offset: int = 0,
        lite: bool = False,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        limit = max(1, min(100, limit))
        offset = max(0, offset)
        now = time.time()
        where = ["(expires_at = 0 OR expires_at > ?)"]
        params: list[Any] = [now]
        if owner_key_id is not None:
            where.append("owner_key_id = ?")
            params.append(owner_key_id)

        exclude_hidden = (not include_hidden and kind != "live_card" and not read_later_only)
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
        if read_later_only:
            where.append("read_later_at > 0")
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
                # 含中文双字词或多词空格组合时，按词组拆分 AND 跨列匹配，
                # 解决「油价 湖北」等跨标题/正文/标签的组合词在单 LIKE 下返回 0 条的问题。
                terms = tokens if (is_pure_word_query and len(tokens) > 1) else [q]
                for term in terms:
                    escaped_term = _escape_like(term)
                    like = f"%{escaped_term}%"
                    where.append(
                        "(title LIKE ? ESCAPE '\\' OR subtitle LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' "
                        "OR body LIKE ? ESCAPE '\\' OR blocks_json LIKE ? ESCAPE '\\' "
                        "OR thread LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')"
                    )
                    params.extend([like, like, like, like, like, like, like])

        # 智能免 lite：正文 <= 600 字且无大块裁剪的短消息直接随列表返回完整内容并标 lite=False，
        # 让绝大多数日常短通知点开即 0ms 秒开、零额外网络往返与零骨架屏。
        select_cols = (
            "id, owner_key_id, kind, card_key, channel_id, thread, title, subtitle, summary, "
            "CASE WHEN length(body) <= 600 THEN body WHEN summary='' THEN substr(body, 1, 200) ELSE '' END AS body, "
            "(length(body) > 600) AS _body_truncated, "
            "CASE WHEN kind != 'live_card' AND lite_blocks_json != '' THEN lite_blocks_json ELSE blocks_json END AS blocks_json, "
            "(kind != 'live_card' AND lite_blocks_json != '') AS _has_lite_blocks, "
            "lite_trimmed AS _lite_trimmed, "
            "actions_json, tags_json, icon, image, images_json, url, copy_text, "
            "auto_copy, tone, level, privacy, pinned, starred, read_later_at, is_read, revision, expires_at, "
            "footer, raw_meta_json, created_at, updated_at"
            if lite
            else "*"
        )
        with self.db.tx(write=False) as conn:
            if exclude_hidden:
                hidden = self._hidden_channel_ids(conn)
                if hidden:
                    ph_h = ",".join("?" for _ in hidden)
                    where.append(f"channel_id NOT IN ({ph_h})")
                    params.extend(hidden)
            if channel:
                subtree_ids = self._channel_subtree_ids(conn, channel)
                ph = ",".join("?" for _ in subtree_ids)
                where.append(f"channel_id IN ({ph})")
                params.extend(subtree_ids)
            where_sql = " AND ".join(where)
            order_sql = "read_later_at DESC, id DESC" if read_later_only else "pinned DESC, updated_at DESC, id DESC"
            rows = conn.execute(
                f"SELECT {select_cols} FROM messages WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            if offset == 0 and len(rows) < limit:
                total = len(rows)
            else:
                total = int(conn.execute(f"SELECT COUNT(*) FROM messages WHERE {where_sql}", params).fetchone()[0])
            items = [self.db.row_to_message(r) for r in rows]
            if lite:
                for r, m in zip(rows, items):
                    body_truncated = bool(r["_body_truncated"])
                    trimmed_flag = int(r["_lite_trimmed"]) if r["_lite_trimmed"] is not None else -1
                    if r["_has_lite_blocks"] and trimmed_flag >= 0:
                        blocks_trimmed = bool(trimmed_flag)
                    else:
                        slim_b, blocks_trimmed = _slim_blocks_for_list(m.get("blocks"))
                        m["blocks"] = slim_b
                    m["lite"] = bool(body_truncated or blocks_trimmed)
            card_keys = [m["card_key"] for m in items if m["card_key"]]
            histories = self._load_card_histories(conn, card_keys, owner_key_id=owner_key_id)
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
        read_later_only: bool = False,
        include_hidden: bool = False,
        query: str = "",
        limit: int = 30,
        offset: int = 0,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        """Server-side cross-page thread aggregation with accurate unread & total counts."""
        limit = max(1, min(100, limit))
        offset = max(0, offset)
        now = time.time()
        where = ["(expires_at = 0 OR expires_at > ?)"]
        params: list[Any] = [now]
        if owner_key_id is not None:
            where.append("owner_key_id = ?")
            params.append(owner_key_id)

        exclude_hidden_threads = not include_hidden
        if unread_only:
            where.append("is_read = 0")
        if starred_only:
            where.append("starred = 1")
        if read_later_only:
            where.append("read_later_at > 0")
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
                # 含中文双字词或多词空格组合时，按词组拆分 AND 跨列匹配，
                # 解决「油价 湖北」等跨标题/正文/标签的组合词在单 LIKE 下返回 0 条的问题。
                terms = tokens if (is_pure_word_query and len(tokens) > 1) else [q]
                for term in terms:
                    escaped_term = _escape_like(term)
                    like = f"%{escaped_term}%"
                    where.append(
                        "(title LIKE ? ESCAPE '\\' OR subtitle LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' "
                        "OR body LIKE ? ESCAPE '\\' OR blocks_json LIKE ? ESCAPE '\\' "
                        "OR thread LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')"
                    )
                    params.extend([like, like, like, like, like, like, like])

        group_expr = "CASE WHEN thread != '' THEN 'th:' || channel_id || ':' || thread ELSE 'msg:' || id END"
        with self.db.tx(write=False) as conn:
            if exclude_hidden_threads:
                hidden = self._hidden_channel_ids(conn)
                if hidden:
                    ph_h = ",".join("?" for _ in hidden)
                    where.append(f"channel_id NOT IN ({ph_h})")
                    params.extend(hidden)
            if channel:
                subtree_ids = self._channel_subtree_ids(conn, channel)
                ph = ",".join("?" for _ in subtree_ids)
                where.append(f"channel_id IN ({ph})")
                params.extend(subtree_ids)
            where_sql = " AND ".join(where)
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
                    SELECT id, owner_key_id, kind, card_key, channel_id, thread, title, subtitle, summary,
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
                histories = self._load_card_histories(conn, card_keys, owner_key_id=owner_key_id)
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

    def get_message(self, msg_id: int, *, owner_key_id: int | None = None) -> dict[str, Any] | None:
        now = time.time()
        owner_clause = "" if owner_key_id is None else " AND owner_key_id = ?"
        g_params: list[Any] = [msg_id, now] + ([] if owner_key_id is None else [owner_key_id])
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE id=? AND (expires_at=0 OR expires_at>?)" + owner_clause,
                g_params,
            ).fetchone()
            if not row:
                return None
            msg = self.db.row_to_message(row)
            if msg["card_key"]:
                msg["history"] = self._load_card_histories(
                    conn, [msg["card_key"]], owner_key_id=owner_key_id
                ).get(msg["card_key"], {})
            return msg

    def get_messages_batch(
        self,
        msg_ids: list[int],
        *,
        owner_key_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """批量按 ID 拉取完整消息（单次 SQL + 严格信箱隔离），供客户端首屏与邻条静默预取，上限 20 条。"""
        deduped: list[int] = []
        seen: set[int] = set()
        for raw_id in msg_ids:
            try:
                mid = int(raw_id)
            except (TypeError, ValueError):
                continue
            if mid > 0 and mid not in seen:
                seen.add(mid)
                deduped.append(mid)
                if len(deduped) >= 20:
                    break
        if not deduped:
            return []
        now = time.time()
        ph = ",".join("?" for _ in deduped)
        owner_clause = "" if owner_key_id is None else " AND owner_key_id = ?"
        b_params: list[Any] = [*deduped, now] + ([] if owner_key_id is None else [owner_key_id])
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                f"SELECT * FROM messages WHERE id IN ({ph}) AND (expires_at=0 OR expires_at>?)" + owner_clause,
                b_params,
            ).fetchall()
            by_id: dict[int, dict[str, Any]] = {}
            card_keys: list[str] = []
            for row in rows:
                msg = self.db.row_to_message(row)
                by_id[int(msg["id"])] = msg
                if msg["card_key"]:
                    card_keys.append(str(msg["card_key"]))
            if card_keys:
                histories = self._load_card_histories(conn, card_keys, owner_key_id=owner_key_id)
                for msg in by_id.values():
                    if msg["card_key"]:
                        msg["history"] = histories.get(msg["card_key"], {})
        return [by_id[mid] for mid in deduped if mid in by_id]

    def mutate_message(
        self,
        msg_id: int,
        action: str,
        *,
        owner_key_id: int | None = None,
        origin_device_id: str = "",
        desired_value: bool | None = None,
    ) -> dict[str, Any] | None:
        now = time.time()
        m_clause = "" if owner_key_id is None else " AND owner_key_id = ?"
        m_params: list[Any] = [msg_id, now] + ([] if owner_key_id is None else [owner_key_id])
        deferred_sync: tuple[int, dict[str, Any], int, int] | None = None
        read_delta = 0
        row_kind = "message"
        row_channel = "default"
        row_level = "active"
        with self.db.tx(write=True) as conn:
            row = conn.execute(
                "SELECT * FROM messages WHERE id=? AND (expires_at=0 OR expires_at>?)" + m_clause,
                m_params,
            ).fetchone()
            if not row:
                return None
            was_read = bool(row["is_read"])
            row_kind = str(row["kind"] or "message")
            row_channel = str(row["channel_id"] or "default")
            row_level = str(row["level"] or "active")
            if action == "read":
                conn.execute("UPDATE messages SET is_read=1, read_at=? WHERE id=?", (now, msg_id))
                with self._read_grace_lock:
                    self._read_grace[msg_id] = now
                if not was_read and row_kind == "message":
                    read_delta = -1
            elif action == "unread":
                conn.execute("UPDATE messages SET is_read=0, read_at=0 WHERE id=?", (msg_id,))
                if was_read and row_kind == "message":
                    read_delta = 1
            elif action == "star":
                conn.execute("UPDATE messages SET starred=? WHERE id=?", (0 if row["starred"] else 1, msg_id))
            elif action == "pin":
                conn.execute("UPDATE messages SET pinned=? WHERE id=?", (0 if row["pinned"] else 1, msg_id))
            elif action in ("read_later", "read-later"):
                cur_rl = float(row["read_later_at"] or 0) > 0
                target_rl = (not cur_rl) if desired_value is None else bool(desired_value)
                conn.execute("UPDATE messages SET read_later_at=? WHERE id=?", (now if target_rl else 0.0, msg_id))
            else:
                raise ValueError("未知操作")
            updated = self.db.row_to_message(conn.execute("SELECT * FROM messages WHERE id=?", (msg_id,)).fetchone())
            eff_owner = owner_key_id if owner_key_id is not None else int(row["owner_key_id"] or 0)
            unread = self.unread_count(conn, owner_key_id=eff_owner)
            slim_updated = self._slim_message_for_sync(updated)
            try:
                deferred_sync = self.auth.append_sync_event(
                    owner_key_id=int(eff_owner or 0),
                    entity_type="live_card" if updated.get("kind") == "live_card" else "message",
                    entity_id=str(updated.get("card_key") or msg_id),
                    op="upsert",
                    payload={"message": slim_updated, "unread": unread, "action": action},
                    origin_device_id=origin_device_id,
                    conn=conn,
                    defer_publish=True,
                )
            except Exception as exc:
                logger.debug("inline mutate sync_event skipped: %s", exc)
        channels_snap: list[dict[str, Any]] | None = None
        if action in ("read", "unread"):
            if read_delta != 0:
                channels_snap = self._bump_channels_cache_on_read_toggle(
                    eff_owner, row_channel, level=row_level, delta=read_delta
                )
            else:
                with self._channels_cache_lock:
                    entry = self._channels_cache.get(eff_owner)
                    if entry and (now - entry[0]) <= 30.0:
                        channels_snap = [dict(it) for it in entry[1]]
        elif action in ("star", "read_later", "read-later"):
            with self._channels_cache_lock:
                entry = self._channels_cache.get(eff_owner)
                if entry and (now - entry[0]) <= 30.0:
                    channels_snap = [dict(it) for it in entry[1]]
        if channels_snap is None:
            self._invalidate_channels_cache(eff_owner)
            channels_snap = self.list_channels(owner_key_id=eff_owner)
        self.hub.publish(
            "message_update",
            {"message": slim_updated, "unread": unread, "channels": channels_snap},
            owner_key_id=eff_owner,
        )
        if deferred_sync is not None:
            _, sync_ev_obj, sync_uid, sync_oid = deferred_sync
            self.auth.publish_sync_event(sync_ev_obj, user_id=sync_uid, owner_key_id=sync_oid)
        if action in ("read", "unread"):
            self._dispatch_silent_badge_sync(eff_owner, unread, origin_device_id=origin_device_id)
        return {"message": updated, "unread": unread}

    def mark_all_read(
        self,
        channel_id: str = "",
        *,
        owner_key_id: int | None = None,
        origin_device_id: str = "",
    ) -> dict[str, Any]:
        # admin 全量视图（owner_key_id=None）不能清空所有信箱：默认只作用于默认信箱。
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        owner_tail: list[Any] = [owner]
        now = time.time()
        with self.db.tx(write=True) as conn:
            if channel_id:
                subtree_ids = self._channel_subtree_ids(conn, channel_id)
                ph = ",".join("?" for _ in subtree_ids)
                cur = conn.execute(
                    f"UPDATE messages SET is_read=1, read_at=? WHERE is_read=0 AND kind='message' "
                    f"AND channel_id IN ({ph}) "
                    f"AND owner_key_id = ?",
                    [now, *subtree_ids, *owner_tail],
                )
            else:
                cur = conn.execute(
                    "UPDATE messages SET is_read=1, read_at=? WHERE is_read=0 AND kind='message' AND owner_key_id = ?",
                    [now, *owner_tail],
                )
            unread = self.unread_count(conn, owner_key_id=owner)
            count = cur.rowcount
        if count > 0:
            self._invalidate_channels_cache(owner)
            # 走按 owner 分发的全局广播，确保每个设备订阅者收到按自己信箱计算的
            # unread / channels，而不是只发给单一 owner 或全量混算的数据。
            self._publish_owner_scoped("badge_sync", {"channel": channel_id})
            self._emit_sync_event(
                owner_key_id=owner,
                entity_type="message",
                entity_id=channel_id or "all",
                op="read_all",
                payload={
                    "channel": channel_id,
                    "updated": count,
                    "unread": unread,
                },
                origin_device_id=origin_device_id,
            )
            self._dispatch_silent_badge_sync(owner, unread, origin_device_id=origin_device_id)
        return {"ok": True, "updated": count, "unread": unread}

    def _emit_sync_event(
        self,
        *,
        owner_key_id: int,
        entity_type: str,
        entity_id: str,
        op: str,
        payload: dict[str, Any],
        origin_device_id: str = "",
        user_id: int = 0,
    ) -> None:
        try:
            self.auth.append_sync_event(
                user_id=user_id,
                owner_key_id=int(owner_key_id or 0),
                entity_type=entity_type,
                entity_id=entity_id,
                op=op,
                payload=payload,
                origin_device_id=origin_device_id,
            )
        except Exception as exc:
            logger.debug("emit sync_event skipped: %s", exc)

    def _dispatch_silent_badge_sync(
        self,
        owner_key_id: int,
        unread: int,
        *,
        origin_device_id: str = "",
        delay_seconds: float = 0.35,
    ) -> None:
        """后缘合批静默 APNs 角标同步：短时间内连续已读只发 1 次，且必达最终精确未读数。"""
        if not self._apns_config.is_configured or int(owner_key_id or 0) <= 0:
            return
        oid = int(owner_key_id)

        def _fire() -> None:
            with self._badge_sync_lock:
                self._badge_sync_timers.pop(oid, None)
                pending = self._badge_sync_pending.pop(oid, None)
            if pending is None or self._stop.is_set():
                return
            final_unread, origin_dev = pending

            def _send() -> None:
                try:
                    with self.db.tx(write=False) as conn:
                        rows = conn.execute(
                            "SELECT id, apns_token, apns_env, bundle_id, device_id "
                            "FROM devices WHERE owner_key_id=? AND channel_type='apns' AND active=1 AND apns_token!=''",
                            (oid,),
                        ).fetchall()
                    payload = {
                        "aps": {"content-available": 1, "badge": max(0, int(final_unread))},
                        "poster": {"sync_badge": True, "unread": max(0, int(final_unread))},
                    }
                    targets = [
                        r for r in rows
                        if not (origin_dev and str(r["device_id"] or "") == origin_dev)
                    ]
                    if len(targets) <= 1:
                        for r in targets:
                            self._send_apns_push(
                                str(r["apns_token"]),
                                payload,
                                config=self._apns_config,
                                apns_env=str(r["apns_env"] or ""),
                                bundle_id=str(r["bundle_id"] or ""),
                                push_type="background",
                                priority=5,
                                collapse_id=f"badge-sync-{oid}",
                            )
                    else:
                        futs = [
                            self._http_pool.submit(
                                self._send_apns_push,
                                str(r["apns_token"]),
                                payload,
                                config=self._apns_config,
                                apns_env=str(r["apns_env"] or ""),
                                bundle_id=str(r["bundle_id"] or ""),
                                push_type="background",
                                priority=5,
                                collapse_id=f"badge-sync-{oid}",
                            )
                            for r in targets
                        ]
                        wait(futs, timeout=15.0)
                except Exception as exc:
                    logger.debug("silent badge sync failed: %s", exc)

            try:
                self._pool.submit(_send)
            except RuntimeError:
                pass

        with self._badge_sync_lock:
            self._badge_sync_pending[oid] = (max(0, int(unread)), str(origin_device_id or ""))
            old_timer = self._badge_sync_timers.get(oid)
            if old_timer is not None:
                old_timer.cancel()
            timer = threading.Timer(max(0.05, float(delay_seconds)), _fire)
            timer.daemon = True
            self._badge_sync_timers[oid] = timer
            timer.start()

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
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        if sync_delivery:
            return self._deliver_web_push(
                msg, target_devices, allow_fallback, channel_name=channel_name, owner_key_id=owner
            )
        fut = self._pool.submit(
            self._deliver_web_push, msg, target_devices, allow_fallback,
            channel_name=channel_name, owner_key_id=owner,
        )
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
            eff_payload = apns_payload if apns_payload is not None else push_payload
            e2e_mode = str(getattr(self._apns_config, "e2e_mode", "auto") or "auto").strip().lower()
            if apns_push_type == "alert" and e2e_mode != "off" and isinstance(eff_payload, dict):
                dev_pub = str(dev.get("enc_pub_key") or "").strip()
                dev_kid = str(dev.get("enc_key_id") or "").strip()
                if dev_pub and dev_kid:
                    try:
                        # 端到端加密模式下无需把 hydrate_token 放进 APNs 载荷，本地即可离线解密完整内容
                        inner_for_e2e = dict(eff_payload)
                        if isinstance(eff_payload.get("poster"), dict) and "hydrate_token" in eff_payload["poster"]:
                            p_copy = dict(eff_payload["poster"])
                            p_copy.pop("hydrate_token", None)
                            inner_for_e2e["poster"] = p_copy
                        eff_payload = encrypt_apns_alert_payload(
                            inner_for_e2e,
                            recipient_pub_b64u=dev_pub,
                            key_id=dev_kid,
                        )
                    except Exception as exc:
                        logger.warning("APNs HPKE encryption failed for device %s: %s", dev.get("id"), exc)
                        if e2e_mode == "strict":
                            return {
                                "ok": False,
                                "status": 0,
                                "gone": False,
                                "reason": "E2EEncryptionFailed",
                                "error": f"端到端加密失败（strict 模式禁止明文回退）：{exc}",
                            }
                        eff_payload = redact_apns_payload_for_relay(eff_payload, push_type="alert")
                elif e2e_mode == "strict":
                    return {
                        "ok": False,
                        "status": 0,
                        "gone": False,
                        "reason": "E2EPublicKeyMissing",
                        "error": "设备尚未上报端到端加密公钥（strict 模式禁止明文回退）",
                    }
            return self._send_apns_push(
                device_token=str(dev.get("apns_token") or ""),
                payload=eff_payload,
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
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        priv_pem = self.get_setting("vapid_private_pem")
        pub_b64 = self.get_setting("vapid_public_b64")
        subject = self.get_setting("vapid_subject", "mailto:noreply@poster.app")
        if not is_valid_vapid_subject(subject):
            subject = "mailto:noreply@poster.app"
        channel_id = msg.get("channel", "default")

        with self.db.tx(write=False) as conn:
            # P0-1：定向投递只向本信箱注册的设备，绝不把内容推送到其它信箱的设备。
            # owner_key_id=None 表示管理端全局视图（不额外过滤）。
            if owner_key_id is None:
                rows = conn.execute("SELECT * FROM devices WHERE active=1 AND muted=0 AND channel_type!='app_session'").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM devices WHERE owner_key_id=? AND active=1 AND muted=0 AND channel_type!='app_session'",
                    (int(owner_key_id),),
                ).fetchall()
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
            msg_id_val = int(msg.get("id") or 0)
            eff_owner = int(owner_key_id) if owner_key_id is not None else int(msg.get("owner_key_id") or 0)
            # 仅在「直连 Apple APNs」或「开启中继零知识盲盒模式」时签发短期回源令牌；
            # 默认共享中继明文模式下不再把 bearer 回源令牌随通知一并交给中继。
            should_attach_hydrate = (
                self._apns_config.delivery_mode == "direct"
                or self._apns_config.relay_zero_knowledge
            )
            if (
                should_attach_hydrate
                and apns_push_type == "alert"
                and msg_id_val > 0
                and eff_owner > 0
                and not bool(msg.get("privacy"))
                and not bool(msg.get("delete"))
                and isinstance(apns_payload.get("poster"), dict)
            ):
                htok = self.issue_hydrate_token(msg_id_val, eff_owner)
                if htok:
                    apns_payload["poster"]["hydrate_token"] = htok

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
            msg_id_log = int(msg.get("id") or 0)
            msg_ch_log = str(msg.get("channel") or "default")
            msg_lvl_log = str(msg.get("level") or "active")
            dev_by_id = {str(d["id"]): d for d in matched_devices}
            db_updates: list[tuple[str, dict[str, Any]]] = []
            for dev_id, res in outcomes:
                if res["ok"]:
                    sent += 1
                    had_err = bool(str((dev_by_id.get(str(dev_id)) or {}).get("last_error") or "").strip())
                    with self._device_seen_lock:
                        last_ts = self._device_seen_flushed.get(str(dev_id), 0.0)
                        need_flush = had_err or (now - last_ts >= 60.0)
                        if need_flush:
                            self._device_seen_flushed[str(dev_id)] = now
                    if need_flush:
                        db_updates.append((dev_id, res))
                else:
                    failed += 1
                    db_updates.append((dev_id, res))
            if db_updates:
                with self.db.tx(write=True) as conn:
                    for dev_id, res in db_updates:
                        if res["ok"]:
                            conn.execute("UPDATE devices SET last_seen_at=?, last_error='' WHERE id=?", (now, dev_id))
                        else:
                            err_msg = str(res.get("error") or "")[:240]
                            logger.warning(
                                "Push delivery failed: msg_id=%s channel=%s level=%s dev=%s status=%s gone=%s reason=%s error=%s",
                                msg_id_log,
                                msg_ch_log,
                                msg_lvl_log,
                                str(dev_id)[:12],
                                res.get("status"),
                                bool(res.get("gone")),
                                res.get("reason") or "",
                                err_msg,
                            )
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
            if has_apns and sent > 0:
                logger.info(
                    "Push delivery completed: msg_id=%s channel=%s level=%s sent=%d failed=%d pruned=%d",
                    msg_id_log,
                    msg_ch_log,
                    msg_lvl_log,
                    sent,
                    failed,
                    pruned,
                )

        return {"sent": sent, "failed": failed, "pruned": pruned}

    def send_device_test(self, dev_id: str, owner_key_id: int | None = None) -> dict[str, Any]:
        # owner_key_id=None 表示管理端：可测试任意信箱的设备。
        ch_type = "webpush"
        with self.db.tx(write=False) as conn:
            if owner_key_id is None:
                row = conn.execute("SELECT channel_type FROM devices WHERE id=?", (dev_id,)).fetchone()
            else:
                row = conn.execute(
                    "SELECT channel_type FROM devices WHERE id=? AND owner_key_id=?",
                    (dev_id, int(owner_key_id)),
                ).fetchone()
            if not row:
                raise KeyError("设备不存在")
            if row["channel_type"]:
                ch_type = str(row["channel_type"])
        if ch_type == "app_session":
            raise ValueError("该设备仅通过应用在线同步，尚未开启 APNs 远程推送")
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
            "icon": "",
            "level": "active",
            "badge": self.unread_count(owner_key_id=owner_key_id),
        }
        return self._deliver_web_push(test_msg, [dev_id], False, owner_key_id=owner_key_id)

    # ---------- Background Scheduler, TTL, Retention & Orphan Media GC ----------
    def gc_orphan_media(
        self,
        *,
        min_age_seconds: float = 300.0,
        ttl_seconds: float | None = None,
        burn_after_read_seconds: float | None = None,
        max_mb: float | None = None,
        media_dir: Path | None = None,
    ) -> int:
        """Delete orphan, read-burned, TTL-expired, or over-quota /media/<hash>.<ext> files."""
        media_dir = media_dir if media_dir is not None else (self.db.path.parent / "media")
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
        index_ready = str(self.db.get_setting("media_index_ready", "0") or "0") == "1"
        if not index_ready:
            # 一次性将存量消息的媒体引用回填至索引表 message_media，之后所有 GC 永不再全表扫描 body/blocks_json。
            backfill_pairs: list[tuple[str, int]] = []
            with self.db.tx(write=False) as conn:
                for r in conn.execute("SELECT id, icon, image, images_json, body, blocks_json FROM messages"):
                    mid = int(r["id"])
                    found_bf: set[str] = set()
                    for col_val in (r["icon"], r["image"], r["images_json"], r["body"], r["blocks_json"]):
                        if col_val:
                            found_bf.update(_MEDIA_REF_RE.findall(str(col_val)))
                    for fn in found_bf:
                        backfill_pairs.append((fn, mid))
            with self.db.tx(write=True) as conn:
                if backfill_pairs:
                    conn.executemany(
                        "INSERT OR IGNORE INTO message_media(filename, message_id) VALUES (?,?)",
                        backfill_pairs,
                    )
                conn.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES ('media_index_ready', '1', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value='1', updated_at=excluded.updated_at",
                    (now,),
                )

        with self.db.tx(write=False) as conn:
            for r in conn.execute(
                "SELECT mm.filename, m.id, m.is_read, m.read_at, m.pinned, m.starred, m.read_later_at "
                "FROM message_media mm JOIN messages m ON m.id = mm.message_id"
            ):
                mid = int(r["id"])
                fname = str(r["filename"])
                is_prot = bool(r["pinned"]) or bool(r["starred"]) or (float(r["read_later_at"] or 0) > 0)
                is_unread = not bool(r["is_read"])
                with self._read_grace_lock:
                    mem_grace = self._read_grace.get(mid)
                db_read_at = float(r["read_at"] or 0.0)
                grace_start = mem_grace if mem_grace is not None else (db_read_at if db_read_at > 0.0 else None)
                in_read_grace = (grace_start is not None) and ((now - grace_start) < burn_after_read_seconds)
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

        with self._read_grace_lock:
            if len(self._read_grace) > 512:
                self._read_grace = {k: v for k, v in self._read_grace.items() if (now - v) < 3600}

        removed = 0
        survivors: list[tuple[os.DirEntry[str], float, int]] = []
        unlinked_names: list[str] = []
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
                    unlinked_names.append(fname)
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
                        unlinked_names.append(entry.name)
                        total_bytes -= fsize
                        removed += 1
                    except OSError:
                        pass
        if unlinked_names:
            with self.db.tx(write=True) as conn:
                for i in range(0, len(unlinked_names), 400):
                    chunk = unlinked_names[i : i + 400]
                    ph = ",".join("?" for _ in chunk)
                    conn.execute(f"DELETE FROM media_owners WHERE filename IN ({ph})", tuple(chunk))
        return removed

    def cleanup_media_files(
        self,
        *,
        media_dir: Path | None = None,
        max_mb: float | None = None,
        min_age_seconds: float = 0.0,
    ) -> int:
        """Alias for quota-driven synchronous media cleanup during uploads."""
        return self.gc_orphan_media(
            min_age_seconds=min_age_seconds,
            max_mb=max_mb,
            media_dir=media_dir,
        )

    def _delete_message_rows(self, conn, rows) -> int:
        if not rows:
            return 0
        msg_ids: list[int] = []
        owned_card_keys: dict[int, list[str]] = {}
        unowned_card_keys: list[str] = []
        for r in rows:
            msg_ids.append(int(r["id"]))
            ck = r["card_key"]
            if ck:
                try:
                    owner = int(r["owner_key_id"] or 0)
                except (IndexError, KeyError, TypeError, ValueError):
                    owner = 0
                if owner:
                    owned_card_keys.setdefault(owner, []).append(str(ck))
                else:
                    unowned_card_keys.append(str(ck))

        # 批量分块删除（每批 400 条），将 O(3N) 次 SQLite 调用缩减为 O(3 * N/400)，删除大频道提速 10~50 倍。
        for i in range(0, len(msg_ids), 400):
            chunk = msg_ids[i : i + 400]
            ph = ",".join("?" for _ in chunk)
            conn.execute(f"DELETE FROM messages WHERE id IN ({ph})", tuple(chunk))
            conn.execute(f"DELETE FROM messages_fts WHERE rowid IN ({ph})", tuple(chunk))
            conn.execute(f"DELETE FROM message_media WHERE message_id IN ({ph})", tuple(chunk))

        for owner, keys in owned_card_keys.items():
            uniq_keys = list(dict.fromkeys(keys))
            for i in range(0, len(uniq_keys), 400):
                chunk = uniq_keys[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                conn.execute(
                    f"DELETE FROM card_history WHERE owner_key_id=? AND card_key IN ({ph})",
                    (owner, *chunk),
                )
        if unowned_card_keys:
            uniq_unowned = list(dict.fromkeys(unowned_card_keys))
            for i in range(0, len(uniq_unowned), 400):
                chunk = uniq_unowned[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                conn.execute(f"DELETE FROM card_history WHERE card_key IN ({ph})", tuple(chunk))
        return len(msg_ids)

    def process_due_tasks(self) -> dict[str, int]:
        now = time.time()
        dispatched = 0
        purged = 0
        # 两阶段投递：同一事务把到期任务认领为 processing，事务外投递后再回写终态。
        # 若进程在 push 前崩溃，重启后任务被恢复为 pending 重新投递（不丢任务）；
        # 若在 push 后、回写 sent 前崩溃，则靠消息幂等检测避免重复通知。
        claim = f"{_SCHED_CLAIM_PREFIX}{now}"
        with self.db.tx(write=True) as conn:
            due = conn.execute(
                "SELECT * FROM scheduled_pushes WHERE status='pending' AND run_at<=? ORDER BY run_at ASC LIMIT 20",
                (now,),
            ).fetchall()
            due_list = [dict(r) for r in due]
            for item in due_list:
                conn.execute(
                    "UPDATE scheduled_pushes SET status='processing', last_error=? WHERE id=?",
                    (claim, item["id"]),
                )

        for item in due_list:
            try:
                raw_obj = json.loads(item["payload_json"])
                if isinstance(raw_obj, dict) and "__poster_meta__" in raw_obj and "payload" in raw_obj:
                    meta = raw_obj.get("__poster_meta__") or {}
                    scope = str(meta.get("channel_scope") or "")
                    sched_source = str(meta.get("source") or "scheduled")
                    sched_owner = meta.get("owner_key_id")
                    sched_sender = meta.get("sent_key_id")
                    payload = raw_obj["payload"]
                else:
                    scope = ""
                    sched_source = "scheduled"
                    sched_owner = None
                    sched_sender = None
                    payload = raw_obj
                # 旧版任务没有 __poster_meta__.owner_key_id：显式落到默认信箱并告警，
                # 避免把历史任务误投递到全量视图 / 串到别的信箱。
                try:
                    owner = int(sched_owner) if sched_owner is not None else 0
                except (TypeError, ValueError):
                    owner = 0
                if owner <= 0:
                    owner = self.default_owner_key_id()
                    logger.warning(
                        "scheduled push %s has no __poster_meta__.owner_key_id (legacy payload); "
                        "routing to default mailbox %s",
                        item["id"], owner,
                    )
                if not isinstance(payload, dict):
                    raise ValueError("scheduled payload must be a JSON object")

                # 无 card_key 的任务注入 sched-<id> 并强制归档，确保消息落库、可被幂等检测。
                has_card_key = any(
                    payload.get(k) not in (None, "")
                    for k in ("card_key", "collapse_key", "collapseKey", "id")
                )
                if not has_card_key:
                    payload = dict(payload)
                    payload["card_key"] = f"sched-{item['id']}"
                    payload["is_archive"] = True
                final_card_key = _normalize_slug(
                    str(
                        payload.get("card_key")
                        or payload.get("collapse_key")
                        or payload.get("collapseKey")
                        or payload.get("id")
                        or ""
                    ),
                    LIMITS["card_key"],
                    lower=False,
                )

                # 投递前检查 (owner_key_id, card_key) 是否已存在近期消息：
                # 从崩溃中恢复的任务（可能有「push 成功但状态未落库」的歧义窗口），
                # 以及注入了专属 sched-<id> 的新建任务，都靠该检测避免重复通知。
                # 自带 card_key 的 upsert/patch 任务不检测：其目标消息往往在调度前
                # 就已存在（例如延迟修改实时卡片），检测会误吞掉合法更新。
                recovered = str(item.get("last_error") or "").startswith(_SCHED_CLAIM_PREFIX)
                already_delivered = False
                if final_card_key and (recovered or not has_card_key):
                    with self.db.tx(write=False) as conn:
                        already_delivered = conn.execute(
                            "SELECT 1 FROM messages WHERE owner_key_id=? AND card_key=? "
                            "AND updated_at >= ? LIMIT 1",
                            (owner, final_card_key, float(item["run_at"]) - 2.0),
                        ).fetchone() is not None
                if already_delivered:
                    logger.info(
                        "scheduled push %s already delivered (message %s/%s exists); "
                        "marking sent without re-notify",
                        item["id"], owner, final_card_key,
                    )
                else:
                    try:
                        sender_kid = int(sched_sender) if sched_sender is not None else owner
                    except (TypeError, ValueError):
                        sender_kid = owner
                    self.push(
                        payload,
                        channel_scope=scope,
                        source=sched_source,
                        owner_key_id=owner,
                        sent_key_id=sender_kid if sender_kid > 0 else owner,
                        sync_delivery=False,
                    )
                with self.db.tx(write=True) as conn:
                    conn.execute(
                        "UPDATE scheduled_pushes SET status='sent', last_error='' "
                        "WHERE id=? AND status='processing'",
                        (item["id"],),
                    )
                dispatched += 1
            except Exception as exc:
                logger.warning("scheduled push %s failed: %s", item["id"], exc)
                with self.db.tx(write=True) as conn:
                    conn.execute(
                        "UPDATE scheduled_pushes SET status='failed', last_error=? "
                        "WHERE id=? AND status='processing'",
                        (str(exc)[:240], item["id"]),
                    )

        purged_records: list[tuple[int, int, str, str]] = []
        with self.db.tx(write=True) as conn:
            expired = conn.execute(
                "SELECT id, owner_key_id, card_key, kind FROM messages WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            ).fetchall()
            for r in expired:
                purged_records.append((int(r["id"]), int(r["owner_key_id"] or 0), str(r["card_key"] or ""), str(r["kind"] or "message")))
            purged += self._delete_message_rows(conn, expired)

            all_chs = conn.execute(
                "SELECT id, parent_id, retention_days, owner_key_id FROM channels"
            ).fetchall()
            ch_parent = {str(r["id"]): str(r["parent_id"] or "") for r in all_chs}
            ch_ret_raw = {str(r["id"]): int(r["retention_days"] or 0) for r in all_chs}
            ch_owner_map = {str(r["id"]): int(r["owner_key_id"] or 0) for r in all_chs}
            for cid in ch_ret_raw:
                eff_ret = ch_ret_raw[cid]
                if eff_ret <= 0:
                    seen = {cid}
                    pid = ch_parent.get(cid, "")
                    while pid and pid not in seen:
                        seen.add(pid)
                        if ch_ret_raw.get(pid, 0) > 0:
                            eff_ret = ch_ret_raw[pid]
                            break
                        pid = ch_parent.get(pid, "")
                if eff_ret <= 0:
                    continue
                cutoff = now - eff_ret * 86400
                # 保护已置顶、已收藏与稍后阅读消息不被留存清理误删；有归属的频道仅清理该归属信箱。
                ch_own = ch_owner_map.get(cid, 0)
                if ch_own > 0:
                    stale = conn.execute(
                        "SELECT id, owner_key_id, card_key, kind FROM messages "
                        "WHERE channel_id=? AND owner_key_id=? AND kind='message' AND pinned=0 AND starred=0 "
                        "AND read_later_at<=0 AND created_at <= ?",
                        (cid, ch_own, cutoff),
                    ).fetchall()
                else:
                    stale = conn.execute(
                        "SELECT id, owner_key_id, card_key, kind FROM messages "
                        "WHERE channel_id=? AND kind='message' AND pinned=0 AND starred=0 "
                        "AND read_later_at<=0 AND created_at <= ?",
                        (cid, cutoff),
                    ).fetchall()
                for r in stale:
                    purged_records.append((int(r["id"]), int(r["owner_key_id"] or 0), str(r["card_key"] or ""), str(r["kind"] or "message")))
                purged += self._delete_message_rows(conn, stale)

            # sent / failed 记录同样按 7 天保留期清理，避免失败任务永久堆积。
            conn.execute(
                "DELETE FROM scheduled_pushes WHERE status IN ('sent','failed') AND created_at < ?",
                (now - 7 * 86400,),
            )

        if purged:
            # 对单次清理数量温和的场景逐条下发删除增量事件，确保客户端立即移除内存与本地缓存中的过期条目。
            owner_channels_cache: dict[int, tuple[int, list[dict[str, Any]]]] = {}
            for msg_id, own_id, ck, kind_val in purged_records[:50]:
                if own_id not in owner_channels_cache:
                    self._invalidate_channels_cache(own_id)
                    owner_channels_cache[own_id] = (
                        self.unread_count(owner_key_id=own_id),
                        self.list_channels(owner_key_id=own_id),
                    )
                own_unread, own_chs = owner_channels_cache[own_id]
                self.hub.publish(
                    "message_delete",
                    {"id": msg_id, "card_key": ck, "unread": own_unread, "channels": own_chs},
                    owner_key_id=own_id,
                )
                self._emit_sync_event(
                    owner_key_id=own_id,
                    entity_type="live_card" if kind_val == "live_card" else "message",
                    entity_id=str(ck or msg_id),
                    op="delete",
                    payload={"id": msg_id, "card_key": ck, "unread": own_unread, "channels": own_chs},
                )
            self._publish_owner_scoped("badge_sync")
        if (purged and (now - self._last_media_gc >= 60.0)) or (now - self._last_media_gc >= 600.0):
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
        while not self._stop.is_set() and not getattr(self.db, "_closed", False):
            with self._bg_cond:
                gen_before = self._bg_gen
            try:
                self.process_due_tasks()
            except RuntimeError:
                if self._stop.is_set() or getattr(self.db, "_closed", False):
                    break
                logger.exception("Background task loop error")
            except Exception:
                logger.exception("Background task loop error")
            if self._stop.is_set() or getattr(self.db, "_closed", False):
                break
            try:
                self._recover_stuck_scheduled_pushes(stale_only=True)
            except RuntimeError:
                if self._stop.is_set() or getattr(self.db, "_closed", False):
                    break
                logger.exception("Failed to recover stuck scheduled pushes in background loop")
            except Exception:
                logger.exception("Failed to recover stuck scheduled pushes in background loop")
            now = time.time()
            if now - self._last_revoked_prune >= _REVOKED_PRUNE_INTERVAL:
                self._last_revoked_prune = now
                try:
                    self.prune_revoked_sessions()
                except RuntimeError:
                    if self._stop.is_set() or getattr(self.db, "_closed", False):
                        break
                    logger.exception("Failed to prune revoked sessions in background loop")
                except Exception:
                    logger.exception("Failed to prune revoked sessions in background loop")
            delay = self._next_wakeup_delay()
            with self._bg_cond:
                if not self._stop.is_set() and self._bg_gen == gen_before:
                    self._bg_cond.wait(timeout=delay)

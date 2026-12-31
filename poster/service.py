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
    normalize_candle_item as _normalize_candle_item,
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

    # 3.5 candlestick 增量追加新 K 线或实时更新最新一根 K 线 (OHLCV tick)
    if btype == "candlestick" and (
        isinstance(patch.get("append_candle"), dict) or isinstance(patch.get("update_last_candle"), dict)
    ):
        updated = dict(cur)
        candles = [dict(x) for x in (cur.get("candles") or []) if isinstance(x, dict)]
        if isinstance(patch.get("update_last_candle"), dict) and candles:
            raw_u = patch["update_last_candle"]
            merged_last = dict(candles[-1])
            for k_src, k_dst in (
                ("t", "t"), ("time", "t"),
                ("o", "o"), ("open", "o"),
                ("h", "h"), ("high", "h"),
                ("l", "l"), ("low", "l"),
                ("c", "c"), ("close", "c"),
                ("v", "v"), ("volume", "v"),
                ("turnover", "turnover"), ("amount", "turnover"),
            ):
                if k_src in raw_u and raw_u[k_src] is not None:
                    merged_last[k_dst] = raw_u[k_src]
            norm_last = _normalize_candle_item(merged_last)
            if norm_last is not None:
                candles[-1] = norm_last
        if isinstance(patch.get("append_candle"), dict):
            norm_new_c = _normalize_candle_item(patch["append_candle"])
            if norm_new_c is not None:
                candles.append(norm_new_c)
        candles = candles[-LIMITS["max_candles"] :]
        updated["candles"] = candles
        if candles:
            last_c = float(candles[-1]["c"])
            updated["price"] = round(last_c, 6)
            base_ref = float(updated.get("prev_close") or 0) or float(candles[0]["o"])
            if base_ref > 0:
                updated["change"] = round(last_c - base_ref, 6)
                updated["change_pct"] = round(((last_c - base_ref) / base_ref) * 100.0, 4)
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
            if cur.get("type") in ("row", "stack") and isinstance(cur.get("items"), list):
                row_items = list(cur["items"])
                is_row = cur.get("type") == "row"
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
                    if is_row and isinstance(child, dict) and child.get("type") == "stack" and isinstance(child.get("items"), list):
                        st_items = list(child["items"])
                        for k, grand in enumerate(st_items):
                            if isinstance(grand, dict) and grand.get("id") == pid:
                                updated_g = _apply_single_block_patch(grand, raw_p, default_tone=default_tone, allow_row=False)
                                if updated_g is None:
                                    st_items.pop(k)
                                else:
                                    st_items[k] = updated_g
                                new_st = dict(child)
                                new_st["items"] = st_items
                                row_items[j] = new_st
                                new_row = dict(cur)
                                new_row["items"] = row_items
                                result[i] = new_row
                                matched = True
                                break
                        if matched:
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


from .channels_service import ChannelsServiceMixin
from .delivery_service import DeliveryServiceMixin
from .devices_service import DevicesServiceMixin
from .sse import (
    _CRITICAL_SSE_EVENTS,
    _BoundedThreadPool,
    _EncodedSSEPayload,
    SSEHub,
    _encode_sse_frame,
)




class PosterService(ChannelsServiceMixin, DevicesServiceMixin, DeliveryServiceMixin):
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
        self._recover_stuck_outbox()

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

    # ChannelsServiceMixin & DevicesServiceMixin provide channel/device methods.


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


    # DeliveryServiceMixin provides push delivery, media GC & scheduler loop.

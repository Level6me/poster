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
import urllib.error
import urllib.parse
import urllib.request

from .db import PosterDB
from .webpush import is_valid_vapid_subject, send_web_push

logger = logging.getLogger(__name__)

VALID_TONES = {"accent", "success", "warning", "danger", "indigo", "purple", "teal", "pink", "neutral"}
VALID_LEVELS = {"passive", "active", "timeSensitive", "critical"}
LEVEL_TO_URGENCY = {
    "passive": "very-low",
    "active": "normal",
    "timeSensitive": "high",
    "critical": "high",
}
_SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9_.-]+")
_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_NUM_RE = re.compile(r"-?\d+(?:\.\d+)?")
_PRIVATE_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
_MAX_BODY_CHARS = 200_000
_KEY_LAST_USED_FLUSH_INTERVAL = 60.0


def _allow_private_outbound() -> bool:
    return os.getenv("POSTER_ALLOW_PRIVATE_WEBHOOKS", "").strip().lower() in {"1", "true", "yes"}


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _safe_http_url(url: Any, *, allow_private: bool | None = None) -> str:
    """Validate http/https URL syntax and reject obvious local/private literal targets."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    permit_private = _allow_private_outbound() if allow_private is None else allow_private
    if not permit_private:
        if host in _PRIVATE_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
            return ""
        try:
            ip_obj = ipaddress.ip_address(host)
            if _is_forbidden_ip(ip_obj):
                return ""
        except ValueError:
            pass
    return raw


def _validate_outbound_url(url: Any) -> str:
    """Strict outbound SSRF check (syntax + DNS resolution against private/loopback ranges)."""
    safe = _safe_http_url(url)
    if not safe:
        raise ValueError("仅允许公网 http/https 回调地址")
    if _allow_private_outbound():
        return safe
    parsed = urllib.parse.urlsplit(safe)
    host = (parsed.hostname or "").strip()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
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
    return safe


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every HTTP 3xx redirect target against SSRF rules (max 3 hops)."""

    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_outbound_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


_SAFE_OUTBOUND_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


def _escape_like(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _to_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, list):
        val = val[-1] if val else ""
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def _to_int(val: Any, default: int = 0) -> int:
    if isinstance(val, list):
        val = val[-1] if val else ""
    if val is None or val == "":
        return default
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return default


def _to_scalar_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, list):
        return str(val[-1]) if val else default
    return str(val)


def _to_str_list(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    return [x.strip() for x in str(val).split(",") if x.strip()]


def _strip_markdown(text: str) -> str:
    s = re.sub(r"```[\s\S]*?```", " ", text)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"!\[[^\]]*\]\([^)]+\)", " ", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = re.sub(r"[#>*_~]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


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


def _normalize_metrics_items(
    raw_metrics: Any,
    *,
    with_label_flag: bool = False,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    if isinstance(raw_metrics, dict):
        for k, v in raw_metrics.items():
            if isinstance(v, dict):
                tone = str(v.get("tone") or "accent")
                entry: dict[str, Any] = {
                    "key": str(v.get("key") or k),
                    "label": str(v.get("label") or k),
                    "value": str(v.get("value") if v.get("value") is not None else ""),
                    "unit": str(v.get("unit") or ""),
                    "delta": str(v.get("delta") or ""),
                    "tone": tone if tone in VALID_TONES else "accent",
                }
                if with_label_flag:
                    entry["_explicit_label"] = "label" in v and v["label"] is not None
                items.append(entry)
            else:
                entry = {
                    "key": str(k),
                    "label": str(k),
                    "value": str(v),
                    "unit": "",
                    "delta": "",
                    "tone": "accent",
                }
                if with_label_flag:
                    entry["_explicit_label"] = False
                items.append(entry)
    elif isinstance(raw_metrics, list):
        for idx, item in enumerate(raw_metrics):
            if not isinstance(item, dict):
                continue
            label = str(item.get("label") or item.get("key") or f"项 {idx + 1}")
            key = str(item.get("key") or label)
            tone = str(item.get("tone") or "accent")
            entry = {
                "key": key,
                "label": label,
                "value": str(item.get("value") if item.get("value") is not None else ""),
                "unit": str(item.get("unit") or ""),
                "delta": str(item.get("delta") or ""),
                "tone": tone if tone in VALID_TONES else "accent",
            }
            if with_label_flag:
                entry["_explicit_label"] = "label" in item and item["label"] is not None
            items.append(entry)
    return items


def _normalize_blocks(raw_blocks: Any) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    if not isinstance(raw_blocks, list):
        return blocks
    for blk in raw_blocks:
        if not isinstance(blk, dict) or not blk.get("type"):
            continue
        b = dict(blk)
        if b["type"] == "metrics":
            b["items"] = _normalize_metrics_items(b.get("items"))
        elif b["type"] == "progress":
            tone = str(b.get("tone") or "accent")
            b["label"] = str(b.get("label") or "")
            b["percent"] = max(0, min(100, _to_int(b.get("percent"), 0)))
            b["tone"] = tone if tone in VALID_TONES else "accent"
        elif b["type"] == "timeline":
            b["items"] = [dict(x) for x in (b.get("items") or []) if isinstance(x, dict)]
        blocks.append(b)
    return blocks


def normalize_push_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize Bark-compatible camelCase/snake_case and Poster structured push payloads."""
    def pick(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        return default

    channel_raw = _to_scalar_str(pick("channel", "group", default="default"), "default").strip() or "default"
    channel_id = _SAFE_SLUG_RE.sub("-", channel_raw).strip("-").lower()[:48] or "default"
    channel_display = channel_raw[:48]

    card_key_raw = _to_scalar_str(pick("card_key", "collapse_key", "collapseKey", "id", default=""), "").strip()
    card_key = _SAFE_SLUG_RE.sub("-", card_key_raw).strip("-")[:80] if card_key_raw else ""

    title = _to_scalar_str(pick("title", default=""), "").strip()[:300]
    subtitle = _to_scalar_str(pick("subtitle", default=""), "").strip()[:300]
    body = _to_scalar_str(pick("body", "markdown", "content", default=""), "")[:_MAX_BODY_CHARS]
    summary = _to_scalar_str(pick("summary", default=""), "").strip()[:280]
    thread = _to_scalar_str(pick("thread", "topic", default=""), "").strip()[:120]
    footer = _to_scalar_str(pick("footer", default=""), "").strip()[:240]

    tone = _to_scalar_str(pick("tone", "color", default="accent"), "accent").strip() or "accent"
    if tone not in VALID_TONES:
        tone = "accent"

    level_raw = _to_scalar_str(pick("level", default="active"), "active").strip() or "active"
    level_map = {
        "passive": "passive",
        "active": "active",
        "timesensitive": "timeSensitive",
        "time_sensitive": "timeSensitive",
        "critical": "critical",
    }
    level = level_map.get(level_raw.lower(), "active")
    if _to_bool(pick("silent", default=False), False):
        level = "passive"

    # Blocks
    blocks = _normalize_blocks(pick("blocks", default=None))

    # Shorthand top-level structured keys: metrics / progress / bilingual / timeline
    raw_metrics = pick("metrics", default=None)
    if raw_metrics:
        blocks.insert(0, {"type": "metrics", "items": _normalize_metrics_items(raw_metrics)})
    raw_progress = pick("progress", default=None)
    if isinstance(raw_progress, dict):
        p_tone = str(raw_progress.get("tone") or tone)
        blocks.append(
            {
                "type": "progress",
                "label": str(raw_progress.get("label") or ""),
                "percent": max(0, min(100, _to_int(raw_progress.get("percent"), 0))),
                "tone": p_tone if p_tone in VALID_TONES else tone,
            }
        )
    elif isinstance(raw_progress, (int, float)):
        blocks.append({"type": "progress", "label": "", "percent": max(0, min(100, int(raw_progress))), "tone": tone})

    raw_bilingual = pick("bilingual", default=None)
    if isinstance(raw_bilingual, dict):
        blocks.append(
            {
                "type": "bilingual",
                "translation": str(raw_bilingual.get("translation") or ""),
                "original": str(raw_bilingual.get("original") or ""),
            }
        )

    raw_timeline = pick("timeline", default=None)
    if isinstance(raw_timeline, list):
        blocks.append({"type": "timeline", "items": [dict(x) for x in raw_timeline if isinstance(x, dict)]})

    # Images
    image = _safe_http_url(_to_scalar_str(pick("image", default="")), allow_private=True)
    images: list[str] = []
    raw_images = pick("images", default=None)
    if isinstance(raw_images, list):
        for u in raw_images:
            su = _safe_http_url(u, allow_private=True)
            if su and su not in images:
                images.append(su)
    elif isinstance(raw_images, str) and raw_images.strip():
        for u in raw_images.split(","):
            su = _safe_http_url(u, allow_private=True)
            if su and su not in images:
                images.append(su)
    if image and image not in images:
        images.insert(0, image)
    if not image and images:
        image = images[0]

    # Actions
    actions: list[dict[str, Any]] = []
    raw_actions = pick("actions", default=None)
    if isinstance(raw_actions, list):
        for act in raw_actions:
            if not isinstance(act, dict):
                continue
            atype = str(act.get("type") or "open_url").strip()
            label = str(act.get("label") or "").strip()[:48]
            if not label:
                continue
            if atype in {"open_url", "webhook"}:
                target_url = _safe_http_url(
                    act.get("url") or act.get("value"),
                    allow_private=(atype == "open_url"),
                )
                if not target_url:
                    continue
                method = str(act.get("method") or "POST").strip().upper()
                actions.append(
                    {
                        "type": atype,
                        "label": label,
                        "url": target_url,
                        "method": method if method in {"GET", "POST"} else "POST",
                        "tone": str(act.get("tone") or "neutral"),
                    }
                )
            elif atype == "copy":
                actions.append(
                    {
                        "type": "copy",
                        "label": label,
                        "value": str(act.get("value") or ""),
                        "tone": str(act.get("tone") or "neutral"),
                    }
                )

    # Auto-derive summary if missing
    if not summary:
        if body:
            summary = _strip_markdown(body)[:140]
        else:
            for blk in blocks:
                if blk.get("type") == "metrics" and blk.get("items"):
                    parts = [
                        f"{it.get('label')}: {it.get('value')}{it.get('unit') or ''}"
                        for it in blk["items"][:3]
                    ]
                    summary = " · ".join(parts)[:140]
                    break
                if blk.get("type") == "bilingual" and blk.get("translation"):
                    summary = str(blk["translation"])[:140]
                    break
                if blk.get("type") == "markdown" and blk.get("text"):
                    summary = _strip_markdown(str(blk["text"]))[:140]
                    break

    ttl = max(0, _to_int(pick("ttl", default=0), 0))
    delay = max(0, _to_int(pick("delay", default=0), 0))
    schedule_at_raw = pick("schedule_at", "scheduleAt", default=0)
    if isinstance(schedule_at_raw, list):
        schedule_at_raw = schedule_at_raw[-1] if schedule_at_raw else 0
    schedule_at = 0.0
    if schedule_at_raw:
        try:
            schedule_at = float(schedule_at_raw)
        except (ValueError, TypeError):
            schedule_at = 0.0
    elif delay > 0:
        schedule_at = time.time() + delay

    badge_raw = pick("badge", default=None)
    if isinstance(badge_raw, list):
        badge_raw = badge_raw[-1] if badge_raw else None
    badge: int | None = None
    if badge_raw is not None and str(badge_raw).strip().lower() not in {"", "auto"}:
        badge = max(0, _to_int(badge_raw, 0))

    mode = _to_scalar_str(pick("mode", "update_mode", default="new"), "new").strip().lower() or "new"
    if mode not in {"new", "upsert", "patch"}:
        mode = "new"
    kind = _to_scalar_str(
        pick("kind", default="live_card" if mode in {"upsert", "patch"} else "message"),
        "message",
    ).strip()
    if kind not in {"message", "live_card"}:
        kind = "message"

    notify_raw = pick("notify", default=None)
    if notify_raw is None:
        notify = (kind != "live_card") and (level != "passive")
    else:
        notify = _to_bool(notify_raw, True)

    pinned_explicit = "pinned" in raw and raw["pinned"] is not None

    return {
        "mode": mode,
        "kind": kind,
        "card_key": card_key,
        "channel": channel_id,
        "channel_display": channel_display,
        "thread": thread,
        "title": title,
        "subtitle": subtitle,
        "summary": summary,
        "body": body,
        "blocks": blocks,
        "actions": actions,
        "tags": _to_str_list(pick("tags", default=[])),
        "icon": _safe_http_url(_to_scalar_str(pick("icon", default="")), allow_private=True),
        "image": image,
        "images": images,
        "url": _safe_http_url(_to_scalar_str(pick("url", default="")), allow_private=True),
        "copy": _to_scalar_str(pick("copy", "copy_text", default=""), "")[:2000],
        "auto_copy": _to_bool(pick("autoCopy", "auto_copy", default=False), False),
        "tone": tone,
        "level": level,
        "privacy": _to_bool(pick("privacy", default=False), False),
        "pinned": _to_bool(pick("pinned", default=(kind == "live_card")), kind == "live_card"),
        "pinned_explicit": pinned_explicit,
        "is_archive": _to_bool(pick("isArchive", "is_archive", default=True), True),
        "delete": _to_bool(pick("delete", default=False), False),
        "ttl": ttl,
        "badge": badge,
        "schedule_at": schedule_at,
        "devices": _to_str_list(pick("devices", "device_keys", "deviceKeys", default=[])),
        "notify": notify,
        "footer": footer,
        "timeline_append": pick("timeline_append", "timelineAppend", default=None),
        "fallback": _to_bool(pick("fallback", default=(level == "critical")), level == "critical"),
    }


class SSEHub:
    def __init__(self, max_subscribers: int = 24):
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
    def __init__(self, db: PosterDB, *, start_background: bool = True, web_push_sender=None):
        self.db = db
        self.hub = SSEHub()
        self.started_at = time.time()
        self._send_web_push = web_push_sender or send_web_push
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

    def shutdown(self) -> None:
        self._stop.set()
        self._wake_bg()
        self.hub.close_all()
        if self._bg_thread and self._bg_thread.is_alive():
            self._bg_thread.join(timeout=2.0)
        self._pool.shutdown(wait=True, cancel_futures=True)
        self._http_pool.shutdown(wait=True, cancel_futures=True)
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
        now = time.time()
        with self.db.tx(write=True) as conn:
            conn.execute(
                "INSERT INTO channels(id, name, icon, color, quiet_start, quiet_end, retention_days, sort_order, created_at) "
                "VALUES (?,?,?,?,?,?,?,50,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, icon=excluded.icon, color=excluded.color, "
                "quiet_start=excluded.quiet_start, quiet_end=excluded.quiet_end, retention_days=excluded.retention_days",
                (cid, name, icon, color, q_start, q_end, retention, now),
            )
            row = dict(conn.execute("SELECT * FROM channels WHERE id=?", (cid,)).fetchone())
        if retention > 0:
            self._wake_bg()
        self.hub.publish("channel_update", {"channel": row})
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
            self.hub.publish("channel_update", {"deleted": channel_id, "fallback": "default", "unread": unread})
        return deleted

    # ---------- Devices (Web Push Subscriptions) ----------
    def register_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        sub = payload.get("subscription") if isinstance(payload.get("subscription"), dict) else payload
        endpoint = _safe_http_url(sub.get("endpoint"))
        keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
        p256dh = str(keys.get("p256dh") or payload.get("p256dh") or "").strip()
        auth = str(keys.get("auth") or payload.get("auth") or "").strip()
        if not endpoint or not p256dh or not auth:
            raise ValueError("无效的 Web Push 订阅参数")
        name = str(payload.get("name") or "当前设备").strip()[:60]
        platform = str(payload.get("platform") or "").strip()[:48]
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute("SELECT id FROM devices WHERE endpoint=?", (endpoint,)).fetchone()
            if existing:
                dev_id = existing["id"]
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, p256dh=?, auth=?, active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (name, platform, p256dh, auth, now, dev_id),
                )
            else:
                dev_id = "dev_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, name, platform, endpoint, p256dh, auth, subscribed_channels, muted, active, created_at, last_seen_at) "
                    "VALUES (?,?,?,?,?,?,?,0,1,?,?)",
                    (dev_id, name, platform, endpoint, p256dh, auth, channels_str, now, now),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _sanitize_device(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "platform": row["platform"],
            "endpoint_host": urllib.parse.urlsplit(row["endpoint"]).netloc,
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

    # ---------- Push / Upsert / Patch / Retract ----------
    def unread_count(self, conn=None) -> int:
        now = time.time()
        sql = "SELECT COUNT(*) FROM messages WHERE is_read=0 AND kind='message' AND (expires_at=0 OR expires_at>?)"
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
    ) -> dict[str, Any]:
        p = normalize_push_payload(raw_payload)
        if channel_scope:
            p["channel"] = channel_scope
        now = time.time()

        # Retract / Delete existing message by card_key / id
        if p["delete"]:
            if not p["card_key"]:
                raise ValueError("撤回通知需要提供 id 或 collapse_key")
            deleted = self.delete_by_key_or_id(p["card_key"], channel_scope=channel_scope)
            return {"ok": True, "deleted": deleted, "card_key": p["card_key"]}

        # Delayed / Scheduled Push (preserve channel_scope in envelope so delayed tasks cannot escalate)
        if p["schedule_at"] > now + 1.0:
            sched_payload = dict(raw_payload)
            sched_payload.pop("delay", None)
            sched_payload.pop("schedule_at", None)
            sched_payload.pop("scheduleAt", None)
            if channel_scope:
                sched_payload["channel"] = channel_scope
            envelope = {
                "__poster_meta__": {"channel_scope": channel_scope},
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
            )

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
                "title": p["title"] or p["channel_display"],
                "subtitle": p["subtitle"],
                "summary": p["summary"] or _strip_markdown(p["body"])[:140],
                "body": p["body"],
                "icon": p["icon"],
                "image": p["image"],
                "url": p["url"],
                "copy": p["copy"],
                "level": p["level"],
                "privacy": p["privacy"],
                "badge": p["badge"],
            }
            delivery = self._dispatch_push_async(ephemeral, p["devices"], p["fallback"], sync_delivery=sync_delivery)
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
                new_rev = int(existing["revision"]) + 1
                pinned_val = int(p["pinned"]) if p["pinned_explicit"] else int(existing["pinned"])
                conn.execute(
                    """
                    UPDATE messages SET
                        kind=?, channel_id=?, thread=?, title=?, subtitle=?, summary=?, body=?,
                        blocks_json=?, actions_json=?, tags_json=?, icon=?, image=?, images_json=?,
                        url=?, copy_text=?, auto_copy=?, tone=?, level=?, privacy=?, pinned=?,
                        revision=?, expires_at=?, footer=?, updated_at=?, is_read=?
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
                        json.dumps(p["blocks"], ensure_ascii=False),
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
                        now,
                        1 if p["kind"] == "live_card" else 0,
                        existing["id"],
                    ),
                )
                msg_id = existing["id"]
                event_name = "card_patch" if p["kind"] == "live_card" else "message_update"
            else:
                cur = conn.execute(
                    """
                    INSERT INTO messages(
                        kind, card_key, channel_id, thread, title, subtitle, summary, body,
                        blocks_json, actions_json, tags_json, icon, image, images_json,
                        url, copy_text, auto_copy, tone, level, privacy, pinned, is_read,
                        revision, expires_at, footer, created_at, updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?)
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

        self.hub.publish(event_name, {"message": msg, "unread": unread})
        should_notify = p["notify"] and effective_level != "passive"
        delivery = {"dispatched": 0}
        if should_notify:
            push_msg = dict(msg)
            push_msg["badge"] = p["badge"] if p["badge"] is not None else unread
            delivery = self._dispatch_push_async(push_msg, p["devices"], p["fallback"], sync_delivery=sync_delivery)
        return {"ok": True, "message": msg, "unread": unread, "notified": should_notify, "delivery": delivery}

    def patch_card(
        self,
        card_key: str,
        raw_patch: dict[str, Any],
        *,
        sync_delivery: bool = False,
        channel_scope: str = "",
    ) -> dict[str, Any]:
        """Data-only in-place incremental refresh for a Live Card (no duplicate message, silent by default)."""
        clean_key = _SAFE_SLUG_RE.sub("-", (card_key or "").strip()).strip("-")[:80]
        if not clean_key:
            raise ValueError("card_key 不能为空")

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
                blocks: list[dict[str, Any]] = list(msg["blocks"] or [])

                # 1. Deep-merge metrics block
                if "metrics" in raw_patch and raw_patch["metrics"]:
                    incoming_items = _normalize_metrics_items(raw_patch["metrics"], with_label_flag=True)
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
                        else:
                            existing_items.append(inc)
                            by_key[k] = len(existing_items) - 1
                    m_blk["items"] = existing_items

                # 2. Update or remove progress block
                if "progress" in raw_patch:
                    p_val = raw_patch["progress"]
                    blocks = [b for b in blocks if b.get("type") != "progress"]
                    if isinstance(p_val, dict):
                        p_tone = str(p_val.get("tone") or msg["tone"])
                        blocks.append(
                            {
                                "type": "progress",
                                "label": str(p_val.get("label") or ""),
                                "percent": max(0, min(100, _to_int(p_val.get("percent"), 0))),
                                "tone": p_tone if p_tone in VALID_TONES else msg["tone"],
                            }
                        )
                    elif isinstance(p_val, (int, float)):
                        blocks.append({"type": "progress", "label": "", "percent": max(0, min(100, int(p_val))), "tone": msg["tone"]})

                # 3. Append timeline node
                tl_append = raw_patch.get("timeline_append") or raw_patch.get("timelineAppend")
                if isinstance(tl_append, dict):
                    tl_blk = next((b for b in blocks if b.get("type") == "timeline"), None)
                    if tl_blk is None:
                        tl_blk = {"type": "timeline", "items": []}
                        blocks.append(tl_blk)
                    entry = dict(tl_append)
                    entry.setdefault("time", time.strftime("%H:%M:%S", time.localtime(now)))
                    tl_items = list(tl_blk.get("items") or [])
                    tl_items.insert(0, entry)
                    tl_blk["items"] = tl_items[:30]

                # 4. Replace full blocks if explicitly supplied
                full_blocks_replaced = False
                if isinstance(raw_patch.get("blocks"), list):
                    blocks = _normalize_blocks(raw_patch["blocks"])
                    full_blocks_replaced = True

                title = str(raw_patch["title"]).strip()[:300] if "title" in raw_patch and raw_patch["title"] is not None else msg["title"]
                subtitle = str(raw_patch["subtitle"]).strip()[:300] if "subtitle" in raw_patch and raw_patch["subtitle"] is not None else msg["subtitle"]
                body = str(raw_patch["body"])[:_MAX_BODY_CHARS] if "body" in raw_patch and raw_patch["body"] is not None else msg["body"]
                footer = str(raw_patch["footer"]).strip()[:240] if "footer" in raw_patch and raw_patch["footer"] is not None else msg["footer"]
                tone = str(raw_patch.get("tone") or msg["tone"])
                if tone not in VALID_TONES:
                    tone = msg["tone"]
                expires_at = msg["expires_at"]
                if "ttl" in raw_patch and raw_patch["ttl"] is not None:
                    ttl_val = max(0, _to_int(raw_patch["ttl"], 0))
                    expires_at = (now + ttl_val) if ttl_val > 0 else 0.0

                summary = str(raw_patch.get("summary") or "").strip()[:280]
                if not summary:
                    m_blk = next((b for b in blocks if b.get("type") == "metrics"), None)
                    if m_blk and m_blk.get("items"):
                        summary = " · ".join(
                            f"{it.get('label')}: {it.get('value')}{it.get('unit') or ''}" for it in m_blk["items"][:3]
                        )[:140]
                    else:
                        summary = msg["summary"]

                new_rev = int(msg["revision"]) + 1
                conn.execute(
                    """
                    UPDATE messages SET
                        title=?, subtitle=?, summary=?, body=?, blocks_json=?,
                        tone=?, footer=?, expires_at=?, revision=?, updated_at=?
                    WHERE id=?
                    """,
                    (
                        title,
                        subtitle,
                        summary,
                        body,
                        json.dumps(blocks, ensure_ascii=False),
                        tone,
                        footer,
                        expires_at,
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
            return self.push(init_payload, sync_delivery=sync_delivery, channel_scope=channel_scope)

        if expires_at > 0:
            self._wake_bg()

        self.hub.publish(
            "card_patch",
            {"message": updated, "changed_metrics": changed_metric_keys, "unread": unread},
        )
        raw_level = str(raw_patch.get("level") or updated["level"] or "active")
        effective_level = raw_level if raw_level in VALID_LEVELS else "active"
        if effective_level == "active" and _in_quiet_window(ch["quiet_start"], ch["quiet_end"], now):
            effective_level = "passive"

        should_notify = notify_flag and effective_level != "passive"
        delivery = {"dispatched": 0}
        if should_notify:
            push_msg = dict(updated)
            push_msg["badge"] = unread
            push_msg["level"] = effective_level
            delivery = self._dispatch_push_async(
                push_msg,
                _to_str_list(raw_patch.get("devices")),
                effective_level == "critical",
                sync_delivery=sync_delivery,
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

    def delete_by_key_or_id(self, identifier: str, *, channel_scope: str = "") -> bool:
        with self.db.tx(write=True) as conn:
            row = None
            if identifier.isdigit():
                row = conn.execute("SELECT id, card_key, channel_id FROM messages WHERE id=?", (int(identifier),)).fetchone()
            if row is None:
                row = conn.execute("SELECT id, card_key, channel_id FROM messages WHERE card_key=?", (identifier,)).fetchone()
            if not row:
                return False
            if channel_scope and row["channel_id"] != channel_scope:
                raise PermissionError("密钥无权删除其他频道的消息或卡片")
            msg_id = row["id"]
            ck = row["card_key"] or ""
            conn.execute("DELETE FROM messages WHERE id=?", (msg_id,))
            conn.execute("DELETE FROM messages_fts WHERE rowid=?", (msg_id,))
            if ck:
                conn.execute("DELETE FROM card_history WHERE card_key=?", (ck,))
            unread = self.unread_count(conn)
        self.hub.publish("message_delete", {"id": msg_id, "card_key": ck, "unread": unread})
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

        if channel:
            where.append("channel_id = ?")
            params.append(channel)
        if thread:
            where.append("thread = ?")
            params.append(thread)
        if kind:
            where.append("kind = ?")
            params.append(kind)
        if unread_only:
            where.append("is_read = 0")
        if starred_only:
            where.append("starred = 1")
        if tag:
            where.append("tags_json LIKE ? ESCAPE '\\'")
            params.append(f'%"{_escape_like(tag)}"%')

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
                    "OR body LIKE ? ESCAPE '\\' OR thread LIKE ? ESCAPE '\\' OR tags_json LIKE ? ESCAPE '\\')"
                )
                params.extend([like, like, like, like, like, like])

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
            total = int(conn.execute(f"SELECT COUNT(*) FROM messages WHERE {where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"SELECT {select_cols} FROM messages WHERE {where_sql} ORDER BY pinned DESC, updated_at DESC, id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            items = [self.db.row_to_message(r) for r in rows]
            if lite:
                for m in items:
                    m["lite"] = True
            card_keys = [m["card_key"] for m in items if m["card_key"]]
            histories = self._load_card_histories(conn, card_keys)
            for m in items:
                if m["card_key"]:
                    m["history"] = histories.get(m["card_key"], {})
        return {"total": total, "items": items}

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
        self.hub.publish("message_update", {"message": updated, "unread": unread})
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
            self.hub.publish("badge_sync", {"unread": unread, "channel": channel_id})
        return {"ok": True, "updated": count, "unread": unread}

    def proxy_webhook_action(self, url: str, method: str = "POST") -> dict[str, Any]:
        safe_url = _validate_outbound_url(url)
        norm_method = str(method or "POST").strip().upper()
        if norm_method not in {"GET", "POST"}:
            norm_method = "POST"
        req = urllib.request.Request(
            safe_url,
            method=norm_method,
            data=b"{}" if norm_method == "POST" else None,
        )
        if norm_method == "POST":
            req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", "Poster/1.0")
        try:
            with _SAFE_OUTBOUND_OPENER.open(req, timeout=10) as resp:
                return {"ok": True, "status": getattr(resp, "status", 200)}
        except ValueError:
            raise
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Webhook 目标返回 HTTP {exc.code}") from exc
        except Exception as exc:
            logger.warning("Webhook proxy request failed (%s): %s", safe_url, exc)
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
    ) -> dict[str, Any]:
        if sync_delivery:
            return self._deliver_web_push(msg, target_devices, allow_fallback)
        fut = self._pool.submit(self._deliver_web_push, msg, target_devices, allow_fallback)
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
    ) -> dict[str, Any]:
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

    def _deliver_web_push(self, msg: dict[str, Any], target_devices: list[str], allow_fallback: bool) -> dict[str, Any]:
        priv_pem = self.get_setting("vapid_private_pem")
        pub_b64 = self.get_setting("vapid_public_b64")
        subject = self.get_setting("vapid_subject", "mailto:noreply@poster.app")
        if not is_valid_vapid_subject(subject):
            subject = "mailto:noreply@poster.app"
        channel_id = msg.get("channel", "default")

        with self.db.tx(write=False) as conn:
            rows = conn.execute("SELECT * FROM devices WHERE active=1 AND muted=0").fetchall()
            devices = [dict(r) for r in rows]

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
        privacy = bool(msg.get("privacy"))
        title = "私密消息" if privacy else (msg.get("title") or "Poster 新消息")
        body = "点击打开 Poster 查看完整内容" if privacy else (msg.get("summary") or _strip_markdown(str(msg.get("body") or ""))[:140])
        push_payload = {
            "id": msg.get("id", 0),
            "card_key": msg.get("card_key", ""),
            "title": title,
            "body": body,
            "channel": channel_id,
            "icon": "" if privacy else (msg.get("icon") or "/assets/icon-192.png"),
            "image": "" if privacy else (msg.get("image") or ""),
            "tag": msg.get("card_key") or f"poster-{msg.get('id', int(time.time()))}",
            "badge": msg.get("badge"),
            "url": f"/#m={msg['id']}" if msg.get("id") else (msg.get("url") or "/"),
            "level": msg.get("level", "active"),
            "copy": "" if privacy else (msg.get("copy") or ""),
        }
        urgency = LEVEL_TO_URGENCY.get(msg.get("level", "active"), "normal")
        topic = msg.get("card_key") or ""

        outcomes: list[tuple[str, dict[str, Any]]] = []
        if len(matched_devices) <= 1:
            for dev in matched_devices:
                res = self._deliver_one_device(dev, push_payload, priv_pem, pub_b64, subject, urgency, topic)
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
                    data = json.dumps(
                        {
                            "title": f"[紧急] {title}",
                            "body": body,
                            "group": channel_id,
                            "level": "timeSensitive",
                            "sound": "alarm",
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    req = urllib.request.Request(bark_url, data=data, headers={"Content-Type": "application/json"}, method="POST")
                    with _SAFE_OUTBOUND_OPENER.open(req, timeout=8):
                        pass
                except Exception as exc:
                    logger.warning("Critical Bark fallback failed: %s", exc)

        return {"sent": sent, "failed": failed, "pruned": pruned}

    def send_device_test(self, dev_id: str) -> dict[str, Any]:
        test_msg = {
            "id": 0,
            "card_key": f"test-{dev_id}",
            "channel": "default",
            "title": "Poster 推送测试",
            "summary": "Web Push 通道连接正常，点开可查看实时富文本与数据卡片。",
            "icon": "/assets/icon-192.png",
            "level": "active",
            "badge": self.unread_count(),
        }
        return self._deliver_web_push(test_msg, [dev_id], False)

    # ---------- Background Scheduler, TTL & Retention Cleanup ----------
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
                    payload = raw_obj["payload"]
                else:
                    scope = ""
                    payload = raw_obj
                self.push(payload, channel_scope=scope)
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
            self.hub.publish("badge_sync", {"unread": unread})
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

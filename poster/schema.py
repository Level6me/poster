"""Canonical Message Push Content Specification (v1) & Normalization Engine for Poster."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from typing import Any
import urllib.parse

PUSH_SCHEMA_VERSION = 1

VALID_TONES: set[str] = {
    "accent",
    "success",
    "warning",
    "danger",
    "indigo",
    "purple",
    "teal",
    "pink",
    "neutral",
}
VALID_LEVELS: set[str] = {"passive", "active", "timeSensitive", "critical"}
VALID_MODES: set[str] = {"new", "upsert", "patch"}
VALID_KINDS: set[str] = {"message", "live_card"}
VALID_BLOCK_TYPES: tuple[str, ...] = (
    "metrics",
    "progress",
    "bilingual",
    "timeline",
    "markdown",
    "gallery",
)
VALID_ACTION_TYPES: tuple[str, ...] = ("open_url", "copy", "webhook")

LEVEL_TO_URGENCY: dict[str, str] = {
    "passive": "very-low",
    "active": "normal",
    "timeSensitive": "high",
    "critical": "high",
}

_LEVEL_ALIASES: dict[str, str] = {
    "passive": "passive",
    "silent": "passive",
    "low": "passive",
    "active": "active",
    "normal": "active",
    "info": "active",
    "timesensitive": "timeSensitive",
    "time_sensitive": "timeSensitive",
    "time-sensitive": "timeSensitive",
    "high": "timeSensitive",
    "warning": "timeSensitive",
    "urgent": "timeSensitive",
    "critical": "critical",
    "emergency": "critical",
    "fatal": "critical",
}

LIMITS: dict[str, int] = {
    "channel": 48,
    "card_key": 80,
    "title": 300,
    "subtitle": 300,
    "summary": 280,
    "auto_summary": 140,
    "body": 200_000,
    "footer": 240,
    "thread": 120,
    "copy": 2_000,
    "action_label": 48,
    "action_copy": 4_000,
    "max_actions": 8,
    "tag_len": 32,
    "max_tags": 16,
    "max_metrics": 24,
    "metric_key": 48,
    "metric_label": 64,
    "metric_value": 120,
    "metric_unit": 24,
    "metric_delta": 32,
    "progress_label": 80,
    "progress_status": 48,
    "bilingual_text": 100_000,
    "max_timeline": 30,
    "timeline_time": 32,
    "timeline_title": 120,
    "timeline_text": 1_000,
    "max_images": 16,
    "meta_bytes": 4_096,
}

SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9_.-]+")
HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
NUM_RE = re.compile(r"-?\d+(?:\.\d+)?")
_CTRL_SINGLE_RE = re.compile(r"[\x00-\x1f\x7f]+")
_CTRL_MULTI_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_WS_COLLAPSE_RE = re.compile(r"\s+")
_TAG_SPLIT_RE = re.compile(r"[,，;；]+")
_ATX_HEADING_RE = re.compile(r"^\s*#{1,3}\s+(.+?)\s*#*\s*$")
_PRIVATE_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
_BOOL_LITERALS = {"0", "1", "true", "false", "yes", "no", "on", "off"}

PUSH_SCHEMA_V1: dict[str, Any] = {
    "schema_version": PUSH_SCHEMA_VERSION,
    "spec": "poster.push.v1",
    "modes": ["new", "upsert", "patch"],
    "kinds": ["message", "live_card"],
    "levels": ["passive", "active", "timeSensitive", "critical"],
    "tones": ["accent", "success", "warning", "danger", "indigo", "purple", "teal", "pink", "neutral"],
    "block_types": list(VALID_BLOCK_TYPES),
    "action_types": list(VALID_ACTION_TYPES),
    "limits": LIMITS,
    "bark_aliases": {
        "group": "channel",
        "id": "card_key",
        "collapse_key": "card_key",
        "collapseKey": "card_key",
        "topic": "thread",
        "color": "tone",
        "copy_text": "copy",
        "autoCopy": "auto_copy",
        "isArchive": "is_archive",
        "scheduleAt": "schedule_at",
        "deviceKeys": "devices",
        "timelineAppend": "timeline_append",
    },
    "blocks_spec": {
        "metrics": {
            "required": ["type", "items"],
            "item_fields": ["key", "label", "value", "unit", "delta", "tone"],
        },
        "progress": {
            "required": ["type", "percent"],
            "optional": ["label", "status", "tone"],
        },
        "bilingual": {
            "required": ["type"],
            "fields": ["translation", "original", "lang"],
        },
        "timeline": {
            "required": ["type", "items"],
            "item_fields": ["time", "title", "text", "tone"],
        },
        "markdown": {
            "required": ["type", "text"],
        },
        "gallery": {
            "required": ["type", "images"],
        },
    },
}


def allow_private_outbound() -> bool:
    return os.getenv("POSTER_ALLOW_PRIVATE_WEBHOOKS", "").strip().lower() in {"1", "true", "yes"}


def is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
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


def safe_http_url(url: Any, *, allow_private: bool | None = None) -> str:
    """Validate http/https URL syntax, strip control characters, and filter private literals."""
    if isinstance(url, dict):
        url = url.get("url") or url.get("src") or ""
    raw = _CTRL_SINGLE_RE.sub("", to_scalar_str(url, "")).strip()
    if not raw or len(raw) > 4096:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    permit_private = allow_private_outbound() if allow_private is None else allow_private
    if not permit_private:
        if host in _PRIVATE_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
            return ""
        try:
            ip_obj = ipaddress.ip_address(host)
            if is_forbidden_ip(ip_obj):
                return ""
        except ValueError:
            pass
    return raw


def to_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, list):
        val = val[-1] if val else ""
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def to_int(val: Any, default: int = 0) -> int:
    if isinstance(val, list):
        val = val[-1] if val else ""
    if val is None or val == "":
        return default
    try:
        return int(float(val))
    except (ValueError, TypeError):
        return default


def to_scalar_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, list):
        return str(val[-1]) if val else default
    return str(val)


def sanitize_single_line(val: Any, max_len: int = 300) -> str:
    s = to_scalar_str(val, "")
    if not s:
        return ""
    s = _CTRL_SINGLE_RE.sub(" ", s)
    s = _WS_COLLAPSE_RE.sub(" ", s).strip()
    return s[:max_len]


def sanitize_multiline(val: Any, max_len: int = 200_000, *, strip_edges: bool = False) -> str:
    s = to_scalar_str(val, "")
    if not s:
        return ""
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _CTRL_MULTI_RE.sub("", s)
    if not s.strip():
        return ""
    if strip_edges:
        s = s.strip()
    return s[:max_len]


def normalize_slug(val: Any, max_len: int = 48, *, lower: bool = True) -> str:
    raw = sanitize_single_line(val, max_len * 2)
    if not raw:
        return ""
    slug = SAFE_SLUG_RE.sub("-", raw).strip("-")
    if lower:
        slug = slug.lower()
    return slug[:max_len].strip("-")


def normalize_thread(val: Any) -> str:
    s = sanitize_single_line(val, LIMITS["thread"])
    if s.startswith("#"):
        s = s.lstrip("#").strip()
    return s[: LIMITS["thread"]]


def normalize_tags(val: Any) -> list[str]:
    if not val:
        return []
    raw_items: list[Any]
    if isinstance(val, (list, tuple, set)):
        raw_items = list(val)
    else:
        raw_items = _TAG_SPLIT_RE.split(str(val))
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        t = sanitize_single_line(item, LIMITS["tag_len"] + 4).lstrip("#").strip()[: LIMITS["tag_len"]]
        if not t or t in seen:
            continue
        seen.add(t)
        out.append(t)
        if len(out) >= LIMITS["max_tags"]:
            break
    return out


def to_str_list(val: Any) -> list[str]:
    if not val:
        return []
    items = val if isinstance(val, list) else str(val).split(",")
    out: list[str] = []
    for x in items:
        s = sanitize_single_line(x, 128)
        if s and s not in out:
            out.append(s)
    return out


def normalize_tone(val: Any, *, default: str = "accent") -> str:
    t = sanitize_single_line(val, 24).lower()
    return t if t in VALID_TONES else default


def normalize_level(
    val: Any,
    *,
    silent: Any = False,
    call: Any = False,
    default: str = "active",
) -> str:
    if to_bool(silent, False):
        return "passive"
    raw = sanitize_single_line(val, 32)
    if not raw:
        if to_bool(call, False):
            return "critical"
        return default if default in VALID_LEVELS else "active"
    mapped = _LEVEL_ALIASES.get(raw.lower())
    if mapped:
        return mapped
    return default if default in VALID_LEVELS else "active"


def strip_markdown(text: str) -> str:
    if not text:
        return ""
    s = re.sub(r"```[\s\S]*?```", " ", text)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"!\[[^\]]*\]\([^)]+\)", " ", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = re.sub(r"[#>*_~]+", " ", s)
    s = _WS_COLLAPSE_RE.sub(" ", s).strip()
    return s


def normalize_metrics_items(
    raw_metrics: Any,
    *,
    with_label_flag: bool = False,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    by_key: dict[str, int] = {}

    def _upsert(entry: dict[str, Any]) -> None:
        k = entry["key"]
        if k in by_key:
            items[by_key[k]] = entry
        elif len(items) < LIMITS["max_metrics"]:
            by_key[k] = len(items)
            items.append(entry)

    if isinstance(raw_metrics, dict):
        for k, v in raw_metrics.items():
            clean_k = sanitize_single_line(k, LIMITS["metric_key"])
            if not clean_k:
                continue
            if isinstance(v, dict):
                key = sanitize_single_line(v.get("key") or clean_k, LIMITS["metric_key"]) or clean_k
                label = sanitize_single_line(v.get("label") or clean_k, LIMITS["metric_label"]) or clean_k
                val_raw = v.get("value")
                entry: dict[str, Any] = {
                    "key": key,
                    "label": label,
                    "value": sanitize_single_line(val_raw if val_raw is not None else "", LIMITS["metric_value"]),
                    "unit": sanitize_single_line(v.get("unit") or "", LIMITS["metric_unit"]),
                    "delta": sanitize_single_line(v.get("delta") or "", LIMITS["metric_delta"]),
                    "tone": normalize_tone(v.get("tone"), default="accent"),
                }
                if with_label_flag:
                    entry["_explicit_label"] = "label" in v and v["label"] is not None
                _upsert(entry)
            else:
                entry = {
                    "key": clean_k,
                    "label": clean_k[: LIMITS["metric_label"]],
                    "value": sanitize_single_line(v if v is not None else "", LIMITS["metric_value"]),
                    "unit": "",
                    "delta": "",
                    "tone": "accent",
                }
                if with_label_flag:
                    entry["_explicit_label"] = False
                _upsert(entry)
    elif isinstance(raw_metrics, list):
        for idx, item in enumerate(raw_metrics):
            if not isinstance(item, dict):
                continue
            label = sanitize_single_line(
                item.get("label") or item.get("key") or f"项 {idx + 1}",
                LIMITS["metric_label"],
            )
            key = sanitize_single_line(item.get("key") or label, LIMITS["metric_key"]) or f"item_{idx + 1}"
            val_raw = item.get("value")
            entry = {
                "key": key,
                "label": label or key,
                "value": sanitize_single_line(val_raw if val_raw is not None else "", LIMITS["metric_value"]),
                "unit": sanitize_single_line(item.get("unit") or "", LIMITS["metric_unit"]),
                "delta": sanitize_single_line(item.get("delta") or "", LIMITS["metric_delta"]),
                "tone": normalize_tone(item.get("tone"), default="accent"),
            }
            if with_label_flag:
                entry["_explicit_label"] = "label" in item and item["label"] is not None
            _upsert(entry)
    return items


def normalize_progress_block(raw_progress: Any, *, default_tone: str = "accent") -> dict[str, Any] | None:
    if raw_progress is None or isinstance(raw_progress, bool):
        return None
    if isinstance(raw_progress, dict):
        pct_raw = raw_progress.get("percent")
        if pct_raw is None:
            pct_raw = raw_progress.get("value", 0)
        blk: dict[str, Any] = {
            "type": "progress",
            "label": sanitize_single_line(raw_progress.get("label") or "", LIMITS["progress_label"]),
            "percent": max(0, min(100, to_int(pct_raw, 0))),
            "tone": normalize_tone(raw_progress.get("tone"), default=default_tone),
        }
        status = sanitize_single_line(raw_progress.get("status") or "", LIMITS["progress_status"])
        if status:
            blk["status"] = status
        return blk
    if isinstance(raw_progress, (int, float)):
        return {
            "type": "progress",
            "label": "",
            "percent": max(0, min(100, int(raw_progress))),
            "tone": default_tone if default_tone in VALID_TONES else "accent",
        }
    return None


def normalize_bilingual_block(raw_bilingual: Any) -> dict[str, Any] | None:
    if not isinstance(raw_bilingual, dict):
        return None
    translation = sanitize_multiline(
        raw_bilingual.get("translation")
        if raw_bilingual.get("translation") is not None
        else (raw_bilingual.get("zh") if raw_bilingual.get("zh") is not None else raw_bilingual.get("target")),
        LIMITS["bilingual_text"],
        strip_edges=True,
    )
    original = sanitize_multiline(
        raw_bilingual.get("original")
        if raw_bilingual.get("original") is not None
        else (raw_bilingual.get("en") if raw_bilingual.get("en") is not None else raw_bilingual.get("source")),
        LIMITS["bilingual_text"],
        strip_edges=True,
    )
    if not translation and not original:
        return None
    blk: dict[str, Any] = {
        "type": "bilingual",
        "translation": translation,
        "original": original,
    }
    lang = sanitize_single_line(raw_bilingual.get("lang") or "", 16)
    if lang:
        blk["lang"] = lang
    return blk


def normalize_timeline_entry(raw_entry: Any, *, default_time: str = "") -> dict[str, Any] | None:
    if isinstance(raw_entry, str):
        txt = sanitize_multiline(raw_entry, LIMITS["timeline_text"], strip_edges=True)
        if not txt:
            return None
        return {"time": default_time, "text": txt}
    if not isinstance(raw_entry, dict):
        return None

    raw_time = raw_entry.get("time")
    if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool) and raw_time > 1_000_000_000:
        t_str = time.strftime("%H:%M:%S", time.localtime(float(raw_time)))
    else:
        t_str = sanitize_single_line(raw_time, LIMITS["timeline_time"]) or default_time

    title = sanitize_single_line(raw_entry.get("title") or "", LIMITS["timeline_title"])
    text = sanitize_multiline(
        raw_entry.get("text")
        if raw_entry.get("text") is not None
        else (raw_entry.get("message") if raw_entry.get("message") is not None else raw_entry.get("desc")),
        LIMITS["timeline_text"],
        strip_edges=True,
    )
    if not title and not text:
        return None

    out: dict[str, Any] = {"time": t_str, "text": text}
    if title:
        out["title"] = title
    raw_tone = sanitize_single_line(raw_entry.get("tone") or "", 24).lower()
    if raw_tone in VALID_TONES:
        out["tone"] = raw_tone
    return out


def normalize_timeline_items(raw_items: Any, *, default_time: str = "") -> list[dict[str, Any]]:
    if not isinstance(raw_items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_items:
        norm = normalize_timeline_entry(item, default_time=default_time)
        if norm is not None:
            out.append(norm)
            if len(out) >= LIMITS["max_timeline"]:
                break
    return out


def append_timeline_entries(
    blocks: list[dict[str, Any]],
    raw_append: Any,
    *,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    if not raw_append:
        return blocks
    default_time = time.strftime("%H:%M:%S", time.localtime(now_ts or time.time()))
    incoming_raw = raw_append if isinstance(raw_append, list) else [raw_append]
    new_entries: list[dict[str, Any]] = []
    for item in incoming_raw:
        entry = normalize_timeline_entry(item, default_time=default_time)
        if entry is not None:
            new_entries.append(entry)
    if not new_entries:
        return blocks

    out_blocks = list(blocks)
    tl_blk = next((b for b in out_blocks if b.get("type") == "timeline"), None)
    if tl_blk is None:
        out_blocks.append({"type": "timeline", "items": new_entries[: LIMITS["max_timeline"]]})
    else:
        existing_items = list(tl_blk.get("items") or [])
        tl_blk["items"] = (new_entries + existing_items)[: LIMITS["max_timeline"]]
    return out_blocks


def normalize_gallery_images(raw_images: Any) -> list[str]:
    out: list[str] = []
    if isinstance(raw_images, list):
        candidates = raw_images
    elif isinstance(raw_images, str) and raw_images.strip():
        candidates = [u.strip() for u in raw_images.split(",") if u.strip()]
    else:
        return out

    for u in candidates:
        su = safe_http_url(u, allow_private=True)
        if su and su not in out:
            out.append(su)
            if len(out) >= LIMITS["max_images"]:
                break
    return out


def normalize_blocks(raw_blocks: Any, *, default_tone: str = "accent") -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    if not isinstance(raw_blocks, list):
        return blocks

    for blk in raw_blocks:
        if not isinstance(blk, dict):
            continue
        btype = sanitize_single_line(blk.get("type") or "", 24).lower()
        if not btype:
            continue

        if btype in {"metrics", "kv"}:
            items = normalize_metrics_items(blk.get("items") if "items" in blk else blk.get("data"))
            if items:
                blocks.append({"type": "metrics", "items": items})
        elif btype == "progress":
            p_blk = normalize_progress_block(blk, default_tone=default_tone)
            if p_blk:
                blocks.append(p_blk)
        elif btype == "bilingual":
            bi_blk = normalize_bilingual_block(blk)
            if bi_blk:
                blocks.append(bi_blk)
        elif btype == "timeline":
            tl_items = normalize_timeline_items(blk.get("items"))
            if tl_items:
                blocks.append({"type": "timeline", "items": tl_items})
        elif btype == "markdown":
            md_txt = sanitize_multiline(
                blk.get("text")
                if blk.get("text") is not None
                else (blk.get("markdown") if blk.get("markdown") is not None else blk.get("content")),
                LIMITS["body"],
                strip_edges=True,
            )
            if md_txt:
                blocks.append({"type": "markdown", "text": md_txt})
        elif btype == "gallery":
            imgs = normalize_gallery_images(
                blk.get("images") if "images" in blk else (blk.get("items") or blk.get("urls"))
            )
            if imgs:
                blocks.append({"type": "gallery", "images": imgs})
        # Unknown/unsupported block types are intentionally dropped to enforce strict schema hygiene.
    return blocks


def normalize_actions(raw_actions: Any) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    if not isinstance(raw_actions, list):
        return actions
    for act in raw_actions:
        if not isinstance(act, dict):
            continue
        atype = sanitize_single_line(act.get("type") or "open_url", 24).lower()
        if atype == "url":
            atype = "open_url"
        label = sanitize_single_line(act.get("label") or "", LIMITS["action_label"])
        if not label:
            continue
        tone = normalize_tone(act.get("tone"), default="neutral")
        if atype == "open_url":
            target_url = safe_http_url(act.get("url") or act.get("value"), allow_private=True)
            if not target_url:
                continue
            actions.append({"type": "open_url", "label": label, "url": target_url, "tone": tone})
        elif atype == "webhook":
            target_url = safe_http_url(act.get("url") or act.get("value"), allow_private=None)
            if not target_url:
                continue
            method = sanitize_single_line(act.get("method") or "POST", 8).upper()
            actions.append(
                {
                    "type": "webhook",
                    "label": label,
                    "url": target_url,
                    "method": method if method in {"GET", "POST"} else "POST",
                    "tone": tone,
                }
            )
        elif atype == "copy":
            val = sanitize_multiline(
                act.get("value") if act.get("value") is not None else act.get("text"),
                LIMITS["action_copy"],
            )
            if not val:
                continue
            actions.append({"type": "copy", "label": label, "value": val, "tone": tone})
        if len(actions) >= LIMITS["max_actions"]:
            break
    return actions


def resolve_body_field(raw: dict[str, Any]) -> tuple[str, bool]:
    """Extract canonical body string while distinguishing Bark boolean `markdown=1/true` flags."""
    has_explicit_field = any(k in raw and raw[k] is not None for k in ("body", "content", "markdown"))
    if "body" in raw and raw["body"] is not None:
        return sanitize_multiline(raw["body"], LIMITS["body"]), True

    md_val = raw.get("markdown")
    has_content = "content" in raw and raw["content"] is not None
    if md_val is not None and not isinstance(md_val, bool):
        md_scalar = to_scalar_str(md_val, "").strip()
        # Bark v2 uses `markdown=1` / `markdown=true` as a rendering flag alongside `body`/`content`.
        if md_scalar.lower() not in _BOOL_LITERALS:
            return sanitize_multiline(md_val, LIMITS["body"]), True

    if has_content:
        return sanitize_multiline(raw["content"], LIMITS["body"]), True
    return "", has_explicit_field


def extract_heading_title(body: str) -> tuple[str, str]:
    """If title is omitted and body starts with an ATX Markdown heading, extract clean title & remainder."""
    if not body:
        return "", ""
    lines = body.split("\n")
    for idx, line in enumerate(lines):
        if not line.strip():
            continue
        m = _ATX_HEADING_RE.match(line)
        if m:
            heading = strip_markdown(m.group(1))[: LIMITS["title"]]
            rest = "\n".join(lines[idx + 1 :]).strip()
            return heading, rest
        break
    return "", body


def derive_summary(
    *,
    body: str = "",
    blocks: list[dict[str, Any]] | None = None,
    images: list[str] | None = None,
    body_for_summary: str | None = None,
) -> str:
    src_body = body if body_for_summary is None else body_for_summary
    if src_body:
        cleaned = strip_markdown(src_body)[: LIMITS["auto_summary"]]
        if cleaned:
            return cleaned
    if body and body_for_summary is not None:
        cleaned_full = strip_markdown(body)[: LIMITS["auto_summary"]]
        if cleaned_full:
            return cleaned_full

    by_type: dict[str, dict[str, Any]] = {}
    for blk in blocks or []:
        btype = str(blk.get("type") or "")
        if btype and btype not in by_type:
            by_type[btype] = blk

    if "metrics" in by_type and by_type["metrics"].get("items"):
        parts = [
            f"{it.get('label')}: {it.get('value')}{it.get('unit') or ''}"
            for it in by_type["metrics"]["items"][:3]
        ]
        s = " · ".join(parts)[: LIMITS["auto_summary"]]
        if s:
            return s
    if "bilingual" in by_type:
        bi = by_type["bilingual"]
        txt = str(bi.get("translation") or bi.get("original") or "").strip()
        if txt:
            return _WS_COLLAPSE_RE.sub(" ", txt)[: LIMITS["auto_summary"]]
    if "markdown" in by_type and by_type["markdown"].get("text"):
        s = strip_markdown(str(by_type["markdown"]["text"]))[: LIMITS["auto_summary"]]
        if s:
            return s
    if "progress" in by_type:
        pb = by_type["progress"]
        lbl = str(pb.get("label") or "进度")
        pct = pb.get("percent", 0)
        st = f" ({pb['status']})" if pb.get("status") else ""
        return f"{lbl}: {pct}%{st}"[: LIMITS["auto_summary"]]
    if "timeline" in by_type and by_type["timeline"].get("items"):
        it0 = by_type["timeline"]["items"][0]
        parts_tl = [p for p in (it0.get("title"), it0.get("text")) if p]
        if parts_tl:
            return _WS_COLLAPSE_RE.sub(" ", " · ".join(parts_tl))[: LIMITS["auto_summary"]]

    if images:
        return f"[图片 ×{len(images)}]" if len(images) > 1 else "[图片]"
    return ""


def extract_blocks_search_text(blocks: list[dict[str, Any]] | None) -> str:
    if not blocks:
        return ""
    chunks: list[str] = []
    for blk in blocks:
        if not isinstance(blk, dict):
            continue
        btype = blk.get("type")
        if btype == "metrics":
            for it in blk.get("items") or []:
                chunks.append(
                    " ".join(
                        str(it.get(k) or "")
                        for k in ("key", "label", "value", "unit", "delta")
                        if it.get(k)
                    )
                )
        elif btype == "bilingual":
            if blk.get("translation"):
                chunks.append(str(blk["translation"]))
            if blk.get("original"):
                chunks.append(str(blk["original"]))
        elif btype == "markdown" and blk.get("text"):
            chunks.append(strip_markdown(str(blk["text"])))
        elif btype == "progress":
            chunks.append(f"{blk.get('label') or ''} {blk.get('status') or ''} {blk.get('percent', '')}%")
        elif btype == "timeline":
            for it in blk.get("items") or []:
                chunks.append(f"{it.get('title') or ''} {it.get('text') or ''}".strip())
    return "\n".join(c for c in chunks if c)


def normalize_meta(
    raw: dict[str, Any],
    *,
    default_source: str = "api",
    existing_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = dict(existing_meta or {})
    meta["schema_version"] = PUSH_SCHEMA_VERSION
    src = sanitize_single_line(
        raw.get("source") or raw.get("sender") or meta.get("source") or default_source,
        48,
    )
    meta["source"] = src or default_source

    if "sound" in raw and raw["sound"] is not None:
        snd = sanitize_single_line(raw["sound"], 32)
        if snd:
            meta["sound"] = snd
    if "call" in raw and raw["call"] is not None:
        if to_bool(raw["call"], False):
            meta["call"] = True
        else:
            meta.pop("call", None)

    if isinstance(raw.get("meta"), dict):
        ext: dict[str, Any] = {}
        for k, v in list(raw["meta"].items())[:24]:
            ck = sanitize_single_line(k, 40)
            if not ck or ck in {"schema_version", "source"}:
                continue
            if isinstance(v, (bool, int, float)) or v is None:
                ext[ck] = v
            else:
                ext[ck] = sanitize_single_line(v, 240)
        encoded = json.dumps(ext, ensure_ascii=False)
        if ext and len(encoded.encode("utf-8")) <= LIMITS["meta_bytes"]:
            meta["ext"] = ext
    return meta


def normalize_push_payload(raw: dict[str, Any], *, default_source: str = "api") -> dict[str, Any]:
    """Normalize Bark-compatible camelCase/snake_case and Poster structured push payloads into canonical v1 form."""
    if not isinstance(raw, dict):
        raise ValueError("推送载荷必须为 JSON 对象")

    def pick(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        return default

    channel_raw = sanitize_single_line(pick("channel", "group", default="default"), LIMITS["channel"]) or "default"
    channel_id = normalize_slug(channel_raw, LIMITS["channel"], lower=True) or "default"
    channel_display = channel_raw[: LIMITS["channel"]]

    card_key_raw = sanitize_single_line(
        pick("card_key", "collapse_key", "collapseKey", "id", default=""),
        LIMITS["card_key"],
    )
    card_key = normalize_slug(card_key_raw, LIMITS["card_key"], lower=False) if card_key_raw else ""

    title = sanitize_single_line(pick("title", default=""), LIMITS["title"])
    subtitle = sanitize_single_line(pick("subtitle", default=""), LIMITS["subtitle"])
    body, _ = resolve_body_field(raw)
    summary = sanitize_single_line(pick("summary", default=""), LIMITS["summary"])
    thread = normalize_thread(pick("thread", "topic", default=""))
    footer = sanitize_single_line(pick("footer", default=""), LIMITS["footer"])

    body_for_summary: str | None = None
    if not title and body:
        heading_title, remainder = extract_heading_title(body)
        if heading_title:
            title = heading_title
            body_for_summary = remainder

    tone = normalize_tone(pick("tone", "color", default="accent"), default="accent")
    level = normalize_level(
        pick("level", default=""),
        silent=pick("silent", default=False),
        call=pick("call", default=False),
        default="active",
    )

    # Structured blocks + top-level shorthands (deduplicated & schema-validated)
    blocks = normalize_blocks(pick("blocks", default=None), default_tone=tone)

    raw_metrics = pick("metrics", default=None)
    if raw_metrics:
        m_items = normalize_metrics_items(raw_metrics)
        if m_items:
            existing_m = next((b for b in blocks if b.get("type") == "metrics"), None)
            if existing_m is not None:
                merged = normalize_metrics_items(list(existing_m.get("items") or []) + m_items)
                existing_m["items"] = merged
            else:
                blocks.insert(0, {"type": "metrics", "items": m_items})

    raw_progress = pick("progress", default=None)
    p_blk = normalize_progress_block(raw_progress, default_tone=tone)
    if p_blk is not None:
        blocks = [b for b in blocks if b.get("type") != "progress"]
        blocks.append(p_blk)

    raw_bilingual = pick("bilingual", default=None)
    bi_blk = normalize_bilingual_block(raw_bilingual)
    if bi_blk is not None:
        if not any(
            b.get("type") == "bilingual"
            and b.get("translation") == bi_blk["translation"]
            and b.get("original") == bi_blk["original"]
            for b in blocks
        ):
            blocks.append(bi_blk)

    raw_timeline = pick("timeline", default=None)
    if isinstance(raw_timeline, list):
        tl_items = normalize_timeline_items(raw_timeline)
        if tl_items:
            blocks = [b for b in blocks if b.get("type") != "timeline"]
            blocks.append({"type": "timeline", "items": tl_items})

    # Canonical images consolidation (image + images + gallery blocks)
    image = safe_http_url(pick("image", default=""), allow_private=True)
    images = normalize_gallery_images(pick("images", default=None))
    if image and image not in images:
        images.insert(0, image)
    for blk in blocks:
        if blk.get("type") == "gallery":
            for gu in blk.get("images") or []:
                if gu not in images and len(images) < LIMITS["max_images"]:
                    images.append(gu)
    images = images[: LIMITS["max_images"]]
    if not image and images:
        image = images[0]

    actions = normalize_actions(pick("actions", default=None))

    if not summary:
        summary = derive_summary(
            body=body,
            blocks=blocks,
            images=images,
            body_for_summary=body_for_summary,
        )

    ttl = max(0, to_int(pick("ttl", default=0), 0))
    delay = max(0, to_int(pick("delay", default=0), 0))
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
        badge = max(0, to_int(badge_raw, 0))

    mode = sanitize_single_line(pick("mode", "update_mode", default="new"), 16).lower() or "new"
    if mode not in VALID_MODES:
        mode = "new"
    kind = sanitize_single_line(
        pick("kind", default="live_card" if mode in {"upsert", "patch"} else "message"),
        16,
    ).lower()
    if kind not in VALID_KINDS:
        kind = "message"

    notify_raw = pick("notify", default=None)
    if notify_raw is None:
        notify = (kind != "live_card") and (level != "passive")
    else:
        notify = to_bool(notify_raw, True)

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
        "tags": normalize_tags(pick("tags", default=[])),
        "icon": safe_http_url(pick("icon", default=""), allow_private=True),
        "image": image,
        "images": images,
        "url": safe_http_url(pick("url", default=""), allow_private=True),
        "copy": sanitize_multiline(pick("copy", "copy_text", default=""), LIMITS["copy"]),
        "auto_copy": to_bool(pick("autoCopy", "auto_copy", default=False), False),
        "tone": tone,
        "level": level,
        "privacy": to_bool(pick("privacy", default=False), False),
        "pinned": to_bool(pick("pinned", default=(kind == "live_card")), kind == "live_card"),
        "pinned_explicit": pinned_explicit,
        "is_archive": to_bool(pick("isArchive", "is_archive", default=True), True),
        "delete": to_bool(pick("delete", default=False), False),
        "ttl": ttl,
        "badge": badge,
        "schedule_at": schedule_at,
        "devices": to_str_list(pick("devices", "device_keys", "deviceKeys", default=[])),
        "notify": notify,
        "footer": footer,
        "timeline_append": pick("timeline_append", "timelineAppend", default=None),
        "fallback": to_bool(pick("fallback", default=(level == "critical")), level == "critical"),
        "meta": normalize_meta(raw, default_source=default_source),
    }


def build_web_push_payload(msg: dict[str, Any], *, channel_name: str = "") -> dict[str, Any]:
    """Format a standardized, APNs/FCM-safe Web Push notification payload."""
    channel_id = str(msg.get("channel") or "default")
    privacy = bool(msg.get("privacy"))

    if privacy:
        title = "私密消息"
        subtitle = ""
        body = "点击打开 Poster 查看完整内容"
    else:
        title = sanitize_single_line(
            msg.get("title") or channel_name or "Poster 新消息",
            120,
        ) or "Poster 新消息"
        subtitle = sanitize_single_line(msg.get("subtitle") or "", 120)
        summary_text = sanitize_single_line(
            msg.get("summary") or strip_markdown(str(msg.get("body") or ""))[: LIMITS["auto_summary"]],
            200,
        )
        if subtitle and summary_text and not summary_text.startswith(subtitle):
            body = f"{subtitle}\n{summary_text}"
        else:
            body = summary_text or subtitle

    return {
        "schema_version": PUSH_SCHEMA_VERSION,
        "id": msg.get("id", 0),
        "card_key": msg.get("card_key", ""),
        "title": title,
        "subtitle": subtitle,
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


def build_bark_fallback_payload(msg: dict[str, Any], push_payload: dict[str, Any]) -> dict[str, Any]:
    meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
    out: dict[str, Any] = {
        "title": f"[紧急] {push_payload['title']}",
        "body": push_payload["body"],
        "group": push_payload["channel"],
        "level": "timeSensitive",
        "sound": str(meta.get("sound") or "alarm"),
    }
    if push_payload.get("subtitle"):
        out["subtitle"] = push_payload["subtitle"]
    if meta.get("call"):
        out["call"] = "1"
    return out

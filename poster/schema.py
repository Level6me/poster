"""Canonical Message Push Content Specification (v1) & Normalization Engine for Poster."""
from __future__ import annotations

from datetime import datetime
import hashlib
import html as _html_mod
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import time
from typing import Any
import urllib.parse

from .schema_market import (
    LIVE_CARD_LIST_PREVIEW_LIMITS,
    VALID_CANDLE_COLOR_SCHEMES,
    VALID_CANDLE_SUB_INDICATORS,
    VALID_CARD_FOOTER_MODES,
    VALID_CARD_HEADER_MODES,
    VALID_CARD_LAYOUT_MODES,
    VALID_CARD_PADDING_MODES,
    VALID_STACK_ALIGNS,
    normalize_candle_item as _normalize_candle_item_impl,
    normalize_candlestick_block as _normalize_candlestick_block_impl,
    normalize_card_layout as _normalize_card_layout_impl,
)
from . import schema_blocks_v2 as _v2, schema_blocks_v3 as _v3, schema_blocks_v4 as _v4
from .schema_blocks_v4 import BLOCKS_V4_TYPES

PUSH_SCHEMA_VERSION = 1

# 有序枚举：既派生运行时白名单集合，也是契约 JSON 的稳定输出顺序。
TONE_ORDER: tuple[str, ...] = (
    "accent", "success", "warning", "danger", "indigo", "purple", "teal", "pink", "neutral",
)
LEVEL_ORDER: tuple[str, ...] = ("passive", "active", "timeSensitive", "critical")
MODE_ORDER: tuple[str, ...] = ("new", "upsert", "patch")
KIND_ORDER: tuple[str, ...] = ("message", "live_card")
HTML_MODE_ORDER: tuple[str, ...] = ("inline", "sandbox")
GALLERY_LAYOUT_ORDER: tuple[str, ...] = ("grid", "hero", "stack")

VALID_TONES: set[str] = set(TONE_ORDER)
VALID_LEVELS: set[str] = set(LEVEL_ORDER)
VALID_MODES: set[str] = set(MODE_ORDER)
VALID_KINDS: set[str] = set(KIND_ORDER)
VALID_BLOCK_TYPES: tuple[str, ...] = (
    "metrics",
    "progress",
    "bilingual",
    "timeline",
    "markdown",
    "gallery",
    "html",
    # Blocks v2: 通用仪表盘与数据可视化原生块（向下兼容 poster.push.v1）
    "section",
    "row",
    "callout",
    "divider",
    "hero_kpi",
    "stat_grid",
    "rings",
    "gauge",
    "bar_stack",
    "chart",
    "donut",
    "heatmap",
    "table",
    "status_strip",
    "node_grid",
    "rank_bars",
    "steps",
    "log_tail",
    "countdown",
    "stack",
    "candlestick",
    *_v3.BLOCKS_V3_TYPES,
    *_v4.BLOCKS_V4_TYPES,
)
VALID_BLOCK_DISPLAY_MODES: tuple[str, ...] = ("both", "list", "detail")
VALID_BLOCK_SURFACES: tuple[str, ...] = ("card", "plain")
VALID_CHART_KINDS: tuple[str, ...] = ("line", "area", "bar", "step")
VALID_RING_STYLES: tuple[str, ...] = ("single", "segmented", "concentric")
VALID_TABLE_ALIGNS: tuple[str, ...] = ("leading", "center", "trailing")
VALID_STATUS_POINTS: tuple[str, ...] = ("ok", "warn", "down", "empty")
VALID_NODE_STATUSES: tuple[str, ...] = ("ok", "warn", "down", "idle")
VALID_STEP_STATUSES: tuple[str, ...] = ("done", "active", "failed", "pending")
VALID_LOG_LEVELS: tuple[str, ...] = ("info", "warn", "error", "debug")
VALID_COUNTDOWN_MODES: tuple[str, ...] = ("countdown", "elapsed")

# ---------------------------------------------------------------------------
# Surface 统一规范（灵动岛 / 实时活动 / 桌面与锁屏小组件 单一真源）
# ---------------------------------------------------------------------------
SURFACE_SCHEMA_VERSION = 2
SURFACE_TEMPLATES: tuple[str, ...] = ("progress", "kpi", "timer", "status")
SURFACE_STATES: tuple[str, ...] = ("live", "stale", "paused", "completed", "failed")
SURFACE_LIVE_ACTIVITY_MODES: tuple[str, ...] = ("auto", "start", "update", "end", "none")

# 全部 106 种 VALID_BLOCK_TYPES 的跨形态准入分层（前 4 个互斥分层并集 == VALID_BLOCK_TYPES）。
SURFACE_BLOCK_TIERS: dict[str, tuple[str, ...]] = {
    "tier1_native": (
        "progress", "countdown", "hero_kpi", "metrics", "stat_grid", "rings", "gauge", "steps",
    ),
    "tier2_widget_native_island_degraded": (
        "status_strip", "bar_stack", "chart", "candlestick", "donut", "rank_bars", "node_grid",
        "ticker_strip", "allocation", "spark_list", "bullet", "weather", "flight", "badges",
        *_v4.BLOCKS_V4_TIER2,
    ),
    "tier3_summary_fallback": (
        "callout", "timeline", "bilingual", "markdown",
        "checklist", "kv_grid", "link_card",
        *_v4.BLOCKS_V4_TIER3,
    ),
    "tier4_forbidden": (
        "html", "gallery", "table", "log_tail", "heatmap", "section", "row", "stack", "divider",
        "order_book", "radar", "waterfall", "diff", "code", "calendar_grid",
        *_v4.BLOCKS_V4_TIER4,
    ),
    # 布局容器不直接渲染，但投影提取器会递归穿透其内部子块。
    "transparent_containers": ("section", "row", "stack"),
}

SURFACE_LIMITS: dict[str, int] = {
    "status": 32,
    "summary": 96,
    "label": 12,
    "value": 12,
    "delta": 10,
    "compact_trailing": 8,
    "icon": 64,
    "max_metrics": 3,
    "max_payload_bytes": 1024,
    "max_widget_cards": 12,
    "default_dismiss_completed": 30,
    "default_dismiss_failed": 300,
    "min_update_interval_seconds": 2,
}
_SURFACE_ICON_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
VALID_HTML_MODES: set[str] = set(HTML_MODE_ORDER)
VALID_GALLERY_LAYOUTS: set[str] = set(GALLERY_LAYOUT_ORDER)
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
    "image_caption": 160,
    "html": 200_000,
    "max_media_bytes": 5 * 1024 * 1024,
    "meta_bytes": 4_096,
    "card_min_refresh_interval_seconds": 1,
    # Blocks v2/v3/v4 通用上限
    "max_blocks": 128,
    "block_id": 48,
    "max_stat_grid": 16,
    "max_rings": 4,
    "max_chart_series": 4,
    "max_chart_points": 120,
    "max_table_cols": 6,
    "max_table_rows": 25,
    "max_status_points": 60,
    "max_nodes": 24,
    "max_rank_bars": 12,
    "max_heatmap_cells": 168,
    "max_stack_items": 6,
    "max_candles": 240,
    "max_candle_overlays": 8,
    "max_candle_refs": 6,
    "max_candle_markers": 24,
    "max_candle_stats": 12,
    "max_steps": 8,
    "max_log_lines": 30,
    "max_segments": 8,
}

SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9_.-]+")
HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
NUM_RE = re.compile(r"-?\d+(?:\.\d+)?")
_CTRL_SINGLE_RE = re.compile(r"[\x00-\x1f\x7f]+")
_CTRL_MULTI_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_WS_COLLAPSE_RE = re.compile(r"\s+")
_TAG_SPLIT_RE = re.compile(r"[,，;；]+")
_ATX_HEADING_RE = re.compile(r"^\s*#{1,3}\s+(.+?)\s*#*\s*$")
_LOCAL_MEDIA_PATH_RE = re.compile(r"^/media/[a-f0-9]{16,64}\.(?:png|jpe?g|webp|gif|avif)$")
_PRIVATE_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
_BOOL_LITERALS = {"0", "1", "true", "false", "yes", "no", "on", "off"}

_HTML_VOID_TAGS: set[str] = {"br", "hr", "img", "wbr"}
_HTML_DROP_CONTENT_TAGS: set[str] = {
    "script",
    "noscript",
    "iframe",
    "object",
    "embed",
    "applet",
    "svg",
    "math",
    "template",
    "textarea",
    "title",
    "head",
}
_HTML_INLINE_ALLOWED_TAGS: set[str] = {
    "section", "article", "div", "header", "footer", "main", "aside", "nav",
    "figure", "figcaption", "h1", "h2", "h3", "h4", "h5", "h6",
    "p", "span", "strong", "b", "em", "i", "u", "s", "del", "ins", "mark",
    "small", "sub", "sup", "br", "hr", "wbr", "blockquote", "q", "cite",
    "ul", "ol", "li", "dl", "dt", "dd",
    "table", "caption", "thead", "tbody", "tfoot", "tr", "th", "td", "colgroup", "col",
    "a", "img", "code", "pre", "kbd", "samp", "details", "summary", "time",
}
_HTML_SANDBOX_FORBIDDEN_TAGS: set[str] = {
    "script", "iframe", "frame", "frameset", "object", "embed", "applet",
    "base", "meta", "link", "form", "input", "button", "select", "textarea",
}
_SAFE_CSS_PROPS: set[str] = {
    "display", "flex", "flex-direction", "flex-wrap", "flex-grow", "flex-shrink", "flex-basis",
    "grid-template-columns", "grid-template-rows", "grid-column", "grid-row", "grid-auto-flow",
    "gap", "row-gap", "column-gap", "align-items", "align-self", "align-content",
    "justify-content", "justify-items", "justify-self", "place-items", "place-content",
    "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
    "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
    "border", "border-top", "border-right", "border-bottom", "border-left",
    "border-width", "border-style", "border-color", "border-radius",
    "border-collapse", "border-spacing", "outline",
    "color", "background", "background-color", "background-image",
    "font-size", "font-weight", "font-style", "font-family", "line-height", "letter-spacing",
    "text-align", "text-decoration", "text-transform", "text-indent", "text-overflow",
    "white-space", "word-break", "overflow-wrap", "overflow", "overflow-x", "overflow-y",
    "width", "min-width", "max-width", "height", "min-height", "max-height",
    "aspect-ratio", "object-fit", "object-position", "opacity", "box-shadow",
    "vertical-align", "list-style", "list-style-type", "box-sizing",
}
_SAFE_DISPLAY_VALUES: set[str] = {
    "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid",
    "table", "table-row", "table-cell", "list-item", "none", "contents",
}
# 危险 CSS 片段：既是正则的构造来源，也是 PUSH_SCHEMA_V1.html_whitelist 的契约来源。
_DANGEROUS_CSS_PATTERNS: tuple[str, ...] = (
    r"url\s*\(",
    r"expression\s*\(",
    r"javascript\s*:",
    r"vbscript\s*:",
    r"@import",
    r"behavior\s*:",
    r"-moz-binding",
)
_DANGEROUS_CSS_RE = re.compile(
    r"(?:" + "|".join(_DANGEROUS_CSS_PATTERNS) + r")",
    re.IGNORECASE,
)
_SAFE_CSS_COLOR_FUNC_RE = re.compile(
    r"\b(?:rgba?|hsla?)\(\s*\d{1,3}%?(?:\s*,\s*|\s+)\d{1,3}%?(?:\s*,\s*|\s+)\d{1,3}%?"
    r"(?:\s*(?:,|/)\s*(?:0|1|0?\.\d+|\d{1,3}%))?\s*\)",
    re.IGNORECASE,
)
_SAFE_HTML_BGCOLOR_RE = re.compile(r"^(?:#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,20})$")
# M1: 沙箱 iframe 内禁止一切可用于悬浮遮挡 / 点击劫持 / 视觉欺骗的 CSS 属性。
# 典型组合：position:fixed/absolute/sticky + inset/top + z-index + opacity +
# pointer-events 可在卡片上叠一层透明全屏元素劫持点击。连供应商前缀一并剔除。
# 负向后顾 (?<![-\w]) 确保不误伤 background-position / margin-left 等带前缀属性。
_SANDBOX_CSS_BANNED_PROPS: tuple[str, ...] = (
    "position", "inset", "inset-block", "inset-inline", "inset-block-start", "inset-block-end",
    "inset-inline-start", "inset-inline-end", "z-index", "opacity", "pointer-events",
    "top", "right", "bottom", "left", "float", "clear", "transform", "transform-origin",
    "will-change", "filter", "backdrop-filter", "mix-blend-mode", "clip", "clip-path",
    "mask", "mask-image", "visibility", "content-visibility",
)
_SANDBOX_CSS_BANNED_PROP_RE = re.compile(
    r"(?<![-\w])(?:(?:-webkit-|-moz-|-ms-|-o-)?(?:"
    + "|".join(re.escape(p) for p in _SANDBOX_CSS_BANNED_PROPS)
    + r"))\s*:[^;{}]*;?",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# 契约元数据（与归一化实现同源）
#
# 这些常量是 poster.push.v1 的「单一事实来源」：PUSH_SCHEMA_V1、运行时
# GET /api/v1/schema、落盘 docs/push-schema-v1.json 三者都从这里派生。
# 新增 / 修改块类型时请先改这里，再按 docs/CONTENT_BLOCKS_GUIDE.md 的 SOP
# 同步 8 处实现与文档，并跑 npm test / python unittest 的跨端守卫。
# ---------------------------------------------------------------------------

BLOCK_TYPE_ALIASES: dict[str, str] = {
    "kv": "metrics",
    "column": "stack",
    "vstack": "stack",
    "kline": "candlestick",
    "ohlc": "candlestick",
    **_v3.BLOCKS_V3_TYPE_ALIASES,
    **_v4.BLOCKS_V4_TYPE_ALIASES,
}
ACTION_TYPE_ALIASES: dict[str, str] = {"url": "open_url"}

from .schema_contract import build_schema_contract as _build_schema_contract

_CONTRACT = _build_schema_contract(
    push_schema_version=PUSH_SCHEMA_VERSION,
    mode_order=MODE_ORDER,
    kind_order=KIND_ORDER,
    level_order=LEVEL_ORDER,
    level_aliases=_LEVEL_ALIASES,
    level_to_urgency=LEVEL_TO_URGENCY,
    tone_order=TONE_ORDER,
    html_mode_order=HTML_MODE_ORDER,
    gallery_layout_order=GALLERY_LAYOUT_ORDER,
    valid_block_types=VALID_BLOCK_TYPES,
    block_type_aliases=BLOCK_TYPE_ALIASES,
    valid_action_types=VALID_ACTION_TYPES,
    action_type_aliases=ACTION_TYPE_ALIASES,
    limits=LIMITS,
    live_card_list_preview_limits=LIVE_CARD_LIST_PREVIEW_LIMITS,
    valid_ring_styles=VALID_RING_STYLES,
    valid_chart_kinds=VALID_CHART_KINDS,
    valid_table_aligns=VALID_TABLE_ALIGNS,
    valid_status_points=VALID_STATUS_POINTS,
    valid_node_statuses=VALID_NODE_STATUSES,
    valid_step_statuses=VALID_STEP_STATUSES,
    valid_log_levels=VALID_LOG_LEVELS,
    valid_countdown_modes=VALID_COUNTDOWN_MODES,
    valid_stack_aligns=VALID_STACK_ALIGNS,
    valid_candle_color_schemes=VALID_CANDLE_COLOR_SCHEMES,
    valid_candle_sub_indicators=VALID_CANDLE_SUB_INDICATORS,
    html_inline_allowed_tags=_HTML_INLINE_ALLOWED_TAGS,
    html_void_tags=_HTML_VOID_TAGS,
    html_drop_content_tags=_HTML_DROP_CONTENT_TAGS,
    html_sandbox_forbidden_tags=_HTML_SANDBOX_FORBIDDEN_TAGS,
    safe_css_props=_SAFE_CSS_PROPS,
    safe_display_values=_SAFE_DISPLAY_VALUES,
    dangerous_css_patterns=_DANGEROUS_CSS_PATTERNS,
    sandbox_css_banned_props=_SANDBOX_CSS_BANNED_PROPS,
    surface_block_tiers=SURFACE_BLOCK_TIERS,
    surface_schema_version=SURFACE_SCHEMA_VERSION,
    surface_templates=SURFACE_TEMPLATES,
    surface_states=SURFACE_STATES,
    surface_live_activity_modes=SURFACE_LIVE_ACTIVITY_MODES,
    surface_limits=SURFACE_LIMITS,
    v3_mod=_v3,
    v4_mod=_v4,
)
BLOCK_FIELD_ALIASES: dict[str, dict[str, list[str]]] = _CONTRACT["BLOCK_FIELD_ALIASES"]
TOP_LEVEL_FIELD_ALIASES: dict[str, list[str]] = _CONTRACT["TOP_LEVEL_FIELD_ALIASES"]
TOP_LEVEL_SHORTHANDS: tuple[str, ...] = _CONTRACT["TOP_LEVEL_SHORTHANDS"]
PATCH_SHORTHAND_BLOCKS: tuple[str, ...] = _CONTRACT["PATCH_SHORTHAND_BLOCKS"]
LIST_LITE_BLOCKS: tuple[str, ...] = _CONTRACT["LIST_LITE_BLOCKS"]
ACTIONS_SPEC: dict[str, dict[str, Any]] = _CONTRACT["ACTIONS_SPEC"]
BLOCK_LIMITS_SPEC: dict[str, dict[str, int]] = _CONTRACT["BLOCK_LIMITS_SPEC"]
ACTION_LIMITS_SPEC: dict[str, int] = _CONTRACT["ACTION_LIMITS_SPEC"]
BLOCK_RENDERER_MAP: dict[str, dict[str, str]] = _CONTRACT["BLOCK_RENDERER_MAP"]
HTML_WHITELIST_SPEC: dict[str, Any] = _CONTRACT["HTML_WHITELIST_SPEC"]
ENDPOINT_CAPABILITIES: dict[str, Any] = _CONTRACT["ENDPOINT_CAPABILITIES"]
PUSH_SCHEMA_V1: dict[str, Any] = _CONTRACT["PUSH_SCHEMA_V1"]


from .html_sanitizer import (  # noqa: E402
    allow_private_outbound,
    is_forbidden_ip,
    safe_http_url,
    safe_media_url,
    safe_sandbox_link,
    _sanitize_inline_style,
    _sanitize_sandbox_css,
    _SafeHTMLSanitizer,
    _HTMLTextExtractor,
    sanitize_html,
    _HTMLMultilineTextExtractor,
    strip_html_multiline,
    strip_markdown_multiline,
    _format_notification_body,
    strip_html,
)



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
    default: str = "active",
) -> str:
    if to_bool(silent, False):
        return "passive"
    raw = sanitize_single_line(val, 32)
    if not raw:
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
    if isinstance(raw_progress, str):
        text = raw_progress.strip().rstrip("%").strip()
        if text:
            try:
                pct = int(float(text))
            except ValueError:
                return None
            return {
                "type": "progress",
                "label": "",
                "percent": max(0, min(100, pct)),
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
        su = safe_media_url(u)
        if su and su not in out:
            out.append(su)
            if len(out) >= LIMITS["max_images"]:
                break
    return out


def normalize_gallery_block(blk: dict[str, Any]) -> dict[str, Any] | None:
    raw_src = blk.get("items") if "items" in blk else (blk.get("images") if "images" in blk else blk.get("urls"))
    if isinstance(raw_src, str) and raw_src.strip():
        candidates: list[Any] = [u.strip() for u in raw_src.split(",") if u.strip()]
    elif isinstance(raw_src, list):
        candidates = raw_src
    else:
        return None

    urls: list[str] = []
    items: list[dict[str, str]] = []
    has_caption = False
    for entry in candidates:
        if isinstance(entry, dict):
            su = safe_media_url(entry.get("url") or entry.get("src") or "")
            cap = sanitize_single_line(entry.get("caption") or entry.get("alt") or "", LIMITS["image_caption"])
        else:
            su = safe_media_url(entry)
            cap = ""
        if not su or su in urls:
            continue
        urls.append(su)
        item_obj: dict[str, str] = {"url": su}
        if cap:
            item_obj["caption"] = cap
            has_caption = True
        items.append(item_obj)
        if len(urls) >= LIMITS["max_images"]:
            break

    if not urls:
        return None
    out: dict[str, Any] = {"type": "gallery", "images": urls}
    layout = sanitize_single_line(blk.get("layout") or "", 16).lower()
    if layout in VALID_GALLERY_LAYOUTS:
        out["layout"] = layout
    if has_caption or "items" in blk:
        out["items"] = items
    return out


def normalize_html_block(blk: Any, *, default_mode: str = "inline") -> dict[str, Any] | None:
    if isinstance(blk, str):
        mode = default_mode if default_mode in VALID_HTML_MODES else "inline"
        clean = sanitize_html(blk, mode=mode)
        return {"type": "html", "mode": mode, "html": clean} if clean else None
    if not isinstance(blk, dict):
        return None
    mode = sanitize_single_line(blk.get("mode") or default_mode, 16).lower()
    if mode not in VALID_HTML_MODES:
        mode = "inline"
    raw_h = blk.get("html") if blk.get("html") is not None else blk.get("content")
    clean = sanitize_html(raw_h, mode=mode)
    if not clean:
        return None
    return {"type": "html", "mode": mode, "html": clean}


def _to_float(val: Any, default: float | None = None) -> float | None:
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, (int, float)):
        f = float(val)
        return f if (f == f and f not in (float("inf"), float("-inf"))) else default
    s = str(val).strip()
    if not s:
        return default
    try:
        f = float(s)
        return f if (f == f and f not in (float("inf"), float("-inf"))) else default
    except ValueError:
        return default


def _to_float_list(raw: Any, max_len: int) -> list[float]:
    if not isinstance(raw, list):
        return []
    out: list[float] = []
    for item in raw:
        f = _to_float(item)
        if f is not None:
            out.append(round(f, 4))
            if len(out) >= max_len:
                break
    return out


def _normalize_stat_items(raw_items: Any, max_items: int) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list):
        return []
    out: list[dict[str, Any]] = []
    for it in raw_items:
        if not isinstance(it, dict):
            continue
        label = sanitize_single_line(it.get("label") or "", 48)
        value = sanitize_single_line(to_scalar_str(it.get("value"), ""), 48)
        if not label and not value:
            continue
        rec: dict[str, Any] = {
            "label": label,
            "value": value,
            "tone": normalize_tone(it.get("tone"), default="neutral"),
        }
        unit = sanitize_single_line(it.get("unit") or "", 16)
        if unit:
            rec["unit"] = unit
        sub = sanitize_single_line(it.get("sub") or "", 48)
        if sub:
            rec["sub"] = sub
        out.append(rec)
        if len(out) >= max_items:
            break
    return out


def _attach_common_block_meta(out: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    bid = sanitize_single_line(raw.get("id") or "", LIMITS["block_id"])
    if bid:
        out["id"] = bid
    disp = sanitize_single_line(raw.get("display") or "", 12).lower()
    if disp in VALID_BLOCK_DISPLAY_MODES and disp != "both":
        out["display"] = disp
    surf = sanitize_single_line(raw.get("surface") or "", 12).lower()
    if surf in VALID_BLOCK_SURFACES and surf != "card":
        out["surface"] = surf
    if to_bool(raw.get("full_preview") if "full_preview" in raw else raw.get("fullPreview"), False):
        out["full_preview"] = True
    return out


def normalize_candle_item(raw: Any) -> dict[str, Any] | None:
    return _normalize_candle_item_impl(raw, sanitize_single_line=sanitize_single_line, to_scalar_str=to_scalar_str)


def normalize_card_layout(raw: Any) -> dict[str, Any] | None:
    return _normalize_card_layout_impl(
        raw, sanitize_single_line=sanitize_single_line, to_scalar_str=to_scalar_str, to_int=to_int
    )


def normalize_single_block(
    blk: Any,
    *,
    default_tone: str = "accent",
    allow_row: bool = True,
    allow_stack: bool = True,
) -> dict[str, Any] | None:
    if not isinstance(blk, dict):
        return None
    btype = sanitize_single_line(blk.get("type") or "", 24).lower()
    if not btype:
        return None
    btype = BLOCK_TYPE_ALIASES.get(btype, btype)

    out: dict[str, Any] | None = None
    if btype == "metrics":
        items = normalize_metrics_items(blk.get("items") if "items" in blk else blk.get("data"))
        if items:
            out = {"type": "metrics", "items": items}
    elif btype == "progress":
        out = normalize_progress_block(blk, default_tone=default_tone)
    elif btype == "bilingual":
        out = normalize_bilingual_block(blk)
    elif btype == "timeline":
        tl_items = normalize_timeline_items(blk.get("items"))
        if tl_items:
            out = {"type": "timeline", "items": tl_items}
    elif btype == "markdown":
        md_txt = sanitize_multiline(
            blk.get("text")
            if blk.get("text") is not None
            else (blk.get("markdown") if blk.get("markdown") is not None else blk.get("content")),
            LIMITS["body"],
            strip_edges=True,
        )
        if md_txt:
            out = {"type": "markdown", "text": md_txt}
    elif btype == "gallery":
        out = normalize_gallery_block(blk)
    elif btype == "html":
        out = normalize_html_block(blk)
    elif btype in _v2.BLOCKS_V2_TYPES:
        out = _v2.normalize_block_v2(
            btype,
            blk,
            default_tone=default_tone,
            allow_row=allow_row,
            allow_stack=allow_stack,
            limits=LIMITS,
            valid_stack_aligns=VALID_STACK_ALIGNS,
            valid_ring_styles=VALID_RING_STYLES,
            valid_chart_kinds=VALID_CHART_KINDS,
            valid_table_aligns=VALID_TABLE_ALIGNS,
            valid_status_points=VALID_STATUS_POINTS,
            valid_node_statuses=VALID_NODE_STATUSES,
            valid_step_statuses=VALID_STEP_STATUSES,
            valid_log_levels=VALID_LOG_LEVELS,
            valid_countdown_modes=VALID_COUNTDOWN_MODES,
            sanitize_single_line=sanitize_single_line,
            sanitize_multiline=sanitize_multiline,
            to_scalar_str=to_scalar_str,
            to_int=to_int,
            to_bool=to_bool,
            to_float=_to_float,
            to_float_list=_to_float_list,
            normalize_tone=normalize_tone,
            normalize_stat_items=_normalize_stat_items,
            parse_timestamp_seconds=_parse_timestamp_seconds,
            normalize_single_block=normalize_single_block,
        )
    elif btype == "candlestick":
        out = _normalize_candlestick_block_impl(
            blk,
            limits=LIMITS,
            sanitize_single_line=sanitize_single_line,
            to_scalar_str=to_scalar_str,
            to_int=to_int,
            to_bool=to_bool,
            normalize_tone=normalize_tone,
            normalize_stat_items=_normalize_stat_items,
        )
    elif btype in _v3.BLOCKS_V3_TYPES or btype in _v4.BLOCKS_V4_TYPES:
        fn = _v3.normalize_block_v3 if btype in _v3.BLOCKS_V3_TYPES else _v4.normalize_block_v4
        out = fn(
            btype, blk, default_tone=default_tone, sanitize_single_line=sanitize_single_line,
            sanitize_multiline=sanitize_multiline, to_scalar_str=to_scalar_str, to_int=to_int,
            to_bool=to_bool, normalize_tone=normalize_tone, safe_http_url=safe_http_url,
            safe_media_url=safe_media_url,
        )

    if out is None:
        return None
    return _attach_common_block_meta(out, blk)


def normalize_blocks(raw_blocks: Any, *, default_tone: str = "accent") -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    if not isinstance(raw_blocks, list):
        return blocks
    for blk in raw_blocks:
        norm = normalize_single_block(blk, default_tone=default_tone, allow_row=True)
        if norm is not None:
            blocks.append(norm)
            if len(blocks) >= LIMITS["max_blocks"]:
                break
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
    """Extract canonical body string from body / markdown / content fields."""
    has_explicit_field = any(k in raw and raw[k] is not None for k in ("body", "content", "markdown"))
    if "body" in raw and raw["body"] is not None:
        return sanitize_multiline(raw["body"], LIMITS["body"]), True

    md_val = raw.get("markdown")
    has_content = "content" in raw and raw["content"] is not None
    if md_val is not None and not isinstance(md_val, bool):
        md_scalar = to_scalar_str(md_val, "").strip()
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

    if "hero_kpi" in by_type:
        hk = by_type["hero_kpi"]
        s = f"{hk.get('label') or ''}: {hk.get('value') or ''}{hk.get('unit') or ''}".strip(": ")
        if s:
            return s[: LIMITS["auto_summary"]]
    if "candlestick" in by_type:
        cs = by_type["candlestick"]
        sym = str(cs.get("symbol") or cs.get("name") or "").strip()
        cur = str(cs.get("currency") or "").strip()
        pr = cs.get("price")
        pct = cs.get("change_pct")
        parts_cs = []
        if sym:
            parts_cs.append(sym)
        if pr is not None:
            parts_cs.append(f"{cur}{pr:g}" if isinstance(pr, (int, float)) else f"{cur}{pr}")
        if isinstance(pct, (int, float)):
            parts_cs.append(f"{pct:+.2f}%")
        if parts_cs:
            return " ".join(parts_cs)[: LIMITS["auto_summary"]]
    if "metrics" in by_type and by_type["metrics"].get("items"):
        parts = [
            f"{it.get('label')}: {it.get('value')}{it.get('unit') or ''}"
            for it in by_type["metrics"]["items"][:3]
        ]
        s = " · ".join(parts)[: LIMITS["auto_summary"]]
        if s:
            return s
    if "stat_grid" in by_type and by_type["stat_grid"].get("items"):
        parts = [
            f"{it.get('label')}: {it.get('value')}{it.get('unit') or ''}"
            for it in by_type["stat_grid"]["items"][:3]
        ]
        s = " · ".join(parts)[: LIMITS["auto_summary"]]
        if s:
            return s
    if "callout" in by_type and by_type["callout"].get("text"):
        return _WS_COLLAPSE_RE.sub(" ", str(by_type["callout"]["text"]))[: LIMITS["auto_summary"]]
    if "status_strip" in by_type:
        ss = by_type["status_strip"]
        s = " · ".join(p for p in (ss.get("title"), ss.get("uptime"), ss.get("latency")) if p)
        if s:
            return s[: LIMITS["auto_summary"]]
    if "bilingual" in by_type:
        bi = by_type["bilingual"]
        txt = str(bi.get("translation") or bi.get("original") or "").strip()
        if txt:
            return _WS_COLLAPSE_RE.sub(" ", txt)[: LIMITS["auto_summary"]]
    if "markdown" in by_type and by_type["markdown"].get("text"):
        s = strip_markdown(str(by_type["markdown"]["text"]))[: LIMITS["auto_summary"]]
        if s:
            return s
    if "html" in by_type and by_type["html"].get("html"):
        s = strip_html(str(by_type["html"]["html"]))[: LIMITS["auto_summary"]]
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
    ext_summary = _v4.derive_extended_block_summary(by_type, LIMITS["auto_summary"])
    if ext_summary:
        return ext_summary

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
        elif btype == "html" and blk.get("html"):
            chunks.append(strip_html(str(blk["html"])))
        elif btype == "gallery":
            for it in blk.get("items") or []:
                if isinstance(it, dict) and it.get("caption"):
                    chunks.append(str(it["caption"]))
        elif btype == "progress":
            chunks.append(f"{blk.get('label') or ''} {blk.get('status') or ''} {blk.get('percent', '')}%")
        elif btype == "timeline":
            for it in blk.get("items") or []:
                chunks.append(f"{it.get('title') or ''} {it.get('text') or ''}".strip())
        elif btype == "section":
            chunks.append(f"{blk.get('title') or ''} {blk.get('subtitle') or ''} {blk.get('badge') or ''}".strip())
        elif btype == "hero_kpi":
            chunks.append(f"{blk.get('label') or ''} {blk.get('value') or ''}{blk.get('unit') or ''} {blk.get('caption') or ''}".strip())
        elif btype == "callout":
            chunks.append(f"{blk.get('title') or ''} {blk.get('text') or ''}".strip())
        elif btype == "stat_grid":
            for it in blk.get("items") or []:
                chunks.append(f"{it.get('label') or ''} {it.get('value') or ''}".strip())
        elif btype == "table":
            for row in blk.get("rows") or []:
                chunks.append(" ".join(str(c.get("text") or "") for c in row if isinstance(c, dict)))
        elif btype == "status_strip":
            chunks.append(f"{blk.get('title') or ''} {blk.get('uptime') or ''} {blk.get('latency') or ''}".strip())
        elif btype == "node_grid":
            for nd in blk.get("items") or []:
                chunks.append(f"{nd.get('name') or ''} {nd.get('value') or ''} {nd.get('sub') or ''}".strip())
        elif btype == "row":
            sub = extract_blocks_search_text(blk.get("items") or [])
            if sub:
                chunks.append(sub)
    return "\n".join(c for c in chunks if c)


VALID_CARD_MODES: tuple[str, ...] = ("persistent", "process")
VALID_CARD_STATES: tuple[str, ...] = ("live", "paused", "completed", "failed")


def _parse_timestamp_seconds(raw_val: Any) -> float | None:
    """Parse Unix timestamp (s or ms) or ISO-8601 string into epoch seconds; <=0 clears."""
    if isinstance(raw_val, bool) or raw_val is None:
        return None
    if isinstance(raw_val, (int, float)):
        val = float(raw_val)
    elif isinstance(raw_val, str):
        text = raw_val.strip()
        if not text:
            return 0.0
        try:
            val = float(text)
        except ValueError:
            try:
                iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
                val = datetime.fromisoformat(iso).timestamp()
            except ValueError:
                return None
    else:
        return None
    if val <= 0:
        return 0.0
    if val > 1e12:
        val /= 1000.0
    return round(val, 3)


def normalize_meta(
    raw: dict[str, Any],
    *,
    default_source: str = "api",
    existing_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = dict(existing_meta or {})
    meta["schema_version"] = PUSH_SCHEMA_VERSION
    now = time.time()
    src = sanitize_single_line(
        raw.get("source") or raw.get("sender") or meta.get("source") or default_source,
        48,
    )
    meta["source"] = src or default_source

    if "sound" in raw and raw["sound"] is not None:
        snd = sanitize_single_line(raw["sound"], 32)
        if snd:
            meta["sound"] = snd

    def _pick_meta(*keys: str) -> tuple[bool, Any]:
        for k in keys:
            if k in raw and raw[k] is not None:
                return True, raw[k]
        return False, None

    has_cl, raw_cl = _pick_meta("card_layout", "cardLayout", "layout")
    if has_cl:
        norm_cl = normalize_card_layout(raw_cl)
        if norm_cl:
            meta["card_layout"] = norm_cl
        else:
            meta.pop("card_layout", None)

    has_cm, raw_cm = _pick_meta("card_mode", "cardMode")
    if has_cm:
        cm = sanitize_single_line(raw_cm, 16).lower()
        if cm in VALID_CARD_MODES:
            meta["card_mode"] = cm

    has_ea, raw_ea = _pick_meta("ends_at", "endsAt", "end_at", "endAt")
    has_ei, raw_ei = _pick_meta("ends_in", "endsIn")
    if has_ea:
        parsed_ea = _parse_timestamp_seconds(raw_ea)
        if parsed_ea is not None:
            if parsed_ea > 0:
                meta["ends_at"] = parsed_ea
            else:
                meta.pop("ends_at", None)
    elif has_ei:
        ei_sec = to_int(raw_ei, -1)
        if ei_sec > 0:
            meta["ends_at"] = round(now + ei_sec, 3)
            has_ea = True
        elif ei_sec == 0:
            meta.pop("ends_at", None)
            has_ea = True

    has_cs, raw_cs = _pick_meta("card_state", "cardState")
    if has_cs:
        cs = sanitize_single_line(raw_cs, 16).lower()
        if cs in VALID_CARD_STATES:
            prev_cs = str(meta.get("card_state") or "live")
            meta["card_state"] = cs
            if cs in {"completed", "failed"}:
                if prev_cs not in {"completed", "failed"} or not meta.get("finished_at"):
                    meta["finished_at"] = round(now, 3)
            elif cs == "live":
                meta.pop("finished_at", None)
                # 主动恢复为 live 时若未传新的 ends_at，自动清理已过期的旧 ends_at，确保立即恢复显示。
                if not has_ea and float(meta.get("ends_at") or 0) > 0 and float(meta["ends_at"]) <= now:
                    meta.pop("ends_at", None)
    elif (
        meta.get("card_mode") == "process"
        and has_ea
        and float(meta.get("ends_at") or 0) > now
        and str(meta.get("card_state") or "live") == "completed"
    ):
        # 进度卡延后结束时间至未来时自动恢复显示。
        meta["card_state"] = "live"
        meta.pop("finished_at", None)

    has_sl, raw_sl = _pick_meta("state_label", "stateLabel")
    if has_sl:
        sl = sanitize_single_line(raw_sl, 24)
        if sl:
            meta["state_label"] = sl
        else:
            meta.pop("state_label", None)

    has_sa, raw_sa = _pick_meta("stale_after", "staleAfter")
    if has_sa:
        sa = max(0, to_int(raw_sa, 0))
        if sa > 0:
            meta["stale_after"] = sa
        else:
            meta.pop("stale_after", None)

    has_ha, raw_ha = _pick_meta("hide_after", "hideAfter", "collapse_after", "collapseAfter")
    if has_ha:
        if isinstance(raw_ha, str) and raw_ha.strip().lower() in {"", "default", "none", "null"}:
            meta.pop("hide_after", None)
        elif not isinstance(raw_ha, bool):
            try:
                ha = int(float(raw_ha))
            except (TypeError, ValueError):
                ha = None
            if ha is not None:
                meta["hide_after"] = max(-1, ha)

    has_au, raw_au = _pick_meta("auto_unpin_after", "autoUnpinAfter")
    if has_au:
        au = max(0, to_int(raw_au, 0))
        if au > 0:
            meta["auto_unpin_after"] = au
        else:
            meta.pop("auto_unpin_after", None)

    has_ct, raw_ct = _pick_meta("complete_ttl", "completeTtl")
    if has_ct:
        ct = max(0, to_int(raw_ct, 0))
        if ct > 0:
            meta["complete_ttl"] = ct
        else:
            meta.pop("complete_ttl", None)

    if meta.get("card_mode") == "process" and not meta.get("started_at"):
        meta["started_at"] = round(now, 3)

    if "surface" in raw:
        raw_surface = raw.get("surface")
        if raw_surface is None or raw_surface is False:
            meta["surface"] = {"enabled": False}
        elif isinstance(raw_surface, dict):
            prev_surf = meta.get("surface") if isinstance(meta.get("surface"), dict) else {}
            surf = normalize_surface_config(raw_surface, existing=prev_surf)
            if surf:
                meta["surface"] = surf
            else:
                meta.pop("surface", None)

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


def normalize_channel_icon(raw: Any, *, default: str = "") -> str:
    """Normalize a channel icon: supports Emoji (<=16 chars), HTTPS URL, or /media/<hash>.<ext> (<=512 chars)."""
    text = sanitize_single_line(raw, 512)
    if not text:
        return default
    lower = text.lower()
    if lower.startswith(("http://", "https://", "/media/")):
        return safe_media_url(text) or default
    return text[:16]


def parse_channel_hierarchy(
    channel_raw: Any,
    subchannel_raw: Any = "",
) -> tuple[str, str, str, str]:
    """Parse 1- or 2-level channel spec (e.g. 'ops/prod' or channel='ops' + subchannel='prod').

    Returns (channel_id, channel_display, parent_channel_id, parent_display).
    Sub-channel IDs use dot notation ('ops.prod') so URL paths never trip reverse-proxy %2F rules.
    """
    ch_text = sanitize_single_line(channel_raw or "default", LIMITS["channel"] * 2) or "default"
    sub_text = sanitize_single_line(subchannel_raw or "", LIMITS["channel"])

    parent_part = ""
    child_part = ""
    if sub_text:
        parent_part = ch_text.split("/", 1)[0].strip()
        child_part = sub_text.split("/", 1)[0].strip()
    elif "/" in ch_text:
        parts = [seg.strip() for seg in ch_text.split("/") if seg.strip()]
        if len(parts) >= 2:
            parent_part, child_part = parts[0], parts[1]
        elif len(parts) == 1:
            ch_text = parts[0]

    if parent_part and child_part:
        p_slug = normalize_slug(parent_part, 32, lower=True)
        c_slug = normalize_slug(child_part, 32, lower=True)
        if p_slug and c_slug and p_slug != c_slug:
            combined = f"{p_slug}.{c_slug}"[: LIMITS["channel"]]
            return combined, child_part[: LIMITS["channel"]], p_slug, parent_part[: LIMITS["channel"]]

    cid = normalize_slug(ch_text, LIMITS["channel"], lower=True) or "default"
    return cid, ch_text[: LIMITS["channel"]], "", ""


def normalize_push_payload(raw: dict[str, Any], *, default_source: str = "api") -> dict[str, Any]:
    """Normalize Poster structured push payloads into canonical v1 form."""
    if not isinstance(raw, dict):
        raise ValueError("推送载荷必须为 JSON 对象")

    def pick(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        return default

    channel_id, channel_display, parent_channel_id, parent_channel_display = parse_channel_hierarchy(
        pick("channel", default="default"),
        pick("subchannel", "sub_channel", "subcategory", "sub_category", default=""),
    )
    explicit_ch_name = sanitize_single_line(
        pick("channel_name", "channelName", default=""),
        LIMITS["channel"],
    )
    if explicit_ch_name:
        channel_display = explicit_ch_name
    channel_icon = normalize_channel_icon(
        pick("channel_icon", "channelIcon", default=""),
        default="",
    )
    channel_icon_force = to_bool(pick("channel_icon_force", "channelIconForce", default=False), False)
    raw_ch_color = sanitize_single_line(
        pick("channel_color", "channelColor", default=""),
        24,
    ).lower()
    channel_color = raw_ch_color if raw_ch_color in VALID_TONES else ""

    explicit_parent_name = sanitize_single_line(
        pick("parent_channel_name", "parentChannelName", default=""),
        LIMITS["channel"],
    )
    if explicit_parent_name:
        parent_channel_display = explicit_parent_name
    parent_channel_icon = normalize_channel_icon(
        pick("parent_channel_icon", "parentChannelIcon", default=""),
        default="",
    )
    raw_parent_color = sanitize_single_line(
        pick("parent_channel_color", "parentChannelColor", default=""),
        24,
    ).lower()
    parent_channel_color = raw_parent_color if raw_parent_color in VALID_TONES else ""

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

    # Top-level HTML shorthand or format="html"
    html_mode = sanitize_single_line(pick("html_mode", "htmlMode", default="inline"), 16).lower() or "inline"
    raw_html_shorthand = pick("html", default=None)
    if raw_html_shorthand is None and sanitize_single_line(pick("format", default=""), 16).lower() == "html" and body:
        raw_html_shorthand = body
        body = ""
    if raw_html_shorthand:
        h_blk = normalize_html_block(raw_html_shorthand, default_mode=html_mode)
        if h_blk is not None:
            blocks.append(h_blk)

    # Canonical images consolidation (image + images + gallery blocks)
    image = safe_media_url(pick("image", default=""))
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
        "parent_channel": parent_channel_id,
        "parent_channel_display": parent_channel_display,
        "parent_channel_icon": parent_channel_icon,
        "parent_channel_color": parent_channel_color,
        "channel_icon": channel_icon,
        "channel_icon_force": channel_icon_force,
        "channel_color": channel_color,
        "thread": thread,
        "title": title,
        "subtitle": subtitle,
        "summary": summary,
        "body": body,
        "blocks": blocks,
        "actions": actions,
        "tags": normalize_tags(pick("tags", default=[])),
        "icon": safe_media_url(pick("icon", default="")),
        "image": image,
        "images": images,
        "url": safe_http_url(pick("url", default=""), allow_private=True),
        "copy": sanitize_multiline(pick("copy", "copy_text", default=""), LIMITS["copy"]),
        "auto_copy": to_bool(pick("auto_copy", default=False), False),
        "tone": tone,
        "level": level,
        "privacy": to_bool(pick("privacy", default=False), False),
        "pinned": to_bool(pick("pinned", default=False), False),
        "pinned_explicit": pinned_explicit,
        "is_archive": to_bool(pick("is_archive", default=True), True),
        "delete": to_bool(pick("delete", default=False), False),
        "ttl": ttl,
        "badge": badge,
        "schedule_at": schedule_at,
        "devices": to_str_list(pick("devices", "device_keys", default=[])),
        "notify": notify,
        "footer": footer,
        "timeline_append": pick("timeline_append", "timelineAppend", default=None),
        "meta": normalize_meta(raw, default_source=default_source),
    }


def build_web_push_payload(msg: dict[str, Any], *, channel_name: str = "") -> dict[str, Any]:
    """Format a standardized, APNs/FCM-safe Web Push notification payload."""
    channel_id = str(msg.get("channel") or "default")
    if msg.get("delete"):
        msg_id = msg.get("id", 0)
        ck = str(msg.get("card_key") or "")
        return {
            "schema_version": PUSH_SCHEMA_VERSION,
            "delete": True,
            "id": msg_id,
            "card_key": ck,
            "tag": ck or f"poster-{msg_id}",
            "channel": channel_id,
            "badge": msg.get("badge"),
            "title": "",
            "subtitle": "",
            "body": "",
            "url": "/",
            "level": "passive",
        }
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

    media_urls: list[str] = []
    if not privacy:
        candidates: list[Any] = [msg.get("image")]
        if isinstance(msg.get("images"), list):
            candidates.extend(msg["images"])
        for blk in msg.get("blocks") or []:
            if isinstance(blk, dict) and blk.get("type") == "gallery":
                for it in blk.get("items") or blk.get("images") or []:
                    candidates.append(it.get("url") or it.get("src") if isinstance(it, dict) else it)
        seen_m: set[str] = set()
        for item in candidates:
            u = safe_media_url(item)
            if u.startswith("/media/") and u not in seen_m:
                seen_m.add(u)
                media_urls.append(u)
                if len(media_urls) >= 8:
                    break

    payload: dict[str, Any] = {
        "schema_version": PUSH_SCHEMA_VERSION,
        "id": msg.get("id", 0),
        "card_key": msg.get("card_key", ""),
        "title": title,
        "subtitle": subtitle,
        "body": body,
        "channel": channel_id,
        "icon": "" if privacy else (msg.get("icon") or ""),
        "image": "" if privacy else (msg.get("image") or ""),
        "tag": msg.get("card_key") or f"poster-{msg.get('id', int(time.time()))}",
        "badge": msg.get("badge"),
        "url": f"/#m={msg['id']}" if msg.get("id") else (msg.get("url") or "/"),
        "level": msg.get("level", "active"),
        "copy": "" if privacy else (msg.get("copy") or ""),
    }
    if media_urls:
        payload["media_urls"] = media_urls
    return payload


def build_apns_payload(
    msg: dict[str, Any],
    *,
    channel_name: str = "",
    allow_critical: bool = False,
) -> dict[str, Any]:
    """Format a standardized native iOS APNs payload (<=4KB after serialization) for Poster."""
    channel_id = str(msg.get("channel") or "default")
    ck = str(msg.get("card_key") or "")
    msg_id = int(msg.get("id") or 0)

    if msg.get("delete"):
        aps_retract: dict[str, Any] = {"content-available": 1}
        if msg.get("badge") is not None:
            aps_retract["badge"] = max(0, to_int(msg.get("badge"), 0))
        return {
            "aps": aps_retract,
            "poster": {
                "v": PUSH_SCHEMA_VERSION,
                "delete": True,
                "id": msg_id,
                "card_key": ck,
                "tag": ck or f"poster-{msg_id}",
                "channel": channel_id,
            },
        }

    privacy = bool(msg.get("privacy"))
    level = str(msg.get("level") or "active")
    thread = sanitize_single_line(msg.get("thread") or "", 120)
    thread_id = f"{channel_id}:{thread}" if thread else channel_id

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
        body = _format_notification_body(msg, title=title, max_len=240, max_lines=6)

    alert: dict[str, str] = {"title": title}
    if subtitle:
        alert["subtitle"] = subtitle
    if body:
        alert["body"] = body

    aps: dict[str, Any] = {
        "alert": alert,
        "thread-id": thread_id,
        "mutable-content": 1,
    }
    if msg.get("badge") is not None:
        aps["badge"] = max(0, to_int(msg.get("badge"), 0))

    meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
    custom_sound = sanitize_single_line(meta.get("sound") or "", 64)

    if level == "passive":
        aps["interruption-level"] = "passive"
        aps["relevance-score"] = 0.1
    elif level == "timeSensitive":
        aps["interruption-level"] = "time-sensitive"
        aps["relevance-score"] = 0.9
        aps["sound"] = custom_sound or "default"
    elif level == "critical":
        if allow_critical:
            aps["interruption-level"] = "critical"
            aps["relevance-score"] = 1.0
            aps["sound"] = {"critical": 1, "name": custom_sound or "default", "volume": 1.0}
        else:
            aps["interruption-level"] = "time-sensitive"
            aps["relevance-score"] = 1.0
            aps["sound"] = custom_sound or "default"
    else:
        aps["interruption-level"] = "active"
        aps["relevance-score"] = 0.5
        aps["sound"] = custom_sound or "default"

    copy_val = "" if privacy else str(msg.get("copy") or "")
    aps["category"] = "POSTER_MESSAGE_COPY" if copy_val else "POSTER_MESSAGE"

    media_urls: list[str] = []
    if not privacy:
        candidates: list[Any] = [msg.get("image")]
        if isinstance(msg.get("images"), list):
            candidates.extend(msg["images"])
        for blk in msg.get("blocks") or []:
            if isinstance(blk, dict) and blk.get("type") == "gallery":
                for it in blk.get("items") or blk.get("images") or []:
                    candidates.append(it.get("url") or it.get("src") if isinstance(it, dict) else it)
        seen_m: set[str] = set()
        for item in candidates:
            u = safe_media_url(item)
            if u.startswith("/media/") and u not in seen_m:
                seen_m.add(u)
                media_urls.append(u)
                if len(media_urls) >= 8:
                    break

    poster_ext: dict[str, Any] = {
        "v": PUSH_SCHEMA_VERSION,
        "id": msg_id,
        "card_key": ck,
        "kind": str(msg.get("kind") or "message"),
        "channel": channel_id,
        "channel_name": sanitize_single_line(channel_name or channel_id, 48),
        "thread": thread,
        "icon": "" if privacy else str(msg.get("icon") or ""),
        "image": "" if privacy else str(msg.get("image") or ""),
        "url": "" if privacy else str(msg.get("url") or ""),
        "copy": copy_val,
        "auto_copy": False if privacy else bool(msg.get("auto_copy")),
        "privacy": privacy,
        "tone": str(msg.get("tone") or "accent"),
        "level": level,
        "delete": False,
    }
    if media_urls:
        poster_ext["media_urls"] = media_urls

    return {"aps": aps, "poster": poster_ext}


# Swift Date 使用 2001-01-01 作为参考日期，APNs content-state 必须据此换算。
APPLE_DATE_REFERENCE_OFFSET = 978307200



from .surface import (  # noqa: E402
    normalize_surface_config,
    _flatten_surface_blocks,
    _fmt_compact_number,
    _resolve_surface_state,
    _default_surface_icon,
    derive_surface_projection,
    _downsample_series,
    extract_widget_mini_graphics,
    surface_state_hash,
    redact_live_activity_payload_for_relay,
    _fit_live_activity_payload,
    build_live_activity_payload,
)

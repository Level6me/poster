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

# 全部 26 种 VALID_BLOCK_TYPES 的跨形态准入分层（前 4 个互斥分层并集 == VALID_BLOCK_TYPES）。
SURFACE_BLOCK_TIERS: dict[str, tuple[str, ...]] = {
    "tier1_native": (
        "progress", "countdown", "hero_kpi", "metrics", "stat_grid", "rings", "gauge", "steps",
    ),
    "tier2_widget_native_island_degraded": (
        "status_strip", "bar_stack", "chart", "donut", "rank_bars", "node_grid",
    ),
    "tier3_summary_fallback": (
        "callout", "timeline", "bilingual", "markdown",
    ),
    "tier4_forbidden": (
        "html", "gallery", "table", "log_tail", "heatmap", "section", "row", "divider",
    ),
    # 布局容器不直接渲染，但投影提取器会递归穿透其内部子块。
    "transparent_containers": ("section", "row"),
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
    # Blocks v2 通用上限
    "max_blocks": 40,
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

BLOCK_TYPE_ALIASES: dict[str, str] = {"kv": "metrics"}
ACTION_TYPE_ALIASES: dict[str, str] = {"url": "open_url"}

# canonical_field -> 实际接受的别名（按块分组）
BLOCK_FIELD_ALIASES: dict[str, dict[str, list[str]]] = {
    "metrics": {"items": ["data"]},
    "progress": {"percent": ["value"]},
    "bilingual": {"translation": ["zh", "target"], "original": ["en", "source"]},
    "timeline": {"text": ["message", "desc"]},
    "markdown": {"text": ["markdown", "content"]},
    "gallery": {"images": ["urls"], "url": ["src"], "caption": ["alt"]},
    "html": {"html": ["content"]},
    "section": {},
    "row": {},
    "callout": {},
    "divider": {},
    "hero_kpi": {},
    "stat_grid": {},
    "rings": {},
    "gauge": {},
    "bar_stack": {},
    "chart": {},
    "donut": {},
    "heatmap": {},
    "table": {},
    "status_strip": {},
    "node_grid": {},
    "rank_bars": {},
    "steps": {},
    "log_tail": {},
    "countdown": {},
}

TOP_LEVEL_FIELD_ALIASES: dict[str, list[str]] = {
    "mode": ["update_mode"],
    "card_key": ["id", "collapse_key", "collapseKey"],
    "subchannel": ["sub_channel", "subcategory", "sub_category"],
    "channel_icon": ["channelIcon"],
    "channel_name": ["channelName"],
    "channel_color": ["channelColor"],
    "parent_channel_name": ["parentChannelName"],
    "parent_channel_icon": ["parentChannelIcon"],
    "parent_channel_color": ["parentChannelColor"],
    "thread": ["topic"],
    "tone": ["color"],
    "body": ["content", "markdown"],
    "copy": ["copy_text"],
    "schedule_at": ["scheduleAt", "delay"],
    "devices": ["device_keys"],
    "timeline_append": ["timelineAppend"],
    "html_mode": ["htmlMode"],
}

# 顶层简写键：不必写 blocks 数组即可生成对应块（gallery / markdown 只能放进 blocks）。
TOP_LEVEL_SHORTHANDS: tuple[str, ...] = (
    "metrics", "progress", "bilingual", "timeline", "html",
)
# PATCH /api/v1/cards/<key> 支持的简写覆盖层（gallery / markdown 需整体替换 blocks）。
PATCH_SHORTHAND_BLOCKS: tuple[str, ...] = (
    "metrics", "progress", "bilingual", "timeline", "html",
)
# lite=1 列表响应保留的预览块（metrics 前 3 项、progress 及最多 2 个轻量 Blocks v2 块）。
LIST_LITE_BLOCKS: tuple[str, ...] = (
    "metrics", "progress", "hero_kpi", "rings", "stat_grid", "status_strip", "gauge", "bar_stack",
)

ACTIONS_SPEC: dict[str, dict[str, Any]] = {
    "open_url": {
        "required": ["type", "label", "url"],
        "optional": ["tone"],
        "field_aliases": {"url": ["value"]},
        "url_policy": "http(s) only; private addresses allowed for in-app navigation",
        "tone_default": "neutral",
    },
    "copy": {
        "required": ["type", "label", "value"],
        "optional": ["tone"],
        "field_aliases": {"value": ["text"]},
        "max_length": LIMITS["action_copy"],
        "tone_default": "neutral",
    },
    "webhook": {
        "required": ["type", "label", "url"],
        "optional": ["method", "tone"],
        "field_aliases": {"url": ["value"]},
        "methods": ["GET", "POST"],
        "default_method": "POST",
        "url_policy": "public http(s) only; strict SSRF + DNS pinning validation",
        "tone_default": "neutral",
    },
}

# 每种块实际消费的 LIMITS 键，避免规范里只有一张扁平上限表却无法对应到块。
BLOCK_LIMITS_SPEC: dict[str, dict[str, int]] = {
    "metrics": {
        "max_items": LIMITS["max_metrics"], "key": LIMITS["metric_key"],
        "label": LIMITS["metric_label"], "value": LIMITS["metric_value"],
        "unit": LIMITS["metric_unit"], "delta": LIMITS["metric_delta"],
    },
    "progress": {"percent_min": 0, "percent_max": 100, "label": LIMITS["progress_label"], "status": LIMITS["progress_status"]},
    "bilingual": {"translation": LIMITS["bilingual_text"], "original": LIMITS["bilingual_text"], "lang": 16},
    "timeline": {"max_items": LIMITS["max_timeline"], "time": LIMITS["timeline_time"], "title": LIMITS["timeline_title"], "text": LIMITS["timeline_text"]},
    "markdown": {"text": LIMITS["body"]},
    "gallery": {"max_images": LIMITS["max_images"], "caption": LIMITS["image_caption"]},
    "html": {"html": LIMITS["html"]},
    "section": {"title": 64, "subtitle": 120, "icon": 32, "badge": 32},
    "row": {"items": 2},
    "callout": {"title": 80, "text": 500, "icon": 32},
    "divider": {"label": 32},
    "hero_kpi": {"label": 48, "value": 32, "unit": 16, "delta": 24, "badge": 24, "caption": 100, "sparkline_points": 60},
    "stat_grid": {"max_items": LIMITS["max_stat_grid"]},
    "rings": {"max_rings": LIMITS["max_rings"], "max_stats": 8},
    "gauge": {"label": 48, "max_zones": 5},
    "bar_stack": {"max_segments": LIMITS["max_segments"]},
    "chart": {"max_series": LIMITS["max_chart_series"], "max_points": LIMITS["max_chart_points"]},
    "donut": {"max_items": LIMITS["max_segments"]},
    "heatmap": {"max_cells": LIMITS["max_heatmap_cells"]},
    "table": {"max_cols": LIMITS["max_table_cols"], "max_rows": LIMITS["max_table_rows"]},
    "status_strip": {"max_points": LIMITS["max_status_points"]},
    "node_grid": {"max_items": LIMITS["max_nodes"]},
    "rank_bars": {"max_items": LIMITS["max_rank_bars"]},
    "steps": {"max_items": LIMITS["max_steps"]},
    "log_tail": {"max_lines": LIMITS["max_log_lines"]},
    "countdown": {"label": 64, "finished_text": 48},
}

ACTION_LIMITS_SPEC: dict[str, int] = {
    "max_actions": LIMITS["max_actions"],
    "label": LIMITS["action_label"],
    "copy_value": LIMITS["action_copy"],
}

# 每种块在 Web CSS 与 iOS SwiftUI 的落地位置，供跨端同步守卫校验。
BLOCK_RENDERER_MAP: dict[str, dict[str, str]] = {
    "metrics": {"web_css_class": "metrics-grid", "ios_view": "MetricsBlockView"},
    "progress": {"web_css_class": "progress-block", "ios_view": "ProgressBlockView"},
    "bilingual": {"web_css_class": "bilingual-block", "ios_view": "BilingualBlockView"},
    "timeline": {"web_css_class": "timeline-block", "ios_view": "TimelineBlockView"},
    "markdown": {"web_css_class": "md-body", "ios_view": "MarkdownBlockView"},
    "gallery": {"web_css_class": "gallery-block", "ios_view": "GalleryBlockView"},
    "html": {"web_css_class": "rich-html-scope", "ios_view": "SafeHTMLBlockView"},
    "section": {"web_css_class": "v2-section", "ios_view": "SectionBlockView"},
    "row": {"web_css_class": "v2-row", "ios_view": "RowBlockView"},
    "callout": {"web_css_class": "v2-callout", "ios_view": "CalloutBlockView"},
    "divider": {"web_css_class": "v2-divider", "ios_view": "DividerBlockView"},
    "hero_kpi": {"web_css_class": "v2-hero-kpi", "ios_view": "HeroKPIBlockView"},
    "stat_grid": {"web_css_class": "v2-stat-grid", "ios_view": "StatGridBlockView"},
    "rings": {"web_css_class": "v2-rings", "ios_view": "RingsBlockView"},
    "gauge": {"web_css_class": "v2-gauge", "ios_view": "GaugeBlockView"},
    "bar_stack": {"web_css_class": "v2-bar-stack", "ios_view": "BarStackBlockView"},
    "chart": {"web_css_class": "v2-chart", "ios_view": "ChartBlockView"},
    "donut": {"web_css_class": "v2-donut", "ios_view": "DonutBlockView"},
    "heatmap": {"web_css_class": "v2-heatmap", "ios_view": "HeatmapBlockView"},
    "table": {"web_css_class": "v2-table", "ios_view": "TableBlockView"},
    "status_strip": {"web_css_class": "v2-status-strip", "ios_view": "StatusStripBlockView"},
    "node_grid": {"web_css_class": "v2-node-grid", "ios_view": "NodeGridBlockView"},
    "rank_bars": {"web_css_class": "v2-rank-bars", "ios_view": "RankBarsBlockView"},
    "steps": {"web_css_class": "v2-steps", "ios_view": "StepsBlockView"},
    "log_tail": {"web_css_class": "v2-log-tail", "ios_view": "LogTailBlockView"},
    "countdown": {"web_css_class": "v2-countdown", "ios_view": "CountdownBlockView"},
}

HTML_WHITELIST_SPEC: dict[str, Any] = {
    "inline_allowed_tags": sorted(_HTML_INLINE_ALLOWED_TAGS),
    "void_tags": sorted(_HTML_VOID_TAGS),
    "drop_content_tags": sorted(_HTML_DROP_CONTENT_TAGS),
    "sandbox_forbidden_tags": sorted(_HTML_SANDBOX_FORBIDDEN_TAGS),
    "safe_css_properties": sorted(_SAFE_CSS_PROPS),
    "safe_display_values": sorted(_SAFE_DISPLAY_VALUES),
    "dangerous_css_patterns": list(_DANGEROUS_CSS_PATTERNS),
    "sandbox_banned_css_properties": list(_SANDBOX_CSS_BANNED_PROPS),
    "link_policy": {
        "rel": "noopener noreferrer",
        "inline": "http(s) or local /media/<hash>.<ext>",
        "sandbox": "public https only; private/loopback hosts rejected",
    },
    "sandbox_iframe": {
        "sandbox": "",
        "allow_scripts": False,
        "allow_same_origin": False,
        "allow_popups": False,
        "scrolling": "fixed height with internal scroll",
    },
}

ENDPOINT_CAPABILITIES: dict[str, Any] = {
    "POST /api/v1/push": {
        "blocks": list(VALID_BLOCK_TYPES),
        "top_level_shorthands": list(TOP_LEVEL_SHORTHANDS),
        "format_html_shorthand": "format=html + body 会转成 html 块并清空 body",
        "notes": "gallery / markdown 只能通过 blocks 数组传入",
    },
    "PUT /api/v1/cards/<key>": {
        "mode": "upsert",
        "blocks": list(VALID_BLOCK_TYPES),
        "top_level_shorthands": list(TOP_LEVEL_SHORTHANDS),
    },
    "PATCH /api/v1/cards/<key>": {
        "mode": "patch",
        "blocks_full_replace": True,
        "patch_blocks_by_id": True,
        "shorthand_overlays": list(PATCH_SHORTHAND_BLOCKS),
        "incremental": [
            "metrics (deep merge by key)",
            "timeline_append (prepend, capped at 30)",
            "patch_blocks (by block.id: chart.append, log_tail.append_lines, status_strip.append_point, replace, remove; supports row children)",
        ],
        "limitations": [
            "gallery 与 markdown 没有顶层简写覆盖层，必须整体替换 blocks 数组或通过 patch_blocks 按 id 替换",
            "progress / bilingual / timeline / html 的顶层简写是替换或删除整块",
        ],
    },
    "GET /api/app/messages?lite=1": {
        "kept_blocks": list(LIST_LITE_BLOCKS),
        "metrics_preview_items": 3,
        "v2_preview_max_blocks": 2,
        "truncated_flag": True,
        "limitations": ["其余块及 display=detail 的块不下发，响应中标记 truncated=true；完整内容请用详情接口"],
    },
}

PUSH_SCHEMA_V1: dict[str, Any] = {
    "schema_version": PUSH_SCHEMA_VERSION,
    "spec": "poster.push.v1",
    "modes": list(MODE_ORDER),
    "kinds": list(KIND_ORDER),
    "card_modes": ["persistent", "process"],
    "card_states": ["live", "paused", "completed", "failed"],
    "card_lifecycle": {
        "fields": [
            "card_mode",
            "card_state",
            "state_label",
            "stale_after",
            "ends_at",
            "ends_in",
            "hide_after",
            "auto_unpin_after",
            "complete_ttl",
        ],
        "process_defaults": {
            "hide_after": 0,
            "ends_at_behavior": "到达 ends_at（或 ends_in 推算的结束时刻）后自动流转为已结束并按 hide_after 自动隐藏（未设置时默认 0 秒立即隐藏）",
            "restore_behavior": "推送端主动更新 card_state=live 或将 ends_at/ends_in 延后至未来时间即可自动恢复显示",
        },
        "min_refresh_interval_seconds": 1,
        "refresh_rate_policy": "实时卡刷新频率由推送端自行控制，协议最低刷新间隔为 1 秒（每张卡每秒至多 1 次常规刷新）；低于 1 秒的高频刷新将按 1 秒周期合批，新增卡片与关键状态切换立即生效",
    },
    "levels": list(LEVEL_ORDER),
    "level_aliases": dict(sorted(_LEVEL_ALIASES.items())),
    "level_to_urgency": dict(sorted(LEVEL_TO_URGENCY.items())),
    "tones": list(TONE_ORDER),
    "html_modes": list(HTML_MODE_ORDER),
    "gallery_layouts": list(GALLERY_LAYOUT_ORDER),
    "block_types": list(VALID_BLOCK_TYPES),
    "block_type_aliases": dict(BLOCK_TYPE_ALIASES),
    "block_field_aliases": {k: {f: list(v) for f, v in fields.items()} for k, fields in BLOCK_FIELD_ALIASES.items()},
    "action_types": list(VALID_ACTION_TYPES),
    "action_type_aliases": dict(ACTION_TYPE_ALIASES),
    "actions_spec": {k: dict(v) for k, v in ACTIONS_SPEC.items()},
    "action_limits": dict(ACTION_LIMITS_SPEC),
    "limits": dict(LIMITS),
    "block_limits": {k: dict(v) for k, v in BLOCK_LIMITS_SPEC.items()},
    "html_whitelist": dict(HTML_WHITELIST_SPEC),
    "top_level_field_aliases": {k: list(v) for k, v in TOP_LEVEL_FIELD_ALIASES.items()},
    "top_level_shorthands": list(TOP_LEVEL_SHORTHANDS),
    "format_html_shorthand": {
        "condition": "format=html and body is non-empty",
        "effect": "body 被转成 html 块并清空；mode 取 html_mode / htmlMode，默认 inline",
    },
    "unknown_block_policy": "drop (后端 normalize_blocks 与两端渲染均静默丢弃)",
    "normalization": {
        "entrypoint": "poster.schema.normalize_push_payload",
        "stages": [
            "resolve_body_field / 顶层字段别名",
            "normalize_blocks（未知 type 丢弃、空块丢弃）",
            "顶层简写键合并进 blocks",
            "image / images / gallery 图片合并去重",
            "normalize_actions（非法动作丢弃）",
            "derive_summary / normalize_meta",
        ],
    },
    "blocks_spec": {
        "metrics": {
            "required": ["type"],
            "requires_any_of": ["items", "data"],
            "item_fields": ["key", "label", "value", "unit", "delta", "tone"],
            "field_aliases": BLOCK_FIELD_ALIASES["metrics"],
            "type_aliases": ["kv"],
            "accepts": ["list[object]", "dict[str, scalar|object]"],
            "renderers": BLOCK_RENDERER_MAP["metrics"],
            "limits": BLOCK_LIMITS_SPEC["metrics"],
            "extras": ["history 顶层字段生成趋势火花线", "PATCH 按 key 深度合并"],
            "widget_supported": False,
        },
        "progress": {
            "required": ["type"],
            "optional": ["percent", "label", "status", "tone"],
            "field_aliases": BLOCK_FIELD_ALIASES["progress"],
            "accepts": ["object", "number"],
            "renderers": BLOCK_RENDERER_MAP["progress"],
            "limits": BLOCK_LIMITS_SPEC["progress"],
            "extras": ["7 种块中唯一进入 Widget / 灵动岛 / Live Activity"],
            "widget_supported": True,
        },
        "bilingual": {
            "required": ["type"],
            "requires_any_of_content": ["translation", "original"],
            "fields": ["translation", "original", "lang"],
            "field_aliases": BLOCK_FIELD_ALIASES["bilingual"],
            "renderers": BLOCK_RENDERER_MAP["bilingual"],
            "limits": BLOCK_LIMITS_SPEC["bilingual"],
            "note": "译文与原文都为空时整块丢弃",
            "widget_supported": False,
        },
        "timeline": {
            "required": ["type", "items"],
            "item_fields": ["time", "title", "text", "tone"],
            "field_aliases": BLOCK_FIELD_ALIASES["timeline"],
            "accepts": ["list[object]", "list[str]", "数字时间戳"],
            "renderers": BLOCK_RENDERER_MAP["timeline"],
            "limits": BLOCK_LIMITS_SPEC["timeline"],
            "extras": ["timeline_append 增量前插", "PATCH 整块替换"],
            "widget_supported": False,
        },
        "markdown": {
            "required": ["type", "text"],
            "field_aliases": BLOCK_FIELD_ALIASES["markdown"],
            "renderers": BLOCK_RENDERER_MAP["markdown"],
            "limits": BLOCK_LIMITS_SPEC["markdown"],
            "supports": ["标题", "GFM 表格", "任务清单", "代码块", "分割线", "图片"],
            "widget_supported": False,
        },
        "gallery": {
            "required": ["type"],
            "requires_any_of": ["images", "items", "urls"],
            "optional": ["layout"],
            "layouts": list(GALLERY_LAYOUT_ORDER),
            "item_fields": ["url", "caption"],
            "field_aliases": BLOCK_FIELD_ALIASES["gallery"],
            "renderers": BLOCK_RENDERER_MAP["gallery"],
            "limits": BLOCK_LIMITS_SPEC["gallery"],
            "url_policy": "http(s) or local /media/<hash>.<ext>; invalid URLs dropped and de-duplicated",
            "widget_supported": False,
        },
        "html": {
            "required": ["type", "html"],
            "optional": ["mode"],
            "modes": list(HTML_MODE_ORDER),
            "field_aliases": BLOCK_FIELD_ALIASES["html"],
            "renderers": BLOCK_RENDERER_MAP["html"],
            "limits": BLOCK_LIMITS_SPEC["html"],
            "whitelist_ref": "html_whitelist",
            "client_difference": "Web 区分 inline / sandbox；iOS 统一 WKWebView 且禁用 JavaScript",
            "widget_supported": False,
        },
        "section": {
            "required": ["type", "title"],
            "optional": ["id", "display", "surface", "subtitle", "icon", "tone", "badge", "collapsible", "collapsed"],
            "field_aliases": BLOCK_FIELD_ALIASES["section"],
            "renderers": BLOCK_RENDERER_MAP["section"],
            "limits": BLOCK_LIMITS_SPEC["section"],
            "widget_supported": False,
        },
        "row": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "ratios"],
            "field_aliases": BLOCK_FIELD_ALIASES["row"],
            "renderers": BLOCK_RENDERER_MAP["row"],
            "limits": BLOCK_LIMITS_SPEC["row"],
            "widget_supported": False,
        },
        "callout": {
            "required": ["type", "text"],
            "optional": ["id", "display", "surface", "title", "tone", "icon"],
            "field_aliases": BLOCK_FIELD_ALIASES["callout"],
            "renderers": BLOCK_RENDERER_MAP["callout"],
            "limits": BLOCK_LIMITS_SPEC["callout"],
            "widget_supported": False,
        },
        "divider": {
            "required": ["type"],
            "optional": ["id", "display", "surface", "label"],
            "field_aliases": BLOCK_FIELD_ALIASES["divider"],
            "renderers": BLOCK_RENDERER_MAP["divider"],
            "limits": BLOCK_LIMITS_SPEC["divider"],
            "widget_supported": False,
        },
        "hero_kpi": {
            "required": ["type", "label", "value"],
            "optional": ["id", "display", "surface", "unit", "delta", "delta_tone", "badge", "tone", "caption", "sparkline"],
            "field_aliases": BLOCK_FIELD_ALIASES["hero_kpi"],
            "renderers": BLOCK_RENDERER_MAP["hero_kpi"],
            "limits": BLOCK_LIMITS_SPEC["hero_kpi"],
            "widget_supported": False,
        },
        "stat_grid": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "columns", "compact"],
            "field_aliases": BLOCK_FIELD_ALIASES["stat_grid"],
            "renderers": BLOCK_RENDERER_MAP["stat_grid"],
            "limits": BLOCK_LIMITS_SPEC["stat_grid"],
            "widget_supported": False,
        },
        "rings": {
            "required": ["type", "rings"],
            "optional": ["id", "display", "surface", "style", "stats", "stats_columns", "header", "ring_caption"],
            "styles": list(VALID_RING_STYLES),
            "field_aliases": BLOCK_FIELD_ALIASES["rings"],
            "renderers": BLOCK_RENDERER_MAP["rings"],
            "limits": BLOCK_LIMITS_SPEC["rings"],
            "widget_supported": False,
        },
        "gauge": {
            "required": ["type", "value"],
            "optional": ["id", "display", "surface", "label", "min", "max", "unit", "tone", "zones"],
            "field_aliases": BLOCK_FIELD_ALIASES["gauge"],
            "renderers": BLOCK_RENDERER_MAP["gauge"],
            "limits": BLOCK_LIMITS_SPEC["gauge"],
            "widget_supported": False,
        },
        "bar_stack": {
            "required": ["type", "segments"],
            "optional": ["id", "display", "surface", "title", "total_label", "show_legend"],
            "field_aliases": BLOCK_FIELD_ALIASES["bar_stack"],
            "renderers": BLOCK_RENDERER_MAP["bar_stack"],
            "limits": BLOCK_LIMITS_SPEC["bar_stack"],
            "widget_supported": False,
        },
        "chart": {
            "required": ["type", "series"],
            "optional": ["id", "display", "surface", "title", "kind", "height", "unit", "y_min", "y_max", "x_labels", "smooth", "show_grid", "show_legend", "footer_stats"],
            "kinds": list(VALID_CHART_KINDS),
            "field_aliases": BLOCK_FIELD_ALIASES["chart"],
            "renderers": BLOCK_RENDERER_MAP["chart"],
            "limits": BLOCK_LIMITS_SPEC["chart"],
            "widget_supported": False,
        },
        "donut": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "title", "center_value", "center_label", "show_legend"],
            "field_aliases": BLOCK_FIELD_ALIASES["donut"],
            "renderers": BLOCK_RENDERER_MAP["donut"],
            "limits": BLOCK_LIMITS_SPEC["donut"],
            "widget_supported": False,
        },
        "heatmap": {
            "required": ["type", "cells"],
            "optional": ["id", "display", "surface", "title", "columns", "tone", "legend"],
            "field_aliases": BLOCK_FIELD_ALIASES["heatmap"],
            "renderers": BLOCK_RENDERER_MAP["heatmap"],
            "limits": BLOCK_LIMITS_SPEC["heatmap"],
            "widget_supported": False,
        },
        "table": {
            "required": ["type", "columns", "rows"],
            "optional": ["id", "display", "surface", "dense"],
            "aligns": list(VALID_TABLE_ALIGNS),
            "field_aliases": BLOCK_FIELD_ALIASES["table"],
            "renderers": BLOCK_RENDERER_MAP["table"],
            "limits": BLOCK_LIMITS_SPEC["table"],
            "widget_supported": False,
        },
        "status_strip": {
            "required": ["type", "points"],
            "optional": ["id", "display", "surface", "title", "uptime", "latency", "tone", "start_label", "end_label"],
            "point_states": list(VALID_STATUS_POINTS),
            "field_aliases": BLOCK_FIELD_ALIASES["status_strip"],
            "renderers": BLOCK_RENDERER_MAP["status_strip"],
            "limits": BLOCK_LIMITS_SPEC["status_strip"],
            "widget_supported": False,
        },
        "node_grid": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "columns"],
            "node_statuses": list(VALID_NODE_STATUSES),
            "field_aliases": BLOCK_FIELD_ALIASES["node_grid"],
            "renderers": BLOCK_RENDERER_MAP["node_grid"],
            "limits": BLOCK_LIMITS_SPEC["node_grid"],
            "widget_supported": False,
        },
        "rank_bars": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "title", "unit", "max"],
            "field_aliases": BLOCK_FIELD_ALIASES["rank_bars"],
            "renderers": BLOCK_RENDERER_MAP["rank_bars"],
            "limits": BLOCK_LIMITS_SPEC["rank_bars"],
            "widget_supported": False,
        },
        "steps": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface"],
            "step_statuses": list(VALID_STEP_STATUSES),
            "field_aliases": BLOCK_FIELD_ALIASES["steps"],
            "renderers": BLOCK_RENDERER_MAP["steps"],
            "limits": BLOCK_LIMITS_SPEC["steps"],
            "widget_supported": False,
        },
        "log_tail": {
            "required": ["type", "lines"],
            "optional": ["id", "display", "surface", "title", "max_lines"],
            "log_levels": list(VALID_LOG_LEVELS),
            "field_aliases": BLOCK_FIELD_ALIASES["log_tail"],
            "renderers": BLOCK_RENDERER_MAP["log_tail"],
            "limits": BLOCK_LIMITS_SPEC["log_tail"],
            "widget_supported": False,
        },
        "countdown": {
            "required": ["type", "target_ts"],
            "optional": ["id", "display", "surface", "label", "mode", "tone", "finished_text"],
            "modes": list(VALID_COUNTDOWN_MODES),
            "field_aliases": BLOCK_FIELD_ALIASES["countdown"],
            "renderers": BLOCK_RENDERER_MAP["countdown"],
            "limits": BLOCK_LIMITS_SPEC["countdown"],
            "widget_supported": False,
        },
    },
    "endpoint_capabilities": ENDPOINT_CAPABILITIES,
    "clients": {
        "web_pwa_detail": {
            "blocks": list(VALID_BLOCK_TYPES),
            "actions": list(VALID_ACTION_TYPES),
            "html_modes": list(HTML_MODE_ORDER),
            "notes": ["灯箱", "Markdown 渲染", "sandbox 空 sandbox iframe + CSP"],
        },
        "ios_app_detail": {
            "blocks": list(VALID_BLOCK_TYPES),
            "actions": list(VALID_ACTION_TYPES),
            "html_modes": list(HTML_MODE_ORDER),
            "notes": ["统一 WKWebView 且禁 JS", "MarkdownUI 缺失时降级 AttributedString", "外链仅 https"],
        },
        "web_push": {"blocks": [], "fields": ["title", "body", "icon", "badge", "tag", "image(单张)", "copy", "url"], "max_bytes": 4096},
        "apns_notification_service": {"blocks": [], "fields": ["title", "body", "icon", "image", "media_urls(<=8)", "copy category", "thread-id", "badge"], "max_bytes": 4096},
        "widget_live_activity": {
            "blocks": list(SURFACE_BLOCK_TIERS["tier1_native"]),
            "fields": ["percent", "status", "summary", "primary", "metrics", "timer", "compact"],
            "surface_version": SURFACE_SCHEMA_VERSION,
            "templates": list(SURFACE_TEMPLATES),
            "states": list(SURFACE_STATES),
            "live_activity_modes": list(SURFACE_LIVE_ACTIVITY_MODES),
            "block_tiers": {k: list(v) for k, v in SURFACE_BLOCK_TIERS.items()},
            "limits": dict(SURFACE_LIMITS),
            "explicit_binding": "surface.block_id（显式指定卡片内某块 id 优先投影，杜绝多块卡片自动筛选误判）",
            "filter": "kind == live_card && !privacy && surface.enabled != false 的前 12 张活跃/置顶实时卡",
            "driver": {
                "live_activity_background": "server_apns_push",
                "live_activity_foreground": "server_projection_with_app_fallback",
                "widgets": "server_projection_with_app_adaptive_snapshot",
            },
        },
    },
    "media_upload": {
        "endpoint": "/api/v1/media",
        "max_bytes": LIMITS["max_media_bytes"],
        "formats": ["png", "jpeg", "webp", "gif"],
        "url_pattern": "/media/<sha256>.<ext>",
    },
    "versioning": {
        "current": PUSH_SCHEMA_VERSION,
        "endpoint": "GET /api/v1/schema",
        "artifact": "docs/push-schema-v1.json",
        "regenerate": "python tools/export_push_schema.py",
        "policy": "v1 内只做向后兼容的追加；字段语义变更 / 删除块类型必须升版本并更换 spec 名",
    },
}


def allow_private_outbound() -> bool:
    return os.getenv("POSTER_ALLOW_PRIVATE_WEBHOOKS", "").strip().lower() in {"1", "true", "yes"}


def is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return not ip_obj.is_global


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


def safe_media_url(url: Any, *, allow_private: bool = True) -> str:
    """Allow safe http(s) URLs or local uploaded /media/<hash>.<ext> paths.

    Sandbox HTML passes allow_private=False: local /media paths stay allowed
    (they are same-origin relative), but remote URLs must be public-only.
    """
    if isinstance(url, dict):
        url = url.get("url") or url.get("src") or ""
    raw = _CTRL_SINGLE_RE.sub("", to_scalar_str(url, "")).strip()
    if not raw or len(raw) > 4096:
        return ""
    if _LOCAL_MEDIA_PATH_RE.fullmatch(raw):
        return raw
    return safe_http_url(raw, allow_private=allow_private)


def safe_sandbox_link(url: Any) -> str:
    """M1/L4: sandbox <a href> must be public-only and prefer https.

    allow_private=False rejects private/loopback literals and known internal
    hostnames; an http:// link is upgraded to https:// so a sandbox card never
    emits a cleartext navigation.
    """
    u = safe_http_url(url, allow_private=False)
    if not u:
        return ""
    if u.lower().startswith("http://"):
        u = "https://" + u[7:]
    return u


_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_EXTRA_DANGEROUS_CSS_RE = re.compile(
    r"(?:url|image-set|cross-fade|element|expression)\s*\(|\\|/\*",
    re.IGNORECASE,
)


def _sanitize_inline_style(style_raw: str) -> str:
    if not style_raw:
        return ""
    safe_decls: list[str] = []
    for part in style_raw.split(";"):
        if ":" not in part:
            continue
        prop, val = part.split(":", 1)
        p = prop.strip().lower()
        # 剥离合法 CSS 注释后再校验，并直接拒绝含反斜杠转义（如 \75rl(...)）或未闭合注释的值。
        if "\\" in val:
            continue
        stripped_val = _CSS_COMMENT_RE.sub("", val)
        if "/*" in stripped_val or "*/" in stripped_val:
            continue
        v = _WS_COLLAPSE_RE.sub(" ", stripped_val).strip()
        if not p or not v or p not in _SAFE_CSS_PROPS:
            continue
        if len(v) > 200 or _DANGEROUS_CSS_RE.search(v) or _EXTRA_DANGEROUS_CSS_RE.search(v):
            continue
        if p == "display" and v.lower() not in _SAFE_DISPLAY_VALUES:
            continue
        safe_decls.append(f"{p}:{v}")
        if len(safe_decls) >= 32:
            break
    return ";".join(safe_decls)


def _sanitize_sandbox_css(css_raw: str) -> str:
    """Whitelist sandbox CSS: only simple selectors and known-safe declarations survive.

    A blacklist cannot reliably block ``url/*x*/(...)``, ``u\\72l(...)`` or future
    CSS functions. We strip comments first, then rebuild each declaration block
    from a property whitelist and reject any value containing escapes, function
    syntax, ``@`` or dangerous tokens.
    """
    if not css_raw:
        return ""
    cleaned = re.sub(r"/\*.*?\*/", "", css_raw, flags=re.DOTALL)
    cleaned = re.sub(r"@import[^;]*;?", "", cleaned, flags=re.IGNORECASE)
    if _DANGEROUS_CSS_RE.search(cleaned):
        # Drop at-rules and any block whose raw text contains a dangerous token;
        # declarations are rebuilt below, so nothing user-supplied is copied verbatim.
        cleaned = re.sub(r"@[a-z-]+[^;{]*[;{]", "", cleaned, flags=re.IGNORECASE)
    safe_blocks: list[str] = []
    for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", cleaned):
        selector = match.group(1).strip()
        if not selector or "@" in selector or not re.fullmatch(r"[A-Za-z0-9_#.\-:>+~*,\s\[\]=\"']+", selector):
            continue
        decls: list[str] = []
        for part in match.group(2).split(";"):
            if ":" not in part:
                continue
            prop, val = part.split(":", 1)
            p = prop.strip().lower()
            v = _WS_COLLAPSE_RE.sub(" ", val).strip()
            if not p or not v or p not in _SAFE_CSS_PROPS:
                continue
            if len(v) > 200 or "\\" in v or "@" in v or "<" in v or ">" in v:
                continue
            if "(" in v or ")" in v:
                stripped_parens = _SAFE_CSS_COLOR_FUNC_RE.sub("", v)
                if "(" in stripped_parens or ")" in stripped_parens:
                    continue
            if _DANGEROUS_CSS_RE.search(v):
                continue
            if _SANDBOX_CSS_BANNED_PROP_RE.search(f"{p}:{v};"):
                continue
            if p == "display" and v.lower() not in _SAFE_DISPLAY_VALUES:
                continue
            decls.append(f"{p}:{v}")
            if len(decls) >= 32:
                break
        if decls:
            safe_blocks.append(f"{selector}{{{';'.join(decls)};}}")
        if len("".join(safe_blocks)) >= 50_000:
            break
    return "".join(safe_blocks)[:50_000]


class _SafeHTMLSanitizer(HTMLParser):
    def __init__(self, *, mode: str = "inline") -> None:
        super().__init__(convert_charrefs=True)
        self.mode = mode if mode in VALID_HTML_MODES else "inline"
        self.out: list[str] = []
        self._skip_depth = 0
        self._head_depth = 0
        self._in_style = False
        self._style_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth += 1
            return
        if self.mode == "sandbox" and t == "head":
            self._head_depth += 1
            return
        if self.mode == "sandbox" and t == "style":
            self._in_style = True
            self._style_buf = []
            return
        if t in _HTML_DROP_CONTENT_TAGS or (self.mode == "inline" and t == "style"):
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = 1
            return
        if self._head_depth > 0:
            return
        if self.mode == "inline":
            if t not in _HTML_INLINE_ALLOWED_TAGS:
                return
        else:
            if t in _HTML_SANDBOX_FORBIDDEN_TAGS or not re.fullmatch(r"[a-z][a-z0-9-]{0,24}", t):
                return

        clean_attrs: list[str] = []
        has_target = False
        has_rel = False
        for k_raw, v_raw in attrs:
            if not k_raw:
                continue
            k = k_raw.lower().strip()
            if k.startswith("on") or k in {"srcdoc", "formaction", "xmlns"}:
                continue
            v = "" if v_raw is None else _CTRL_SINGLE_RE.sub("", v_raw).strip()
            if k == "style":
                st = _sanitize_inline_style(v)
                if st:
                    clean_attrs.append(f'style="{_html_mod.escape(st, quote=True)}"')
            elif k == "href" and t == "a":
                if v.lower().startswith("mailto:"):
                    clean_attrs.append(f'href="{_html_mod.escape(v[:320], quote=True)}"')
                else:
                    # M1/L4：sandbox 链接禁私网且优先 https；inline 保持原行为。
                    u = safe_sandbox_link(v) if self.mode == "sandbox" else safe_http_url(v, allow_private=True)
                    if u:
                        clean_attrs.append(f'href="{_html_mod.escape(u, quote=True)}"')
            elif k == "src" and t == "img":
                # 统一禁止内网/私网地址图片，仅允许本地 /media 与公网图片，防止客户端内网探测。
                u = safe_media_url(v, allow_private=False)
                if u:
                    clean_attrs.append(f'src="{_html_mod.escape(u, quote=True)}"')
            elif k in {"alt", "title", "dir", "lang", "align"}:
                if v:
                    clean_attrs.append(f'{k}="{_html_mod.escape(v[:300], quote=True)}"')
            elif k in {"width", "height", "colspan", "rowspan"} and t in {"img", "td", "th", "table", "col"}:
                if re.fullmatch(r"\d{1,4}%?", v):
                    clean_attrs.append(f'{k}="{v}"')
            elif k in {"cellpadding", "cellspacing", "border"} and t == "table":
                if re.fullmatch(r"\d{1,3}", v):
                    clean_attrs.append(f'{k}="{v}"')
            elif k == "valign" and t in {"tr", "td", "th", "tbody", "thead", "tfoot"}:
                if v.lower() in {"top", "middle", "bottom", "baseline"}:
                    clean_attrs.append(f'valign="{v.lower()}"')
            elif k == "bgcolor" and t in {"table", "tr", "td", "th", "tbody", "thead", "tfoot", "div", "section"}:
                if _SAFE_HTML_BGCOLOR_RE.fullmatch(v):
                    clean_attrs.append(f'bgcolor="{v}"')
            elif k == "open" and t == "details":
                clean_attrs.append("open")
            elif self.mode == "sandbox" and k in {"class", "id"}:
                if re.fullmatch(r"[a-zA-Z0-9_\-\s]{1,120}", v):
                    clean_attrs.append(f'{k}="{_html_mod.escape(v, quote=True)}"')
            elif k == "target" and t == "a":
                has_target = True
            elif k == "rel" and t == "a":
                has_rel = True

        if t == "a":
            if not has_target:
                clean_attrs.append('target="_blank"')
            if not has_rel:
                clean_attrs.append('rel="noopener noreferrer"')
        elif t == "img":
            clean_attrs.append('loading="lazy"')

        attr_str = (" " + " ".join(clean_attrs)) if clean_attrs else ""
        self.out.append(f"<{t}{attr_str}>")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._in_style:
            if t == "style":
                css = _sanitize_sandbox_css("".join(self._style_buf))
                if css.strip():
                    self.out.append(f"<style>{css}</style>")
                self._in_style = False
                self._style_buf = []
            return
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = max(0, self._skip_depth - 1)
            return
        if t == "head" and self._head_depth > 0:
            self._head_depth = max(0, self._head_depth - 1)
            return
        if self._head_depth > 0:
            return
        if t in _HTML_VOID_TAGS:
            return
        if self.mode == "inline":
            if t not in _HTML_INLINE_ALLOWED_TAGS:
                return
        else:
            if t in _HTML_SANDBOX_FORBIDDEN_TAGS or not re.fullmatch(r"[a-z][a-z0-9-]{0,24}", t):
                return
        self.out.append(f"</{t}>")

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self._style_buf.append(data)
            return
        if self._skip_depth > 0 or self._head_depth > 0:
            return
        self.out.append(_html_mod.escape(data, quote=False))


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in {"script", "style", "noscript"}:
            self._skip += 1
        elif t in {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "figcaption"}:
            self.chunks.append(" ")
        elif t == "img":
            for k, v in attrs:
                if k.lower() == "alt" and v and v.strip():
                    self.chunks.append(f" {v.strip()} ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip == 0 and data:
            self.chunks.append(data)


def sanitize_html(raw_html: Any, *, mode: str = "inline", max_len: int = LIMITS["html"]) -> str:
    src = sanitize_multiline(raw_html, max_len, strip_edges=True)
    if not src:
        return ""
    parser = _SafeHTMLSanitizer(mode=mode)
    parser.feed(src)
    parser.close()
    return "".join(parser.out).strip()[:max_len]


_HTML_DISPLAY_NONE_RE = re.compile(r"(?:^|;)\s*display\s*:\s*none\b", re.IGNORECASE)
_HTML_BLOCK_BREAK_TAGS: set[str] = {
    "p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6",
    "section", "article", "figcaption", "blockquote", "hr", "dt", "dd",
}


class _HTMLMultilineTextExtractor(HTMLParser):
    """Extract readable multi-line plain text from HTML for lockscreen notifications."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth += 1
            return
        if t in {"script", "style", "noscript", "head", "title"}:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = 1
            return
        for k, v in attrs:
            if k and k.lower() == "style" and v and _HTML_DISPLAY_NONE_RE.search(v):
                if t not in _HTML_VOID_TAGS:
                    self._skip_depth = 1
                return
            if k and k.lower() == "hidden":
                if t not in _HTML_VOID_TAGS:
                    self._skip_depth = 1
                return
        if t in _HTML_BLOCK_BREAK_TAGS:
            self.chunks.append("\n")
            if t == "li":
                self.chunks.append("• ")
        elif t in {"td", "th"}:
            self.chunks.append(" ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _HTML_VOID_TAGS:
                self._skip_depth = max(0, self._skip_depth - 1)
            return
        if t in _HTML_BLOCK_BREAK_TAGS and t != "br":
            self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self.chunks.append(data)


def strip_html_multiline(raw_html: str) -> str:
    if not raw_html:
        return ""
    ext = _HTMLMultilineTextExtractor()
    ext.feed(raw_html)
    ext.close()
    raw_lines = "".join(ext.chunks).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines = [_WS_COLLAPSE_RE.sub(" ", ln).strip() for ln in raw_lines]
    return "\n".join(ln for ln in lines if ln)


def strip_markdown_multiline(text: str) -> str:
    if not text:
        return ""
    s = str(text).replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"```[\s\S]*?```", "\n", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"!\[[^\]]*\]\([^)]+\)", "", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    out_lines: list[str] = []
    for raw_ln in s.split("\n"):
        ln = raw_ln.strip()
        if not ln:
            continue
        if re.fullmatch(r"[-*_]{3,}", ln):
            continue
        is_bullet = bool(re.match(r"^[-*+]\s+", ln))
        ln = re.sub(r"^#{1,6}\s+", "", ln)
        ln = re.sub(r"^>\s*", "", ln)
        ln = re.sub(r"^[-*+]\s+", "", ln)
        ln = re.sub(r"[*_~]+", "", ln)
        ln = _WS_COLLAPSE_RE.sub(" ", ln).strip()
        if not ln:
            continue
        out_lines.append(f"• {ln}" if is_bullet else ln)
    return "\n".join(out_lines)


def _format_notification_body(
    msg: dict[str, Any],
    *,
    title: str = "",
    max_len: int = 260,
    max_lines: int = 6,
) -> str:
    """Build a clean, multi-line lockscreen notification body preserving visual structure."""
    raw_lines: list[str] = []

    body_text = str(msg.get("body") or "").strip()
    if body_text:
        cleaned_body = strip_markdown_multiline(body_text)
        if cleaned_body:
            raw_lines.extend(cleaned_body.split("\n"))

    if not raw_lines and isinstance(msg.get("blocks"), list):
        for blk in msg.get("blocks") or []:
            if not isinstance(blk, dict):
                continue
            btype = str(blk.get("type") or "")
            if btype == "html" and blk.get("html"):
                txt = strip_html_multiline(str(blk["html"]))
                if txt:
                    raw_lines.extend(txt.split("\n"))
            elif btype == "markdown" and blk.get("text"):
                txt = strip_markdown_multiline(str(blk["text"]))
                if txt:
                    raw_lines.extend(txt.split("\n"))
            elif btype == "bilingual":
                src = str(blk.get("translation") or blk.get("original") or "")
                txt = strip_markdown_multiline(src)
                if txt:
                    raw_lines.extend(txt.split("\n"))
            elif btype == "hero_kpi":
                lbl = sanitize_single_line(blk.get("label") or "", 40)
                val = sanitize_single_line(blk.get("value") or "", 24)
                unit = sanitize_single_line(blk.get("unit") or "", 12)
                delta = sanitize_single_line(blk.get("delta") or "", 20)
                if lbl or val:
                    part = f"{lbl}：{val}{unit}" if lbl else f"{val}{unit}"
                    if delta:
                        part = f"{part} ({delta})"
                    raw_lines.append(part)
            elif btype in {"metrics", "stat_grid"} and isinstance(blk.get("items"), list):
                for it in (blk.get("items") or [])[:4]:
                    if not isinstance(it, dict):
                        continue
                    lbl = sanitize_single_line(it.get("label") or it.get("key") or "", 32)
                    val = sanitize_single_line(it.get("value") or "", 24)
                    unit = sanitize_single_line(it.get("unit") or "", 10)
                    delta = sanitize_single_line(it.get("delta") or "", 16)
                    if lbl and val:
                        line = f"{lbl}：{val}{unit}"
                        if delta:
                            line = f"{line} ({delta})"
                        raw_lines.append(line)
            elif btype == "callout":
                ct = sanitize_single_line(blk.get("title") or "", 40)
                cx = sanitize_single_line(blk.get("text") or "", 120)
                if ct and cx:
                    raw_lines.append(f"{ct}：{cx}")
                elif cx:
                    raw_lines.append(cx)
            elif btype == "progress":
                lbl = sanitize_single_line(blk.get("label") or "", 40)
                pct = blk.get("percent")
                st = sanitize_single_line(blk.get("status") or "", 32)
                if lbl and pct is not None:
                    raw_lines.append(f"{lbl}：{pct}%{' · ' + st if st else ''}")
            elif btype == "timeline" and isinstance(blk.get("items"), list):
                for it in (blk.get("items") or [])[:3]:
                    if not isinstance(it, dict):
                        continue
                    tt = sanitize_single_line(it.get("time") or "", 16)
                    tl = sanitize_single_line(it.get("title") or it.get("text") or "", 64)
                    if tl:
                        raw_lines.append(f"{tt} {tl}".strip())
            if len(raw_lines) >= max_lines + 2:
                break

    if not raw_lines:
        summary_raw = str(msg.get("summary") or "").replace("\r\n", "\n").replace("\r", "\n")
        for ln in summary_raw.split("\n"):
            cleaned = _WS_COLLAPSE_RE.sub(" ", _CTRL_SINGLE_RE.sub(" ", ln)).strip()
            if cleaned:
                raw_lines.append(cleaned)

    norm_title = _WS_COLLAPSE_RE.sub(" ", str(title or "")).strip().lower()
    deduped: list[str] = []
    for ln in raw_lines:
        clean_ln = _WS_COLLAPSE_RE.sub(" ", _CTRL_SINGLE_RE.sub(" ", ln)).strip()
        if not clean_ln:
            continue
        if not deduped and norm_title and clean_ln.lower() == norm_title:
            continue
        if deduped and deduped[-1] == clean_ln:
            continue
        deduped.append(clean_ln)
        if len(deduped) >= max_lines:
            break

    if not deduped:
        return ""
    joined = "\n".join(deduped)
    if len(joined) <= max_len:
        return joined
    clipped = joined[: max_len - 1].rstrip(" \n|·:：,，")
    return f"{clipped}…"


def strip_html(raw_html: str) -> str:
    if not raw_html:
        return ""
    ext = _HTMLTextExtractor()
    ext.feed(raw_html)
    ext.close()
    return _WS_COLLAPSE_RE.sub(" ", "".join(ext.chunks)).strip()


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
    return out


def normalize_single_block(
    blk: Any,
    *,
    default_tone: str = "accent",
    allow_row: bool = True,
) -> dict[str, Any] | None:
    if not isinstance(blk, dict):
        return None
    btype = sanitize_single_line(blk.get("type") or "", 24).lower()
    if not btype:
        return None

    out: dict[str, Any] | None = None
    if btype in {"metrics", "kv"}:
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
    elif btype == "section":
        title = sanitize_single_line(blk.get("title") or "", 64)
        if title:
            out = {"type": "section", "title": title, "tone": normalize_tone(blk.get("tone"), default=default_tone)}
            sub = sanitize_single_line(blk.get("subtitle") or "", 120)
            if sub:
                out["subtitle"] = sub
            icon = sanitize_single_line(blk.get("icon") or "", 32)
            if icon:
                out["icon"] = icon
            badge = sanitize_single_line(blk.get("badge") or "", 32)
            if badge:
                out["badge"] = badge
            if to_bool(blk.get("collapsible"), False):
                out["collapsible"] = True
            if to_bool(blk.get("collapsed"), False):
                out["collapsed"] = True
    elif btype == "row" and allow_row:
        raw_items = blk.get("items")
        if isinstance(raw_items, list):
            children: list[dict[str, Any]] = []
            for ch in raw_items:
                norm_ch = normalize_single_block(ch, default_tone=default_tone, allow_row=False)
                if norm_ch is not None:
                    children.append(norm_ch)
                if len(children) >= 2:
                    break
            if len(children) == 2:
                out = {"type": "row", "items": children}
                raw_ratio = blk.get("ratio")
                if isinstance(raw_ratio, list) and len(raw_ratio) == 2:
                    r0 = _to_float(raw_ratio[0])
                    r1 = _to_float(raw_ratio[1])
                    if r0 and r1 and r0 > 0 and r1 > 0:
                        out["ratio"] = [round(max(0.25, min(4.0, r0)), 2), round(max(0.25, min(4.0, r1)), 2)]
    elif btype == "callout":
        text = sanitize_multiline(blk.get("text") or "", 500, strip_edges=True)
        if text:
            out = {"type": "callout", "text": text, "tone": normalize_tone(blk.get("tone"), default=default_tone)}
            title = sanitize_single_line(blk.get("title") or "", 80)
            if title:
                out["title"] = title
            icon = sanitize_single_line(blk.get("icon") or "", 32)
            if icon:
                out["icon"] = icon
    elif btype == "divider":
        out = {"type": "divider"}
        label = sanitize_single_line(blk.get("label") or "", 32)
        if label:
            out["label"] = label
    elif btype == "hero_kpi":
        label = sanitize_single_line(blk.get("label") or "", 48)
        value = sanitize_single_line(to_scalar_str(blk.get("value"), ""), 32)
        if label or value:
            out = {
                "type": "hero_kpi",
                "label": label,
                "value": value,
                "tone": normalize_tone(blk.get("tone"), default=default_tone),
            }
            for k, lim in (("unit", 16), ("delta", 24), ("badge", 24), ("caption", 100)):
                v = sanitize_single_line(blk.get(k) or "", lim)
                if v:
                    out[k] = v
            if blk.get("delta_tone"):
                out["delta_tone"] = normalize_tone(blk.get("delta_tone"), default="neutral")
            sp = _to_float_list(blk.get("sparkline"), 60)
            if sp:
                out["sparkline"] = sp
    elif btype == "stat_grid":
        items = _normalize_stat_items(blk.get("items"), LIMITS["max_stat_grid"])
        if items:
            cols = to_int(blk.get("columns"), 2)
            cols = cols if cols in (2, 3, 4) else 2
            out = {"type": "stat_grid", "columns": cols, "items": items}
    elif btype == "rings":
        raw_rings = blk.get("rings")
        rings: list[dict[str, Any]] = []
        if isinstance(raw_rings, list):
            for rg in raw_rings:
                if not isinstance(rg, dict):
                    continue
                val = _to_float(rg.get("value"))
                mx = _to_float(rg.get("max"), 100.0)
                if val is None or mx is None or mx <= 0:
                    continue
                rings.append({
                    "label": sanitize_single_line(rg.get("label") or "", 32),
                    "value": round(max(0.0, val), 4),
                    "max": round(mx, 4),
                    "tone": normalize_tone(rg.get("tone"), default=default_tone),
                })
                if len(rings) >= LIMITS["max_rings"]:
                    break
        if rings:
            style = sanitize_single_line(blk.get("style") or "single", 16).lower()
            if style not in VALID_RING_STYLES:
                style = "single"
            out = {"type": "rings", "style": style, "rings": rings}
            ct = sanitize_single_line(blk.get("center_text") or "", 16)
            if ct:
                out["center_text"] = ct
            cs = sanitize_single_line(blk.get("center_sub") or "", 24)
            if cs:
                out["center_sub"] = cs
            stats = _normalize_stat_items(blk.get("stats"), 8)
            if stats:
                out["stats"] = stats
    elif btype == "gauge":
        val = _to_float(blk.get("value"))
        mn = _to_float(blk.get("min"), 0.0)
        mx = _to_float(blk.get("max"), 100.0)
        if val is not None and mn is not None and mx is not None and mx > mn:
            out = {
                "type": "gauge",
                "value": round(val, 4),
                "min": round(mn, 4),
                "max": round(mx, 4),
                "tone": normalize_tone(blk.get("tone"), default=default_tone),
            }
            for k, lim in (("label", 48), ("display_value", 24), ("unit", 16)):
                v = sanitize_single_line(blk.get(k) or "", lim)
                if v:
                    out[k] = v
            zones: list[dict[str, Any]] = []
            if isinstance(blk.get("zones"), list):
                for z in blk["zones"]:
                    if not isinstance(z, dict):
                        continue
                    zt = _to_float(z.get("to"))
                    if zt is None:
                        continue
                    zones.append({"to": round(zt, 4), "tone": normalize_tone(z.get("tone"), default="neutral")})
                    if len(zones) >= 5:
                        break
            if zones:
                out["zones"] = zones
    elif btype == "bar_stack":
        segs: list[dict[str, Any]] = []
        if isinstance(blk.get("segments"), list):
            for s in blk["segments"]:
                if not isinstance(s, dict):
                    continue
                val = _to_float(s.get("value"))
                if val is None or val < 0:
                    continue
                rec: dict[str, Any] = {
                    "label": sanitize_single_line(s.get("label") or "", 32),
                    "value": round(val, 4),
                    "tone": normalize_tone(s.get("tone"), default=default_tone),
                }
                disp = sanitize_single_line(s.get("display") or "", 24)
                if disp:
                    rec["display"] = disp
                segs.append(rec)
                if len(segs) >= LIMITS["max_segments"]:
                    break
        if segs:
            out = {"type": "bar_stack", "segments": segs}
            title = sanitize_single_line(blk.get("title") or "", 64)
            if title:
                out["title"] = title
            tl = sanitize_single_line(blk.get("total_label") or "", 32)
            if tl:
                out["total_label"] = tl
            if "show_legend" in blk:
                out["show_legend"] = to_bool(blk.get("show_legend"), True)
    elif btype == "chart":
        series_out: list[dict[str, Any]] = []
        if isinstance(blk.get("series"), list):
            for idx, sr in enumerate(blk["series"]):
                if not isinstance(sr, dict):
                    continue
                vals = _to_float_list(sr.get("values"), LIMITS["max_chart_points"])
                mkey = sanitize_single_line(sr.get("metric_key") or "", 48)
                if not vals and not mkey:
                    continue
                srec: dict[str, Any] = {
                    "key": sanitize_single_line(sr.get("key") or f"s{idx}", 32) or f"s{idx}",
                    "label": sanitize_single_line(sr.get("label") or "", 32),
                    "tone": normalize_tone(sr.get("tone"), default=default_tone),
                    "values": vals,
                }
                if mkey:
                    srec["metric_key"] = mkey
                latest = sanitize_single_line(sr.get("latest") or "", 24)
                if latest:
                    srec["latest"] = latest
                series_out.append(srec)
                if len(series_out) >= LIMITS["max_chart_series"]:
                    break
        if series_out:
            kind = sanitize_single_line(blk.get("kind") or "line", 12).lower()
            if kind not in VALID_CHART_KINDS:
                kind = "line"
            h = max(60, min(220, to_int(blk.get("height"), 110)))
            out = {
                "type": "chart",
                "kind": kind,
                "height": h,
                "show_grid": to_bool(blk.get("show_grid"), True),
                "series": series_out,
            }
            unit = sanitize_single_line(blk.get("unit") or "", 16)
            if unit:
                out["unit"] = unit
            ymin = _to_float(blk.get("y_min"))
            ymax = _to_float(blk.get("y_max"))
            if ymin is not None:
                out["y_min"] = round(ymin, 4)
            if ymax is not None:
                out["y_max"] = round(ymax, 4)
            if isinstance(blk.get("x_labels"), list):
                xl = [sanitize_single_line(x, 20) for x in blk["x_labels"][:6] if sanitize_single_line(x, 20)]
                if xl:
                    out["x_labels"] = xl
            fstats = _normalize_stat_items(blk.get("footer_stats"), 4)
            if fstats:
                out["footer_stats"] = fstats
    elif btype == "donut":
        items_out: list[dict[str, Any]] = []
        if isinstance(blk.get("items"), list):
            for it in blk["items"]:
                if not isinstance(it, dict):
                    continue
                val = _to_float(it.get("value"))
                if val is None or val < 0:
                    continue
                rec = {
                    "label": sanitize_single_line(it.get("label") or "", 32),
                    "value": round(val, 4),
                    "tone": normalize_tone(it.get("tone"), default=default_tone),
                }
                disp = sanitize_single_line(it.get("display") or "", 24)
                if disp:
                    rec["display"] = disp
                items_out.append(rec)
                if len(items_out) >= LIMITS["max_segments"]:
                    break
        if items_out:
            out = {"type": "donut", "items": items_out}
            for k, lim in (("title", 64), ("center_text", 20), ("center_sub", 24)):
                v = sanitize_single_line(blk.get(k) or "", lim)
                if v:
                    out[k] = v
    elif btype == "heatmap":
        raw_lv = blk.get("levels")
        if isinstance(raw_lv, list):
            levels = [max(0, min(4, to_int(x, 0))) for x in raw_lv[: LIMITS["max_heatmap_cells"]]]
            if levels:
                cols = max(4, min(24, to_int(blk.get("columns"), 7)))
                out = {
                    "type": "heatmap",
                    "columns": cols,
                    "tone": normalize_tone(blk.get("tone"), default="success"),
                    "levels": levels,
                }
                for k, lim in (("title", 64), ("legend_min", 16), ("legend_max", 16)):
                    v = sanitize_single_line(blk.get(k) or "", lim)
                    if v:
                        out[k] = v
    elif btype == "table":
        raw_cols = blk.get("columns")
        raw_rows = blk.get("rows")
        cols_out: list[dict[str, Any]] = []
        if isinstance(raw_cols, list):
            for c in raw_cols[: LIMITS["max_table_cols"]]:
                if isinstance(c, str):
                    lbl = sanitize_single_line(c, 32)
                    if lbl:
                        cols_out.append({"label": lbl, "align": "leading"})
                elif isinstance(c, dict):
                    lbl = sanitize_single_line(c.get("label") or "", 32)
                    align = sanitize_single_line(c.get("align") or "leading", 12).lower()
                    if align not in VALID_TABLE_ALIGNS:
                        align = "leading"
                    cols_out.append({"label": lbl, "align": align})
        rows_out: list[list[dict[str, Any]]] = []
        if cols_out and isinstance(raw_rows, list):
            ncols = len(cols_out)
            for row in raw_rows[: LIMITS["max_table_rows"]]:
                if not isinstance(row, list):
                    continue
                norm_row: list[dict[str, Any]] = []
                for cell in row[:ncols]:
                    if isinstance(cell, dict):
                        crec: dict[str, Any] = {"text": sanitize_single_line(to_scalar_str(cell.get("text"), ""), 64)}
                        if cell.get("tone"):
                            crec["tone"] = normalize_tone(cell.get("tone"), default="neutral")
                        if to_bool(cell.get("mono"), False):
                            crec["mono"] = True
                        if to_bool(cell.get("badge"), False):
                            crec["badge"] = True
                        if to_bool(cell.get("dot"), False):
                            crec["dot"] = True
                        pct = _to_float(cell.get("percent"))
                        if pct is not None:
                            crec["percent"] = round(max(0.0, min(100.0, pct)), 1)
                        norm_row.append(crec)
                    else:
                        norm_row.append({"text": sanitize_single_line(to_scalar_str(cell, ""), 64)})
                while len(norm_row) < ncols:
                    norm_row.append({"text": ""})
                rows_out.append(norm_row)
        if cols_out and rows_out:
            out = {"type": "table", "columns": cols_out, "rows": rows_out}
    elif btype == "status_strip":
        raw_pts = blk.get("points")
        if isinstance(raw_pts, list):
            pts: list[str] = []
            for p in raw_pts[: LIMITS["max_status_points"]]:
                ps = sanitize_single_line(p, 12).lower()
                pts.append(ps if ps in VALID_STATUS_POINTS else "empty")
            if pts:
                out = {
                    "type": "status_strip",
                    "title": sanitize_single_line(blk.get("title") or "", 64),
                    "tone": normalize_tone(blk.get("tone"), default="success"),
                    "points": pts,
                }
                for k, lim in (("uptime", 24), ("latency", 24), ("start_label", 24), ("end_label", 24)):
                    v = sanitize_single_line(blk.get(k) or "", lim)
                    if v:
                        out[k] = v
    elif btype == "node_grid":
        nodes_out: list[dict[str, Any]] = []
        if isinstance(blk.get("items"), list):
            for nd in blk["items"][: LIMITS["max_nodes"]]:
                if not isinstance(nd, dict):
                    continue
                name = sanitize_single_line(nd.get("name") or "", 40)
                if not name:
                    continue
                st = sanitize_single_line(nd.get("status") or "ok", 12).lower()
                if st not in VALID_NODE_STATUSES:
                    st = "idle"
                nrec: dict[str, Any] = {"name": name, "status": st}
                val = sanitize_single_line(to_scalar_str(nd.get("value"), ""), 32)
                if val:
                    nrec["value"] = val
                sub = sanitize_single_line(nd.get("sub") or "", 40)
                if sub:
                    nrec["sub"] = sub
                nodes_out.append(nrec)
        if nodes_out:
            cols = to_int(blk.get("columns"), 2)
            cols = cols if cols in (2, 3, 4) else 2
            out = {"type": "node_grid", "columns": cols, "items": nodes_out}
    elif btype == "rank_bars":
        bars_out: list[dict[str, Any]] = []
        if isinstance(blk.get("items"), list):
            for it in blk["items"][: LIMITS["max_rank_bars"]]:
                if not isinstance(it, dict):
                    continue
                lbl = sanitize_single_line(it.get("label") or "", 64)
                val = _to_float(it.get("value"))
                if not lbl or val is None or val < 0:
                    continue
                brec: dict[str, Any] = {
                    "label": lbl,
                    "value": round(val, 4),
                    "tone": normalize_tone(it.get("tone"), default=default_tone),
                }
                mx = _to_float(it.get("max"))
                if mx is not None and mx > 0:
                    brec["max"] = round(mx, 4)
                disp = sanitize_single_line(it.get("display") or "", 24)
                if disp:
                    brec["display"] = disp
                bars_out.append(brec)
        if bars_out:
            out = {"type": "rank_bars", "items": bars_out}
            title = sanitize_single_line(blk.get("title") or "", 64)
            if title:
                out["title"] = title
    elif btype == "steps":
        steps_out: list[dict[str, Any]] = []
        if isinstance(blk.get("items"), list):
            for it in blk["items"][: LIMITS["max_steps"]]:
                if not isinstance(it, dict):
                    continue
                lbl = sanitize_single_line(it.get("label") or "", 48)
                if not lbl:
                    continue
                st = sanitize_single_line(it.get("status") or "pending", 12).lower()
                if st not in VALID_STEP_STATUSES:
                    st = "pending"
                srec: dict[str, Any] = {"label": lbl, "status": st}
                det = sanitize_single_line(it.get("detail") or "", 80)
                if det:
                    srec["detail"] = det
                steps_out.append(srec)
        if steps_out:
            direction = sanitize_single_line(blk.get("direction") or "horizontal", 12).lower()
            out = {
                "type": "steps",
                "direction": "vertical" if direction == "vertical" else "horizontal",
                "items": steps_out,
            }
    elif btype == "log_tail":
        lines_out: list[dict[str, Any]] = []
        if isinstance(blk.get("lines"), list):
            for ln in blk["lines"][-LIMITS["max_log_lines"] :]:
                if isinstance(ln, str):
                    txt = sanitize_single_line(ln, 240)
                    if txt:
                        lines_out.append({"level": "info", "text": txt})
                elif isinstance(ln, dict):
                    txt = sanitize_single_line(ln.get("text") or "", 240)
                    if not txt:
                        continue
                    lv = sanitize_single_line(ln.get("level") or "info", 10).lower()
                    if lv not in VALID_LOG_LEVELS:
                        lv = "info"
                    lrec: dict[str, Any] = {"level": lv, "text": txt}
                    ts = sanitize_single_line(ln.get("ts") or "", 20)
                    if ts:
                        lrec["ts"] = ts
                    lines_out.append(lrec)
        if lines_out:
            out = {
                "type": "log_tail",
                "max_lines": max(3, min(12, to_int(blk.get("max_lines"), 6))),
                "lines": lines_out,
            }
            title = sanitize_single_line(blk.get("title") or "", 48)
            if title:
                out["title"] = title
    elif btype == "countdown":
        ts = _parse_timestamp_seconds(blk.get("target_ts") if blk.get("target_ts") is not None else blk.get("ts"))
        if ts is not None and ts > 0:
            mode = sanitize_single_line(blk.get("mode") or "countdown", 16).lower()
            if mode not in VALID_COUNTDOWN_MODES:
                mode = "countdown"
            out = {
                "type": "countdown",
                "label": sanitize_single_line(blk.get("label") or "", 64),
                "target_ts": ts,
                "mode": mode,
                "tone": normalize_tone(blk.get("tone"), default=default_tone),
            }
            ft = sanitize_single_line(blk.get("finished_text") or "", 48)
            if ft:
                out["finished_text"] = ft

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

    has_ha, raw_ha = _pick_meta("hide_after", "hideAfter")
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


def normalize_surface_config(
    raw: dict[str, Any],
    *,
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize optional top-level `surface` hints for Dynamic Island / Live Activity / Widgets."""
    out: dict[str, Any] = dict(existing or {})
    if "enabled" in raw and raw["enabled"] is not None:
        out["enabled"] = to_bool(raw["enabled"], True)
    la_raw = raw.get("live_activity") if "live_activity" in raw else raw.get("liveActivity")
    if la_raw is not None:
        la = sanitize_single_line(la_raw, 16).lower()
        if la in SURFACE_LIVE_ACTIVITY_MODES:
            out["live_activity"] = la
    if "template" in raw and raw["template"] is not None:
        tpl = sanitize_single_line(raw["template"], 16).lower()
        if tpl in SURFACE_TEMPLATES:
            out["template"] = tpl
        elif not tpl:
            out.pop("template", None)
    bid_raw = raw.get("block_id") if "block_id" in raw else raw.get("blockId")
    if bid_raw is not None:
        bid = sanitize_single_line(bid_raw, LIMITS["block_id"])
        if bid:
            out["block_id"] = bid
        else:
            out.pop("block_id", None)
    if "icon" in raw and raw["icon"] is not None:
        ic = sanitize_single_line(raw["icon"], SURFACE_LIMITS["icon"]).lower()
        if ic and _SURFACE_ICON_RE.fullmatch(ic):
            out["icon"] = ic
        elif not ic:
            out.pop("icon", None)
    ct_raw = raw.get("compact_trailing") if "compact_trailing" in raw else raw.get("compactTrailing")
    if ct_raw is not None:
        ct = sanitize_single_line(ct_raw, SURFACE_LIMITS["compact_trailing"])
        if ct:
            out["compact_trailing"] = ct
        else:
            out.pop("compact_trailing", None)
    sa_raw = raw.get("stale_after") if "stale_after" in raw else raw.get("staleAfter")
    if sa_raw is not None:
        sa = max(0, to_int(sa_raw, 0))
        if sa > 0:
            out["stale_after"] = min(sa, 86400 * 7)
        else:
            out.pop("stale_after", None)
    da_raw = raw.get("dismiss_after") if "dismiss_after" in raw else raw.get("dismissAfter")
    if da_raw is not None and not isinstance(da_raw, bool):
        try:
            da = int(float(da_raw))
        except (TypeError, ValueError):
            da = None
        if da is not None:
            out["dismiss_after"] = max(0, min(da, 86400))
    return out


def _flatten_surface_blocks(blocks: Any) -> list[dict[str, Any]]:
    """Recursively unwrap transparent layout containers (`row`) so nested blocks participate in surface projection."""
    if not isinstance(blocks, list):
        return []
    out: list[dict[str, Any]] = []
    for blk in blocks:
        if not isinstance(blk, dict):
            continue
        btype = str(blk.get("type") or "")
        if btype == "row":
            out.extend(_flatten_surface_blocks(blk.get("items")))
        elif btype in {"section", "divider"}:
            # section/divider 仅作为排版标题或分隔符，不直接进入系统组件。
            continue
        else:
            out.append(blk)
    return out


def _fmt_compact_number(val: Any) -> str:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return sanitize_single_line(val, SURFACE_LIMITS["value"])
    if num.is_integer():
        return str(int(num))
    return f"{num:.1f}".rstrip("0").rstrip(".")


def _resolve_surface_state(msg: dict[str, Any], *, percent: float | None, now: float) -> str:
    if msg.get("delete"):
        return "completed"
    meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
    raw_state = str(msg.get("card_state") or meta.get("card_state") or "live").strip().lower()
    card_mode = str(msg.get("card_mode") or meta.get("card_mode") or "persistent").strip().lower()
    ends_at = float(msg.get("ends_at") or meta.get("ends_at") or 0.0)
    stale_after = int(msg.get("stale_after") or meta.get("stale_after") or 0)
    updated_at = float(msg.get("updatedAt") or msg.get("updated_at") or msg.get("createdAt") or now)

    if card_mode == "process" and raw_state == "live" and ends_at > 0 and now >= ends_at:
        return "completed"
    if raw_state == "live" and stale_after > 0 and updated_at > 0 and (now - updated_at) > stale_after:
        return "stale"
    if raw_state in SURFACE_STATES:
        if raw_state == "live" and percent is not None and percent >= 100.0 and card_mode == "process":
            return "completed"
        return raw_state
    return "live"


def _default_surface_icon(template: str, state: str) -> str:
    if state == "completed":
        return "checkmark.circle.fill"
    if state == "failed":
        return "exclamationmark.triangle.fill"
    if state == "paused":
        return "pause.circle.fill"
    if state == "stale":
        return "clock.badge.exclamationmark"
    if template == "timer":
        return "timer"
    if template == "kpi":
        return "gauge.with.needle.fill"
    if template == "progress":
        return "arrow.triangle.2.circlepath"
    return "waveform.path.ecg"


def derive_surface_projection(
    msg: dict[str, Any],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Deterministically project any Poster message/live_card into a compact Surface ContentState.

    Shared single source of truth for Dynamic Island, Live Activity, and Widget snapshots:
    1. Privacy messages are forcibly redacted (no plaintext ever leaks).
    2. Transparent containers (`row`) are flattened so nested blocks are never lost.
    3. Priority order when `surface.template` is omitted:
       countdown -> progress/steps -> hero_kpi/rings/gauge/metrics/stat_grid ->
       tier2 (status_strip/bar_stack/chart/donut/rank_bars/node_grid) -> status fallback.
    """
    ts_now = time.time() if now is None else float(now)
    try:
        updated_epoch = float(msg.get("updatedAt") or msg.get("updated_at") or msg.get("createdAt") or ts_now)
    except (TypeError, ValueError):
        updated_epoch = ts_now

    if bool(msg.get("privacy")):
        return {
            "v": SURFACE_SCHEMA_VERSION,
            "template": "status",
            "state": "live",
            "tone": "neutral",
            "icon": "lock.fill",
            "percent": None,
            "status": "私密内容",
            "summary": "",
            "updatedAt": updated_epoch - APPLE_DATE_REFERENCE_OFFSET,
        }

    meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
    surf_cfg = msg.get("surface") if isinstance(msg.get("surface"), dict) else (
        meta.get("surface") if isinstance(meta.get("surface"), dict) else {}
    )
    tone = str(msg.get("tone") or "accent").strip().lower()
    if tone not in VALID_TONES:
        tone = "accent"

    blocks = _flatten_surface_blocks(msg.get("blocks"))
    # 若服务端显式指定了 surface.block_id，优先仅使用目标块参与主视觉投影（杜绝多块卡片自动筛选误判）。
    target_block_id = str(surf_cfg.get("block_id") or "").strip()
    if target_block_id:
        pinned_blocks = [b for b in blocks if str(b.get("id") or "").strip() == target_block_id]
        if pinned_blocks:
            blocks = pinned_blocks
    by_type: dict[str, list[dict[str, Any]]] = {}
    for blk in blocks:
        bt = str(blk.get("type") or "")
        if bt:
            by_type.setdefault(bt, []).append(blk)

    percent: float | None = None
    status = ""
    summary = sanitize_single_line(msg.get("summary") or "", SURFACE_LIMITS["summary"])
    primary: dict[str, str] | None = None
    metrics: list[dict[str, str]] = []
    timer_obj: dict[str, Any] | None = None
    auto_compact = ""
    template = "status"

    # 1) countdown -> timer
    if "countdown" in by_type:
        cd = by_type["countdown"][0]
        target_ts = float(cd.get("target_ts") or 0)
        mode = str(cd.get("mode") or "countdown").lower()
        if mode not in VALID_COUNTDOWN_MODES:
            mode = "countdown"
        if target_ts > 0:
            template = "timer"
            started_ts = float(msg.get("started_at") or meta.get("started_at") or msg.get("createdAt") or ts_now)
            if mode == "countdown":
                start_epoch = min(started_ts, target_ts)
                timer_obj = {
                    "mode": "countdown",
                    "start": start_epoch - APPLE_DATE_REFERENCE_OFFSET,
                    "end": target_ts - APPLE_DATE_REFERENCE_OFFSET,
                }
            else:
                timer_obj = {
                    "mode": "elapsed",
                    "start": target_ts - APPLE_DATE_REFERENCE_OFFSET,
                }
            status = sanitize_single_line(cd.get("label") or "", SURFACE_LIMITS["status"])
            if cd.get("tone") in VALID_TONES:
                tone = str(cd["tone"])

    # 2) progress / steps -> progress
    if template == "status" and ("progress" in by_type or "steps" in by_type):
        template = "progress"
        if "progress" in by_type:
            pb = by_type["progress"][0]
            try:
                percent = max(0.0, min(100.0, float(pb.get("percent"))))
            except (TypeError, ValueError):
                percent = None
            status = sanitize_single_line(pb.get("status") or pb.get("label") or "", SURFACE_LIMITS["status"])
            if pb.get("tone") in VALID_TONES:
                tone = str(pb["tone"])
            if percent is not None:
                auto_compact = f"{int(round(percent))}%"
        else:
            sb = by_type["steps"][0]
            items = [it for it in (sb.get("items") or []) if isinstance(it, dict)]
            total = len(items)
            if total > 0:
                done = sum(1 for it in items if str(it.get("status") or "") == "done")
                active_it = next((it for it in items if str(it.get("status") or "") == "active"), None)
                failed_it = next((it for it in items if str(it.get("status") or "") == "failed"), None)
                percent = round(done * 100.0 / total, 1)
                cur = failed_it or active_it or items[-1]
                status = sanitize_single_line(cur.get("label") or "", SURFACE_LIMITS["status"])
                auto_compact = f"{done}/{total}"

    # 3) Tier 1 KPI blocks: hero_kpi / rings / gauge / metrics / stat_grid
    if template == "status" and any(k in by_type for k in ("hero_kpi", "rings", "gauge", "metrics", "stat_grid")):
        template = "kpi"
        if "hero_kpi" in by_type:
            hk = by_type["hero_kpi"][0]
            val = sanitize_single_line(f"{hk.get('value', '')}{hk.get('unit', '')}", SURFACE_LIMITS["value"])
            primary = {
                "label": sanitize_single_line(hk.get("label") or "", SURFACE_LIMITS["label"]),
                "value": val,
            }
            delta = sanitize_single_line(hk.get("delta") or "", SURFACE_LIMITS["delta"])
            if delta:
                primary["delta"] = delta
            status = sanitize_single_line(hk.get("caption") or hk.get("badge") or "", SURFACE_LIMITS["status"])
            if hk.get("tone") in VALID_TONES:
                tone = str(hk["tone"])
            auto_compact = sanitize_single_line(val, SURFACE_LIMITS["compact_trailing"])
        elif "rings" in by_type:
            rb = by_type["rings"][0]
            ring_items = [r for r in (rb.get("rings") or []) if isinstance(r, dict)]
            if ring_items:
                r0 = ring_items[0]
                rmax = float(r0.get("max") or 100) or 100.0
                rval = float(r0.get("value") or 0)
                pct = max(0.0, min(100.0, rval * 100.0 / rmax))
                percent = round(pct, 1)
                val_text = sanitize_single_line(rb.get("center_text") or f"{int(round(pct))}%", SURFACE_LIMITS["value"])
                primary = {
                    "label": sanitize_single_line(r0.get("label") or rb.get("center_sub") or "", SURFACE_LIMITS["label"]),
                    "value": val_text,
                }
                auto_compact = sanitize_single_line(val_text, SURFACE_LIMITS["compact_trailing"])
                for r in ring_items[1 : 1 + SURFACE_LIMITS["max_metrics"]]:
                    rm = float(r.get("max") or 100) or 100.0
                    rv = float(r.get("value") or 0)
                    metrics.append({
                        "label": sanitize_single_line(r.get("label") or "", SURFACE_LIMITS["label"]),
                        "value": f"{int(round(max(0.0, min(100.0, rv * 100.0 / rm))))}%",
                    })
        elif "gauge" in by_type:
            gb = by_type["gauge"][0]
            gmin = float(gb.get("min") or 0)
            gmax = float(gb.get("max") or 100)
            gval = float(gb.get("value") or 0)
            if gmax > gmin:
                percent = round(max(0.0, min(100.0, (gval - gmin) * 100.0 / (gmax - gmin))), 1)
            val_text = sanitize_single_line(
                gb.get("display_value") or f"{_fmt_compact_number(gval)}{gb.get('unit') or ''}",
                SURFACE_LIMITS["value"],
            )
            primary = {
                "label": sanitize_single_line(gb.get("label") or "", SURFACE_LIMITS["label"]),
                "value": val_text,
            }
            if gb.get("tone") in VALID_TONES:
                tone = str(gb["tone"])
            auto_compact = sanitize_single_line(val_text, SURFACE_LIMITS["compact_trailing"])

        # Collect additional metrics from metrics / stat_grid
        extra_pairs: list[dict[str, str]] = []
        for mb in by_type.get("metrics") or []:
            for it in mb.get("items") or []:
                if not isinstance(it, dict):
                    continue
                v = sanitize_single_line(f"{it.get('value', '')}{it.get('unit', '')}", SURFACE_LIMITS["value"])
                lbl = sanitize_single_line(it.get("label") or it.get("key") or "", SURFACE_LIMITS["label"])
                if v or lbl:
                    pair: dict[str, str] = {"label": lbl, "value": v}
                    d = sanitize_single_line(it.get("delta") or "", SURFACE_LIMITS["delta"])
                    if d:
                        pair["delta"] = d
                    extra_pairs.append(pair)
        for sg in by_type.get("stat_grid") or []:
            for it in sg.get("items") or []:
                if not isinstance(it, dict):
                    continue
                v = sanitize_single_line(f"{it.get('value', '')}{it.get('unit', '')}", SURFACE_LIMITS["value"])
                lbl = sanitize_single_line(it.get("label") or "", SURFACE_LIMITS["label"])
                if v or lbl:
                    extra_pairs.append({"label": lbl, "value": v})
        if primary is None and extra_pairs:
            primary = extra_pairs[0]
            auto_compact = sanitize_single_line(primary["value"], SURFACE_LIMITS["compact_trailing"])
            extra_pairs = extra_pairs[1:]
        for p_item in extra_pairs:
            if len(metrics) >= SURFACE_LIMITS["max_metrics"]:
                break
            metrics.append({"label": p_item["label"], "value": p_item["value"]})

    # 4) Tier 2 blocks: degraded projection for Live Activity / Island
    if template == "status":
        if "status_strip" in by_type:
            ss = by_type["status_strip"][0]
            uptime = sanitize_single_line(ss.get("uptime") or "", SURFACE_LIMITS["value"])
            latency = sanitize_single_line(ss.get("latency") or "", SURFACE_LIMITS["value"])
            if uptime:
                primary = {"label": sanitize_single_line(ss.get("title") or "可用率", SURFACE_LIMITS["label"]), "value": uptime}
                auto_compact = sanitize_single_line(uptime, SURFACE_LIMITS["compact_trailing"])
            if latency:
                metrics.append({"label": "延迟", "value": latency})
            status = sanitize_single_line(ss.get("title") or status, SURFACE_LIMITS["status"])
        elif "node_grid" in by_type:
            ng = by_type["node_grid"][0]
            items = [it for it in (ng.get("items") or []) if isinstance(it, dict)]
            if items:
                ok_cnt = sum(1 for it in items if str(it.get("status") or "") == "ok")
                down_cnt = sum(1 for it in items if str(it.get("status") or "") == "down")
                template = "kpi"
                ratio = f"{ok_cnt}/{len(items)}"
                primary = {"label": "节点在线", "value": ratio}
                auto_compact = sanitize_single_line(ratio, SURFACE_LIMITS["compact_trailing"])
                if down_cnt > 0:
                    tone = "danger"
                    status = f"{down_cnt} 节点异常"
        elif "bar_stack" in by_type:
            bs = by_type["bar_stack"][0]
            segs = [s for s in (bs.get("segments") or []) if isinstance(s, dict)]
            if segs:
                top_seg = max(segs, key=lambda x: float(x.get("value") or 0))
                total_v = sum(max(0.0, float(s.get("value") or 0)) for s in segs) or 1.0
                top_pct = int(round(max(0.0, float(top_seg.get("value") or 0)) * 100.0 / total_v))
                template = "kpi"
                primary = {
                    "label": sanitize_single_line(top_seg.get("label") or bs.get("title") or "", SURFACE_LIMITS["label"]),
                    "value": sanitize_single_line(top_seg.get("display") or f"{top_pct}%", SURFACE_LIMITS["value"]),
                }
                auto_compact = f"{top_pct}%"
        elif "donut" in by_type:
            dn = by_type["donut"][0]
            items = [it for it in (dn.get("items") or []) if isinstance(it, dict)]
            if items:
                top_it = max(items, key=lambda x: float(x.get("value") or 0))
                val_text = sanitize_single_line(
                    dn.get("center_text") or top_it.get("display") or _fmt_compact_number(top_it.get("value")),
                    SURFACE_LIMITS["value"],
                )
                template = "kpi"
                primary = {
                    "label": sanitize_single_line(dn.get("center_sub") or top_it.get("label") or "", SURFACE_LIMITS["label"]),
                    "value": val_text,
                }
                auto_compact = sanitize_single_line(val_text, SURFACE_LIMITS["compact_trailing"])
        elif "rank_bars" in by_type:
            rb = by_type["rank_bars"][0]
            items = [it for it in (rb.get("items") or []) if isinstance(it, dict)]
            if items:
                top_it = items[0]
                val_text = sanitize_single_line(
                    top_it.get("display") or _fmt_compact_number(top_it.get("value")),
                    SURFACE_LIMITS["value"],
                )
                template = "kpi"
                primary = {
                    "label": sanitize_single_line(top_it.get("label") or "", SURFACE_LIMITS["label"]),
                    "value": val_text,
                }
                auto_compact = sanitize_single_line(val_text, SURFACE_LIMITS["compact_trailing"])
                for it in items[1:3]:
                    metrics.append({
                        "label": sanitize_single_line(it.get("label") or "", SURFACE_LIMITS["label"]),
                        "value": sanitize_single_line(it.get("display") or _fmt_compact_number(it.get("value")), SURFACE_LIMITS["value"]),
                    })
        elif "chart" in by_type:
            ch = by_type["chart"][0]
            series = [s for s in (ch.get("series") or []) if isinstance(s, dict)]
            if series:
                s0 = series[0]
                vals = s0.get("values") if isinstance(s0.get("values"), list) else []
                latest = s0.get("latest")
                if latest is None and vals:
                    latest = vals[-1]
                if latest is not None:
                    val_text = sanitize_single_line(
                        f"{_fmt_compact_number(latest)}{ch.get('unit') or ''}",
                        SURFACE_LIMITS["value"],
                    )
                    template = "kpi"
                    primary = {
                        "label": sanitize_single_line(s0.get("label") or s0.get("key") or "", SURFACE_LIMITS["label"]),
                        "value": val_text,
                    }
                    auto_compact = sanitize_single_line(val_text, SURFACE_LIMITS["compact_trailing"])

    # 5) Tier 3 summary fallback: callout / timeline / bilingual / markdown
    if not summary:
        if "callout" in by_type:
            co = by_type["callout"][0]
            summary = sanitize_single_line(co.get("text") or co.get("title") or "", SURFACE_LIMITS["summary"])
        elif "timeline" in by_type:
            tl_items = by_type["timeline"][0].get("items") or []
            if tl_items and isinstance(tl_items[0], dict):
                summary = sanitize_single_line(
                    tl_items[0].get("title") or tl_items[0].get("text") or "",
                    SURFACE_LIMITS["summary"],
                )
        elif "bilingual" in by_type:
            bi = by_type["bilingual"][0]
            summary = sanitize_single_line(bi.get("translation") or bi.get("original") or "", SURFACE_LIMITS["summary"])
        elif "markdown" in by_type:
            md_text = str(by_type["markdown"][0].get("text") or "")
            summary = sanitize_single_line(strip_markdown(md_text), SURFACE_LIMITS["summary"])
        elif msg.get("body"):
            summary = sanitize_single_line(strip_markdown(str(msg.get("body") or "")), SURFACE_LIMITS["summary"])

    # Explicit surface overrides
    if surf_cfg.get("template") in SURFACE_TEMPLATES:
        template = str(surf_cfg["template"])

    state = _resolve_surface_state(msg, percent=percent, now=ts_now)
    icon = str(surf_cfg.get("icon") or "").strip().lower()
    if not icon or not _SURFACE_ICON_RE.fullmatch(icon):
        icon = _default_surface_icon(template, state)

    compact_trailing = sanitize_single_line(
        surf_cfg.get("compact_trailing") or auto_compact,
        SURFACE_LIMITS["compact_trailing"],
    )

    content_state: dict[str, Any] = {
        "v": SURFACE_SCHEMA_VERSION,
        "template": template,
        "state": state,
        "tone": tone,
        "icon": icon,
        "percent": percent,
        "status": status,
        "summary": summary,
        # Swift 端 Date 使用 .deferredToDate（2001 参考日期），需减去 Unix→Apple 的秒差。
        "updatedAt": updated_epoch - APPLE_DATE_REFERENCE_OFFSET,
    }
    if primary:
        content_state["primary"] = primary
    if metrics:
        content_state["metrics"] = metrics[: SURFACE_LIMITS["max_metrics"]]
    if timer_obj:
        content_state["timer"] = timer_obj
    if compact_trailing:
        content_state["compact"] = {"trailing": compact_trailing}
    return content_state


def _downsample_series(values: list[float], limit: int = 16) -> list[float]:
    if len(values) <= limit or limit < 2:
        return [round(v, 3) for v in values]
    step = (len(values) - 1) / (limit - 1)
    out: list[float] = []
    for i in range(limit):
        idx = min(len(values) - 1, int(round(i * step)))
        out.append(round(values[idx], 3))
    return out


def extract_widget_mini_graphics(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Extract ultra-compact sparkline (<=16 pts) and status_points (<=24 bars) for Home Screen widgets.

    Computed server-side before `lite=1` trims `chart`/`node_grid` blocks so widgets never lose graphics.
    """
    if bool(msg.get("privacy")):
        return None
    blocks = _flatten_surface_blocks(msg.get("blocks"))
    sparkline: list[float] | None = None
    status_points: list[int] | None = None
    code_map = {"ok": 0, "warn": 1, "down": 2}

    for blk in blocks:
        btype = str(blk.get("type") or "")
        if sparkline is None:
            if btype == "hero_kpi" and isinstance(blk.get("sparkline"), list):
                pts = [float(x) for x in blk["sparkline"] if isinstance(x, (int, float))]
                if len(pts) >= 2:
                    sparkline = _downsample_series(pts, 16)
            elif btype == "chart" and isinstance(blk.get("series"), list) and blk["series"]:
                s0 = blk["series"][0]
                if isinstance(s0, dict) and isinstance(s0.get("values"), list):
                    pts = [float(x) for x in s0["values"] if isinstance(x, (int, float))]
                    if len(pts) >= 2:
                        sparkline = _downsample_series(pts, 16)
        if status_points is None:
            if btype == "status_strip" and isinstance(blk.get("points"), list) and blk["points"]:
                status_points = [code_map.get(str(p).lower(), 3) for p in blk["points"][-24:]]
            elif btype == "node_grid" and isinstance(blk.get("items"), list) and blk["items"]:
                status_points = [
                    code_map.get(str(it.get("status") or "").lower(), 3)
                    for it in blk["items"][:24]
                    if isinstance(it, dict)
                ]
        if sparkline is not None and status_points is not None:
            break

    out: dict[str, Any] = {}
    if sparkline:
        out["sparkline"] = sparkline
    if status_points:
        out["status_points"] = status_points
    return out or None


def surface_state_hash(content_state: dict[str, Any]) -> str:
    """Compute a deterministic digest of a Live Activity content-state (ignoring updatedAt) for deduplication."""
    stable = {k: v for k, v in content_state.items() if k != "updatedAt"}
    raw = json.dumps(stable, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


_LIVE_ACTIVITY_ZK_APS_KEYS = frozenset({
    "event",
    "timestamp",
    "stale-date",
    "dismissal-date",
    "relevance-score",
    "attributes-type",
})
_LIVE_ACTIVITY_ZK_CS_KEYS = frozenset({
    "v",
    "template",
    "state",
    "tone",
    "icon",
    "percent",
    "updatedAt",
})
_LIVE_ACTIVITY_ZK_TIMER_KEYS = frozenset({
    "mode",
    "target",
    "start",
    "end",
    "paused",
})


def redact_live_activity_payload_for_relay(payload: dict[str, Any]) -> dict[str, Any]:
    """Strictly whitelist non-plaintext Live Activity fields for zero-knowledge APNs relay."""
    if not isinstance(payload, dict):
        return payload
    aps = payload.get("aps")
    if not isinstance(aps, dict):
        return {"aps": {}}
    next_aps: dict[str, Any] = {
        k: aps[k] for k in _LIVE_ACTIVITY_ZK_APS_KEYS if k in aps
    }
    cs = aps.get("content-state")
    if isinstance(cs, dict):
        redacted_cs: dict[str, Any] = {}
        for k in _LIVE_ACTIVITY_ZK_CS_KEYS:
            if k in cs:
                redacted_cs[k] = cs[k]
        if "status" in cs:
            redacted_cs["status"] = ""
        if "summary" in cs:
            redacted_cs["summary"] = ""
        timer_val = cs.get("timer")
        if isinstance(timer_val, dict):
            clean_timer = {
                tk: timer_val[tk]
                for tk in _LIVE_ACTIVITY_ZK_TIMER_KEYS
                if tk in timer_val
            }
            if clean_timer:
                redacted_cs["timer"] = clean_timer
        next_aps["content-state"] = redacted_cs
    if "attributes" in aps and isinstance(aps["attributes"], dict):
        next_aps["attributes"] = {
            "cardKey": "",
            "title": "Poster",
            "channel": "",
        }
    return {"aps": next_aps}


def _fit_live_activity_payload(payload: dict[str, Any], max_bytes: int = SURFACE_LIMITS["max_payload_bytes"]) -> dict[str, Any]:
    """Ensure Live Activity JSON payload stays strictly under max_bytes (default 1024B)."""
    def _size(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    if _size(payload) <= max_bytes:
        return payload
    aps = payload.get("aps")
    cs = aps.get("content-state") if isinstance(aps, dict) else None
    if not isinstance(cs, dict):
        return payload
    if "metrics" in cs:
        cs.pop("metrics", None)
        if _size(payload) <= max_bytes:
            return payload
    if cs.get("summary"):
        cs["summary"] = sanitize_single_line(cs["summary"], 48)
        if _size(payload) <= max_bytes:
            return payload
        cs["summary"] = ""
        if _size(payload) <= max_bytes:
            return payload
    if "primary" in cs and isinstance(cs["primary"], dict):
        cs["primary"].pop("delta", None)
    return payload


def build_live_activity_payload(
    msg: dict[str, Any],
    *,
    event: str = "update",
    now: float | None = None,
) -> dict[str, Any]:
    """Build an APNs Live Activity payload (start / update / end) matching PosterCardActivity.ContentState."""
    ts_now = time.time() if now is None else float(now)
    eff_event = event if event in {"start", "update", "end"} else "update"
    content_state = derive_surface_projection(msg, now=ts_now)

    meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
    surf_cfg = msg.get("surface") if isinstance(msg.get("surface"), dict) else (
        meta.get("surface") if isinstance(meta.get("surface"), dict) else {}
    )

    aps: dict[str, Any] = {
        "event": eff_event,
        "timestamp": int(ts_now),
        "content-state": content_state,
    }

    if eff_event == "start":
        card_key = str(msg.get("card_key") or "")
        title = "私密内容" if msg.get("privacy") else sanitize_single_line(
            msg.get("title") or card_key or "Poster", 64
        )
        channel = "" if msg.get("privacy") else sanitize_single_line(msg.get("channel") or "", 32)
        aps["attributes-type"] = "PosterCardActivity"
        aps["attributes"] = {
            "cardKey": card_key,
            "title": title,
            "channel": channel,
        }

    # stale-date: 让系统在超时无更新时自动标记 context.isStale == true
    stale_after = int(surf_cfg.get("stale_after") or msg.get("stale_after") or meta.get("stale_after") or 0)
    if eff_event in {"start", "update"} and stale_after > 0:
        aps["stale-date"] = int(ts_now) + stale_after

    if eff_event == "end":
        if msg.get("delete"):
            dismiss_after = 0
        elif "dismiss_after" in surf_cfg and surf_cfg["dismiss_after"] is not None:
            dismiss_after = max(0, int(surf_cfg["dismiss_after"]))
        elif content_state.get("state") == "failed":
            dismiss_after = SURFACE_LIMITS["default_dismiss_failed"]
        else:
            dismiss_after = SURFACE_LIMITS["default_dismiss_completed"]
        aps["dismissal-date"] = int(ts_now) + dismiss_after

    return _fit_live_activity_payload({"aps": aps})

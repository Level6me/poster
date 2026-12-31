"""Focused normalizers for free-form card_layout and native candlestick (stock K-line) blocks."""
from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Callable

VALID_STACK_ALIGNS: tuple[str, ...] = ("leading", "center", "trailing")
VALID_CANDLE_COLOR_SCHEMES: tuple[str, ...] = ("us", "cn")
VALID_CANDLE_SUB_INDICATORS: tuple[str, ...] = ("volume", "macd", "rsi", "none")
VALID_CARD_LAYOUT_MODES: tuple[str, ...] = ("standard", "free")
VALID_CARD_HEADER_MODES: tuple[str, ...] = ("standard", "compact", "hidden")
VALID_CARD_FOOTER_MODES: tuple[str, ...] = ("standard", "hidden")
VALID_CARD_PADDING_MODES: tuple[str, ...] = ("standard", "compact", "none")

# 实时卡列表预览「零裁切 · 整块容量装箱」规范（服务端契约、iOS 客户端与官网文档单一真源）
LIVE_CARD_LIST_PREVIEW_LIMITS: dict[str, Any] = {
    "policy": "whole_block_slot_packing_no_clip",
    "standard_max_units": 3,
    "free_max_units": 4,
    "unit_approx_pt": 80,
    "xl_4u_blocks": ["candlestick"],
    "l_3u_blocks": [
        "chart", "radar", "treemap", "scatter", "sankey", "eval_matrix",
        "training_loss", "topology", "gantt", "calendar_grid", "order_book",
    ],
    "s_1u_blocks": [
        "ticker_strip", "badges", "callout", "section", "divider", "bar_stack",
        "status_strip", "steps", "countdown", "progress", "link_card",
        "otp_code", "quote", "banner", "alert_banner", "market_breadth",
        "budget_envelope", "earnings_event", "token_usage", "pr_card",
        "order_card", "coupon_pass", "meeting_card", "file_attachment",
    ],
    "default_block_units": 2,
    "min_max_height": 120,
    "standard_default_max_height": 240,
    "standard_hard_max_height": 280,
    "free_default_max_height": 320,
    "free_hard_max_height": 360,
    "standard_max_blocks": 3,
    "free_max_blocks": 4,
    "list_candlestick_max_height": 190,
    "list_chart_max_height": 200,
    "auto_collapse_states": ["completed", "failed", "stale"],
}

_CANDLE_OVERLAY_RE = re.compile(
    r"^(?:MA(?:[2-9]|[1-9][0-9]|1[0-9]{2}|200)|EMA(?:[2-9]|[1-9][0-9]|1[0-9]{2}|200)|BOLL|VWAP)$"
)


def _to_float(val: Any, default: float | None = None) -> float | None:
    if val is None or isinstance(val, bool):
        return default
    try:
        f = float(val)
    except (ValueError, TypeError):
        return default
    if f != f or f in (float("inf"), float("-inf")):
        return default
    return f


def normalize_candle_item(
    raw: Any,
    *,
    sanitize_single_line: Callable[[Any, int], str],
    to_scalar_str: Callable[[Any, str], str],
) -> dict[str, Any] | None:
    """Normalize a single OHLCV candlestick bar (accepts short t/o/h/l/c/v or full names)."""
    if not isinstance(raw, dict):
        return None
    o = _to_float(raw.get("o") if "o" in raw else raw.get("open"))
    h = _to_float(raw.get("h") if "h" in raw else raw.get("high"))
    l = _to_float(raw.get("l") if "l" in raw else raw.get("low"))
    c = _to_float(raw.get("c") if "c" in raw else raw.get("close"))
    if o is None or h is None or l is None or c is None:
        return None
    hi = max(h, o, c)
    lo = min(l, o, c)
    raw_t = raw.get("t") if "t" in raw else (raw.get("time") if "time" in raw else raw.get("ts"))
    t_str = ""
    if isinstance(raw_t, (int, float)) and not isinstance(raw_t, bool) and raw_t > 0:
        ts_val = float(raw_t)
        if ts_val > 1e12:
            ts_val /= 1000.0
        t_str = datetime.fromtimestamp(ts_val).strftime("%m-%d %H:%M")
    elif raw_t is not None:
        t_str = sanitize_single_line(to_scalar_str(raw_t, ""), 24)
    item: dict[str, Any] = {
        "t": t_str,
        "o": round(o, 6),
        "h": round(hi, 6),
        "l": round(lo, 6),
        "c": round(c, 6),
    }
    v = _to_float(raw.get("v") if "v" in raw else raw.get("volume"))
    if v is not None and v >= 0:
        item["v"] = round(v, 4)
    turn = _to_float(raw.get("turnover") if "turnover" in raw else raw.get("amount"))
    if turn is not None and turn >= 0:
        item["turnover"] = round(turn, 4)
    return item


def normalize_card_layout(
    raw: Any,
    *,
    sanitize_single_line: Callable[[Any, int], str],
    to_scalar_str: Callable[[Any, str], str],
    to_int: Callable[[Any, int], int],
) -> dict[str, Any] | None:
    """Normalize optional free-form Live Card layout configuration."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    mode = sanitize_single_line(raw.get("mode") or "", 16).lower()
    if mode in VALID_CARD_LAYOUT_MODES:
        out["mode"] = mode
    header = sanitize_single_line(raw.get("header") or "", 16).lower()
    if header in VALID_CARD_HEADER_MODES:
        out["header"] = header
    footer = sanitize_single_line(raw.get("footer") or "", 16).lower()
    if footer in VALID_CARD_FOOTER_MODES:
        out["footer"] = footer
    padding = sanitize_single_line(raw.get("padding") or "", 16).lower()
    if padding in VALID_CARD_PADDING_MODES:
        out["padding"] = padding
    raw_span = raw.get("span")
    if raw_span is not None:
        s_str = sanitize_single_line(to_scalar_str(raw_span, ""), 12).lower()
        if s_str == "full":
            out["span"] = "full"
        elif s_str in ("1", "2"):
            out["span"] = int(s_str)
    if "spacing" in raw and raw["spacing"] is not None:
        sp = to_int(raw.get("spacing"), -1)
        if 0 <= sp <= 24:
            out["spacing"] = sp
    is_free = out.get("mode") == "free"
    hard_h = (
        LIVE_CARD_LIST_PREVIEW_LIMITS["free_hard_max_height"]
        if is_free
        else LIVE_CARD_LIST_PREVIEW_LIMITS["standard_hard_max_height"]
    )
    raw_mh = raw.get("max_height") if raw.get("max_height") is not None else raw.get("maxHeight")
    if raw_mh is not None:
        mh = to_int(raw_mh, -1)
        if mh > 0:
            out["max_height"] = max(LIVE_CARD_LIST_PREVIEW_LIMITS["min_max_height"], min(hard_h, mh))
    hard_b = (
        LIVE_CARD_LIST_PREVIEW_LIMITS["free_max_blocks"]
        if is_free
        else LIVE_CARD_LIST_PREVIEW_LIMITS["standard_max_blocks"]
    )
    raw_mb = (
        raw.get("max_preview_blocks")
        if raw.get("max_preview_blocks") is not None
        else raw.get("maxPreviewBlocks")
    )
    if raw_mb is not None:
        mb = to_int(raw_mb, -1)
        if mb > 0:
            out["max_preview_blocks"] = max(1, min(hard_b, mb))
    hard_u = (
        LIVE_CARD_LIST_PREVIEW_LIMITS["free_max_units"]
        if is_free
        else LIVE_CARD_LIST_PREVIEW_LIMITS["standard_max_units"]
    )
    raw_mu = (
        raw.get("max_preview_units")
        if raw.get("max_preview_units") is not None
        else raw.get("maxPreviewUnits")
    )
    if raw_mu is not None:
        mu = to_int(raw_mu, -1)
        if mu > 0:
            out["max_preview_units"] = max(1, min(hard_u, mu))
    return out or None


def normalize_candlestick_block(
    blk: dict[str, Any],
    *,
    limits: dict[str, int],
    sanitize_single_line: Callable[[Any, int], str],
    to_scalar_str: Callable[[Any, str], str],
    to_int: Callable[[Any, int], int],
    to_bool: Callable[[Any, bool], bool],
    normalize_tone: Callable[..., str],
    normalize_stat_items: Callable[[Any, int], list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """Normalize a full stock K-line (candlestick) block with indicators, stats, refs & markers."""
    raw_candles = (
        blk.get("candles")
        if isinstance(blk.get("candles"), list)
        else (
            blk.get("data")
            if isinstance(blk.get("data"), list)
            else (blk.get("bars") if isinstance(blk.get("bars"), list) else blk.get("kline"))
        )
    )
    candles_out: list[dict[str, Any]] = []
    if isinstance(raw_candles, list):
        for raw_c in raw_candles[-limits["max_candles"] :]:
            nc = normalize_candle_item(
                raw_c, sanitize_single_line=sanitize_single_line, to_scalar_str=to_scalar_str
            )
            if nc is not None:
                candles_out.append(nc)
    if not candles_out:
        return None

    c_scheme = sanitize_single_line(blk.get("color_scheme") or blk.get("colorScheme") or "us", 12).lower()
    if c_scheme not in VALID_CANDLE_COLOR_SCHEMES:
        c_scheme = "us"
    has_vol = any(float(c.get("v") or 0) > 0 for c in candles_out)
    raw_sub = sanitize_single_line(blk.get("sub_indicator") or blk.get("subIndicator") or "", 16).lower()
    if raw_sub not in VALID_CANDLE_SUB_INDICATORS:
        raw_sub = "volume" if has_vol else "none"
    h_val = max(120, min(420, to_int(blk.get("height"), 220)))
    out: dict[str, Any] = {
        "type": "candlestick",
        "candles": candles_out,
        "height": h_val,
        "color_scheme": c_scheme,
        "sub_indicator": raw_sub,
        "show_header": to_bool(blk.get("show_header"), True),
        "show_volume": to_bool(blk.get("show_volume"), has_vol),
        "show_grid": to_bool(blk.get("show_grid"), True),
        "show_stats": to_bool(blk.get("show_stats"), True),
    }
    for k, lim in (
        ("symbol", 24),
        ("name", 64),
        ("market", 32),
        ("currency", 8),
        ("timeframe", 16),
        ("unit", 16),
    ):
        v = sanitize_single_line(blk.get(k) or "", lim)
        if v:
            out[k] = v
    last_close = float(candles_out[-1]["c"])
    price_val = _to_float(blk.get("price"))
    out["price"] = round(price_val if price_val is not None else last_close, 6)
    prev_c = _to_float(blk.get("prev_close") if "prev_close" in blk else blk.get("prevClose"))
    if prev_c is not None and prev_c > 0:
        out["prev_close"] = round(prev_c, 6)
    chg = _to_float(blk.get("change"))
    chg_pct = _to_float(blk.get("change_pct") if "change_pct" in blk else blk.get("changePct"))
    base_ref = prev_c if (prev_c is not None and prev_c > 0) else float(candles_out[0]["o"])
    if chg is None and base_ref > 0:
        chg = out["price"] - base_ref
    if chg_pct is None and base_ref > 0:
        chg_pct = ((out["price"] - base_ref) / base_ref) * 100.0
    if chg is not None:
        out["change"] = round(chg, 6)
    if chg_pct is not None:
        out["change_pct"] = round(chg_pct, 4)

    raw_ov = blk.get("overlays")
    if isinstance(raw_ov, list):
        ovs: list[str] = []
        for ov in raw_ov:
            ov_s = sanitize_single_line(ov, 12).upper()
            if _CANDLE_OVERLAY_RE.fullmatch(ov_s) and ov_s not in ovs:
                ovs.append(ov_s)
            if len(ovs) >= limits["max_candle_overlays"]:
                break
        if ovs:
            out["overlays"] = ovs

    stats_out = normalize_stat_items(blk.get("stats"), limits["max_candle_stats"])
    if stats_out:
        out["stats"] = stats_out

    raw_refs = blk.get("reference_lines") if "reference_lines" in blk else blk.get("referenceLines")
    if isinstance(raw_refs, list):
        refs_out: list[dict[str, Any]] = []
        for rf in raw_refs[: limits["max_candle_refs"]]:
            if not isinstance(rf, dict):
                continue
            rv = _to_float(rf.get("value"))
            if rv is None:
                continue
            rrec: dict[str, Any] = {
                "value": round(rv, 6),
                "tone": normalize_tone(rf.get("tone"), default="warning"),
            }
            rl = sanitize_single_line(rf.get("label") or "", 24)
            if rl:
                rrec["label"] = rl
            refs_out.append(rrec)
        if refs_out:
            out["reference_lines"] = refs_out

    raw_markers = blk.get("markers")
    if isinstance(raw_markers, list):
        mk_out: list[dict[str, Any]] = []
        for mk in raw_markers[: limits["max_candle_markers"]]:
            if not isinstance(mk, dict):
                continue
            lbl = sanitize_single_line(mk.get("label") or "", 16)
            if not lbl:
                continue
            mrec: dict[str, Any] = {
                "label": lbl,
                "tone": normalize_tone(mk.get("tone"), default="accent"),
            }
            if "index" in mk and mk["index"] is not None:
                mrec["index"] = max(0, min(len(candles_out) - 1, to_int(mk.get("index"), 0)))
            mt = sanitize_single_line(mk.get("time") or mk.get("t") or "", 24)
            if mt:
                mrec["time"] = mt
            mk_out.append(mrec)
        if mk_out:
            out["markers"] = mk_out

    return out

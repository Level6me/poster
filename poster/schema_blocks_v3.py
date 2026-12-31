"""Blocks v3 normalizers: 16 rich native block components (market, charts, dev/ops, life & media)."""
from __future__ import annotations

from typing import Any, Callable

VALID_CHECKLIST_STATUSES: tuple[str, ...] = ("done", "pending", "failed", "skipped")
VALID_DIFF_KINDS: tuple[str, ...] = ("context", "add", "remove", "hunk")
VALID_COLOR_SCHEMES: tuple[str, ...] = ("us", "cn")

BLOCKS_V3_TYPES: tuple[str, ...] = (
    "ticker_strip",
    "order_book",
    "allocation",
    "radar",
    "spark_list",
    "waterfall",
    "bullet",
    "checklist",
    "diff",
    "code",
    "kv_grid",
    "weather",
    "flight",
    "calendar_grid",
    "link_card",
    "badges",
)

BLOCKS_V3_TYPE_ALIASES: dict[str, str] = {
    "ticker": "ticker_strip",
    "quote_strip": "ticker_strip",
    "depth": "order_book",
    "orderbook": "order_book",
    "portfolio": "allocation",
    "holdings": "allocation",
    "spider": "radar",
    "sparklines": "spark_list",
    "trend_list": "spark_list",
    "bridge": "waterfall",
    "target_bars": "bullet",
    "todo": "checklist",
    "tasks": "checklist",
    "code_diff": "diff",
    "patch": "diff",
    "snippet": "code",
    "properties": "kv_grid",
    "attributes": "kv_grid",
    "forecast": "weather",
    "itinerary": "flight",
    "trip": "flight",
    "boarding_pass": "flight",
    "schedule": "calendar_grid",
    "habit_calendar": "calendar_grid",
    "bookmark": "link_card",
    "embed": "link_card",
    "preview_card": "link_card",
    "tags": "badges",
    "chips": "badges",
    "pills": "badges",
}

BLOCKS_V3_FIELD_ALIASES: dict[str, dict[str, list[str]]] = {
    "ticker_strip": {"items": ["tickers", "quotes"]},
    "order_book": {"bids": ["buy"], "asks": ["sell"]},
    "allocation": {"items": ["holdings", "assets"]},
    "radar": {"axes": ["labels", "dimensions"], "series": ["datasets"]},
    "spark_list": {"items": ["rows", "metrics"]},
    "waterfall": {"items": ["steps", "bars"]},
    "bullet": {"items": ["targets", "bars"]},
    "checklist": {"items": ["tasks", "todos"]},
    "diff": {"lines": ["hunks", "rows"], "text": ["patch", "unified"]},
    "code": {"code": ["text", "content", "source"], "language": ["lang"]},
    "kv_grid": {"items": ["fields", "properties"]},
    "weather": {"forecast": ["hourly", "daily"]},
    "flight": {"from_code": ["origin", "from"], "to_code": ["destination", "to"]},
    "calendar_grid": {"days": ["cells", "items"]},
    "link_card": {"url": ["href", "link"], "description": ["desc", "summary"]},
    "badges": {"items": ["tags", "chips"]},
}

BLOCKS_V3_LIMITS: dict[str, dict[str, int]] = {
    "ticker_strip": {"max_items": 16, "max_sparkline": 24},
    "order_book": {"max_levels": 12},
    "allocation": {"max_items": 16},
    "radar": {"max_axes": 8, "max_series": 3},
    "spark_list": {"max_items": 16, "max_points": 32},
    "waterfall": {"max_items": 12},
    "bullet": {"max_items": 10},
    "checklist": {"max_items": 30},
    "diff": {"max_lines": 80},
    "code": {"max_chars": 8000, "max_lines": 120},
    "kv_grid": {"max_items": 24},
    "weather": {"max_forecast": 10, "max_metrics": 6},
    "flight": {"max_meta": 6},
    "calendar_grid": {"max_days": 42, "max_events": 8},
    "link_card": {"max_meta": 4, "description": 280},
    "badges": {"max_items": 24},
}

BLOCKS_V3_RENDERER_MAP: dict[str, dict[str, str]] = {
    "ticker_strip": {"web_css_class": "v3-ticker-strip", "ios_view": "TickerStripBlockView"},
    "order_book": {"web_css_class": "v3-order-book", "ios_view": "OrderBookBlockView"},
    "allocation": {"web_css_class": "v3-allocation", "ios_view": "AllocationBlockView"},
    "radar": {"web_css_class": "v3-radar", "ios_view": "RadarBlockView"},
    "spark_list": {"web_css_class": "v3-spark-list", "ios_view": "SparkListBlockView"},
    "waterfall": {"web_css_class": "v3-waterfall", "ios_view": "WaterfallBlockView"},
    "bullet": {"web_css_class": "v3-bullet", "ios_view": "BulletBlockView"},
    "checklist": {"web_css_class": "v3-checklist", "ios_view": "ChecklistBlockView"},
    "diff": {"web_css_class": "v3-diff", "ios_view": "DiffBlockView"},
    "code": {"web_css_class": "v3-code", "ios_view": "CodeBlockView"},
    "kv_grid": {"web_css_class": "v3-kv-grid", "ios_view": "KVGridBlockView"},
    "weather": {"web_css_class": "v3-weather", "ios_view": "WeatherBlockView"},
    "flight": {"web_css_class": "v3-flight", "ios_view": "FlightBlockView"},
    "calendar_grid": {"web_css_class": "v3-calendar-grid", "ios_view": "CalendarGridBlockView"},
    "link_card": {"web_css_class": "v3-link-card", "ios_view": "LinkCardBlockView"},
    "badges": {"web_css_class": "v3-badges", "ios_view": "BadgesBlockView"},
}


def build_blocks_v3_specs() -> dict[str, dict[str, Any]]:
    specs: dict[str, dict[str, Any]] = {
        "ticker_strip": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "color_scheme", "compact_mode"],
            "color_schemes": list(VALID_COLOR_SCHEMES),
        },
        "order_book": {
            "required": ["type"],
            "optional": [
                "id", "display", "surface", "full_preview", "symbol", "currency",
                "mid_price", "spread", "color_scheme", "bids", "asks", "max_levels",
            ],
            "color_schemes": list(VALID_COLOR_SCHEMES),
        },
        "allocation": {
            "required": ["type", "items"],
            "optional": [
                "id", "display", "surface", "full_preview", "title",
                "total_value", "total_pnl", "total_pnl_pct", "currency", "color_scheme",
            ],
            "color_schemes": list(VALID_COLOR_SCHEMES),
        },
        "radar": {
            "required": ["type", "axes", "series"],
            "optional": ["id", "display", "surface", "full_preview", "title", "max_value", "height"],
        },
        "spark_list": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "title", "color_scheme"],
        },
        "waterfall": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "title", "unit", "height", "color_scheme"],
        },
        "bullet": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "title"],
        },
        "checklist": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "title", "show_progress"],
            "item_statuses": list(VALID_CHECKLIST_STATUSES),
        },
        "diff": {
            "required": ["type"],
            "optional": [
                "id", "display", "surface", "full_preview", "title", "filename",
                "additions", "deletions", "lines", "text",
            ],
            "line_kinds": list(VALID_DIFF_KINDS),
        },
        "code": {
            "required": ["type", "code"],
            "optional": [
                "id", "display", "surface", "full_preview", "title",
                "language", "show_line_numbers", "copyable", "max_lines",
            ],
        },
        "kv_grid": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "title", "columns"],
        },
        "weather": {
            "required": ["type", "temp"],
            "optional": [
                "id", "display", "surface", "full_preview", "location", "condition",
                "icon", "feels_like", "high", "low", "unit", "aqi", "tone", "metrics", "forecast",
            ],
        },
        "flight": {
            "required": ["type", "from_code", "to_code"],
            "optional": [
                "id", "display", "surface", "full_preview", "carrier", "flight_no",
                "from_name", "to_name", "depart_time", "arrive_time", "duration",
                "status", "tone", "progress", "gate", "seat", "terminal", "meta",
            ],
        },
        "calendar_grid": {
            "required": ["type", "days"],
            "optional": [
                "id", "display", "surface", "full_preview", "title",
                "month_label", "weekdays", "events", "tone",
            ],
        },
        "link_card": {
            "required": ["type", "title", "url"],
            "optional": [
                "id", "display", "surface", "full_preview", "description",
                "site", "icon", "image", "meta", "tone",
            ],
        },
        "badges": {
            "required": ["type", "items"],
            "optional": ["id", "display", "surface", "full_preview", "title"],
        },
    }
    for btype, spec in specs.items():
        spec["field_aliases"] = BLOCKS_V3_FIELD_ALIASES[btype]
        spec["renderers"] = BLOCKS_V3_RENDERER_MAP[btype]
        spec["limits"] = BLOCKS_V3_LIMITS[btype]
        spec["widget_supported"] = False
    return specs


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


def _float_list(raw: Any, max_len: int) -> list[float]:
    if not isinstance(raw, list):
        return []
    out: list[float] = []
    for x in raw[:max_len]:
        v = _to_float(x)
        if v is not None:
            out.append(round(v, 4))
    return out


def normalize_block_v3(
    btype: str,
    blk: dict[str, Any],
    *,
    default_tone: str,
    sanitize_single_line: Callable[[Any, int], str],
    sanitize_multiline: Callable[[Any, int], str],
    to_scalar_str: Callable[[Any, str], str],
    to_int: Callable[[Any, int], int],
    to_bool: Callable[[Any, bool], bool],
    normalize_tone: Callable[..., str],
    safe_http_url: Callable[..., str],
    safe_media_url: Callable[[Any], str],
) -> dict[str, Any] | None:
    """Normalize one of the 16 Blocks v3 types."""

    if btype == "ticker_strip":
        raw_items = blk.get("items") or blk.get("tickers") or blk.get("quotes")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["ticker_strip"]["max_items"]]:
            if not isinstance(it, dict):
                continue
            sym = sanitize_single_line(it.get("symbol") or it.get("label") or "", 20)
            price = sanitize_single_line(to_scalar_str(it.get("price") if it.get("price") is not None else it.get("value"), ""), 24)
            if not sym or not price:
                continue
            entry: dict[str, Any] = {"symbol": sym, "price": price}
            name = sanitize_single_line(it.get("name") or "", 32)
            if name:
                entry["name"] = name
            pct = _to_float(it.get("change_pct") if it.get("change_pct") is not None else it.get("pct"))
            if pct is not None:
                entry["change_pct"] = round(pct, 3)
            delta = sanitize_single_line(it.get("delta") or it.get("change") or "", 20)
            if delta:
                entry["delta"] = delta
            if it.get("tone"):
                entry["tone"] = normalize_tone(it.get("tone"), default=default_tone)
            sp = _float_list(it.get("sparkline"), BLOCKS_V3_LIMITS["ticker_strip"]["max_sparkline"])
            if len(sp) >= 2:
                entry["sparkline"] = sp
            items.append(entry)
        if not items:
            return None
        scheme = sanitize_single_line(blk.get("color_scheme") or "us", 8).lower()
        return {
            "type": "ticker_strip",
            "color_scheme": scheme if scheme in VALID_COLOR_SCHEMES else "us",
            "items": items,
        }

    if btype == "order_book":
        raw_bids = blk.get("bids") if isinstance(blk.get("bids"), list) else (blk.get("buy") if isinstance(blk.get("buy"), list) else [])
        raw_asks = blk.get("asks") if isinstance(blk.get("asks"), list) else (blk.get("sell") if isinstance(blk.get("sell"), list) else [])
        max_lv = max(1, min(BLOCKS_V3_LIMITS["order_book"]["max_levels"], to_int(blk.get("max_levels"), 5)))

        def _norm_levels(raw_list: list[Any]) -> list[dict[str, Any]]:
            out_lv: list[dict[str, Any]] = []
            for lv in raw_list[:max_lv]:
                if isinstance(lv, (list, tuple)) and len(lv) >= 2:
                    p = _to_float(lv[0])
                    s = _to_float(lv[1])
                    if p is not None and s is not None and s >= 0:
                        out_lv.append({"price": round(p, 6), "size": round(s, 4)})
                elif isinstance(lv, dict):
                    p = _to_float(lv.get("price") if "price" in lv else lv.get("p"))
                    s = _to_float(lv.get("size") if "size" in lv else (lv.get("qty") if "qty" in lv else lv.get("amount")))
                    if p is not None and s is not None and s >= 0:
                        row: dict[str, Any] = {"price": round(p, 6), "size": round(s, 4)}
                        tot = _to_float(lv.get("total"))
                        if tot is not None and tot >= 0:
                            row["total"] = round(tot, 4)
                        out_lv.append(row)
            return out_lv

        bids = _norm_levels(raw_bids)
        asks = _norm_levels(raw_asks)
        if not bids and not asks:
            return None
        scheme = sanitize_single_line(blk.get("color_scheme") or "us", 8).lower()
        out: dict[str, Any] = {
            "type": "order_book",
            "color_scheme": scheme if scheme in VALID_COLOR_SCHEMES else "us",
            "bids": bids,
            "asks": asks,
        }
        sym = sanitize_single_line(blk.get("symbol") or "", 24)
        if sym:
            out["symbol"] = sym
        cur = sanitize_single_line(blk.get("currency") or "", 8)
        if cur:
            out["currency"] = cur
        mid = sanitize_single_line(to_scalar_str(blk.get("mid_price"), ""), 24)
        if mid:
            out["mid_price"] = mid
        spread = sanitize_single_line(to_scalar_str(blk.get("spread"), ""), 24)
        if spread:
            out["spread"] = spread
        return out

    if btype == "allocation":
        raw_items = blk.get("items") or blk.get("holdings") or blk.get("assets")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["allocation"]["max_items"]]:
            if not isinstance(it, dict):
                continue
            label = sanitize_single_line(it.get("symbol") or it.get("label") or it.get("name") or "", 28)
            if not label:
                continue
            w = _to_float(it.get("weight") if it.get("weight") is not None else it.get("pct"))
            val = sanitize_single_line(to_scalar_str(it.get("value"), ""), 28)
            if w is None and not val:
                continue
            row = {"symbol": label, "weight": round(max(0.0, w or 0.0), 3), "tone": normalize_tone(it.get("tone"), default=default_tone)}
            name = sanitize_single_line(it.get("name") or "", 36)
            if name and name != label:
                row["name"] = name
            if val:
                row["value"] = val
            pnl = sanitize_single_line(to_scalar_str(it.get("pnl"), ""), 24)
            if pnl:
                row["pnl"] = pnl
            pnl_pct = _to_float(it.get("pnl_pct"))
            if pnl_pct is not None:
                row["pnl_pct"] = round(pnl_pct, 3)
            items.append(row)
        if not items:
            return None
        scheme = sanitize_single_line(blk.get("color_scheme") or "us", 8).lower()
        out = {
            "type": "allocation",
            "color_scheme": scheme if scheme in VALID_COLOR_SCHEMES else "us",
            "items": items,
        }
        for k, lim in (("title", 48), ("total_value", 32), ("total_pnl", 28), ("total_pnl_pct", 16), ("currency", 8)):
            v = sanitize_single_line(to_scalar_str(blk.get(k), ""), lim)
            if v:
                out[k] = v
        return out

    if btype == "radar":
        raw_axes = blk.get("axes") or blk.get("labels") or blk.get("dimensions")
        raw_series = blk.get("series") or blk.get("datasets")
        if not isinstance(raw_axes, list) or not isinstance(raw_series, list):
            return None
        axes = [sanitize_single_line(a, 20) for a in raw_axes[: BLOCKS_V3_LIMITS["radar"]["max_axes"]] if sanitize_single_line(a, 20)]
        if len(axes) < 3:
            return None
        series = []
        for s in raw_series[: BLOCKS_V3_LIMITS["radar"]["max_series"]]:
            if not isinstance(s, dict):
                continue
            vals = _float_list(s.get("values"), len(axes))
            if len(vals) < 3:
                continue
            while len(vals) < len(axes):
                vals.append(0.0)
            series.append({
                "name": sanitize_single_line(s.get("name") or s.get("label") or "", 24),
                "values": [max(0.0, v) for v in vals],
                "tone": normalize_tone(s.get("tone"), default=default_tone),
            })
        if not series:
            return None
        max_val = _to_float(blk.get("max_value"))
        if max_val is None or max_val <= 0:
            max_val = max((max(s["values"]) for s in series), default=100.0) or 100.0
        out = {
            "type": "radar",
            "axes": axes,
            "series": series,
            "max_value": round(max_val, 4),
            "height": max(130, min(320, to_int(blk.get("height"), 190))),
        }
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        return out

    if btype == "spark_list":
        raw_items = blk.get("items") or blk.get("rows") or blk.get("metrics")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["spark_list"]["max_items"]]:
            if not isinstance(it, dict):
                continue
            label = sanitize_single_line(it.get("label") or it.get("name") or "", 40)
            val = sanitize_single_line(to_scalar_str(it.get("value"), ""), 28)
            if not label or not val:
                continue
            row = {
                "label": label,
                "value": val,
                "tone": normalize_tone(it.get("tone"), default=default_tone),
            }
            sub = sanitize_single_line(it.get("subtitle") or it.get("sub") or "", 40)
            if sub:
                row["subtitle"] = sub
            delta = sanitize_single_line(it.get("delta") or "", 20)
            if delta:
                row["delta"] = delta
            vals = _float_list(it.get("values") or it.get("sparkline"), BLOCKS_V3_LIMITS["spark_list"]["max_points"])
            if len(vals) >= 2:
                row["values"] = vals
            items.append(row)
        if not items:
            return None
        out = {"type": "spark_list", "items": items}
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        return out

    if btype == "waterfall":
        raw_items = blk.get("items") or blk.get("steps") or blk.get("bars")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["waterfall"]["max_items"]]:
            if not isinstance(it, dict):
                continue
            label = sanitize_single_line(it.get("label") or "", 24)
            v = _to_float(it.get("value"))
            if not label or v is None:
                continue
            row: dict[str, Any] = {"label": label, "value": round(v, 4)}
            if to_bool(it.get("is_total"), False):
                row["is_total"] = True
            if it.get("tone"):
                row["tone"] = normalize_tone(it.get("tone"), default=default_tone)
            disp = sanitize_single_line(it.get("display_value") or "", 20)
            if disp:
                row["display_value"] = disp
            items.append(row)
        if not items:
            return None
        scheme = sanitize_single_line(blk.get("color_scheme") or "us", 8).lower()
        out = {
            "type": "waterfall",
            "color_scheme": scheme if scheme in VALID_COLOR_SCHEMES else "us",
            "height": max(120, min(280, to_int(blk.get("height"), 168))),
            "items": items,
        }
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        unit = sanitize_single_line(blk.get("unit") or "", 12)
        if unit:
            out["unit"] = unit
        return out

    if btype == "bullet":
        raw_items = blk.get("items") or blk.get("targets") or blk.get("bars")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["bullet"]["max_items"]]:
            if not isinstance(it, dict):
                continue
            label = sanitize_single_line(it.get("label") or "", 40)
            val = _to_float(it.get("value"))
            if not label or val is None:
                continue
            target = _to_float(it.get("target"))
            mx = _to_float(it.get("max"))
            if mx is None or mx <= 0:
                mx = max(abs(val), abs(target or 0.0), 100.0)
            row: dict[str, Any] = {
                "label": label,
                "value": round(max(0.0, val), 4),
                "max": round(mx, 4),
                "tone": normalize_tone(it.get("tone"), default=default_tone),
            }
            if target is not None and target >= 0:
                row["target"] = round(target, 4)
            ranges = _float_list(it.get("ranges"), 3)
            if ranges:
                row["ranges"] = sorted(max(0.0, r) for r in ranges)
            for k, lim in (("unit", 12), ("subtitle", 40), ("display_value", 24)):
                s = sanitize_single_line(it.get(k) or "", lim)
                if s:
                    row[k] = s
            items.append(row)
        if not items:
            return None
        out = {"type": "bullet", "items": items}
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        return out

    if btype == "checklist":
        raw_items = blk.get("items") or blk.get("tasks") or blk.get("todos")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["checklist"]["max_items"]]:
            if isinstance(it, str):
                lbl = sanitize_single_line(it, 120)
                if lbl:
                    items.append({"label": lbl, "status": "pending"})
                continue
            if not isinstance(it, dict):
                continue
            lbl = sanitize_single_line(it.get("label") or it.get("title") or it.get("text") or "", 120)
            if not lbl:
                continue
            st = sanitize_single_line(it.get("status") or "", 16).lower()
            if st not in VALID_CHECKLIST_STATUSES:
                st = "done" if to_bool(it.get("checked") if "checked" in it else it.get("done"), False) else "pending"
            row: dict[str, Any] = {"label": lbl, "status": st}
            note = sanitize_single_line(it.get("note") or it.get("detail") or "", 100)
            if note:
                row["note"] = note
            badge = sanitize_single_line(it.get("badge") or it.get("tag") or "", 24)
            if badge:
                row["badge"] = badge
            if it.get("tone"):
                row["tone"] = normalize_tone(it.get("tone"), default=default_tone)
            items.append(row)
        if not items:
            return None
        out = {
            "type": "checklist",
            "show_progress": to_bool(blk.get("show_progress"), True),
            "items": items,
        }
        title = sanitize_single_line(blk.get("title") or "", 64)
        if title:
            out["title"] = title
        return out

    if btype == "diff":
        lines_out: list[dict[str, Any]] = []
        raw_lines = blk.get("lines") or blk.get("hunks") or blk.get("rows")
        max_l = BLOCKS_V3_LIMITS["diff"]["max_lines"]
        if isinstance(raw_lines, list):
            for ln in raw_lines[:max_l]:
                if isinstance(ln, str):
                    txt = ln.rstrip("\r\n")[:240]
                    if txt.startswith("@@"):
                        kind = "hunk"
                    elif txt.startswith("+"):
                        kind = "add"
                        txt = txt[1:]
                    elif txt.startswith("-"):
                        kind = "remove"
                        txt = txt[1:]
                    else:
                        kind = "context"
                        if txt.startswith(" "):
                            txt = txt[1:]
                    lines_out.append({"kind": kind, "text": txt})
                elif isinstance(ln, dict):
                    kind = sanitize_single_line(ln.get("kind") or "context", 12).lower()
                    if kind not in VALID_DIFF_KINDS:
                        kind = "context"
                    txt = str(ln.get("text") or "").replace("\r", "").replace("\n", " ")[:240]
                    row: dict[str, Any] = {"kind": kind, "text": txt}
                    for nk in ("old_no", "new_no"):
                        if ln.get(nk) is not None:
                            row[nk] = max(0, to_int(ln.get(nk), 0))
                    lines_out.append(row)
        elif isinstance(blk.get("text") or blk.get("patch") or blk.get("unified"), str):
            raw_txt = str(blk.get("text") or blk.get("patch") or blk.get("unified"))
            for raw_ln in raw_txt.splitlines()[:max_l]:
                t = raw_ln[:240]
                if t.startswith("@@"):
                    lines_out.append({"kind": "hunk", "text": t})
                elif t.startswith("+") and not t.startswith("+++"):
                    lines_out.append({"kind": "add", "text": t[1:]})
                elif t.startswith("-") and not t.startswith("---"):
                    lines_out.append({"kind": "remove", "text": t[1:]})
                else:
                    lines_out.append({"kind": "context", "text": t[1:] if t.startswith(" ") else t})
        if not lines_out:
            return None
        adds = blk.get("additions")
        dels = blk.get("deletions")
        out = {
            "type": "diff",
            "additions": to_int(adds, sum(1 for x in lines_out if x["kind"] == "add")),
            "deletions": to_int(dels, sum(1 for x in lines_out if x["kind"] == "remove")),
            "lines": lines_out,
        }
        fn = sanitize_single_line(blk.get("filename") or blk.get("title") or "", 120)
        if fn:
            out["filename"] = fn
        return out

    if btype == "code":
        raw_code = blk.get("code") if blk.get("code") is not None else (blk.get("text") if blk.get("text") is not None else (blk.get("content") or blk.get("source")))
        if raw_code is None:
            return None
        code_txt = sanitize_multiline(raw_code, BLOCKS_V3_LIMITS["code"]["max_chars"])
        if not code_txt:
            return None
        code_lines = code_txt.splitlines()[: BLOCKS_V3_LIMITS["code"]["max_lines"]]
        code_txt = "\n".join(code_lines)
        out = {
            "type": "code",
            "code": code_txt,
            "show_line_numbers": to_bool(blk.get("show_line_numbers"), True),
            "copyable": to_bool(blk.get("copyable"), True),
        }
        lang = sanitize_single_line(blk.get("language") or blk.get("lang") or "", 24).lower()
        if lang:
            out["language"] = lang
        title = sanitize_single_line(blk.get("title") or "", 64)
        if title:
            out["title"] = title
        return out

    if btype == "kv_grid":
        raw_items = blk.get("items") or blk.get("fields") or blk.get("properties")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["kv_grid"]["max_items"]]:
            if not isinstance(it, dict):
                continue
            k = sanitize_single_line(it.get("label") or it.get("key") or "", 40)
            v = sanitize_single_line(to_scalar_str(it.get("value"), ""), 120)
            if not k or not v:
                continue
            row = {"label": k, "value": v}
            if it.get("tone"):
                row["tone"] = normalize_tone(it.get("tone"), default="neutral")
            ic = sanitize_single_line(it.get("icon") or "", 32)
            if ic:
                row["icon"] = ic
            if to_bool(it.get("copyable"), False):
                row["copyable"] = True
            if to_bool(it.get("mono"), False):
                row["mono"] = True
            items.append(row)
        if not items:
            return None
        cols = max(1, min(3, to_int(blk.get("columns"), 2)))
        out = {"type": "kv_grid", "columns": cols, "items": items}
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        return out

    if btype == "weather":
        temp = sanitize_single_line(to_scalar_str(blk.get("temp"), ""), 16)
        if not temp:
            return None
        out = {
            "type": "weather",
            "temp": temp,
            "unit": sanitize_single_line(blk.get("unit") or "°C", 8) or "°C",
            "tone": normalize_tone(blk.get("tone"), default=default_tone),
        }
        for k, lim in (("location", 48), ("condition", 32), ("icon", 40), ("feels_like", 16), ("high", 16), ("low", 16), ("aqi", 24)):
            v = sanitize_single_line(to_scalar_str(blk.get(k), ""), lim)
            if v:
                out[k] = v
        raw_m = blk.get("metrics")
        if isinstance(raw_m, list):
            ms = []
            for m in raw_m[: BLOCKS_V3_LIMITS["weather"]["max_metrics"]]:
                if isinstance(m, dict):
                    ml = sanitize_single_line(m.get("label") or "", 20)
                    mv = sanitize_single_line(to_scalar_str(m.get("value"), ""), 24)
                    if ml and mv:
                        ms.append({"label": ml, "value": mv})
            if ms:
                out["metrics"] = ms
        raw_fc = blk.get("forecast") or blk.get("hourly") or blk.get("daily")
        if isinstance(raw_fc, list):
            fc = []
            for f in raw_fc[: BLOCKS_V3_LIMITS["weather"]["max_forecast"]]:
                if isinstance(f, dict):
                    fl = sanitize_single_line(f.get("label") or f.get("time") or "", 16)
                    ft = sanitize_single_line(to_scalar_str(f.get("temp") if f.get("temp") is not None else f.get("high"), ""), 16)
                    if fl and ft:
                        row = {"label": fl, "temp": ft}
                        if f.get("low") is not None:
                            lo = sanitize_single_line(to_scalar_str(f.get("low"), ""), 16)
                            if lo:
                                row["low"] = lo
                        if f.get("icon"):
                            row["icon"] = sanitize_single_line(f.get("icon"), 40)
                        if f.get("pop"):
                            row["pop"] = sanitize_single_line(to_scalar_str(f.get("pop"), ""), 12)
                        fc.append(row)
            if fc:
                out["forecast"] = fc
        return out

    if btype == "flight":
        fc = sanitize_single_line(blk.get("from_code") or blk.get("origin") or blk.get("from") or "", 16).upper()
        tc = sanitize_single_line(blk.get("to_code") or blk.get("destination") or blk.get("to") or "", 16).upper()
        if not fc or not tc:
            return None
        out = {
            "type": "flight",
            "from_code": fc,
            "to_code": tc,
            "tone": normalize_tone(blk.get("tone"), default=default_tone),
        }
        for k, lim in (
            ("carrier", 32), ("flight_no", 20), ("from_name", 32), ("to_name", 32),
            ("depart_time", 24), ("arrive_time", 24), ("duration", 20),
            ("status", 28), ("gate", 16), ("seat", 16), ("terminal", 16),
        ):
            v = sanitize_single_line(to_scalar_str(blk.get(k), ""), lim)
            if v:
                out[k] = v
        prog = _to_float(blk.get("progress"))
        if prog is not None:
            out["progress"] = round(max(0.0, min(1.0, prog / 100.0 if prog > 1.0 else prog)), 3)
        raw_meta = blk.get("meta")
        if isinstance(raw_meta, list):
            ms = []
            for m in raw_meta[: BLOCKS_V3_LIMITS["flight"]["max_meta"]]:
                if isinstance(m, dict):
                    ml = sanitize_single_line(m.get("label") or "", 20)
                    mv = sanitize_single_line(to_scalar_str(m.get("value"), ""), 24)
                    if ml and mv:
                        ms.append({"label": ml, "value": mv})
            if ms:
                out["meta"] = ms
        return out

    if btype == "calendar_grid":
        raw_days = blk.get("days") or blk.get("cells") or blk.get("items")
        if not isinstance(raw_days, list):
            return None
        days = []
        for d in raw_days[: BLOCKS_V3_LIMITS["calendar_grid"]["max_days"]]:
            if isinstance(d, dict):
                lbl = sanitize_single_line(to_scalar_str(d.get("label") if d.get("label") is not None else d.get("day"), ""), 8)
                row: dict[str, Any] = {"label": lbl}
                if to_bool(d.get("today"), False):
                    row["today"] = True
                if to_bool(d.get("active") if "active" in d else d.get("marked"), False):
                    row["active"] = True
                if d.get("tone"):
                    row["tone"] = normalize_tone(d.get("tone"), default=default_tone)
                dots = max(0, min(3, to_int(d.get("dots"), 0)))
                if dots > 0:
                    row["dots"] = dots
                days.append(row)
            elif isinstance(d, (int, str)):
                days.append({"label": sanitize_single_line(str(d), 8)})
        if not days:
            return None
        out = {
            "type": "calendar_grid",
            "tone": normalize_tone(blk.get("tone"), default=default_tone),
            "days": days,
        }
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        ml = sanitize_single_line(blk.get("month_label") or "", 24)
        if ml:
            out["month_label"] = ml
        raw_wd = blk.get("weekdays")
        if isinstance(raw_wd, list) and len(raw_wd) == 7:
            out["weekdays"] = [sanitize_single_line(w, 6) for w in raw_wd]
        raw_ev = blk.get("events")
        if isinstance(raw_ev, list):
            evs = []
            for e in raw_ev[: BLOCKS_V3_LIMITS["calendar_grid"]["max_events"]]:
                if isinstance(e, dict):
                    el = sanitize_single_line(e.get("title") or e.get("label") or "", 64)
                    if el:
                        er: dict[str, Any] = {"title": el}
                        dt = sanitize_single_line(e.get("date") or e.get("time") or "", 24)
                        if dt:
                            er["date"] = dt
                        if e.get("tone"):
                            er["tone"] = normalize_tone(e.get("tone"), default=default_tone)
                        evs.append(er)
            if evs:
                out["events"] = evs
        return out

    if btype == "link_card":
        title = sanitize_single_line(blk.get("title") or "", 120)
        url = safe_http_url(blk.get("url") or blk.get("href") or blk.get("link"), allow_private=True)
        if not title or not url:
            return None
        out = {
            "type": "link_card",
            "title": title,
            "url": url,
            "tone": normalize_tone(blk.get("tone"), default=default_tone),
        }
        desc = sanitize_single_line(blk.get("description") or blk.get("desc") or blk.get("summary") or "", BLOCKS_V3_LIMITS["link_card"]["description"])
        if desc:
            out["description"] = desc
        site = sanitize_single_line(blk.get("site") or "", 48)
        if site:
            out["site"] = site
        icon = sanitize_single_line(blk.get("icon") or "", 40)
        if icon:
            out["icon"] = icon
        img = safe_media_url(blk.get("image"))
        if img:
            out["image"] = img
        raw_meta = blk.get("meta")
        if isinstance(raw_meta, list):
            ms = [sanitize_single_line(x, 28) for x in raw_meta[: BLOCKS_V3_LIMITS["link_card"]["max_meta"]] if sanitize_single_line(x, 28)]
            if ms:
                out["meta"] = ms
        return out

    if btype == "badges":
        raw_items = blk.get("items") or blk.get("tags") or blk.get("chips")
        if not isinstance(raw_items, list):
            return None
        items = []
        for it in raw_items[: BLOCKS_V3_LIMITS["badges"]["max_items"]]:
            if isinstance(it, str):
                lbl = sanitize_single_line(it, 32)
                if lbl:
                    items.append({"label": lbl, "tone": default_tone})
            elif isinstance(it, dict):
                lbl = sanitize_single_line(it.get("label") or it.get("text") or "", 32)
                if not lbl:
                    continue
                row: dict[str, Any] = {"label": lbl, "tone": normalize_tone(it.get("tone"), default=default_tone)}
                val = sanitize_single_line(to_scalar_str(it.get("value"), ""), 24)
                if val:
                    row["value"] = val
                ic = sanitize_single_line(it.get("icon") or "", 32)
                if ic:
                    row["icon"] = ic
                items.append(row)
        if not items:
            return None
        out = {"type": "badges", "items": items}
        title = sanitize_single_line(blk.get("title") or "", 48)
        if title:
            out["title"] = title
        return out

    return None

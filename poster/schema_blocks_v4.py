"""Blocks v4 normalizers: 62 cross-industry native block components across 11 domains (v1.10.0)."""
from __future__ import annotations

from typing import Any, Callable

# 62 canonical Blocks v4 types (11 industries)
BLOCKS_V4_TYPES: tuple[str, ...] = (
    # 1. Finance / Quant / Crypto / Personal Finance (7)
    "trade_tape",
    "position_card",
    "market_breadth",
    "funding_rate",
    "receipt",
    "budget_envelope",
    "earnings_event",
    # 2. AI / LLM / Agent / MLOps (6)
    "token_usage",
    "agent_trace",
    "model_arena",
    "eval_matrix",
    "training_loss",
    "chat_preview",
    # 3. Ops / Cloud Native / Security / DevOps (7)
    "topology",
    "gantt",
    "alert_banner",
    "cert_expiry",
    "pr_card",
    "quota_bars",
    "incident_card",
    # 4. Advanced Data Visualization (7)
    "treemap",
    "funnel",
    "scatter",
    "sankey",
    "boxplot",
    "year_heatmap",
    "mirror_bar",
    # 5. E-Commerce / Logistics / Supply Chain (5)
    "package_tracker",
    "order_card",
    "price_history",
    "inventory_grid",
    "coupon_pass",
    # 6. Smart Home / IoT / Energy / EV (6)
    "thermostat",
    "energy_flow",
    "battery_pack",
    "vehicle_status",
    "camera_snapshot",
    "sensor_strip",
    # 7. Health / Medical / Fitness (5)
    "vitals_card",
    "sleep_stages",
    "workout_summary",
    "medication_tracker",
    "nutrition_macros",
    # 8. Sports / Esports / Media / Entertainment (5)
    "scoreboard",
    "audio_player",
    "video_card",
    "rating_summary",
    "leaderboard",
    # 9. Travel / Map / Local Life (4)
    "map_pin",
    "transit_route",
    "hotel_booking",
    "ticket_qr",
    # 10. Work / Social / Approval / Education (6)
    "approval_card",
    "meeting_card",
    "poll_results",
    "social_post",
    "flashcard",
    "kanban_mini",
    # 11. Security / Files / Editorial & Hero (4)
    "otp_code",
    "file_attachment",
    "quote",
    "banner",
)

BLOCKS_V4_TYPE_ALIASES: dict[str, str] = {
    "tape": "trade_tape",
    "trades": "trade_tape",
    "position": "position_card",
    "futures": "position_card",
    "breadth": "market_breadth",
    "fear_greed": "market_breadth",
    "funding": "funding_rate",
    "invoice": "receipt",
    "bill": "receipt",
    "budget": "budget_envelope",
    "earnings": "earnings_event",
    "dividend": "earnings_event",
    "llm_usage": "token_usage",
    "tokens": "token_usage",
    "trace_tree": "agent_trace",
    "tool_calls": "agent_trace",
    "arena": "model_arena",
    "confusion_matrix": "eval_matrix",
    "loss_curve": "training_loss",
    "chat": "chat_preview",
    "conversation": "chat_preview",
    "service_map": "topology",
    "pipeline_gantt": "gantt",
    "trace_waterfall": "gantt",
    "alert": "alert_banner",
    "ssl_expiry": "cert_expiry",
    "pull_request": "pr_card",
    "release_card": "pr_card",
    "quotas": "quota_bars",
    "postmortem": "incident_card",
    "incident": "incident_card",
    "tree_map": "treemap",
    "conversion": "funnel",
    "bubble": "scatter",
    "flow": "sankey",
    "box_plot": "boxplot",
    "contrib_heatmap": "year_heatmap",
    "comparison_bar": "mirror_bar",
    "express": "package_tracker",
    "shipment": "package_tracker",
    "order": "order_card",
    "price_trend": "price_history",
    "inventory": "inventory_grid",
    "sku_stock": "inventory_grid",
    "coupon": "coupon_pass",
    "voucher": "coupon_pass",
    "hvac": "thermostat",
    "solar_flow": "energy_flow",
    "batteries": "battery_pack",
    "ev_status": "vehicle_status",
    "car_status": "vehicle_status",
    "cctv": "camera_snapshot",
    "sensors": "sensor_strip",
    "vitals": "vitals_card",
    "sleep": "sleep_stages",
    "workout": "workout_summary",
    "medication": "medication_tracker",
    "macros": "nutrition_macros",
    "match_score": "scoreboard",
    "audio": "audio_player",
    "podcast": "audio_player",
    "video": "video_card",
    "ratings": "rating_summary",
    "ranking": "leaderboard",
    "location": "map_pin",
    "map": "map_pin",
    "transit": "transit_route",
    "hotel": "hotel_booking",
    "qr_ticket": "ticket_qr",
    "pass_qr": "ticket_qr",
    "approval": "approval_card",
    "meeting": "meeting_card",
    "poll": "poll_results",
    "tweet": "social_post",
    "post": "social_post",
    "vocab_card": "flashcard",
    "kanban": "kanban_mini",
    "otp": "otp_code",
    "verification_code": "otp_code",
    "file": "file_attachment",
    "attachment": "file_attachment",
    "blockquote": "quote",
    "hero_banner": "banner",
}

BLOCKS_V4_TIER2: tuple[str, ...] = (
    "position_card", "market_breadth", "budget_envelope", "token_usage",
    "alert_banner", "package_tracker", "thermostat", "battery_pack",
    "vehicle_status", "vitals_card", "scoreboard", "meeting_card",
    "otp_code", "banner",
)
BLOCKS_V4_TIER3: tuple[str, ...] = (
    "receipt", "earnings_event", "pr_card", "incident_card", "order_card",
    "coupon_pass", "workout_summary", "medication_tracker", "hotel_booking",
    "approval_card", "social_post", "file_attachment", "quote",
)
BLOCKS_V4_TIER4: tuple[str, ...] = tuple(
    t for t in BLOCKS_V4_TYPES if t not in set(BLOCKS_V4_TIER2) and t not in set(BLOCKS_V4_TIER3)
)

BLOCKS_V4_FIELD_ALIASES: dict[str, dict[str, list[str]]] = {t: {} for t in BLOCKS_V4_TYPES}
BLOCKS_V4_FIELD_ALIASES.update({
    "trade_tape": {"items": ["trades", "rows"]},
    "funding_rate": {"items": ["rates", "rows"]},
    "receipt": {"items": ["lines", "entries"]},
    "agent_trace": {"items": ["steps", "calls"]},
    "model_arena": {"items": ["models", "rows"]},
    "chat_preview": {"items": ["messages", "turns"]},
    "gantt": {"items": ["spans", "tasks"]},
    "cert_expiry": {"items": ["certs", "domains"]},
    "quota_bars": {"items": ["quotas", "resources"]},
    "treemap": {"items": ["nodes", "tiles"]},
    "funnel": {"items": ["stages", "steps"]},
    "scatter": {"points": ["items", "data"]},
    "sankey": {"links": ["edges", "flows"]},
    "boxplot": {"items": ["series", "groups"]},
    "year_heatmap": {"values": ["levels", "days"]},
    "mirror_bar": {"items": ["rows", "pairs"]},
    "package_tracker": {"items": ["events", "stops"]},
    "price_history": {"values": ["prices", "points"]},
    "inventory_grid": {"items": ["skus", "products"]},
    "battery_pack": {"items": ["devices", "cells"]},
    "sensor_strip": {"items": ["sensors", "readings"]},
    "vitals_card": {"items": ["metrics", "readings"]},
    "sleep_stages": {"items": ["stages", "segments"]},
    "medication_tracker": {"items": ["doses", "meds"]},
    "nutrition_macros": {"items": ["macros", "nutrients"]},
    "rating_summary": {"items": ["bars", "breakdown"]},
    "leaderboard": {"items": ["entries", "rows"]},
    "transit_route": {"items": ["legs", "steps"]},
    "poll_results": {"items": ["options", "choices"]},
    "kanban_mini": {"items": ["columns", "lanes"]},
})

BLOCKS_V4_LIMITS: dict[str, dict[str, int]] = {
    t: {"max_items": 24, "title": 96, "subtitle": 160} for t in BLOCKS_V4_TYPES
}
BLOCKS_V4_LIMITS["year_heatmap"] = {"max_values": 182}
BLOCKS_V4_LIMITS["scatter"] = {"max_points": 60}
BLOCKS_V4_LIMITS["sankey"] = {"max_links": 24}
BLOCKS_V4_LIMITS["price_history"] = {"max_values": 90}
BLOCKS_V4_LIMITS["eval_matrix"] = {"max_size": 8}
BLOCKS_V4_LIMITS["topology"] = {"max_nodes": 12, "max_edges": 20}


def _pascal_view_name(btype: str) -> str:
    return "".join(seg.capitalize() for seg in btype.split("_")) + "BlockView"


BLOCKS_V4_RENDERER_MAP: dict[str, dict[str, str]] = {
    t: {"web_css_class": f"v4-{t.replace('_', '-')}", "ios_view": _pascal_view_name(t)}
    for t in BLOCKS_V4_TYPES
}


def build_blocks_v4_specs() -> dict[str, dict[str, Any]]:
    specs: dict[str, dict[str, Any]] = {}
    common_opt = [
        "id", "display", "surface", "full_preview", "title", "subtitle",
        "value", "unit", "badge", "status", "tone", "icon", "url", "image",
        "code", "note", "footer", "color_scheme", "height", "progress",
        "metrics", "items", "tags", "values", "labels", "points", "nodes", "edges", "links",
    ]
    for t in BLOCKS_V4_TYPES:
        specs[t] = {
            "required": ["type"],
            "optional": common_opt,
            "field_aliases": BLOCKS_V4_FIELD_ALIASES[t],
            "renderers": BLOCKS_V4_RENDERER_MAP[t],
            "limits": BLOCKS_V4_LIMITS[t],
            "widget_supported": False,
        }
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


def _norm_floats(raw: Any, limit: int) -> list[float]:
    if not isinstance(raw, list):
        return []
    out: list[float] = []
    for v in raw[:limit]:
        f = _to_float(v)
        if f is not None:
            out.append(round(f, 4))
    return out


def _norm_strings(raw: Any, limit: int, max_len: int = 40) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for v in raw[:limit]:
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            s = str(v).replace("\r", " ").replace("\n", " ").strip()[:max_len]
            if s:
                out.append(s)
    return out


def _norm_rich_items(
    raw: Any,
    *,
    limit: int,
    default_tone: str,
    sanitize_single_line: Callable[[Any, int], str],
    to_scalar_str: Callable[[Any, str], str],
    to_bool: Callable[[Any, bool], bool],
    normalize_tone: Callable[..., str],
) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    items: list[dict[str, Any]] = []
    for it in raw[:limit]:
        if isinstance(it, (str, int, float)) and not isinstance(it, bool):
            lbl = sanitize_single_line(str(it), 96)
            if lbl:
                items.append({"label": lbl})
            continue
        if not isinstance(it, dict):
            continue
        row: dict[str, Any] = {}
        str_keys = (
            ("id", ("id",), 40),
            ("label", ("label", "title", "name", "symbol", "role", "author", "sku", "source", "from", "left_label"), 96),
            ("subtitle", ("subtitle", "sub", "detail", "note", "desc", "text", "content", "handle", "to", "target", "right_label"), 240),
            ("value", ("value", "price", "amount", "score", "rate", "temp", "time", "duration", "code"), 64),
            ("secondary", ("secondary", "size", "qty", "delta", "change", "unit", "extra", "right_value", "meta"), 64),
            ("status", ("status", "side", "state", "kind", "level", "stage"), 32),
            ("badge", ("badge", "tag", "rank", "gate", "seat", "line", "carrier"), 32),
            ("icon", ("icon", "avatar"), 48),
            ("timestamp", ("timestamp", "ts", "date", "expires_at"), 32),
        )
        for canon, cands, mlen in str_keys:
            for ck in cands:
                if ck in it and it[ck] is not None and not isinstance(it[ck], (dict, list, bool)):
                    val = sanitize_single_line(to_scalar_str(it[ck], ""), mlen)
                    if val:
                        row[canon] = val
                        break
        num_keys = (
            ("num", ("num", "weight", "percent", "pct", "count", "votes", "hours", "size_num", "current")),
            ("num2", ("num2", "max", "target_num", "limit", "right_num", "q3", "y", "end")),
            ("num3", ("num3", "min", "start", "q1", "x", "low")),
            ("num4", ("num4", "median", "q2", "high")),
            ("num5", ("num5", "p95", "p99", "whisker_high")),
        )
        for canon, cands in num_keys:
            for ck in cands:
                if ck in it and it[ck] is not None:
                    fv = _to_float(it[ck])
                    if fv is not None:
                        row[canon] = round(fv, 4)
                        break
        if it.get("tone"):
            row["tone"] = normalize_tone(it.get("tone"), default=default_tone)
        if "active" in it or "checked" in it or "highlight" in it:
            row["active"] = to_bool(it.get("active") if "active" in it else (it.get("checked") if "checked" in it else it.get("highlight")), False)
        sub_vals = _norm_floats(it.get("values") or it.get("sparkline"), 32)
        if sub_vals:
            row["values"] = sub_vals
        sub_tags = _norm_strings(it.get("tags") or it.get("cards"), 8, 48)
        if sub_tags:
            row["tags"] = sub_tags
        if row:
            items.append(row)
    return items


def normalize_block_v4(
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
    """Normalize any of the 62 Blocks v4 types into a clean, bounded canonical dict."""
    if btype not in BLOCKS_V4_TYPES:
        return None

    out: dict[str, Any] = {"type": btype}

    # Common top-level scalar fields
    scalar_map = (
        ("title", ("title", "name", "heading", "merchant", "question", "front", "symbol", "home_name", "location"), 120),
        ("subtitle", ("subtitle", "sub", "summary", "description", "desc", "answer", "back", "away_name", "address", "author", "carrier"), 280),
        ("value", ("value", "price", "total", "score", "temp", "code", "otp", "home_score", "rating", "duration", "distance"), 80),
        ("secondary_value", ("secondary_value", "away_score", "target_temp", "mark_price", "cost", "spent", "budget", "file_size", "eta"), 80),
        ("unit", ("unit", "currency", "period"), 20),
        ("delta", ("delta", "change", "change_pct", "roe", "pnl", "spread", "discount"), 48),
        ("status", ("status", "state", "mode", "severity", "verdict", "side", "phase"), 40),
        ("badge", ("badge", "tag", "level", "leverage", "league", "tracking_no", "confirmation", "branch", "ext"), 48),
        ("icon", ("icon", "avatar", "symbol_icon"), 48),
        ("note", ("note", "caption", "source", "citation", "example", "checksum", "seat", "gate", "room", "handle"), 240),
        ("footer", ("footer", "timestamp", "expires_in", "updated", "checkin", "checkout", "clock"), 120),
    )
    for canon, cands, mlen in scalar_map:
        for ck in cands:
            if ck in blk and blk[ck] is not None and not isinstance(blk[ck], (dict, list, bool)):
                val = sanitize_single_line(to_scalar_str(blk[ck], ""), mlen)
                if val:
                    out[canon] = val
                    break

    # Multiline body / quote / post / flashcard back text
    raw_body = blk.get("text") or blk.get("body") or blk.get("quote") or blk.get("content")
    if isinstance(raw_body, str) and raw_body.strip():
        out["text"] = sanitize_multiline(raw_body, 1600)

    # Tone & color scheme
    out["tone"] = normalize_tone(blk.get("tone"), default=default_tone)
    cs = sanitize_single_line(blk.get("color_scheme") or "", 8).lower()
    if cs in ("us", "cn"):
        out["color_scheme"] = cs

    # Safe URL & Media image
    raw_url = blk.get("url") or blk.get("href") or blk.get("link")
    if raw_url:
        u = safe_http_url(raw_url, allow_private=True)
        if u:
            out["url"] = u
    raw_img = blk.get("image") or blk.get("thumbnail") or blk.get("cover") or blk.get("snapshot")
    if raw_img:
        im = safe_media_url(raw_img)
        if im:
            out["image"] = im

    # Numeric fields (progress, height, coords, counts, etc.)
    for nk, cands in (
        ("progress", ("progress", "ratio", "soc", "percent")),
        ("num", ("num", "current", "input_tokens", "budget_total", "lat", "latitude", "min_price", "up_count")),
        ("num2", ("num2", "target", "output_tokens", "budget_spent", "lng", "lon", "longitude", "max_price", "down_count")),
        ("num3", ("num3", "cache_tokens", "flat_count", "additions", "likes", "rating_count", "liquidation_price")),
        ("num4", ("num4", "deletions", "reposts", "comments", "entry_price", "views")),
    ):
        for ck in cands:
            if ck in blk and blk[ck] is not None:
                fv = _to_float(blk[ck])
                if fv is not None:
                    if nk == "progress":
                        fv = max(0.0, min(1.0, fv / 100.0 if fv > 1.0 else fv))
                    out[nk] = round(fv, 6)
                    break

    if blk.get("height") is not None:
        out["height"] = max(100, min(320, to_int(blk.get("height"), 170)))

    # Structured collections (alias-aware)
    alias_items_keys = ["items"] + BLOCKS_V4_FIELD_ALIASES.get(btype, {}).get("items", [])
    raw_items = None
    for ik in alias_items_keys:
        if isinstance(blk.get(ik), list):
            raw_items = blk[ik]
            break
    if raw_items is not None:
        norm_it = _norm_rich_items(
            raw_items,
            limit=24,
            default_tone=out["tone"],
            sanitize_single_line=sanitize_single_line,
            to_scalar_str=to_scalar_str,
            to_bool=to_bool,
            normalize_tone=normalize_tone,
        )
        if norm_it:
            out["items"] = norm_it

    # Secondary metrics / key-value strip
    if isinstance(blk.get("metrics"), list):
        norm_m = _norm_rich_items(
            blk["metrics"],
            limit=12,
            default_tone=out["tone"],
            sanitize_single_line=sanitize_single_line,
            to_scalar_str=to_scalar_str,
            to_bool=to_bool,
            normalize_tone=normalize_tone,
        )
        if norm_m:
            out["metrics"] = norm_m

    # Tags / Labels
    tags = _norm_strings(blk.get("tags") or blk.get("labels"), 12, 36)
    if tags:
        out["tags"] = tags

    # Numeric series (`values` / `values2`) for price_history, year_heatmap, training_loss, audio_player
    raw_vals = blk.get("values") or blk.get("levels") or blk.get("prices") or blk.get("waveform") or blk.get("train_loss")
    vals = _norm_floats(raw_vals, 182)
    if vals:
        out["values"] = vals
    raw_vals2 = blk.get("values2") or blk.get("val_loss")
    vals2 = _norm_floats(raw_vals2, 90)
    if vals2:
        out["values2"] = vals2

    # 2D Matrix for eval_matrix
    if isinstance(blk.get("matrix"), list):
        mat: list[list[float]] = []
        for r in blk["matrix"][:8]:
            rf = _norm_floats(r, 8)
            if rf:
                mat.append(rf)
        if mat:
            out["matrix"] = mat

    # Points for scatter (x, y, r, label, tone)
    raw_pts = blk.get("points") or (blk.get("data") if btype == "scatter" else None)
    if isinstance(raw_pts, list):
        pts = []
        for p in raw_pts[:60]:
            if isinstance(p, dict):
                xv = _to_float(p.get("x"))
                yv = _to_float(p.get("y"))
                if xv is not None and yv is not None:
                    pr: dict[str, Any] = {"x": round(xv, 4), "y": round(yv, 4)}
                    rv = _to_float(p.get("r") if "r" in p else p.get("size"))
                    if rv is not None and rv > 0:
                        pr["r"] = round(rv, 3)
                    pl = sanitize_single_line(p.get("label") or "", 24)
                    if pl:
                        pr["label"] = pl
                    if p.get("tone"):
                        pr["tone"] = normalize_tone(p.get("tone"), default=out["tone"])
                    pts.append(pr)
        if pts:
            out["points"] = pts

    # Nodes & Edges / Links for topology, sankey, energy_flow
    if isinstance(blk.get("nodes"), list):
        nn = _norm_rich_items(
            blk["nodes"],
            limit=12,
            default_tone=out["tone"],
            sanitize_single_line=sanitize_single_line,
            to_scalar_str=to_scalar_str,
            to_bool=to_bool,
            normalize_tone=normalize_tone,
        )
        if nn:
            out["nodes"] = nn
    raw_edges = blk.get("edges") or blk.get("links") or blk.get("flows")
    if isinstance(raw_edges, list):
        ee = []
        for e in raw_edges[:24]:
            if isinstance(e, dict):
                src = sanitize_single_line(e.get("from") or e.get("source") or "", 32)
                dst = sanitize_single_line(e.get("to") or e.get("target") or "", 32)
                if src and dst:
                    er: dict[str, Any] = {"from": src, "to": dst}
                    val = _to_float(e.get("value") if "value" in e else e.get("weight"))
                    if val is not None:
                        er["value"] = round(val, 4)
                    lbl = sanitize_single_line(e.get("label") or e.get("latency") or "", 32)
                    if lbl:
                        er["label"] = lbl
                    if e.get("tone"):
                        er["tone"] = normalize_tone(e.get("tone"), default=out["tone"])
                    ee.append(er)
        if ee:
            out["edges"] = ee

    # Drop completely empty blocks (must contain at least one meaningful payload field beyond type/tone)
    meaningful_keys = set(out.keys()) - {"type", "tone", "color_scheme", "height"}
    if not meaningful_keys:
        return None
    return out


def derive_extended_block_summary(by_type: dict[str, dict[str, Any]], max_len: int) -> str:
    """Derive concise auto-summary for Blocks v3 & v4."""
    if "weather" in by_type:
        wb = by_type["weather"]
        parts = [p for p in (wb.get("location"), f"{wb.get('temp')}{wb.get('unit') or ''}", wb.get("condition")) if p]
        if parts:
            return " · ".join(parts)[:max_len]
    if "flight" in by_type:
        fb = by_type["flight"]
        parts = [p for p in (fb.get("flight_no"), f"{fb.get('from_code')}→{fb.get('to_code')}", fb.get("status")) if p]
        if parts:
            return " · ".join(parts)[:max_len]
    if "ticker_strip" in by_type and by_type["ticker_strip"].get("items"):
        parts = [f"{it.get('symbol')} {it.get('price')}" for it in by_type["ticker_strip"]["items"][:3]]
        if parts:
            return " · ".join(parts)[:max_len]
    if "link_card" in by_type and by_type["link_card"].get("title"):
        return str(by_type["link_card"]["title"])[:max_len]
    if "checklist" in by_type and by_type["checklist"].get("items"):
        items = by_type["checklist"]["items"]
        done_n = sum(1 for x in items if x.get("status") == "done")
        return f"{by_type['checklist'].get('title') or '清单'} ({done_n}/{len(items)})"[:max_len]
    for v4_type in BLOCKS_V4_TYPES:
        if v4_type in by_type:
            vb = by_type[v4_type]
            parts = [str(vb.get(k) or "").strip() for k in ("title", "value", "status", "subtitle") if vb.get(k)]
            if parts:
                return " · ".join(parts[:3])[:max_len]
    return ""


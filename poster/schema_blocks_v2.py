"""Blocks v2（通用仪表盘与数据可视化原生块）归一化引擎。"""
from __future__ import annotations

from typing import Any, Callable


BLOCKS_V2_TYPES: tuple[str, ...] = (
    "section",
    "row",
    "stack",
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


def normalize_block_v2(
    btype: str,
    blk: dict[str, Any],
    *,
    default_tone: str,
    allow_row: bool,
    allow_stack: bool,
    limits: dict[str, int],
    valid_stack_aligns: set[str] | tuple[str, ...],
    valid_ring_styles: set[str] | tuple[str, ...],
    valid_chart_kinds: set[str] | tuple[str, ...],
    valid_table_aligns: set[str] | tuple[str, ...],
    valid_status_points: set[str] | tuple[str, ...],
    valid_node_statuses: set[str] | tuple[str, ...],
    valid_step_statuses: set[str] | tuple[str, ...],
    valid_log_levels: set[str] | tuple[str, ...],
    valid_countdown_modes: set[str] | tuple[str, ...],
    sanitize_single_line: Callable[..., str],
    sanitize_multiline: Callable[..., str],
    to_scalar_str: Callable[[Any, str], str],
    to_int: Callable[[Any, int], int],
    to_bool: Callable[[Any, bool], bool],
    to_float: Callable[..., float | None],
    to_float_list: Callable[[Any, int], list[float]],
    normalize_tone: Callable[..., str],
    normalize_stat_items: Callable[[Any, int], list[dict[str, Any]]],
    parse_timestamp_seconds: Callable[[Any], int | None],
    normalize_single_block: Callable[..., dict[str, Any] | None],
) -> dict[str, Any] | None:
    """将 Blocks v2 块归一化为标准字典；非法或空块返回 None。"""
    out: dict[str, Any] | None = None

    if btype == "section":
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
                norm_ch = normalize_single_block(ch, default_tone=default_tone, allow_row=False, allow_stack=True)
                if norm_ch is not None:
                    children.append(norm_ch)
                if len(children) >= 3:
                    break
            if len(children) >= 2:
                out = {"type": "row", "items": children}
                raw_ratio = blk.get("ratio") if "ratio" in blk else blk.get("ratios")
                if isinstance(raw_ratio, list) and len(raw_ratio) == len(children):
                    parsed_r = [to_float(x) for x in raw_ratio]
                    if all(r is not None and r > 0 for r in parsed_r):
                        out["ratio"] = [round(max(0.25, min(6.0, float(r))), 2) for r in parsed_r]
    elif btype == "stack" and allow_stack:
        raw_items = blk.get("items")
        if isinstance(raw_items, list):
            children_st: list[dict[str, Any]] = []
            for ch in raw_items:
                norm_ch = normalize_single_block(ch, default_tone=default_tone, allow_row=False, allow_stack=False)
                if norm_ch is not None:
                    children_st.append(norm_ch)
                if len(children_st) >= limits["max_stack_items"]:
                    break
            if children_st:
                out = {"type": "stack", "items": children_st}
                if "spacing" in blk and blk["spacing"] is not None:
                    sp = max(0, min(24, to_int(blk.get("spacing"), 8)))
                    out["spacing"] = sp
                al = sanitize_single_line(blk.get("align") or "leading", 16).lower()
                if al in valid_stack_aligns and al != "leading":
                    out["align"] = al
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
            sp = to_float_list(blk.get("sparkline"), 60)
            if sp:
                out["sparkline"] = sp
    elif btype == "stat_grid":
        items = normalize_stat_items(blk.get("items"), limits["max_stat_grid"])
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
                val = to_float(rg.get("value"))
                mx = to_float(rg.get("max"), 100.0)
                if val is None or mx is None or mx <= 0:
                    continue
                rings.append({
                    "label": sanitize_single_line(rg.get("label") or "", 32),
                    "value": round(max(0.0, val), 4),
                    "max": round(mx, 4),
                    "tone": normalize_tone(rg.get("tone"), default=default_tone),
                })
                if len(rings) >= limits["max_rings"]:
                    break
        if rings:
            style = sanitize_single_line(blk.get("style") or "single", 16).lower()
            if style not in valid_ring_styles:
                style = "single"
            out = {"type": "rings", "style": style, "rings": rings}
            ct = sanitize_single_line(blk.get("center_text") or "", 16)
            if ct:
                out["center_text"] = ct
            cs = sanitize_single_line(blk.get("center_sub") or "", 24)
            if cs:
                out["center_sub"] = cs
            stats = normalize_stat_items(blk.get("stats"), 8)
            if stats:
                out["stats"] = stats
    elif btype == "gauge":
        val = to_float(blk.get("value"))
        mn = to_float(blk.get("min"), 0.0)
        mx = to_float(blk.get("max"), 100.0)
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
                    zt = to_float(z.get("to"))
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
                val = to_float(s.get("value"))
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
                if len(segs) >= limits["max_segments"]:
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
                vals = to_float_list(sr.get("values"), limits["max_chart_points"])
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
                if len(series_out) >= limits["max_chart_series"]:
                    break
        if series_out:
            kind = sanitize_single_line(blk.get("kind") or "line", 12).lower()
            if kind not in valid_chart_kinds:
                kind = "line"
            h = max(60, min(420, to_int(blk.get("height"), 110)))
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
            ymin = to_float(blk.get("y_min"))
            ymax = to_float(blk.get("y_max"))
            if ymin is not None:
                out["y_min"] = round(ymin, 4)
            if ymax is not None:
                out["y_max"] = round(ymax, 4)
            if isinstance(blk.get("x_labels"), list):
                xl = [sanitize_single_line(x, 20) for x in blk["x_labels"][:6] if sanitize_single_line(x, 20)]
                if xl:
                    out["x_labels"] = xl
            fstats = normalize_stat_items(blk.get("footer_stats"), 4)
            if fstats:
                out["footer_stats"] = fstats
    elif btype == "donut":
        items_out: list[dict[str, Any]] = []
        if isinstance(blk.get("items"), list):
            for it in blk["items"]:
                if not isinstance(it, dict):
                    continue
                val = to_float(it.get("value"))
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
                if len(items_out) >= limits["max_segments"]:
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
            levels = [max(0, min(4, to_int(x, 0))) for x in raw_lv[: limits["max_heatmap_cells"]]]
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
            for c in raw_cols[: limits["max_table_cols"]]:
                if isinstance(c, str):
                    lbl = sanitize_single_line(c, 32)
                    if lbl:
                        cols_out.append({"label": lbl, "align": "leading"})
                elif isinstance(c, dict):
                    lbl = sanitize_single_line(c.get("label") or "", 32)
                    align = sanitize_single_line(c.get("align") or "leading", 12).lower()
                    if align not in valid_table_aligns:
                        align = "leading"
                    cols_out.append({"label": lbl, "align": align})
        rows_out: list[list[dict[str, Any]]] = []
        if cols_out and isinstance(raw_rows, list):
            ncols = len(cols_out)
            for row in raw_rows[: limits["max_table_rows"]]:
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
                        pct = to_float(cell.get("percent"))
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
            for p in raw_pts[: limits["max_status_points"]]:
                ps = sanitize_single_line(p, 12).lower()
                pts.append(ps if ps in valid_status_points else "empty")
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
            for nd in blk["items"][: limits["max_nodes"]]:
                if not isinstance(nd, dict):
                    continue
                name = sanitize_single_line(nd.get("name") or "", 40)
                if not name:
                    continue
                st = sanitize_single_line(nd.get("status") or "ok", 12).lower()
                if st not in valid_node_statuses:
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
            for it in blk["items"][: limits["max_rank_bars"]]:
                if not isinstance(it, dict):
                    continue
                lbl = sanitize_single_line(it.get("label") or "", 64)
                val = to_float(it.get("value"))
                if not lbl or val is None or val < 0:
                    continue
                brec: dict[str, Any] = {
                    "label": lbl,
                    "value": round(val, 4),
                    "tone": normalize_tone(it.get("tone"), default=default_tone),
                }
                mx = to_float(it.get("max"))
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
            for it in blk["items"][: limits["max_steps"]]:
                if not isinstance(it, dict):
                    continue
                lbl = sanitize_single_line(it.get("label") or "", 48)
                if not lbl:
                    continue
                st = sanitize_single_line(it.get("status") or "pending", 12).lower()
                if st not in valid_step_statuses:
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
            for ln in blk["lines"][-limits["max_log_lines"] :]:
                if isinstance(ln, str):
                    txt = sanitize_single_line(ln, 240)
                    if txt:
                        lines_out.append({"level": "info", "text": txt})
                elif isinstance(ln, dict):
                    txt = sanitize_single_line(ln.get("text") or "", 240)
                    if not txt:
                        continue
                    lv = sanitize_single_line(ln.get("level") or "info", 10).lower()
                    if lv not in valid_log_levels:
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
        ts = parse_timestamp_seconds(blk.get("target_ts") if blk.get("target_ts") is not None else blk.get("ts"))
        if ts is not None and ts > 0:
            mode = sanitize_single_line(blk.get("mode") or "countdown", 16).lower()
            if mode not in valid_countdown_modes:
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

    return out

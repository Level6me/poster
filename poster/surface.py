"""Surface v2 projection engine (Home/Lock Screen Widgets, mini graphics & Live Activity schema)."""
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

from .schema import (
    APPLE_DATE_REFERENCE_OFFSET,
    LIMITS,
    SURFACE_LIMITS,
    SURFACE_LIVE_ACTIVITY_MODES,
    SURFACE_SCHEMA_VERSION,
    SURFACE_STATES,
    SURFACE_TEMPLATES,
    VALID_COUNTDOWN_MODES,
    VALID_TONES,
    _SURFACE_ICON_RE,
    sanitize_single_line,
    strip_markdown,
    to_bool,
    to_int,
)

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

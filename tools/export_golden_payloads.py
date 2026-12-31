#!/usr/bin/env python3
"""Export & verify cross-repo golden PosterMessage payloads covering all 26 block types.

Run without flags to regenerate `docs/golden-payloads-v1.json`.
Run with `--check` in CI to assert the committed snapshot matches `PosterService.push()`.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from poster.db import PosterDB
from poster.service import PosterService

GOLDEN_OUT = ROOT / "docs" / "golden-payloads-v1.json"

ALL_26_BLOCK_TYPES = [
    "metrics",
    "progress",
    "bilingual",
    "timeline",
    "markdown",
    "gallery",
    "html",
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
]


def _raw_all_blocks_payload() -> dict:
    return {
        "channel": "ops",
        "thread": "golden-contract",
        "title": "All 26 Blocks Golden Contract",
        "subtitle": "poster.push.v1 + Blocks v2",
        "summary": "Golden fixture covering all 7 core blocks and 19 dashboard blocks",
        "tone": "accent",
        "level": "active",
        "tags": ["contract", "v1"],
        "url": "https://poster.level6.me",
        "copy": "GOLDEN-OK",
        "actions": [
            {"type": "open_url", "label": "文档", "url": "https://poster.level6.me", "tone": "accent"},
            {"type": "copy", "label": "复制", "text": "GOLDEN-OK", "tone": "neutral"},
            {"type": "mark_read", "label": "已读", "tone": "success"},
        ],
        "blocks": [
            {
                "id": "b_metrics",
                "type": "metrics",
                "items": [
                    {"key": "cpu", "label": "CPU", "value": "24.5", "unit": "%", "delta": "-1.2%", "tone": "success"},
                    {"key": "mem", "label": "内存", "value": "61.0", "unit": "%", "delta": "+0.5%", "tone": "accent"},
                ],
            },
            {
                "id": "b_progress",
                "type": "progress",
                "label": "同步进度",
                "value": 72,
                "max": 100,
                "status": "同步中",
                "tone": "accent",
            },
            {
                "id": "b_bilingual",
                "type": "bilingual",
                "lang": "en",
                "translation": "系统运行正常",
                "original": "System operational",
            },
            {
                "id": "b_timeline",
                "type": "timeline",
                "items": [
                    {"time": "10:00", "title": "启动检查", "text": "全部探针通过", "tone": "success"},
                    {"time": "10:05", "title": "推送完成", "text": "APNs HTTP/2 200", "tone": "accent"},
                ],
            },
            {
                "id": "b_markdown",
                "type": "markdown",
                "text": "支持 **加粗**、`等宽代码` 与列表。",
            },
            {
                "id": "b_gallery",
                "type": "gallery",
                "layout": "grid",
                "items": [
                    {"url": "https://poster.level6.me/og.png", "caption": "预览图"},
                ],
            },
            {
                "id": "b_html",
                "type": "html",
                "mode": "inline",
                "html": "<p><strong>安全 HTML 块</strong></p>",
            },
            {
                "id": "b_section",
                "type": "section",
                "title": "核心仪表盘",
                "subtitle": "Blocks v2",
                "icon": "gauge.with.dots.needle.67percent",
                "badge": "LIVE",
                "tone": "accent",
            },
            {
                "id": "b_row",
                "type": "row",
                "items": [
                    {"type": "gauge", "label": "CPU", "value": 42, "max": 100, "unit": "%", "tone": "success"},
                    {"type": "gauge", "label": "MEM", "value": 68, "max": 100, "unit": "%", "tone": "warning"},
                ],
            },
            {
                "id": "b_callout",
                "type": "callout",
                "tone": "success",
                "title": "状态正常",
                "text": "所有核心服务均处于健康状态。",
            },
            {
                "id": "b_divider",
                "type": "divider",
                "label": "指标明细",
            },
            {
                "id": "b_hero_kpi",
                "type": "hero_kpi",
                "label": "今日送达",
                "value": "99.94",
                "unit": "%",
                "delta": "+0.04%",
                "tone": "success",
                "sub": "12,480 / 12,487",
                "sparkline": [99.7, 99.8, 99.9, 99.94],
            },
            {
                "id": "b_stat_grid",
                "type": "stat_grid",
                "columns": 4,
                "items": [
                    {"label": "在线", "value": "1000", "unit": "连接", "sub": "0 线程", "tone": "accent"},
                    {"label": "P99", "value": "12", "unit": "ms", "tone": "success"},
                    {"label": "失败", "value": "0", "tone": "neutral"},
                    {"label": "内存", "value": "58", "unit": "MB", "tone": "warning"},
                ],
            },
            {
                "id": "b_rings",
                "type": "rings",
                "center_label": "总览",
                "center_value": "82%",
                "rings": [
                    {"label": "CPU", "value": 42, "max": 100, "tone": "success"},
                    {"label": "内存", "value": 82, "max": 100, "tone": "accent"},
                ],
            },
            {
                "id": "b_gauge",
                "type": "gauge",
                "label": "磁盘占用",
                "value": 62,
                "max": 100,
                "unit": "%",
                "tone": "accent",
            },
            {
                "id": "b_bar_stack",
                "type": "bar_stack",
                "title": "存储分布",
                "total": "100 GB",
                "segments": [
                    {"label": "数据库", "value": 35, "tone": "accent"},
                    {"label": "媒体", "value": 25, "tone": "success"},
                    {"label": "空闲", "value": 40, "tone": "neutral"},
                ],
            },
            {
                "id": "b_chart",
                "type": "chart",
                "kind": "area",
                "title": "推送吞吐",
                "unit": "条/分",
                "labels": ["10:00", "10:05", "10:10", "10:15"],
                "series": [
                    {"name": "APNs", "tone": "accent", "values": [12, 18, 15, 24]},
                    {"name": "SSE", "tone": "success", "values": [30, 42, 38, 51]},
                ],
            },
            {
                "id": "b_donut",
                "type": "donut",
                "title": "通道占比",
                "center_value": "100%",
                "items": [
                    {"label": "HPKE 密文", "value": 85, "display": "85%", "tone": "success"},
                    {"label": "明文兼容", "value": 15, "display": "15%", "tone": "warning"},
                ],
            },
            {
                "id": "b_heatmap",
                "type": "heatmap",
                "title": "7日活跃热力",
                "columns": 7,
                "tone": "success",
                "levels": [0, 1, 2, 3, 4, 2, 1, 1, 3, 4, 4, 2, 1, 0],
            },
            {
                "id": "b_table",
                "type": "table",
                "columns": [
                    {"label": "节点", "align": "leading"},
                    {"label": "延迟", "align": "center"},
                    {"label": "状态", "align": "trailing"},
                ],
                "rows": [
                    [
                        {"text": "poster-core", "dot": True, "tone": "success"},
                        {"text": "11ms", "mono": True},
                        {"text": "正常", "badge": True, "tone": "success"},
                    ],
                ],
            },
            {
                "id": "b_status_strip",
                "type": "status_strip",
                "title": "APNs 中继健康",
                "uptime": "99.98%",
                "latency": "18ms",
                "tone": "success",
                "points": ["ok", "ok", "ok", "warn", "ok", "ok"],
                "start_label": "6h 前",
                "end_label": "现在",
            },
            {
                "id": "b_node_grid",
                "type": "node_grid",
                "columns": 2,
                "items": [
                    {"name": "KR-Core", "status": "ok", "value": "1.7.1", "sub": "8095 Direct"},
                    {"name": "KR-Push", "status": "ok", "value": "1.7.1", "sub": "8097 Relay"},
                ],
            },
            {
                "id": "b_rank_bars",
                "type": "rank_bars",
                "title": "频道消息排行",
                "items": [
                    {"label": "ops", "value": 120, "display": "120", "tone": "accent"},
                    {"label": "alerts", "value": 45, "display": "45", "tone": "warning"},
                ],
            },
            {
                "id": "b_steps",
                "type": "steps",
                "items": [
                    {"label": "SQLite 热备", "status": "done", "detail": "108MB"},
                    {"label": "镜像构建", "status": "done", "detail": "3.6s"},
                    {"label": "健康验收", "status": "active", "detail": "200 OK"},
                ],
            },
            {
                "id": "b_log_tail",
                "type": "log_tail",
                "title": "最近日志",
                "lines": [
                    {"ts": "13:41:09", "level": "info", "text": "Poster server listening on http://0.0.0.0:8095"},
                    {"ts": "13:41:10", "level": "warn", "text": "E2E auto mode active"},
                ],
            },
            {
                "id": "b_countdown",
                "type": "countdown",
                "label": "证书续期窗口",
                "target_ts": 1806330295,
                "mode": "countdown",
                "tone": "accent",
                "finished_text": "已到期",
            },
            {
                "id": "b_stack",
                "type": "stack",
                "spacing": 6,
                "items": [
                    {"type": "callout", "tone": "accent", "title": "自由容器", "text": "可嵌套进 row 实现 Bento 拼图"},
                ],
            },
            {
                "id": "b_candlestick",
                "type": "candlestick",
                "symbol": "AAPL",
                "name": "Apple Inc.",
                "market": "NASDAQ",
                "currency": "$",
                "timeframe": "1D",
                "color_scheme": "us",
                "prev_close": 244.2,
                "overlays": ["MA5", "MA10", "BOLL"],
                "sub_indicator": "volume",
                "height": 220,
                "candles": [
                    {"t": "12-26", "o": 241.0, "h": 244.5, "l": 240.2, "c": 243.8, "v": 41200000},
                    {"t": "12-27", "o": 243.9, "h": 246.0, "l": 242.5, "c": 244.2, "v": 38900000},
                    {"t": "12-30", "o": 244.5, "h": 249.2, "l": 244.0, "c": 248.6, "v": 46500000},
                ],
                "stats": [
                    {"label": "市盈率", "value": "34.2"},
                    {"label": "总市值", "value": "3.74T"},
                ],
                "reference_lines": [
                    {"value": 245.0, "label": "成本价", "tone": "warning"},
                ],
                "markers": [
                    {"index": 0, "label": "B", "tone": "success"},
                ],
            },
        ],
    }


def build_golden_document() -> dict:
    with tempfile.TemporaryDirectory() as td:
        db = PosterDB(Path(td) / "golden.db")
        svc = PosterService(db, start_background=False)
        try:
            res = svc.push(_raw_all_blocks_payload(), source="golden-export", owner_key_id=1)
            msg = res["message"]
            # Normalize volatile timestamps for deterministic CI comparison
            msg["created_at"] = 1798600000.0
            msg["updated_at"] = 1798600000.0
            found_types = [b["type"] for b in msg["blocks"]]
            missing = [t for t in ALL_26_BLOCK_TYPES if t not in found_types]
            if missing:
                raise RuntimeError(f"Golden payload missing block types: {missing}")
            return {
                "schema": "poster.push.v1",
                "expected_block_types": ALL_26_BLOCK_TYPES,
                "messages": [msg],
            }
        finally:
            svc.shutdown()
            db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Export/check golden PosterMessage fixtures")
    parser.add_argument("--check", action="store_true", help="Verify committed file matches live output")
    args = parser.parse_args()

    doc = build_golden_document()
    rendered = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not GOLDEN_OUT.exists():
            print(f"MISSING: {GOLDEN_OUT}", file=sys.stderr)
            return 1
        existing = GOLDEN_OUT.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"OUT OF DATE: run `python3 tools/export_golden_payloads.py` to update {GOLDEN_OUT}", file=sys.stderr)
            return 1
        print(f"GOLDEN_OK: {len(doc['expected_block_types'])} block types verified")
        return 0

    GOLDEN_OUT.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN_OUT.write_text(rendered, encoding="utf-8")
    print(f"WROTE {GOLDEN_OUT} ({len(doc['expected_block_types'])} block types)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

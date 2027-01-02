#!/usr/bin/env python3
"""Export & verify cross-repo golden PosterMessage payloads covering all 106 block types.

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
from poster.schema_blocks_v4 import BLOCKS_V4_TYPES
from poster.service import PosterService

GOLDEN_OUT = ROOT / "docs" / "golden-payloads-v1.json"

ALL_BLOCK_TYPES = [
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
    *BLOCKS_V4_TYPES,
]


def _raw_all_blocks_payload() -> dict:
    return {
        "channel": "ops",
        "thread": "golden-contract",
        "title": "All 106 Blocks Golden Contract",
        "subtitle": "poster.push.v1 (Core + v2 + v3 + v4)",
        "summary": "Golden fixture covering all 106 native blocks (7 core + 21 v2 + 16 v3 + 62 v4)",
        "tone": "accent",
        "level": "active",
        "tags": ["contract", "v1"],
        "url": "https://poster.level6.me",
        "copy": "GOLDEN-OK",
        "actions": [
            {"type": "open_url", "label": "文档", "url": "https://poster.level6.me", "tone": "accent"},
            {"type": "copy", "label": "复制", "text": "GOLDEN-OK", "tone": "neutral"},
            {"type": "webhook", "label": "回调", "url": "https://poster.level6.me/health", "tone": "success"},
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
            {
                "id": "b_ticker_strip",
                "type": "ticker_strip",
                "color_scheme": "us",
                "items": [
                    {"symbol": "NVDA", "name": "NVIDIA", "price": "139.0", "change_pct": 2.96, "sparkline": [134, 136, 135.5, 139]},
                    {"symbol": "BTC", "name": "Bitcoin", "price": "96,240", "change_pct": -0.84, "sparkline": [97100, 96800, 96240]},
                ],
            },
            {
                "id": "b_order_book",
                "type": "order_book",
                "symbol": "BTC/USDT",
                "currency": "$",
                "mid_price": "96,240.5",
                "spread": "0.5 (0.00%)",
                "bids": [[96240.0, 2.45], [96239.5, 5.12], [96239.0, 8.80]],
                "asks": [[96240.5, 1.92], [96241.0, 4.30], [96241.5, 7.65]],
            },
            {
                "id": "b_allocation",
                "type": "allocation",
                "title": "持仓分布",
                "total_value": "$128,450",
                "total_pnl": "+$6,420",
                "total_pnl_pct": "+5.26%",
                "items": [
                    {"symbol": "NVDA", "name": "NVIDIA", "weight": 42.5, "value": "$54,591", "pnl": "+$4,120", "pnl_pct": 8.16, "tone": "success"},
                    {"symbol": "AAPL", "name": "Apple", "weight": 35.0, "value": "$44,958", "pnl": "+$2,300", "pnl_pct": 5.39, "tone": "accent"},
                    {"symbol": "CASH", "name": "USD", "weight": 22.5, "value": "$28,901", "tone": "neutral"},
                ],
            },
            {
                "id": "b_radar",
                "type": "radar",
                "title": "节点评分",
                "axes": ["CPU", "内存", "磁盘", "网络", "延迟"],
                "max_value": 100,
                "series": [
                    {"name": "KR-Core", "values": [88, 76, 92, 95, 90], "tone": "accent"},
                    {"name": "US-Edge", "values": [72, 84, 80, 78, 68], "tone": "indigo"},
                ],
            },
            {
                "id": "b_spark_list",
                "type": "spark_list",
                "title": "服务延迟趋势",
                "items": [
                    {"label": "API Gateway", "subtitle": "kr-seoul", "value": "18ms", "delta": "-12%", "tone": "success", "values": [24, 22, 20, 19, 18]},
                    {"label": "APNs Relay", "subtitle": "cf-worker", "value": "42ms", "delta": "+4%", "tone": "warning", "values": [38, 39, 41, 40, 42]},
                ],
            },
            {
                "id": "b_waterfall",
                "type": "waterfall",
                "title": "月度利润桥接",
                "unit": "k",
                "items": [
                    {"label": "营收", "value": 120, "is_total": True, "tone": "accent"},
                    {"label": "增长", "value": 32},
                    {"label": "云成本", "value": -24},
                    {"label": "人力", "value": -38},
                    {"label": "净利", "value": 90, "is_total": True, "tone": "success"},
                ],
            },
            {
                "id": "b_bullet",
                "type": "bullet",
                "title": "SLA 目标达成",
                "items": [
                    {"label": "可用率", "value": 99.94, "target": 99.9, "max": 100, "ranges": [98.0, 99.5, 100.0], "unit": "%", "tone": "success"},
                    {"label": "日活目标", "value": 78, "target": 85, "max": 100, "ranges": [50, 75, 100], "unit": "k", "tone": "warning"},
                ],
            },
            {
                "id": "b_checklist",
                "type": "checklist",
                "title": "发版检查清单",
                "items": [
                    {"label": "单元测试全部通过", "status": "done", "badge": "CI"},
                    {"label": "Swift 6 静态门禁通过", "status": "done", "badge": "iOS"},
                    {"label": "生产双节点滚动发布", "status": "pending", "note": "8095 + 8097"},
                ],
            },
            {
                "id": "b_diff",
                "type": "diff",
                "filename": "poster/schema.py",
                "lines": [
                    {"kind": "hunk", "text": "@@ -70,2 +70,4 @@"},
                    {"kind": "context", "text": "    \"candlestick\","},
                    {"kind": "remove", "text": "    # 28 blocks"},
                    {"kind": "add", "text": "    *BLOCKS_V3_TYPES,  # 44 blocks"},
                ],
            },
            {
                "id": "b_code",
                "type": "code",
                "title": "快速升级命令",
                "language": "bash",
                "code": "uv tool upgrade poster-server\nposter --version",
            },
            {
                "id": "b_kv_grid",
                "type": "kv_grid",
                "title": "部署元信息",
                "columns": 2,
                "items": [
                    {"label": "版本", "value": "v1.9.0", "tone": "accent", "mono": True},
                    {"label": "集群", "value": "kr-seoul-01", "icon": "server.rack", "copyable": True},
                ],
            },
            {
                "id": "b_weather",
                "type": "weather",
                "location": "上海",
                "temp": "18",
                "unit": "°C",
                "condition": "多云转晴",
                "icon": "cloud.sun.fill",
                "feels_like": "17°",
                "high": "21°",
                "low": "12°",
                "aqi": "优 32",
                "metrics": [{"label": "湿度", "value": "54%"}, {"label": "风速", "value": "3级"}],
                "forecast": [
                    {"label": "14:00", "temp": "20°", "icon": "sun.max.fill"},
                    {"label": "17:00", "temp": "18°", "icon": "cloud.sun.fill"},
                    {"label": "20:00", "temp": "15°", "icon": "moon.stars.fill"},
                ],
            },
            {
                "id": "b_flight",
                "type": "flight",
                "carrier": "中国东航",
                "flight_no": "MU5101",
                "from_code": "SHA",
                "from_name": "上海虹桥",
                "to_code": "PEK",
                "to_name": "北京首都",
                "depart_time": "08:00",
                "arrive_time": "10:20",
                "duration": "2h 20m",
                "status": "准点 · 登机中",
                "tone": "success",
                "progress": 0.35,
                "gate": "B18",
                "seat": "12A",
                "terminal": "T2",
            },
            {
                "id": "b_calendar_grid",
                "type": "calendar_grid",
                "title": "习惯打卡",
                "month_label": "2026 年 12 月",
                "days": [
                    {"label": "28", "active": True, "dots": 1},
                    {"label": "29", "active": True, "dots": 2},
                    {"label": "30", "active": False},
                    {"label": "31", "today": True, "active": True, "tone": "accent", "dots": 1},
                ],
                "events": [
                    {"date": "12-31 10:00", "title": "Poster v1.9.0 发版", "tone": "accent"},
                ],
            },
            {
                "id": "b_link_card",
                "type": "link_card",
                "site": "github.com",
                "title": "Level6me/poster — 自托管富卡片推送网关",
                "description": "支持 44 种原生 Block 渲染、自由实时卡画布与 E2E 加密推送。",
                "url": "https://github.com/Level6me/poster",
                "icon": "link",
                "meta": ["v1.9.0", "Python / Swift 6"],
            },
            {
                "id": "b_badges",
                "type": "badges",
                "title": "状态标签",
                "items": [
                    {"label": "APNs", "value": "在线", "icon": "checkmark.circle.fill", "tone": "success"},
                    {"label": "HPKE", "value": "E2E", "icon": "lock.shield.fill", "tone": "indigo"},
                    {"label": "Blocks", "value": "44", "tone": "accent"},
                ],
            },
            # --- Blocks v4 (62 cross-industry blocks) ---
            {"id": "b_trade_tape", "type": "trade_tape", "title": "BTC/USDT 逐笔成交", "items": [{"timestamp": "10:30:01", "status": "buy", "price": "96241.5", "size": "0.82"}, {"timestamp": "10:30:00", "status": "sell", "price": "96240.0", "size": "1.45"}]},
            {"id": "b_position_card", "type": "position_card", "title": "BTCUSDT 永续", "status": "LONG", "badge": "10x", "value": "+$1,840", "delta": "+18.4%", "metrics": [{"label": "开仓价", "value": "94,200"}, {"label": "标记价", "value": "96,240"}, {"label": "强平价", "value": "85,100"}], "tone": "success"},
            {"id": "b_market_breadth", "type": "market_breadth", "title": "A 股市场情绪", "value": "68", "status": "偏贪婪", "num": 3420, "num2": 1480, "num3": 210, "tone": "success"},
            {"id": "b_funding_rate", "type": "funding_rate", "title": "永续资金费率", "items": [{"label": "BTC", "value": "+0.012%", "secondary": "4h 后结算", "tone": "success"}, {"label": "ETH", "value": "-0.004%", "secondary": "4h 后结算", "tone": "danger"}]},
            {"id": "b_receipt", "type": "receipt", "title": "Apple Store 在线商店", "value": "¥8,999.00", "badge": "Apple Pay", "items": [{"label": "MacBook Air M4", "value": "¥8,999.00"}], "footer": "2026-12-31 10:15"},
            {"id": "b_budget_envelope", "type": "budget_envelope", "title": "12 月餐饮预算", "value": "¥2,180", "secondary_value": "¥3,000", "progress": 0.727, "note": "剩余 ¥820 · 日均可花 ¥82", "tone": "accent"},
            {"id": "b_earnings_event", "type": "earnings_event", "title": "NVDA Q4 财报", "badge": "盘后", "value": "EPS $0.89", "delta": "预期 $0.84 (+5.9%)", "footer": "2027-02-26", "tone": "success"},
            {"id": "b_token_usage", "type": "token_usage", "title": "Claude / Gemini 今日用量", "value": "$4.82", "num": 1240000, "num2": 310000, "num3": 680000, "progress": 0.55, "tone": "indigo"},
            {"id": "b_agent_trace", "type": "agent_trace", "title": "Agent 执行链路", "items": [{"label": "read_file", "subtitle": "poster/schema.py", "value": "12ms", "status": "ok"}, {"label": "run_tests", "subtitle": "273 passed", "value": "41s", "status": "ok"}]},
            {"id": "b_model_arena", "type": "model_arena", "title": "模型推理横评", "items": [{"label": "Gemini Pro", "value": "94.2", "secondary": "0.4s · 118 tok/s", "num": 94.2, "tone": "accent"}, {"label": "Claude Sonnet", "value": "92.8", "secondary": "0.6s · 86 tok/s", "num": 92.8, "tone": "indigo"}]},
            {"id": "b_eval_matrix", "type": "eval_matrix", "title": "意图分类混淆矩阵", "tags": ["查询", "执行", "闲聊"], "matrix": [[92, 5, 3], [4, 94, 2], [2, 3, 95]], "tone": "accent"},
            {"id": "b_training_loss", "type": "training_loss", "title": "LoRA 微调 Loss", "value": "0.184", "subtitle": "Epoch 3/5 · GPU 94%", "values": [1.42, 0.91, 0.54, 0.31, 0.184], "values2": [1.50, 0.98, 0.62, 0.38, 0.24], "tone": "purple"},
            {"id": "b_chat_preview", "type": "chat_preview", "title": "对话抽样", "items": [{"label": "user", "subtitle": "当前支持多少种组件？"}, {"label": "assistant", "subtitle": "已支持 106 种原生 Block 组件。"}]},
            {"id": "b_topology", "type": "topology", "title": "核心服务拓扑", "nodes": [{"id": "gw", "label": "CF Edge", "status": "ok", "value": "14ms"}, {"id": "api", "label": "Poster Core", "status": "ok", "value": "6ms"}, {"id": "db", "label": "SQLite WAL", "status": "ok", "value": "1ms"}], "edges": [{"from": "gw", "to": "api", "label": "14ms"}, {"from": "api", "to": "db", "label": "1ms"}]},
            {"id": "b_gantt", "type": "gantt", "title": "CI Pipeline 耗时", "value": "62s", "items": [{"label": "Checkout", "num3": 0, "num2": 8, "value": "8s", "tone": "accent"}, {"label": "Unit Test", "num3": 8, "num2": 49, "value": "41s", "tone": "success"}, {"label": "Publish", "num3": 49, "num2": 62, "value": "13s", "tone": "indigo"}]},
            {"id": "b_alert_banner", "type": "alert_banner", "title": "KR-Seoul 节点磁盘水位预警", "badge": "P1", "status": "处理中", "subtitle": "根分区使用率 86%，请清理旧镜像", "footer": "值班：On-Call · SLA 15m", "tone": "danger"},
            {"id": "b_cert_expiry", "type": "cert_expiry", "title": "TLS 证书到期巡检", "items": [{"label": "poster.level6.me", "value": "74 天", "num": 74, "num2": 90, "tone": "success"}, {"label": "relay.level6.me", "value": "12 天", "num": 12, "num2": 90, "tone": "warning"}]},
            {"id": "b_pr_card", "type": "pr_card", "title": "feat: Blocks v4 106 components", "badge": "feat/v4 → main", "status": "Merged", "num3": 3240, "num4": 48, "subtitle": "CI Passed · 2 Approvals", "tone": "purple"},
            {"id": "b_quota_bars", "type": "quota_bars", "title": "云资源配额", "items": [{"label": "带宽月配额", "value": "620 GB / 1 TB", "num": 62, "tone": "accent"}, {"label": "KV 写入", "value": "88k / 100k", "num": 88, "tone": "warning"}]},
            {"id": "b_incident_card", "type": "incident_card", "title": "APNs 偶发 503 抖动", "status": "已恢复", "metrics": [{"label": "MTTD", "value": "1m"}, {"label": "MTTR", "value": "4m"}, {"label": "影响", "value": "0.2%"}], "subtitle": "自动退避重试已全部补发", "tone": "success"},
            {"id": "b_treemap", "type": "treemap", "title": "板块资金热力", "items": [{"label": "半导体", "value": "+3.4%", "num": 42, "tone": "success"}, {"label": "AI 算力", "value": "+2.1%", "num": 30, "tone": "teal"}, {"label": "能源", "value": "-1.2%", "num": 16, "tone": "danger"}, {"label": "消费", "value": "+0.4%", "num": 12, "tone": "accent"}]},
            {"id": "b_funnel", "type": "funnel", "title": "新用户转化漏斗", "items": [{"label": "访问落地页", "value": "12,400", "num": 100, "tone": "accent"}, {"label": "安装 App", "value": "4,960", "num": 40, "tone": "indigo"}, {"label": "完成推送", "value": "3,100", "num": 25, "tone": "success"}]},
            {"id": "b_scatter", "type": "scatter", "title": "接口延迟 vs 吞吐", "points": [{"x": 120, "y": 14, "r": 6, "label": "push", "tone": "success"}, {"x": 450, "y": 38, "r": 10, "label": "sync", "tone": "accent"}, {"x": 820, "y": 95, "r": 8, "label": "media", "tone": "warning"}]},
            {"id": "b_sankey", "type": "sankey", "title": "推送通道流量分发", "edges": [{"from": "API", "to": "APNs", "value": 68, "tone": "accent"}, {"from": "API", "to": "SSE", "value": 24, "tone": "success"}, {"from": "API", "to": "WebPush", "value": 8, "tone": "indigo"}]},
            {"id": "b_boxplot", "type": "boxplot", "title": "API 延迟分位数 (ms)", "items": [{"label": "push", "num3": 6, "num": 12, "num4": 18, "num2": 29, "num5": 48, "tone": "success"}, {"label": "sync", "num3": 14, "num": 26, "num4": 40, "num2": 62, "num5": 110, "tone": "accent"}]},
            {"id": "b_year_heatmap", "type": "year_heatmap", "title": "代码提交热力", "value": "412 次", "values": [0, 1, 2, 3, 4, 2, 1, 0, 3, 4, 4, 2, 1, 3, 2, 0, 1, 4, 3, 2, 1], "tone": "success"},
            {"id": "b_mirror_bar", "type": "mirror_bar", "title": "A/B 版本核心指标", "subtitle": "实验组 vs 对照组", "items": [{"label": "留存率", "value": "68%", "secondary": "61%", "num": 68, "num2": 61}, {"label": "点击率", "value": "14%", "secondary": "11%", "num": 14, "num2": 11}]},
            {"id": "b_package_tracker", "type": "package_tracker", "title": "顺丰速运", "badge": "SF1498201938", "status": "派送中", "subtitle": "预计今日 14:00 前送达", "progress": 0.85, "items": [{"timestamp": "09:12", "label": "上海市徐汇区营业点正在派件", "active": True}], "tone": "accent"},
            {"id": "b_order_card", "type": "order_card", "title": "AirPods Pro 2 (USB-C)", "subtitle": "白色 · 数量 ×1", "value": "¥1,699", "status": "已发货", "badge": "JD-20261231", "tone": "success"},
            {"id": "b_price_history", "type": "price_history", "title": "Sony WH-1000XM5", "value": "¥1,799", "delta": "史低 ¥1,749", "values": [2499, 2299, 2199, 1999, 1749, 1899, 1799], "tone": "danger"},
            {"id": "b_inventory_grid", "type": "inventory_grid", "title": "华东仓库存水位", "items": [{"label": "SKU-A01", "value": "420", "secondary": "安全线 100", "status": "ok", "tone": "success"}, {"label": "SKU-B12", "value": "18", "secondary": "安全线 50", "status": "warn", "tone": "danger"}]},
            {"id": "b_coupon_pass", "type": "coupon_pass", "title": "云服务器续费满减券", "value": "¥150 OFF", "badge": "POSTER2026", "subtitle": "满 ¥500 可用 · 有效期至 12-31", "tone": "warning"},
            {"id": "b_thermostat", "type": "thermostat", "title": "客厅空调", "value": "23.5°C", "secondary_value": "目标 24°C", "status": "制热中", "metrics": [{"label": "湿度", "value": "48%"}, {"label": "风速", "value": "自动"}], "tone": "warning"},
            {"id": "b_energy_flow", "type": "energy_flow", "title": "家庭微电网能量流", "nodes": [{"label": "光伏", "value": "4.2 kW", "icon": "sun.max.fill", "tone": "warning"}, {"label": "储能", "value": "82%", "icon": "battery.75", "tone": "success"}, {"label": "负载", "value": "1.9 kW", "icon": "house.fill", "tone": "accent"}, {"label": "并网", "value": "+2.3 kW", "icon": "bolt.fill", "tone": "teal"}]},
            {"id": "b_battery_pack", "type": "battery_pack", "title": "全设备电量", "items": [{"label": "iPhone 16 Pro", "value": "84%", "num": 84, "icon": "iphone", "tone": "success"}, {"label": "NAS UPS", "value": "100%", "num": 100, "icon": "server.rack", "tone": "accent"}, {"label": "Watch Ultra", "value": "22%", "num": 22, "icon": "applewatch", "tone": "warning"}]},
            {"id": "b_vehicle_status", "type": "vehicle_status", "title": "Model Y Performance", "value": "412 km", "progress": 0.78, "status": "已锁车 · 交流充电 7kW", "metrics": [{"label": "左前", "value": "2.9 bar"}, {"label": "右前", "value": "2.9 bar"}, {"label": "左后", "value": "2.8 bar"}, {"label": "右后", "value": "2.9 bar"}], "tone": "success"},
            {"id": "b_camera_snapshot", "type": "camera_snapshot", "title": "入户门摄像头", "status": "检测到快递员", "footer": "10:28:14", "tags": ["人物", "包裹"], "tone": "warning"},
            {"id": "b_sensor_strip", "type": "sensor_strip", "title": "书房空气质量", "items": [{"label": "PM2.5", "value": "12", "secondary": "优", "tone": "success"}, {"label": "CO₂", "value": "640ppm", "secondary": "清新", "tone": "accent"}, {"label": "噪音", "value": "34dB", "secondary": "安静", "tone": "teal"}]},
            {"id": "b_vitals_card", "type": "vitals_card", "title": "今日生命体征", "items": [{"label": "静息心率", "value": "62 bpm", "icon": "heart.fill", "tone": "danger"}, {"label": "血氧 SpO₂", "value": "99%", "icon": "lungs.fill", "tone": "accent"}, {"label": "血压", "value": "116/74", "icon": "waveform.path.ecg", "tone": "success"}]},
            {"id": "b_sleep_stages", "type": "sleep_stages", "title": "昨晚睡眠 7h 42m", "value": "89 分", "items": [{"label": "深睡", "value": "1h 48m", "num": 24, "tone": "indigo"}, {"label": "核心", "value": "4h 12m", "num": 54, "tone": "accent"}, {"label": "REM", "value": "1h 24m", "num": 18, "tone": "teal"}, {"label": "清醒", "value": "18m", "num": 4, "tone": "warning"}]},
            {"id": "b_workout_summary", "type": "workout_summary", "title": "户外跑步", "value": "10.2 km", "badge": "配速 5'12\"", "metrics": [{"label": "用时", "value": "53:04"}, {"label": "消耗", "value": "642 kcal"}, {"label": "平均心率", "value": "152 bpm"}], "tone": "success"},
            {"id": "b_medication_tracker", "type": "medication_tracker", "title": "每日补剂提醒", "items": [{"label": "维生素 D3 2000IU", "secondary": "早餐后", "status": "done"}, {"label": "Omega-3 鱼油", "secondary": "晚餐后", "status": "pending"}]},
            {"id": "b_nutrition_macros", "type": "nutrition_macros", "title": "今日热量摄入", "value": "1,640", "secondary_value": "2,100 kcal", "progress": 0.78, "items": [{"label": "碳水", "value": "180/240g", "num": 75, "tone": "accent"}, {"label": "蛋白", "value": "125/140g", "num": 89, "tone": "success"}, {"label": "脂肪", "value": "48/65g", "num": 74, "tone": "warning"}]},
            {"id": "b_scoreboard", "type": "scoreboard", "title": "勇士", "subtitle": "湖人", "value": "114", "secondary_value": "109", "badge": "NBA 常规赛", "status": "Q4 01:42", "tone": "accent"},
            {"id": "b_audio_player", "type": "audio_player", "title": "EP.88 构建高可靠自托管推送网关", "subtitle": "技术电台 · 42:18", "progress": 0.38, "values": [0.3, 0.7, 0.9, 0.5, 0.8, 0.4, 0.95, 0.6, 0.7, 0.3, 0.5, 0.8], "url": "https://poster.level6.me"},
            {"id": "b_video_card", "type": "video_card", "title": "Poster v1.10 自由画布演示", "subtitle": "Level6me · 12.4k 观看", "badge": "06:45", "url": "https://poster.level6.me", "tone": "danger"},
            {"id": "b_rating_summary", "type": "rating_summary", "title": "App Store 评分", "value": "4.9", "num3": 1280, "items": [{"label": "5★", "num": 91}, {"label": "4★", "num": 7}, {"label": "3★", "num": 2}], "tone": "warning"},
            {"id": "b_leaderboard", "type": "leaderboard", "title": "周贡献榜", "items": [{"badge": "1", "label": "Level6me", "value": "1,420", "secondary": "↑2", "active": True, "tone": "warning"}, {"badge": "2", "label": "PosterBot", "value": "1,180", "secondary": "—", "tone": "accent"}]},
            {"id": "b_map_pin", "type": "map_pin", "title": "上海虹桥国际机场 T2", "subtitle": "申虹路 1500 号 · 距你 12.4 km", "num": 31.1979, "num2": 121.3363, "url": "https://maps.apple.com/?ll=31.1979,121.3363"},
            {"id": "b_transit_route", "type": "transit_route", "title": "地铁 2 号线 → 10 号线", "value": "34 分钟", "subtitle": "虹桥枢纽 → 南京东路", "items": [{"badge": "2号线", "label": "虹桥2号航站楼上车", "secondary": "8站", "tone": "success"}, {"badge": "10号线", "label": "换乘至南京东路", "secondary": "3站", "tone": "purple"}]},
            {"id": "b_hotel_booking", "type": "hotel_booking", "title": "上海柏悦酒店", "subtitle": "浦东新区世纪大道 100 号 · 豪华江景房", "badge": "CONF-88421", "footer": "12-31 入住 → 01-02 退房 · 2晚", "tone": "indigo"},
            {"id": "b_ticket_qr", "type": "ticket_qr", "title": "新年交响音乐会", "subtitle": "上海交响音乐厅 · 19:30 入场", "value": "POSTER-TKT-20261231", "note": "主厅 1 楼 6 排 12 座", "tone": "purple"},
            {"id": "b_approval_card", "type": "approval_card", "title": "云主机扩容审批单", "subtitle": "申请人：张伟 · 预算 ¥4,800/月", "status": "待你审批", "badge": "OA-9042", "items": [{"label": "研发主管", "status": "done"}, {"label": "运维负责人", "status": "active"}], "tone": "warning"},
            {"id": "b_meeting_card", "type": "meeting_card", "title": "Q1 产品架构评审会", "value": "14:00 - 15:00", "status": "15 分钟后开始", "subtitle": "会议室 302 · 8 人参会", "url": "https://poster.level6.me", "tone": "accent"},
            {"id": "b_poll_results", "type": "poll_results", "title": "下个版本优先功能投票", "footer": "共 312 人参与", "items": [{"label": "桌面自定义小组件", "num": 58, "value": "181票", "active": True, "tone": "accent"}, {"label": "macOS 菜单栏客户端", "num": 42, "value": "131票", "tone": "indigo"}]},
            {"id": "b_social_post", "type": "social_post", "title": "Level6me", "note": "@level6me · 2m", "text": "Poster v1.10 正式突破 106 种原生 Block 组件，覆盖金融、AI、运维、IoT 与生活全场景！", "num3": 248, "num4": 64},
            {"id": "b_flashcard", "type": "flashcard", "title": "Idempotency", "note": "/ˌaɪdɛmˈpoʊtənsi/", "subtitle": "幂等性：同一操作执行一次与多次的结果完全一致。", "footer": "点击卡片翻转查看释义", "tone": "indigo"},
            {"id": "b_kanban_mini", "type": "kanban_mini", "title": "迭代看板", "items": [{"label": "待办", "value": "4", "tags": ["灵动岛增强", "导出 PDF"], "tone": "neutral"}, {"label": "进行中", "value": "2", "tags": ["Blocks v4"], "tone": "accent"}, {"label": "已完成", "value": "12", "tags": ["K 线图表", "自由画布"], "tone": "success"}]},
            {"id": "b_otp_code", "type": "otp_code", "title": "GitHub 登录验证码", "value": "482 917", "footer": "5 分钟内有效", "tone": "accent"},
            {"id": "b_file_attachment", "type": "file_attachment", "title": "poster-v1.10-architecture.pdf", "secondary_value": "2.4 MB", "badge": "PDF", "note": "SHA256: 9f8a...3c12", "url": "https://poster.level6.me", "tone": "danger"},
            {"id": "b_quote", "type": "quote", "text": "Simplicity is prerequisite for reliability.", "note": "Edsger W. Dijkstra", "tone": "indigo"},
            {"id": "b_banner", "type": "banner", "badge": "RELEASE v1.10", "title": "Poster 106 原生组件全覆盖", "subtitle": "金融 · AI · 运维 · 可视化 · 电商 · IoT · 健康 · 媒体 · 出行 · 办公", "icon": "sparkles", "tone": "indigo"},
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
            missing = [t for t in ALL_BLOCK_TYPES if t not in found_types]
            if missing:
                raise RuntimeError(f"Golden payload missing block types: {missing}")
            return {
                "schema": "poster.push.v1",
                "expected_block_types": ALL_BLOCK_TYPES,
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

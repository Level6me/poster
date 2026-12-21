"""Comprehensive tests for Poster Blocks v2 schema normalization & 1Hz patch_blocks."""
from __future__ import annotations

import os
import tempfile
import time
import unittest

from poster.schema import (
    LIMITS,
    VALID_BLOCK_TYPES,
    derive_summary,
    extract_blocks_search_text,
    normalize_blocks,
)
from poster.db import PosterDB
from poster.service import PosterService


class TestBlocksV2SchemaAndPatching(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "poster.db")
        self.svc = PosterService(PosterDB(self.db_path))

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_all_19_v2_blocks_normalize_cleanly(self) -> None:
        now = time.time()
        raw_blocks = [
            {
                "type": "section",
                "id": "sec-cpu",
                "title": "CPU",
                "subtitle": "Intel Xeon",
                "icon": "cpu",
                "tone": "accent",
                "badge": "2 C",
                "collapsible": True,
                "display": "both",
            },
            {
                "type": "row",
                "id": "row-top",
                "ratio": [1.4, 1.0],
                "items": [
                    {
                        "type": "stat_grid",
                        "id": "sg-cpu",
                        "columns": 4,
                        "items": [
                            {"label": "系统", "value": "7.4 %", "tone": "warning"},
                            {"label": "用户", "value": "5.7 %", "tone": "danger"},
                        ],
                    },
                    {
                        "type": "rings",
                        "id": "ring-cpu",
                        "style": "segmented",
                        "center_text": "16%",
                        "center_sub": "2 C",
                        "rings": [
                            {"label": "系统", "value": 7.4, "max": 100, "tone": "warning"},
                            {"label": "用户", "value": 5.7, "max": 100, "tone": "danger"},
                        ],
                    },
                ],
            },
            {"type": "callout", "id": "co-1", "tone": "warning", "title": "提示", "text": "高负载"},
            {"type": "divider", "label": "网络"},
            {
                "type": "hero_kpi",
                "id": "kpi-1",
                "label": "当前总功耗",
                "value": "428",
                "unit": "W",
                "delta": "-12%",
                "delta_tone": "success",
                "sparkline": [410, 420, 428],
            },
            {
                "type": "gauge",
                "id": "g-1",
                "label": "AQI",
                "value": 68,
                "min": 0,
                "max": 300,
                "display_value": "68",
                "unit": "良",
                "zones": [{"to": 50, "tone": "success"}, {"to": 100, "tone": "warning"}],
            },
            {
                "type": "bar_stack",
                "id": "bs-1",
                "title": "存储",
                "total_label": "128G",
                "segments": [
                    {"label": "视频", "value": 54, "display": "54G", "tone": "accent"},
                    {"label": "可用", "value": 74, "display": "74G", "tone": "neutral"},
                ],
            },
            {
                "type": "chart",
                "id": "net-eth0",
                "kind": "area",
                "height": 110,
                "unit": "KB/s",
                "y_min": 0,
                "series": [
                    {"key": "up", "label": "UP", "tone": "success", "latest": "6.7 K/s", "values": [1.0, 2.5, 6.7]},
                    {"key": "down", "label": "DOWN", "tone": "accent", "latest": "5.5 K/s", "values": [0.5, 1.2, 5.5]},
                ],
                "x_labels": ["11:25", "11:31"],
                "footer_stats": [{"label": "eth0", "value": "在线", "tone": "success"}],
            },
            {
                "type": "donut",
                "id": "dn-1",
                "title": "API 花费",
                "center_text": "$42",
                "items": [{"label": "Claude", "value": 24, "display": "$24", "tone": "purple"}],
            },
            {"type": "heatmap", "id": "hm-1", "title": "打卡", "columns": 7, "levels": [0, 1, 2, 3, 4, 99, -2]},
            {
                "type": "table",
                "id": "disk-tbl",
                "display": "detail",
                "columns": [{"label": "名称", "align": "leading"}, {"label": "已用%", "align": "trailing"}],
                "rows": [[{"text": "/dev/sda2", "mono": True}, {"text": "44%", "percent": 44, "tone": "success"}]],
            },
            {
                "type": "status_strip",
                "id": "up-1",
                "title": "api.poster.app",
                "uptime": "99.95%",
                "latency": "42 ms",
                "points": ["ok", "ok", "warn", "down", "bad_value"],
            },
            {
                "type": "node_grid",
                "id": "ng-1",
                "columns": 3,
                "items": [{"name": "韩国", "status": "ok", "value": "28ms", "sub": "CPU 12%"}],
            },
            {
                "type": "rank_bars",
                "id": "rb-1",
                "title": "Top 进程",
                "items": [{"label": "python", "value": 89.7, "display": "89.7M", "tone": "accent"}],
            },
            {
                "type": "steps",
                "id": "st-1",
                "direction": "horizontal",
                "items": [
                    {"label": "拉取", "status": "done"},
                    {"label": "构建", "status": "active"},
                    {"label": "部署", "status": "pending"},
                ],
            },
            {
                "type": "log_tail",
                "id": "log-1",
                "title": "deploy.log",
                "max_lines": 5,
                "lines": [{"ts": "11:30:01", "level": "info", "text": "started"}, "plain line"],
            },
            {
                "type": "countdown",
                "id": "cd-1",
                "label": "开机时长",
                "target_ts": now - 3600,
                "mode": "elapsed",
                "tone": "success",
            },
        ]

        blocks = normalize_blocks(raw_blocks)
        self.assertEqual(len(blocks), len(raw_blocks))
        types = [b["type"] for b in blocks]
        for expected in (
            "section", "row", "callout", "divider", "hero_kpi", "gauge", "bar_stack",
            "chart", "donut", "heatmap", "table", "status_strip", "node_grid",
            "rank_bars", "steps", "log_tail", "countdown",
        ):
            self.assertIn(expected, types)
            self.assertIn(expected, VALID_BLOCK_TYPES)

        # heatmap levels clamped to 0..4
        hm = next(b for b in blocks if b["type"] == "heatmap")
        self.assertEqual(hm["levels"], [0, 1, 2, 3, 4, 4, 0])

        # status_strip invalid value normalized to empty
        ss = next(b for b in blocks if b["type"] == "status_strip")
        self.assertEqual(ss["points"][-1], "empty")

        # table display=detail preserved
        tbl = next(b for b in blocks if b["type"] == "table")
        self.assertEqual(tbl.get("display"), "detail")

        # summary & search text work with v2 blocks
        self.assertIn("当前总功耗", derive_summary(blocks=blocks))
        search = extract_blocks_search_text(blocks)
        self.assertIn("/dev/sda2", search)
        self.assertIn("api.poster.app", search)

    def test_row_rejects_nested_row(self) -> None:
        blocks = normalize_blocks([
            {
                "type": "row",
                "items": [
                    {"type": "row", "items": [{"type": "divider"}, {"type": "divider"}]},
                    {"type": "divider", "label": "ok"},
                ],
            }
        ])
        self.assertEqual(blocks, [])

    def test_patch_blocks_live_card_incremental_updates(self) -> None:
        created = self.svc.push({
            "kind": "live_card",
            "card_key": "server-t-abab",
            "title": "T.ABAB.PW",
            "blocks": [
                {
                    "type": "row",
                    "id": "row-cpu",
                    "items": [
                        {"type": "stat_grid", "id": "sg-cpu", "columns": 2, "items": [{"label": "系统", "value": "7%"}]},
                        {"type": "rings", "id": "ring-cpu", "style": "single", "center_text": "16%", "rings": [{"label": "CPU", "value": 16, "max": 100}]},
                    ],
                },
                {
                    "type": "chart",
                    "id": "net-eth0",
                    "kind": "area",
                    "series": [
                        {"key": "up", "label": "UP", "tone": "success", "latest": "1 K/s", "values": [1.0, 2.0]},
                        {"key": "down", "label": "DOWN", "tone": "accent", "latest": "2 K/s", "values": [2.0, 3.0]},
                    ],
                },
                {
                    "type": "log_tail",
                    "id": "log-1",
                    "lines": [{"level": "info", "text": "boot ok"}],
                },
                {
                    "type": "status_strip",
                    "id": "up-1",
                    "title": "health",
                    "uptime": "100%",
                    "points": ["ok", "ok"],
                },
                {"type": "callout", "id": "temp-warn", "text": "temp"},
            ],
        })
        self.assertEqual(created["message"]["card_key"], "server-t-abab")

        patched = self.svc.patch_card(
            "server-t-abab",
            {
                "patch_blocks": [
                    {"id": "ring-cpu", "center_text": "42%", "rings": [{"label": "CPU", "value": 42, "max": 100, "tone": "warning"}]},
                    {"id": "net-eth0", "append": {"up": 6.7, "down": 5.5}, "latest": {"up": "6.7 K/s", "down": "5.5 K/s"}},
                    {"id": "log-1", "append_lines": [{"level": "warn", "ts": "11:31:00", "text": "spike"}]},
                    {"id": "up-1", "append_point": "warn", "uptime": "99.8%", "latency": "88 ms"},
                    {"id": "temp-warn", "remove": True},
                ]
            },
        )
        blocks = patched["message"]["blocks"]
        by_id = {b.get("id"): b for b in blocks if b.get("id")}
        self.assertNotIn("temp-warn", by_id)

        # nested row child updated
        row_items = by_id["row-cpu"]["items"]
        self.assertEqual(row_items[1]["center_text"], "42%")
        self.assertEqual(row_items[1]["rings"][0]["value"], 42.0)

        # chart appended cleanly
        net = by_id["net-eth0"]
        self.assertEqual(net["series"][0]["values"], [1.0, 2.0, 6.7])
        self.assertEqual(net["series"][0]["latest"], "6.7 K/s")
        self.assertEqual(net["series"][1]["values"], [2.0, 3.0, 5.5])

        # log_tail appended cleanly
        log_blk = by_id["log-1"]
        self.assertEqual(len(log_blk["lines"]), 2)
        self.assertEqual(log_blk["lines"][-1]["level"], "warn")

        # status_strip appended cleanly
        ss = by_id["up-1"]
        self.assertEqual(ss["points"], ["ok", "ok", "warn"])
        self.assertEqual(ss["uptime"], "99.8%")
        self.assertEqual(ss["latency"], "88 ms")


if __name__ == "__main__":
    unittest.main()

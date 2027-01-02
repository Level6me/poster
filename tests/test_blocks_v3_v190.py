"""Unit tests for Blocks v3 (v1.9.0): 16 new native block types, aliases, limits & summaries."""
from __future__ import annotations

import unittest

from poster.schema import normalize_blocks, normalize_push_payload
from poster.schema_blocks_v3 import BLOCKS_V3_LIMITS, BLOCKS_V3_TYPE_ALIASES, BLOCKS_V3_TYPES


class TestBlocksV3V190(unittest.TestCase):
    def test_all_16_types_and_aliases_normalize(self) -> None:
        self.assertEqual(len(BLOCKS_V3_TYPES), 16)
        alias_samples = [
            ("ticker", "ticker_strip", {"type": "ticker", "quotes": [{"symbol": "BTC", "price": "96000"}]}),
            ("depth", "order_book", {"type": "depth", "buy": [[100, 1]], "sell": [[101, 2]]}),
            ("portfolio", "allocation", {"type": "portfolio", "holdings": [{"symbol": "AAPL", "weight": 60}]}),
            ("spider", "radar", {"type": "spider", "labels": ["A", "B", "C"], "datasets": [{"name": "X", "values": [1, 2, 3]}]}),
            ("sparklines", "spark_list", {"type": "sparklines", "rows": [{"label": "CPU", "value": "20%", "sparkline": [10, 20]}]}),
            ("bridge", "waterfall", {"type": "bridge", "bars": [{"label": "Base", "value": 100}]}),
            ("target_bars", "bullet", {"type": "target_bars", "targets": [{"label": "OKR", "value": 80, "target": 90}]}),
            ("todo", "checklist", {"type": "todo", "tasks": ["step 1", {"title": "step 2", "checked": True}]}),
            ("code_diff", "diff", {"type": "code_diff", "patch": "@@ -1 +1 @@\n-old\n+new"}),
            ("snippet", "code", {"type": "snippet", "lang": "swift", "text": "let x = 1"}),
            ("properties", "kv_grid", {"type": "properties", "fields": [{"key": "Env", "value": "prod"}]}),
            ("forecast", "weather", {"type": "forecast", "location": "北京", "temp": 22}),
            ("boarding_pass", "flight", {"type": "boarding_pass", "origin": "pek", "destination": "sha", "progress": 50}),
            ("schedule", "calendar_grid", {"type": "schedule", "cells": ["1", {"day": "2", "marked": True}]}),
            ("bookmark", "link_card", {"type": "bookmark", "title": "Docs", "href": "https://example.com", "desc": "Hello"}),
            ("pills", "badges", {"type": "pills", "chips": ["alpha", {"text": "beta", "tone": "success"}]}),
        ]
        for alias, canonical, raw in alias_samples:
            with self.subTest(alias=alias, canonical=canonical):
                self.assertEqual(BLOCKS_V3_TYPE_ALIASES[alias], canonical)
                res = normalize_blocks([raw])
                self.assertEqual(len(res), 1)
                self.assertEqual(res[0]["type"], canonical)

    def test_auto_summary_for_new_blocks(self) -> None:
        w = normalize_push_payload({"blocks": [{"type": "weather", "location": "杭州", "temp": "23", "condition": "晴"}]})
        self.assertIn("杭州", w["summary"])
        self.assertIn("23°C", w["summary"])

        f = normalize_push_payload({"blocks": [{"type": "flight", "flight_no": "CA1501", "from_code": "PEK", "to_code": "SHA", "status": "准点"}]})
        self.assertIn("PEK→SHA", f["summary"])

        c = normalize_push_payload({"blocks": [{"type": "checklist", "title": "上线", "items": [{"label": "a", "status": "done"}, {"label": "b"}]}]})
        self.assertEqual(c["summary"], "上线 (1/2)")

    def test_link_card_rejects_javascript_url(self) -> None:
        self.assertEqual(normalize_blocks([{"type": "link_card", "title": "Bad", "url": "javascript:alert(1)"}]), [])
        self.assertEqual(normalize_blocks([{"type": "link_card", "title": "BadData", "url": "data:text/html,<h1>x</h1>"}]), [])
        self.assertEqual(normalize_blocks([{"type": "link_card", "title": "BadFile", "url": "file:///etc/passwd"}]), [])

    def test_all_16_v3_empty_blocks_dropped_and_oversized_arrays_clamped(self) -> None:
        for btype in BLOCKS_V3_TYPES:
            with self.subTest(empty_block=btype):
                self.assertEqual(normalize_blocks([{"type": btype}]), [])

        # 超长数组截断与非法数值过滤
        many_tickers = [{"symbol": f"S{i}", "price": str(i), "sparkline": list(range(100))} for i in range(40)]
        t_out = normalize_blocks([{"type": "ticker_strip", "items": many_tickers}])[0]
        self.assertLessEqual(len(t_out["items"]), BLOCKS_V3_LIMITS["ticker_strip"]["max_items"])
        self.assertLessEqual(len(t_out["items"][0]["sparkline"]), BLOCKS_V3_LIMITS["ticker_strip"]["max_sparkline"])

        many_tasks = [{"label": f"task-{i}", "status": "unknown_st"} for i in range(50)]
        c_out = normalize_blocks([{"type": "checklist", "items": many_tasks}])[0]
        self.assertLessEqual(len(c_out["items"]), BLOCKS_V3_LIMITS["checklist"]["max_items"])

        many_kv = [{"label": f"k{i}", "value": "v" * 300} for i in range(40)]
        kv_out = normalize_blocks([{"type": "kv_grid", "items": many_kv}])[0]
        self.assertLessEqual(len(kv_out["items"]), BLOCKS_V3_LIMITS["kv_grid"]["max_items"])
        self.assertLessEqual(len(kv_out["items"][0]["value"]), 160)

        # NaN / Inf / 非数字输入不会导致异常或非法 JSON 浮点
        radar_out = normalize_blocks([
            {
                "type": "radar",
                "axes": ["A", "B", "C"],
                "series": [{"name": "S1", "values": [float("nan"), float("inf"), "bad", 42]}],
            }
        ])
        self.assertIsInstance(radar_out, list)

"""Unit tests for Blocks v3 (v1.9.0): 16 new native block types, aliases, limits & summaries."""
from __future__ import annotations

import unittest

from poster.schema import normalize_blocks, normalize_push_payload
from poster.schema_blocks_v3 import BLOCKS_V3_TYPE_ALIASES, BLOCKS_V3_TYPES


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

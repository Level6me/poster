"""Tests for v1.8.0 free-form Live Card layout, stack container, and candlestick stock K-line block."""
from __future__ import annotations

import os
import tempfile
import unittest

from poster.db import PosterDB
from poster.schema import normalize_push_payload
from poster.service import PosterService


class TestFreeLayoutAndCandlestickV180(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(os.path.join(self._tmp.name, "poster.db"))
        self.svc = PosterService(self.db, start_background=False)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self.db.close()
        self._tmp.cleanup()

    def test_card_layout_free_custom_header_and_stack_in_row(self) -> None:
        res = self.svc.push(
            {
                "mode": "upsert",
                "card_key": "free-bento-demo",
                "title": "Free Canvas",
                "card_layout": {
                    "mode": "free",
                    "header": "hidden",
                    "footer": "hidden",
                    "padding": "compact",
                    "span": "full",
                    "spacing": 10,
                    "max_height": 999,
                    "max_preview_blocks": 10,
                    "max_preview_units": 9,
                },
                "blocks": [
                    {
                        "id": "top_row",
                        "type": "row",
                        "ratio": [2, 1],
                        "items": [
                            {
                                "id": "big_chart",
                                "type": "chart",
                                "kind": "area",
                                "height": 260,
                                "full_preview": True,
                                "series": [{"key": "s1", "label": "BTC", "values": [94000, 95200, 96100]}],
                            },
                            {
                                "id": "right_col",
                                "type": "stack",
                                "spacing": 6,
                                "items": [
                                    {"id": "k1", "type": "hero_kpi", "label": "BTC/USD", "value": "96,100", "delta": "+2.2%"},
                                    {"id": "k2", "type": "callout", "text": "24H 成交额 $42.8B"},
                                ],
                            },
                        ],
                    }
                ],
            }
        )
        msg = res["message"]
        self.assertEqual(msg["card_layout"]["mode"], "free")
        self.assertEqual(msg["card_layout"]["header"], "hidden")
        self.assertEqual(msg["card_layout"]["footer"], "hidden")
        self.assertEqual(msg["card_layout"]["padding"], "compact")
        self.assertEqual(msg["card_layout"]["span"], "full")
        self.assertEqual(msg["card_layout"]["spacing"], 10)
        self.assertEqual(msg["card_layout"]["max_height"], 360)
        self.assertEqual(msg["card_layout"]["max_preview_blocks"], 4)
        self.assertEqual(msg["card_layout"]["max_preview_units"], 4)
        std_res = self.svc.push({
            "mode": "upsert",
            "card_key": "std-cap-demo",
            "title": "Std Cap",
            "card_layout": {"mode": "standard", "max_height": 500, "max_preview_blocks": 9, "max_preview_units": 8},
            "blocks": [{"type": "callout", "text": "ok"}],
        })
        self.assertEqual(std_res["message"]["card_layout"]["max_height"], 280)
        self.assertEqual(std_res["message"]["card_layout"]["max_preview_blocks"], 3)
        self.assertEqual(std_res["message"]["card_layout"]["max_preview_units"], 3)
        row = msg["blocks"][0]
        self.assertEqual(row["type"], "row")
        self.assertEqual(row["items"][0]["height"], 260)
        self.assertTrue(row["items"][0]["full_preview"])
        self.assertEqual(row["items"][1]["type"], "stack")
        self.assertEqual(len(row["items"][1]["items"]), 2)

    def test_candlestick_normalization_aliases_and_live_tick_patch(self) -> None:
        res = self.svc.push(
            {
                "mode": "upsert",
                "card_key": "stock-nvda",
                "card_layout": {"mode": "free", "header": "hidden"},
                "blocks": [
                    {
                        "id": "k_nvda",
                        "type": "kline",
                        "symbol": "NVDA",
                        "name": "NVIDIA Corp.",
                        "market": "NASDAQ · 盘中",
                        "currency": "$",
                        "timeframe": "1D",
                        "color_scheme": "us",
                        "prev_close": 135.0,
                        "overlays": ["MA5", "MA10", "MA20", "BOLL", "VWAP", "INVALID_OV"],
                        "sub_indicator": "macd",
                        "height": 260,
                        "candles": [
                            {"t": "12-27", "o": 134.0, "h": 137.0, "l": 133.5, "c": 135.0, "v": 150000000},
                            {"t": "12-30", "o": 135.5, "h": 140.2, "l": 135.0, "c": 139.0, "v": 182000000},
                        ],
                        "stats": [
                            {"label": "市盈率", "value": "54.2"},
                            {"label": "总市值", "value": "3.41T"},
                        ],
                        "reference_lines": [{"value": 130.0, "label": "成本", "tone": "warning"}],
                        "markers": [{"index": 1, "label": "B", "tone": "success"}],
                    }
                ],
            }
        )
        msg = res["message"]
        self.assertIn("NVDA", msg["summary"])
        blk = msg["blocks"][0]
        self.assertEqual(blk["type"], "candlestick")
        self.assertEqual(blk["height"], 260)
        self.assertEqual(blk["price"], 139.0)
        self.assertAlmostEqual(blk["change"], 4.0, places=4)
        self.assertEqual(blk["overlays"], ["MA5", "MA10", "MA20", "BOLL", "VWAP"])
        self.assertEqual(blk["sub_indicator"], "macd")

        # Live tick update_last_candle + append_candle via patch_card
        patched = self.svc.patch_card(
            "stock-nvda",
            {
                "patch_blocks": [
                    {
                        "id": "k_nvda",
                        "update_last_candle": {"h": 142.0, "c": 141.75, "v": 195000000},
                    }
                ]
            },
        )["message"]
        blk2 = patched["blocks"][0]
        self.assertEqual(len(blk2["candles"]), 2)
        self.assertEqual(blk2["candles"][-1]["c"], 141.75)
        self.assertEqual(blk2["candles"][-1]["h"], 142.0)
        self.assertEqual(blk2["price"], 141.75)
        self.assertAlmostEqual(blk2["change_pct"], 5.0, places=2)

        patched2 = self.svc.patch_card(
            "stock-nvda",
            {
                "patch_blocks": [
                    {
                        "id": "k_nvda",
                        "append_candle": {"t": "12-31", "o": 141.8, "h": 144.0, "l": 141.2, "c": 143.1, "v": 90000000},
                    }
                ]
            },
        )["message"]
        blk3 = patched2["blocks"][0]
        self.assertEqual(len(blk3["candles"]), 3)
        self.assertEqual(blk3["price"], 143.1)


if __name__ == "__main__":
    unittest.main()

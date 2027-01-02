"""Unit tests for Blocks v4 (v1.10.0): 62 cross-industry native block types."""
from __future__ import annotations

import unittest

from poster.schema import SURFACE_BLOCK_TIERS, VALID_BLOCK_TYPES, normalize_blocks, normalize_push_payload
from poster.schema_blocks_v4 import BLOCKS_V4_TYPE_ALIASES, BLOCKS_V4_TYPES


class TestBlocksV4V110(unittest.TestCase):
    def test_total_block_count_and_surface_tiers_complete(self) -> None:
        self.assertEqual(len(BLOCKS_V4_TYPES), 62)
        self.assertEqual(len(VALID_BLOCK_TYPES), 106)
        tiered = (
            set(SURFACE_BLOCK_TIERS["tier1_native"])
            | set(SURFACE_BLOCK_TIERS["tier2_widget_native_island_degraded"])
            | set(SURFACE_BLOCK_TIERS["tier3_summary_fallback"])
            | set(SURFACE_BLOCK_TIERS["tier4_forbidden"])
        )
        self.assertEqual(tiered, set(VALID_BLOCK_TYPES))

    def test_all_62_types_and_aliases_normalize(self) -> None:
        for btype in BLOCKS_V4_TYPES:
            with self.subTest(block=btype):
                out = normalize_blocks([{"type": btype, "title": f"T-{btype}", "value": "100"}])
                self.assertEqual(len(out), 1)
                self.assertEqual(out[0]["type"], btype)
        for alias, canonical in BLOCKS_V4_TYPE_ALIASES.items():
            with self.subTest(alias=alias):
                out = normalize_blocks([{"type": alias, "title": "AliasTest"}])
                self.assertEqual(len(out), 1)
                self.assertEqual(out[0]["type"], canonical)

    def test_empty_v4_block_is_dropped_and_summary_derived(self) -> None:
        self.assertEqual(normalize_blocks([{"type": "otp_code"}]), [])
        res = normalize_push_payload({"blocks": [{"type": "otp_code", "title": "GitHub", "value": "482 917"}]})
        self.assertIn("482 917", res["summary"])

    def test_all_62_v4_boundary_and_malformed_inputs(self) -> None:
        for btype in BLOCKS_V4_TYPES:
            with self.subTest(empty_v4=btype):
                # 仅含 type/tone/非法 URL 时必须被安全丢弃
                self.assertEqual(
                    normalize_blocks([
                        {
                            "type": btype,
                            "tone": "invalid_tone",
                            "url": "javascript:alert(1)",
                            "image": "javascript:alert(2)",
                        }
                    ]),
                    [],
                )

        # 越界数组、超长字段、NaN/Inf 浮点与 progress 越界归约
        overstuffed = {
            "type": "eval_matrix",
            "title": "X" * 300,
            "subtitle": "Y" * 500,
            "progress": 180,
            "height": 9999,
            "url": "javascript:alert(1)",
            "image": "data:image/svg+xml,<svg/>",
            "num": float("nan"),
            "num2": float("inf"),
            "items": [{"label": f"i{i}", "value": str(i)} for i in range(60)],
            "metrics": [{"label": f"m{i}", "value": str(i)} for i in range(30)],
            "tags": [f"t{i}" for i in range(30)],
            "values": [float(i) for i in range(300)],
            "values2": [float(i) for i in range(200)],
            "matrix": [[1, 2, 3, 4, 5, 6, 7, 8, 9, 10] for _ in range(12)],
            "points": [{"x": i, "y": i, "r": 2} for i in range(100)],
            "nodes": [{"label": f"n{i}"} for i in range(30)],
            "edges": [{"from": f"a{i}", "to": f"b{i}", "value": i} for i in range(50)],
        }
        out = normalize_blocks([overstuffed])[0]
        self.assertEqual(len(out["title"]), 120)
        self.assertEqual(len(out["subtitle"]), 280)
        self.assertEqual(out["progress"], 1.0)
        self.assertEqual(out["height"], 320)
        self.assertNotIn("url", out)
        self.assertNotIn("image", out)
        self.assertNotIn("num", out)
        self.assertNotIn("num2", out)
        self.assertEqual(len(out["items"]), 24)
        self.assertEqual(len(out["metrics"]), 12)
        self.assertEqual(len(out["tags"]), 12)
        self.assertEqual(len(out["values"]), 182)
        self.assertEqual(len(out["values2"]), 90)
        self.assertEqual(len(out["matrix"]), 8)
        self.assertEqual(len(out["matrix"][0]), 8)
        self.assertEqual(len(out["points"]), 60)
        self.assertEqual(len(out["nodes"]), 12)
        self.assertEqual(len(out["edges"]), 24)

        # 未知块与混合有效块：未知块静默丢弃，有效块保留且摘要自动派生
        mixed = normalize_push_payload({
            "blocks": [
                {"type": "future_v5_quantum_card", "title": "ignored"},
                {"type": "token_usage", "title": "Gemini", "value": "$1.20"},
            ]
        })
        self.assertEqual([b["type"] for b in mixed["blocks"]], ["token_usage"])
        self.assertIn("Gemini", mixed["summary"])

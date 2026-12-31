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

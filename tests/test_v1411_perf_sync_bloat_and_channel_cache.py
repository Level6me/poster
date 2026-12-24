"""Regression tests for v1.4.11: sync_events bloat reduction (~40x smaller), O(1) incremental channel cache, and live_card preservation."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from poster.auth import SYNC_EVENT_MAX_PER_USER
from poster.db import PosterDB
from poster.service import PosterService


class TestV1411PerfSyncBloatAndChannelCache(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self.tmp.name) / "poster.db")
        self.svc = PosterService(self.db)
        self.key = self.svc.create_push_key("perf-owner")
        self.owner = int(self.key["id"])

    def tearDown(self) -> None:
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_sync_event_payload_is_slim_without_channels_or_huge_html(self) -> None:
        # Create 25 channels so full channels_snap would be several KB
        for i in range(25):
            self.svc.upsert_channel({"id": f"ch{i}", "name": f"Channel {i}"}, owner_key_id=self.owner)
        huge_html = "<div>" + ("长图文内容" * 4000) + "</div>"
        self.svc.push(
            {
                "channel": "ch0",
                "title": "长图文测试",
                "body": "正文摘要" * 600,
                "blocks": [{"type": "html", "html": huge_html}],
            },
            owner_key_id=self.owner,
        )
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT payload_json FROM sync_events WHERE entity_type='message' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        raw = str(row["payload_json"])
        self.assertLess(len(raw), 3000, f"sync_event payload too large: {len(raw)} bytes")
        self.assertNotIn('"channels":', raw)
        self.assertIn('"lite":true', raw)

    def test_incremental_channel_cache_matches_fresh_db_rollup(self) -> None:
        self.svc.upsert_channel({"id": "news", "name": "新闻"}, owner_key_id=self.owner)
        self.svc.upsert_channel({"id": "news.tech", "name": "科技", "parent_id": "news"}, owner_key_id=self.owner)
        self.svc.upsert_channel({"id": "news.tech.ai", "name": "AI", "parent_id": "news.tech"}, owner_key_id=self.owner)
        # Prime cache
        _ = self.svc.list_channels(owner_key_id=self.owner)

        # Push 12 active + 8 passive messages into 3rd-level channel
        for i in range(12):
            self.svc.push({"channel": "news.tech.ai", "title": f"a{i}", "level": "active"}, owner_key_id=self.owner)
        for i in range(8):
            self.svc.push({"channel": "news.tech.ai", "title": f"p{i}", "level": "passive"}, owner_key_id=self.owner)

        cached = {c["id"]: c for c in self.svc.list_channels(owner_key_id=self.owner)}
        self.svc._invalidate_channels_cache(self.owner)
        fresh = {c["id"]: c for c in self.svc.list_channels(owner_key_id=self.owner)}

        for cid in ("news", "news.tech", "news.tech.ai"):
            for field in ("total", "unread", "active_unread", "direct_total", "direct_unread", "direct_active_unread"):
                self.assertEqual(cached[cid][field], fresh[cid][field], f"mismatch {cid}.{field}")
        self.assertEqual(fresh["news"]["total"], 20)
        self.assertEqual(fresh["news"]["unread"], 20)
        self.assertEqual(fresh["news"]["active_unread"], 12)

    def test_live_card_sync_payload_keeps_full_blocks_and_sync_cap_reduced(self) -> None:
        self.assertEqual(SYNC_EVENT_MAX_PER_USER, 500)
        self.svc.push(
            {
                "kind": "live_card",
                "card_key": "lc-full-1",
                "title": "Live",
                "blocks": [
                    {"type": "metrics", "items": [{"key": "a", "label": "A", "value": "1"}]},
                    {"type": "callout", "display": "detail", "text": "must keep"},
                ],
            },
            owner_key_id=self.owner,
        )
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT payload_json FROM sync_events WHERE entity_type='live_card' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertIn("must keep", str(row["payload_json"]))


if __name__ == "__main__":
    unittest.main()

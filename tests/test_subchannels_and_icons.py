"""Unit tests for 2-level sub-channels and pushable channel icons."""
from __future__ import annotations

import os
import tempfile
import unittest

from poster.db import PosterDB
from poster.schema import normalize_channel_icon, normalize_push_payload, parse_channel_hierarchy
from poster.service import PosterService


class TestSubchannelsAndChannelIcons(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "poster.db")
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db)

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_parse_channel_hierarchy_and_icon_normalization(self) -> None:
        cid, disp, pid, pdisp = parse_channel_hierarchy("ops/prod")
        self.assertEqual((cid, disp, pid, pdisp), ("ops.prod", "prod", "ops", "ops"))

        cid2, disp2, pid2, pdisp2 = parse_channel_hierarchy("ops", "db")
        self.assertEqual((cid2, disp2, pid2, pdisp2), ("ops.db", "db", "ops", "ops"))

        cid3, disp3, pid3, _ = parse_channel_hierarchy("alerts")
        self.assertEqual((cid3, disp3, pid3), ("alerts", "alerts", ""))

        self.assertEqual(normalize_channel_icon("🚀"), "🚀")
        self.assertEqual(
            normalize_channel_icon("https://cdn.example.com/icon.png"),
            "https://cdn.example.com/icon.png",
        )
        self.assertEqual(
            normalize_channel_icon("/media/0123456789abcdef0123456789abcdef.png"),
            "/media/0123456789abcdef0123456789abcdef.png",
        )
        self.assertEqual(normalize_channel_icon("javascript:alert(1)", default="📌"), "javascript:alert")

        norm = normalize_push_payload(
            {
                "channel": "ops/db",
                "channel_name": "数据库",
                "channel_icon": "https://cdn.example.com/pg.png",
                "channel_color": "indigo",
                "title": "延迟恢复",
            }
        )
        self.assertEqual(norm["channel"], "ops.db")
        self.assertEqual(norm["parent_channel"], "ops")
        self.assertEqual(norm["channel_display"], "数据库")
        self.assertEqual(norm["channel_icon"], "https://cdn.example.com/pg.png")
        self.assertEqual(norm["channel_color"], "indigo")

    def test_subchannel_auto_create_rollup_query_and_icon_lock(self) -> None:
        # Push to ops/prod with HTTPS channel icon
        res1 = self.svc.push(
            {
                "channel": "ops/prod",
                "channel_name": "生产环境",
                "channel_icon": "https://cdn.example.com/prod.png",
                "title": "发布完成",
            }
        )
        self.assertTrue(res1["ok"])

        # Push to ops/db using explicit subchannel field
        res2 = self.svc.push(
            {
                "channel": "ops",
                "subchannel": "db",
                "channel_name": "数据库",
                "channel_icon": "🗄️",
                "title": "备份成功",
            }
        )
        self.assertTrue(res2["ok"])

        channels = {c["id"]: c for c in self.svc.list_channels()}
        self.assertIn("ops", channels)
        self.assertIn("ops.prod", channels)
        self.assertIn("ops.db", channels)
        self.assertEqual(channels["ops.prod"]["parent_id"], "ops")
        self.assertEqual(channels["ops.prod"]["icon"], "https://cdn.example.com/prod.png")
        self.assertEqual(channels["ops.db"]["icon"], "🗄️")

        # Parent rolls up children's unread counts
        self.assertEqual(channels["ops"]["direct_unread"], 0)
        self.assertEqual(channels["ops"]["unread"], 2)
        self.assertEqual(channels["ops.prod"]["unread"], 1)

        # Querying parent returns messages from both sub-channels
        parent_msgs = self.svc.list_messages(channel="ops")
        self.assertEqual(parent_msgs["total"], 2)
        sub_msgs = self.svc.list_messages(channel="ops.prod")
        self.assertEqual(sub_msgs["total"], 1)

        # Manual channel icon edit locks icon against push overwrites
        self.svc.upsert_channel(
            {
                "id": "ops.prod",
                "name": "生产环境",
                "icon": "https://cdn.example.com/custom.png",
                "parent_id": "ops",
            }
        )
        self.svc.push(
            {
                "channel": "ops/prod",
                "channel_icon": "https://cdn.example.com/other.png",
                "title": "普通推送不应覆盖手动图标",
            }
        )
        ch_after = {c["id"]: c for c in self.svc.list_channels()}["ops.prod"]
        self.assertEqual(ch_after["icon"], "https://cdn.example.com/custom.png")

        # Deleting parent promotes sub-channels to top-level
        self.svc.delete_channel("ops")
        ch_after_del = {c["id"]: c for c in self.svc.list_channels()}
        self.assertNotIn("ops", ch_after_del)
        self.assertEqual(ch_after_del["ops.prod"]["parent_id"], "")
        self.assertEqual(ch_after_del["ops.db"]["parent_id"], "")


if __name__ == "__main__":
    unittest.main()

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

        # 删除父分类默认级联删除其下所有子分类及名下消息（不再转移到 default）
        default_before = self.svc.list_messages(channel="default")["total"]
        self.svc.delete_channel("ops")
        ch_after_del = {c["id"]: c for c in self.svc.list_channels()}
        self.assertNotIn("ops", ch_after_del)
        self.assertNotIn("ops.prod", ch_after_del)
        self.assertNotIn("ops.db", ch_after_del)
        self.assertEqual(self.svc.list_messages(channel="default")["total"], default_before)

    def test_clear_channel_messages_parent_and_child(self):
        self.svc.push({"channel": "social/x", "title": "X 推文 1"})
        self.svc.push({"channel": "social/x", "title": "X 推文 2"})
        self.svc.push({"channel": "social/weibo", "title": "微博动态 1"})
        self.svc.push({"channel": "default", "title": "综合消息 1"})
        self.svc.push({"channel": "social/x", "mode": "upsert", "card_key": "social-live-x", "title": "X 实时卡"})
        self.svc.push({"channel": "social/weibo", "mode": "upsert", "card_key": "social-live-wb", "title": "微博实时卡"})

        # 1. scope="inbox"：仅清空该子分类普通消息，保留其他子分类与实时卡
        res_sub = self.svc.clear_channel_messages("social.x", scope="inbox")
        self.assertTrue(res_sub["ok"])
        self.assertEqual(res_sub["scope"], "inbox")
        self.assertEqual(res_sub["deleted"], 2)
        self.assertEqual(self.svc.list_messages(channel="social.x", kind="message")["total"], 0)
        self.assertEqual(self.svc.list_messages(channel="social.weibo", kind="message")["total"], 1)
        self.assertEqual(self.svc.list_messages(kind="live_card")["total"], 2)

        # 2. scope="live_cards"：仅清空实时卡，保留收件箱普通消息
        res_live = self.svc.clear_channel_messages("social.x", scope="live_cards")
        self.assertTrue(res_live["ok"])
        self.assertEqual(res_live["scope"], "live_cards")
        self.assertEqual(res_live["deleted"], 1)
        self.assertEqual(self.svc.list_messages(channel="social.x", kind="live_card")["total"], 0)
        self.assertEqual(self.svc.list_messages(channel="social.weibo", kind="live_card")["total"], 1)
        self.assertEqual(self.svc.list_messages(channel="social.weibo", kind="message")["total"], 1)

        # 3. scope="all"：父分类同时清空名下剩余普通消息与实时卡，不影响 default
        self.svc.push({"channel": "social", "title": "父分类直属消息"})
        res_parent = self.svc.clear_channel_messages("social", scope="all")
        self.assertEqual(res_parent["scope"], "all")
        self.assertEqual(res_parent["deleted"], 3)  # weibo 普通消息 + 父直属消息 + weibo 实时卡
        self.assertEqual(self.svc.list_messages(channel="social", kind="message")["total"], 0)
        self.assertEqual(self.svc.list_messages(channel="social", kind="live_card")["total"], 0)
        self.assertEqual(self.svc.list_messages(channel="default", kind="message")["total"], 1)
        self.assertEqual(res_parent["unread"], 1)

        with self.assertRaises(ValueError):
            self.svc.clear_channel_messages("social", scope="invalid_scope")

    def test_live_card_modes_and_states(self):
        # 1. 常驻型卡片（金价）支持 stale_after 与 paused 休市状态
        self.svc.push(
            {
                "mode": "upsert",
                "card_key": "gold-price",
                "card_mode": "persistent",
                "card_state": "live",
                "stale_after": 600,
                "title": "实时金价",
            }
        )
        res_pause = self.svc.patch_card(
            "gold-price",
            {"card_state": "paused", "state_label": "已休市"},
        )
        self.assertEqual(res_pause["message"]["card_mode"], "persistent")
        self.assertEqual(res_pause["message"]["card_state"], "paused")
        self.assertEqual(res_pause["message"]["state_label"], "已休市")
        self.assertEqual(res_pause["message"]["stale_after"], 600)

        # 2. 过程型卡片：进度到 100% 自动流转为 completed 并触发 complete_ttl
        self.svc.push(
            {
                "mode": "upsert",
                "card_key": "deploy-job",
                "card_mode": "process",
                "auto_unpin_after": 300,
                "complete_ttl": 3600,
                "title": "构建发布",
                "progress": {"label": "编译中", "percent": 40},
            }
        )
        res_done = self.svc.patch_card(
            "deploy-job",
            {"progress": {"label": "发布完成", "percent": 100}},
        )
        msg = res_done["message"]
        self.assertEqual(msg["card_mode"], "process")
        self.assertEqual(msg["card_state"], "completed")
        self.assertGreater(msg["started_at"], 0)
        self.assertGreater(msg["finished_at"], 0)
        self.assertGreater(msg["expires_at"], 0)

        # 3. 主动恢复为 live 时自动清除 finished_at 与 complete_ttl 写入的 expires_at
        res_revive = self.svc.patch_card("deploy-job", {"card_state": "live"})
        revived = res_revive["message"]
        self.assertEqual(revived["card_state"], "live")
        self.assertEqual(revived["finished_at"], 0.0)
        self.assertEqual(revived["expires_at"], 0.0)

        # 4. 进度卡支持 ends_at 与自定义 hide_after，且延后 ends_at 或切回 live 可恢复显示
        import time as _t

        past_ts = round(_t.time() - 30, 3)
        future_ts = round(_t.time() + 600, 3)
        self.svc.push(
            {
                "mode": "upsert",
                "card_key": "timed-process",
                "card_mode": "process",
                "ends_at": past_ts,
                "hide_after": 0,
                "title": "定时任务",
            }
        )
        # 标记已完成后，延后 ends_at 到未来自动恢复为 live
        self.svc.patch_card("timed-process", {"card_state": "completed"})
        res_extend = self.svc.patch_card("timed-process", {"ends_at": future_ts, "hide_after": 120})
        ext_msg = res_extend["message"]
        self.assertEqual(ext_msg["card_state"], "live")
        self.assertEqual(ext_msg["finished_at"], 0.0)
        self.assertAlmostEqual(ext_msg["ends_at"], future_ts, places=2)
        self.assertEqual(ext_msg["hide_after"], 120)

        # 传入 hide_after="default" 可清空协议显式覆盖，回退默认（7200 秒 = 2 小时自动收起）
        res_clear = self.svc.patch_card("timed-process", {"hide_after": "default"})
        self.assertIsNone(res_clear["message"]["hide_after"])
        # 支持别名 collapse_after
        res_alias = self.svc.patch_card("timed-process", {"collapse_after": 1800})
        self.assertEqual(res_alias["message"]["hide_after"], 1800)
        from poster.schema import PUSH_SCHEMA_V1
        self.assertEqual(PUSH_SCHEMA_V1["card_lifecycle"]["process_defaults"]["hide_after"], 7200)

        # 5. 极简 URL (/p/<key>/...) 同样支持 card_mode / ends_in / hide_after 参数及进度 100% 自动完成
        import json
        import threading
        import urllib.request
        from poster.server import PosterHTTPServer

        key = self.svc.create_push_key("url-process")["token"]
        srv = PosterHTTPServer(("127.0.0.1", 0), self.svc)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            url1 = (
                f"http://127.0.0.1:{port}/p/{key}/deploy/running"
                "?mode=upsert&card_key=url-job&card_mode=process&progress=50&ends_in=600&hide_after=180"
            )
            with opener.open(url1, timeout=5) as resp:
                b1 = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(b1["message"]["card_mode"], "process")
                self.assertEqual(b1["message"]["card_state"], "live")
                self.assertEqual(b1["message"]["hide_after"], 180)
                self.assertGreater(b1["message"]["ends_at"], _t.time() + 500)

            url2 = (
                f"http://127.0.0.1:{port}/p/{key}/deploy/done"
                "?mode=upsert&card_key=url-job&card_mode=process&progress=100"
            )
            with opener.open(url2, timeout=5) as resp:
                b2 = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(b2["message"]["card_state"], "completed")
                self.assertGreater(b2["message"]["finished_at"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_clear_channel_http_route(self):
        import json
        import threading
        import urllib.error
        import urllib.request
        from poster.server import PosterHTTPServer

        key = self.svc.create_push_key("clear-route")["token"]
        owner = self.svc.verify_push_key(key)["id"]
        self.svc.push({"channel": "ops/prod", "title": "路由清空测试"}, owner_key_id=owner)
        self.svc.push(
            {"channel": "ops/prod", "mode": "upsert", "card_key": "ops-live-1", "title": "路由实时卡"},
            owner_key_id=owner,
        )

        srv = PosterHTTPServer(("127.0.0.1", 0), self.svc)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            # scope=live_cards 仅清空实时卡，保留普通消息
            req_live = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/app/channels/ops/clear",
                data=b'{"scope":"live_cards"}',
                headers={"X-Poster-Key": key, "Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req_live, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertTrue(body["ok"])
                self.assertEqual(body["scope"], "live_cards")
                self.assertEqual(body["deleted"], 1)
            self.assertEqual(self.svc.list_messages(channel="ops", kind="message", owner_key_id=owner)["total"], 1)

            # scope=inbox 清空剩余普通消息
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/app/channels/ops/clear",
                data=b'{"scope":"inbox"}',
                headers={"X-Poster-Key": key, "Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertTrue(body["ok"])
                self.assertEqual(body["scope"], "inbox")
                self.assertEqual(body["deleted"], 1)

            # scope=all 同时清空普通消息与实时卡
            self.svc.push({"channel": "ops/prod", "title": "全部清空-消息"}, owner_key_id=owner)
            self.svc.push(
                {"channel": "ops/prod", "mode": "upsert", "card_key": "ops-live-2", "title": "全部清空-实时卡"},
                owner_key_id=owner,
            )
            req_all = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/app/channels/ops/clear",
                data=b'{"scope":"all"}',
                headers={"X-Poster-Key": key, "Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req_all, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertEqual(body["scope"], "all")
                self.assertEqual(body["deleted"], 2)

            req404 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/app/channels/nonexistent/clear",
                data=b"{}",
                headers={"X-Poster-Key": key, "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req404, timeout=5)
            self.assertEqual(ctx.exception.code, 404)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_three_level_channels_full_lifecycle(self):
        # 1. 创建一级 → 二级 → 三级频道，并禁止四级嵌套与环路
        self.svc.upsert_channel({"id": "ops", "name": "运维", "quiet_start": "23:00", "quiet_end": "07:00"})
        self.svc.upsert_channel({"id": "k8s", "name": "K8s", "parent_id": "ops"})
        self.svc.upsert_channel({"id": "prod", "name": "生产集群", "parent_id": "k8s"})

        # 四级嵌套必须被拦截
        with self.assertRaises(ValueError):
            self.svc.upsert_channel({"id": "node1", "name": "节点1", "parent_id": "prod"})
        # 环路（把后代设为自己的父级）必须被拦截
        with self.assertRaises(ValueError):
            self.svc.upsert_channel({"id": "ops", "name": "运维", "parent_id": "k8s"})
        # 移动已有二层子树到二级下（会导致总深度 4）必须被拦截
        self.svc.upsert_channel({"id": "biz", "name": "业务"})
        self.svc.upsert_channel({"id": "pay", "name": "支付", "parent_id": "biz"})
        with self.assertRaises(ValueError):
            self.svc.upsert_channel({"id": "biz", "name": "业务", "parent_id": "k8s"})

        # 2. 推送到三级频道：计数自底向上汇总（三级 → 二级 → 一级），且免打扰沿父链继承
        self.svc.push({"channel": "prod", "title": "生产告警 1"})
        self.svc.push({"channel": "k8s", "title": "K8s 事件 1"})
        channels = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(channels["prod"]["unread"], 1)
        self.assertEqual(channels["k8s"]["direct_unread"], 1)
        self.assertEqual(channels["k8s"]["unread"], 2)
        self.assertEqual(channels["ops"]["direct_unread"], 0)
        self.assertEqual(channels["ops"]["unread"], 2)

        with self.db.tx(write=False) as conn:
            prod_rec = self.svc.ensure_channel(conn, "prod")
            self.assertEqual(prod_rec.get("effective_quiet_start"), "23:00")
            self.assertEqual(prod_rec.get("effective_quiet_end"), "07:00")

        # 3. 查询与一键标已读递归覆盖三级子树
        self.assertEqual(self.svc.list_messages(channel="ops")["total"], 2)
        self.assertEqual(self.svc.list_messages(channel="k8s")["total"], 2)
        self.assertEqual(self.svc.list_messages(channel="prod")["total"], 1)

        marked = self.svc.mark_all_read("ops")
        self.assertEqual(marked["updated"], 2)
        self.assertEqual(marked["unread"], 0)

        # 4. 清空一级分类递归清空其下二/三级消息
        self.svc.push({"channel": "prod", "title": "生产告警 2"})
        cleared = self.svc.clear_channel_messages("ops")
        self.assertEqual(cleared["deleted"], 3)
        self.assertEqual(self.svc.list_messages(channel="ops")["total"], 0)

        # 5. 删除中间（二级）分类时，级联删除其下三级子分类及名下所有消息/实时卡，不转移至 default，保留同级及以上
        self.svc.push({"channel": "prod", "title": "三级待删除消息"})
        self.svc.push({"channel": "prod", "mode": "upsert", "card_key": "prod-card", "title": "三级待删除实时卡"})
        self.svc.push({"channel": "k8s", "title": "二级待删除消息"})
        default_before = self.svc.list_messages(channel="default")["total"]
        self.svc.delete_channel("k8s")
        ch_after = {c["id"]: c for c in self.svc.list_channels()}
        self.assertIn("ops", ch_after)
        self.assertNotIn("k8s", ch_after)
        self.assertNotIn("prod", ch_after)
        self.assertEqual(self.svc.list_messages(channel="ops")["total"], 0)
        self.assertEqual(self.svc.list_messages(kind="live_card")["total"], 0)
        self.assertEqual(self.svc.list_messages(channel="default")["total"], default_before)
        self.assertEqual(self.svc.list_messages(kind="live_card")["total"], 0)

    def test_parent_channel_metadata_create_and_backfill(self) -> None:
        # 1. 解析 parent_channel_name / parent_channel_icon / parent_channel_color 及其驼峰别名
        norm = normalize_push_payload(
            {
                "channel": "weather/live",
                "channel_name": "实时天气",
                "channel_icon": "🌤️",
                "parentChannelName": "全球气象",
                "parentChannelIcon": "🌦️",
                "parentChannelColor": "indigo",
                "title": "北京晴",
            }
        )
        self.assertEqual(norm["parent_channel"], "weather")
        self.assertEqual(norm["parent_channel_display"], "全球气象")
        self.assertEqual(norm["parent_channel_icon"], "🌦️")
        self.assertEqual(norm["parent_channel_color"], "indigo")

        # 2. 全新推送二级频道：一次请求同时创建带中文名和图标的一级父频道与二级子频道
        self.svc.push(
            {
                "channel": "weather/live",
                "channel_name": "实时天气",
                "channel_icon": "🌤️",
                "parent_channel_name": "全球气象",
                "parent_channel_icon": "🌦️",
                "parent_channel_color": "teal",
                "title": "北京 12°C",
            }
        )
        chs = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs["weather"]["name"], "全球气象")
        self.assertEqual(chs["weather"]["icon"], "🌦️")
        self.assertEqual(chs["weather"]["color"], "teal")
        self.assertEqual(chs["weather.live"]["name"], "实时天气")
        self.assertEqual(chs["weather.live"]["icon"], "🌤️")

        # 3. 历史已存在的默认英文名 + 默认图钉父频道：后续携带父频道元信息可自动补齐中文名与图标
        self.svc.push({"channel": "alerts/snow", "channel_name": "降雪预警", "channel_icon": "❄️", "title": "旧版推送"})
        chs_before = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_before["alerts"]["name"], "alerts")
        self.assertEqual(chs_before["alerts"]["icon"], "📌")

        self.svc.push(
            {
                "channel": "alerts/snow",
                "channel_name": "降雪预警",
                "channel_icon": "❄️",
                "parent_channel_name": "气象告警",
                "parent_channel_icon": "⚠️",
                "parent_channel_color": "danger",
                "title": "新版推送",
            }
        )
        chs_after = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_after["alerts"]["name"], "气象告警")
        self.assertEqual(chs_after["alerts"]["icon"], "⚠️")
        self.assertEqual(chs_after["alerts"]["color"], "danger")

        # 4. 已有自定义中文名的父频道不会被后续推送覆盖名称
        self.svc.push(
            {
                "channel": "alerts/snow",
                "parent_channel_name": "不应覆盖",
                "title": "再次推送",
            }
        )
        self.assertEqual({c["id"]: c for c in self.svc.list_channels()}["alerts"]["name"], "气象告警")

        # 5. 非默认专用密钥：可补齐仅自己使用的默认占位频道，但绝不能篡改其他信箱在用的频道
        default_owner = self.svc.default_owner_key_id()
        key_rec = self.svc.create_push_key("weather-bot")
        bot_owner = int(key_rec["id"])
        self.assertNotEqual(bot_owner, default_owner)

        self.svc.push({"channel": "meteo/live", "title": "旧推送"}, owner_key_id=bot_owner)
        self.svc.push(
            {
                "channel": "meteo/live",
                "channel_name": "实时天气",
                "channel_icon": "🌤️",
                "parent_channel_name": "全球气象",
                "parent_channel_icon": "🌦️",
                "title": "新推送",
            },
            owner_key_id=bot_owner,
        )
        chs_bot = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_bot["meteo"]["name"], "全球气象")
        self.assertEqual(chs_bot["meteo"]["icon"], "🌦️")
        self.assertEqual(chs_bot["meteo.live"]["name"], "实时天气")
        self.assertEqual(chs_bot["meteo.live"]["icon"], "🌤️")

        # 默认信箱创建的共享占位频道，非默认密钥无权修改其名称或图标
        self.svc.push({"channel": "shared/sub", "title": "默认信箱消息"}, owner_key_id=default_owner)
        self.svc.push(
            {
                "channel": "shared/sub",
                "parent_channel_name": "越权改名",
                "parent_channel_icon": "😈",
                "title": "外部尝试",
            },
            owner_key_id=bot_owner,
        )
        chs_shared = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_shared["shared"]["name"], "shared")
        self.assertEqual(chs_shared["shared"]["icon"], "📌")

    def test_active_unread_excludes_passive_and_rolls_up(self):
        self.svc.push({"channel": "alerts/prod", "title": "线上告警", "level": "active"})
        self.svc.push({"channel": "alerts/prod", "title": "严重故障", "level": "critical"})
        self.svc.push({"channel": "alerts/prod", "title": "静默日志", "level": "passive"})
        self.svc.push({"channel": "alerts/rss", "title": "订阅更新", "level": "passive"})
        self.svc.push({"channel": "alerts", "title": "紧急通知", "level": "timeSensitive"})

        channels = {c["id"]: c for c in self.svc.list_channels()}
        # 子频道直属计数：passive 计入 unread，但不计入 active_unread / direct_active_unread
        self.assertEqual(channels["alerts.prod"]["unread"], 3)
        self.assertEqual(channels["alerts.prod"]["direct_unread"], 3)
        self.assertEqual(channels["alerts.prod"]["active_unread"], 2)
        self.assertEqual(channels["alerts.prod"]["direct_active_unread"], 2)

        self.assertEqual(channels["alerts.rss"]["unread"], 1)
        self.assertEqual(channels["alerts.rss"]["active_unread"], 0)
        self.assertEqual(channels["alerts.rss"]["direct_active_unread"], 0)

        # 父频道向上汇总 active_unread，同时保留自身 direct_active_unread
        self.assertEqual(channels["alerts"]["unread"], 5)
        self.assertEqual(channels["alerts"]["direct_unread"], 1)
        self.assertEqual(channels["alerts"]["active_unread"], 3)
        self.assertEqual(channels["alerts"]["direct_active_unread"], 1)

        # 与 _owner_scoped_snapshot 口径保持一致
        default_owner = self.svc.default_owner_key_id()
        snap = self.svc._owner_scoped_snapshot({default_owner})
        snap_channels = {c["id"]: c for c in snap["channels"][default_owner]}
        self.assertEqual(snap_channels["alerts.prod"]["direct_active_unread"], 2)
        self.assertEqual(snap_channels["alerts.rss"]["direct_active_unread"], 0)
        self.assertEqual(snap_channels["alerts"]["active_unread"], 3)
        self.assertEqual(snap_channels["alerts"]["direct_active_unread"], 1)


if __name__ == "__main__":
    unittest.main()

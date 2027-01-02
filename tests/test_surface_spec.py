"""Contract & behavior tests for the unified Dynamic Island / Live Activity / Widget Surface Spec."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from poster.apns import APNsConfig, redact_apns_payload_for_relay
from poster.db import PosterDB
from poster.schema import (
    APPLE_DATE_REFERENCE_OFFSET,
    PUSH_SCHEMA_V1,
    SURFACE_BLOCK_TIERS,
    SURFACE_LIMITS,
    SURFACE_SCHEMA_VERSION,
    SURFACE_STATES,
    SURFACE_TEMPLATES,
    VALID_BLOCK_TYPES,
    build_live_activity_payload,
    derive_surface_projection,
    normalize_push_payload,
    surface_state_hash,
)
from poster.service import PosterService


class TestSurfaceSpecContract(unittest.TestCase):
    def test_all_106_blocks_classified_without_gaps_or_duplicates(self) -> None:
        tiers = [
            SURFACE_BLOCK_TIERS["tier1_native"],
            SURFACE_BLOCK_TIERS["tier2_widget_native_island_degraded"],
            SURFACE_BLOCK_TIERS["tier3_summary_fallback"],
            SURFACE_BLOCK_TIERS["tier4_forbidden"],
        ]
        flattened = [b for group in tiers for b in group]
        self.assertEqual(len(flattened), len(set(flattened)), "存在重复分类的块类型")
        self.assertEqual(set(flattened), set(VALID_BLOCK_TYPES), "SURFACE_BLOCK_TIERS 与 VALID_BLOCK_TYPES 必须 100% 闭环")
        # transparent_containers 必须是 tier4_forbidden 的子集
        self.assertTrue(
            set(SURFACE_BLOCK_TIERS["transparent_containers"]).issubset(set(SURFACE_BLOCK_TIERS["tier4_forbidden"]))
        )
        # schema.clients.widget_live_activity 暴露最新单一真源
        wla = PUSH_SCHEMA_V1["clients"]["widget_live_activity"]
        self.assertEqual(wla["surface_version"], SURFACE_SCHEMA_VERSION)
        self.assertEqual(tuple(wla["templates"]), SURFACE_TEMPLATES)
        self.assertEqual(tuple(wla["states"]), SURFACE_STATES)

    def test_normalize_surface_config_in_meta(self) -> None:
        norm = normalize_push_payload({
            "kind": "live_card",
            "card_key": "build-1",
            "title": "发布任务",
            "surface": {
                "enabled": True,
                "live_activity": "start",
                "template": "progress",
                "icon": "shippingbox.fill",
                "compact_trailing": "4/6",
                "stale_after": 300,
                "dismiss_after": 45,
            },
        })
        surf = norm["meta"]["surface"]
        self.assertTrue(surf["enabled"])
        self.assertEqual(surf["live_activity"], "start")
        self.assertEqual(surf["template"], "progress")
        self.assertEqual(surf["icon"], "shippingbox.fill")
        self.assertEqual(surf["compact_trailing"], "4/6")
        self.assertEqual(surf["stale_after"], 300)
        self.assertEqual(surf["dismiss_after"], 45)

    def test_derive_countdown_progress_kpi_and_row_flattening(self) -> None:
        now = 1_750_000_000.0

        # 1) countdown 优先级最高
        cd_proj = derive_surface_projection({
            "kind": "live_card",
            "card_key": "sla",
            "started_at": now - 60,
            "blocks": [
                {"type": "progress", "percent": 50, "status": "进行中"},
                {"type": "countdown", "label": "发布窗口", "target_ts": now + 600, "mode": "countdown", "tone": "warning"},
            ],
        }, now=now)
        self.assertEqual(cd_proj["template"], "timer")
        self.assertEqual(cd_proj["tone"], "warning")
        self.assertEqual(cd_proj["timer"]["mode"], "countdown")
        self.assertAlmostEqual(cd_proj["timer"]["end"], (now + 600) - APPLE_DATE_REFERENCE_OFFSET)

        # 2) steps 折算为 progress
        steps_proj = derive_surface_projection({
            "kind": "live_card",
            "card_key": "ci",
            "blocks": [
                {
                    "type": "steps",
                    "items": [
                        {"label": "Lint", "status": "done"},
                        {"label": "Build", "status": "active"},
                        {"label": "Deploy", "status": "pending"},
                    ],
                }
            ],
        }, now=now)
        self.assertEqual(steps_proj["template"], "progress")
        self.assertAlmostEqual(steps_proj["percent"], 33.3)
        self.assertEqual(steps_proj["status"], "Build")
        self.assertEqual(steps_proj["compact"]["trailing"], "1/3")

        # 3) row 布局容器自动穿透提取 hero_kpi + metrics
        kpi_proj = derive_surface_projection({
            "kind": "live_card",
            "card_key": "srv",
            "blocks": [
                {"type": "section", "title": "系统监控"},
                {
                    "type": "row",
                    "items": [
                        {"type": "hero_kpi", "label": "CPU", "value": "42", "unit": "%", "delta": "+3%"},
                        {"type": "metrics", "items": [{"label": "MEM", "value": "6.2", "unit": "G"}]},
                    ],
                },
            ],
        }, now=now)
        self.assertEqual(kpi_proj["template"], "kpi")
        self.assertEqual(kpi_proj["primary"]["value"], "42%")
        self.assertEqual(kpi_proj["primary"]["delta"], "+3%")
        self.assertEqual(kpi_proj["metrics"][0]["label"], "MEM")
        self.assertEqual(kpi_proj["compact"]["trailing"], "42%")

        # 4) tier4 禁止块（html / gallery / table / log_tail）不得泄漏，回落到 status
        fb_proj = derive_surface_projection({
            "kind": "live_card",
            "card_key": "raw",
            "summary": "纯摘要文本",
            "blocks": [
                {"type": "html", "html": "<b>secret</b>"},
                {"type": "log_tail", "lines": [{"level": "info", "text": "line1"}]},
            ],
        }, now=now)
        self.assertEqual(fb_proj["template"], "status")
        self.assertEqual(fb_proj["summary"], "纯摘要文本")

    def test_privacy_forced_redaction_and_relay_zero_knowledge(self) -> None:
        now = 1_750_000_000.0
        priv = build_live_activity_payload({
            "kind": "live_card",
            "card_key": "secret-card",
            "title": "机密余额",
            "summary": "余额 99999",
            "privacy": True,
            "blocks": [{"type": "hero_kpi", "label": "余额", "value": "99999"}],
        }, event="start", now=now)
        cs = priv["aps"]["content-state"]
        self.assertEqual(cs["status"], "私密内容")
        self.assertEqual(cs["summary"], "")
        self.assertNotIn("primary", cs)
        self.assertEqual(priv["aps"]["attributes"]["title"], "私密内容")

        # 零知识中继脱敏
        normal = build_live_activity_payload({
            "kind": "live_card",
            "card_key": "job-1",
            "title": "内部任务",
            "summary": "内部敏感状态",
            "blocks": [{"type": "progress", "percent": 65, "status": "正在同步敏感库"}],
        }, event="update", now=now)
        redacted = redact_apns_payload_for_relay(normal, push_type="liveactivity")
        rcs = redacted["aps"]["content-state"]
        self.assertEqual(rcs["percent"], 65.0)
        self.assertEqual(rcs["status"], "")
        self.assertEqual(rcs["summary"], "")
        self.assertNotIn("primary", rcs)

    def test_payload_size_under_1024_and_stale_dismiss_dates(self) -> None:
        now = 1_750_000_000.0
        payload = build_live_activity_payload({
            "kind": "live_card",
            "card_key": "heavy",
            "title": "超长标题" * 20,
            "summary": "超长摘要内容" * 40,
            "surface": {"stale_after": 120, "dismiss_after": 60},
            "blocks": [
                {"type": "hero_kpi", "label": "指标A", "value": "123456", "unit": "ms", "delta": "+12%"},
                {"type": "metrics", "items": [
                    {"label": "M1", "value": "111"},
                    {"label": "M2", "value": "222"},
                    {"label": "M3", "value": "333"},
                ]},
            ],
        }, event="update", now=now)
        raw_bytes = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertLessEqual(raw_bytes, SURFACE_LIMITS["max_payload_bytes"])
        self.assertEqual(payload["aps"]["stale-date"], int(now) + 120)

        end_failed = build_live_activity_payload({
            "kind": "live_card",
            "card_key": "heavy",
            "card_state": "failed",
        }, event="end", now=now)
        self.assertEqual(end_failed["aps"]["dismissal-date"], int(now) + SURFACE_LIMITS["default_dismiss_failed"])

        # state_hash 忽略 updatedAt
        cs1 = dict(payload["aps"]["content-state"], updatedAt=100.0)
        cs2 = dict(payload["aps"]["content-state"], updatedAt=999.0)
        self.assertEqual(surface_state_hash(cs1), surface_state_hash(cs2))


class TestLiveActivityDedupeAndStartToken(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self._tmp.name) / "poster.db")
        self.svc = PosterService(
            self.db,
            start_background=False,
            apns_config=APNsConfig(live_activity_enabled=True),
        )

    def tearDown(self) -> None:
        self.svc.shutdown()
        self._tmp.cleanup()

    def test_state_hash_dedupe_and_push_to_start(self) -> None:
        # 注册全局 push-to-start token
        start_res = self.svc.register_live_activity({
            "apns_token": "a" * 64,
            "token_kind": "start",
            "device_id": "iphone-1",
            "bundle_id": "me.level6.poster.ios",
        })
        self.assertEqual(start_res["token_kind"], "start")
        self.assertEqual(start_res["card_key"], "__start__")

        calls: list[dict] = []

        def fake_send(**kwargs):
            calls.append(kwargs)
            return {"ok": True}

        with mock.patch.object(self.svc, "_send_apns_push", side_effect=fake_send):
            # 显式 surface.live_activity = start -> 触发 push-to-start
            r1 = self.svc._dispatch_live_activity_updates({
                "kind": "live_card",
                "card_key": "deploy-9",
                "title": "发布 v2.6",
                "surface": {"live_activity": "start"},
                "blocks": [{"type": "progress", "percent": 10, "status": "构建中"}],
            }, sync_delivery=True)
            self.assertEqual(r1["sent"], 1)
            self.assertEqual(calls[-1]["payload"]["aps"]["event"], "start")
            self.assertEqual(calls[-1]["priority"], 10)

            # 注册单活动 update token
            self.svc.register_live_activity({
                "apns_token": "b" * 64,
                "card_key": "deploy-9",
                "device_id": "iphone-1",
            })

            msg = {
                "kind": "live_card",
                "card_key": "deploy-9",
                "title": "发布 v2.6",
                "blocks": [{"type": "progress", "percent": 40, "status": "打包中"}],
            }
            r2 = self.svc._dispatch_live_activity_updates(msg, sync_delivery=True)
            self.assertEqual(r2["sent"], 1)
            self.assertEqual(r2["skipped"], 0)
            self.assertEqual(calls[-1]["priority"], 5)

            # 相同内容再次推送 -> 被 state_hash 去重跳过
            r3 = self.svc._dispatch_live_activity_updates(msg, sync_delivery=True)
            self.assertEqual(r3["sent"], 0)
            self.assertEqual(r3["skipped"], 1)

            # 隐私卡片 -> 发送 end 退场
            r4 = self.svc._dispatch_live_activity_updates({
                "kind": "live_card",
                "card_key": "deploy-9",
                "privacy": True,
            }, sync_delivery=True)
            self.assertEqual(r4["sent"], 1)
            self.assertEqual(calls[-1]["payload"]["aps"]["event"], "end")

    def test_patch_card_updates_surface_and_triggers_live_activity_end(self) -> None:
        created = self.svc.push({
            "kind": "live_card",
            "card_key": "patch-la-1",
            "title": "发布流",
            "surface": {"compact_trailing": "1/3", "stale_after": 180},
            "blocks": [{"type": "progress", "percent": 30, "status": "步骤1"}],
        }, sync_delivery=True)
        self.assertEqual(created["message"]["surface"]["compact_trailing"], "1/3")

        self.svc.register_live_activity({
            "apns_token": "c" * 64,
            "card_key": "patch-la-1",
            "device_id": "iphone-2",
        })

        calls: list[dict] = []

        def fake_send(**kwargs):
            calls.append(kwargs)
            return {"ok": True}

        with mock.patch.object(self.svc, "_send_apns_push", side_effect=fake_send):
            patched = self.svc.patch_card("patch-la-1", {
                "surface": {"compact_trailing": "2/3"},
                "progress": {"percent": 66, "status": "步骤2"},
            }, sync_delivery=True)
            self.assertEqual(patched["message"]["surface"]["compact_trailing"], "2/3")
            self.assertEqual(patched["message"]["surface"]["stale_after"], 180)
            self.assertEqual(calls[-1]["payload"]["aps"]["event"], "update")
            self.assertEqual(calls[-1]["payload"]["aps"]["content-state"]["compact"]["trailing"], "2/3")

            self.svc.patch_card("patch-la-1", {
                "surface": {"live_activity": "end"},
            }, sync_delivery=True)
            self.assertEqual(calls[-1]["payload"]["aps"]["event"], "end")
            self.assertEqual(calls[-1]["priority"], 10)

    def test_explicit_block_id_and_server_surface_projection(self) -> None:
        # 多块卡片中存在高优先级 countdown，但服务端显式绑定 surface.block_id="cpu-kpi"，必须精确命中该块。
        created = self.svc.push({
            "kind": "live_card",
            "card_key": "explicit-bid-1",
            "title": "多块看板",
            "surface": {"block_id": "cpu-kpi"},
            "blocks": [
                {"type": "countdown", "id": "cd-1", "label": "维护倒计时", "target_ts": 1_800_000_000, "mode": "countdown"},
                {"type": "hero_kpi", "id": "cpu-kpi", "label": "CPU", "value": "37", "unit": "%", "delta": "-2%"},
            ],
        }, sync_delivery=True)
        msg = created["message"]
        self.assertEqual(msg["surface"]["block_id"], "cpu-kpi")
        proj = msg["surface_projection"]
        self.assertEqual(proj["template"], "kpi")
        self.assertEqual(proj["primary"]["value"], "37%")
        self.assertEqual(proj["compact"]["trailing"], "37%")

    def test_scheduled_push_owner_key_id_index_cleanup(self) -> None:
        k2 = self.svc.create_push_key("temp-sched-key")
        self.svc.push({
            "title": "定时任务测试",
            "schedule_at": 1_900_000_000,
        }, owner_key_id=k2["id"])
        with self.db.tx(write=False) as conn:
            row = conn.execute(
                "SELECT owner_key_id FROM scheduled_pushes WHERE owner_key_id=?",
                (k2["id"],),
            ).fetchone()
            self.assertIsNotNone(row)
        self.svc.delete_push_key(k2["id"])
        with self.db.tx(write=False) as conn:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM scheduled_pushes WHERE owner_key_id=?",
                (k2["id"],),
            ).fetchone()[0]
            self.assertEqual(cnt, 0)

    def test_delete_live_card_dispatches_live_activity_end_and_lite_keeps_graphics(self) -> None:
        created = self.svc.push({
            "kind": "live_card",
            "card_key": "chart-card-1",
            "title": "延迟曲线",
            "blocks": [
                {"type": "chart", "unit": "ms", "series": [{"key": "p99", "values": list(range(1, 30))}]},
                {"type": "node_grid", "items": [{"name": "n1", "status": "ok"}, {"name": "n2", "status": "down"}]},
            ],
        }, sync_delivery=True)
        # lite=1 裁剪了 chart/node_grid 块，但必须保留服务端预提取的 surface_graphics
        lite_items = self.svc.list_messages(kind="live_card", lite=True)["items"]
        target = next(m for m in lite_items if m["card_key"] == "chart-card-1")
        self.assertEqual(len(target["surface_graphics"]["sparkline"]), 16)
        self.assertEqual(target["surface_graphics"]["status_points"], [0, 2])

        # 注册 update token 后删除实时卡，必须触发 APNs event="end"
        self.svc.register_live_activity({"apns_token": "d" * 64, "card_key": "chart-card-1"})
        calls: list[dict] = []
        with mock.patch.object(self.svc, "_send_apns_push", side_effect=lambda **kw: (calls.append(kw) or {"ok": True})):
            ok = self.svc.delete_by_key_or_id(str(created["message"]["id"]), sync_delivery=True)
            self.assertTrue(ok)
            self.assertTrue(any(c["push_type"] == "liveactivity" and c["payload"]["aps"]["event"] == "end" for c in calls))

    def test_read_at_persists_burn_grace_and_zk_ephemeral_fallback(self) -> None:
        from poster.apns import APNsConfig
        from poster.service import _in_quiet_window

        # 个人时区静音时段校验：UTC 04:00 = UTC+8 12:00（非静音） vs UTC-8 20:00（若设 19:00-23:00 则静音）
        ts_utc_04 = 1_750_046_400.0  # 2025-06-16 04:00:00 UTC
        self.assertFalse(_in_quiet_window("19:00", "23:00", ts_utc_04, tz_name="Asia/Shanghai"))
        self.assertTrue(_in_quiet_window("19:00", "23:00", ts_utc_04, tz_name="UTC-8"))

        # 标已读持久化 read_at
        res = self.svc.push({"title": "读后留存测试", "body": "ok"})
        mid = res["message"]["id"]
        self.svc.mutate_message(mid, "read")
        with self.db.tx(write=False) as conn:
            read_at = conn.execute("SELECT read_at FROM messages WHERE id=?", (mid,)).fetchone()[0]
            self.assertGreater(float(read_at), 0.0)

        # 零知识中继模式下 is_archive=False 自动转为短命暂存（避免 id=0 NSE 回源 404）
        self.svc._apns_config = APNsConfig(
            relay_url="https://poster-apns.012343210.xyz/v1/apns",
            relay_zero_knowledge=True,
        )
        zk_res = self.svc.push({"title": "临时零知识消息", "body": "secret", "is_archive": False})
        self.assertGreater(zk_res["message"]["id"], 0)
        self.assertGreater(zk_res["message"]["expires_at"], 0)


if __name__ == "__main__":
    unittest.main()

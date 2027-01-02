"""Comprehensive test suite for Poster (RFC 8291/8292, Poster push v1, Live Cards, HTTP/Auth)."""
from __future__ import annotations

import base64
import gzip
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from poster.apns import (
    APNS_MAX_PAYLOAD_BYTES,
    APNsConfig,
    build_apns_jwt,
    invalidate_apns_jwt_cache,
    normalize_apns_token,
    send_apns_push,
    serialize_apns_payload,
)
from poster.db import PosterDB
from poster.schema import build_apns_payload
from poster.server import PosterHTTPServer
from poster.service import PosterService
from poster.webpush import (
    b64url_decode,
    build_vapid_headers,
    decrypt_payload_aes128gcm,
    encrypt_payload_aes128gcm,
    generate_vapid_keypair,
    sanitize_topic,
)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_fake_subscription() -> tuple[str, str, ec.EllipticCurvePrivateKey, bytes]:
    ua_priv = ec.generate_private_key(ec.SECP256R1())
    ua_pub = ua_priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    auth_secret = os.urandom(16)
    return _b64u(ua_pub), _b64u(auth_secret), ua_priv, auth_secret


class TestWebPushCrypto(unittest.TestCase):
    def test_rfc8291_aes128gcm_roundtrip_and_vapid(self) -> None:
        p256dh_b64, auth_b64, ua_priv, auth_secret = _make_fake_subscription()
        plaintext = json.dumps(
            {"title": "测试推送", "body": "RFC 8291 aes128gcm 加密验证 🚀", "badge": 3},
            ensure_ascii=False,
        ).encode("utf-8")

        ciphertext = encrypt_payload_aes128gcm(plaintext, p256dh_b64, auth_b64)
        self.assertGreater(len(ciphertext), len(plaintext) + 86)

        recovered = decrypt_payload_aes128gcm(ciphertext, ua_priv, auth_b64)
        self.assertEqual(recovered, plaintext)

        priv_pem, pub_b64 = generate_vapid_keypair()
        headers = build_vapid_headers(
            "https://web.push.apple.com/QHsTestEndpoint123",
            priv_pem,
            pub_b64,
            "mailto:ops@poster.local",
        )
        self.assertIn("Authorization", headers)
        auth_hdr = headers["Authorization"]
        self.assertTrue(auth_hdr.startswith("vapid t="))
        self.assertIn(f", k={pub_b64}", auth_hdr)
        jwt_token = auth_hdr.split("t=", 1)[1].split(", k=", 1)[0]
        parts = jwt_token.split(".")
        self.assertEqual(len(parts), 3)
        header_json = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        claims_json = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        self.assertEqual(header_json["alg"], "ES256")
        self.assertEqual(claims_json["aud"], "https://web.push.apple.com")
        self.assertEqual(claims_json["sub"], "mailto:ops@poster.local")
        topic_out = sanitize_topic("test-dev_8b0fbf469648")
        self.assertLessEqual(len(topic_out), 32)
        self.assertNotEqual(len(topic_out) % 4, 1)


class TestPosterServiceAndLiveCards(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.pushed_events: list[dict] = []
        self.next_push_result = {"ok": True, "status": 201, "gone": False, "error": ""}

        def _fake_sender(**kwargs):
            self.pushed_events.append(kwargs)
            return dict(self.next_push_result)

        self.svc = PosterService(self.db, start_background=False, web_push_sender=_fake_sender)
        p256dh, auth, _, _ = _make_fake_subscription()
        self.dev = self.svc.register_device(
            {
                "name": "iPhone 16 Pro",
                "platform": "iOS PWA",
                "subscription": {
                    "endpoint": "https://web.push.apple.com/test-dev-1",
                    "keys": {"p256dh": p256dh, "auth": auth},
                },
            }
        )

    def tearDown(self) -> None:
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_large_rich_message_and_blocks_and_search(self) -> None:
        big_md = "# 长文报告\n\n" + ("这是一段突破传统 4KB 限制的中文富文本内容。\n" * 400)
        self.assertGreater(len(big_md.encode("utf-8")), 10_000)

        res = self.svc.push(
            {
                "channel": "social",
                "thread": "AI热点追踪",
                "tags": ["大模型", "发布"],
                "title": "超长双语富文本测试",
                "subtitle": "突破 4KB 限制",
                "body": big_md,
                "bilingual": {"translation": "中文译文优先展示", "original": "Original English tweet"},
                "images": ["https://example.com/1.jpg", "https://example.com/2.jpg"],
                "copy": "CODE-9527",
                "auto_copy": True,
                "actions": [{"type": "open_url", "label": "查看原推", "url": "https://x.com/test"}],
            },
            sync_delivery=True,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["notified"])
        self.assertEqual(res["delivery"]["sent"], 1)
        # Web Push payload stays slim while SQLite stores full 10KB+ body
        sent_payload = self.pushed_events[-1]["payload"]
        self.assertLess(len(json.dumps(sent_payload, ensure_ascii=False).encode("utf-8")), 1024)
        stored = self.svc.get_message(res["message"]["id"])
        assert stored is not None
        self.assertEqual(len(stored["body"]), len(big_md))
        self.assertEqual(stored["copy"], "CODE-9527")
        self.assertTrue(stored["auto_copy"])
        self.assertEqual(len(stored["images"]), 2)

        # FTS5 + Chinese substring search + lite list mode omits huge body
        found = self.svc.list_messages(query="富文本测试")
        self.assertEqual(found["total"], 1)
        found_lite = self.svc.list_messages(channel="social", lite=True)
        self.assertEqual(found_lite["total"], 1)
        self.assertTrue(found_lite["items"][0]["lite"])
        self.assertEqual(found_lite["items"][0]["body"], "")
        self.assertTrue(found_lite["items"][0]["summary"])
        found_tag = self.svc.list_messages(tag="大模型")
        self.assertEqual(found_tag["total"], 1)
        found_thread = self.svc.list_messages(thread="AI热点追踪")
        self.assertEqual(found_thread["total"], 1)

    def test_live_card_deep_merge_silent_patch_and_sparkline(self) -> None:
        self.pushed_events.clear()
        init = self.svc.push(
            {
                "mode": "upsert",
                "kind": "live_card",
                "card_key": "oil-beijing",
                "channel": "market",
                "title": "北京油价实时看板",
                "metrics": [
                    {"key": "92", "label": "92#汽油", "value": "7.45", "unit": "元", "delta": "+0.05", "tone": "danger"},
                    {"key": "95", "label": "95#汽油", "value": "7.92", "unit": "元", "delta": "+0.06", "tone": "danger"},
                ],
                "progress": {"label": "调价窗口", "percent": 50, "tone": "accent"},
            },
            sync_delivery=True,
        )
        self.assertEqual(init["message"]["revision"], 1)
        self.assertEqual(len(self.pushed_events), 0)  # silent by default
        self.assertEqual(self.svc.unread_count(), 0)  # live_card does not inflate unread badge

        # 3 silent incremental patches updating only 95#
        for val, delta, pct in [("7.98", "+0.06", 60), ("7.86", "-0.12", 75), ("7.80", "-0.06", 90)]:
            p = self.svc.patch_card(
                "oil-beijing",
                {
                    "metrics": {"95": {"value": val, "delta": delta, "tone": "success"}},
                    "progress": {"label": "调价窗口", "percent": pct, "tone": "success"},
                    "timeline_append": {"text": f"95# 更新为 {val}"},
                },
                sync_delivery=True,
            )
            self.assertTrue(p["patched"])
            self.assertFalse(p["notified"])

        self.assertEqual(len(self.pushed_events), 0)
        cards = self.svc.list_messages(kind="live_card")
        self.assertEqual(cards["total"], 1)  # still single in-place record
        card = cards["items"][0]
        self.assertEqual(card["revision"], 4)
        m_items = {it["key"]: it for it in card["blocks"][0]["items"]}
        self.assertEqual(m_items["92"]["value"], "7.45")  # untouched metric preserved
        self.assertEqual(m_items["95"]["value"], "7.80")  # deep-merged metric updated
        self.assertEqual(card["history"]["95"], [7.92, 7.98, 7.86, 7.8])

        # Conditional alert with notify=True sends Web Push with Topic=oil-beijing
        alert = self.svc.patch_card(
            "oil-beijing",
            {"metrics": {"95": {"value": "7.50", "delta": "-0.30", "tone": "success"}}, "notify": True},
            sync_delivery=True,
        )
        self.assertTrue(alert["notified"])
        self.assertEqual(len(self.pushed_events), 1)
        self.assertEqual(self.pushed_events[0]["topic"], "oil-beijing")

    def test_ephemeral_retract_ttl_schedule_privacy_and_410_prune(self) -> None:
        # 1. is_archive=False does not persist to DB
        eph = self.svc.push(
            {"title": "临时验证码", "body": "123456", "is_archive": False, "privacy": True},
            sync_delivery=True,
        )
        self.assertFalse(eph["archived"])
        self.assertEqual(self.svc.list_messages()["total"], 0)
        # Verify privacy redaction on lock screen payload
        self.assertEqual(self.pushed_events[-1]["payload"]["title"], "私密消息")
        self.assertNotIn("123456", self.pushed_events[-1]["payload"]["body"])

        # 2. Scheduled push via delay -> process_due_tasks()
        sched = self.svc.push({"title": "延迟消息", "body": "准点到达", "delay": 2}, sync_delivery=True)
        self.assertTrue(sched["scheduled"])
        self.assertEqual(self.svc.list_messages()["total"], 0)
        with self.db.tx() as conn:
            conn.execute("UPDATE scheduled_pushes SET run_at=? WHERE id=?", (time.time() - 1, sched["schedule_id"]))
        due = self.svc.process_due_tasks()
        self.assertEqual(due["dispatched"], 1)
        self.assertEqual(self.svc.list_messages()["total"], 1)

        # 3. TTL expiration purge
        ttl_res = self.svc.push({"title": "阅后即焚", "body": "短期", "ttl": 1}, sync_delivery=True)
        with self.db.tx() as conn:
            conn.execute("UPDATE messages SET expires_at=? WHERE id=?", (time.time() - 5, ttl_res["message"]["id"]))
        purged = self.svc.process_due_tasks()
        self.assertEqual(purged["purged"], 1)

        # 4. Retract via delete=1 + id
        created = self.svc.push({"id": "retract-me", "title": "可撤回", "body": "hello"}, sync_delivery=True)
        self.assertIsNotNone(self.svc.get_message(created["message"]["id"]))
        del_res = self.svc.push({"id": "retract-me", "delete": True}, sync_delivery=True)
        self.assertTrue(del_res["deleted"])
        self.assertIsNone(self.svc.get_message(created["message"]["id"]))

        # 5. 410 Gone automatically deactivates dead device
        self.next_push_result = {"ok": False, "status": 410, "gone": True, "error": "HTTP 410"}
        res410 = self.svc.push({"title": "测试失效清理", "body": "bye"}, sync_delivery=True)
        self.assertEqual(res410["delivery"]["pruned"], 1)
        devs = self.svc.list_devices()
        self.assertFalse(devs[0]["active"])

    def test_quiet_hours_and_read_star_pin_mutations(self) -> None:
        # Configure quiet window covering current minute
        now_h = int(time.strftime("%H", time.localtime()))
        start = f"{(now_h - 1) % 24:02d}:00"
        end = f"{(now_h + 2) % 24:02d}:00"
        self.svc.upsert_channel({"id": "quiet-ch", "name": "安静频道", "quiet_start": start, "quiet_end": end})

        self.pushed_events.clear()
        r_active = self.svc.push({"channel": "quiet-ch", "title": "普通消息", "body": "免打扰期间"}, sync_delivery=True)
        self.assertEqual(r_active["message"]["level"], "passive")
        self.assertFalse(r_active["notified"])
        self.assertEqual(len(self.pushed_events), 0)

        r_crit = self.svc.push(
            {"channel": "quiet-ch", "title": "紧急告警", "body": "突破免打扰", "level": "critical"},
            sync_delivery=True,
        )
        self.assertTrue(r_crit["notified"])
        self.assertEqual(len(self.pushed_events), 1)

        mid = r_crit["message"]["id"]
        st = self.svc.mutate_message(mid, "star")
        assert st is not None
        self.assertTrue(st["message"]["starred"])
        pn = self.svc.mutate_message(mid, "pin")
        assert pn is not None
        self.assertTrue(pn["message"]["pinned"])
        rd = self.svc.mark_all_read("quiet-ch")
        self.assertEqual(rd["unread"], 0)

    def test_live_card_default_unpinned_and_preserves_manual_pin(self) -> None:
        # 1. 新建实时卡未传 pinned 时默认不置顶
        c1 = self.svc.push(
            {"mode": "upsert", "card_key": "default-unpinned-card", "title": "行情卡", "metrics": [{"key": "p", "label": "价格", "value": "100"}]},
            sync_delivery=True,
        )
        self.assertEqual(c1["message"]["kind"], "live_card")
        self.assertFalse(c1["message"]["pinned"])

        # 2. 后续 upsert / patch 不传 pinned 时维持未置顶
        c1_up = self.svc.push(
            {"mode": "upsert", "card_key": "default-unpinned-card", "title": "行情卡", "metrics": [{"key": "p", "label": "价格", "value": "101"}]},
            sync_delivery=True,
        )
        self.assertFalse(c1_up["message"]["pinned"])
        c1_patch = self.svc.patch_card("default-unpinned-card", {"metrics": [{"key": "p", "label": "价格", "value": "102"}]})
        assert c1_patch is not None
        self.assertFalse(c1_patch["message"]["pinned"])

        # 3. 手动置顶后，后续未显式传 pinned 的更新应保留置顶状态
        pinned_mut = self.svc.mutate_message(c1["message"]["id"], "pin")
        assert pinned_mut is not None
        self.assertTrue(pinned_mut["message"]["pinned"])
        c1_keep = self.svc.push(
            {"mode": "upsert", "card_key": "default-unpinned-card", "title": "行情卡", "metrics": [{"key": "p", "label": "价格", "value": "103"}]},
            sync_delivery=True,
        )
        self.assertTrue(c1_keep["message"]["pinned"])

        # 4. 显式传 pinned=True 创建实时卡时生效；显式传 pinned=False 可取消置顶
        c2 = self.svc.push(
            {"mode": "upsert", "card_key": "explicit-pinned-card", "title": "置顶卡", "pinned": True},
            sync_delivery=True,
        )
        self.assertTrue(c2["message"]["pinned"])
        c2_unpin = self.svc.push(
            {"mode": "upsert", "card_key": "explicit-pinned-card", "title": "置顶卡", "pinned": False},
            sync_delivery=True,
        )
        self.assertFalse(c2_unpin["message"]["pinned"])


class TestPosterHTTPServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self.tmp.name) / "http.db")
        self.svc = PosterService(self.db, start_background=False)
        self.push_key = self.svc.list_push_keys()[0]["token"]
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret-pass")
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_root_status_and_head(self) -> None:
        # HEAD /health
        req_head = urllib.request.Request(f"{self.base}/health", method="HEAD")
        with self.opener.open(req_head, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        # GET / returns lightweight JSON API status (Web PWA removed)
        req = urllib.request.Request(f"{self.base}/")
        with self.opener.open(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            info = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(info["ok"])
            self.assertEqual(info["spec"], "poster.push.v1")

        # HEAD / also returns 200
        req_root_head = urllib.request.Request(f"{self.base}/", method="HEAD")
        with self.opener.open(req_root_head, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        # Deprecated Web PWA assets and unknown shorthand routes return 404
        for gone in ("/sw.js", "/assets/poster.js"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(f"{self.base}{gone}", timeout=5)
            self.assertEqual(ctx.exception.code, 404)

    def test_shorthand_live_card_endpoints_and_admin_auth(self) -> None:
        # 1. Poster shorthand GET /p/<key>/title/subtitle/body?channel=ops&copy=8888&auto_copy=1
        url = (
            f"{self.base}/p/{self.push_key}/"
            f"{urllib.parse.quote('测试标题')}/{urllib.parse.quote('副标题')}/{urllib.parse.quote('正文内容')}"
            f"?channel=ops&copy=8888&auto_copy=1"
        )
        with self.opener.open(url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["code"], 200)
            self.assertEqual(data["message"]["channel"], "ops")
            self.assertEqual(data["message"]["copy"], "8888")
            self.assertTrue(data["message"]["auto_copy"])

        # 2. PUT & PATCH /api/v1/cards/<key>
        put_req = urllib.request.Request(
            f"{self.base}/api/v1/cards/pi-health",
            data=json.dumps({"title": "树莓派健康", "metrics": {"temp": {"label": "温度", "value": "47", "unit": "°C"}}}).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "application/json"},
            method="PUT",
        )
        with self.opener.open(put_req, timeout=5) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(d["message"]["card_key"], "pi-health")

        patch_req = urllib.request.Request(
            f"{self.base}/api/v1/cards/pi-health",
            data=json.dumps({"metrics": {"temp": {"value": "49"}}}).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "application/json"},
            method="PATCH",
        )
        with self.opener.open(patch_req, timeout=5) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(d["patched"])
            self.assertEqual(d["revision"], 2)

        # 3. Admin Cookie Auth Guard on /api/app/bootstrap
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(f"{self.base}/api/app/bootstrap", timeout=5)
        self.assertEqual(ctx.exception.code, 401)

        cj = CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(cj),
        )
        login_req = urllib.request.Request(
            f"{self.base}/api/app/auth/login",
            data=json.dumps({"password": "secret-pass"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(login_req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        with opener.open(f"{self.base}/api/app/bootstrap?include_feed=1&limit=10", timeout=5) as resp:
            boot = json.loads(resp.read().decode("utf-8"))
            self.assertIn("vapid_public_key", boot)
            self.assertTrue(boot["auth_required"])
            self.assertGreaterEqual(len(boot["channels"]), 2)
            ch_ids = {c["id"] for c in boot["channels"]}
            self.assertTrue({"ops", "default"}.issubset(ch_ids))
            self.assertIn("messages", boot)
            self.assertIn("cards", boot)
            self.assertGreaterEqual(boot["messages"]["total"], 1)
            self.assertGreaterEqual(boot["cards"]["total"], 1)

    def test_integration_plugin_client(self) -> None:
        from integrations.poster_client import PosterClient

        client = PosterClient(self.base, self.push_key, source="test-app")
        r1 = client.push_text(
            "部署完成",
            "生产集群发布成功",
            channel="ops",
            subtitle="us-east-1",
            url="https://example.com/deploy/123",
            tone="success",
            tags=["deploy", "ops"],
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["message"]["channel"], "ops")
        self.assertEqual(r1["message"]["title"], "部署完成")

        r2 = client.upsert_live_card(
            "oil-plugin",
            {"channel": "market", "title": "插件油价卡", "metrics": [{"key": "92", "label": "92#", "value": "7.50"}]},
        )
        self.assertEqual(r2["message"]["revision"], 1)
        r3 = client.patch_live_card(
            "oil-plugin",
            metrics={"92": {"value": "7.42", "delta": "-0.08"}},
            card_mode="persistent",
            card_state="live",
        )
        self.assertEqual(r3["revision"], 2)
        self.assertFalse(r3["notified"])
        r4 = client.delete_card("oil-plugin")
        self.assertTrue(r4["deleted"])

        # 验证 delete_message 与 upload_media
        r5 = client.delete_message(r1["message"]["id"])
        self.assertTrue(r5["deleted"])
        png_1x1 = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc`\x00\x00"
            b"\x00\x02\x00\x01\xe2!\xbc3\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        media = client.upload_media(png_1x1)
        self.assertTrue(media["url"].startswith("/media/"))


class TestSecurityConcurrencyAndEdgeFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "sec.db"
        self.db = PosterDB(self.db_path)
        self.pushed_events: list[dict] = []

        def _fake_sender(**kwargs):
            self.pushed_events.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        self.svc = PosterService(self.db, start_background=False, web_push_sender=_fake_sender)
        # 该测试类验证反向代理场景下的 Secure Cookie，需显式信任本机代理
        self.server = PosterHTTPServer(
            ("127.0.0.1", 0), self.svc, admin_password="admin", trusted_proxies="127.0.0.0/8"
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_channel_scope_enforced_across_patch_and_delete(self) -> None:
        ops_key = self.svc.create_push_key("ops-only", "ops")["token"]
        ops_id = int(self.svc.verify_push_key(ops_key)["id"])
        # 独立密钥信箱隔离后卡片归属密钥信箱：目标卡片建在 ops 密钥自己的信箱里，
        # 这样仍然能验证 channel_scope 拒绝跨频道篡改，同时不会跨信箱读取。
        self.svc.push(
            {"card_key": "market-card", "channel": "market", "kind": "live_card", "title": "行情"},
            sync_delivery=True,
            owner_key_id=ops_id,
        )

        # Scoped key cannot PATCH or DELETE another channel's card
        for method, path, body in (
            ("PATCH", "/api/v1/cards/market-card", {"title": "篡改"}),
            ("DELETE", "/api/v1/cards/market-card", None),
            ("POST", "/api/v1/push", {"id": "market-card", "delete": True}),
        ):
            req = urllib.request.Request(
                f"{self.base}{path}",
                data=json.dumps(body).encode("utf-8") if body is not None else None,
                headers={"Authorization": f"Bearer {ops_key}", "Content-Type": "application/json"},
                method=method,
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)

    def test_ssrf_blocked_and_http_input_validation(self) -> None:
        for bad_url in ("http://127.0.0.1:8080/hook", "http://169.254.169.254/latest/meta-data", "http://localhost/x"):
            with self.assertRaises(ValueError):
                self.svc.proxy_webhook_action(bad_url)

        # Malformed limit/offset & invalid settings return 400 JSON
        cj = CookieJar()
        authed = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cj))
        authed.open(
            urllib.request.Request(
                f"{self.base}/api/app/auth/login",
                data=json.dumps({"password": "admin"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            ),
            timeout=5,
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            authed.open(f"{self.base}/api/app/messages?limit=abc", timeout=5)
        self.assertEqual(ctx.exception.code, 400)

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            authed.open(
                urllib.request.Request(
                    f"{self.base}/api/app/settings",
                    data=json.dumps({"vapid_subject": "invalid-subject"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="PUT",
                ),
                timeout=5,
            )
        self.assertEqual(ctx.exception.code, 400)

    def test_retention_days_and_scheduled_crash_recovery(self) -> None:
        self.svc.upsert_channel({"id": "temp-ch", "name": "临时频道", "retention_days": 1})
        old_msg = self.svc.push({"channel": "temp-ch", "title": "旧消息", "body": "应该被清理"}, sync_delivery=True)
        pinned_msg = self.svc.push(
            {"channel": "temp-ch", "title": "置顶消息", "body": "保留", "pinned": True},
            sync_delivery=True,
        )
        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE messages SET created_at=? WHERE id=?", (time.time() - 2 * 86400, old_msg["message"]["id"]))
            conn.execute("UPDATE messages SET created_at=? WHERE id=?", (time.time() - 2 * 86400, pinned_msg["message"]["id"]))
            # Insert a stuck 'processing' scheduled push simulating prior crash
            conn.execute(
                "INSERT INTO scheduled_pushes(payload_json, run_at, status, created_at) VALUES (?,?,'processing',?)",
                (json.dumps({"title": "崩溃恢复任务", "body": "已恢复"}), time.time() - 5, time.time() - 10),
            )

        # Re-instantiate service to trigger recovery
        self.svc.shutdown()
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server.service = self.svc

        res = self.svc.process_due_tasks()
        self.assertEqual(res["dispatched"], 1)
        self.assertEqual(res["purged"], 1)
        self.assertIsNone(self.svc.get_message(old_msg["message"]["id"]))
        self.assertIsNotNone(self.svc.get_message(pinned_msg["message"]["id"]))

    def test_concurrent_patch_card_and_short_like_search(self) -> None:
        self.svc.push(
            {
                "mode": "upsert",
                "kind": "live_card",
                "card_key": "conc-card",
                "title": "并发测试",
                "metrics": {"a": {"label": "指标A", "value": "0"}, "b": {"label": "指标B", "value": "0"}},
            },
            sync_delivery=True,
        )
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                key = "a" if idx % 2 == 0 else "b"
                self.svc.patch_card("conc-card", {"metrics": {key: {"value": str(idx)}}}, sync_delivery=True)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        cards = self.svc.list_messages(kind="live_card")
        self.assertEqual(cards["items"][0]["revision"], 13)

        # Short 2-char Chinese & wildcard-safe search
        self.svc.push({"title": "100%_测试", "body": "油价上涨", "tags": ["a_b"]}, sync_delivery=True)
        self.assertEqual(self.svc.list_messages(query="油价")["total"], 1)
        self.assertEqual(self.svc.list_messages(query="100%_")["total"], 1)
        self.assertEqual(self.svc.list_messages(query="100%x")["total"], 0)
        self.assertEqual(self.svc.list_messages(tag="a_b")["total"], 1)
        self.assertEqual(self.svc.list_messages(tag="axb")["total"], 0)

    def test_webpush_payload_ceiling_and_device_unsubscribe(self) -> None:
        from poster.webpush import _encode_bounded_payload

        p256dh, auth, _, _ = _make_fake_subscription()
        huge = {
            "id": 99,
            "title": "A" * 500,
            "body": "中" * 3000,
            "url": "https://example.com/" + ("x" * 3800),
            "icon": "https://example.com/" + ("y" * 3800),
            "badge": 5,
        }
        encoded = _encode_bounded_payload(huge)
        ct = encrypt_payload_aes128gcm(encoded, p256dh, auth)
        self.assertLessEqual(len(ct), 4096)

        # Register and unsubscribe by endpoint
        ep = "https://web.push.apple.com/unsub-test"
        self.svc.register_device({"name": "Dev", "subscription": {"endpoint": ep, "keys": {"p256dh": p256dh, "auth": auth}}})
        self.assertEqual(len(self.svc.list_devices()), 1)
        self.assertTrue(self.svc.unregister_device_by_endpoint(ep))
        self.assertEqual(len(self.svc.list_devices()), 0)

    def test_bounded_db_pool_and_nested_tx_safety(self) -> None:
        pool_db = PosterDB(Path(self.tmp.name) / "pool.db", pool_size=4)
        try:
            def _short_lived_thread(i: int) -> None:
                with pool_db.tx(write=False) as conn:
                    conn.execute("SELECT COUNT(*) FROM channels").fetchone()
                pool_db.set_setting(f"k_{i}", str(i))

            threads = [threading.Thread(target=_short_lived_thread, args=(i,)) for i in range(30)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            # Bounded pool must never leak connections across ephemeral threads
            self.assertLessEqual(len(pool_db._all_conns), 4)

            # Nested write inside read must be rejected
            with pool_db.tx(write=False):
                with self.assertRaises(RuntimeError):
                    with pool_db.tx(write=True):
                        pass

            # Nested savepoint rollback preserves outer transaction
            with pool_db.tx(write=True) as conn:
                conn.execute("INSERT INTO settings(key, value, updated_at) VALUES ('outer_ok', '1', 1.0)")
                try:
                    with pool_db.tx(write=True) as inner:
                        inner.execute("INSERT INTO settings(key, value, updated_at) VALUES ('inner_fail', '1', 1.0)")
                        raise ValueError("abort inner")
                except ValueError:
                    pass
            self.assertEqual(pool_db.get_setting("outer_ok"), "1")
            self.assertEqual(pool_db.get_setting("inner_fail"), "")
        finally:
            pool_db.close()

    def test_delayed_scheduled_push_cannot_bypass_channel_scope(self) -> None:
        ops_key = self.svc.create_push_key("ops-delayed", "ops")["token"]
        ops_id = int(self.svc.verify_push_key(ops_key)["id"])
        self.svc.push(
            {"card_key": "market-secret", "channel": "market", "kind": "live_card", "title": "行情私密"},
            sync_delivery=True,
            owner_key_id=ops_id,
        )
        # 1. Immediate cross-channel delete with delay still rejected with 403
        del_req = urllib.request.Request(
            f"{self.base}/api/v1/push",
            data=json.dumps({"id": "market-secret", "delete": True, "delay": 5}).encode("utf-8"),
            headers={"Authorization": f"Bearer {ops_key}", "Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(del_req, timeout=5)
        self.assertEqual(ctx.exception.code, 403)
        ctx.exception.close()

        # 2. Delayed cross-channel patch via scheduled_pushes must preserve channel_scope and fail when due
        req = urllib.request.Request(
            f"{self.base}/api/v1/push",
            data=json.dumps({"mode": "patch", "card_key": "market-secret", "title": "延迟篡改", "delay": 5}).encode("utf-8"),
            headers={"Authorization": f"Bearer {ops_key}", "Content-Type": "application/json"},
            method="POST",
        )
        with self.opener.open(req, timeout=5) as resp:
            sched = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(sched["scheduled"])

        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE scheduled_pushes SET run_at=? WHERE id=?", (time.time() - 1, sched["schedule_id"]))
        res = self.svc.process_due_tasks()
        self.assertEqual(res["dispatched"], 0)
        # Market card must remain untouched and task marked failed
        cards = self.svc.list_messages(kind="live_card")
        self.assertEqual(cards["total"], 1)
        self.assertEqual(cards["items"][0]["title"], "行情私密")
        with self.db.tx(write=False) as conn:
            st = conn.execute("SELECT status FROM scheduled_pushes WHERE id=?", (sched["schedule_id"],)).fetchone()["status"]
        self.assertEqual(st, "failed")

    def test_selective_card_history_and_valid_utf8_payload_truncation(self) -> None:
        from poster.webpush import _encode_bounded_payload

        self.svc.push(
            {
                "mode": "upsert",
                "kind": "live_card",
                "card_key": "selective-hist",
                "title": "选择性采样",
                "metrics": [
                    {"key": "a", "label": "A", "value": "10"},
                    {"key": "b", "label": "B", "value": "20"},
                ],
            },
            sync_delivery=True,
        )
        self.svc.patch_card("selective-hist", {"metrics": {"a": {"value": "12"}}}, sync_delivery=True)
        card = self.svc.list_messages(kind="live_card")["items"][0]
        self.assertEqual(card["history"]["a"], [10.0, 12.0])
        self.assertEqual(card["history"]["b"], [20.0])  # untouched metric not duplicated

        # Extreme multibyte Emoji + CJK payload stays valid JSON & valid UTF-8
        extreme = {
            "id": 7,
            "title": "🚀中文标题" * 200,
            "body": "🔥测试正文" * 2000,
            "url": "https://example.com/" + ("a" * 4000),
            "badge": 3,
        }
        encoded = _encode_bounded_payload(extreme)
        parsed = json.loads(encoded.decode("utf-8"))
        self.assertEqual(parsed["id"], 7)
        self.assertEqual(parsed["badge"], 3)

    def test_persistent_session_secret_https_cookie_and_login_rate_limit(self) -> None:
        cj = CookieJar()
        authed = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cj))
        login_req = urllib.request.Request(
            f"{self.base}/api/app/auth/login",
            data=json.dumps({"password": "admin"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Forwarded-Proto": "https"},
            method="POST",
        )
        with authed.open(login_req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("Secure", resp.headers.get("Set-Cookie", ""))

        # Simulate server restart on same DB -> session cookie must remain valid
        self.server.shutdown()
        self.server.server_close()
        self.server = PosterHTTPServer(
            ("127.0.0.1", 0), self.svc, admin_password="admin", trusted_proxies="127.0.0.0/8"
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        # Re-send original cookie to restarted server
        cookie_val = next(iter(cj)).value
        check_req = urllib.request.Request(
            f"{self.base}/api/app/auth/status",
            headers={"Cookie": f"poster_session={cookie_val}"},
        )
        with self.opener.open(check_req, timeout=5) as resp:
            st = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(st["authenticated"])

        # Brute-force login rate limiting (10 failed attempts -> 11th returns 429)
        for _ in range(10):
            bad_req = urllib.request.Request(
                f"{self.base}/api/app/auth/login",
                data=json.dumps({"password": "wrong"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(bad_req, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
        bad_req_11 = urllib.request.Request(
            f"{self.base}/api/app/auth/login",
            data=json.dumps({"password": "wrong"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(bad_req_11, timeout=5)
        self.assertEqual(ctx.exception.code, 429)


class TestMessagePushStandardizationV1(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self.tmp.name) / "std.db")
        self.pushed_events: list[dict] = []

        def _fake_sender(**kwargs):
            self.pushed_events.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        self.svc = PosterService(self.db, start_background=False, web_push_sender=_fake_sender)
        p256dh, auth, _, _ = _make_fake_subscription()
        self.svc.register_device(
            {
                "name": "Mac PWA",
                "platform": "macOS",
                "subscription": {
                    "endpoint": "https://web.push.apple.com/std-dev-1",
                    "keys": {"p256dh": p256dh, "auth": auth},
                },
            }
        )
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_schema_endpoint_and_markdown_flag_vs_heading_extraction(self) -> None:
        with self.opener.open(f"{self.base}/api/v1/schema", timeout=5) as resp:
            spec = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(spec["schema_version"], 1)
            self.assertEqual(spec["spec"], "poster.push.v1")
            self.assertIn("bilingual", spec["block_types"])

        # Boolean `markdown=true` must NOT overwrite `content` or turn body into "True"
        r1 = self.svc.push(
            {
                "channel": "ops",
                "content": "# 节点巡检报告\r\n\r\nCPU 与磁盘均处于健康区间\x00。",
                "markdown": True,
                "subtitle": "集群 A\n节点 01",
                "thread": "##ops-daily",
                "tags": ["#巡检", "巡检", " #告警 ", ""],
                "sound": "bell",
                "level": "critical",
            },
            sync_delivery=True,
            source="shorthand",
        )
        msg = r1["message"]
        self.assertEqual(msg["title"], "节点巡检报告")
        self.assertEqual(msg["subtitle"], "集群 A 节点 01")
        self.assertIn("CPU 与磁盘均处于健康区间", msg["summary"])
        self.assertNotIn("节点巡检报告", msg["summary"])
        self.assertNotIn("\r", msg["body"])
        self.assertNotIn("\x00", msg["body"])
        self.assertEqual(msg["thread"], "ops-daily")
        self.assertEqual(msg["tags"], ["巡检", "告警"])
        self.assertEqual(msg["level"], "critical")
        self.assertEqual(msg["meta"]["schema_version"], 1)
        self.assertEqual(msg["meta"]["source"], "shorthand")
        self.assertEqual(msg["meta"]["sound"], "bell")

        # Filter by #tag or plain tag and #thread or plain thread both match
        self.assertEqual(self.svc.list_messages(tag="#巡检")["total"], 1)
        self.assertEqual(self.svc.list_messages(tag="巡检")["total"], 1)
        self.assertEqual(self.svc.list_messages(thread="#ops-daily")["total"], 1)

        # Lockscreen Web Push combines subtitle + summary cleanly
        wp = self.pushed_events[-1]["payload"]
        self.assertEqual(wp["schema_version"], 1)
        self.assertEqual(wp["title"], "节点巡检报告")
        self.assertEqual(wp["subtitle"], "集群 A 节点 01")
        self.assertTrue(wp["body"].startswith("集群 A 节点 01\n"))

    def test_strict_blocks_sanitization_gallery_consolidation_and_fts(self) -> None:
        res = self.svc.push(
            {
                "title": "结构化数据块清洗测试",
                "blocks": [
                    {"type": "unknown_evil_widget", "script": "alert(1)"},
                    {"type": "bilingual", "translation": "   ", "original": ""},
                    {"type": "markdown", "text": "   "},
                    {"type": "kv", "data": {"QPS": "12,400"}},
                    {
                        "type": "bilingual",
                        "zh": "这是通过别名传入的双语译文特异词条瑞雪兆丰年",
                        "en": "Distinctive English phrase serendipity",
                        "lang": "en",
                    },
                    {
                        "type": "gallery",
                        "images": [
                            "javascript:alert(1)",
                            {"url": "https://example.com/pic1.png"},
                            "https://example.com/pic1.png",
                            "https://example.com/pic2.png",
                        ],
                    },
                ],
                "actions": [
                    {"type": "open_url", "label": "非法协议", "url": "javascript:void(0)"},
                    {"type": "copy", "label": "空复制", "value": ""},
                    {"type": "copy", "label": "复制口令", "value": "OK-123"},
                ],
            },
            sync_delivery=True,
        )
        msg = res["message"]
        btypes = [b["type"] for b in msg["blocks"]]
        self.assertEqual(btypes, ["metrics", "bilingual", "gallery"])
        self.assertEqual(msg["image"], "https://example.com/pic1.png")
        self.assertEqual(msg["images"], ["https://example.com/pic1.png", "https://example.com/pic2.png"])
        self.assertEqual(len(msg["actions"]), 1)
        self.assertEqual(msg["actions"][0]["label"], "复制口令")

        # FTS5 indexes bilingual & metrics block text even when msg.body is empty
        self.assertEqual(self.svc.list_messages(query="瑞雪兆丰年")["total"], 1)
        self.assertEqual(self.svc.list_messages(query="serendipity")["total"], 1)
        self.assertEqual(self.svc.list_messages(query="12,400")["total"], 1)

    def test_upsert_timeline_append_and_patch_card_full_field_parity(self) -> None:
        # 1. Upsert with timeline_append initializes & preserves timeline across upserts
        u1 = self.svc.push(
            {
                "mode": "upsert",
                "card_key": "deploy-pipe",
                "title": "发布流水线",
                "progress": {"label": "构建阶段", "percent": 30, "status": "1/3"},
                "timeline_append": {"title": "拉取源码", "text": "完成 a35f38c"},
            },
            sync_delivery=True,
        )
        self.assertIn("构建阶段: 30% (1/3)", u1["message"]["summary"])
        self.assertEqual(len(u1["message"]["blocks"]), 2)

        u2 = self.svc.push(
            {
                "mode": "upsert",
                "card_key": "deploy-pipe",
                "title": "发布流水线",
                "progress": {"label": "镜像推送", "percent": 70, "status": "2/3"},
                "timeline_append": "镜像构建完成",
            },
            sync_delivery=True,
        )
        tl_blk = next(b for b in u2["message"]["blocks"] if b["type"] == "timeline")
        self.assertEqual(len(tl_blk["items"]), 2)
        self.assertEqual(tl_blk["items"][0]["text"], "镜像构建完成")
        self.assertEqual(tl_blk["items"][1]["title"], "拉取源码")

        # 2. patch_card supports camelCase, case-insensitive level, color->tone, tags, copy, actions, bilingual
        self.pushed_events.clear()
        patched = self.svc.patch_card(
            "deploy-pipe",
            {
                "color": "success",
                "level": "timesensitive",
                "notify": True,
                "copy": "RELEASE-OK",
                "auto_copy": True,
                "tags": "#prod, release",
                "topic": "#ci-cd",
                "progress": {"label": "发布完成", "percent": 100, "status": "3/3", "tone": "success"},
                "timelineAppend": {"title": "健康检查", "text": "200 OK", "tone": "success"},
                "actions": [{"type": "open_url", "label": "访问线上", "url": "https://example.com"}],
            },
            sync_delivery=True,
        )
        pm = patched["message"]
        self.assertTrue(patched["notified"])
        self.assertEqual(pm["tone"], "success")
        self.assertEqual(pm["level"], "timeSensitive")
        self.assertEqual(pm["copy"], "RELEASE-OK")
        self.assertTrue(pm["auto_copy"])
        self.assertEqual(pm["tags"], ["prod", "release"])
        self.assertEqual(pm["thread"], "ci-cd")
        self.assertEqual(len(pm["actions"]), 1)
        self.assertIn("发布完成: 100% (3/3)", pm["summary"])
        self.assertEqual(self.pushed_events[-1]["urgency"], "high")


class TestRichMediaHtmlLayoutAndUpload(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "rich.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret-pass")
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.push_key = self.svc.list_push_keys()[0]["token"]
        # Valid minimal 1x1 PNG bytes
        self.png_bytes = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc`\x00\x00"
            b"\x00\x02\x00\x01H\xaf\xa4q\x00\x00\x00\x00IEND\xaeB`\x82"
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmp.cleanup()

    def _raw_req(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        req = urllib.request.Request(f"{self.base}{path}", data=body, headers=headers or {}, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()

    def test_html_block_inline_and_sandbox_sanitization_summary_and_fts(self) -> None:
        # 1. Inline HTML block: strips XSS/script/style/position/url(), keeps safe flex/grid layout
        dirty_inline = (
            '<section style="display:grid;gap:12px;position:fixed;background:url(http://evil.com/x.png);padding:10px">'
            '<script>alert(1)</script><style>body{display:none}</style>'
            '<h2 onclick="evil()">每日复盘卡片</h2>'
            '<p>营收增长 <strong>+28%</strong>，详情见'
            '<a href="javascript:alert(2)">危险链接</a> 与 '
            '<a href="https://example.com/report">正式报告</a></p>'
            '<img src="https://example.com/chart.png" onerror="alert(3)" alt="季度曲线">'
            '</section>'
        )
        res = self.svc.push(
            {
                "channel": "reports",
                "title": "HTML 排版测试",
                "html": dirty_inline,
            },
            sync_delivery=True,
        )
        msg = res["message"]
        h_blk = next(b for b in msg["blocks"] if b["type"] == "html")
        self.assertEqual(h_blk["mode"], "inline")
        clean = h_blk["html"]
        self.assertIn("display:grid", clean)
        self.assertIn("gap:12px", clean)
        self.assertIn("padding:10px", clean)
        self.assertIn("每日复盘卡片", clean)
        self.assertIn('href="https://example.com/report"', clean)
        self.assertIn('target="_blank"', clean)
        self.assertIn('src="https://example.com/chart.png"', clean)
        self.assertNotIn("<script", clean.lower())
        self.assertNotIn("<style", clean.lower())
        self.assertNotIn("alert(", clean.lower())
        self.assertNotIn("onclick", clean.lower())
        self.assertNotIn("onerror", clean.lower())
        self.assertNotIn("javascript:", clean.lower())
        self.assertNotIn("position:fixed", clean.lower())
        self.assertNotIn("url(", clean.lower())
        # Auto summary & FTS5 search extract plain text from HTML
        self.assertIn("每日复盘卡片", msg["summary"])
        found = self.svc.list_messages(query="营收增长")
        self.assertEqual(found["total"], 1)
        self.assertEqual(found["items"][0]["id"], msg["id"])

        # 2. Sandbox HTML mode via format="html" preserves safe <style> while blocking <script> & @import
        sandbox_html = (
            '<style>@import url("https://evil/a.css"); .card{border-radius:12px;padding:14px;}</style>'
            '<script>fetch("/steal")</script>'
            '<div class="card">沙箱报表内容</div>'
        )
        res2 = self.svc.push(
            {
                "channel": "reports",
                "title": "沙箱 HTML 测试",
                "format": "html",
                "html_mode": "sandbox",
                "body": sandbox_html,
            },
            sync_delivery=True,
        )
        msg2 = res2["message"]
        self.assertEqual(msg2["body"], "")
        h2 = next(b for b in msg2["blocks"] if b["type"] == "html")
        self.assertEqual(h2["mode"], "sandbox")
        self.assertIn("<style>", h2["html"])
        self.assertIn(".card{border-radius:12px;padding:14px;}", h2["html"])
        self.assertNotIn("@import", h2["html"].lower())
        self.assertNotIn("<script", h2["html"].lower())
        self.assertNotIn("url(", h2["html"].lower())
        self.assertIn("沙箱报表内容", msg2["summary"])

    def test_sandbox_css_whitelist_blocks_tracking_and_overlay_bypasses(self) -> None:
        dirty = (
            '<style>'
            '.a{background:url(https://tracker.example/px);color:red}'
            '.b{background:url/*x*/(https://tracker.example/px);color:blue}'
            '.c{background:u\\72l(https://tracker.example/px);color:green}'
            '.d{position:fixed;inset:0;z-index:999;opacity:0;pointer-events:auto;color:red}'
            '.e{padding:12px;color:teal}'
            '</style><div class="e">ok</div>'
        )
        res = self.svc.push(
            {
                "title": "CSS 白名单测试",
                "format": "html",
                "html_mode": "sandbox",
                "body": dirty,
            },
            sync_delivery=True,
        )
        block = next(b for b in res["message"]["blocks"] if b["type"] == "html")
        html = block["html"].lower()
        self.assertNotIn("url", html)
        self.assertNotIn("tracker.example", html)
        self.assertNotIn("position", html)
        self.assertNotIn("opacity", html)
        self.assertNotIn("pointer-events", html)
        self.assertIn(".e{padding:12px;color:teal;}", html)

    def test_email_html_sandbox_head_style_rgba_and_table_attrs(self) -> None:
        email_html = (
            "<html><head>"
            "<title>Should Not Leak</title>"
            "<meta charset='utf-8'>"
            "<style>"
            ".mail-card{color:rgb(51, 51, 51);background-color:rgba(245, 247, 250, 0.95);border:1px solid rgba(0,0,0,0.08);}"
            ".bad{background:url(https://evil.example/px.gif);color:var(--x);}"
            "</style>"
            "</head><body>"
            '<table cellpadding="12" cellspacing="0" border="0" bgcolor="#ffffff">'
            '<tr><td valign="top" bgcolor="#f8fafc" class="mail-card">邮件正文内容</td></tr>'
            "</table>"
            "</body></html>"
        )
        res = self.svc.push(
            {
                "title": "邮件 HTML 渲染增强测试",
                "format": "html",
                "html_mode": "sandbox",
                "body": email_html,
            },
            sync_delivery=True,
        )
        block = next(b for b in res["message"]["blocks"] if b["type"] == "html")
        h = block["html"]
        self.assertNotIn("Should Not Leak", h)
        self.assertNotIn("evil.example", h)
        self.assertNotIn("var(--x)", h)
        self.assertIn("rgb(51, 51, 51)", h)
        self.assertIn("rgba(245, 247, 250, 0.95)", h)
        self.assertIn('cellpadding="12"', h)
        self.assertIn('cellspacing="0"', h)
        self.assertIn('border="0"', h)
        self.assertIn('bgcolor="#ffffff"', h)
        self.assertIn('valign="top"', h)
        self.assertIn('bgcolor="#f8fafc"', h)
        self.assertIn("邮件正文内容", h)

    def test_gallery_layout_captions_and_media_upload_end_to_end(self) -> None:
        # 1. Unauthorized upload rejected
        st, _, _ = self._raw_req("POST", "/api/v1/media", body=self.png_bytes, headers={"Content-Type": "image/png"})
        self.assertEqual(st, 401)

        # 2. Invalid image magic rejected
        st, _, _ = self._raw_req(
            "POST",
            "/api/v1/media",
            body=b"<html>not-an-image</html>",
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "image/png"},
        )
        self.assertEqual(st, 400)

        # 3. Binary PNG upload succeeds and returns immutable /media/<hash>.png
        st, _, raw = self._raw_req(
            "POST",
            "/api/v1/media",
            body=self.png_bytes,
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "image/png"},
        )
        self.assertEqual(st, 200)
        up1 = json.loads(raw.decode("utf-8"))
        self.assertTrue(up1["ok"])
        self.assertTrue(up1["url"].startswith("/media/"))
        self.assertTrue(up1["url"].endswith(".png"))

        # 4. JSON Base64 upload deduplicates to identical hash URL
        import base64 as _b64

        b64_payload = json.dumps(
            {"data": "data:image/png;base64," + _b64.b64encode(self.png_bytes).decode("ascii")}
        ).encode("utf-8")
        st, _, raw2 = self._raw_req(
            "POST",
            "/api/v1/media",
            body=b64_payload,
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "application/json"},
        )
        self.assertEqual(st, 200)
        up2 = json.loads(raw2.decode("utf-8"))
        self.assertEqual(up2["url"], up1["url"])

        # 5. Multipart upload succeeds
        boundary = "----PosterTestBoundary7MA4YWxkTrZu0gW"
        mp_body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="shot.png"\r\n'
            f"Content-Type: image/png\r\n\r\n"
        ).encode("utf-8") + self.png_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
        st, _, raw3 = self._raw_req(
            "POST",
            "/api/v1/media",
            body=mp_body,
            headers={
                "Authorization": f"Bearer {self.push_key}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw3.decode("utf-8"))["url"], up1["url"])

        # 6. GET / HEAD /media/<file> enforces auth when password/users are enabled, supports ETag 304, and rejects path traversal
        st_anon, _, _ = self._raw_req("GET", up1["url"])
        self.assertEqual(st_anon, 401)
        st, hdrs, fetched = self._raw_req("GET", up1["url"], headers={"X-Poster-Key": self.push_key})
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("content-type"), "image/png")
        self.assertEqual(fetched, self.png_bytes)
        etag = hdrs.get("etag", "")
        self.assertTrue(etag)
        st304, _, _ = self._raw_req("GET", up1["url"], headers={"X-Poster-Key": self.push_key, "If-None-Match": etag})
        self.assertEqual(st304, 304)
        st_bad, _, _ = self._raw_req("GET", "/media/../../etc/passwd", headers={"X-Poster-Key": self.push_key})
        self.assertEqual(st_bad, 404)

        # 7. Push mixed markdown + inline gallery with layout/caption + HTML referencing /media/<hash>.png
        push_payload = json.dumps(
            {
                "channel": "articles",
                "title": "图文混排实战",
                "blocks": [
                    {"type": "markdown", "text": "第一段说明文字"},
                    {
                        "type": "gallery",
                        "layout": "hero",
                        "items": [{"url": up1["url"], "caption": "核心架构总览图"}],
                    },
                    {"type": "html", "html": f'<figure><img src="{up1["url"]}" alt="内联配图"></figure>'},
                ],
            }
        ).encode("utf-8")
        st, _, push_raw = self._raw_req(
            "POST",
            "/api/v1/push",
            body=push_payload,
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "application/json"},
        )
        self.assertEqual(st, 200)
        pushed_msg = json.loads(push_raw.decode("utf-8"))["message"]
        self.assertEqual(pushed_msg["image"], up1["url"])
        g_blk = next(b for b in pushed_msg["blocks"] if b["type"] == "gallery")
        self.assertEqual(g_blk["layout"], "hero")
        self.assertEqual(g_blk["items"][0]["caption"], "核心架构总览图")
        h_blk = next(b for b in pushed_msg["blocks"] if b["type"] == "html")
        self.assertIn(f'src="{up1["url"]}"', h_blk["html"])
        # Caption is indexed by FTS5
        cap_search = self.svc.list_messages(query="架构总览图")
        self.assertEqual(cap_search["total"], 1)

    def test_lite_block_slimming_server_threads_keepalive_retract_push_and_media_gc(self) -> None:
        captured_pushes: list[dict] = []

        def fake_sender(**kwargs):
            captured_pushes.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        self.svc._send_web_push = fake_sender
        self.svc.register_device(
            {
                "name": "TestPhone",
                "endpoint": "https://fcm.googleapis.com/fcm/send/dev-1",
                "p256dh": "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U",
                "auth": "UUQM146f1860-2_139481A",
            }
        )

        # 1. lite=1 strips heavy html/markdown blocks while keeping up to 3 metrics + progress
        m_heavy = self.svc.push(
            {
                "channel": "ops",
                "card_key": "alert-99",
                "thread": "DB集群",
                "title": "节点告警 #1",
                "metrics": [{"key": f"k{i}", "label": f"L{i}", "value": str(i)} for i in range(5)],
                "progress": {"label": "恢复进度", "percent": 40},
                "html": "<section><p>" + ("重型HTML内容" * 500) + "</p></section>",
            },
            sync_delivery=True,
        )["message"]
        self.svc.push(
            {"channel": "ops", "thread": "DB集群", "title": "节点告警 #2", "body": "主从延迟恢复"},
            sync_delivery=True,
        )

        lite_list = self.svc.list_messages(channel="ops", lite=True)
        self.assertEqual(lite_list["total"], 2)
        heavy_lite = next(x for x in lite_list["items"] if x["id"] == m_heavy["id"])
        self.assertTrue(heavy_lite["lite"])
        self.assertEqual([b["type"] for b in heavy_lite["blocks"]], ["metrics", "progress"])
        self.assertEqual(len(heavy_lite["blocks"][0]["items"]), 3)
        full_msg = self.svc.get_message(m_heavy["id"])
        self.assertTrue(any(b["type"] == "html" for b in full_msg["blocks"]))

        # 2. Server-side cross-page thread aggregation (/api/app/threads & list_threads)
        threads_res = self.svc.list_threads(channel="ops")
        self.assertEqual(threads_res["total"], 1)
        grp = threads_res["items"][0]
        self.assertTrue(grp["is_thread"])
        self.assertEqual(grp["thread"], "DB集群")
        self.assertEqual(grp["count"], 2)
        self.assertEqual(grp["unread"], 2)

        # 3. Retract push sends silent lockscreen notification close payload (delete=True, tag=card_key)
        captured_pushes.clear()
        self.svc.push({"delete": True, "id": "alert-99"}, sync_delivery=True)
        self.assertEqual(len(captured_pushes), 1)
        self.assertTrue(captured_pushes[0]["payload"]["delete"])
        self.assertEqual(captured_pushes[0]["payload"]["tag"], "alert-99")

        # 4. HTTP/1.1 Keep-Alive reuses single TCP socket across multiple requests
        import http.client

        hc = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hc.request("GET", "/health")
        r1 = hc.getresponse()
        r1.read()
        sock1_fd = hc.sock.fileno() if hc.sock else -1
        self.assertEqual(r1.status, 200)
        self.assertIn("keep-alive", (r1.getheader("Connection") or "").lower())
        hc.request("GET", "/api/v1/schema")
        r2 = hc.getresponse()
        r2.read()
        sock2_fd = hc.sock.fileno() if hc.sock else -2
        self.assertEqual(r2.status, 200)
        self.assertEqual(sock1_fd, sock2_fd)
        hc.close()

        # 5. Orphan media GC deletes unreferenced old files while preserving referenced ones
        st, _, raw_u1 = self._raw_req(
            "POST",
            "/api/v1/media",
            body=self.png_bytes,
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "image/png"},
        )
        self.assertEqual(st, 200)
        ref_url = json.loads(raw_u1.decode("utf-8"))["url"]
        self.svc.push({"title": "引用图片", "image": ref_url}, sync_delivery=True)

        media_dir = self.db_path.parent / "media"
        orphan_file = media_dir / ("f" * 32 + ".png")
        orphan_file.write_bytes(self.png_bytes)
        old_ts = time.time() - 600
        os.utime(orphan_file, (old_ts, old_ts))
        ref_file = media_dir / ref_url.split("/")[-1]
        os.utime(ref_file, (old_ts, old_ts))

        removed = self.svc.gc_orphan_media(min_age_seconds=300.0)
        self.assertEqual(removed, 1)
        self.assertFalse(orphan_file.exists())
        self.assertTrue(ref_file.exists())

    def test_short_term_media_burn_after_read_ttl_quota_and_sw_precache(self) -> None:
        from poster.schema import build_web_push_payload

        media_dir = self.db_path.parent / "media"
        media_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()

        # 1. Push payload includes local /media/ paths in media_urls for SW push precache
        f_read = media_dir / ("1" * 32 + ".png")
        f_read.write_bytes(self.png_bytes)
        u_read = f"/media/{f_read.name}"
        r_read = self.svc.push(
            {"title": "已读即焚", "images": [u_read], "blocks": [{"type": "gallery", "images": [u_read]}]},
            sync_delivery=True,
        )
        msg_read_id = r_read["message"]["id"]
        msg_read = self.svc.get_message(msg_read_id)
        push_pl = build_web_push_payload(msg_read, channel_name="综合")
        self.assertEqual(push_pl.get("media_urls"), [u_read])

        # Default policy (ttl=0, burn_after_read=0) preserves read unpinned media older than 24h while message exists
        f_keep = media_dir / ("6" * 32 + ".png")
        f_keep.write_bytes(self.png_bytes)
        r_keep = self.svc.push({"title": "默认保留媒体", "image": f"/media/{f_keep.name}"}, sync_delivery=True)
        keep_id = r_keep["message"]["id"]
        self.svc.mutate_message(keep_id, "read")
        self.svc._read_grace[keep_id] = now - 90000
        os.utime(f_keep, (now - 90000, now - 90000))
        self.assertEqual(self.svc.gc_orphan_media(min_age_seconds=300.0), 0)
        self.assertTrue(f_keep.exists())

        # Deleting the message makes the media unreferenced, so default GC reclaims it cleanly
        self.assertTrue(self.svc.delete_by_key_or_id(str(keep_id), sync_delivery=True))
        self.assertEqual(self.svc.gc_orphan_media(min_age_seconds=300.0), 1)
        self.assertFalse(f_keep.exists())

        # Mark read: within grace window -> protected; once grace & burn age pass -> burned (when opt-in enabled)
        self.svc.mutate_message(msg_read_id, "read")
        os.utime(f_read, (now - 700, now - 700))
        removed_grace = self.svc.gc_orphan_media(min_age_seconds=300.0, ttl_seconds=86400.0, burn_after_read_seconds=600.0, max_mb=200.0)
        self.assertEqual(removed_grace, 0)
        self.assertTrue(f_read.exists())
        self.svc._read_grace[msg_read_id] = now - 700

        # 2. Pinned message protects its media even when read and past TTL
        f_pin = media_dir / ("2" * 32 + ".png")
        f_pin.write_bytes(self.png_bytes)
        u_pin = f"/media/{f_pin.name}"
        r_pin = self.svc.push({"title": "置顶保护", "image": u_pin, "pinned": True}, sync_delivery=True)
        msg_pin_id = r_pin["message"]["id"]
        self.svc.mutate_message(msg_pin_id, "read")
        self.svc._read_grace[msg_pin_id] = now - 90000
        os.utime(f_pin, (now - 90000, now - 90000))

        # 3. Unread message past TTL -> burned
        f_ttl = media_dir / ("3" * 32 + ".png")
        f_ttl.write_bytes(self.png_bytes)
        u_ttl = f"/media/{f_ttl.name}"
        self.svc.push({"title": "超时中转清理", "image": u_ttl}, sync_delivery=True)
        os.utime(f_ttl, (now - 90000, now - 90000))

        removed = self.svc.gc_orphan_media(min_age_seconds=300.0, ttl_seconds=86400.0, burn_after_read_seconds=600.0, max_mb=200.0)
        self.assertEqual(removed, 2)
        self.assertFalse(f_read.exists())
        self.assertFalse(f_ttl.exists())
        self.assertTrue(f_pin.exists())

        # 4. Quota eviction deletes oldest unpinned media when media dir exceeds max_mb
        f_q1 = media_dir / ("4" * 32 + ".png")
        f_q2 = media_dir / ("5" * 32 + ".png")
        f_q1.write_bytes(b"\x89PNG\r\n\x1a\n" + b"a" * 2048)
        f_q2.write_bytes(b"\x89PNG\r\n\x1a\n" + b"b" * 2048)
        self.svc.push({"title": "配额旧图", "image": f"/media/{f_q1.name}"}, sync_delivery=True)
        self.svc.push({"title": "配额新图", "image": f"/media/{f_q2.name}"}, sync_delivery=True)
        os.utime(f_q1, (now - 500, now - 500))
        os.utime(f_q2, (now - 350, now - 350))

        removed_q = self.svc.gc_orphan_media(min_age_seconds=300.0, ttl_seconds=86400.0, burn_after_read_seconds=600.0, max_mb=0.0025)
        self.assertGreaterEqual(removed_q, 1)
        self.assertFalse(f_q1.exists())
        self.assertTrue(f_q2.exists())
        self.assertTrue(f_pin.exists())

    def test_channel_show_in_inbox_toggle_filters_inbox_threads_and_unread(self) -> None:
        # 1. Seed messages in 'default' and 'market' channels plus a live card in 'market'
        self.svc.push({"channel": "default", "title": "综合消息1", "body": "内容1"}, sync_delivery=True)
        self.svc.push({"channel": "market", "title": "行情快讯1", "body": "金价上涨", "thread": "gold"}, sync_delivery=True)
        self.svc.push(
            {
                "mode": "upsert",
                "kind": "live_card",
                "card_key": "market-gold-live",
                "channel": "market",
                "title": "黄金实时卡",
            },
            sync_delivery=True,
        )
        self.assertEqual(self.svc.unread_count(), 2)
        self.assertEqual(self.svc.list_messages()["total"], 3)

        # 2. Hide 'market' channel from Inbox -> its regular messages vanish from Inbox & threads & global unread,
        #    while 'live_card' query (for Live Cards tab) and channel stats remain intact
        updated = self.svc.upsert_channel({"id": "market", "name": "行情", "show_in_inbox": False})
        self.assertEqual(updated["show_in_inbox"], 0)
        self.assertEqual(self.svc.unread_count(), 1)

        inbox_all = self.svc.list_messages()
        self.assertEqual(inbox_all["total"], 1)
        self.assertEqual(inbox_all["items"][0]["channel"], "default")

        self.assertEqual(self.svc.list_messages(channel="market")["total"], 0)
        self.assertEqual(self.svc.list_threads()["total"], 1)
        self.assertEqual(self.svc.list_messages(kind="live_card")["total"], 1)
        self.assertEqual(self.svc.list_messages(channel="market", include_hidden=True)["total"], 2)

        # Updating channel without passing show_in_inbox preserves existing show_in_inbox=0
        self.svc.upsert_channel({"id": "market", "name": "行情频道"})
        self.assertEqual(self.svc.list_messages(channel="market")["total"], 0)

        # 3. HTTP API /api/app/channels, /api/app/messages & /api/app/bootstrap respect show_in_inbox
        st_login, hdrs_login, _ = self._raw_req(
            "POST",
            "/api/app/auth/login",
            body=json.dumps({"password": "secret-pass"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_login, 200)
        cookie_hdr = next(v for k, v in hdrs_login.items() if k.lower() == "set-cookie").split(";", 1)[0]
        auth_headers = {"Content-Type": "application/json", "Cookie": cookie_hdr}

        st_off, _, raw_off = self._raw_req(
            "POST",
            "/api/app/channels",
            body=json.dumps({"id": "market", "name": "行情频道", "show_in_inbox": False}).encode("utf-8"),
            headers=auth_headers,
        )
        self.assertEqual(st_off, 200)
        self.assertEqual(json.loads(raw_off.decode("utf-8"))["show_in_inbox"], 0)
        _, _, raw_msgs = self._raw_req("GET", "/api/app/messages", headers={"Cookie": cookie_hdr})
        self.assertEqual(json.loads(raw_msgs.decode("utf-8"))["total"], 1)

        st_on, _, raw_on = self._raw_req(
            "POST",
            "/api/app/channels",
            body=json.dumps({"id": "market", "name": "行情频道", "show_in_inbox": True}).encode("utf-8"),
            headers=auth_headers,
        )
        self.assertEqual(st_on, 200)
        self.assertEqual(json.loads(raw_on.decode("utf-8"))["show_in_inbox"], 1)
        self.assertEqual(self.svc.unread_count(), 2)
        self.assertEqual(self.svc.list_messages()["total"], 3)

    def test_live_card_auto_channel_stays_hidden_from_inbox_after_delete(self) -> None:
        # 1. Pure live_card creates parent & child channels with show_in_inbox=0, inbox_locked=0
        res = self.svc.push(
            {
                "mode": "upsert",
                "kind": "live_card",
                "card_key": "hw-node-1",
                "channel": "server/kr",
                "parent_channel_name": "服务器监控",
                "channel_name": "韩国节点",
                "title": "硬件监控",
            },
            sync_delivery=True,
        )
        chs = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs["server"]["show_in_inbox"], 0)
        self.assertEqual(chs["server.kr"]["show_in_inbox"], 0)
        self.assertEqual(chs["server.kr"]["live_cards"], 1)

        # 2. Deleting the live card leaves channel count at 0, still hidden from inbox
        self.assertTrue(self.svc.delete_by_key_or_id(str(res["message"]["id"])))
        chs_after = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_after["server"]["show_in_inbox"], 0)
        self.assertEqual(chs_after["server.kr"]["show_in_inbox"], 0)
        self.assertEqual(chs_after["server.kr"]["live_cards"], 0)

        # 3. Bootstrap live_card followed by a regular message auto-promotes channel & ancestor to show_in_inbox=1
        self.svc.push(
            {
                "mode": "upsert",
                "kind": "live_card",
                "card_key": "xbn-init-rss-tech",
                "channel": "rss",
                "subchannel": "tech",
                "parent_channel_name": "RSS 订阅",
                "channel_name": "科技新闻",
                "title": "频道初始化",
            },
            sync_delivery=True,
        )
        chs_init = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_init["rss"]["show_in_inbox"], 0)
        self.assertEqual(chs_init["rss.tech"]["show_in_inbox"], 0)

        self.svc.push(
            {
                "channel": "rss.tech",
                "subchannel": "huxiu",
                "channel_name": "虎嗅",
                "title": "科技快讯",
                "body": "普通收件箱消息",
            },
            sync_delivery=True,
        )
        chs_promoted = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_promoted["rss"]["show_in_inbox"], 1)
        self.assertEqual(chs_promoted["rss.tech"]["show_in_inbox"], 1)
        self.assertEqual(chs_promoted["rss.tech.huxiu"]["show_in_inbox"], 1)

        # 4. Manual show_in_inbox=False sets inbox_locked=1 and is NOT overwritten by future regular messages
        self.svc.upsert_channel({"id": "rss.tech.huxiu", "name": "虎嗅", "show_in_inbox": False})
        self.svc.push(
            {
                "channel": "rss.tech",
                "subchannel": "huxiu",
                "title": "第二条科技快讯",
                "body": "仍应保持手动隐藏",
            },
            sync_delivery=True,
        )
        chs_locked = {c["id"]: c for c in self.svc.list_channels()}
        self.assertEqual(chs_locked["rss.tech.huxiu"]["show_in_inbox"], 0)
        self.assertEqual(chs_locked["rss.tech.huxiu"]["inbox_locked"], 1)


class TestAPNsAndMobileAuth(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "poster.db"
        self.db = PosterDB(self.db_path)
        self.priv_pem, _ = generate_vapid_keypair()
        self.apns_cfg = APNsConfig(
            key_id="KEY1234567",
            team_id="TEAM123456",
            bundle_id="com.level6me.poster",
            private_key_pem=self.priv_pem,
            default_env="production",
            critical_alerts_enabled=False,
        )
        self.webpush_calls: list[dict] = []
        self.apns_calls: list[dict] = []
        self.next_apns_result: dict | None = None

        def fake_wp(**kwargs):
            self.webpush_calls.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        def fake_apns(**kwargs):
            self.apns_calls.append(kwargs)
            if self.next_apns_result is not None:
                res = dict(self.next_apns_result)
                self.next_apns_result = None
                return res
            return {"ok": True, "status": 200, "gone": False, "reason": "", "apns_id": "apns-uuid-1", "error": ""}

        self.svc = PosterService(
            self.db,
            start_background=False,
            web_push_sender=fake_wp,
            apns_sender=fake_apns,
            apns_config=self.apns_cfg,
        )
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="mobile-secret")
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmpdir.cleanup()

    def _raw_req(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            hdrs = {k: v for k, v in resp.getheaders()}
            return resp.status, hdrs, raw
        finally:
            conn.close()

    def test_apns_jwt_signing_caching_and_payload_budget(self) -> None:
        invalidate_apns_jwt_cache()
        jwt1 = build_apns_jwt("KEY1234567", "TEAM123456", self.priv_pem)
        jwt2 = build_apns_jwt("KEY1234567", "TEAM123456", self.priv_pem)
        self.assertEqual(jwt1, jwt2)

        parts = jwt1.split(".")
        self.assertEqual(len(parts), 3)
        hdr = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        self.assertEqual(hdr, {"alg": "ES256", "kid": "KEY1234567"})
        self.assertEqual(claims["iss"], "TEAM123456")
        self.assertIsInstance(claims["iat"], int)

        # Verify ECDSA P-256 signature with matching public key
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        priv_key = load_pem_private_key(self.priv_pem.encode("ascii"), password=None)
        raw_sig = b64url_decode(parts[2])
        self.assertEqual(len(raw_sig), 64)
        der_sig = encode_dss_signature(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big"))
        priv_key.public_key().verify(der_sig, f"{parts[0]}.{parts[1]}".encode("ascii"), ec.ECDSA(hashes.SHA256()))

        # Oversized UTF-8 payload must be cleanly trimmed to <= 4096 bytes and remain valid JSON
        huge_payload = {
            "aps": {
                "alert": {
                    "title": "告警标题" * 20,
                    "subtitle": "副标题" * 30,
                    "body": "这是一段非常长的中文告警摘要内容🚀" * 180,
                },
                "mutable-content": 1,
                "interruption-level": "time-sensitive",
            },
            "poster": {
                "v": 1,
                "id": 99,
                "copy": "验证码" * 400,
                "media_urls": [f"/media/{i:032x}.png" for i in range(8)],
                "url": "https://example.com/" + "a" * 300,
            },
        }
        wire = serialize_apns_payload(huge_payload, max_bytes=APNS_MAX_PAYLOAD_BYTES)
        self.assertLessEqual(len(wire), APNS_MAX_PAYLOAD_BYTES)
        parsed = json.loads(wire.decode("utf-8"))
        self.assertIn("aps", parsed)
        self.assertIn("poster", parsed)

    def test_build_apns_payload_levels_privacy_media_and_retract(self) -> None:
        m1 = f"/media/{'a' * 32}.png"
        m2 = f"/media/{'b' * 32}.webp"
        m3 = f"/media/{'c' * 32}.jpg"
        msg = {
            "id": 42,
            "kind": "message",
            "card_key": "cpu-node-1",
            "channel": "alerts",
            "thread": "cpu",
            "title": "CPU 负载过高",
            "subtitle": "树莓派 5",
            "summary": "负载达到 98%",
            "icon": m1,
            "image": m2,
            "images": [m2, m3],
            "blocks": [{"type": "gallery", "items": [{"url": m3}, {"url": m1}]}],
            "url": "https://monitor.example.com/1",
            "copy": "839201",
            "auto_copy": True,
            "level": "timeSensitive",
            "tone": "danger",
            "badge": 7,
            "privacy": False,
        }
        p = build_apns_payload(msg, channel_name="系统告警")
        self.assertEqual(p["aps"]["alert"]["title"], "CPU 负载过高")
        self.assertEqual(p["aps"]["alert"]["subtitle"], "树莓派 5")
        self.assertEqual(p["aps"]["thread-id"], "alerts:cpu")
        self.assertEqual(p["aps"]["mutable-content"], 1)
        self.assertEqual(p["aps"]["interruption-level"], "time-sensitive")
        self.assertEqual(p["aps"]["category"], "POSTER_MESSAGE_COPY")
        self.assertEqual(p["aps"]["badge"], 7)
        self.assertEqual(p["poster"]["media_urls"], [m2, m3, m1])
        self.assertTrue(p["poster"]["auto_copy"])
        self.assertEqual(p["poster"]["channel_name"], "系统告警")

        # Critical with allow_critical=False downgrades interruption-level safely; True sends critical sound dict
        crit_msg = dict(msg, level="critical")
        p_crit_no = build_apns_payload(crit_msg, allow_critical=False)
        self.assertEqual(p_crit_no["aps"]["interruption-level"], "time-sensitive")
        self.assertEqual(p_crit_no["aps"]["sound"], "default")
        p_crit_yes = build_apns_payload(crit_msg, allow_critical=True)
        self.assertEqual(p_crit_yes["aps"]["interruption-level"], "critical")
        self.assertEqual(p_crit_yes["aps"]["sound"]["critical"], 1)

        # Privacy mode masks all sensitive details
        priv_p = build_apns_payload(dict(msg, privacy=True))
        self.assertEqual(priv_p["aps"]["alert"]["title"], "私密消息")
        self.assertEqual(priv_p["poster"]["icon"], "")
        self.assertEqual(priv_p["poster"]["image"], "")
        self.assertEqual(priv_p["poster"]["copy"], "")
        self.assertFalse(priv_p["poster"]["auto_copy"])
        self.assertNotIn("media_urls", priv_p["poster"])

        # Retract mode builds silent background payload
        ret_p = build_apns_payload({"id": 42, "card_key": "cpu-node-1", "channel": "alerts", "delete": True, "badge": 2})
        self.assertEqual(ret_p["aps"], {"content-available": 1, "badge": 2})
        self.assertTrue(ret_p["poster"]["delete"])
        self.assertEqual(ret_p["poster"]["tag"], "cpu-node-1")

    def test_build_apns_payload_preserves_multiline_formatting_and_skips_hidden_html(self) -> None:
        # 1. HTML with <br> keeps crisp multi-line layout instead of jamming into one line
        discount_msg = {
            "id": 101,
            "channel": "game.discount-pc",
            "title": "NBA 2K27",
            "subtitle": "小黑盒 PC 折扣",
            "summary": "平台: PC 当前价格: 119.2 原价: 298 折扣力度: 4折",
            "body": "",
            "blocks": [
                {
                    "type": "html",
                    "html": "<br>平台: PC<br>当前价格: 119.2 | 券后价: 113.24<br>原价: 298<br>折扣力度: 4折<br>",
                }
            ],
            "level": "active",
        }
        p1 = build_apns_payload(discount_msg)
        self.assertEqual(
            p1["aps"]["alert"]["body"],
            "平台: PC\n当前价格: 119.2 | 券后价: 113.24\n原价: 298\n折扣力度: 4折",
        )

        # 2. HTML email skips display:none hidden blocks and deduplicates leading title line
        mail_msg = {
            "id": 102,
            "channel": "mail.manual",
            "title": "Agent Mail 接入成功",
            "subtitle": "Agent Mail 团队",
            "summary": "Agent Mail 接入成功 已为 Google Antigravity 接入",
            "body": "",
            "blocks": [
                {
                    "type": "html",
                    "html": (
                        '<div style="display:none">隐藏的桌面重复块不应出现</div>'
                        '<div>Agent Mail 接入成功</div>'
                        '<p>已为 Google Antigravity 接入 Agent Mail。</p>'
                        '<table><tr><td>邮箱地址</td><td>bot@example.com</td></tr></table>'
                    ),
                }
            ],
            "level": "active",
        }
        p2 = build_apns_payload(mail_msg)
        body2 = p2["aps"]["alert"]["body"]
        self.assertNotIn("隐藏的桌面重复块", body2)
        self.assertFalse(body2.startswith("Agent Mail 接入成功"))
        self.assertIn("已为 Google Antigravity 接入 Agent Mail。\n邮箱地址 bot@example.com", body2)

        # 3. Multiline Markdown preserves lines and formats bullets cleanly
        md_msg = {
            "id": 103,
            "channel": "ops",
            "title": "部署完成",
            "body": "**服务**: poster-core\n- 版本: v1.4.13\n- 状态: 健康",
            "level": "active",
        }
        p3 = build_apns_payload(md_msg)
        self.assertEqual(p3["aps"]["alert"]["body"], "服务: poster-core\n• 版本: v1.4.13\n• 状态: 健康")

    def test_send_apns_push_http_responses_retry_and_gone(self) -> None:
        token_hex = "a1b2c3d4" * 8  # 64 hex chars

        class _FakeResp:
            def __init__(self, status: int, text: str = "", headers: dict[str, str] | None = None):
                self.status_code = status
                self.text = text
                self.headers = headers or {}
                self.reason_phrase = ""

        class _FakeClient:
            def __init__(self, responses: list[_FakeResp]):
                self.responses = list(responses)
                self.calls: list[dict] = []

            def post(self, url: str, *, content: bytes, headers: dict[str, str], timeout: float):
                self.calls.append({"url": url, "content": content, "headers": dict(headers), "timeout": timeout})
                return self.responses.pop(0)

        # 1. Unconfigured APNs returns structured error without crashing
        res_unconf = send_apns_push(token_hex, {"aps": {"alert": {"title": "Hi"}}}, config=APNsConfig())
        self.assertFalse(res_unconf["ok"])
        self.assertEqual(res_unconf["reason"], "APNsNotConfigured")

        # 2. 403 ExpiredProviderToken triggers automatic JWT refresh & retry -> 200
        fc_retry = _FakeClient(
            [
                _FakeResp(403, '{"reason":"ExpiredProviderToken"}'),
                _FakeResp(200, "", {"apns-id": "uuid-ok-200"}),
            ]
        )
        res_ok = send_apns_push(
            f"<{token_hex.upper()}>",
            {"aps": {"alert": {"title": "测试"}}},
            config=self.apns_cfg,
            apns_env="sandbox",
            collapse_id="card-1",
            expiration=1900000000,
            client=fc_retry,
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["status"], 200)
        self.assertEqual(res_ok["apns_id"], "uuid-ok-200")
        self.assertEqual(len(fc_retry.calls), 2)
        self.assertTrue(fc_retry.calls[0]["url"].startswith("https://api.sandbox.push.apple.com/3/device/"))
        self.assertEqual(fc_retry.calls[0]["headers"]["apns-topic"], "com.level6me.poster")
        self.assertEqual(fc_retry.calls[0]["headers"]["apns-collapse-id"], "card-1")
        self.assertEqual(fc_retry.calls[0]["headers"]["apns-expiration"], "1900000000")

        # 3. 410 Unregistered & 400 BadDeviceToken -> gone=True; 429 -> gone=False
        fc_errs = _FakeClient(
            [
                _FakeResp(410, '{"reason":"Unregistered"}'),
                _FakeResp(400, '{"reason":"BadDeviceToken"}'),
                _FakeResp(429, '{"reason":"TooManyRequests"}'),
            ]
        )
        r410 = send_apns_push(token_hex, {"aps": {}}, config=self.apns_cfg, client=fc_errs)
        self.assertFalse(r410["ok"])
        self.assertTrue(r410["gone"])
        r400 = send_apns_push(token_hex, {"aps": {}}, config=self.apns_cfg, client=fc_errs)
        self.assertFalse(r400["ok"])
        self.assertTrue(r400["gone"])
        r429 = send_apns_push(token_hex, {"aps": {}}, config=self.apns_cfg, client=fc_errs)
        self.assertFalse(r429["ok"])
        self.assertFalse(r429["gone"])

    def test_dual_channel_apns_and_webpush_delivery_and_410_prune(self) -> None:
        p256dh_b64, auth_b64, _, _ = _make_fake_subscription()
        wp_dev = self.svc.register_device(
            {
                "name": "Safari PWA",
                "platform": "iOS PWA",
                "endpoint": "https://web.push.apple.com/QHsTestDualChannel",
                "p256dh": p256dh_b64,
                "auth": auth_b64,
            }
        )
        self.assertEqual(wp_dev["channel_type"], "webpush")

        tok = "0123456789abcdef" * 4
        apns_dev = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone 16 Pro",
                "platform": "iOS 18.1",
                "apns_token": tok.upper(),
                "apns_env": "sandbox",
                "bundle_id": "com.level6me.poster",
                "app_version": "1.0.0 (1)",
                "subscribed_channels": ["default", "alerts"],
            }
        )
        self.assertEqual(apns_dev["channel_type"], "apns")
        self.assertEqual(apns_dev["apns_env"], "sandbox")
        self.assertEqual(apns_dev["token_suffix"], tok[-8:])
        self.assertNotIn("apns_token", apns_dev)

        # Re-registering same token in production updates existing row & preserves subscriptions when omitted
        apns_dev2 = self.svc.register_device(
            {
                "channel_type": "apns",
                "name": "iPhone 16 Pro",
                "apns_token": tok,
                "apns_env": "production",
                "app_version": "1.0.1 (2)",
            }
        )
        self.assertEqual(apns_dev2["id"], apns_dev["id"])
        self.assertEqual(apns_dev2["apns_env"], "production")
        self.assertEqual(apns_dev2["subscribed_channels"], ["default", "alerts"])
        self.assertEqual(len(self.svc.list_devices()), 2)

        # Push message fans out to BOTH Web Push and APNs
        pushed = self.svc.push(
            {"channel": "alerts", "title": "双通道通知", "body": "内容测试", "level": "timeSensitive"},
            sync_delivery=True,
        )
        self.assertEqual(pushed["delivery"]["sent"], 2)
        self.assertEqual(len(self.webpush_calls), 1)
        self.assertEqual(len(self.apns_calls), 1)
        self.assertEqual(self.apns_calls[0]["device_token"], tok)
        self.assertEqual(self.apns_calls[0]["apns_env"], "production")
        self.assertEqual(self.apns_calls[0]["push_type"], "alert")
        self.assertEqual(self.apns_calls[0]["payload"]["aps"]["interruption-level"], "time-sensitive")

        # Device test push works for APNs device
        res_test = self.svc.send_device_test(apns_dev["id"])
        self.assertEqual(res_test["sent"], 1)
        self.assertIn("APNs", self.apns_calls[-1]["payload"]["aps"]["alert"]["body"])

        # Deleting message dispatches silent background retraction to APNs
        self.assertTrue(self.svc.delete_by_key_or_id(str(pushed["message"]["id"]), sync_delivery=True))
        self.assertEqual(self.apns_calls[-1]["push_type"], "background")
        self.assertEqual(self.apns_calls[-1]["priority"], 5)
        self.assertTrue(self.apns_calls[-1]["payload"]["poster"]["delete"])

        # APNs 410 Unregistered prunes device (active=0)
        self.next_apns_result = {"ok": False, "status": 410, "gone": True, "reason": "Unregistered", "error": "APNs HTTP 410: Unregistered"}
        res_gone = self.svc.push({"channel": "default", "title": "失效测试", "body": "test"}, sync_delivery=True)
        self.assertEqual(res_gone["delivery"]["pruned"], 1)
        devs_after = {d["id"]: d for d in self.svc.list_devices()}
        self.assertFalse(devs_after[apns_dev["id"]]["active"])
        self.assertIn("410", devs_after[apns_dev["id"]]["last_error"])

    def test_mobile_bearer_auth_refresh_sse_media_and_apns_routes(self) -> None:
        import http.client

        # 1. Login returns mobile Bearer token + expires_at
        st_login, _, raw_login = self._raw_req(
            "POST",
            "/api/app/auth/login",
            body=json.dumps({"password": "mobile-secret"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_login, 200)
        login_obj = json.loads(raw_login.decode("utf-8"))
        token = login_obj["token"]
        self.assertTrue(token and "." in token)
        self.assertGreater(login_obj["expires_at"], int(time.time()) + 86400 * 80)

        # Invalid Bearer rejected
        st_bad, _, _ = self._raw_req("GET", "/api/app/bootstrap", headers={"Authorization": "Bearer 9999999999.bad"})
        self.assertEqual(st_bad, 401)

        bearer_hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        # 2. Bootstrap exposes apns status without leaking private key
        st_boot, _, raw_boot = self._raw_req("GET", "/api/app/bootstrap", headers=bearer_hdrs)
        self.assertEqual(st_boot, 200)
        boot = json.loads(raw_boot.decode("utf-8"))
        self.assertTrue(boot["apns"]["configured"])
        self.assertTrue(boot["settings"]["apns_configured"])
        self.assertNotIn("PRIVATE KEY", raw_boot.decode("utf-8"))

        # 3. Register APNs device + test + unsubscribe via Bearer auth
        apns_tok = "fedcba9876543210" * 4
        st_reg, _, raw_reg = self._raw_req(
            "POST",
            "/api/app/devices",
            body=json.dumps({"channel_type": "apns", "name": "My iPhone", "apns_token": apns_tok, "apns_env": "sandbox"}).encode("utf-8"),
            headers=bearer_hdrs,
        )
        self.assertEqual(st_reg, 200)
        dev_id = json.loads(raw_reg.decode("utf-8"))["id"]

        st_test, _, raw_test = self._raw_req("POST", f"/api/app/devices/{dev_id}/test", body=b"{}", headers=bearer_hdrs)
        self.assertEqual(st_test, 200)
        self.assertEqual(json.loads(raw_test.decode("utf-8"))["sent"], 1)

        # 4. Upload PNG via /api/v1/media using Bearer session token (must NOT trip push_key_limiter)
        tiny_png = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
            b"\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        st_media, _, raw_media = self._raw_req(
            "POST",
            "/api/v1/media",
            body=tiny_png,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "image/png"},
        )
        self.assertEqual(st_media, 200)
        self.assertTrue(json.loads(raw_media.decode("utf-8"))["url"].startswith("/media/"))
        self.assertFalse(self.server.push_key_limiter.is_limited("127.0.0.1"))

        # 5. SSE /api/app/stream works with Bearer session token; Last-Event-ID triggers resync
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(
                "GET",
                "/api/app/stream",
                headers={"Authorization": f"Bearer {token}", "Last-Event-ID": "7"},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            id_line = resp.readline().decode("utf-8")
            event_line = resp.readline().decode("utf-8")
            data_line = resp.readline().decode("utf-8")
            self.assertRegex(id_line, r"^id: [0-9]+$")
            self.assertIn("event: connected", event_line)
            self.assertIn("unread", data_line)
            self.assertIn('"resync":true', data_line)
        finally:
            conn.close()

        # 6. Refresh token returns valid Bearer token
        st_ref, _, raw_ref = self._raw_req("POST", "/api/app/auth/refresh", body=b"{}", headers=bearer_hdrs)
        self.assertEqual(st_ref, 200)
        ref_tok = json.loads(raw_ref.decode("utf-8"))["token"]
        st_check, _, _ = self._raw_req("GET", "/api/app/auth/status", headers={"Authorization": f"Bearer {ref_tok}"})
        self.assertEqual(st_check, 200)

        # 7. Unsubscribe APNs device
        st_unsub, _, raw_unsub = self._raw_req(
            "POST",
            "/api/app/devices/apns/unsubscribe",
            body=json.dumps({"apns_token": apns_tok}).encode("utf-8"),
            headers={"Authorization": f"Bearer {ref_tok}", "Content-Type": "application/json"},
        )
        self.assertEqual(st_unsub, 200)
        self.assertTrue(json.loads(raw_unsub.decode("utf-8"))["deleted"])
        self.assertEqual(len(self.svc.list_devices()), 0)

    def test_zero_login_register_auto_generates_random_key_and_binds_apns(self) -> None:
        # Start a zero-password default server instance
        srv_open = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        port_open = srv_open.server_address[1]
        t_open = threading.Thread(target=srv_open.serve_forever, daemon=True)
        t_open.start()
        try:
            import http.client

            def req(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
                conn = http.client.HTTPConnection("127.0.0.1", port_open, timeout=5)
                try:
                    raw = json.dumps(payload).encode("utf-8") if payload is not None else None
                    hdrs = {"Content-Type": "application/json"} if raw is not None else {}
                    conn.request(method, path, body=raw, headers=hdrs)
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read().decode("utf-8"))
                finally:
                    conn.close()

            # 1. 首次注册携带客户端安装标识 device_id，自动创建随机 key 并绑定设备。
            install_id = "install-iphone-16-pro"
            tok = "abcdef0123456789" * 4
            st1, obj1 = req(
                "POST",
                "/api/v1/register",
                {
                    "name": "iPhone 16 Pro",
                    "device_id": install_id,
                    "apns_token": tok,
                    "apns_env": "sandbox",
                    "bundle_id": "com.poster.app",
                    "app_version": "1.0.0",
                },
            )
            self.assertEqual(st1, 200)
            self.assertTrue(obj1["ok"])
            gen_key = obj1["key"]
            self.assertTrue(gen_key.startswith("pst_"))
            # 新注册会下发一次设备注册证明，后续绑定 APNs 必须凭它。
            device_secret = obj1["device_secret"]
            self.assertTrue(device_secret.startswith("pds_"))
            self.assertEqual(obj1["device"]["channel_type"], "apns")
            with self.db.tx(write=False) as conn:
                saved_did = conn.execute(
                    "SELECT device_id FROM devices WHERE owner_key_id=?", (int(obj1["key_id"]),)
                ).fetchone()[0]
            self.assertEqual(saved_did, install_id)

            # 2. 复用同一 key + 提交正确的 device_secret -> 允许绑定新的 APNs token。
            tok2 = "1234abcdef5678" * 4
            st2, obj2 = req(
                "POST",
                "/api/v1/register",
                {
                    "key": gen_key,
                    "device_id": install_id,
                    "device_secret": device_secret,
                    "name": "iPhone 16 Pro",
                    "apns_token": tok2,
                    "apns_env": "sandbox",
                    "bundle_id": "com.poster.app",
                    "app_version": "1.0.1",
                },
            )
            self.assertEqual(st2, 200)
            self.assertEqual(obj2["key"], gen_key)
            self.assertEqual(obj2["device"]["channel_type"], "apns")
            self.assertEqual(obj2["device"]["apns_env"], "sandbox")

            # 2b. 复用 key 但无任何归属证明 -> 跳过设备绑定并要求证明。
            st2b, obj2b = req(
                "POST",
                "/api/v1/register",
                {"key": gen_key, "name": "攻击者", "apns_token": "deadbeef" * 8},
            )
            self.assertEqual(st2b, 200)
            self.assertIsNone(obj2b["device"])
            self.assertTrue(obj2b["device_binding_requires_proof"])

            # 3. Generated key works immediately for shorthand push URL
            st3, obj3 = req("GET", f"/p/{gen_key}/{urllib.parse.quote('测试标题')}/{urllib.parse.quote('测试正文')}")
            self.assertEqual(st3, 200)
            self.assertTrue(obj3["ok"])
        finally:
            srv_open.shutdown()
            srv_open.server_close()


    def test_live_activity_token_registration_and_background_updates(self) -> None:
        from poster.schema import APPLE_DATE_REFERENCE_OFFSET

        st_login, _, raw_login = self._raw_req(
            "POST",
            "/api/app/auth/login",
            body=json.dumps({"password": "mobile-secret"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_login, 200)
        token = json.loads(raw_login.decode("utf-8"))["token"]
        hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        activity_token = "a1b2c3d4" * 8
        st, _, raw = self._raw_req(
            "POST",
            "/api/app/devices/live-activity",
            body=json.dumps(
                {
                    "apns_token": activity_token,
                    "card_key": "build-42",
                    "apns_env": "sandbox",
                    "bundle_id": "com.poster.app",
                    "device_id": "dev_test",
                }
            ).encode("utf-8"),
            headers=hdrs,
        )
        self.assertEqual(st, 200)
        reg = json.loads(raw.decode("utf-8"))
        self.assertTrue(reg["ok"])
        self.assertEqual(reg["card_key"], "build-42")
        self.assertEqual(reg["apns_env"], "sandbox")

        # 1. 开启 live_activity_enabled 时，普通实时卡更新（notify=false）静默刷新灵动岛
        from dataclasses import replace
        self.apns_calls.clear()
        self.svc._apns_config = replace(self.svc._apns_config, live_activity_enabled=True)
        pushed = self.svc.push(
            {
                "card_key": "build-42",
                "kind": "live_card",
                "title": "镜像同步",
                "progress": {"label": "镜像同步", "percent": 40, "status": "2/5"},
                "summary": "正在同步第 2 层",
            },
            sync_delivery=True,
        )
        self.assertEqual(pushed["live_activity"]["sent"], 1)
        self.assertEqual(len(self.apns_calls), 1)
        call = self.apns_calls[0]
        self.assertEqual(call["push_type"], "liveactivity")
        self.assertEqual(call["apns_env"], "sandbox")
        self.assertEqual(call["bundle_id"], "com.poster.app")
        state = call["payload"]["aps"]["content-state"]
        self.assertEqual(call["payload"]["aps"]["event"], "update")
        self.assertEqual(state["percent"], 40.0)
        self.assertEqual(state["status"], "2/5")
        self.assertAlmostEqual(
            state["updatedAt"],
            float(pushed["message"]["updated_at"]) - APPLE_DATE_REFERENCE_OFFSET,
            places=1,
        )  # Swift Date 的 2001 参考日期

        # 2. patch_card 同样触发更新，且时间戳已正确换算
        self.apns_calls.clear()
        patched = self.svc.patch_card(
            "build-42",
            {"progress": {"percent": 100, "status": "完成"}, "summary": "全部同步完成"},
            sync_delivery=True,
        )
        self.assertEqual(patched["live_activity"]["sent"], 1)
        patch_state = self.apns_calls[0]["payload"]["aps"]["content-state"]
        self.assertEqual(patch_state["percent"], 100.0)
        self.assertEqual(patch_state["status"], "完成")
        expected_epoch = float(patched["message"]["updated_at"])
        self.assertAlmostEqual(patch_state["updatedAt"], expected_epoch - APPLE_DATE_REFERENCE_OFFSET, places=1)

        # 3. 卡片删除发送 end 事件
        self.apns_calls.clear()
        deleted = self.svc.push({"delete": True, "card_key": "build-42"}, sync_delivery=True)
        self.assertEqual(deleted["live_activity"]["sent"], 1)
        self.assertEqual(self.apns_calls[0]["payload"]["aps"]["event"], "end")

        # 4. APNs 返回 410 后停用失效 token，后续不再投递
        self.svc.register_live_activity(
            {"apns_token": activity_token, "card_key": "build-42", "apns_env": "sandbox"}
        )
        self.next_apns_result = {
            "ok": False,
            "status": 410,
            "gone": True,
            "reason": "Unregistered",
            "apns_id": "",
            "error": "gone",
        }
        self.apns_calls.clear()
        gone_push = self.svc.push(
            {"card_key": "build-42", "kind": "live_card", "title": "再次同步"},
            sync_delivery=True,
        )
        self.assertEqual(gone_push["live_activity"]["gone"], 1)
        with self.db.tx(write=False) as conn:
            active = conn.execute(
                "SELECT active FROM live_activity_tokens WHERE apns_token=?",
                (activity_token,),
            ).fetchone()["active"]
        self.assertEqual(active, 0)
        self.apns_calls.clear()
        self.svc.push({"card_key": "build-42", "kind": "live_card", "title": "第三次同步"}, sync_delivery=True)
        self.assertEqual(self.apns_calls, [])

        # 5. 显式注销接口
        self.svc.register_live_activity({"apns_token": activity_token, "card_key": "build-42"})
        st, _, raw = self._raw_req(
            "POST",
            "/api/app/devices/live-activity/unregister",
            body=json.dumps({"apns_token": activity_token, "card_key": "build-42"}).encode("utf-8"),
            headers=hdrs,
        )
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw.decode("utf-8"))["deleted"])


if __name__ == "__main__":
    unittest.main()

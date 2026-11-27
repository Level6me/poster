"""Comprehensive test suite for Poster (RFC 8291/8292, Bark compat, Live Cards, HTTP/Gzip/ETag/Auth)."""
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

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService
from poster.webpush import (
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
        big_md = "# 长文报告\n\n" + ("这是一段突破 Bark 4KB 限制的中文富文本内容。\n" * 400)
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
                "autoCopy": True,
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

        # FTS5 + Chinese substring search
        found = self.svc.list_messages(query="富文本测试")
        self.assertEqual(found["total"], 1)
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
        # 1. isArchive=False does not persist to DB
        eph = self.svc.push(
            {"title": "临时验证码", "body": "123456", "isArchive": False, "privacy": True},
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


class TestPosterHTTPServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self.tmp.name) / "http.db")
        self.svc = PosterService(self.db, start_background=False)
        self.push_key = self.svc.list_push_keys()[0]["token"]
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="secret-pass")
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.tmp.cleanup()

    def test_static_gzip_etag_sw_and_head(self) -> None:
        # HEAD /health
        req_head = urllib.request.Request(f"{self.base}/health", method="HEAD")
        with urllib.request.urlopen(req_head, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        # GET / with gzip & ETag -> 304
        req = urllib.request.Request(f"{self.base}/", headers={"Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
            etag = resp.headers.get("ETag")
            self.assertTrue(etag)
            html = gzip.decompress(resp.read()).decode("utf-8")
            self.assertIn("Poster 推送中心", html)
            self.assertNotIn("{{v:", html)

        req304 = urllib.request.Request(f"{self.base}/", headers={"If-None-Match": etag})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req304, timeout=5)
        self.assertEqual(ctx.exception.code, 304)

        # GET /sw.js must carry Service-Worker-Allowed: /
        with urllib.request.urlopen(f"{self.base}/sw.js", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Service-Worker-Allowed"), "/")

    def test_bark_shorthand_live_card_endpoints_and_admin_auth(self) -> None:
        # 1. Bark-compatible shorthand GET /bark/<key>/title/subtitle/body?group=ops&copy=8888
        url = (
            f"{self.base}/bark/{self.push_key}/"
            f"{urllib.parse.quote('测试标题')}/{urllib.parse.quote('副标题')}/{urllib.parse.quote('正文内容')}"
            f"?group=ops&copy=8888&autoCopy=1"
        )
        with urllib.request.urlopen(url, timeout=5) as resp:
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
        with urllib.request.urlopen(put_req, timeout=5) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(d["message"]["card_key"], "pi-health")

        patch_req = urllib.request.Request(
            f"{self.base}/api/v1/cards/pi-health",
            data=json.dumps({"metrics": {"temp": {"value": "49"}}}).encode("utf-8"),
            headers={"Authorization": f"Bearer {self.push_key}", "Content-Type": "application/json"},
            method="PATCH",
        )
        with urllib.request.urlopen(patch_req, timeout=5) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(d["patched"])
            self.assertEqual(d["revision"], 2)

        # 3. Admin Cookie Auth Guard on /api/app/bootstrap
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.base}/api/app/bootstrap", timeout=5)
        self.assertEqual(ctx.exception.code, 401)

        cj = CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        login_req = urllib.request.Request(
            f"{self.base}/api/app/auth/login",
            data=json.dumps({"password": "secret-pass"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(login_req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        with opener.open(f"{self.base}/api/app/bootstrap", timeout=5) as resp:
            boot = json.loads(resp.read().decode("utf-8"))
            self.assertIn("vapid_public_key", boot)
            self.assertTrue(boot["auth_required"])
            self.assertGreaterEqual(len(boot["channels"]), 4)

    def test_integration_plugin_client(self) -> None:
        from integrations.x_bark_notifier_poster_plugin import PosterClient

        client = PosterClient(self.base, self.push_key)
        r1 = client.push_bilingual_tweet(
            author_name="OpenAI",
            author_handle="OpenAI",
            translation="全新模型正式发布。",
            original="New model is out today.",
            tweet_url="https://x.com/OpenAI/status/123",
            images=["https://example.com/a.jpg"],
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["message"]["channel"], "social")
        self.assertEqual(r1["message"]["thread"], "@OpenAI")

        r2 = client.upsert_live_card(
            "oil-plugin",
            {"channel": "market", "title": "插件油价卡", "metrics": [{"key": "92", "label": "92#", "value": "7.50"}]},
        )
        self.assertEqual(r2["message"]["revision"], 1)
        r3 = client.patch_live_card("oil-plugin", metrics={"92": {"value": "7.42", "delta": "-0.08"}})
        self.assertEqual(r3["revision"], 2)
        self.assertFalse(r3["notified"])
        r4 = client.delete_card("oil-plugin")
        self.assertTrue(r4["deleted"])


if __name__ == "__main__":
    unittest.main()

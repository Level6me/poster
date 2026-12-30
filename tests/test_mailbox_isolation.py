"""独立密钥信箱隔离回归测试。

覆盖：新设备空收件箱、跨密钥不可见、bootstrap 不泄露他人密钥/设备/设置、
管理会话全量、历史数据迁移、同 card_key 跨信箱并存、SSE 定向投递。
"""
from __future__ import annotations

import http.client
import json
import queue
import sqlite3
import tempfile
import threading
import unittest
import urllib.parse

from poster.db import PosterDB
from poster.server import PosterHandler, PosterHTTPServer, _sanitize_log_text
from poster.service import PosterService, SSEHub


def _fake_sender(**kwargs):
    return {"ok": True, "status": 201, "gone": False, "error": ""}


class _Harness:
    """独立 HTTP 服务 + 临时 SQLite 库。"""

    def __init__(self, admin_password: str = "", public_writes_enabled: bool | None = None):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = f"{self.tmp.name}/poster.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(
            self.db, start_background=False, web_push_sender=_fake_sender, apns_sender=_fake_sender
        )
        self.server = PosterHTTPServer(
            ("127.0.0.1", 0), self.svc, admin_password=admin_password,
            public_writes_enabled=public_writes_enabled,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def req(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            raw = None
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = {}
            return resp.status, parsed, dict(resp.getheaders())
        finally:
            conn.close()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.db.close()
        self.tmp.cleanup()


class TestMailboxIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness(admin_password="")

    def tearDown(self) -> None:
        self.h.close()

    def _register(self, name: str) -> tuple[str, int]:
        st, obj, _ = self.h.req("POST", "/api/v1/register", {"name": name})
        self.assertEqual(st, 200, obj)
        self.assertTrue(obj["key"].startswith("pst_"))
        return obj["key"], int(obj["key_id"])

    @staticmethod
    def _boot(harness: _Harness, headers: dict[str, str] | None = None) -> dict:
        st, obj, _ = harness.req("GET", "/api/app/bootstrap?include_feed=1&limit=50", headers=headers)
        assert st == 200, obj
        return obj

    def test_new_device_inbox_is_empty_and_keys_are_isolated(self) -> None:
        default_id = self.h.svc.default_owner_key_id()
        self.h.svc.push(
            {"title": "历史消息", "body": "升级前就存在"}, sync_delivery=True, owner_key_id=default_id
        )
        key_a, id_a = self._register("iPhone A")
        key_b, id_b = self._register("iPhone B")
        self.assertNotEqual(id_a, id_b)

        # 以短链方式向 A 推送
        path = f"/p/{key_a}/{urllib.parse.quote('只给A')}/{urllib.parse.quote('A 的正文')}"
        st, obj, _ = self.h.req("GET", path)
        self.assertEqual(st, 200, obj)

        ha = {"X-Poster-Key": key_a}
        hb = {"X-Poster-Key": key_b}
        boot_a = self._boot(self.h, ha)
        boot_b = self._boot(self.h, hb)

        # 核心：A 有且只有自己的消息；B 是全新设备 -> 空收件箱
        self.assertEqual(boot_a["messages"]["total"], 1)
        self.assertEqual(boot_a["messages"]["items"][0]["title"], "只给A")
        self.assertEqual(boot_b["messages"]["total"], 0)
        self.assertEqual(boot_b["cards"]["total"], 0)
        self.assertEqual(boot_b["unread"], 0)

        # bootstrap 不得泄露他人密钥 / 设备 / 含密钥的设置
        self.assertEqual([k["id"] for k in boot_a["keys"]], [id_a])
        self.assertEqual([k["id"] for k in boot_b["keys"]], [id_b])
        self.assertEqual(boot_a["devices"], [])
        self.assertEqual(boot_b["devices"], [])
        self.assertEqual(boot_a["settings"]["vapid_subject"], "")
        self.assertFalse(boot_a["mailbox"]["is_admin"])
        self.assertEqual(boot_b["mailbox"]["owner_key_id"], id_b)

        # 匿名免密请求落在默认信箱：能看到历史消息，但看不到 A 的消息
        boot_anon = self._boot(self.h)
        self.assertEqual(boot_anon["messages"]["total"], 1)
        self.assertEqual(boot_anon["messages"]["items"][0]["title"], "历史消息")
        self.assertEqual(boot_anon["devices"], [])

        # 独立读取接口同样隔离
        st_a, list_a, _ = self.h.req("GET", "/api/app/messages?limit=50", headers=ha)
        st_b, list_b, _ = self.h.req("GET", "/api/app/messages?limit=50", headers=hb)
        self.assertEqual(st_a, 200)
        self.assertEqual(st_b, 200)
        self.assertEqual(list_a["total"], 1)
        self.assertEqual(list_b["total"], 0)
        st_t, threads_b, _ = self.h.req("GET", "/api/app/threads", headers=hb)
        self.assertEqual(st_t, 200)
        self.assertEqual(threads_b["total"], 0)

    def test_cross_mailbox_read_mutate_delete_are_blocked(self) -> None:
        key_a, _ = self._register("iPhone A")
        key_b, _ = self._register("iPhone B")
        self.h.req("GET", f"/p/{key_a}/{urllib.parse.quote('机密')}/{urllib.parse.quote('正文')}")
        _, feed_a, _ = self.h.req("GET", "/api/app/messages", headers={"X-Poster-Key": key_a})
        self.assertEqual(feed_a["total"], 1)
        msg_id = int(feed_a["items"][0]["id"])

        hb = {"X-Poster-Key": key_b}
        st, _, _ = self.h.req("GET", f"/api/app/messages/{msg_id}", headers=hb)
        self.assertEqual(st, 404)
        st, _, _ = self.h.req("POST", f"/api/app/messages/{msg_id}/read", {}, headers=hb)
        self.assertEqual(st, 404)
        st, _, _ = self.h.req("DELETE", f"/api/app/messages/{msg_id}", headers=hb)
        self.assertEqual(st, 404)

        # B 的 read-all 不能影响 A 的未读
        self.h.req("POST", "/api/app/messages/read-all", {}, headers=hb)
        _, feed_a2, _ = self.h.req("GET", "/api/app/messages", headers={"X-Poster-Key": key_a})
        self.assertEqual(feed_a2["total"], 1)
        self.assertFalse(feed_a2["items"][0]["is_read"])

        # v1 删除也不能跨信箱
        st, _, _ = self.h.req(
            "DELETE", "/api/v1/messages/secret", headers={"Authorization": f"Bearer {key_b}"}
        )
        self.assertIn(st, (200, 404))
        _, feed_a3, _ = self.h.req("GET", "/api/app/messages", headers={"X-Poster-Key": key_a})
        self.assertEqual(feed_a3["total"], 1)

    def test_same_card_key_coexists_in_different_mailboxes(self) -> None:
        key_a, _ = self._register("iPhone A")
        key_b, _ = self._register("iPhone B")
        for key, title in ((key_a, "A 的实时卡"), (key_b, "B 的实时卡")):
            st, obj, _ = self.h.req(
                "POST", "/api/v1/push",
                {"card_key": "shared-card", "kind": "live_card", "mode": "upsert", "title": title},
                headers={"Authorization": f"Bearer {key}"},
            )
            self.assertEqual(st, 200, obj)
        cards_a = self._boot(self.h, {"X-Poster-Key": key_a})["cards"]
        cards_b = self._boot(self.h, {"X-Poster-Key": key_b})["cards"]
        self.assertEqual(cards_a["total"], 1)
        self.assertEqual(cards_b["total"], 1)
        self.assertEqual(cards_a["items"][0]["title"], "A 的实时卡")
        self.assertEqual(cards_b["items"][0]["title"], "B 的实时卡")

    def test_sse_hub_delivers_only_to_matching_mailbox(self) -> None:
        _, id_a = self._register("iPhone A")
        _, id_b = self._register("iPhone B")
        qa = self.h.svc.hub.subscribe(id_a)
        qb = self.h.svc.hub.subscribe(id_b)
        qadmin = self.h.svc.hub.subscribe(None)
        try:
            self.h.svc.hub.publish("message_new", {"id": 1}, owner_key_id=id_a)
            self.assertEqual(qa.get(timeout=1.0)[0], "message_new")
            self.assertTrue(qb.empty())
            self.assertEqual(qadmin.get(timeout=1.0)[0], "message_new")

            self.h.svc.hub.publish("channel_update", {"unread": 0}, owner_key_id=None)
            self.assertTrue(qa.empty())
            self.assertTrue(qb.empty())
            self.assertEqual(qadmin.get(timeout=1.0)[0], "channel_update")
        finally:
            for q in (qa, qb, qadmin):
                self.h.svc.hub.unsubscribe(q)

    def test_admin_session_sees_all_but_device_key_wins(self) -> None:
        self.h.close()
        self.h = _Harness(admin_password="secret-pass")
        default_id = self.h.svc.default_owner_key_id()
        self.h.svc.push(
            {"title": "默认信箱", "body": "历史"}, sync_delivery=True, owner_key_id=default_id
        )
        key_a, id_a = self._register("iPhone A")
        key_b, _ = self._register("iPhone B")
        self.h.req("GET", f"/p/{key_a}/{urllib.parse.quote('A')}/{urllib.parse.quote('正文')}")
        self.h.req("GET", f"/p/{key_b}/{urllib.parse.quote('B')}/{urllib.parse.quote('正文')}")

        st, _, hdrs = self.h.req(
            "POST", "/api/app/auth/login", {"password": "secret-pass"}
        )
        self.assertEqual(st, 200)
        cookie = (hdrs.get("Set-Cookie") or "").split(";", 1)[0]
        self.assertTrue(cookie.startswith("poster_session="))

        boot_admin = self._boot(self.h, {"Cookie": cookie})
        self.assertTrue(boot_admin["mailbox"]["is_admin"])
        self.assertEqual(boot_admin["messages"]["total"], 3)
        self.assertGreaterEqual(len(boot_admin["keys"]), 3)
        self.assertEqual(boot_admin["devices"], [])

        # 同时带管理 Cookie 与设备密钥时，设备密钥优先，绝不退回全量视图
        boot_a = self._boot(self.h, {"Cookie": cookie, "X-Poster-Key": key_a})
        self.assertFalse(boot_a["mailbox"]["is_admin"])
        self.assertEqual(boot_a["mailbox"]["owner_key_id"], id_a)
        self.assertEqual(boot_a["messages"]["total"], 1)

        # 受保护部署：既无管理身份也无设备密钥 -> 401
        st, _, _ = self.h.req("GET", "/api/app/bootstrap?include_feed=1")
        self.assertEqual(st, 401)


class TestLegacyMailboxMigration(unittest.TestCase):
    def test_existing_messages_migrate_to_first_push_key(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        try:
            path = f"{tmp.name}/legacy.db"
            # 模拟升级前的旧库：messages 无 owner_key_id，card_key 全局 UNIQUE。
            conn = sqlite3.connect(path)
            try:
                conn.executescript(
                    """
                    CREATE TABLE messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        kind TEXT NOT NULL DEFAULT 'message',
                        card_key TEXT UNIQUE,
                        channel_id TEXT NOT NULL DEFAULT 'default',
                        thread TEXT NOT NULL DEFAULT '',
                        title TEXT NOT NULL DEFAULT '',
                        subtitle TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL DEFAULT '',
                        body TEXT NOT NULL DEFAULT '',
                        blocks_json TEXT NOT NULL DEFAULT '[]',
                        actions_json TEXT NOT NULL DEFAULT '[]',
                        tags_json TEXT NOT NULL DEFAULT '[]',
                        icon TEXT NOT NULL DEFAULT '',
                        image TEXT NOT NULL DEFAULT '',
                        images_json TEXT NOT NULL DEFAULT '[]',
                        url TEXT NOT NULL DEFAULT '',
                        copy_text TEXT NOT NULL DEFAULT '',
                        auto_copy INTEGER NOT NULL DEFAULT 0,
                        tone TEXT NOT NULL DEFAULT 'accent',
                        level TEXT NOT NULL DEFAULT 'active',
                        privacy INTEGER NOT NULL DEFAULT 0,
                        pinned INTEGER NOT NULL DEFAULT 0,
                        starred INTEGER NOT NULL DEFAULT 0,
                        is_read INTEGER NOT NULL DEFAULT 0,
                        revision INTEGER NOT NULL DEFAULT 1,
                        expires_at REAL NOT NULL DEFAULT 0,
                        footer TEXT NOT NULL DEFAULT '',
                        raw_meta_json TEXT NOT NULL DEFAULT '{}',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    );
                    INSERT INTO messages (title, body, created_at, updated_at)
                        VALUES ('升级前的消息', '旧数据', 1000.0, 1000.0);
                    """
                )
                conn.commit()
            finally:
                conn.close()
            db = PosterDB(path)
            try:
                with db.tx(write=False) as conn:
                    cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
                    self.assertIn("owner_key_id", cols)
                    first_key = conn.execute(
                        "SELECT id FROM push_keys ORDER BY id ASC LIMIT 1"
                    ).fetchone()[0]
                    rows = conn.execute("SELECT owner_key_id, title FROM messages").fetchall()
                self.assertEqual(len(rows), 1)
                self.assertEqual(int(rows[0][0]), int(first_key))
                self.assertEqual(rows[0][1], "升级前的消息")
            finally:
                db.close()
        finally:
            tmp.cleanup()


class TestLegacyFullMigration(unittest.TestCase):
    def test_devices_la_and_card_history_migrate_idempotently(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        try:
            path = f"{tmp.name}/legacy.db"
            conn = sqlite3.connect(path)
            try:
                conn.executescript(
                    """
                    CREATE TABLE push_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL,
                        token TEXT UNIQUE NOT NULL,
                        channel_scope TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL,
                        last_used_at REAL NOT NULL DEFAULT 0
                    );
                    INSERT INTO push_keys(name, token, created_at) VALUES ('默认', 'pst_legacytoken123456', 1.0);
                    CREATE TABLE devices (
                        id TEXT PRIMARY KEY, name TEXT NOT NULL, platform TEXT NOT NULL DEFAULT '',
                        endpoint TEXT UNIQUE NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL,
                        channel_type TEXT NOT NULL DEFAULT 'webpush', apns_token TEXT NOT NULL DEFAULT '',
                        apns_env TEXT NOT NULL DEFAULT 'production', bundle_id TEXT NOT NULL DEFAULT '',
                        app_version TEXT NOT NULL DEFAULT '', subscribed_channels TEXT NOT NULL DEFAULT '',
                        muted INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
                        created_at REAL NOT NULL, last_seen_at REAL NOT NULL, last_error TEXT NOT NULL DEFAULT ''
                    );
                    INSERT INTO devices(id, name, endpoint, p256dh, auth, created_at, last_seen_at)
                        VALUES ('dev_legacy', '旧设备', 'https://push.example.com/old', 'p', 'a', 2.0, 2.0);
                    CREATE TABLE live_activity_tokens (
                        id TEXT PRIMARY KEY, apns_token TEXT NOT NULL, apns_env TEXT NOT NULL DEFAULT 'production',
                        bundle_id TEXT NOT NULL DEFAULT '', card_key TEXT NOT NULL DEFAULT '',
                        device_id TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
                        created_at REAL NOT NULL, last_seen_at REAL NOT NULL, last_error TEXT NOT NULL DEFAULT '',
                        UNIQUE(apns_token, card_key)
                    );
                    INSERT INTO live_activity_tokens(id, apns_token, card_key, created_at, last_seen_at)
                        VALUES ('lat_legacy', 'abcdef0123456789' * 4, 'card-key', 3.0, 3.0);
                    CREATE TABLE card_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, card_key TEXT NOT NULL,
                        metric_key TEXT NOT NULL, value_num REAL NOT NULL, recorded_at REAL NOT NULL
                    );
                    INSERT INTO card_history(card_key, metric_key, value_num, recorded_at)
                        VALUES ('card-key', 'm', 42.0, 4.0);
                    """
                )
                conn.commit()
            finally:
                conn.close()
            for _ in range(2):  # 迁移必须幂等
                db = PosterDB(path)
                try:
                    with db.tx(write=False) as c:
                        self.assertEqual(
                            c.execute("SELECT owner_key_id FROM devices WHERE id='dev_legacy'").fetchone()[0],
                            1,
                        )
                        self.assertEqual(
                            c.execute("SELECT owner_key_id FROM live_activity_tokens WHERE id='lat_legacy'").fetchone()[0],
                            1,
                        )
                        self.assertEqual(
                            c.execute("SELECT owner_key_id FROM card_history WHERE card_key='card-key'").fetchone()[0],
                            1,
                        )
                        la_sql = c.execute(
                            "SELECT sql FROM sqlite_master WHERE name='live_activity_tokens'"
                        ).fetchone()[0].upper().replace(" ", "")
                        self.assertIn("UNIQUE(OWNER_KEY_ID,APNS_TOKEN,CARD_KEY)", la_sql)
                finally:
                    db.close()
        finally:
            tmp.cleanup()


class TestServerHardening(unittest.TestCase):
    """P0/P1/P2 服务端安全加固的回归测试。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = f"{self.tmp.name}/poster.db"
        self.db = PosterDB(self.db_path)
        self.wp_calls: list[dict] = []
        self.apns_calls: list[dict] = []

        def fake_wp(**kwargs):
            self.wp_calls.append(kwargs)
            return {"ok": True, "status": 201, "gone": False, "error": ""}

        def fake_apns(**kwargs):
            self.apns_calls.append(kwargs)
            return {"ok": True, "status": 200, "gone": False, "error": ""}

        self.svc = PosterService(
            self.db, start_background=False, web_push_sender=fake_wp, apns_sender=fake_apns
        )
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.db.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            raw = None
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = {}
            return resp.status, parsed, dict(resp.getheaders())
        finally:
            conn.close()

    def _register_key(self, name: str) -> tuple[str, int]:
        st, obj, _ = self.req("POST", "/api/v1/register", {"name": name})
        self.assertEqual(st, 200, obj)
        return obj["key"], int(obj["key_id"])

    def test_cross_mailbox_device_delivery_is_isolated(self) -> None:
        _, id_a = self._register_key("A")
        _, id_b = self._register_key("B")
        ep_a = "https://web.push.apple.com/dev-A-isolated"
        ep_b = "https://web.push.apple.com/dev-B-isolated"
        self.svc.register_device(
            {"name": "A", "endpoint": ep_a, "p256dh": "pa", "auth": "aa"}, owner_key_id=id_a
        )
        self.svc.register_device(
            {"name": "B", "endpoint": ep_b, "p256dh": "pb", "auth": "ab"}, owner_key_id=id_b
        )
        self.wp_calls.clear()
        self.svc.push(
            {"title": "A 的机密", "body": "不应出现在 B 设备"},
            sync_delivery=True, owner_key_id=id_a,
        )
        self.assertEqual(len(self.wp_calls), 1)
        self.assertEqual(self.wp_calls[0]["endpoint"], ep_a)
        self.wp_calls.clear()
        self.svc.push({"title": "B 的机密"}, sync_delivery=True, owner_key_id=id_b)
        self.assertEqual(len(self.wp_calls), 1)
        self.assertEqual(self.wp_calls[0]["endpoint"], ep_b)

    def test_live_activity_tokens_are_isolated_by_owner(self) -> None:
        from dataclasses import replace
        _, id_a = self._register_key("A")
        _, id_b = self._register_key("B")
        tok_a, tok_b = "a" * 64, "b" * 64
        self.svc.register_live_activity(
            {"apns_token": tok_a, "card_key": "shared"}, owner_key_id=id_a
        )
        self.svc.register_live_activity(
            {"apns_token": tok_b, "card_key": "shared"}, owner_key_id=id_b
        )
        self.apns_calls.clear()
        orig_cfg = self.svc._apns_config
        self.svc._apns_config = replace(orig_cfg, live_activity_enabled=True)
        try:
            self.svc.push(
                {"card_key": "shared", "kind": "live_card", "title": "A 的实时卡"},
                sync_delivery=True, owner_key_id=id_a,
            )
        finally:
            self.svc._apns_config = orig_cfg
        self.assertEqual(len(self.apns_calls), 1)
        self.assertEqual(self.apns_calls[0]["device_token"], tok_a)
        # 注销也不能跨信箱
        self.assertFalse(self.svc.unregister_live_activity(tok_b, "shared", owner_key_id=id_a))
        self.assertTrue(self.svc.unregister_live_activity(tok_b, "shared", owner_key_id=id_b))

    def test_device_key_can_self_create_independent_key(self) -> None:
        """设备信箱持有者可自助创建全新密钥（新独立信箱），但不能借此读取他人信箱。

        iOS 添加服务器只能拿到设备推送密钥、没有管理员会话；若不允许自助创建，
        「新建密钥」入口对真机用户永远不可用（区块还会在 UI 层被 isAdmin 隐藏）。
        """
        key_a, id_a = self._register_key("A")
        st, obj, _ = self.req(
            "POST", "/api/app/keys", {"name": "自助接入"},
            headers={"X-Poster-Key": key_a},
        )
        self.assertEqual(st, 200, obj)
        self.assertNotIn("device_secret_hash", obj)
        self.assertTrue(str(obj["token"]).startswith("pst_"))
        new_id = int(obj["id"])
        self.assertNotEqual(new_id, id_a)
        # 新密钥是独立信箱：A 的可见列表里不会出现它，更读不到它的消息。
        st, listing, _ = self.req("GET", "/api/app/keys", headers={"X-Poster-Key": key_a})
        self.assertEqual(st, 200)
        visible_ids = {int(k["id"]) for k in listing["items"]}
        self.assertIn(id_a, visible_ids)
        self.assertNotIn(new_id, visible_ids)
        # 删除仍属跨信箱管理操作，设备视角不得删别人的 key。
        st, _, _ = self.req("DELETE", f"/api/app/keys/{id_a}", headers={"X-Poster-Key": key_a})
        self.assertEqual(st, 403)

    def test_public_mode_cannot_escalate_to_admin(self) -> None:
        key_a, id_a = self._register_key("A")
        default_id = self.svc.default_owner_key_id()
        for method, path, body in (
            ("POST", "/api/app/keys", {"name": "evil"}),
            ("PUT", "/api/app/settings", {"vapid_subject": "mailto:evil@example.com"}),
            ("POST", "/api/app/actions/webhook", {"url": "https://example.com/hook"}),
            ("POST", "/api/app/devices/nonexistent/test", {}),
        ):
            st, _, _ = self.req(method, path, body)
            self.assertEqual(st, 403, (method, path))
        # 非默认信箱即使带自己的设备密钥也不能删除默认 key
        st, _, _ = self.req("DELETE", f"/api/app/keys/{default_id}", headers={"X-Poster-Key": key_a})
        self.assertEqual(st, 403)
        # 公开模式默认只读：匿名请求（含默认信箱）不能写全局频道，也不能写设备
        st, _, _ = self.req("POST", "/api/app/channels", {"id": "ch-default", "name": "默认"})
        self.assertEqual(st, 403)
        dev = self.svc.register_device(
            {"name": "B-dev", "endpoint": "https://web.push.apple.com/dev-public", "p256dh": "p", "auth": "a"},
            owner_key_id=id_a,
        )
        st, _, _ = self.req("PUT", f"/api/app/devices/{dev['id']}", {"name": "匿名篡改"})
        self.assertEqual(st, 403)
        # 持有有效设备密钥的 App 可写自己信箱（不等于提权成管理员）
        st, _, _ = self.req(
            "PUT", f"/api/app/devices/{dev['id']}", {"name": "改名"},
            headers={"X-Poster-Key": key_a},
        )
        self.assertEqual(st, 200)
        # 但设备密钥不是管理身份，仍不能篡改全局频道
        st, _, _ = self.req(
            "POST", "/api/app/channels", {"id": "ch-by-key", "name": "x"},
            headers={"X-Poster-Key": key_a},
        )
        self.assertEqual(st, 403)

    def test_public_writes_switch_enables_default_mailbox_writes(self) -> None:
        # 重建服务并显式开启公开写开关（等价于 POSTER_ALLOW_PUBLIC_WRITES=1）
        self.server.shutdown()
        self.server.server_close()
        self.server = PosterHTTPServer(
            ("127.0.0.1", 0), self.svc, admin_password="", public_writes_enabled=True
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # 默认信箱匿名写：全局频道 / 信箱级写均放行
        st, _, _ = self.req("POST", "/api/app/channels", {"id": "ch-open", "name": "开放写"})
        self.assertEqual(st, 200)
        st, _, _ = self.req("POST", "/api/app/messages/read-all", {})
        self.assertEqual(st, 200)
        st, _, _ = self.req("POST", "/api/app/push-test", {"title": "t", "body": "b"})
        self.assertEqual(st, 200)
        # 开关只放开默认信箱的读写，不授予管理权限
        st, _, _ = self.req("POST", "/api/app/keys", {"name": "evil"})
        self.assertEqual(st, 403)

    def test_public_writes_env_flag_is_honored(self) -> None:
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, {"POSTER_ALLOW_PUBLIC_WRITES": "yes"}):
            h = _Harness(admin_password="")
        try:
            self.assertTrue(h.server.public_writes_enabled)
            st, _, _ = h.req("POST", "/api/app/channels", {"id": "ch-env", "name": "环境变量"})
            self.assertEqual(st, 200)
        finally:
            h.close()

    def test_log_messages_never_leak_push_key(self) -> None:
        key = "pst_SupersecretKey0123456789"
        self.assertNotIn(key, _sanitize_log_text(key))
        handler = object.__new__(PosterHandler)
        handler.command = "GET"
        handler.client_address = ("127.0.0.1", 12345)
        handler.path = f"/api/app/bootstrap?key={key}"
        handler._response_started = False
        handler._respond_json = lambda *a, **k: None  # type: ignore[method-assign]
        with self.assertLogs("poster.server", level="INFO") as logs:
            handler.log_message("GET /p/%s/title HTTP/1.1", key)
        with self.assertLogs("poster.server", level="ERROR") as err_logs:
            def boom() -> None:
                raise RuntimeError(key)
            handler._safe_dispatch(boom)
        combined = "\n".join(logs.output + err_logs.output)
        self.assertNotIn(key, combined)

    def test_sse_channel_update_per_owner_and_queue_priority(self) -> None:
        key_a, id_a = self._register_key("A")
        _, id_b = self._register_key("B")
        self.svc.push({"title": "A 未读"}, sync_delivery=True, owner_key_id=id_a)
        qa = self.svc.hub.subscribe(id_a)
        qb = self.svc.hub.subscribe(id_b)
        qadmin = self.svc.hub.subscribe(None)
        try:
            self.svc.upsert_channel({"id": "new-ch", "name": "新频道"})
            ev_a, data_a = qa.get(timeout=1.0)
            ev_b, data_b = qb.get(timeout=1.0)
            self.assertEqual((ev_a, ev_b), ("channel_update", "channel_update"))
            self.assertEqual(data_a["unread"], 1)
            self.assertEqual(data_b["unread"], 0)
            # 管理端收到独立的 admin_only 事件
            ev_admin, _ = qadmin.get(timeout=1.0)
            self.assertEqual(ev_admin, "channel_update")
            # 队列满时关键事件优先保留
            q = self.svc.hub.subscribe(id_a)
            for i in range(64):
                SSEHub._put(q, "message_update", {"i": i})
            self.assertTrue(SSEHub._put(q, "message_delete", {"id": 1}))
            events = []
            while True:
                try:
                    events.append(q.get_nowait()[0])
                except queue.Empty:
                    break
            self.assertIn("message_delete", events)
            self.svc.hub.unsubscribe(q)
        finally:
            for q in (qa, qb, qadmin):
                self.svc.hub.unsubscribe(q)

    def test_logout_revokes_bearer_session(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server = PosterHTTPServer(
            ("127.0.0.1", 0), self.svc, admin_password="secret-pass"
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        st, obj, _ = self.req("POST", "/api/app/auth/login", {"password": "secret-pass"})
        self.assertEqual(st, 200, obj)
        token = obj["token"]
        self.assertTrue(token and token.count(".") == 3)
        st, _, _ = self.req(
            "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(st, 200)
        st, _, _ = self.req(
            "POST", "/api/app/auth/logout", {}, headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(st, 200)
        st, _, _ = self.req(
            "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(st, 401)

    def test_delete_key_purges_owned_data_and_protects_default(self) -> None:
        key_a, id_a = self._register_key("A")
        self.svc.push({"title": "A 历史"}, sync_delivery=True, owner_key_id=id_a)
        self.svc.register_device(
            {"name": "A-dev", "endpoint": "https://web.push.apple.com/dev-del", "p256dh": "p", "auth": "a"},
            owner_key_id=id_a,
        )
        self.svc.register_live_activity(
            {"apns_token": "c" * 64, "card_key": "sync"}, owner_key_id=id_a
        )
        self.assertTrue(self.svc.delete_push_key(id_a))
        with self.db.tx(write=False) as conn:
            for table in ("messages", "devices", "live_activity_tokens", "card_history"):
                self.assertEqual(
                    conn.execute(f"SELECT COUNT(*) FROM {table} WHERE owner_key_id=?", (id_a,)).fetchone()[0],
                    0, table,
                )
        # 默认 key 不允许删除
        with self.assertRaises(ValueError):
            self.svc.delete_push_key(self.svc.default_owner_key_id())
        self.assertIsNone(self.svc.verify_push_key(key_a))
        remaining_ids = {int(k["id"]) for k in self.svc.list_push_keys()}
        self.assertIn(self.svc.default_owner_key_id(), remaining_ids)
        self.assertNotIn(id_a, remaining_ids)

    def test_card_history_is_isolated_by_owner(self) -> None:
        _, id_a = self._register_key("A")
        _, id_b = self._register_key("B")
        for owner, value in ((id_a, "10"), (id_b, "20")):
            self.svc.push(
                {
                    "card_key": "shared-metrics",
                    "kind": "live_card",
                    "title": f"卡片-{owner}",
                    "blocks": [{"type": "metrics", "items": [{"key": "k", "value": value}]}],
                },
                sync_delivery=True, owner_key_id=owner,
            )
        msgs_a = self.svc.list_messages(kind="live_card", owner_key_id=id_a)["items"]
        msgs_b = self.svc.list_messages(kind="live_card", owner_key_id=id_b)["items"]
        self.assertEqual(msgs_a[0]["history"]["k"], [10.0])
        self.assertEqual(msgs_b[0]["history"]["k"], [20.0])

    def test_device_endpoint_cannot_be_taken_over_across_mailboxes(self) -> None:
        _, id_a = self._register_key("A")
        _, id_b = self._register_key("B")
        ep = "https://web.push.apple.com/shared-endpoint"
        self.svc.register_device(
            {"name": "A", "endpoint": ep, "p256dh": "p", "auth": "a"}, owner_key_id=id_a
        )
        with self.assertRaises(ValueError):
            self.svc.register_device(
                {"name": "B", "endpoint": ep, "p256dh": "p2", "auth": "a2"}, owner_key_id=id_b
            )

    def test_admin_with_device_key_and_default_key_can_manage_channels(self) -> None:
        # 1. 带管理员密码的服务端：同时携带管理 Bearer 与设备 X-Poster-Key 时应允许增删频道
        h = _Harness(admin_password="secret-admin-pass")
        try:
            st, reg, _ = h.req(
                "POST", "/api/v1/register", {"name": "Admin iPhone"},
                headers={"Authorization": "Bearer secret-admin-pass"},
            )
            self.assertEqual(st, 200, reg)
            dev_key = reg["key"]
            admin_token = reg["token"]
            self.assertTrue(admin_token)

            dual_headers = {
                "Authorization": f"Bearer {admin_token}",
                "X-Poster-Key": dev_key,
            }
            st, ch, _ = h.req("POST", "/api/app/channels", {"id": "ops-tmp", "name": "临时运维"}, headers=dual_headers)
            self.assertEqual(st, 200, ch)
            st, resp, _ = h.req("DELETE", "/api/app/channels/ops-tmp", headers=dual_headers)
            self.assertEqual(st, 200, resp)
            self.assertTrue(resp.get("ok"))

            # 仅持非默认设备密钥（不带管理 Bearer）仍不可删频道
            st, _, _ = h.req("POST", "/api/app/channels", {"id": "ops-keep", "name": "保留"}, headers=dual_headers)
            self.assertEqual(st, 200)
            st, _, _ = h.req("DELETE", "/api/app/channels/ops-keep", headers={"X-Poster-Key": dev_key})
            self.assertEqual(st, 403)
        finally:
            h.close()

        # 2. 默认信箱持有自己的有效密钥可管理频道，普通子密钥不可
        default_id = self.svc.default_owner_key_id()
        default_key = next(k["token"] for k in self.svc.list_push_keys() if int(k["id"]) == default_id)
        key_a, _ = self._register_key("SubDevice")
        st, _, _ = self.req("POST", "/api/app/channels", {"id": "def-ch", "name": "默认建"}, headers={"X-Poster-Key": default_key})
        self.assertEqual(st, 200)
        st, _, _ = self.req("DELETE", "/api/app/channels/def-ch", headers={"X-Poster-Key": key_a})
        self.assertEqual(st, 403)
        st, resp, _ = self.req("DELETE", "/api/app/channels/def-ch", headers={"X-Poster-Key": default_key})
        self.assertEqual(st, 200, resp)
        self.assertTrue(resp.get("ok"))

        # 3. 已注册 iOS 设备（同时携带 X-Poster-Key + X-Poster-Device-Secret）可增删自有频道，但不可删其他信箱在用频道
        st, reg_dev, _ = self.req("POST", "/api/v1/register", {"name": "Owned iPhone"})
        self.assertEqual(st, 200, reg_dev)
        dev_headers = {
            "X-Poster-Key": reg_dev["key"],
            "X-Poster-Device-Secret": reg_dev["device_secret"],
        }
        st, _, _ = self.req("POST", "/api/app/channels", {"id": "my-own-ch", "name": "自有频道"}, headers=dev_headers)
        self.assertEqual(st, 200)
        st, resp, _ = self.req("DELETE", "/api/app/channels/my-own-ch", headers=dev_headers)
        self.assertEqual(st, 200, resp)
        self.assertTrue(resp.get("ok"))

        # 若其他信箱在该频道有消息，则禁止设备删除（仍返回 403）
        self.svc.push({"channel": "shared-ch", "title": "他人的消息"}, owner_key_id=default_id)
        st, _, _ = self.req("DELETE", "/api/app/channels/shared-ch", headers=dev_headers)
        self.assertEqual(st, 403)

        # 4. 升级前注册的老设备密钥（device_secret_hash 为空）允许删除自有频道（含子频道级联），但仍不可删除其他信箱在用频道/子树
        legacy_key, legacy_id = self._register_key("Legacy iPhone")
        with self.db.tx(write=True) as conn:
            conn.execute("UPDATE push_keys SET device_secret_hash='' WHERE id=?", (legacy_id,))
        self.svc.push({"channel": "legacy-own-ch/sub", "title": "老设备自有消息"}, owner_key_id=legacy_id)
        st, resp, _ = self.req("DELETE", "/api/app/channels/legacy-own-ch", headers={"X-Poster-Key": legacy_key})
        self.assertEqual(st, 200, resp)
        self.assertTrue(resp.get("ok"))
        self.assertEqual(self.svc.list_messages(channel="default", owner_key_id=legacy_id)["total"], 0)
        st, _, _ = self.req("DELETE", "/api/app/channels/shared-ch", headers={"X-Poster-Key": legacy_key})
        self.assertEqual(st, 403)
        # 若父频道的子频道被其他信箱占用，也必须拦截父频道删除
        self.svc.push({"channel": "shared-parent/sub-other", "title": "默认信箱子频道消息"}, owner_key_id=self.svc.default_owner_key_id())
        self.svc.push({"channel": "shared-parent", "title": "老设备父频道消息"}, owner_key_id=legacy_id)
        st, _, _ = self.req("DELETE", "/api/app/channels/shared-parent", headers={"X-Poster-Key": legacy_key})
        self.assertEqual(st, 403)

    def test_other_mailbox_exclusive_channels_hidden_from_list_channels(self) -> None:
        _, id_iphone = self._register_key("iPhone")
        _, id_ipad = self._register_key("iPad")

        # iPhone 信箱推送实时卡，自动建立「服务器监控」父子频道
        self.svc.push(
            {
                "channel": "srv-monitor/node1",
                "parent_channel_name": "服务器监控",
                "channel_name": "节点 1",
                "card_key": "node1-load",
                "kind": "live_card",
                "title": "CPU 负载",
            },
            sync_delivery=True,
            owner_key_id=id_iphone,
        )
        # iPad 自己推送一条普通消息到自有频道
        self.svc.push(
            {"channel": "ipad-notes", "channel_name": "个人笔记", "title": "备忘"},
            sync_delivery=True,
            owner_key_id=id_ipad,
        )

        iphone_ids = {c["id"] for c in self.svc.list_channels(owner_key_id=id_iphone)}
        ipad_ids = {c["id"] for c in self.svc.list_channels(owner_key_id=id_ipad)}
        admin_ids = {c["id"] for c in self.svc.list_channels(owner_key_id=None)}

        self.assertIn("srv-monitor", iphone_ids)
        self.assertIn("srv-monitor.node1", iphone_ids)
        self.assertNotIn("ipad-notes", iphone_ids)

        # iPad 视图绝不泄露 iPhone 专属的「服务器监控」父子频道
        self.assertNotIn("srv-monitor", ipad_ids)
        self.assertNotIn("srv-monitor.node1", ipad_ids)
        self.assertIn("ipad-notes", ipad_ids)

        # 管理员全量视图仍可看到全部频道
        self.assertIn("srv-monitor", admin_ids)
        self.assertIn("ipad-notes", admin_ids)


if __name__ == "__main__":
    unittest.main()

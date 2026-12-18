"""第三轮安全加固回归测试。

覆盖：
- 公开模式默认只读 / 写开关（见 test_mailbox_isolation.py 的补充用例）；
- 限流：register 每次计费、push_keys 上限、media/webhook 限流、读写限流器分离；
- 注册 device_secret 证明：新注册下发、无证明拒绑、有证明可绑、旧库升级、
  未知 key 401、密钥列表不泄露 hash；
- Webhook 动作：任意/私网 URL 拒绝、消息内 action URL 放行、限流、管理端放行；
- 会话：logout 校验、revoke-all 全局注销、2 段旧令牌默认拒绝 / 开关兼容；
- 低危：媒体缓存头、/health 最小字段、owner_key_id=0 启动回填。
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from poster.db import PosterDB
from poster.server import PosterHTTPServer, _sign_session
from poster.service import PosterService


def _fake_sender(**kwargs):
    return {"ok": True, "status": 201, "gone": False, "error": ""}


class _Harness:
    """独立 HTTP 服务 + 临时 SQLite 库。"""

    def __init__(self, admin_password: str = "", public_writes_enabled: bool | None = None):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(f"{self.tmp.name}/poster.db")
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
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        try:
            hdrs = dict(headers or {})
            raw = None
            if body is not None:
                raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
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

    @staticmethod
    def hdr(headers: dict, name: str) -> str | None:
        low = name.lower()
        for k, v in headers.items():
            if k.lower() == low:
                return v
        return None

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self.db.close()
        self.tmp.cleanup()


class TestRateLimits(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()

    def test_register_every_request_counts_toward_login_limiter(self) -> None:
        # 10 次成功注册都计费，第 11 次被限流（成功也计，不再只记失败）。
        statuses = []
        for i in range(11):
            st, _, _ = self.h.req("POST", "/api/v1/register", {"name": f"dev-{i}"})
            statuses.append(st)
        self.assertEqual(statuses[:10], [200] * 10)
        self.assertEqual(statuses[10], 429)

    def test_register_rejects_at_key_cap(self) -> None:
        now = time.time()
        with self.h.db.tx(write=True) as conn:
            conn.executemany(
                "INSERT INTO push_keys(name, token, channel_scope, created_at, device_secret_hash) "
                "VALUES (?,?,?,?,?)",
                [(f"cap-{i}", f"pst_cap_{i}_{now}", "", now, "") for i in range(5000)],
            )
        st, _, _ = self.h.req("POST", "/api/v1/register", {"name": "over-cap"})
        self.assertEqual(st, 429)

    def test_media_upload_is_rate_limited(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + b"0" * 32
        hdrs = {"Content-Type": "image/png"}
        statuses = []
        for _ in range(21):
            st, _, _ = self.h.req("POST", "/api/v1/media", png, headers=hdrs)
            statuses.append(st)
        self.assertEqual(statuses[:20], [200] * 20)
        self.assertEqual(statuses[20], 429)

    def test_read_key_failures_do_not_exhaust_push_limiter(self) -> None:
        # 大量无效读密钥触发 read_key_limiter（第 31 次起拦截 429），但不影响 push 端点的限流桶。
        statuses = []
        for _ in range(35):
            st, _, _ = self.h.req(
                "GET", "/api/app/messages", headers={"X-Poster-Key": "pst_invalid_xxx"}
            )
            statuses.append(st)
        self.assertEqual(statuses[:30], [200] * 30)  # 前 30 次免密模式回落到默认信箱
        self.assertEqual(statuses[30:], [429] * 5)  # 超过 30 次触发读密钥防爆破限流
        push_key = self.h.svc.list_push_keys()[0]["token"]
        st, _, _ = self.h.req(
            "POST", "/api/v1/push", {"title": "t", "body": "b"},
            headers={"Authorization": f"Bearer {push_key}"},
        )
        self.assertEqual(st, 200)


class TestDeviceSecret(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()

    def _new_key(self) -> tuple[str, int, str]:
        st, obj, _ = self.h.req("POST", "/api/v1/register", {"name": "iPhone"})
        self.assertEqual(st, 200, obj)
        return obj["key"], int(obj["key_id"]), obj["device_secret"]

    def test_new_registration_returns_secret_and_never_leaks_hash(self) -> None:
        key, key_id, secret = self._new_key()
        self.assertTrue(secret.startswith("pds_"))
        st, boot, _ = self.h.req("GET", "/api/app/bootstrap", headers={"X-Poster-Key": key})
        self.assertEqual(st, 200)
        for k in boot["keys"]:
            self.assertNotIn("device_secret_hash", k)
        st, obj, _ = self.h.req("GET", "/api/app/keys", headers={"X-Poster-Key": key})
        self.assertEqual(st, 200)
        for k in obj["items"]:
            self.assertNotIn("device_secret_hash", k)
        with self.h.db.tx(write=False) as conn:
            stored = conn.execute(
                "SELECT device_secret_hash FROM push_keys WHERE id=?", (key_id,)
            ).fetchone()[0]
        self.assertEqual(stored, hashlib.sha256(secret.encode("utf-8")).hexdigest())

    def test_unknown_key_returns_401(self) -> None:
        st, obj, _ = self.h.req(
            "POST", "/api/v1/register", {"key": "pst_does_not_exist", "name": "x"}
        )
        self.assertEqual(st, 401)
        self.assertEqual(obj.get("error"), "invalid_push_key")

    def test_binding_new_apns_without_proof_is_rejected(self) -> None:
        key, _, _ = self._new_key()
        st, obj, _ = self.h.req("POST", "/api/v1/register", {
            "key": key, "apns_token": "a" * 64, "apns_env": "sandbox", "name": "attacker",
        })
        self.assertEqual(st, 200, obj)
        self.assertIsNone(obj["device"])
        self.assertTrue(obj.get("device_binding_requires_proof"))

    def test_binding_new_apns_with_device_secret_succeeds(self) -> None:
        key, _, secret = self._new_key()
        st, obj, _ = self.h.req("POST", "/api/v1/register", {
            "key": key, "device_secret": secret,
            "apns_token": "b" * 64, "apns_env": "sandbox", "name": "iPhone",
        })
        self.assertEqual(st, 200, obj)
        self.assertEqual(obj["device"]["channel_type"], "apns")
        self.assertFalse(obj.get("device_binding_requires_proof"))
        # 错误证明不能绑定
        st2, obj2, _ = self.h.req("POST", "/api/v1/register", {
            "key": key, "device_secret": "pds_wrong_secret",
            "apns_token": "c" * 64, "name": "iPhone",
        })
        self.assertEqual(st2, 200, obj2)
        self.assertIsNone(obj2["device"])
        self.assertTrue(obj2.get("device_binding_requires_proof"))

    def test_legacy_upgrade_via_owned_device_id(self) -> None:
        key, key_id, secret = self._new_key()
        # 模拟旧库：device_secret_hash 为空
        with self.h.db.tx(write=True) as conn:
            conn.execute("UPDATE push_keys SET device_secret_hash='' WHERE id=?", (key_id,))
        # 该 key 名下已有一个带 device_id 的设备
        self.h.svc.register_device(
            {"name": "old", "endpoint": "https://web.push.apple.com/legacy-upgrade",
             "p256dh": "p", "auth": "a", "device_id": "install-legacy"},
            owner_key_id=key_id,
        )
        st, obj, _ = self.h.req("POST", "/api/v1/register", {
            "key": key, "device_id": "install-legacy",
            "apns_token": "d" * 64, "apns_env": "sandbox", "name": "iPhone",
        })
        self.assertEqual(st, 200, obj)
        self.assertEqual(obj["device"]["channel_type"], "apns")
        new_secret = obj.get("device_secret")
        self.assertTrue(str(new_secret or "").startswith("pds_"))
        self.assertNotEqual(new_secret, secret)
        with self.h.db.tx(write=False) as conn:
            stored = conn.execute(
                "SELECT device_secret_hash FROM push_keys WHERE id=?", (key_id,)
            ).fetchone()[0]
        self.assertEqual(stored, hashlib.sha256(new_secret.encode("utf-8")).hexdigest())

    def test_create_push_key_returns_secret_and_hides_hash(self) -> None:
        self.h.close()
        self.h = _Harness(admin_password="admin-secret")
        st, obj, _ = self.h.req("POST", "/api/app/auth/login", {"password": "admin-secret"})
        self.assertEqual(st, 200, obj)
        hdrs = {"Authorization": f"Bearer {obj['token']}"}
        st, obj, _ = self.h.req("POST", "/api/app/keys", {"name": "新密钥"}, headers=hdrs)
        self.assertEqual(st, 200, obj)
        self.assertNotIn("device_secret_hash", obj)
        self.assertTrue(obj["device_secret"].startswith("pds_"))
        st, obj2, _ = self.h.req("GET", "/api/app/keys", headers=hdrs)
        self.assertEqual(st, 200)
        for k in obj2["items"]:
            self.assertNotIn("device_secret_hash", k)


class TestWebhook(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()

    def _key(self) -> tuple[str, int]:
        st, obj, _ = self.h.req("POST", "/api/v1/register", {"name": "iPhone"})
        self.assertEqual(st, 200, obj)
        return obj["key"], int(obj["key_id"])

    def test_arbitrary_url_is_rejected(self) -> None:
        key, _ = self._key()
        st, _, _ = self.h.req(
            "POST", "/api/app/actions/webhook", {"url": "https://evil.example.com/hook"},
            headers={"X-Poster-Key": key},
        )
        self.assertEqual(st, 403)

    def test_private_url_is_rejected(self) -> None:
        key, _ = self._key()
        st, _, _ = self.h.req(
            "POST", "/api/app/actions/webhook", {"url": "http://127.0.0.1:9/hook"},
            headers={"X-Poster-Key": key},
        )
        self.assertEqual(st, 403)

    def test_declared_action_url_is_allowed(self) -> None:
        key, key_id = self._key()
        url = "https://example.com/hook"
        self.h.svc.push(
            {"title": "带动作", "body": "x",
             "actions": [{"type": "webhook", "label": "确认", "url": url}]},
            owner_key_id=key_id, sync_delivery=True,
        )
        with mock.patch.object(self.h.svc, "proxy_webhook_action", return_value={"ok": True}) as m:
            st, obj, _ = self.h.req(
                "POST", "/api/app/actions/webhook", {"url": url},
                headers={"X-Poster-Key": key},
            )
        self.assertEqual(st, 200, obj)
        self.assertTrue(m.called)

    def test_other_mailbox_action_does_not_authorize(self) -> None:
        key_a, _ = self._key()
        _, id_b = self._key()
        url = "https://example.com/hook-other"
        self.h.svc.push(
            {"title": "B", "body": "x",
             "actions": [{"type": "webhook", "label": "x", "url": url}]},
            owner_key_id=id_b, sync_delivery=True,
        )
        st, _, _ = self.h.req(
            "POST", "/api/app/actions/webhook", {"url": url},
            headers={"X-Poster-Key": key_a},
        )
        self.assertEqual(st, 403)

    def test_webhook_is_rate_limited(self) -> None:
        key, _ = self._key()
        statuses = []
        for _ in range(11):
            st, _, _ = self.h.req(
                "POST", "/api/app/actions/webhook", {"url": "https://example.com/any"},
                headers={"X-Poster-Key": key},
            )
            statuses.append(st)
        self.assertEqual(statuses[:10], [403] * 10)
        self.assertEqual(statuses[10], 429)

    def test_admin_can_call_arbitrary_public_url(self) -> None:
        self.h.close()
        self.h = _Harness(admin_password="admin-secret")
        st, obj, _ = self.h.req("POST", "/api/app/auth/login", {"password": "admin-secret"})
        self.assertEqual(st, 200, obj)
        hdrs = {"Authorization": f"Bearer {obj['token']}"}
        with mock.patch.object(self.h.svc, "proxy_webhook_action", return_value={"ok": True}) as m:
            st, obj2, _ = self.h.req(
                "POST", "/api/app/actions/webhook",
                {"url": "https://example.com/admin-hook"}, headers=hdrs,
            )
        self.assertEqual(st, 200, obj2)
        self.assertTrue(m.called)


class TestSession(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness(admin_password="admin-secret")

    def tearDown(self) -> None:
        self.h.close()

    def _login(self) -> str:
        st, obj, _ = self.h.req("POST", "/api/app/auth/login", {"password": "admin-secret"})
        self.assertEqual(st, 200, obj)
        return obj["token"]

    def test_revoke_all_invalidates_all_previously_issued_tokens(self) -> None:
        t1 = self._login()
        t2 = self._login()
        for t in (t1, t2):
            st, _, _ = self.h.req(
                "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {t}"}
            )
            self.assertEqual(st, 200)
        st, _, _ = self.h.req(
            "POST", "/api/app/auth/revoke-all", {},
            headers={"Authorization": f"Bearer {t1}"},
        )
        self.assertEqual(st, 200)
        for t in (t1, t2):
            st, _, _ = self.h.req(
                "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {t}"}
            )
            self.assertEqual(st, 401)
        # 全局注销后重新登录可拿到有效的新 epoch 令牌
        t3 = self._login()
        st, _, _ = self.h.req(
            "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {t3}"}
        )
        self.assertEqual(st, 200)

    def test_forged_signature_logout_does_not_revoke_jti(self) -> None:
        token = self._login()
        parts = token.split(".")
        self.assertEqual(len(parts), 4)
        forged = ".".join(parts[:3] + ["0" * 32])
        st, _, _ = self.h.req(
            "POST", "/api/app/auth/logout", {},
            headers={"Authorization": f"Bearer {forged}"},
        )
        self.assertEqual(st, 200)
        # 伪造令牌没有触发 jti 撤销，原令牌仍有效
        st, _, _ = self.h.req(
            "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(st, 200)
        # 真实 logout 才撤销
        st, _, _ = self.h.req(
            "POST", "/api/app/auth/logout", {},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(st, 200)
        st, _, _ = self.h.req(
            "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(st, 401)

    def test_legacy_two_segment_token_rejected_by_default(self) -> None:
        exp = int(time.time()) + 3600
        legacy = _sign_session(exp, self.h.server.session_secret)
        self.assertEqual(len(legacy.split(".")), 2)
        st, _, _ = self.h.req(
            "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {legacy}"}
        )
        self.assertEqual(st, 401)

    def test_legacy_two_segment_token_accepted_when_enabled(self) -> None:
        exp = int(time.time()) + 3600
        legacy = _sign_session(exp, self.h.server.session_secret)
        with mock.patch.dict(os.environ, {"POSTER_ALLOW_LEGACY_SESSION_TOKENS": "1"}):
            st, _, _ = self.h.req(
                "GET", "/api/app/bootstrap", headers={"Authorization": f"Bearer {legacy}"}
            )
        self.assertEqual(st, 200)


class TestLowRisk(unittest.TestCase):
    def setUp(self) -> None:
        self.h = _Harness()

    def tearDown(self) -> None:
        self.h.close()

    def test_media_cache_control_is_private_no_store(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + b"0" * 32
        st, obj, _ = self.h.req(
            "POST", "/api/v1/media", png, headers={"Content-Type": "image/png"}
        )
        self.assertEqual(st, 200, obj)
        url = obj["url"]
        st, _, hdrs = self.h.req("GET", url)
        self.assertEqual(st, 200)
        self.assertEqual(self.h.hdr(hdrs, "Cache-Control"), "private, no-store")
        etag = self.h.hdr(hdrs, "ETag")
        st, _, hdrs304 = self.h.req("GET", url, headers={"If-None-Match": etag})
        self.assertEqual(st, 304)
        self.assertEqual(self.h.hdr(hdrs304, "Cache-Control"), "private, no-store")

    def test_health_has_only_minimal_fields(self) -> None:
        st, obj, _ = self.h.req("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(set(obj.keys()), {"status", "version", "schema_version"})
        self.assertEqual(obj["status"], "ok")

    def test_owner_zero_rows_backfilled_on_restart(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        try:
            path = f"{tmp.name}/backfill.db"
            db = PosterDB(path)
            with db.tx(write=True) as conn:
                conn.execute(
                    "INSERT INTO devices(id, owner_key_id, name, endpoint, p256dh, auth, "
                    "created_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?)",
                    ("dev_zero", 0, "orphan", "https://web.push.apple.com/zero",
                     "p", "a", time.time(), time.time()),
                )
            db.close()
            db2 = PosterDB(path)  # 重新打开触发启动回填
            try:
                with db2.tx(write=False) as conn:
                    owner = int(conn.execute(
                        "SELECT owner_key_id FROM devices WHERE id='dev_zero'"
                    ).fetchone()[0])
                self.assertGreater(owner, 0)
            finally:
                db2.close()
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()

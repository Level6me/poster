"""安全审计全量修复回归测试（覆盖全部 6 项服务端高/中/低危漏洞）。"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from poster.db import PosterDB
from poster.schema import sanitize_html
from poster.server import PosterHTTPServer, _RateLimiter
from poster.service import PosterService


class TestSecurityAuditFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "audit.db"
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="admin-secret-pass")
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

    def _req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                return exc.code, json.loads(raw)
            except Exception:
                return exc.code, {"raw": raw}

    def test_app_devices_and_live_activity_require_device_secret(self) -> None:
        # 1. 正常注册拿 key + device_secret
        st, reg = self._req("POST", "/api/v1/register", {"name": "Alice iPhone", "device_id": "alice-1"})
        self.assertEqual(st, 200)
        key = reg["key"]
        secret = reg["device_secret"]
        self.assertTrue(secret.startswith("pds_"))

        # 2. 仅凭泄露的 push_key 调用 /api/app/devices 绑定攻击者 APNs -> 必须 403
        st_dev_no, obj_no = self._req(
            "POST",
            "/api/app/devices",
            {"channel_type": "apns", "apns_token": "ab" * 32, "name": "Attacker"},
            headers={"X-Poster-Key": key},
        )
        self.assertEqual(st_dev_no, 403)
        self.assertEqual(obj_no.get("error"), "device_binding_requires_proof")

        # 3. 提供错误的 device_secret -> 必须 403
        st_dev_bad, _ = self._req(
            "POST",
            "/api/app/devices",
            {"channel_type": "apns", "apns_token": "ab" * 32, "device_secret": "pds_wrong"},
            headers={"X-Poster-Key": key},
        )
        self.assertEqual(st_dev_bad, 403)

        # 4. 提供正确 device_secret（body 或 header）-> 允许绑定
        st_dev_ok, _ = self._req(
            "POST",
            "/api/app/devices",
            {"channel_type": "apns", "apns_token": "cd" * 32, "name": "Alice"},
            headers={"X-Poster-Key": key, "X-Poster-Device-Secret": secret},
        )
        self.assertEqual(st_dev_ok, 200)

        # 5. Live Activity 绑定同样必须提供 device_secret
        st_la_no, _ = self._req(
            "POST",
            "/api/app/devices/live-activity",
            {"apns_token": "ef" * 32, "card_key": "k1", "apns_env": "sandbox", "bundle_id": "com.test.app"},
            headers={"X-Poster-Key": key},
        )
        self.assertEqual(st_la_no, 403)

        st_la_ok, _ = self._req(
            "POST",
            "/api/app/devices/live-activity",
            {
                "apns_token": "ef" * 32,
                "card_key": "k1",
                "apns_env": "sandbox",
                "bundle_id": "com.test.app",
                "device_secret": secret,
            },
            headers={"X-Poster-Key": key},
        )
        self.assertEqual(st_la_ok, 200)

    def test_non_default_push_key_cannot_overwrite_global_channel_icon_or_unlock(self) -> None:
        # 管理员创建并锁定全局频道 ops
        self.svc.upsert_channel({"id": "ops", "name": "运维", "icon": "🛡️", "icon_locked": True})

        # 陌生人注册独立密钥，尝试通过 push + channel_icon_force=True 篡改全局 ops 图标并解锁
        st, reg = self._req("POST", "/api/v1/register", {"name": "Outsider"})
        self.assertEqual(st, 200)
        outsider_key = reg["key"]

        st_push, _ = self._req(
            "POST",
            "/api/v1/push",
            {
                "channel": "ops",
                "channel_icon": "https://evil.example/hack.png",
                "channel_icon_force": True,
                "title": "试探",
            },
            headers={"X-Poster-Key": outsider_key},
        )
        self.assertEqual(st_push, 200)

        with self.svc.db.tx(write=False) as conn:
            row = conn.execute("SELECT icon, icon_locked FROM channels WHERE id='ops'").fetchone()
        self.assertEqual(row["icon"], "🛡️")
        self.assertEqual(int(row["icon_locked"]), 1)

    def test_app_keys_enforces_rate_limit_and_cap(self) -> None:
        st, reg = self._req("POST", "/api/v1/register", {"name": "Dev1"})
        self.assertEqual(st, 200)
        key = reg["key"]

        # login_limiter 允许 10 次/分钟（上面 register 已占 1 次），第 10 次 POST /api/app/keys 起必须被 429 拦截
        statuses = []
        for i in range(12):
            code, _ = self._req("POST", "/api/app/keys", {"name": f"spam-{i}"}, headers={"X-Poster-Key": key})
            statuses.append(code)
        self.assertIn(429, statuses)

    def test_require_password_for_register_blocks_anonymous(self) -> None:
        self.server.require_password_for_register = True
        st_no, obj_no = self._req("POST", "/api/v1/register", {"name": "Anon"})
        self.assertEqual(st_no, 403)
        self.assertEqual(obj_no.get("error"), "registration_restricted")

        st_ok, obj_ok = self._req(
            "POST", "/api/v1/register", {"name": "Authed", "password": "admin-secret-pass"}
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(obj_ok["key"].startswith("pst_"))

    def test_valid_push_rate_limit_and_inline_html_blocks_private_img(self) -> None:
        # 1. inline HTML 禁止私网图片，放行 /media 与公网图片
        sanitized = sanitize_html(
            '<img src="http://127.0.0.1:8080/a.png"><img src="http://192.168.1.1/b.png">'
            '<img src="/media/0123456789abcdef0123456789abcdef.png"><img src="https://cdn.example.com/ok.png">',
            mode="inline",
        )
        self.assertNotIn("127.0.0.1", sanitized)
        self.assertNotIn("192.168.1.1", sanitized)
        self.assertIn("/media/0123456789abcdef0123456789abcdef.png", sanitized)
        self.assertIn("https://cdn.example.com/ok.png", sanitized)

        # 2. 有效密钥高频推送触发 valid_push_limiter 429
        self.server.valid_push_limiter = _RateLimiter(max_attempts=3, window_seconds=60.0)
        key = self.svc.create_push_key("rate-test")["token"]
        codes = []
        for i in range(5):
            c, _ = self._req("POST", "/api/v1/push", {"title": f"m{i}"}, headers={"X-Poster-Key": key})
            codes.append(c)
        self.assertEqual(codes[:3], [200, 200, 200])
        self.assertIn(429, codes[3:])

    def test_rate_limiter_evicts_oldest_without_clearing_active_bans(self) -> None:
        limiter = _RateLimiter(max_attempts=2, window_seconds=60.0, max_keys=10)
        # 较老的 5 个噪声 IP
        for i in range(5):
            limiter.record(f"old-{i}")
        # 正在爆破的攻击者 IP（较新）
        limiter.record("attacker")
        limiter.record("attacker")
        self.assertTrue(limiter.is_limited("attacker"))
        # 再灌入更多噪声 IP 触发容量上限淘汰
        for i in range(10):
            limiter.record(f"flood-{i}")
        # 攻击者封禁状态绝不能被全表 clear() 清零
        self.assertTrue(limiter.is_limited("attacker"))


if __name__ == "__main__":
    unittest.main()

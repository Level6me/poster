"""Regression tests for v1.5.4 privacy, zero-knowledge whitelist, hydrate token, DB/pool caps & encrypted backups."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import unittest

from poster.apns import APNsConfig, redact_apns_payload_for_relay
from poster.db import PosterDB
from poster.schema import build_live_activity_payload
from poster.server import PosterHTTPServer
from poster.service import PosterService, _BoundedThreadPool

ROOT_DIR = Path(__file__).resolve().parents[1]


class TestZeroKnowledgeStrictWhitelist(unittest.TestCase):
    def test_alert_redaction_strips_metadata_and_unknown_fields(self) -> None:
        raw = {
            "aps": {
                "alert": {"title": "敏感告警", "subtitle": "数据库", "body": "密码 987654"},
                "badge": 3,
                "sound": "default",
                "thread-id": "secret-finance-channel",
                "interruption-level": "time-sensitive",
                "relevance-score": 0.9,
                "custom-aps-leak": "should-drop",
            },
            "poster": {
                "v": 1,
                "id": 101,
                "kind": "message",
                "channel": "secret-finance",
                "card_key": "bank-account-1",
                "tag": "otp-login",
                "level": "active",
                "privacy": False,
                "copy": "987654",
                "url": "https://internal.corp/secret",
                "hydrate_token": "pht_demo",
                "future_field": "must-not-pass",
            },
            "extra_top_level": "must-drop",
        }
        redacted = redact_apns_payload_for_relay(raw, push_type="alert")
        self.assertEqual(set(redacted.keys()), {"aps", "poster"})
        self.assertEqual(redacted["aps"]["alert"], {"title": "Poster", "body": "收到一条新消息"})
        self.assertEqual(redacted["aps"]["mutable-content"], 1)
        self.assertEqual(redacted["aps"]["badge"], 3)
        self.assertNotIn("thread-id", redacted["aps"])
        self.assertNotIn("custom-aps-leak", redacted["aps"])
        self.assertNotIn("channel", redacted["poster"])
        self.assertNotIn("card_key", redacted["poster"])
        self.assertNotIn("tag", redacted["poster"])
        self.assertNotIn("copy", redacted["poster"])
        self.assertNotIn("future_field", redacted["poster"])
        self.assertEqual(redacted["poster"]["id"], 101)
        self.assertEqual(redacted["poster"]["hydrate_token"], "pht_demo")

    def test_background_and_unknown_push_types_strictly_whitelisted(self) -> None:
        bg_raw = {
            "aps": {"content-available": 1, "badge": 2, "alert": {"body": "leak"}, "thread-id": "ops"},
            "poster": {
                "v": 1,
                "id": 55,
                "kind": "message",
                "sync_badge": True,
                "channel": "secret-ch",
                "body": "plaintext-leak",
                "hydrate_token": "should-not-leak-in-bg",
            },
            "secret_root": "drop-me",
        }
        bg = redact_apns_payload_for_relay(bg_raw, push_type="background")
        self.assertEqual(bg["aps"], {"content-available": 1, "badge": 2})
        self.assertEqual(bg["poster"], {"v": 1, "id": 55, "kind": "message", "sync_badge": True})
        self.assertNotIn("secret_root", bg)
        self.assertNotIn("plaintext-leak", json.dumps(bg))

        # Unknown push types default-deny everything
        unk = redact_apns_payload_for_relay({"aps": {"alert": {"body": "leak"}}, "foo": "bar"}, push_type="voip")
        self.assertEqual(unk, {"aps": {}})

    def test_liveactivity_strict_whitelist_drops_unknown_fields_and_card_key(self) -> None:
        payload = build_live_activity_payload(
            {
                "kind": "live_card",
                "card_key": "prod-db-secret-host",
                "title": "内部主库",
                "channel": "prod-sec",
                "summary": "正在导出用户表",
                "blocks": [{"type": "progress", "percent": 42, "status": "步骤 2/5"}],
            },
            event="start",
            now=1_750_000_000.0,
        )
        # Inject unknown future/custom fields to prove strict whitelist drops them
        payload["aps"]["content-state"]["secret_extra"] = "leaked-value"
        payload["aps"]["content-state"]["timer"] = {"mode": "countdown", "target": 12345, "label": "secret-label"}
        payload["aps"]["unknown_aps_key"] = "drop-me"

        redacted = redact_apns_payload_for_relay(payload, push_type="liveactivity")
        cs = redacted["aps"]["content-state"]
        self.assertEqual(cs["percent"], 42.0)
        self.assertEqual(cs["status"], "")
        self.assertEqual(cs["summary"], "")
        self.assertNotIn("secret_extra", cs)
        self.assertNotIn("unknown_aps_key", redacted["aps"])
        self.assertEqual(cs["timer"], {"mode": "countdown", "target": 12345})
        self.assertEqual(redacted["aps"]["attributes"], {"cardKey": "", "title": "Poster", "channel": ""})
        dumped = json.dumps(redacted, ensure_ascii=False)
        self.assertNotIn("prod-db-secret-host", dumped)
        self.assertNotIn("leaked-value", dumped)
        self.assertNotIn("secret-label", dumped)


class TestHydrateTokenHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = PosterDB(Path(self._tmp.name) / "poster.db")
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="strong-admin-password")
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _req(self, method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="ignore")
        conn.close()
        return resp.status, json.loads(raw)

    def test_hydrate_token_uses_derived_key_and_is_single_use_over_http(self) -> None:
        # Forging with raw session_secret must fail
        exp = int(time.time()) + 60
        body = f"{exp:x}.1.1.abcd1234"
        forged_sig = hmac.new(
            self.svc.auth.session_secret,
            f"poster-hydrate-v2:{body}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()[:24]
        self.assertIsNone(self.svc.verify_hydrate_token(f"pht_{body}.{forged_sig}", 1))

        # TTL clamped to max 300s
        tok = self.svc.issue_hydrate_token(99, 3, ttl_seconds=9999)
        exp_hex = tok[4:].split(".")[0]
        self.assertLessEqual(int(exp_hex, 16) - int(time.time()), 301)

        # End-to-end single-use over HTTP
        admin = self.svc.auth.create_user("alice", role="admin")
        user_keys = [k for k in self.svc.list_push_keys() if int(k.get("user_id") or 0) == int(admin["id"])]
        key_id = int(user_keys[0]["id"])
        msg_res = self.svc.push({"title": "回源单次测试", "body": "正文内容"}, owner_key_id=key_id)
        mid = int((msg_res.get("message") or msg_res)["id"])
        htok = self.svc.issue_hydrate_token(mid, key_id)

        st1, obj1 = self._req("GET", f"/api/app/messages/{mid}", headers={"X-Poster-Hydrate-Token": htok})
        self.assertEqual(st1, 200)
        self.assertEqual(obj1["title"], "回源单次测试")

        # Replaying the exact same hydrate_token must be rejected
        st2, obj2 = self._req("GET", f"/api/app/messages/{mid}", headers={"X-Poster-Hydrate-Token": htok})
        self.assertEqual(st2, 401)
        self.assertEqual(obj2["error"], "invalid_hydrate_token")

    def test_hydrate_token_omitted_in_plaintext_relay_mode_and_present_in_zk_mode(self) -> None:
        captured_plain: list[dict] = []
        captured_zk: list[dict] = []

        def _cap_plain(*args, **kwargs):
            payload = kwargs.get("payload") if "payload" in kwargs else (args[1] if len(args) > 1 else {})
            captured_plain.append(payload)
            return {"ok": True, "status": 200, "gone": False, "reason": ""}

        def _cap_zk(*args, **kwargs):
            payload = kwargs.get("payload") if "payload" in kwargs else (args[1] if len(args) > 1 else {})
            captured_zk.append(payload)
            return {"ok": True, "status": 200, "gone": False, "reason": ""}

        with tempfile.TemporaryDirectory() as td:
            db1 = PosterDB(Path(td) / "p1.db")
            svc_plain = PosterService(
                db1,
                start_background=False,
                apns_sender=_cap_plain,
                apns_config=APNsConfig(relay_url="https://relay.example/v1/apns", relay_zero_knowledge=False),
            )
            try:
                key_id = int(svc_plain.list_push_keys()[0]["id"])
                svc_plain.register_device(
                    {"channel_type": "apns", "apns_token": "a" * 64, "name": "iPhone"},
                    owner_key_id=key_id,
                )
                svc_plain.push({"title": "普通中继", "body": "正文"}, owner_key_id=key_id)
                svc_plain._pool.shutdown(wait=True)
                self.assertEqual(len(captured_plain), 1)
                self.assertNotIn("hydrate_token", captured_plain[0].get("poster", {}))
            finally:
                svc_plain.shutdown()

            db2 = PosterDB(Path(td) / "p2.db")
            svc_zk = PosterService(
                db2,
                start_background=False,
                apns_sender=_cap_zk,
                apns_config=APNsConfig(relay_url="https://relay.example/v1/apns", relay_zero_knowledge=True),
            )
            try:
                key_id = int(svc_zk.list_push_keys()[0]["id"])
                svc_zk.register_device(
                    {"channel_type": "apns", "apns_token": "b" * 64, "name": "iPhone"},
                    owner_key_id=key_id,
                )
                svc_zk.push({"title": "零知识中继", "body": "正文"}, owner_key_id=key_id)
                svc_zk._pool.shutdown(wait=True)
                self.assertEqual(len(captured_zk), 1)
                self.assertTrue(str(captured_zk[0]["poster"].get("hydrate_token", "")).startswith("pht_"))
            finally:
                svc_zk.shutdown()


class TestConcurrencyCapsAndBackupSecurity(unittest.TestCase):
    def test_db_max_connections_hard_cap_and_nested_tx(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = PosterDB(Path(td) / "cap.db", pool_size=2, max_connections=2, acquire_timeout=0.15)
            try:
                # Nested transactions reuse the same connection without deadlocking
                with db.tx(write=True) as outer:
                    with db.tx(write=True) as inner:
                        self.assertIs(outer, inner)

                # Hold both slots concurrently -> 3rd acquire times out cleanly
                c1 = db._acquire_conn()
                c2 = db._acquire_conn()
                try:
                    with self.assertRaises(TimeoutError):
                        db._acquire_conn()
                finally:
                    db._release_conn(c1)
                    db._release_conn(c2)

                # After release, pool works again
                with db.tx(write=False) as conn:
                    self.assertEqual(conn.execute("SELECT 1").fetchone()[0], 1)
            finally:
                db.close()

    def test_bounded_thread_pool_rejects_when_saturated(self) -> None:
        gate = threading.Event()
        pool = _BoundedThreadPool(max_workers=1, max_pending=2, thread_name_prefix="test-cap")
        try:
            f1 = pool.submit(gate.wait, 5.0)
            f2 = pool.submit(lambda: "second")
            # 3rd task exceeds max_pending=2 and must fail fast
            f3 = pool.submit(lambda: "overflow")
            with self.assertRaises(RuntimeError):
                f3.result(timeout=1.0)
            self.assertEqual(pool.stats()["dropped"], 1)
            gate.set()
            f1.result(timeout=2.0)
            self.assertEqual(f2.result(timeout=2.0), "second")
        finally:
            gate.set()
            pool.shutdown(wait=True)

    def test_worker_js_hardening_and_readme_accuracy(self) -> None:
        worker_src = (ROOT_DIR / "apns-relay" / "worker.js").read_text(encoding="utf-8")
        self.assertIn("REQUIRE_RELAY_AUTH", worker_src)
        self.assertIn("RelayAuthNotConfigured", worker_src)
        self.assertIn("ALERT_ZK_POSTER_KEYS", worker_src)
        self.assertIn("BACKGROUND_ZK_POSTER_KEYS", worker_src)
        self.assertIn("`${baseIpSalt}:${todayKey}`", worker_src)
        self.assertIn("7 * 86400 * 1000", worker_src)

        readme = (ROOT_DIR / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("默认内置官方零知识 APNs 中继", readme)
        self.assertIn("POSTER_APNS_RELAY_ZERO_KNOWLEDGE", readme)

    def test_deploy_sh_backup_permissions_and_optional_encryption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            data_dir.mkdir(parents=True, exist_ok=True)
            db_file = data_dir / "poster.db"
            conn = sqlite3.connect(str(db_file))
            conn.execute("CREATE TABLE t (x TEXT)")
            conn.execute("INSERT INTO t VALUES ('hello-backup')")
            conn.commit()
            conn.close()

            script = f"""
set -euo pipefail
ok() {{ :; }}
info() {{ :; }}
eval "$(awk '/^backup_data\\(\\) \\{{/,/^\\}}/' "{ROOT_DIR / 'deploy.sh'}")"
backup_data "{td_path}"
"""
            # 1. Plain backup enforces 700 dir / 600 file permissions
            res1 = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(res1.returncode, 0, res1.stderr)
            bdir = data_dir / "backups"
            self.assertEqual(stat.S_IMODE(bdir.stat().st_mode), 0o700)
            plain_dbs = list(bdir.glob("poster-*.db"))
            self.assertEqual(len(plain_dbs), 1)
            self.assertEqual(stat.S_IMODE(plain_dbs[0].stat().st_mode), 0o600)

            # 2. Encrypted backup via POSTER_BACKUP_PASSPHRASE removes plaintext and decrypts cleanly
            env = dict(os.environ)
            env["POSTER_BACKUP_PASSPHRASE"] = "test-strong-passphrase-123"
            res2 = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            enc_dbs = list(bdir.glob("poster-*.db.enc"))
            self.assertEqual(len(enc_dbs), 1)
            self.assertEqual(stat.S_IMODE(enc_dbs[0].stat().st_mode), 0o600)

            dec_out = td_path / "restored.db"
            dec = subprocess.run(
                [
                    "openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "100000",
                    "-in", str(enc_dbs[0]), "-out", str(dec_out), "-pass", "env:POSTER_BACKUP_PASSPHRASE",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(dec.returncode, 0, dec.stderr)
            rconn = sqlite3.connect(str(dec_out))
            self.assertEqual(rconn.execute("SELECT x FROM t").fetchone()[0], "hello-backup")
            rconn.close()


if __name__ == "__main__":
    unittest.main()

"""Tests for Poster Web Admin Console (/admin & /api/admin/*)."""
from __future__ import annotations

import http.client
import json
import os
import secrets
import tempfile
import threading
import unittest

from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService
from tests.test_passkey_and_sync import _build_registration_credential, _make_es256_keypair


class TestAdminConsole(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "poster.db")
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(self.db, start_background=False)
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.server.passkey_rp_id = "poster.example.com"
        self.server.auth_mode = "passkey_only"
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body=None, headers=None) -> tuple[int, dict, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": "poster.example.com"}
        if headers:
            hdrs.update(headers)
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8")) if data else {}
        except Exception:
            parsed = {"_raw": data.decode("utf-8", errors="replace")}
        return resp.status, parsed, resp_hdrs

    def _register_user(self, username: str, role: str) -> dict:
        purpose = "bootstrap_admin" if (role == "admin" and self.svc.auth.user_count() == 0) else "invite_member"
        inv = self.svc.auth.create_invite(purpose=purpose, role=role, ttl_seconds=600)
        st, opt, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"invite_code": inv["code"], "username": username, "display_name": username.title()},
        )
        self.assertEqual(st, 200, opt)
        _, cose_key = _make_es256_keypair()
        cred = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose_key,
        )
        st, bundle, hdrs = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt["challenge_id"], "name": f"{username} Key", "credential": cred},
        )
        self.assertEqual(st, 200, bundle)
        self.assertIn("poster_session=", hdrs.get("set-cookie", ""))
        return bundle

    def test_admin_console_rbac_user_device_session_invite_key_lifecycle(self) -> None:
        # 1. /admin page serves AUI 2.0 HTML console & bundled assets
        st, page, _ = self._req("GET", "/admin")
        self.assertEqual(st, 200)
        raw_admin = page["_raw"]
        self.assertIn("管理后台", raw_admin)
        self.assertIn("/admin/assets/aui.bundle.css", raw_admin)
        self.assertIn("/admin/assets/aui.bundle.js", raw_admin)
        self.assertIn("navigator.credentials", raw_admin)
        self.assertIn("user-scalable=no", raw_admin)
        self.assertIn("touch-action: manipulation", raw_admin)
        self.assertIn("gesturestart", raw_admin)
        self.assertIn("formatLocalDateTime", raw_admin)
        self.assertNotIn("formatTimeStack(ts * 1000)", raw_admin)
        self.assertNotIn("--accent-soft", raw_admin)
        self.assertNotIn("--surface-alt", raw_admin)
        self.assertNotIn("--shadow-modal", raw_admin)
        self.assertNotIn('<td class="cell-truncate"', raw_admin)
        self.assertIn("ev.stopPropagation()", raw_admin)
        self.assertIn("title: '切换开放自主注册'", raw_admin)
        self.assertIn("runAdminPasskeyLogin(true)", raw_admin)
        self.assertNotIn('id="auth-seg"', raw_admin)

        st_pk, pk_page, _ = self._req("GET", "/auth/passkey")
        self.assertEqual(st_pk, 200)
        raw_pk = pk_page["_raw"]
        self.assertIn("user-scalable=no", raw_pk)
        self.assertIn("gesturestart", raw_pk)
        self.assertIn("runPasskeyLogin(true)", raw_pk)
        self.assertNotIn('id="tabs-bar"', raw_pk)
        self.assertNotIn("--accent-soft", raw_pk)
        self.assertNotIn("--shadow-modal", raw_pk)

        st_css, _, css_hdrs = self._req("GET", "/admin/assets/aui.bundle.css")
        self.assertEqual(st_css, 200)
        self.assertIn("text/css", css_hdrs.get("content-type", ""))
        st_304, _, _ = self._req("GET", "/admin/assets/aui.bundle.css", headers={"If-None-Match": css_hdrs["etag"]})
        self.assertEqual(st_304, 304)

        st_js, _, js_hdrs = self._req("GET", "/admin/assets/aui.bundle.js")
        self.assertEqual(st_js, 200)
        self.assertIn("javascript", js_hdrs.get("content-type", ""))

        # Unauthenticated /api/admin/overview -> 401
        st, _, _ = self._req("GET", "/api/admin/overview")
        self.assertEqual(st, 401)

        # Register admin & member
        admin = self._register_user("boss", "admin")
        member = self._register_user("guest", "member")
        adm_hdr = {"Authorization": f"Bearer {admin['access_token']}"}
        mem_hdr = {"Authorization": f"Bearer {member['access_token']}"}

        # Member is strictly forbidden from /api/admin/*
        for path in ("/api/admin/overview", "/api/admin/users", "/api/admin/devices", "/api/admin/sessions"):
            st, _, _ = self._req("GET", path, headers=mem_hdr)
            self.assertEqual(st, 403, path)

        # Admin overview & user stats
        st, ov, _ = self._req("GET", "/api/admin/overview", headers=adm_hdr)
        self.assertEqual(st, 200, ov)
        self.assertEqual(ov["stats"]["users_total"], 2)
        self.assertEqual(ov["auth_mode"], "passkey_only")

        st, users, _ = self._req("GET", "/api/admin/users", headers=adm_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(len(users["items"]), 2)

        admin_id = admin["user"]["id"]
        member_id = member["user"]["id"]

        # Admin cannot demote/disable/delete self
        st, _, _ = self._req("PATCH", f"/api/admin/users/{admin_id}", {"role": "member"}, headers=adm_hdr)
        self.assertEqual(st, 400)
        st, _, _ = self._req("DELETE", f"/api/admin/users/{admin_id}", headers=adm_hdr)
        self.assertEqual(st, 400)

        # Promote then demote then disable member -> immediately invalidates member's token!
        st, _, _ = self._req("PATCH", f"/api/admin/users/{member_id}", {"role": "admin"}, headers=adm_hdr)
        self.assertEqual(st, 200)
        st, _, _ = self._req("PATCH", f"/api/admin/users/{member_id}", {"status": "disabled"}, headers=adm_hdr)
        self.assertEqual(st, 200)
        st_revoked, _, _ = self._req("GET", "/api/app/auth/me", headers=mem_hdr)
        self.assertEqual(st_revoked, 401)

        # Generate recovery code for member
        st, rec, _ = self._req("POST", f"/api/admin/users/{member_id}/recover", {"ttl_seconds": 300}, headers=adm_hdr)
        self.assertEqual(st, 200, rec)
        self.assertTrue(rec["code"].startswith("pinv_"))

        # 1. App session device registration without APNs token, in-place APNs upgrade, and unsubscribe
        st_app, app_dev, _ = self._req(
            "POST",
            "/api/app/devices",
            {
                "channel_type": "app_session",
                "device_id": "ins_iphone_free_1",
                "name": "Boss iPhone",
                "platform": "iOS 18.4",
                "app_version": "2.4.1",
            },
            headers=adm_hdr,
        )
        self.assertEqual(st_app, 200, app_dev)
        self.assertEqual(app_dev["channel_type"], "app_session")
        self.assertEqual(app_dev["app_version"], "2.4.1")

        # Test push on app_session returns clean 400 (not 500)
        st_test_app, _, _ = self._req("POST", f"/api/admin/devices/{app_dev['id']}/test", {}, headers=adm_hdr)
        self.assertEqual(st_test_app, 400)

        # Later obtaining APNs token upgrades the same device row in-place (no duplicates)
        st_up, up_dev, _ = self._req(
            "POST",
            "/api/app/devices",
            {
                "channel_type": "apns",
                "apns_token": "e" * 64,
                "device_id": "ins_iphone_free_1",
                "name": "Boss iPhone",
                "platform": "iOS 18.4",
                "app_version": "2.4.1",
            },
            headers=adm_hdr,
        )
        self.assertEqual(st_up, 200, up_dev)
        self.assertEqual(up_dev["id"], app_dev["id"])
        self.assertEqual(up_dev["channel_type"], "apns")

        # Subsequent app_session heartbeat refreshes metadata without downgrading APNs channel
        st_hb, hb_dev, _ = self._req(
            "POST",
            "/api/app/devices",
            {
                "channel_type": "app_session",
                "device_id": "ins_iphone_free_1",
                "name": "Boss iPhone Pro",
                "platform": "iOS 18.5",
                "app_version": "2.4.2",
            },
            headers=adm_hdr,
        )
        self.assertEqual(st_hb, 200, hb_dev)
        self.assertEqual(hb_dev["channel_type"], "apns")
        self.assertEqual(hb_dev["name"], "Boss iPhone Pro")

        # Another free-account iPad registers app_session and cleanly unsubscribes on logout
        st_pad, pad_dev, _ = self._req(
            "POST",
            "/api/app/devices",
            {
                "channel_type": "app_session",
                "device_id": "ins_ipad_free_2",
                "name": "Boss iPad",
                "platform": "iPadOS 18.4",
                "app_version": "2.4.1",
            },
            headers=adm_hdr,
        )
        self.assertEqual(st_pad, 200, pad_dev)
        st_unsub, unsub_res, _ = self._req(
            "POST",
            "/api/app/devices/unsubscribe",
            {"device_id": "ins_ipad_free_2"},
            headers=adm_hdr,
        )
        self.assertEqual(st_unsub, 200, unsub_res)
        self.assertTrue(unsub_res["deleted"])

        st, _, _ = self._req("DELETE", f"/api/admin/devices/{up_dev['id']}", headers=adm_hdr)
        self.assertEqual(st, 200)

        # Device management: register -> list -> mute -> delete
        owner_id = self.svc.verify_push_key(admin["push_key"])["id"]
        dev = self.svc.register_device(
            {"channel_type": "apns", "apns_token": "d" * 64, "name": "Boss iPad", "device_id": "ipad-1"},
            owner_key_id=owner_id,
        )
        st, devs, _ = self._req("GET", "/api/admin/devices", headers=adm_hdr)
        self.assertEqual(st, 200)
        self.assertEqual(len(devs["items"]), 1)
        st, _, _ = self._req("PATCH", f"/api/admin/devices/{dev['id']}", {"muted": True}, headers=adm_hdr)
        self.assertEqual(st, 200)
        st, _, _ = self._req("DELETE", f"/api/admin/devices/{dev['id']}", headers=adm_hdr)
        self.assertEqual(st, 200)

        # Invites & push keys management
        st, inv, _ = self._req("POST", "/api/admin/invites", {"role": "member", "note": "team"}, headers=adm_hdr)
        self.assertEqual(st, 200)
        st, _, _ = self._req("DELETE", f"/api/admin/invites/{inv['id']}", headers=adm_hdr)
        self.assertEqual(st, 200)

        st, new_key, _ = self._req(
            "POST",
            "/api/admin/keys",
            {"name": "监控专线", "channel_scope": "ops", "user_id": admin_id},
            headers=adm_hdr,
        )
        self.assertEqual(st, 200, new_key)
        st, _, _ = self._req("DELETE", f"/api/admin/keys/{new_key['id']}", headers=adm_hdr)
        self.assertEqual(st, 200)

        # Admin panel strictly isolates other users' keys & devices while still exposing aggregate counts on /api/admin/users
        member_owner_id = self.svc.verify_push_key(member["push_key"])["id"]
        member_dev = self.svc.register_device(
            {"channel_type": "apns", "apns_token": "f" * 64, "name": "Member iPhone", "device_id": "mem-iphone"},
            owner_key_id=member_owner_id,
        )
        st_k, adm_keys, _ = self._req("GET", "/api/admin/keys", headers=adm_hdr)
        self.assertEqual(st_k, 200)
        self.assertNotIn(member["push_key"], {k["token"] for k in adm_keys["items"]})
        st_k_forb, _, _ = self._req("POST", "/api/admin/keys", {"name": "越权创建", "user_id": member_id}, headers=adm_hdr)
        self.assertEqual(st_k_forb, 403)
        st_k_del, _, _ = self._req("DELETE", f"/api/admin/keys/{member_owner_id}", headers=adm_hdr)
        self.assertEqual(st_k_del, 403)

        st_d, adm_devs, _ = self._req("GET", "/api/admin/devices", headers=adm_hdr)
        self.assertEqual(st_d, 200)
        self.assertNotIn(member_dev["id"], {d["id"] for d in adm_devs["items"]})
        st_d_patch, _, _ = self._req("PATCH", f"/api/admin/devices/{member_dev['id']}", {"muted": True}, headers=adm_hdr)
        self.assertEqual(st_d_patch, 404)
        st_d_test, _, _ = self._req("POST", f"/api/admin/devices/{member_dev['id']}/test", {}, headers=adm_hdr)
        self.assertEqual(st_d_test, 404)
        st_d_del, _, _ = self._req("DELETE", f"/api/admin/devices/{member_dev['id']}", headers=adm_hdr)
        self.assertEqual(st_d_del, 404)

        st_u, users_res, _ = self._req("GET", "/api/admin/users", headers=adm_hdr)
        self.assertEqual(st_u, 200)
        mem_row = next(u for u in users_res["items"] if u["id"] == member_id)
        self.assertGreaterEqual(mem_row["key_count"], 1)
        self.assertGreaterEqual(mem_row["passkey_count"], 1)
        self.assertEqual(mem_row["device_count"], 1)

        # Delete member cleanly
        st, _, _ = self._req("DELETE", f"/api/admin/users/{member_id}", headers=adm_hdr)
        self.assertEqual(st, 200)

    def test_optional_password_login_toggle_and_user_password_management(self) -> None:
        admin = self._register_user("boss_pwd", "admin")
        member = self._register_user("alice_pwd", "member")
        adm_hdr = {"Authorization": f"Bearer {admin['access_token']}"}
        mem_hdr = {"Authorization": f"Bearer {member['access_token']}"}

        # 1. Password login is OFF by default and new Passkey users have no password
        st, status, _ = self._req("GET", "/api/app/auth/status")
        self.assertEqual(st, 200)
        self.assertFalse(status["allow_password_login"])

        st, me_res, _ = self._req("GET", "/api/app/auth/me", headers=mem_hdr)
        self.assertEqual(st, 200)
        self.assertFalse(me_res["user"]["has_password"])
        self.assertFalse(me_res["allow_password_login"])

        # Attempting password login while OFF returns 403
        st_off, _, _ = self._req(
            "POST",
            "/api/app/auth/password/login",
            {"username": "alice_pwd", "password": "StrongPassword123"},
        )
        self.assertEqual(st_off, 403)

        # 2. Admin enables allow_password_login independently (without turning on open registration)
        st_on, set_res, _ = self._req(
            "PATCH",
            "/api/admin/settings",
            {"allow_password_login": True},
            headers=adm_hdr,
        )
        self.assertEqual(st_on, 200, set_res)
        self.assertTrue(set_res["allow_password_login"])
        self.assertFalse(set_res["allow_public_registration"])

        # Member has no password yet -> login rejected with 401
        st_nopwd, _, _ = self._req(
            "POST",
            "/api/app/auth/password/login",
            {"username": "alice_pwd", "password": "StrongPassword123"},
        )
        self.assertEqual(st_nopwd, 401)

        # 3. Member sets password (short password rejected with 400; valid >=8 accepted)
        st_short, _, _ = self._req("PUT", "/api/app/auth/password", {"password": "123"}, headers=mem_hdr)
        self.assertEqual(st_short, 400)
        st_set, set_pwd_res, _ = self._req(
            "PUT",
            "/api/app/auth/password",
            {"password": "StrongPassword123"},
            headers=mem_hdr,
        )
        self.assertEqual(st_set, 200, set_pwd_res)
        self.assertTrue(set_pwd_res["has_password"])

        # Wrong password -> 401; correct password -> 200 standard v2 bundle
        st_wrong, _, _ = self._req(
            "POST",
            "/api/app/auth/password/login",
            {"username": "alice_pwd", "password": "WrongPassword999"},
        )
        self.assertEqual(st_wrong, 401)
        st_ok, bundle, _ = self._req(
            "POST",
            "/api/app/auth/password/login",
            {"username": "alice_pwd", "password": "StrongPassword123", "device_name": "Review iPhone"},
        )
        self.assertEqual(st_ok, 200, bundle)
        self.assertTrue(bundle["access_token"].startswith("v2."))
        self.assertEqual(bundle["user"]["username"], "alice_pwd")

        # 4. Clearing password disables password login for that user
        st_clr, clr_res, _ = self._req("DELETE", "/api/app/auth/password", headers=mem_hdr)
        self.assertEqual(st_clr, 200, clr_res)
        self.assertFalse(clr_res["has_password"])
        st_after, _, _ = self._req(
            "POST",
            "/api/app/auth/password/login",
            {"username": "alice_pwd", "password": "StrongPassword123"},
        )
        self.assertEqual(st_after, 401)

    def test_first_user_auto_admin_and_open_registration_toggle(self) -> None:
        # 1. Fresh server allows first user to register without an invite code
        st, auth_st, _ = self._req("GET", "/api/app/auth/status")
        self.assertEqual(st, 200)
        self.assertFalse(auth_st["has_users"])
        self.assertFalse(auth_st["allow_public_registration"])
        self.assertTrue(auth_st["can_register_without_invite"])

        # Pre-existing legacy unowned push key should be adopted by first admin
        pre_key = self.svc.create_push_key("Legacy Key", "")

        # Simulate two concurrent first-user bootstrap attempts (race condition test)
        st1, opt1, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"username": "founder", "display_name": "Founder"},
        )
        self.assertEqual(st1, 200, opt1)
        st2, opt2, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"username": "racer", "display_name": "Racer"},
        )
        self.assertEqual(st2, 200, opt2)

        _, cose1 = _make_es256_keypair()
        cred1 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt1["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose1,
        )
        st_v1, b1, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt1["challenge_id"], "name": "MacBook", "credential": cred1},
        )
        self.assertEqual(st_v1, 200, b1)
        self.assertEqual(b1["user"]["role"], "admin")
        self.assertIn(pre_key["token"], [k["token"] for k in b1["keys"]])

        # Second racer must be rejected because admin already bootstrapped & open reg is OFF
        _, cose2 = _make_es256_keypair()
        cred2 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt2["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose2,
        )
        st_v2, err2, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt2["challenge_id"], "name": "Racer", "credential": cred2},
        )
        self.assertEqual(st_v2, 400, err2)

        # New uninvited registration is rejected while open registration is OFF
        st_closed, _, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"username": "stranger"},
        )
        self.assertEqual(st_closed, 400)

        # 2. Admin enables public registration via /api/admin/settings
        adm_hdr = {"Authorization": f"Bearer {b1['access_token']}"}
        st_s, s_res, _ = self._req(
            "PATCH",
            "/api/admin/settings",
            {"allow_public_registration": True},
            headers=adm_hdr,
        )
        self.assertEqual(st_s, 200, s_res)
        self.assertTrue(s_res["allow_public_registration"])

        st, auth_st2, _ = self._req("GET", "/api/app/auth/status")
        self.assertEqual(st, 200)
        self.assertTrue(auth_st2["has_users"])
        self.assertTrue(auth_st2["allow_public_registration"])
        self.assertTrue(auth_st2["can_register_without_invite"])

        # Stranger can now self-register without invite -> member role only, isolated push key
        st3, opt3, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"username": "alice_open", "display_name": "Alice Open"},
        )
        self.assertEqual(st3, 200, opt3)
        _, cose3 = _make_es256_keypair()
        cred3 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt3["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose3,
        )
        st_v3, b3, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt3["challenge_id"], "name": "iPhone", "credential": cred3},
        )
        self.assertEqual(st_v3, 200, b3)
        self.assertEqual(b3["user"]["role"], "member")
        self.assertNotIn(pre_key["token"], [k["token"] for k in b3["keys"]])

        # Member cannot toggle admin settings
        mem_hdr = {"Authorization": f"Bearer {b3['access_token']}"}
        st_forb, _, _ = self._req(
            "PATCH",
            "/api/admin/settings",
            {"allow_public_registration": False},
            headers=mem_hdr,
        )
        self.assertEqual(st_forb, 403)

        # 3. In-flight open registration challenge fails if admin closes registration before verify
        st4, opt4, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"username": "latecomer"},
        )
        self.assertEqual(st4, 200, opt4)

        st_off, off_res, _ = self._req(
            "PATCH",
            "/api/admin/settings",
            {"allow_public_registration": False},
            headers=adm_hdr,
        )
        self.assertEqual(st_off, 200, off_res)
        self.assertFalse(off_res["allow_public_registration"])

        _, cose4 = _make_es256_keypair()
        cred4 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt4["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose4,
        )
        st_v4, err4, _ = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt4["challenge_id"], "name": "Late", "credential": cred4},
        )
        self.assertEqual(st_v4, 400, err4)


if __name__ == "__main__":
    unittest.main()

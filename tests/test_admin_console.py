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
        self.assertIn("管理后台", page["_raw"])
        self.assertIn("/admin/assets/aui.bundle.css", page["_raw"])
        self.assertIn("/admin/assets/aui.bundle.js", page["_raw"])
        self.assertIn("navigator.credentials", page["_raw"])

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

        # Delete member cleanly
        st, _, _ = self._req("DELETE", f"/api/admin/users/{member_id}", headers=adm_hdr)
        self.assertEqual(st, 200)


if __name__ == "__main__":
    unittest.main()

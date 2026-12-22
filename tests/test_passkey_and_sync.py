"""End-to-end tests for Passwordless Passkey Auth, PKCE handoff & Multi-Device Real-time Sync."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import secrets
import struct
import tempfile
import threading
import time
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from poster.apns import APNsConfig
from poster.db import PosterDB
from poster.server import PosterHTTPServer
from poster.service import PosterService
from poster.webauthn import b64url_encode, cbor_encode


def _make_es256_keypair():
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    x = nums.x.to_bytes(32, "big")
    y = nums.y.to_bytes(32, "big")
    cose_key = cbor_encode({1: 2, 3: -7, -1: 1, -2: x, -3: y})
    return priv, cose_key


def _build_registration_credential(
    *,
    rp_id: str,
    origin: str,
    challenge: str,
    cred_id: bytes,
    cose_key: bytes,
    flags: int = 0x45,  # UP | UV | AT
    sign_count: int = 0,
) -> dict:
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": challenge, "origin": origin},
        separators=(",", ":"),
    ).encode("utf-8")
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    aaguid = bytes(16)
    auth_data = (
        rp_hash
        + bytes([flags])
        + struct.pack("!I", sign_count)
        + aaguid
        + struct.pack("!H", len(cred_id))
        + cred_id
        + cose_key
    )
    att_obj = cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
    cid_b64 = b64url_encode(cred_id)
    return {
        "id": cid_b64,
        "rawId": cid_b64,
        "type": "public-key",
        "transports": ["internal"],
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "attestationObject": b64url_encode(att_obj),
        },
    }


def _build_assertion_credential(
    *,
    rp_id: str,
    origin: str,
    challenge: str,
    cred_id: bytes,
    priv_key,
    flags: int = 0x05,  # UP | UV
    sign_count: int = 0,
) -> dict:
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": challenge, "origin": origin},
        separators=(",", ":"),
    ).encode("utf-8")
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    auth_data = rp_hash + bytes([flags]) + struct.pack("!I", sign_count)
    signed = auth_data + hashlib.sha256(client_data).digest()
    sig = priv_key.sign(signed, ec.ECDSA(hashes.SHA256()))
    cid_b64 = b64url_encode(cred_id)
    return {
        "id": cid_b64,
        "rawId": cid_b64,
        "type": "public-key",
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "authenticatorData": b64url_encode(auth_data),
            "signature": b64url_encode(sig),
        },
    }


class TestPasskeyAndMultiDeviceSync(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "poster.db")
        self.apns_calls: list[dict] = []

        def fake_apns_sender(token, payload, **kwargs):
            self.apns_calls.append({"token": token, "payload": payload, "kwargs": kwargs})
            return {"ok": True, "status": 200, "gone": False, "reason": "", "apns_id": "ok", "error": ""}

        apns_cfg = APNsConfig(
            key_id="KEY1234567",
            team_id="TEAM123456",
            bundle_id="me.level6.poster.ios",
            private_key_pem="dummy",
            default_env="sandbox",
        )
        self.db = PosterDB(self.db_path)
        self.svc = PosterService(
            self.db,
            start_background=False,
            apns_sender=fake_apns_sender,
            apns_config=apns_cfg,
        )
        self.server = PosterHTTPServer(("127.0.0.1", 0), self.svc, admin_password="")
        self.server.passkey_rp_id = "poster.example.com"
        self.server.apple_app_ids = ["TEAM123456.me.level6.poster.ios"]
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.svc.shutdown()
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body=None, headers=None) -> tuple[int, dict]:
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
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8")) if data else {}
        except Exception:
            parsed = {"_raw": data.decode("utf-8", errors="replace")}
        return resp.status, parsed

    def _register_admin_with_passkey(self, username: str = "alice"):
        inv = self.svc.auth.create_invite(purpose="bootstrap_admin", role="admin", ttl_seconds=600)
        st, opt = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"invite_code": inv["code"], "username": username, "display_name": "Alice"},
        )
        self.assertEqual(st, 200, opt)
        priv, cose_key = _make_es256_keypair()
        cred_id = secrets.token_bytes(32)
        cred = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt["publicKey"]["challenge"],
            cred_id=cred_id,
            cose_key=cose_key,
        )
        verifier = b64url_encode(secrets.token_bytes(32))
        pkce_chg = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
        st, reg = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {
                "challenge_id": opt["challenge_id"],
                "name": "Alice iPhone",
                "credential": cred,
                "pkce_challenge": pkce_chg,
                "redirect_uri": "poster://auth-callback",
                "device_name": "iPhone 16",
                "device_id": "dev-iphone",
            },
        )
        self.assertEqual(st, 200, reg)
        self.assertTrue(reg["auth_code"].startswith("pac_"))

        # Wrong verifier fails
        st_bad, _ = self._req("POST", "/api/app/auth/exchange", {"code": reg["auth_code"], "code_verifier": "wrong"})
        self.assertEqual(st_bad, 401)

        # Correct PKCE verifier succeeds once
        st, bundle = self._req("POST", "/api/app/auth/exchange", {"code": reg["auth_code"], "code_verifier": verifier})
        self.assertEqual(st, 200, bundle)
        self.assertTrue(bundle["access_token"].startswith("v2."))
        self.assertTrue(bundle["refresh_token"].startswith("prt_"))

        # Replaying auth_code fails
        st_replay, _ = self._req("POST", "/api/app/auth/exchange", {"code": reg["auth_code"], "code_verifier": verifier})
        self.assertEqual(st_replay, 401)
        return bundle, priv, cred_id

    def test_aasa_and_auth_page(self) -> None:
        for aasa_path in ("/.well-known/apple-app-site-association", "/apple-app-site-association"):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", aasa_path, headers={"Host": "poster.example.com", "X-Forwarded-Proto": "https"})
            resp = conn.getresponse()
            aasa = json.loads(resp.read().decode("utf-8"))
            cache_hdr = resp.getheader("Cache-Control")
            conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(cache_hdr, "public, max-age=300")
            self.assertEqual(aasa["webcredentials"]["apps"], ["TEAM123456.me.level6.poster.ios"])
            self.assertEqual(aasa["applinks"]["details"][0]["appIDs"], ["TEAM123456.me.level6.poster.ios"])
            paths = [c["/"] for c in aasa["applinks"]["details"][0]["components"]]
            self.assertIn("/m/*", paths)
            self.assertIn("/card/*", paths)

        st_html, page = self._req("GET", "/auth/passkey?mode=login&state=xyz")
        self.assertEqual(st_html, 200)
        self.assertIn("navigator.credentials", page["_raw"])

    def test_native_ios_passkey_direct_bundle_and_bind_ticket(self) -> None:
        # Native iOS ASAuthorization flow: no Cookie, no Origin, no PKCE -> direct PosterAuthBundle
        st_opt, opt = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"username": "nativeadmin", "display_name": "Native Admin", "flow": "signup"},
        )
        self.assertEqual(st_opt, 200, opt)
        priv1, cose_key1 = _make_es256_keypair()
        cid1 = secrets.token_bytes(32)
        cred1 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt["publicKey"]["challenge"],
            cred_id=cid1,
            cose_key=cose_key1,
        )
        st_ver, bundle1 = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {
                "challenge_id": opt["challenge_id"],
                "credential": cred1,
                "name": "iPhone 原生通行密钥",
                "device_name": "iPhone 16 Pro",
                "device_id": "ios-native-1",
            },
        )
        self.assertEqual(st_ver, 200, bundle1)
        self.assertTrue(bundle1["access_token"].startswith("v2."))
        self.assertTrue(bundle1["refresh_token"].startswith("prt_"))
        self.assertEqual(bundle1["user"]["username"], "nativeadmin")
        self.assertTrue(bundle1.get("push_key"))

        # Native bind additional passkey via bind_ticket (without browser session cookie)
        hdr = {"Authorization": f"Bearer {bundle1['access_token']}"}
        st_tk, tk = self._req("POST", "/api/app/auth/passkey/bind-ticket", {}, headers=hdr)
        self.assertEqual(st_tk, 200, tk)
        st_opt2, opt2 = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"bind_ticket": tk["ticket"], "flow": "add"},
        )
        self.assertEqual(st_opt2, 200, opt2)
        self.assertEqual(opt2["publicKey"]["user"]["name"], "nativeadmin")
        priv2, cose_key2 = _make_es256_keypair()
        cid2 = secrets.token_bytes(32)
        cred2 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt2["publicKey"]["challenge"],
            cred_id=cid2,
            cose_key=cose_key2,
        )
        st_ver2, bundle2 = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {
                "challenge_id": opt2["challenge_id"],
                "credential": cred2,
                "name": "iPad 原生通行密钥",
                "device_name": "iPad Pro",
                "device_id": "ios-native-2",
            },
        )
        self.assertEqual(st_ver2, 200, bundle2)
        self.assertEqual(bundle2["user"]["username"], "nativeadmin")

        # Native login using second passkey returns direct PosterAuthBundle
        st_lo, lopt = self._req("POST", "/api/app/auth/passkey/login/options", {})
        self.assertEqual(st_lo, 200, lopt)
        assertion = _build_assertion_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=lopt["publicKey"]["challenge"],
            cred_id=cid2,
            priv_key=priv2,
            sign_count=0,
        )
        st_lv, login_bundle = self._req(
            "POST",
            "/api/app/auth/passkey/login/verify",
            {
                "challenge_id": lopt["challenge_id"],
                "credential": assertion,
                "device_name": "iPad Pro",
                "device_id": "ios-native-2",
            },
        )
        self.assertEqual(st_lv, 200, login_bundle)
        self.assertTrue(login_bundle["access_token"].startswith("v2."))
        self.assertEqual(login_bundle["user"]["username"], "nativeadmin")
        _ = (priv1, cid1)

    def test_passkey_full_lifecycle_sessions_and_replay_protection(self) -> None:
        bundle, priv, cred_id = self._register_admin_with_passkey("alice")
        hdr = {"Authorization": f"Bearer {bundle['access_token']}"}

        # Status shows passkey_only + authenticated user
        st, status = self._req("GET", "/api/app/auth/status", headers=hdr)
        self.assertEqual(st, 200)
        self.assertEqual(status["auth_mode"], "passkey_only")
        self.assertTrue(status["authenticated"])
        self.assertEqual(status["user"]["username"], "alice")

        # Cannot delete last passkey
        st, me = self._req("GET", "/api/app/auth/me", headers=hdr)
        self.assertEqual(st, 200)
        self.assertEqual(len(me["passkeys"]), 1)
        pk_id = me["passkeys"][0]["id"]
        st_del, _ = self._req("DELETE", f"/api/app/auth/passkeys/{pk_id}", headers=hdr)
        self.assertEqual(st_del, 400)

        # Rename passkey works
        st_ren, ren = self._req("PATCH", f"/api/app/auth/passkeys/{pk_id}", {"name": "iCloud 主通行密钥"}, headers=hdr)
        self.assertEqual(st_ren, 200)
        self.assertTrue(ren["ok"])

        # Login on second device (iPad) using synced passkey (sign_count=0 allowed for synced passkeys)
        st, lopt = self._req("POST", "/api/app/auth/passkey/login/options", {})
        self.assertEqual(st, 200)
        assertion = _build_assertion_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=lopt["publicKey"]["challenge"],
            cred_id=cred_id,
            priv_key=priv,
            sign_count=0,
        )
        st, ipad_bundle = self._req(
            "POST",
            "/api/app/auth/passkey/login/verify",
            {
                "challenge_id": lopt["challenge_id"],
                "credential": assertion,
                "device_name": "iPad Pro",
                "device_id": "dev-ipad",
            },
        )
        self.assertEqual(st, 200, ipad_bundle)
        self.assertEqual(ipad_bundle["user"]["username"], "alice")

        # Refresh token rotation + replay detection
        old_rt = ipad_bundle["refresh_token"]
        st, ref1 = self._req("POST", "/api/app/auth/refresh", {"refresh_token": old_rt})
        self.assertEqual(st, 200, ref1)
        self.assertNotEqual(ref1["refresh_token"], old_rt)

        # Replaying old_rt triggers session revocation!
        st_rep, _ = self._req("POST", "/api/app/auth/refresh", {"refresh_token": old_rt})
        self.assertEqual(st_rep, 401)
        st_after, _ = self._req("GET", "/api/app/auth/me", headers={"Authorization": f"Bearer {ref1['access_token']}"})
        self.assertEqual(st_after, 401)

    def test_multi_device_preferences_history_delta_and_silent_badge_sync(self) -> None:
        bundle, _, _ = self._register_admin_with_passkey("bob")
        hdr_iphone = {
            "Authorization": f"Bearer {bundle['access_token']}",
            "X-Poster-Device-Id": "dev-iphone",
        }
        push_key = bundle["push_key"]

        # Register two APNs devices (iPhone & iPad) for the mailbox
        owner_id = self.svc.verify_push_key(push_key)["id"]
        self.svc.register_device(
            {"channel_type": "apns", "apns_token": "a" * 64, "device_id": "dev-iphone", "name": "iPhone"},
            owner_key_id=owner_id,
        )
        self.svc.register_device(
            {"channel_type": "apns", "apns_token": "b" * 64, "device_id": "dev-ipad", "name": "iPad"},
            owner_key_id=owner_id,
        )

        # Bootstrap baseline seq
        st, boot = self._req("GET", "/api/app/bootstrap", headers=hdr_iphone)
        self.assertEqual(st, 200)
        base_seq = boot["latest_seq"]

        # 1. Patch global quiet hours + theme preferences (all day quiet window 00:00-23:59)
        st, pref = self._req(
            "PATCH",
            "/api/app/preferences",
            {
                "preferences": {
                    "quiet_hours_enabled": True,
                    "quiet_hours_start": "00:00",
                    "quiet_hours_end": "23:59",
                    "badge_mode": "important",
                    "accent_theme": "indigo",
                    "inbox_channel_order": "tech,apple,tech.newsroom",
                    "live_card_channel_order": "market,server",
                    "app_lock_enabled": True,  # local-only, must be ignored
                }
            },
            headers=hdr_iphone,
        )
        self.assertEqual(st, 200)
        self.assertTrue(pref["preferences"]["quiet_hours_enabled"])
        self.assertEqual(pref["preferences"]["accent_theme"], "indigo")
        self.assertEqual(pref["preferences"]["inbox_channel_order"], "tech,apple,tech.newsroom")
        self.assertEqual(pref["preferences"]["live_card_channel_order"], "market,server")
        self.assertNotIn("app_lock_enabled", pref["preferences"])

        # Push active message during global quiet hours -> suppressed to passive (no alert APNs)
        self.apns_calls.clear()
        res_push = self.svc.push(
            {"title": "Quiet Test", "body": "should be silent", "channel": "alerts"},
            owner_key_id=owner_id,
            sync_delivery=True,
        )
        self.assertEqual(res_push["delivery"]["dispatched"], 0)
        msg_id = res_push["message"]["id"]

        # 2. Record viewing history on iPhone
        st, hist_res = self._req(
            "POST",
            "/api/app/history",
            {
                "id": f"msg:{msg_id}",
                "message_id": msg_id,
                "kind": "message",
                "channel": "alerts",
                "title": "Quiet Test",
                "summary": "should be silent",
            },
            headers=hdr_iphone,
        )
        self.assertEqual(st, 200, hist_res)

        # 3. Mark message read on iPhone -> triggers trailing-coalesced silent APNs badge sync ONLY to iPad!
        self.apns_calls.clear()
        st, mut = self._req("POST", f"/api/app/messages/{msg_id}/read", {}, headers=hdr_iphone)
        self.assertEqual(st, 200, mut)
        # Wait for 0.35s trailing coalescing timer
        time.sleep(0.55)
        self.assertEqual(len(self.apns_calls), 1)
        self.assertEqual(self.apns_calls[0]["token"], "b" * 64)
        self.assertEqual(self.apns_calls[0]["kwargs"]["push_type"], "background")
        self.assertEqual(self.apns_calls[0]["payload"]["aps"]["badge"], 0)
        self.assertTrue(self.apns_calls[0]["payload"]["poster"]["sync_badge"])

        # 4. Channel upsert appears in Passkey user's /api/app/sync/delta
        st, _ = self._req(
            "POST",
            "/api/app/channels",
            {"id": "devops", "name": "运维告警", "icon": "🛠️"},
            headers=hdr_iphone,
        )
        self.assertEqual(st, 200)

        # iPad calls /api/app/sync/delta?since=base_seq and receives preference + message + history + channel deltas!
        st, delta = self._req("GET", f"/api/app/sync/delta?since={base_seq}", headers=hdr_iphone)
        self.assertEqual(st, 200, delta)
        self.assertFalse(delta["reset_required"])
        entity_types = [e["entity_type"] for e in delta["events"]]
        self.assertIn("preference", entity_types)
        self.assertIn("message", entity_types)
        self.assertIn("view_history", entity_types)
        self.assertIn("channel", entity_types)

        # Reading position sync: upsert progress with anchor & read_updated_at, reject stale overwrites,
        # and re-open without progress fields preserves saved position!
        now_ts = time.time()
        st, prog_res = self._req(
            "POST",
            "/api/app/history",
            {
                "id": f"msg:{msg_id}",
                "message_id": msg_id,
                "kind": "message",
                "channel": "default",
                "title": "同步测试",
                "read_page": 2,
                "read_ratio": 0.6425,
                "read_full_text": True,
                "read_anchor": "h:0:14:0.35",
                "read_updated_at": now_ts + 10.0,
            },
            headers=hdr_iphone,
        )
        self.assertEqual(st, 200, prog_res)
        self.assertEqual(prog_res["item"]["read_page"], 2)
        self.assertAlmostEqual(prog_res["item"]["read_ratio"], 0.6425, places=4)
        self.assertTrue(prog_res["item"]["read_full_text"])
        self.assertEqual(prog_res["item"]["read_anchor"], "h:0:14:0.35")

        # Stale progress from another device with older read_updated_at must NOT overwrite newer anchor
        st, stale_res = self._req(
            "POST",
            "/api/app/history",
            {
                "id": f"msg:{msg_id}",
                "message_id": msg_id,
                "kind": "message",
                "channel": "default",
                "title": "同步测试",
                "read_page": 0,
                "read_ratio": 0.1,
                "read_full_text": False,
                "read_anchor": "h:0:2:0.10",
                "read_updated_at": now_ts + 1.0,
            },
            headers=hdr_iphone,
        )
        self.assertEqual(st, 200, stale_res)
        self.assertEqual(stale_res["item"]["read_anchor"], "h:0:14:0.35")
        self.assertAlmostEqual(stale_res["item"]["read_ratio"], 0.6425, places=4)

        st, reopen_res = self._req(
            "POST",
            "/api/app/history",
            {
                "id": f"msg:{msg_id}",
                "message_id": msg_id,
                "kind": "message",
                "channel": "default",
                "title": "同步测试",
            },
            headers=hdr_iphone,
        )
        self.assertEqual(st, 200, reopen_res)
        self.assertEqual(reopen_res["item"]["read_page"], 2)
        self.assertAlmostEqual(reopen_res["item"]["read_ratio"], 0.6425, places=4)
        self.assertTrue(reopen_res["item"]["read_full_text"])
        self.assertEqual(reopen_res["item"]["read_anchor"], "h:0:14:0.35")

        # History GET reflects synced entry & reading position, and deleting message cascades view_history cleanup!
        st, hist_list = self._req("GET", "/api/app/history", headers=hdr_iphone)
        self.assertEqual(st, 200)
        self.assertEqual(len(hist_list["items"]), 1)
        self.assertEqual(hist_list["items"][0]["read_page"], 2)
        self.assertAlmostEqual(hist_list["items"][0]["read_ratio"], 0.6425, places=4)
        self.assertTrue(hist_list["items"][0]["read_full_text"])
        st, del_res = self._req("DELETE", f"/api/app/messages/{msg_id}", headers=hdr_iphone)
        self.assertEqual(st, 200, del_res)
        st, hist_after = self._req("GET", "/api/app/history", headers=hdr_iphone)
        self.assertEqual(st, 200)
        self.assertEqual(len(hist_after["items"]), 0)

    def test_bind_ticket_passkey_only_enforcement_and_trailing_badge_coalesce(self) -> None:
        self.server.auth_mode = "passkey_only"
        self.server.admin_password = "legacy-should-be-blocked"
        bundle, _, _ = self._register_admin_with_passkey("carol")
        hdr = {
            "Authorization": f"Bearer {bundle['access_token']}",
            "X-Poster-Device-Id": "dev-iphone",
        }

        # passkey_only blocks password login and anonymous /api/v1/register
        st_pwd, _ = self._req("POST", "/api/app/auth/login", {"password": "legacy-should-be-blocked"})
        self.assertEqual(st_pwd, 403)
        st_anon, _ = self._req("POST", "/api/v1/register", {"name": "rogue"})
        self.assertEqual(st_anon, 403)

        # Authenticated Passkey user CAN bind second device's APNs token via /api/v1/register without device_secret
        st_bind, bind_res = self._req(
            "POST",
            "/api/v1/register",
            {
                "key": bundle["push_key"],
                "name": "Carol iPad",
                "apns_token": "c" * 64,
                "device_id": "dev-ipad-carol",
            },
            headers=hdr,
        )
        self.assertEqual(st_bind, 200, bind_res)
        self.assertIsNotNone(bind_res.get("device"))

        # Logged-in user creates bind_ticket and binds 2nd Passkey without any invite code!
        st_tk, tk_res = self._req("POST", "/api/app/auth/passkey/bind-ticket", {}, headers=hdr)
        self.assertEqual(st_tk, 200, tk_res)
        self.assertTrue(tk_res["ticket"].startswith("pbt_"))

        # /auth/passkey?mode=add&ticket=... renders add-passkey ceremony page with cross-platform fallback & InvalidStateError guidance
        st_pg, pg = self._req("GET", f"/auth/passkey?mode=add&ticket={tk_res['ticket']}")
        self.assertEqual(st_pg, 200)
        self.assertIn("bindTicket", pg["_raw"])
        self.assertIn("btn-reg-cross", pg["_raw"])
        self.assertIn("InvalidStateError", pg["_raw"])

        # cross-platform attachment option propagates into authenticatorSelection (and invalid value is ignored)
        st_opt_bad, opt_bad = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"bind_ticket": tk_res["ticket"], "authenticator_attachment": "invalid"},
        )
        self.assertEqual(st_opt_bad, 200, opt_bad)
        self.assertNotIn("authenticatorAttachment", opt_bad["publicKey"]["authenticatorSelection"])

        st_opt, opt2 = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"bind_ticket": tk_res["ticket"], "authenticator_attachment": "cross-platform"},
        )
        self.assertEqual(st_opt, 200, opt2)
        self.assertEqual(opt2["publicKey"]["authenticatorSelection"].get("authenticatorAttachment"), "cross-platform")
        _, cose2 = _make_es256_keypair()
        cred2 = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt2["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose2,
        )
        st_v2, v2 = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt2["challenge_id"], "name": "Carol Mac", "credential": cred2},
        )
        self.assertEqual(st_v2, 200, v2)
        st_pks, pks = self._req("GET", "/api/app/auth/passkeys", headers=hdr)
        self.assertEqual(st_pks, 200)
        self.assertEqual(len(pks["items"]), 2)

        # Trailing coalescing badge sync: burst 3 reads -> sends 1 APNs push with final badge=0!
        owner_id = self.svc.verify_push_key(bundle["push_key"])["id"]
        ids = []
        for i in range(3):
            r = self.svc.push({"title": f"M{i}", "body": "b", "notify": False}, owner_key_id=owner_id)
            ids.append(r["message"]["id"])
        self.apns_calls.clear()
        for mid in ids:
            st_r, _ = self._req("POST", f"/api/app/messages/{mid}/read", {}, headers=hdr)
            self.assertEqual(st_r, 200)
        time.sleep(0.55)
        self.assertEqual(len(self.apns_calls), 1)
        self.assertEqual(self.apns_calls[0]["payload"]["aps"]["badge"], 0)

    def test_expired_v2_bearer_does_not_downgrade_to_push_key(self) -> None:
        """Expired/revoked Bearer v2.* + valid X-Poster-Key must return 401, never silently downgrade to 200 without preferences."""
        bundle, _, _ = self._register_admin_with_passkey("dave")
        with self.svc.db.tx(write=False) as conn:
            user_row = conn.execute("SELECT * FROM users WHERE id=?", (int(bundle["user"]["id"]),)).fetchone()
        assert user_row is not None
        # Save a preference so we can confirm valid token gets it while expired token gets 401
        valid_hdr = {
            "Authorization": f"Bearer {bundle['access_token']}",
            "X-Poster-Key": bundle["push_key"],
            "X-Poster-Device-Id": "dev-iphone",
        }
        st_p, _ = self._req("PATCH", "/api/app/preferences", {"preferences": {"accent_theme": "coral"}}, headers=valid_hdr)
        self.assertEqual(st_p, 200)

        # Craft a properly signed but already-expired v2 access token
        import hashlib as _hl
        import hmac as _hm
        from poster.auth import b64url_encode as _b64e

        exp_payload = {
            "uid": int(user_row["id"]),
            "role": str(user_row["role"]),
            "ver": int(user_row["token_version"]),
            "sid": bundle["session_id"],
            "amr": "passkey",
            "exp": int(time.time()) - 60,
        }
        body_b64 = _b64e(json.dumps(exp_payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        sig = _hm.new(self.svc.auth.session_secret, f"v2.{body_b64}".encode("ascii"), _hl.sha256).hexdigest()[:32]
        expired_token = f"v2.{body_b64}.{sig}"

        expired_hdr = {
            "Authorization": f"Bearer {expired_token}",
            "X-Poster-Key": bundle["push_key"],
            "X-Poster-Device-Id": "dev-ipad",
        }
        # Must return 401 token_expired on bootstrap, sync/delta, and SSE stream so client refreshes token
        for path in ("/api/app/bootstrap?include_feed=1&limit=10", "/api/app/sync/delta?since=0", "/api/app/stream"):
            st, body = self._req("GET", path, headers=expired_hdr)
            self.assertEqual(st, 401, (path, body))
            self.assertEqual(body.get("error"), "token_expired")

        # Pure push_key request (no Bearer v2.*) is strictly write-only once Passkey users exist:
        # cannot read /api/app/* inbox endpoints, but can still push via /api/v1/push.
        st_legacy, boot_legacy = self._req(
            "GET",
            "/api/app/bootstrap?include_feed=0",
            headers={"X-Poster-Key": bundle["push_key"]},
        )
        self.assertEqual(st_legacy, 401, boot_legacy)
        self.assertEqual(boot_legacy.get("error"), "passkey_required")

        st_push, push_res = self._req(
            "POST",
            "/api/v1/push",
            {"title": "Write-Only Push OK", "body": "allowed"},
            headers={"X-Poster-Key": bundle["push_key"]},
        )
        self.assertEqual(st_push, 200, push_res)

    def test_stale_session_cookie_does_not_hijack_new_account_registration_or_bind_ticket(self) -> None:
        """Stale browser poster_session Cookie must NEVER hijack new signup, recovery, or another user's bind_ticket."""
        alice_bundle, _, _ = self._register_admin_with_passkey("alice")
        stale_cookie_hdr = {"Cookie": f"poster_session={alice_bundle['access_token']}"}
        self.svc.auth.set_allow_public_registration(True)

        # 1. Open registration with a new username while carrying Alice's stale Cookie
        st_opt, opt = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"flow": "signup", "username": "jiang", "display_name": "jiang"},
            headers=stale_cookie_hdr,
        )
        self.assertEqual(st_opt, 200, opt)
        self.assertEqual(opt["publicKey"]["user"]["name"], "jiang")
        self.assertEqual(opt["publicKey"]["excludeCredentials"], [])

        _, cose_j = _make_es256_keypair()
        cred_j = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose_j,
        )
        st_ver, jiang_bundle = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt["challenge_id"], "name": "jiangposter", "credential": cred_j},
            headers=stale_cookie_hdr,
        )
        self.assertEqual(st_ver, 200, jiang_bundle)
        self.assertEqual(jiang_bundle["user"]["username"], "jiang")
        self.assertNotEqual(jiang_bundle["user"]["id"], alice_bundle["user"]["id"])
        self.assertNotEqual(jiang_bundle["push_key"], alice_bundle["push_key"])

        # 2. Invite registration without explicit flow field while carrying Alice's stale Cookie
        inv = self.svc.auth.create_invite(purpose="invite_member", role="member", ttl_seconds=600)
        st_opt2, opt2 = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"invite_code": inv["code"], "username": "bob_new", "display_name": "Bob New"},
            headers=stale_cookie_hdr,
        )
        self.assertEqual(st_opt2, 200, opt2)
        self.assertEqual(opt2["publicKey"]["user"]["name"], "bob_new")
        self.assertEqual(opt2["publicKey"]["excludeCredentials"], [])

        # 3. bind_ticket for jiang while carrying Alice's stale Cookie must bind to jiang (not Alice)
        tk = self.svc.auth.create_bind_ticket(int(jiang_bundle["user"]["id"]), ttl_seconds=300)
        st_opt3, opt3 = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"bind_ticket": tk["ticket"]},
            headers=stale_cookie_hdr,
        )
        self.assertEqual(st_opt3, 200, opt3)
        self.assertEqual(opt3["publicKey"]["user"]["name"], "jiang")
        self.assertEqual(len(opt3["publicKey"]["excludeCredentials"]), 1)

        # 4. Direct API add_passkey with Bearer and no username/invite still works for Alice
        st_opt4, opt4 = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {},
            headers={"Authorization": f"Bearer {alice_bundle['access_token']}"},
        )
        self.assertEqual(st_opt4, 200, opt4)
        self.assertEqual(opt4["publicKey"]["user"]["name"], "alice")
        self.assertEqual(len(opt4["publicKey"]["excludeCredentials"]), 1)

    def test_multi_user_strict_isolation_keys_devices_channels_history_and_media(self) -> None:
        """Admin and member accounts must never leak keys, devices, empty channels (e.g. portguard), history, or media across users."""
        alice, _, _ = self._register_admin_with_passkey("alice_iso")
        alice_hdr = {"Authorization": f"Bearer {alice['access_token']}"}

        # Register second user Bob
        self.svc.auth.set_allow_public_registration(True)
        st_opt, opt = self._req(
            "POST",
            "/api/app/auth/passkey/register/options",
            {"flow": "signup", "username": "bob_iso", "display_name": "Bob"},
        )
        self.assertEqual(st_opt, 200, opt)
        _, cose_b = _make_es256_keypair()
        cred_b = _build_registration_credential(
            rp_id="poster.example.com",
            origin="https://poster.example.com",
            challenge=opt["publicKey"]["challenge"],
            cred_id=secrets.token_bytes(32),
            cose_key=cose_b,
        )
        st_ver, bob = self._req(
            "POST",
            "/api/app/auth/passkey/register/verify",
            {"challenge_id": opt["challenge_id"], "name": "Bob iPhone", "credential": cred_b},
        )
        self.assertEqual(st_ver, 200, bob)
        bob_hdr = {"Authorization": f"Bearer {bob['access_token']}"}

        # 1. Keys isolation: Admin Alice must NOT see Bob's keys in /api/app/keys, /bootstrap, or /auth/me
        bob_key_token = bob["push_key"]
        for endpoint in ("/api/app/keys", "/api/app/bootstrap?include_feed=0", "/api/app/auth/me"):
            st, data = self._req("GET", endpoint, headers=alice_hdr)
            self.assertEqual(st, 200, (endpoint, data))
            items = data.get("items") if "items" in data else data.get("keys", [])
            tokens = {k["token"] for k in items}
            self.assertIn(alice["push_key"], tokens)
            self.assertNotIn(bob_key_token, tokens, f"{endpoint} leaked Bob's push key to Alice")

        # Bob creates and deletes his own secondary key; Alice cannot delete Bob's key via /api/app/keys/<id>
        st_new, bob_sec = self._req("POST", "/api/app/keys", {"name": "Bob Secondary"}, headers=bob_hdr)
        self.assertEqual(st_new, 200, bob_sec)
        st_forb, _ = self._req("DELETE", f"/api/app/keys/{bob_sec['id']}", headers=alice_hdr)
        self.assertEqual(st_forb, 403)
        st_del_ok, _ = self._req("DELETE", f"/api/app/keys/{bob_sec['id']}", headers=bob_hdr)
        self.assertEqual(st_del_ok, 200)
        # Bob cannot delete his own primary key
        bob_primary_id = bob["keys"][0]["id"]
        st_del_pri, _ = self._req("DELETE", f"/api/app/keys/{bob_primary_id}", headers=bob_hdr)
        self.assertEqual(st_del_pri, 400)

        # 2. Devices isolation: Alice sees only Alice's devices; Bob sees only Bob's devices
        st_da, dev_a = self._req(
            "POST",
            "/api/app/devices",
            {"channel_type": "app_session", "device_id": "dev-alice-1", "name": "Alice iPhone"},
            headers=alice_hdr,
        )
        self.assertEqual(st_da, 200, dev_a)
        st_db, dev_b = self._req(
            "POST",
            "/api/app/devices",
            {"channel_type": "app_session", "device_id": "dev-bob-1", "name": "Bob iPhone"},
            headers=bob_hdr,
        )
        self.assertEqual(st_db, 200, dev_b)

        st_la, list_a = self._req("GET", "/api/app/devices", headers=alice_hdr)
        self.assertEqual(st_la, 200)
        ids_a = {d["device_id"] for d in list_a["items"]}
        self.assertIn("dev-alice-1", ids_a)
        self.assertNotIn("dev-bob-1", ids_a)

        st_lb, list_b = self._req("GET", "/api/app/devices", headers=bob_hdr)
        self.assertEqual(st_lb, 200)
        ids_b = {d["device_id"] for d in list_b["items"]}
        self.assertIn("dev-bob-1", ids_b)
        self.assertNotIn("dev-alice-1", ids_b)

        # Admin Alice cannot pivot into Bob's mailbox by passing X-Poster-Key: bob_key_token
        self._req(
            "POST",
            "/api/v1/push",
            {"title": "Bob Secret Msg", "channel": "default", "notify": False},
            headers={"X-Poster-Key": bob_key_token},
        )
        st_pivot, pivot_msgs = self._req(
            "GET",
            "/api/app/messages",
            headers={**alice_hdr, "X-Poster-Key": bob_key_token},
        )
        self.assertEqual(st_pivot, 200)
        self.assertNotIn("Bob Secret Msg", [m["title"] for m in pivot_msgs["items"]])

        # 3. Empty channel isolation (portguard regression) & channel delete/clear isolation
        st_pg, _ = self._req(
            "POST",
            "/api/app/channels",
            {"id": "portguard", "name": "PortGuard", "icon": "🛡️"},
            headers=alice_hdr,
        )
        self.assertEqual(st_pg, 200)
        st_cb, chs_b = self._req("GET", "/api/app/channels", headers=bob_hdr)
        self.assertEqual(st_cb, 200)
        self.assertNotIn("portguard", {c["id"] for c in chs_b["items"]})
        st_ca, chs_a = self._req("GET", "/api/app/channels", headers=alice_hdr)
        self.assertEqual(st_ca, 200)
        self.assertIn("portguard", {c["id"] for c in chs_a["items"]})

        # Shared channel ops: both push messages + record view history; Alice deleting ops must NOT touch Bob
        st_p1, m1 = self._req(
            "POST",
            "/api/v1/push",
            {"title": "Alice Ops", "channel": "ops", "notify": False},
            headers={"X-Poster-Key": alice["push_key"]},
        )
        st_p2, m2 = self._req(
            "POST",
            "/api/v1/push",
            {"title": "Bob Ops", "channel": "ops", "notify": False},
            headers={"X-Poster-Key": bob_key_token},
        )
        self.assertEqual(st_p1, 200)
        self.assertEqual(st_p2, 200)
        self.svc.auth.record_view_history(
            int(bob["user"]["id"]),
            {
                "id": f"msg:{m2['message']['id']}",
                "message_id": int(m2["message"]["id"]),
                "kind": "message",
                "title": "Bob Ops",
                "channel": "ops",
            },
        )
        st_del_ch, _ = self._req("DELETE", "/api/app/channels/ops", headers=alice_hdr)
        self.assertEqual(st_del_ch, 200)
        st_bm, bob_msgs = self._req("GET", "/api/app/messages?channel=ops", headers=bob_hdr)
        self.assertEqual(st_bm, 200)
        self.assertEqual([m["title"] for m in bob_msgs["items"]], ["Bob Ops"])
        self.assertEqual(len(self.svc.auth.list_view_history(int(bob["user"]["id"]))), 1)

        # 4. Media ownership isolation: Alice uploads PNG -> Alice reads 200, Bob gets 403
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 48
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST",
            "/api/v1/media",
            body=png_bytes,
            headers={
                "Host": "poster.example.com",
                "X-Forwarded-Proto": "https",
                "Content-Type": "image/png",
                "Authorization": f"Bearer {alice['access_token']}",
            },
        )
        resp_up = conn.getresponse()
        up_data = json.loads(resp_up.read().decode("utf-8"))
        conn.close()
        self.assertEqual(resp_up.status, 200, up_data)
        media_url = up_data["url"]

        st_ma, _ = self._req("GET", media_url, headers=alice_hdr)
        self.assertEqual(st_ma, 200)
        st_mb, _ = self._req("GET", media_url, headers=bob_hdr)
        self.assertEqual(st_mb, 403)
        st_mb_key, _ = self._req("GET", media_url, headers={"X-Poster-Key": bob_key_token})
        self.assertEqual(st_mb_key, 403)


if __name__ == "__main__":
    unittest.main()

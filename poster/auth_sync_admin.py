"""User preferences, view history, incremental sync_events & admin management mixin."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Any

from .apple_auth import AppleAuthError, verify_apple_identity_token
from .db import PosterDB
from .device_models import normalize_device_name
from .webauthn import (
    WebAuthnError,
    b64url_decode,
    b64url_encode,
    verify_authentication_response,
    verify_registration_response,
)

from .auth import (
    SYNCABLE_PREFERENCE_KEYS,
    SYNC_EVENT_MAX_PER_USER,
    SYNC_EVENT_RETENTION_SECONDS,
    VIEW_HISTORY_MAX_ENTRIES,
)

class SyncAdminAuthMixin:
    def get_preferences(self, user_id: int) -> dict[str, Any]:
        uid = int(user_id)
        now = time.monotonic()
        with self._cache_lock:
            cached = self._prefs_cache.get(uid)
            if cached is not None and (now - cached[0]) < self._cache_ttl:
                return {"preferences": dict(cached[1]["preferences"]), "revs": dict(cached[1]["revs"])}
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT pref_key, value_json, rev, updated_at FROM user_preferences WHERE user_id=?",
                (uid,),
            ).fetchall()
            prefs: dict[str, Any] = {}
            revs: dict[str, int] = {}
            for r in rows:
                try:
                    prefs[str(r["pref_key"])] = json.loads(str(r["value_json"]))
                except Exception:
                    continue
                revs[str(r["pref_key"])] = int(r["rev"] or 1)
            snap = {"preferences": prefs, "revs": revs}
        with self._cache_lock:
            if len(self._prefs_cache) > 256:
                self._prefs_cache.clear()
            self._prefs_cache[uid] = (now, snap)
        return {"preferences": dict(prefs), "revs": dict(revs)}

    def patch_preferences(
        self,
        user_id: int,
        updates: dict[str, Any],
        *,
        origin_device_id: str = "",
    ) -> dict[str, Any]:
        if not isinstance(updates, dict):
            raise ValueError("preferences 须为 JSON 对象")
        clean_updates: dict[str, Any] = {}
        for k, v in updates.items():
            key = str(k).strip()
            if key not in SYNCABLE_PREFERENCE_KEYS:
                continue
            clean_updates[key] = v
        if not clean_updates:
            return self.get_preferences(user_id)

        now = time.time()
        changed: dict[str, Any] = {}
        with self.db.tx(write=True) as conn:
            for key, val in clean_updates.items():
                val_json = json.dumps(val, ensure_ascii=False, separators=(",", ":"))
                existing = conn.execute(
                    "SELECT value_json, rev FROM user_preferences WHERE user_id=? AND pref_key=?",
                    (int(user_id), key),
                ).fetchone()
                if existing and str(existing["value_json"]) == val_json:
                    continue
                next_rev = (int(existing["rev"]) + 1) if existing else 1
                conn.execute(
                    "INSERT INTO user_preferences(user_id, pref_key, value_json, rev, updated_at, updated_by_device) "
                    "VALUES (?,?,?,?,?,?) "
                    "ON CONFLICT(user_id, pref_key) DO UPDATE SET value_json=excluded.value_json, "
                    "rev=excluded.rev, updated_at=excluded.updated_at, updated_by_device=excluded.updated_by_device",
                    (int(user_id), key, val_json, next_rev, now, str(origin_device_id or "")[:80]),
                )
                changed[key] = val

        if changed:
            with self._cache_lock:
                self._prefs_cache.pop(int(user_id), None)
            self.append_sync_event(
                user_id=int(user_id),
                owner_key_id=0,
                entity_type="preference",
                entity_id="preferences",
                op="upsert",
                payload={"preferences": changed},
                origin_device_id=origin_device_id,
            )
        return self.get_preferences(user_id)

    def get_global_quiet_hours(self, user_id: int) -> tuple[bool, str, str]:
        prefs = self.get_preferences(user_id)["preferences"]
        enabled = bool(prefs.get("quiet_hours_enabled", False))
        start = str(prefs.get("quiet_hours_start") or "").strip()
        end = str(prefs.get("quiet_hours_end") or "").strip()
        return enabled, start, end

    def get_user_timezone(self, user_id: int) -> str:
        prefs = self.get_preferences(user_id)["preferences"]
        return str(prefs.get("timezone") or "").strip()[:64]

    # ------------------------------------------------------------------
    # Multi-Device Viewing History Sync
    # ------------------------------------------------------------------

    def list_view_history(self, user_id: int, limit: int = VIEW_HISTORY_MAX_ENTRIES) -> list[dict[str, Any]]:
        cap = max(1, min(VIEW_HISTORY_MAX_ENTRIES, int(limit)))
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT item_id AS id, message_id, kind, card_key, channel, title, subtitle, summary, image, starred, viewed_at, "
                "read_page, read_ratio, read_full_text, read_anchor, read_updated_at "
                "FROM user_view_history WHERE user_id=? ORDER BY viewed_at DESC LIMIT ?",
                (int(user_id), cap),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                item["starred"] = bool(r["starred"])
                item["read_page"] = int(r["read_page"] or 0)
                item["read_ratio"] = float(r["read_ratio"] or 0.0)
                item["read_full_text"] = bool(r["read_full_text"])
                item["read_anchor"] = str(r["read_anchor"] or "")
                item["read_updated_at"] = float(r["read_updated_at"] or 0.0)
                out.append(item)
            return out

    def record_view_history(
        self,
        user_id: int,
        item: dict[str, Any],
        *,
        origin_device_id: str = "",
    ) -> dict[str, Any]:
        kind = "live_card" if str(item.get("kind") or "") == "live_card" else "message"
        msg_id = int(item.get("message_id") or 0)
        card_key = str(item.get("card_key") or "").strip()[:80]
        item_id = str(item.get("id") or "").strip()
        if not item_id:
            item_id = f"card:{card_key}" if (kind == "live_card" and card_key) else f"msg:{msg_id}"
        if not item_id or item_id in ("msg:0", "card:"):
            raise ValueError("无效的查看历史条目")
        viewed_at = float(item.get("viewed_at") or time.time())
        has_progress = any(
            k in item and item[k] is not None
            for k in ("read_page", "read_ratio", "read_full_text", "read_anchor", "read_updated_at")
        )
        try:
            read_page = max(0, min(999, int(item.get("read_page") or 0)))
        except (TypeError, ValueError):
            read_page = 0
        try:
            read_ratio = round(max(0.0, min(1.0, float(item.get("read_ratio") or 0.0))), 4)
        except (TypeError, ValueError):
            read_ratio = 0.0
        read_full_text = bool(item.get("read_full_text", False))
        read_anchor = str(item.get("read_anchor") or "").strip()[:64]
        try:
            raw_read_ts = float(item.get("read_updated_at") or 0.0)
        except (TypeError, ValueError):
            raw_read_ts = 0.0
        read_updated_at = raw_read_ts if raw_read_ts > 0 else (viewed_at if has_progress else 0.0)
        record = {
            "id": item_id[:96],
            "message_id": msg_id,
            "kind": kind,
            "card_key": card_key,
            "channel": str(item.get("channel") or "")[:64],
            "title": str(item.get("title") or "")[:160],
            "subtitle": str(item.get("subtitle") or "")[:160],
            "summary": str(item.get("summary") or "")[:160],
            "image": str(item.get("image") or "")[:300],
            "starred": bool(item.get("starred", False)),
            "viewed_at": viewed_at,
            "read_page": read_page,
            "read_ratio": read_ratio,
            "read_full_text": read_full_text,
            "read_anchor": read_anchor,
            "read_updated_at": read_updated_at,
        }
        with self.db.tx(write=True) as conn:
            if has_progress:
                # 仅当新上报的 read_updated_at 不早于库中已有进度时间时才覆写，彻底防多端并发/乱序回退。
                progress_update = (
                    "read_page=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_page ELSE user_view_history.read_page END, "
                    "read_ratio=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_ratio ELSE user_view_history.read_ratio END, "
                    "read_full_text=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_full_text ELSE user_view_history.read_full_text END, "
                    "read_anchor=CASE WHEN excluded.read_updated_at >= user_view_history.read_updated_at "
                    "THEN excluded.read_anchor ELSE user_view_history.read_anchor END, "
                    "read_updated_at=MAX(user_view_history.read_updated_at, excluded.read_updated_at)"
                )
            else:
                progress_update = (
                    "read_page=user_view_history.read_page, read_ratio=user_view_history.read_ratio, "
                    "read_full_text=user_view_history.read_full_text, "
                    "read_anchor=user_view_history.read_anchor, read_updated_at=user_view_history.read_updated_at"
                )
            conn.execute(
                "INSERT INTO user_view_history(user_id, item_id, message_id, kind, card_key, channel, title, subtitle, summary, image, starred, viewed_at, read_page, read_ratio, read_full_text, read_anchor, read_updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(user_id, item_id) DO UPDATE SET "
                "message_id=excluded.message_id, kind=excluded.kind, card_key=excluded.card_key, channel=excluded.channel, "
                "title=excluded.title, subtitle=excluded.subtitle, summary=excluded.summary, image=excluded.image, "
                f"starred=excluded.starred, viewed_at=MAX(user_view_history.viewed_at, excluded.viewed_at), {progress_update}",
                (
                    int(user_id),
                    record["id"],
                    record["message_id"],
                    record["kind"],
                    record["card_key"],
                    record["channel"],
                    record["title"],
                    record["subtitle"],
                    record["summary"],
                    record["image"],
                    1 if record["starred"] else 0,
                    record["viewed_at"],
                    record["read_page"],
                    record["read_ratio"],
                    1 if record["read_full_text"] else 0,
                    record["read_anchor"],
                    record["read_updated_at"],
                ),
            )
            saved = conn.execute(
                "SELECT read_page, read_ratio, read_full_text, read_anchor, read_updated_at, viewed_at "
                "FROM user_view_history WHERE user_id=? AND item_id=?",
                (int(user_id), record["id"]),
            ).fetchone()
            if saved is not None:
                record["read_page"] = int(saved["read_page"] or 0)
                record["read_ratio"] = float(saved["read_ratio"] or 0.0)
                record["read_full_text"] = bool(saved["read_full_text"])
                record["read_anchor"] = str(saved["read_anchor"] or "")
                record["read_updated_at"] = float(saved["read_updated_at"] or 0.0)
                record["viewed_at"] = float(saved["viewed_at"])
            conn.execute(
                "DELETE FROM user_view_history WHERE user_id=? AND item_id NOT IN ("
                "SELECT item_id FROM user_view_history WHERE user_id=? ORDER BY viewed_at DESC LIMIT ?)",
                (int(user_id), int(user_id), VIEW_HISTORY_MAX_ENTRIES),
            )
        self.append_sync_event(
            user_id=int(user_id),
            owner_key_id=0,
            entity_type="view_history",
            entity_id=record["id"],
            op="upsert",
            payload={"item": record},
            origin_device_id=origin_device_id,
        )
        return record

    def remove_view_history(self, user_id: int, item_id: str, *, origin_device_id: str = "") -> bool:
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM user_view_history WHERE user_id=? AND item_id=?",
                (int(user_id), str(item_id)),
            )
            deleted = cur.rowcount > 0
        if deleted:
            self.append_sync_event(
                user_id=int(user_id),
                owner_key_id=0,
                entity_type="view_history",
                entity_id=str(item_id),
                op="delete",
                payload={"id": str(item_id)},
                origin_device_id=origin_device_id,
            )
        return deleted

    def clear_view_history(self, user_id: int, *, origin_device_id: str = "") -> int:
        with self.db.tx(write=True) as conn:
            cur = conn.execute("DELETE FROM user_view_history WHERE user_id=?", (int(user_id),))
            deleted = cur.rowcount
        self.append_sync_event(
            user_id=int(user_id),
            owner_key_id=0,
            entity_type="view_history",
            entity_id="all",
            op="clear",
            payload={},
            origin_device_id=origin_device_id,
        )
        return deleted

    def purge_view_history_for_message(self, message_id: int = 0, card_key: str = "") -> int:
        """删除消息或实时卡时级联清理服务端查看历史，防止其他设备拉回僵尸记录。"""
        mid = int(message_id or 0)
        ck = str(card_key or "").strip()
        if mid <= 0 and not ck:
            return 0
        with self.db.tx(write=True) as conn:
            if mid > 0 and ck:
                cur = conn.execute(
                    "DELETE FROM user_view_history WHERE message_id=? OR card_key=?",
                    (mid, ck),
                )
            elif mid > 0:
                cur = conn.execute("DELETE FROM user_view_history WHERE message_id=?", (mid,))
            else:
                cur = conn.execute("DELETE FROM user_view_history WHERE card_key=?", (ck,))
            return cur.rowcount

    def purge_view_history_for_channels(
        self,
        channel_ids: list[str],
        *,
        user_id: int | None = None,
        clear_messages: bool = True,
        clear_live_cards: bool = True,
    ) -> int:
        if not channel_ids or (not clear_messages and not clear_live_cards):
            return 0
        ph = ",".join("?" for _ in channel_ids)
        params: list[Any] = list(channel_ids)
        if clear_messages and clear_live_cards:
            kind_clause = ""
        elif clear_messages:
            kind_clause = " AND kind='message'"
        else:
            kind_clause = " AND kind='live_card'"
        user_clause = ""
        if user_id is not None and int(user_id) > 0:
            user_clause = " AND user_id=?"
            params.append(int(user_id))
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                f"DELETE FROM user_view_history WHERE channel IN ({ph}){kind_clause}{user_clause}",
                params,
            )
            return cur.rowcount

    # ------------------------------------------------------------------
    # Persistent Delta Sync Log (sync_events)
    # ------------------------------------------------------------------

    def latest_sync_seq(self, *, user_id: int | None = None, owner_key_id: int | None = None) -> int:
        with self.db.tx(write=False) as conn:
            if user_id and int(user_id) > 0:
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM sync_events WHERE user_id=? OR (user_id=0 AND entity_type='channel')",
                    (int(user_id),),
                ).fetchone()
            elif owner_key_id is not None and int(owner_key_id) > 0:
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) FROM sync_events WHERE owner_key_id=? OR (owner_key_id=0 AND entity_type='channel')",
                    (int(owner_key_id),),
                ).fetchone()
            else:
                row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM sync_events").fetchone()
            return int(row[0] if row else 0)

    def publish_sync_event(
        self,
        event_obj: dict[str, Any],
        *,
        user_id: int = 0,
        owner_key_id: int = 0,
    ) -> None:
        if self.hub is None or not event_obj:
            return
        uid = int(user_id or 0)
        oid = int(owner_key_id or 0)
        try:
            is_global_channel = (str(event_obj.get("entity_type") or "") == "channel" and uid == 0 and oid == 0)
            self.hub.publish(
                "sync_delta",
                event_obj,
                owner_key_id=(oid if oid > 0 else None),
                user_id=(uid if uid > 0 else None),
                broadcast=is_global_channel,
            )
        except Exception:
            pass

    def append_sync_event(
        self,
        *,
        user_id: int = 0,
        owner_key_id: int = 0,
        entity_type: str,
        entity_id: str,
        op: str,
        payload: dict[str, Any],
        origin_device_id: str = "",
        conn: Any = None,
        defer_publish: bool = False,
    ) -> Any:
        uid = int(user_id or 0)
        oid = int(owner_key_id or 0)
        if uid == 0 and oid > 0:
            uid = int(self.user_id_for_owner_key(oid) or 0)
        now = time.time()
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

        def _insert(c: Any) -> int:
            cur = c.execute(
                "INSERT INTO sync_events(user_id, owner_key_id, entity_type, entity_id, op, payload_json, origin_device_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    uid,
                    oid,
                    str(entity_type),
                    str(entity_id),
                    str(op),
                    payload_json,
                    str(origin_device_id or "")[:80],
                    now,
                ),
            )
            s = int(cur.lastrowid)
            if s % 50 == 0:
                c.execute(
                    "DELETE FROM sync_events WHERE created_at<?",
                    (now - SYNC_EVENT_RETENTION_SECONDS,),
                )
                if uid > 0:
                    c.execute(
                        "DELETE FROM sync_events WHERE user_id=? AND seq NOT IN ("
                        "SELECT seq FROM sync_events WHERE user_id=? ORDER BY seq DESC LIMIT ?)",
                        (uid, uid, SYNC_EVENT_MAX_PER_USER),
                    )
                elif oid > 0:
                    c.execute(
                        "DELETE FROM sync_events WHERE user_id=0 AND owner_key_id=? AND seq NOT IN ("
                        "SELECT seq FROM sync_events WHERE user_id=0 AND owner_key_id=? ORDER BY seq DESC LIMIT ?)",
                        (oid, oid, SYNC_EVENT_MAX_PER_USER),
                    )
            return s

        if conn is not None:
            seq = _insert(conn)
        else:
            with self.db.tx(write=True) as c:
                seq = _insert(c)

        event_obj = {
            "seq": seq,
            "entity_type": str(entity_type),
            "entity_id": str(entity_id),
            "op": str(op),
            "payload": payload,
            "origin_device_id": str(origin_device_id or ""),
            "created_at": now,
        }
        if defer_publish:
            return seq, event_obj, uid, oid
        self.publish_sync_event(event_obj, user_id=uid, owner_key_id=oid)
        return seq

    def get_sync_delta(
        self,
        *,
        since_seq: int,
        user_id: int | None = None,
        owner_key_id: int | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        cap = max(1, min(500, int(limit)))
        since = max(0, int(since_seq))
        with self.db.tx(write=False) as conn:
            if user_id and int(user_id) > 0:
                where = "(user_id=? OR (user_id=0 AND entity_type='channel'))"
                params: list[Any] = [int(user_id)]
            elif owner_key_id is not None and int(owner_key_id) > 0:
                where = "(owner_key_id=? OR (owner_key_id=0 AND entity_type='channel'))"
                params = [int(owner_key_id)]
            else:
                where = "1=1"
                params = []

            bounds = conn.execute(
                f"SELECT COALESCE(MIN(seq), 0) AS min_seq, COALESCE(MAX(seq), 0) AS max_seq FROM sync_events WHERE {where}",
                params,
            ).fetchone()
            min_seq = int(bounds["min_seq"] or 0)
            latest_seq = int(bounds["max_seq"] or 0)

            if since > 0 and min_seq > 0 and since < min_seq - 1:
                return {
                    "events": [],
                    "latest_seq": latest_seq,
                    "min_seq": min_seq,
                    "reset_required": True,
                    "has_more": False,
                }

            rows = conn.execute(
                f"SELECT seq, entity_type, entity_id, op, payload_json, origin_device_id, created_at "
                f"FROM sync_events WHERE {where} AND seq>? ORDER BY seq ASC LIMIT ?",
                params + [since, cap + 1],
            ).fetchall()

        has_more = len(rows) > cap
        rows = rows[:cap]
        events = []
        for r in rows:
            try:
                payload = json.loads(str(r["payload_json"] or "{}"))
            except Exception:
                payload = {}
            events.append({
                "seq": int(r["seq"]),
                "entity_type": str(r["entity_type"]),
                "entity_id": str(r["entity_id"]),
                "op": str(r["op"]),
                "payload": payload,
                "origin_device_id": str(r["origin_device_id"] or ""),
                "created_at": float(r["created_at"] or 0),
            })

        return {
            "events": events,
            "latest_seq": latest_seq,
            "min_seq": min_seq,
            "reset_required": False,
            "has_more": has_more,
        }

    # ------------------------------------------------------------------
    # Admin Console Management APIs
    # ------------------------------------------------------------------

    def admin_overview(self) -> dict[str, Any]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            users_total = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
            users_active = int(conn.execute("SELECT COUNT(*) FROM users WHERE status='active'").fetchone()[0])
            admins_active = int(
                conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").fetchone()[0]
            )
            passkeys_total = int(conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0])
            sessions_active = int(
                conn.execute("SELECT COUNT(*) FROM user_sessions WHERE revoked_at=0 AND expires_at>?", (now,)).fetchone()[0]
            )
            invites_active = int(
                conn.execute(
                    "SELECT COUNT(*) FROM auth_invites WHERE used_at=0 AND expires_at>? AND purpose!='bind_passkey'",
                    (now,),
                ).fetchone()[0]
            )
            keys_total = int(conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0])
            devices_active = int(conn.execute("SELECT COUNT(*) FROM devices WHERE active=1").fetchone()[0])
            e2e_ready_devices = int(
                conn.execute(
                    "SELECT COUNT(*) FROM devices WHERE active=1 AND channel_type='apns' AND COALESCE(enc_pub_key, '') != ''"
                ).fetchone()[0]
            )
            outbox_pending = int(
                conn.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status IN ('pending', 'processing')").fetchone()[0]
            )
            outbox_failed_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM delivery_outbox WHERE status='failed' AND updated_at >= ?", (now - 86400.0,)
                ).fetchone()[0]
            )
            messages_total = int(conn.execute("SELECT COUNT(*) FROM messages WHERE kind='message'").fetchone()[0])
            live_cards_total = int(conn.execute("SELECT COUNT(*) FROM messages WHERE kind='live_card'").fetchone()[0])
            channels_total = int(conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0])
        return {
            "users_total": users_total,
            "users_active": users_active,
            "admins_active": admins_active,
            "passkeys_total": passkeys_total,
            "sessions_active": sessions_active,
            "invites_active": invites_active,
            "keys_total": keys_total,
            "devices_active": devices_active,
            "e2e_ready_devices": e2e_ready_devices,
            "outbox_pending": outbox_pending,
            "outbox_failed_24h": outbox_failed_24h,
            "messages_total": messages_total,
            "live_cards_total": live_cards_total,
            "channels_total": channels_total,
        }

    def list_users_with_stats(self) -> list[dict[str, Any]]:
        now = time.time()
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                """
                SELECT
                    u.id, u.username, u.display_name, u.role, u.status, u.created_at, u.updated_at,
                    (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count,
                    (SELECT COUNT(*) FROM user_sessions s WHERE s.user_id = u.id AND s.revoked_at = 0 AND s.expires_at > ?) AS active_session_count,
                    (SELECT COUNT(*) FROM push_keys k WHERE k.user_id = u.id) AS key_count,
                    (SELECT COUNT(*) FROM devices d JOIN push_keys k ON d.owner_key_id = k.id WHERE k.user_id = u.id AND d.active = 1) AS device_count,
                    (SELECT MAX(last_seen_at) FROM user_sessions s WHERE s.user_id = u.id) AS last_active_at
                FROM users u
                ORDER BY u.id ASC
                """,
                (now,),
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "id": int(r["id"]),
                    "username": str(r["username"]),
                    "display_name": str(r["display_name"] or r["username"]),
                    "role": str(r["role"] or "member"),
                    "status": str(r["status"] or "active"),
                    "passkey_count": int(r["passkey_count"] or 0),
                    "active_session_count": int(r["active_session_count"] or 0),
                    "key_count": int(r["key_count"] or 0),
                    "device_count": int(r["device_count"] or 0),
                    "last_active_at": float(r["last_active_at"] or 0),
                    "created_at": float(r["created_at"] or 0),
                    "updated_at": float(r["updated_at"] or 0),
                })
            return out

    def update_user(
        self,
        user_id: int,
        *,
        role: str | None = None,
        status: str | None = None,
        display_name: str | None = None,
        actor_user_id: int | None = None,
    ) -> dict[str, Any] | None:
        uid = int(user_id)
        now = time.time()
        revoke_all = False
        bump_ver = False
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                return None
            cur_role = str(row["role"] or "member")
            cur_status = str(row["status"] or "active")
            cur_display = str(row["display_name"] or row["username"])

            next_role = cur_role
            if role is not None:
                clean_role = str(role).strip().lower()
                if clean_role not in {"admin", "member"}:
                    raise ValueError("角色仅支持 admin 或 member")
                next_role = clean_role

            next_status = cur_status
            if status is not None:
                clean_status = str(status).strip().lower()
                if clean_status not in {"active", "disabled"}:
                    raise ValueError("状态仅支持 active 或 disabled")
                next_status = clean_status

            next_display = cur_display
            if display_name is not None:
                trimmed = str(display_name).strip()[:48]
                if not trimmed:
                    raise ValueError("展示名不能为空")
                next_display = trimmed

            if actor_user_id is not None and int(actor_user_id) == uid:
                if next_role != cur_role or next_status == "disabled":
                    raise ValueError("不能降级或停用当前登录的管理员账号")

            losing_admin = (cur_role == "admin" and cur_status == "active") and (
                next_role != "admin" or next_status != "active"
            )
            if losing_admin:
                active_admins = int(
                    conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").fetchone()[0]
                )
                if active_admins <= 1:
                    raise ValueError("系统至少需要保留一名启用中的管理员")

            if next_status == "disabled" and cur_status != "disabled":
                revoke_all = True
                bump_ver = True
            elif next_role != cur_role:
                bump_ver = True

            next_ver = int(row["token_version"] or 1) + (1 if bump_ver else 0)
            conn.execute(
                "UPDATE users SET role=?, status=?, display_name=?, token_version=?, updated_at=? WHERE id=?",
                (next_role, next_status, next_display, next_ver, now, uid),
            )
            updated = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

        if revoke_all:
            self.revoke_all_user_sessions(uid)
        else:
            self.invalidate_user_cache(uid)
        return self.public_user(self._user_row_to_dict(updated))

    def delete_user(self, user_id: int, *, actor_user_id: int | None = None) -> bool:
        uid = int(user_id)
        if actor_user_id is not None and int(actor_user_id) == uid:
            raise ValueError("不能删除当前登录的管理员账号")
        return self._purge_user(uid)

    def delete_self_account(self, user_id: int) -> bool:
        """账号持有人自助注销：删除本人账号及其全部数据。

        与管理员删除不同：允许删除自己，也允许删除服务器上最后一名管理员
        （删空后服务器回到「尚未初始化」状态，可重新注册）。
        """
        return self._purge_user(int(user_id), allow_last_admin=True)

    def _purge_user(self, uid: int, *, allow_last_admin: bool = False) -> bool:
        uid = int(uid)
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            if not row:
                return False
            if not allow_last_admin and str(row["role"]) == "admin" and str(row["status"]) == "active":
                active_admins = int(
                    conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND status='active'").fetchone()[0]
                )
                if active_admins <= 1:
                    raise ValueError("不能删除最后一名管理员")
            sids = [
                str(r["id"])
                for r in conn.execute("SELECT id FROM user_sessions WHERE user_id=? AND revoked_at=0", (uid,)).fetchall()
            ]
            key_ids = [
                int(r["id"])
                for r in conn.execute("SELECT id FROM push_keys WHERE user_id=?", (uid,)).fetchall()
            ]
            conn.execute("DELETE FROM passkeys WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM apple_identities WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM user_sessions WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM user_preferences WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM user_view_history WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM sync_events WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM auth_challenges WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM auth_codes WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM auth_invites WHERE target_user_id=?", (uid,))
            for kid in key_ids:
                msg_ids = [
                    int(r[0])
                    for r in conn.execute("SELECT id FROM messages WHERE owner_key_id=?", (kid,)).fetchall()
                ]
                conn.execute("DELETE FROM messages WHERE owner_key_id=?", (kid,))
                for mid in msg_ids:
                    conn.execute("DELETE FROM messages_fts WHERE rowid=?", (mid,))
                for table in ("card_history", "devices", "live_activity_tokens", "media_owners", "scheduled_pushes"):
                    conn.execute(f"DELETE FROM {table} WHERE owner_key_id=?", (kid,))
                conn.execute("DELETE FROM channels WHERE owner_key_id=? AND id != 'default'", (kid,))
                conn.execute("DELETE FROM push_keys WHERE id=?", (kid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
        self.invalidate_user_cache(uid)
        self._notify_keys_changed()
        for sid in sids:
            self._notify_session_revoked(uid, sid)
        return True

    def list_all_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        now = time.time()
        cap = max(1, min(300, int(limit)))
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.user_id, u.username, u.display_name, u.role,
                       s.auth_method, s.device_name, s.device_id, s.ip, s.created_at, s.last_seen_at, s.expires_at
                FROM user_sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.revoked_at = 0 AND s.expires_at > ?
                ORDER BY s.last_seen_at DESC
                LIMIT ?
                """,
                (now, cap),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["device_name"] = normalize_device_name(str(item.get("device_name") or ""))
                out.append(item)
            return out

    def admin_revoke_session(self, session_id: str) -> bool:
        now = time.time()
        sid = str(session_id or "").strip()
        if not sid:
            return False
        with self.db.tx(write=True) as conn:
            row = conn.execute("SELECT user_id, device_id FROM user_sessions WHERE id=? AND revoked_at=0", (sid,)).fetchone()
            if not row:
                return False
            uid = int(row["user_id"])
            did = str(row["device_id"] or "")
            conn.execute("UPDATE user_sessions SET revoked_at=? WHERE id=?", (now, sid))
            self._mark_app_session_device_offline_tx(conn, uid, did, now)
        self.invalidate_session_cache(sid)
        self._notify_session_revoked(uid, sid)
        return True

    def cleanup_duplicate_sessions(self, *, keep_session_id: str = "") -> int:
        """按 (user_id, device_id) 与 (user_id, device_name) 清理重复活跃会话，仅保留最新一条及当前会话。"""
        now = time.time()
        revoked: list[tuple[int, str]] = []
        with self.db.tx(write=True) as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, device_name, device_id, last_seen_at
                FROM user_sessions
                WHERE revoked_at = 0 AND expires_at > ?
                ORDER BY last_seen_at DESC, created_at DESC
                """,
                (now,),
            ).fetchall()
            seen_keys: set[tuple[int, str, str]] = set()
            for r in rows:
                sid = str(r["id"])
                uid = int(r["user_id"])
                did = str(r["device_id"] or "").strip()
                dname = str(r["device_name"] or "").strip()
                group_key = (uid, "did", did) if did else (uid, "name", dname or "unknown")
                if sid == keep_session_id:
                    seen_keys.add(group_key)
                    continue
                if group_key in seen_keys:
                    conn.execute("UPDATE user_sessions SET revoked_at=? WHERE id=?", (now, sid))
                    revoked.append((uid, sid))
                else:
                    seen_keys.add(group_key)
        for uid, sid in revoked:
            self.invalidate_session_cache(sid)
            self._notify_session_revoked(uid, sid)
        return len(revoked)

    def revoke_invite(self, invite_id: str) -> bool:
        now = time.time()
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "UPDATE auth_invites SET used_at=? WHERE id=? AND used_at=0",
                (now, str(invite_id or "").strip()),
            )
            return cur.rowcount > 0

"""Device registration (Web Push / APNs / app_session), HPKE key binding & cleanup mixin."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import socket
import threading
import time
from typing import Any
import urllib.parse
try:
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None  # type: ignore[assignment]

from .apns import (
    APNsConfig,
    close_apns_clients,
    normalize_apns_env,
    normalize_apns_token,
    redact_apns_payload_for_relay,
    send_apns_push,
)
from .auth import AuthManager
from .db import PosterDB
from .device_models import is_specific_device_name, normalize_device_name
from .hpke_crypto import (
    HPKE_ALG_ID,
    encrypt_apns_alert_payload,
    normalize_e2e_key_id,
    normalize_e2e_public_key,
)
from .outbound import request_pinned, validate_outbound_port
from .schema import (
    HHMM_RE as _HHMM_RE,
    LEVEL_TO_URGENCY,
    LIMITS,
    NUM_RE as _NUM_RE,
    PUSH_SCHEMA_V1,
    SAFE_SLUG_RE as _SAFE_SLUG_RE,
    VALID_LEVELS,
    VALID_TONES,
    allow_private_outbound as _allow_private_outbound,
    append_timeline_entries as _append_timeline_entries,
    build_apns_payload,
    build_live_activity_payload,
    surface_state_hash,
    build_web_push_payload,
    derive_summary as _derive_summary,
    is_forbidden_ip as _is_forbidden_ip,
    normalize_actions as _normalize_actions,
    normalize_bilingual_block as _normalize_bilingual_block,
    normalize_blocks as _normalize_blocks,
    normalize_single_block as _normalize_single_block,
    VALID_LOG_LEVELS as _VALID_LOG_LEVELS,
    VALID_STATUS_POINTS as _VALID_STATUS_POINTS,
    normalize_channel_icon as _normalize_channel_icon,
    normalize_gallery_images as _normalize_gallery_images,
    normalize_html_block as _normalize_html_block,
    normalize_level as _normalize_level,
    normalize_meta as _normalize_meta,
    normalize_metrics_items as _normalize_metrics_items,
    normalize_progress_block as _normalize_progress_block,
    normalize_push_payload,
    normalize_slug as _normalize_slug,
    normalize_tags as _normalize_tags,
    normalize_thread as _normalize_thread,
    normalize_timeline_items as _normalize_timeline_items,
    normalize_tone as _normalize_tone,
    resolve_body_field as _resolve_body_field,
    safe_http_url as _safe_http_url,
    safe_media_url as _safe_media_url,
    sanitize_multiline as _sanitize_multiline,
    sanitize_single_line as _sanitize_single_line,
    strip_markdown as _strip_markdown,
    to_bool as _to_bool,
    to_int as _to_int,
    to_scalar_str as _to_scalar_str,
    to_str_list as _to_str_list,
)
from .webpush import is_valid_vapid_subject, send_web_push

logger = logging.getLogger("poster.service")

_MAX_BODY_CHARS = LIMITS["body"]
_KEY_LAST_USED_FLUSH_INTERVAL = 60.0
_DNS_CACHE_TTL = 300.0
_DNS_CACHE_LOCK = threading.Lock()
_DNS_SAFE_HOST_CACHE: dict[tuple[str, int], float] = {}
_MEDIA_REF_RE = re.compile(r"/media/([a-f0-9]{16,64}\.(?:png|jpe?g|webp|gif|avif))")

# 定时任务两阶段投递：先认领为 processing，再投递、回写终态；last_error 暂存认领时间戳。
_SCHED_CLAIM_PREFIX = "processing:"
_STALE_PROCESSING_SECONDS = 60.0
# 撤销会话：按令牌 exp 过滤、按保留期清理，后台循环定期执行。
_REVOKED_RETENTION_DAYS = 90.0
_REVOKED_PRUNE_INTERVAL = 3600.0
_REVOKED_EXP_COLUMNS = ("exp", "expires_at", "exp_at")


_LITE_V2_PREVIEW_TYPES = frozenset({"hero_kpi", "rings", "stat_grid", "status_strip", "gauge", "bar_stack"})



class DevicesServiceMixin:
    def register_device(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        ch_type = str(payload.get("channel_type") or "").strip().lower()
        if ch_type == "apns" or (not ch_type and payload.get("apns_token")):
            return self._register_apns_device(payload, owner_key_id=owner)
        if ch_type == "app_session":
            return self._register_app_session_device(payload, owner_key_id=owner)

        sub = payload.get("subscription") if isinstance(payload.get("subscription"), dict) else payload
        endpoint = _safe_http_url(sub.get("endpoint"))
        keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
        p256dh = str(keys.get("p256dh") or payload.get("p256dh") or "").strip()
        auth = str(keys.get("auth") or payload.get("auth") or "").strip()
        if not endpoint or not p256dh or not auth:
            raise ValueError("无效的 Web Push 订阅参数")
        name = str(payload.get("name") or "当前设备").strip()[:60] or "当前设备"
        platform = str(payload.get("platform") or "").strip()[:48]
        device_id = str(payload.get("device_id") or "").strip()[:80]
        has_subs = "subscribed_channels" in payload
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id, owner_key_id, subscribed_channels, device_id FROM devices WHERE endpoint=?",
                (endpoint,),
            ).fetchone()
            if existing and int(existing["owner_key_id"] or 0) != owner:
                raise ValueError("该推送端点已属于其他信箱，不能跨信箱绑定")
            if existing:
                dev_id = existing["id"]
                eff_subs = channels_str if has_subs else existing["subscribed_channels"]
                eff_did = device_id or str(existing["device_id"] or "")
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, p256dh=?, auth=?, channel_type='webpush', "
                    "device_id=?, subscribed_channels=?, active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (name, platform, p256dh, auth, eff_did, eff_subs, now, dev_id),
                )
            else:
                dev_id = "dev_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                    "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, muted, active, "
                    "created_at, last_seen_at) "
                    "VALUES (?,?,?,?,?,?,?,'webpush','','','','',?,?,0,1,?,?)",
                    (dev_id, owner, name, platform, endpoint, p256dh, auth, device_id, channels_str, now, now),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _register_app_session_device(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        device_id = str(payload.get("device_id") or "").strip()[:80]
        if not device_id:
            raise ValueError("登记应用设备缺少 device_id")
        name = normalize_device_name(str(payload.get("name") or ""), fallback="Poster 设备")[:60] or "Poster 设备"
        platform = str(payload.get("platform") or "iOS").strip()[:48] or "iOS"
        app_version = str(payload.get("app_version") or "").strip()[:48]
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        endpoint = f"app://{owner}/{device_id}"
        now = time.time()
        with self.db.tx(write=True) as conn:
            # 若同一设备已登记 APNs，仅刷新在线状态与元信息，绝不降级 APNs 通道；
            # 若历史遗留同 device_id 多条记录，优先匹配 production，避免误绑到旧 sandbox 僵尸记录。
            existing_apns = conn.execute(
                "SELECT id FROM devices WHERE owner_key_id=? AND channel_type='apns' AND device_id=? "
                "ORDER BY CASE WHEN apns_env='production' THEN 0 ELSE 1 END, last_seen_at DESC LIMIT 1",
                (owner, device_id),
            ).fetchone()
            if existing_apns:
                dev_id = str(existing_apns["id"])
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, bundle_id=CASE WHEN ?!='' THEN ? ELSE bundle_id END, "
                    "app_version=CASE WHEN ?!='' THEN ? ELSE app_version END, active=1, last_seen_at=? WHERE id=?",
                    (name, platform, bundle_id, bundle_id, app_version, app_version, now, dev_id),
                )
            else:
                existing = conn.execute(
                    "SELECT id, owner_key_id FROM devices WHERE endpoint=? OR (owner_key_id=? AND channel_type='app_session' AND device_id=?)",
                    (endpoint, owner, device_id),
                ).fetchone()
                if existing and int(existing["owner_key_id"] or 0) != owner:
                    raise ValueError("该设备已属于其他信箱")
                if existing:
                    dev_id = str(existing["id"])
                    conn.execute(
                        "UPDATE devices SET name=?, platform=?, bundle_id=CASE WHEN ?!='' THEN ? ELSE bundle_id END, "
                        "app_version=CASE WHEN ?!='' THEN ? ELSE app_version END, active=1, last_seen_at=?, last_error='' WHERE id=?",
                        (name, platform, bundle_id, bundle_id, app_version, app_version, now, dev_id),
                    )
                else:
                    dev_id = "app_" + secrets.token_hex(6)
                    conn.execute(
                        "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                        "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, muted, active, "
                        "created_at, last_seen_at) "
                        "VALUES (?,?,?,?,?,'','','app_session','','',?,?,?,'',0,1,?,?)",
                        (dev_id, owner, name, platform, endpoint, bundle_id, app_version, device_id, now, now),
                    )
            self._cleanup_stale_same_name_app_sessions_tx(conn, owner, name, device_id, dev_id, now)
            if device_id and is_specific_device_name(name):
                conn.execute(
                    "UPDATE user_sessions SET device_name=? WHERE device_id=? AND revoked_at=0 AND device_name!=?",
                    (name, device_id, name),
                )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    @staticmethod
    def _cleanup_stale_same_name_app_sessions_tx(
        conn, owner: int, name: str, current_device_id: str, keep_id: str, now: float
    ) -> None:
        """同信箱同名设备升级/重装生成新 device_id 后，自动清理已无活跃会话或超 24h 未心跳的旧版 app_session 幽灵记录。"""
        clean_name = str(name or "").strip()
        if not clean_name:
            return
        candidates = conn.execute(
            "SELECT id, device_id, last_seen_at FROM devices "
            "WHERE owner_key_id=? AND channel_type='app_session' AND name=? AND id!=?",
            (int(owner), clean_name, str(keep_id)),
        ).fetchall()
        for c in candidates:
            cid = str(c["id"])
            cdid = str(c["device_id"] or "")
            if cdid == current_device_id:
                continue
            last_seen = float(c["last_seen_at"] or 0)
            has_live_sess = bool(
                cdid
                and conn.execute(
                    "SELECT 1 FROM user_sessions WHERE device_id=? AND revoked_at=0 AND expires_at>? LIMIT 1",
                    (cdid, now),
                ).fetchone()
            )
            if (not has_live_sess) or (last_seen > 0 and (now - last_seen) > 86400):
                conn.execute("DELETE FROM devices WHERE id=?", (cid,))

    def _register_apns_device(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        apns_token = normalize_apns_token(str(payload.get("apns_token") or ""))
        apns_env = normalize_apns_env(str(payload.get("apns_env") or ""), default=self._apns_config.default_env)
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        app_version = str(payload.get("app_version") or "").strip()[:48]
        name = normalize_device_name(str(payload.get("name") or ""), fallback="iPhone")[:60] or "iPhone"
        platform = str(payload.get("platform") or "iOS").strip()[:48] or "iOS"
        device_id = str(payload.get("device_id") or "").strip()[:80]
        has_subs = "subscribed_channels" in payload
        channels_str = ",".join(_to_str_list(payload.get("subscribed_channels")))
        has_enc_key = "enc_pub_key" in payload
        enc_pub_key = normalize_e2e_public_key(str(payload.get("enc_pub_key") or "")) if has_enc_key else ""
        enc_key_id = normalize_e2e_key_id(str(payload.get("enc_key_id") or "")) if has_enc_key else ""
        enc_alg = str(payload.get("enc_alg") or HPKE_ALG_ID).strip()[:48] if enc_pub_key else ""
        if enc_pub_key and not enc_key_id:
            enc_key_id = hashlib.sha256(enc_pub_key.encode("ascii")).hexdigest()[:12]
        if enc_pub_key and enc_alg != HPKE_ALG_ID:
            raise ValueError(f"不支持的设备加密算法：{enc_alg}")
        endpoint = f"apns://{apns_env}/{apns_token}"
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id, owner_key_id, subscribed_channels, device_id, enc_pub_key, enc_key_id, enc_alg FROM devices "
                "WHERE endpoint=? OR (channel_type='apns' AND apns_token=?)",
                (endpoint, apns_token),
            ).fetchone()
            if existing and int(existing["owner_key_id"] or 0) != owner:
                raise ValueError("该 APNs token 已属于其他信箱，不能跨信箱绑定")
            if not existing and device_id:
                # 同一台设备之前仅以 app_session 在线登记过时，原地升级为 apns 通道避免产生重复记录。
                existing = conn.execute(
                    "SELECT id, owner_key_id, subscribed_channels, device_id, enc_pub_key, enc_key_id, enc_alg FROM devices "
                    "WHERE owner_key_id=? AND channel_type='app_session' AND device_id=?",
                    (owner, device_id),
                ).fetchone()
            if existing:
                dev_id = existing["id"]
                eff_subs = channels_str if has_subs else existing["subscribed_channels"]
                eff_did = device_id or str(existing["device_id"] or "")
                eff_pub = enc_pub_key if has_enc_key else str(existing["enc_pub_key"] or "")
                eff_kid = enc_key_id if has_enc_key else str(existing["enc_key_id"] or "")
                eff_alg = enc_alg if has_enc_key else str(existing["enc_alg"] or "")
                conn.execute(
                    "UPDATE devices SET name=?, platform=?, endpoint=?, p256dh='', auth='', channel_type='apns', "
                    "apns_token=?, apns_env=?, bundle_id=?, app_version=?, device_id=?, subscribed_channels=?, "
                    "enc_pub_key=?, enc_key_id=?, enc_alg=?, active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (
                        name, platform, endpoint, apns_token, apns_env, bundle_id, app_version,
                        eff_did, eff_subs, eff_pub, eff_kid, eff_alg, now, dev_id,
                    ),
                )
            else:
                eff_subs = channels_str
                inherited_muted = 0
                eff_pub = enc_pub_key
                eff_kid = enc_key_id
                eff_alg = enc_alg
                if device_id:
                    prev_same_dev = conn.execute(
                        "SELECT subscribed_channels, muted, enc_pub_key, enc_key_id, enc_alg FROM devices "
                        "WHERE owner_key_id=? AND channel_type='apns' AND device_id=? "
                        "ORDER BY last_seen_at DESC LIMIT 1",
                        (owner, device_id),
                    ).fetchone()
                    if prev_same_dev:
                        if not has_subs:
                            eff_subs = str(prev_same_dev["subscribed_channels"] or "")
                        inherited_muted = int(prev_same_dev["muted"] or 0)
                        if not has_enc_key and prev_same_dev["enc_pub_key"]:
                            eff_pub = str(prev_same_dev["enc_pub_key"] or "")
                            eff_kid = str(prev_same_dev["enc_key_id"] or "")
                            eff_alg = str(prev_same_dev["enc_alg"] or "")
                eff_did = device_id
                dev_id = "apns_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO devices(id, owner_key_id, name, platform, endpoint, p256dh, auth, channel_type, "
                    "apns_token, apns_env, bundle_id, app_version, device_id, subscribed_channels, "
                    "enc_pub_key, enc_key_id, enc_alg, muted, active, created_at, last_seen_at) "
                    "VALUES (?,?,?,?,?,'','','apns',?,?,?,?,?,?,?,?,?,?,1,?,?)",
                    (
                        dev_id, owner, name, platform, endpoint, apns_token, apns_env, bundle_id, app_version,
                        device_id, eff_subs, eff_pub, eff_kid, eff_alg, inherited_muted, now, now,
                    ),
                )
            if eff_did:
                # 同一信箱同一物理设备（device_id）换发新 APNs 令牌或切换环境（sandbox <-> production）后，
                # 立即清理旧 APNs 与占位 app_session 记录，防止旧令牌黑洞堆积与重复投递。
                conn.execute(
                    "DELETE FROM devices WHERE owner_key_id=? AND device_id=? "
                    "AND channel_type IN ('apns', 'app_session') AND id!=?",
                    (owner, eff_did, dev_id),
                )
                if is_specific_device_name(name):
                    conn.execute(
                        "UPDATE user_sessions SET device_name=? WHERE device_id=? AND revoked_at=0 AND device_name!=?",
                        (name, eff_did, name),
                    )
            row = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(row)

    def _sanitize_device(self, row: dict[str, Any]) -> dict[str, Any]:
        ch_type = str(row.get("channel_type") or "webpush")
        apns_env = str(row.get("apns_env") or "") if ch_type == "apns" else ""
        apns_token = str(row.get("apns_token") or "") if ch_type == "apns" else ""
        if ch_type == "apns":
            endpoint_host = f"apns.{apns_env or 'production'}"
        elif ch_type == "app_session":
            endpoint_host = "app.sse"
        else:
            endpoint_host = urllib.parse.urlsplit(row["endpoint"]).netloc
        now = time.time()
        last_seen = float(row.get("last_seen_at") or 0)
        is_active = bool(row["active"])
        # app_session 仅在 10 分钟内有心跳视为真实在线，避免离线数天的旧版设备仍显示绿色“在线”。
        if ch_type == "app_session":
            is_online = is_active and last_seen > 0 and (now - last_seen) <= 600
        else:
            is_online = is_active and last_seen > 0 and (now - last_seen) <= 600
        return {
            "id": row["id"],
            "name": normalize_device_name(str(row["name"] or ""), fallback=str(row["name"] or "")),
            "platform": row["platform"],
            "channel_type": ch_type,
            "apns_env": apns_env,
            "app_version": str(row.get("app_version") or ""),
            "device_id": str(row.get("device_id") or ""),
            "token_suffix": apns_token[-8:] if apns_token else "",
            "e2e_enabled": bool(row.get("enc_pub_key")) if ch_type == "apns" else False,
            "enc_key_id": str(row.get("enc_key_id") or "") if ch_type == "apns" else "",
            "endpoint_host": endpoint_host,
            "subscribed_channels": _to_str_list(row["subscribed_channels"]),
            "muted": bool(row["muted"]),
            "active": is_active,
            "online": is_online,
            "created_at": row["created_at"],
            "last_seen_at": row["last_seen_at"],
            "last_push_ok_at": float(row.get("last_push_ok_at") or 0),
            "last_push_error_at": float(row.get("last_push_error_at") or 0),
            "last_push_status": str(row.get("last_push_status") or ""),
            "last_error": row["last_error"],
            "push_sent_count": int(row.get("push_sent_count") or 0),
            "push_failed_count": int(row.get("push_failed_count") or 0),
            "apns_sent_count": int(row.get("push_sent_count") or 0) if ch_type == "apns" else 0,
            "apns_failed_count": int(row.get("push_failed_count") or 0) if ch_type == "apns" else 0,
        }

    def prune_stale_devices(self, *, owner_key_id: int | None = None, max_idle_seconds: float = 86400.0) -> int:
        """清理已失效设备以及超过 max_idle_seconds 未心跳（或无活跃会话）的旧 app_session 记录。"""
        now = time.time()
        cutoff = now - max(300.0, float(max_idle_seconds))
        clause = "" if owner_key_id is None else " WHERE owner_key_id=?"
        params: tuple[Any, ...] = () if owner_key_id is None else (int(owner_key_id),)
        removed = 0
        with self.db.tx(write=True) as conn:
            rows = conn.execute("SELECT id, channel_type, device_id, active, last_seen_at FROM devices" + clause, params).fetchall()
            for r in rows:
                did = str(r["id"])
                ch = str(r["channel_type"] or "")
                dev_id = str(r["device_id"] or "")
                active = int(r["active"] or 0)
                last_seen = float(r["last_seen_at"] or 0)
                should_drop = (active == 0)
                if not should_drop and ch == "app_session":
                    has_sess = bool(
                        dev_id
                        and conn.execute(
                            "SELECT 1 FROM user_sessions WHERE device_id=? AND revoked_at=0 AND expires_at>? LIMIT 1",
                            (dev_id, now),
                        ).fetchone()
                    )
                    if (not has_sess) or (last_seen > 0 and last_seen < cutoff):
                        should_drop = True
                if should_drop:
                    conn.execute("DELETE FROM devices WHERE id=?", (did,))
                    removed += 1
        return removed

    def list_devices(self, owner_key_id: int | None = None) -> list[dict[str, Any]]:
        clause = "" if owner_key_id is None else " WHERE owner_key_id=?"
        params: tuple[Any, ...] = () if owner_key_id is None else (int(owner_key_id),)
        with self.db.tx(write=False) as conn:
            rows = conn.execute(
                "SELECT * FROM devices" + clause + " ORDER BY active DESC, last_seen_at DESC", params
            ).fetchall()
            return [self._sanitize_device(dict(r)) for r in rows]

    def update_device(self, dev_id: str, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        with self.db.tx(write=True) as conn:
            if owner_key_id is None:
                row = conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM devices WHERE id=? AND owner_key_id=?", (dev_id, int(owner_key_id))
                ).fetchone()
            if not row:
                raise KeyError("设备不存在")
            name = str(payload.get("name", row["name"]) or row["name"]).strip()[:60]
            muted = int(_to_bool(payload.get("muted", row["muted"]), bool(row["muted"])))
            subs = (
                ",".join(_to_str_list(payload.get("subscribed_channels")))
                if "subscribed_channels" in payload
                else row["subscribed_channels"]
            )
            conn.execute(
                "UPDATE devices SET name=?, muted=?, subscribed_channels=? WHERE id=?",
                (name, muted, subs, dev_id),
            )
            updated = dict(conn.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone())
        return self._sanitize_device(updated)

    def delete_device(self, dev_id: str, owner_key_id: int | None = None) -> bool:
        with self.db.tx(write=True) as conn:
            if owner_key_id is None:
                cur = conn.execute("DELETE FROM devices WHERE id=?", (dev_id,))
            else:
                cur = conn.execute(
                    "DELETE FROM devices WHERE id=? AND owner_key_id=?", (dev_id, int(owner_key_id))
                )
            return cur.rowcount > 0

    def unregister_app_session_device(self, device_id: str, owner_key_id: int | None = None) -> bool:
        cleaned = str(device_id or "").strip()[:80]
        if not cleaned:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE channel_type='app_session' AND device_id=? AND owner_key_id=?",
                (cleaned, owner),
            )
            return cur.rowcount > 0

    def unregister_device_by_endpoint(self, endpoint: str, owner_key_id: int | None = None) -> bool:
        cleaned = str(endpoint or "").strip()
        if not cleaned:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE endpoint=? AND owner_key_id=?", (cleaned, owner)
            )
            return cur.rowcount > 0

    def unregister_apns_device(self, apns_token: str, owner_key_id: int | None = None) -> bool:
        raw = str(apns_token or "").strip()
        if not raw:
            return False
        try:
            cleaned = normalize_apns_token(raw)
        except ValueError:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            cur = conn.execute(
                "DELETE FROM devices WHERE channel_type='apns' AND apns_token=? AND owner_key_id=?",
                (cleaned, owner),
            )
            return cur.rowcount > 0

    # ---------- Live Activity (ActivityKit push tokens) ----------
    def register_live_activity(self, payload: dict[str, Any], owner_key_id: int | None = None) -> dict[str, Any]:
        """Bind a per-activity update token or global push-to-start token (iOS 17.2+)."""
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        token = normalize_apns_token(str(payload.get("apns_token") or ""))
        raw_kind = str(payload.get("token_kind") or "update").strip().lower()
        token_kind = "start" if raw_kind == "start" else "update"
        if token_kind == "start":
            card_key = "__start__"
        else:
            card_key = _normalize_slug(str(payload.get("card_key") or ""), LIMITS["card_key"], lower=False)
            if not card_key:
                raise ValueError("card_key 不能为空")
        env = normalize_apns_env(str(payload.get("apns_env") or ""), default=self._apns_config.default_env)
        bundle_id = str(payload.get("bundle_id") or "").strip()[:120]
        device_id = str(payload.get("device_id") or "").strip()[:80]
        now = time.time()
        with self.db.tx(write=True) as conn:
            existing = conn.execute(
                "SELECT id FROM live_activity_tokens WHERE owner_key_id=? AND apns_token=? AND card_key=?",
                (owner, token, card_key),
            ).fetchone()
            if existing:
                token_id = str(existing["id"])
                conn.execute(
                    "UPDATE live_activity_tokens SET apns_env=?, bundle_id=?, device_id=?, token_kind=?, "
                    "active=1, last_seen_at=?, last_error='' WHERE id=?",
                    (env, bundle_id, device_id, token_kind, now, token_id),
                )
            else:
                token_id = "lat_" + secrets.token_hex(6)
                conn.execute(
                    "INSERT INTO live_activity_tokens(id, owner_key_id, apns_token, apns_env, bundle_id, card_key, "
                    "device_id, token_kind, active, created_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,1,?,?)",
                    (token_id, owner, token, env, bundle_id, card_key, device_id, token_kind, now, now),
                )
            if token_kind == "start" and device_id:
                # 同一设备只保留最新一条 push-to-start token。
                conn.execute(
                    "UPDATE live_activity_tokens SET active=0 WHERE owner_key_id=? AND token_kind='start' "
                    "AND device_id=? AND id<>?",
                    (owner, device_id, token_id),
                )
            else:
                # ActivityKit 的 update token 只对应一个活动；同一 token 改绑其它卡片时旧绑定失效。
                conn.execute(
                    "UPDATE live_activity_tokens SET active=0 WHERE owner_key_id=? AND apns_token=? AND card_key<>?",
                    (owner, token, card_key),
                )
        return {"ok": True, "id": token_id, "card_key": card_key, "token_kind": token_kind, "apns_env": env}

    def unregister_live_activity(
        self, apns_token: str, card_key: str = "", owner_key_id: int | None = None
    ) -> bool:
        raw = str(apns_token or "").strip()
        if not raw:
            return False
        try:
            token = normalize_apns_token(raw)
        except ValueError:
            return False
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        clean_key = _normalize_slug(str(card_key or ""), LIMITS["card_key"], lower=False)
        with self.db.tx(write=True) as conn:
            if clean_key:
                cur = conn.execute(
                    "DELETE FROM live_activity_tokens WHERE owner_key_id=? AND apns_token=? AND card_key=?",
                    (owner, token, clean_key),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM live_activity_tokens WHERE owner_key_id=? AND apns_token=?",
                    (owner, token),
                )
            return cur.rowcount > 0

    def _dispatch_live_activity_updates(
        self, msg: dict[str, Any], *, sync_delivery: bool, owner_key_id: int | None = None
    ) -> dict[str, Any]:
        """Send Live Activity start/update/end pushes (disabled by default to eliminate plaintext relay exposure)."""
        if not getattr(self._apns_config, "live_activity_enabled", False):
            return {"dispatched": 0, "sent": 0, "failed": 0, "gone": 0, "skipped": 0, "disabled": True}
        card_key = str(msg.get("card_key") or "")
        if not card_key:
            return {"dispatched": 0, "sent": 0, "failed": 0, "gone": 0, "skipped": 0}
        meta = msg.get("meta") if isinstance(msg.get("meta"), dict) else {}
        surf_cfg = msg.get("surface") if isinstance(msg.get("surface"), dict) else (
            meta.get("surface") if isinstance(meta.get("surface"), dict) else {}
        )
        la_mode = str(surf_cfg.get("live_activity") or "auto").strip().lower()
        surface_disabled = (surf_cfg.get("enabled") is False) or (la_mode == "none")
        is_privacy = bool(msg.get("privacy"))
        is_delete = bool(msg.get("delete"))
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)

        def work() -> dict[str, Any]:
            with self.db.tx(write=False) as conn:
                rows = conn.execute(
                    "SELECT * FROM live_activity_tokens WHERE owner_key_id=? AND card_key=? AND token_kind='update' AND active=1",
                    (owner, card_key),
                ).fetchall()
                tokens = [dict(r) for r in rows]

                # 若当前卡片无活跃 update token，且非私密/未禁用，允许在显式 start 时通过 push-to-start 远端拉起。
                use_start_tokens = False
                if not tokens and not is_delete and not is_privacy and not surface_disabled and la_mode == "start":
                    start_rows = conn.execute(
                        "SELECT * FROM live_activity_tokens WHERE owner_key_id=? AND token_kind='start' AND active=1",
                        (owner,),
                    ).fetchall()
                    tokens = [dict(r) for r in start_rows]
                    use_start_tokens = bool(tokens)

            if not tokens:
                return {"dispatched": 0, "sent": 0, "failed": 0, "gone": 0, "skipped": 0}

            if is_delete or is_privacy or surface_disabled or la_mode == "end":
                event = "end"
            elif use_start_tokens:
                event = "start"
            else:
                event = "update"

            now_ts = time.time()
            payload = build_live_activity_payload(msg, event=event, now=now_ts)
            cs = payload.get("aps", {}).get("content-state") or {}
            state_hash = surface_state_hash(cs)
            is_terminal = event in {"start", "end"} or str(cs.get("state") or "") in {"completed", "failed"}
            priority = 10 if is_terminal else 5

            sent = failed = gone = skipped = 0
            gone_tokens: list[str] = []
            updated_ids: list[tuple[str, float, str]] = []
            to_send: list[dict[str, Any]] = []
            for row in tokens:
                if event == "update" and not is_terminal:
                    if str(row.get("last_state_hash") or "") == state_hash:
                        skipped += 1
                        continue
                to_send.append(row)

            def _send_one_la(r: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
                res = self._send_apns_push(
                    device_token=str(r["apns_token"]),
                    payload=payload,
                    config=self._apns_config,
                    apns_env=str(r.get("apns_env") or self._apns_config.default_env),
                    bundle_id=str(r.get("bundle_id") or ""),
                    push_type="liveactivity",
                    priority=priority,
                    collapse_id=f"la-{card_key}",
                )
                return r, res

            la_outcomes: list[tuple[dict[str, Any], dict[str, Any]]] = []
            if len(to_send) <= 1:
                for row in to_send:
                    la_outcomes.append(_send_one_la(row))
            else:
                fut_map = {self._http_pool.submit(_send_one_la, row): row for row in to_send}
                done_futs, not_done_futs = wait(fut_map.keys(), timeout=15.0)
                for fut in done_futs:
                    row = fut_map[fut]
                    try:
                        la_outcomes.append(fut.result())
                    except Exception as exc:
                        la_outcomes.append((row, {"ok": False, "gone": False, "error": str(exc)}))
                for fut in not_done_futs:
                    fut.cancel()
                    la_outcomes.append((fut_map[fut], {"ok": False, "gone": False, "error": "timeout"}))

            for row, result in la_outcomes:
                if result.get("ok"):
                    sent += 1
                    if not use_start_tokens:
                        updated_ids.append((state_hash, now_ts, str(row["id"])))
                else:
                    failed += 1
                    if result.get("gone"):
                        gone += 1
                        gone_tokens.append(str(row["apns_token"]))
            if updated_ids or gone_tokens:
                with self.db.tx(write=True) as conn:
                    if updated_ids:
                        conn.executemany(
                            "UPDATE live_activity_tokens SET last_state_hash=?, last_pushed_at=? WHERE id=?",
                            updated_ids,
                        )
                    if gone_tokens:
                        conn.executemany(
                            "UPDATE live_activity_tokens SET active=0, last_error='APNsGone' "
                            "WHERE owner_key_id=? AND apns_token=?",
                            [(owner, t) for t in gone_tokens],
                        )
            return {"dispatched": len(tokens), "sent": sent, "failed": failed, "gone": gone, "skipped": skipped}

        if sync_delivery:
            return work()
        fut = self._pool.submit(work)
        fut.add_done_callback(self._log_future_error)
        return {"queued": True}

    def register_mobile_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Zero-login server registration: auto-generate or reuse a random push key and optionally bind APNs token."""
        name = str(payload.get("name") or "iPhone").strip()[:60] or "iPhone"
        existing_key = str(payload.get("key") or "").strip()
        key_rec = self.verify_push_key(existing_key) if existing_key else None
        reusing_key = key_rec is not None
        if not key_rec:
            key_rec = self.create_push_key(name=name, channel_scope=str(payload.get("channel_scope") or ""))
        owner = int(key_rec["id"])

        device: dict[str, Any] | None = None
        requires_proof = False
        if str(payload.get("apns_token") or "").strip():
            can_bind = True
            if reusing_key:
                # 复用已有 key 时，绑定新 APNs token 必须提供属于该 key 的证明：
                # 要么 token 已属于该 key，要么提交已属于该 key 的客户端安装标识 device_id。
                try:
                    token = normalize_apns_token(str(payload.get("apns_token") or ""))
                except ValueError:
                    token = ""
                device_id = str(payload.get("device_id") or "").strip()[:80]
                with self.db.tx(write=False) as conn:
                    token_owned = bool(token) and bool(
                        conn.execute(
                            "SELECT 1 FROM devices WHERE owner_key_id=? AND channel_type='apns' AND apns_token=?",
                            (owner, token),
                        ).fetchone()
                    )
                    device_owned = bool(device_id) and bool(
                        conn.execute(
                            "SELECT 1 FROM devices WHERE owner_key_id=? AND device_id=?",
                            (owner, device_id),
                        ).fetchone()
                    )
                can_bind = token_owned or device_owned
            if can_bind:
                dev_payload = dict(payload)
                dev_payload["channel_type"] = "apns"
                dev_payload.setdefault("name", name)
                device = self._register_apns_device(dev_payload, owner_key_id=owner)
            else:
                requires_proof = True

        result: dict[str, Any] = {
            "ok": True,
            "key": key_rec["token"],
            "key_id": key_rec["id"],
            "device": device,
        }
        if requires_proof:
            result["device_binding_requires_proof"] = True
        return result

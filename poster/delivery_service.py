"""Async APNs (HPKE E2E) & Web Push delivery, webhook proxy, media GC & scheduler mixin."""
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
# 离线推送持久化 Outbox：瞬时故障指数退避（5s -> 30s -> 120s），超时自动放弃不半夜补炸。
_OUTBOX_RETRY_DELAYS = (5.0, 30.0, 120.0)
_OUTBOX_STALE_SECONDS = 120.0
_OUTBOX_RETENTION_SECONDS = 86400.0
_PERMANENT_DELIVERY_REASONS = frozenset({
    "E2EPublicKeyMissing",
    "E2EEncryptionFailed",
    "BadDeviceToken",
    "Unregistered",
    "DeviceTokenNotForTopic",
    "TopicDisallowed",
    "LiveActivityDisabled",
    "PlaintextAlertRejected",
})


def _outbox_ttl_seconds() -> float:
    try:
        raw = float(os.getenv("POSTER_OUTBOX_TTL_SECONDS", "600").strip() or "600")
    except ValueError:
        raw = 600.0
    return max(30.0, min(86400.0, raw))
# 撤销会话：按令牌 exp 过滤、按保留期清理，后台循环定期执行。
_REVOKED_RETENTION_DAYS = 90.0
_REVOKED_PRUNE_INTERVAL = 3600.0
_REVOKED_EXP_COLUMNS = ("exp", "expires_at", "exp_at")


_LITE_V2_PREVIEW_TYPES = frozenset({"hero_kpi", "rings", "stat_grid", "status_strip", "gauge", "bar_stack"})



from .outbound import validate_outbound_port


def _validate_outbound_url(url: str) -> str:
    from .service import _validate_outbound_url as _impl
    return _impl(url)


def _validate_outbound_url_proxy(url: str) -> str:
    return _validate_outbound_url(url)

class DeliveryServiceMixin:
    def _emit_sync_event(
        self,
        *,
        owner_key_id: int,
        entity_type: str,
        entity_id: str,
        op: str,
        payload: dict[str, Any],
        origin_device_id: str = "",
        user_id: int = 0,
    ) -> None:
        try:
            self.auth.append_sync_event(
                user_id=user_id,
                owner_key_id=int(owner_key_id or 0),
                entity_type=entity_type,
                entity_id=entity_id,
                op=op,
                payload=payload,
                origin_device_id=origin_device_id,
            )
        except Exception as exc:
            logger.debug("emit sync_event skipped: %s", exc)

    def _dispatch_silent_badge_sync(
        self,
        owner_key_id: int,
        unread: int,
        *,
        origin_device_id: str = "",
        delay_seconds: float = 0.35,
    ) -> None:
        """后缘合批静默 APNs 角标同步：短时间内连续已读只发 1 次，且必达最终精确未读数。"""
        if not self._apns_config.is_configured or int(owner_key_id or 0) <= 0:
            return
        oid = int(owner_key_id)

        def _fire() -> None:
            with self._badge_sync_lock:
                self._badge_sync_timers.pop(oid, None)
                pending = self._badge_sync_pending.pop(oid, None)
            if pending is None or self._stop.is_set():
                return
            final_unread, origin_dev = pending

            def _send() -> None:
                try:
                    with self.db.tx(write=False) as conn:
                        rows = conn.execute(
                            "SELECT id, apns_token, apns_env, bundle_id, device_id "
                            "FROM devices WHERE owner_key_id=? AND channel_type='apns' AND active=1 AND apns_token!=''",
                            (oid,),
                        ).fetchall()
                    payload = {
                        "aps": {"content-available": 1, "badge": max(0, int(final_unread))},
                        "poster": {"sync_badge": True, "unread": max(0, int(final_unread))},
                    }
                    targets = [
                        r for r in rows
                        if not (origin_dev and str(r["device_id"] or "") == origin_dev)
                    ]
                    if len(targets) <= 1:
                        for r in targets:
                            self._send_apns_push(
                                str(r["apns_token"]),
                                payload,
                                config=self._apns_config,
                                apns_env=str(r["apns_env"] or ""),
                                bundle_id=str(r["bundle_id"] or ""),
                                push_type="background",
                                priority=5,
                                collapse_id=f"badge-sync-{oid}",
                            )
                    else:
                        futs = [
                            self._http_pool.submit(
                                self._send_apns_push,
                                str(r["apns_token"]),
                                payload,
                                config=self._apns_config,
                                apns_env=str(r["apns_env"] or ""),
                                bundle_id=str(r["bundle_id"] or ""),
                                push_type="background",
                                priority=5,
                                collapse_id=f"badge-sync-{oid}",
                            )
                            for r in targets
                        ]
                        wait(futs, timeout=15.0)
                except Exception as exc:
                    logger.debug("silent badge sync failed: %s", exc)

            try:
                self._pool.submit(_send)
            except RuntimeError:
                pass

        with self._badge_sync_lock:
            self._badge_sync_pending[oid] = (max(0, int(unread)), str(origin_device_id or ""))
            old_timer = self._badge_sync_timers.get(oid)
            if old_timer is not None:
                old_timer.cancel()
            timer = threading.Timer(max(0.05, float(delay_seconds)), _fire)
            timer.daemon = True
            self._badge_sync_timers[oid] = timer
            timer.start()

    def proxy_webhook_action(self, url: str, method: str = "POST") -> dict[str, Any]:
        safe_url = _validate_outbound_url_proxy(url)
        norm_method = str(method or "POST").strip().upper()
        if norm_method not in {"GET", "POST"}:
            norm_method = "POST"
        try:
            current_url, current_method = safe_url, norm_method
            current_data = b"{}" if norm_method == "POST" else None
            for hop in range(4):
                headers = {"User-Agent": "Poster/1.0"}
                if current_method == "POST":
                    headers["Content-Type"] = "application/json"
                status, _body, response_headers = request_pinned(
                    current_url, method=current_method, data=current_data, headers=headers,
                    timeout=10, allow_private=_allow_private_outbound(),
                )
                if status in {301, 302, 303, 307, 308}:
                    location = response_headers.get("location")
                    if not location or hop >= 3:
                        raise RuntimeError("Webhook 重定向次数超限或目标无效")
                    current_url = _validate_outbound_url_proxy(urllib.parse.urljoin(current_url, location))
                    if status in {301, 302, 303} and current_method == "POST":
                        current_method, current_data = "GET", None
                    continue
                if status >= 400:
                    raise RuntimeError(f"Webhook 目标返回 HTTP {status}")
                return {"ok": True, "status": status}
            raise RuntimeError("Webhook 重定向次数超限")
        except ValueError:
            raise
        except Exception as exc:
            logger.warning("Webhook proxy request failed (%s): %s", safe_url, exc)
            if isinstance(exc, RuntimeError) and str(exc).startswith("Webhook 目标返回 HTTP"):
                raise
            raise RuntimeError("Webhook 回调请求失败，请检查目标服务可达性") from exc

    # ---------- Web Push & Fallback Dispatch ----------
    @staticmethod
    def _log_future_error(fut: Future[Any]) -> None:
        if fut.cancelled():
            return
        exc = fut.exception()
        if exc is not None:
            logger.error("Async Web Push task failed", exc_info=(type(exc), exc, exc.__traceback__))

    def _dispatch_push_async(
        self,
        msg: dict[str, Any],
        target_devices: list[str],
        allow_fallback: bool,
        *,
        sync_delivery: bool = False,
        channel_name: str = "",
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        if sync_delivery:
            return self._deliver_web_push(
                msg, target_devices, allow_fallback, channel_name=channel_name, owner_key_id=owner
            )
        fut = self._pool.submit(
            self._deliver_web_push, msg, target_devices, allow_fallback,
            channel_name=channel_name, owner_key_id=owner,
        )
        fut.add_done_callback(self._log_future_error)
        return {"queued": True}

    def _deliver_one_device(
        self,
        dev: dict[str, Any],
        push_payload: dict[str, Any],
        priv_pem: str,
        pub_b64: str,
        subject: str,
        urgency: str,
        topic: str,
        *,
        apns_payload: dict[str, Any] | None = None,
        apns_push_type: str = "alert",
        apns_priority: int = 10,
        apns_expiration: int | None = None,
    ) -> dict[str, Any]:
        if str(dev.get("channel_type") or "webpush") == "apns":
            eff_payload = apns_payload if apns_payload is not None else push_payload
            e2e_mode = str(getattr(self._apns_config, "e2e_mode", "auto") or "auto").strip().lower()
            if apns_push_type == "alert" and e2e_mode != "off" and isinstance(eff_payload, dict):
                dev_pub = str(dev.get("enc_pub_key") or "").strip()
                dev_kid = str(dev.get("enc_key_id") or "").strip()
                if dev_pub and dev_kid:
                    try:
                        # 端到端加密模式下无需把 hydrate_token 放进 APNs 载荷，本地即可离线解密完整内容
                        inner_for_e2e = dict(eff_payload)
                        if isinstance(eff_payload.get("poster"), dict) and "hydrate_token" in eff_payload["poster"]:
                            p_copy = dict(eff_payload["poster"])
                            p_copy.pop("hydrate_token", None)
                            inner_for_e2e["poster"] = p_copy
                        eff_payload = encrypt_apns_alert_payload(
                            inner_for_e2e,
                            recipient_pub_b64u=dev_pub,
                            key_id=dev_kid,
                        )
                    except Exception as exc:
                        logger.warning("APNs HPKE encryption failed for device %s: %s", dev.get("id"), exc)
                        if e2e_mode == "strict":
                            return {
                                "ok": False,
                                "status": 0,
                                "gone": False,
                                "reason": "E2EEncryptionFailed",
                                "error": f"端到端加密失败（strict 模式禁止明文回退）：{exc}",
                            }
                        eff_payload = redact_apns_payload_for_relay(eff_payload, push_type="alert")
                elif e2e_mode == "strict":
                    return {
                        "ok": False,
                        "status": 0,
                        "gone": False,
                        "reason": "E2EPublicKeyMissing",
                        "error": "设备尚未上报端到端加密公钥（strict 模式禁止明文回退）",
                    }
            return self._send_apns_push(
                device_token=str(dev.get("apns_token") or ""),
                payload=eff_payload,
                config=self._apns_config,
                apns_env=str(dev.get("apns_env") or self._apns_config.default_env),
                bundle_id=str(dev.get("bundle_id") or ""),
                push_type=apns_push_type,
                priority=apns_priority,
                collapse_id=topic,
                expiration=apns_expiration,
            )
        if self._send_web_push is send_web_push:
            try:
                _validate_outbound_url_proxy(dev["endpoint"])
            except ValueError as exc:
                return {"ok": False, "status": 0, "gone": False, "error": str(exc)}
        return self._send_web_push(
            endpoint=dev["endpoint"],
            p256dh=dev["p256dh"],
            auth=dev["auth"],
            payload=push_payload,
            vapid_private_pem=priv_pem,
            vapid_public_b64=pub_b64,
            vapid_subject=subject,
            urgency=urgency,
            topic=topic,
        )

    def _deliver_web_push(
        self,
        msg: dict[str, Any],
        target_devices: list[str],
        allow_fallback: bool,
        *,
        channel_name: str = "",
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        priv_pem = self.get_setting("vapid_private_pem")
        pub_b64 = self.get_setting("vapid_public_b64")
        subject = self.get_setting("vapid_subject", "mailto:noreply@poster.app")
        if not is_valid_vapid_subject(subject):
            subject = "mailto:noreply@poster.app"
        channel_id = msg.get("channel", "default")

        with self.db.tx(write=False) as conn:
            # P0-1：定向投递只向本信箱注册的设备，绝不把内容推送到其它信箱的设备。
            # owner_key_id=None 表示管理端全局视图（不额外过滤）。
            if owner_key_id is None:
                rows = conn.execute("SELECT * FROM devices WHERE active=1 AND muted=0 AND channel_type!='app_session'").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM devices WHERE owner_key_id=? AND active=1 AND muted=0 AND channel_type!='app_session'",
                    (int(owner_key_id),),
                ).fetchall()
            devices = [dict(r) for r in rows]
            if not channel_name:
                ch_row = conn.execute("SELECT name FROM channels WHERE id=?", (channel_id,)).fetchone()
                if ch_row:
                    channel_name = str(ch_row["name"] or "")

        matched_devices: list[dict[str, Any]] = []
        for dev in devices:
            if target_devices and dev["id"] not in target_devices:
                continue
            subs = _to_str_list(dev.get("subscribed_channels"))
            if subs and channel_id not in subs:
                continue
            matched_devices.append(dev)

        sent = 0
        failed = 0
        pruned = 0
        push_payload = build_web_push_payload(msg, channel_name=channel_name)
        urgency = LEVEL_TO_URGENCY.get(msg.get("level", "active"), "normal")
        topic = msg.get("card_key") or ""

        has_apns = any(str(d.get("channel_type") or "webpush") == "apns" for d in matched_devices)
        apns_payload: dict[str, Any] | None = None
        apns_push_type = "background" if msg.get("delete") else "alert"
        apns_priority = 5 if (apns_push_type == "background" or msg.get("level") == "passive") else 10
        apns_expiration: int | None = None
        if msg.get("expires_at"):
            try:
                exp_val = int(float(msg["expires_at"]))
                if exp_val > 0:
                    apns_expiration = exp_val
            except (ValueError, TypeError):
                apns_expiration = None
        if has_apns:
            apns_payload = build_apns_payload(
                msg,
                channel_name=channel_name,
                allow_critical=self._apns_config.critical_alerts_enabled,
            )
            msg_id_val = int(msg.get("id") or 0)
            eff_owner = int(owner_key_id) if owner_key_id is not None else int(msg.get("owner_key_id") or 0)
            # 仅在「直连 Apple APNs」或「开启中继零知识盲盒模式」时签发短期回源令牌；
            # 默认共享中继明文模式下不再把 bearer 回源令牌随通知一并交给中继。
            should_attach_hydrate = (
                self._apns_config.delivery_mode == "direct"
                or self._apns_config.relay_zero_knowledge
            )
            if (
                should_attach_hydrate
                and apns_push_type == "alert"
                and msg_id_val > 0
                and eff_owner > 0
                and not bool(msg.get("privacy"))
                and not bool(msg.get("delete"))
                and isinstance(apns_payload.get("poster"), dict)
            ):
                htok = self.issue_hydrate_token(msg_id_val, eff_owner)
                if htok:
                    apns_payload["poster"]["hydrate_token"] = htok

        outbox_ids: dict[str, int] = {}
        msg_id_val = int(msg.get("id") or 0)
        eff_owner_val = int(owner_key_id) if owner_key_id is not None else int(msg.get("owner_key_id") or 0)
        if matched_devices and msg_id_val > 0 and not bool(msg.get("delete")):
            now_enq = time.time()
            ttl_sec = _outbox_ttl_seconds()
            exp_ts = now_enq + ttl_sec
            if apns_expiration and apns_expiration > now_enq:
                exp_ts = min(exp_ts, float(apns_expiration))
            try:
                with self.db.tx(write=True) as conn:
                    for dev in matched_devices:
                        cur = conn.execute(
                            """
                            INSERT INTO delivery_outbox
                                (msg_id, owner_key_id, device_id, channel_type, channel_name,
                                 status, attempts, next_retry_at, expires_at, last_error, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, 'processing', 1, ?, ?, '', ?, ?)
                            """,
                            (
                                msg_id_val,
                                eff_owner_val,
                                str(dev["id"]),
                                str(dev.get("channel_type") or "webpush"),
                                channel_name,
                                now_enq,
                                exp_ts,
                                now_enq,
                                now_enq,
                            ),
                        )
                        outbox_ids[str(dev["id"])] = int(cur.lastrowid)
            except Exception as exc:
                logger.debug("Failed to insert delivery_outbox rows: %s", exc)

        outcomes: list[tuple[str, dict[str, Any]]] = []
        if len(matched_devices) <= 1:
            for dev in matched_devices:
                res = self._deliver_one_device(
                    dev,
                    push_payload,
                    priv_pem,
                    pub_b64,
                    subject,
                    urgency,
                    topic,
                    apns_payload=apns_payload,
                    apns_push_type=apns_push_type,
                    apns_priority=apns_priority,
                    apns_expiration=apns_expiration,
                )
                outcomes.append((dev["id"], res))
        else:
            future_map = {
                self._http_pool.submit(
                    self._deliver_one_device,
                    dev,
                    push_payload,
                    priv_pem,
                    pub_b64,
                    subject,
                    urgency,
                    topic,
                    apns_payload=apns_payload,
                    apns_push_type=apns_push_type,
                    apns_priority=apns_priority,
                    apns_expiration=apns_expiration,
                ): dev["id"]
                for dev in matched_devices
            }
            done, not_done = wait(future_map.keys(), timeout=20.0)
            for fut in done:
                dev_id = future_map[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {"ok": False, "status": 0, "gone": False, "error": f"{type(exc).__name__}: {exc}"}
                outcomes.append((dev_id, res))
            for fut in not_done:
                fut.cancel()
                dev_id = future_map[fut]
                outcomes.append((dev_id, {"ok": False, "status": 0, "gone": False, "error": "Web Push delivery timed out"}))

        if outcomes:
            now = time.time()
            msg_id_log = int(msg.get("id") or 0)
            msg_ch_log = str(msg.get("channel") or "default")
            msg_lvl_log = str(msg.get("level") or "active")
            any_requeued = False
            with self.db.tx(write=True) as conn:
                for dev_id, res in outcomes:
                    oid = outbox_ids.get(str(dev_id))
                    if res["ok"]:
                        sent += 1
                        with self._device_seen_lock:
                            self._device_seen_flushed[str(dev_id)] = now
                        conn.execute(
                            "UPDATE devices SET last_seen_at=?, last_push_ok_at=?, last_push_status='ok', last_error='', "
                            "push_sent_count=COALESCE(push_sent_count, 0)+1 WHERE id=?",
                            (now, now, dev_id),
                        )
                        if oid:
                            conn.execute("DELETE FROM delivery_outbox WHERE id=?", (oid,))
                    else:
                        failed += 1
                        err_msg = str(res.get("error") or "")[:240]
                        reason = str(res.get("reason") or "").strip()
                        is_gone = bool(res.get("gone"))
                        is_perm = is_gone or (reason in _PERMANENT_DELIVERY_REASONS)
                        logger.warning(
                            "Push delivery failed: msg_id=%s channel=%s level=%s dev=%s status=%s gone=%s reason=%s error=%s",
                            msg_id_log,
                            msg_ch_log,
                            msg_lvl_log,
                            str(dev_id)[:12],
                            res.get("status"),
                            is_gone,
                            reason,
                            err_msg,
                        )
                        requeued = False
                        if oid and not is_perm and _OUTBOX_RETRY_DELAYS:
                            delay = _OUTBOX_RETRY_DELAYS[0]
                            next_at = now + delay
                            row_ob = conn.execute(
                                "SELECT expires_at FROM delivery_outbox WHERE id=?", (oid,)
                            ).fetchone()
                            exp_at = float(row_ob["expires_at"]) if row_ob else (now + _outbox_ttl_seconds())
                            if next_at < exp_at:
                                conn.execute(
                                    "UPDATE delivery_outbox SET status='pending', next_retry_at=?, last_error=?, updated_at=? WHERE id=?",
                                    (next_at, err_msg, now, oid),
                                )
                                requeued = True
                                any_requeued = True
                            else:
                                conn.execute(
                                    "UPDATE delivery_outbox SET status='expired', last_error=?, updated_at=? WHERE id=?",
                                    (err_msg, now, oid),
                                )
                        elif oid:
                            conn.execute(
                                "UPDATE delivery_outbox SET status='failed', last_error=?, updated_at=? WHERE id=?",
                                (err_msg, now, oid),
                            )

                        if is_gone:
                            pruned += 1
                            conn.execute(
                                "UPDATE devices SET active=0, last_push_error_at=?, last_push_status='gone', last_error=?, "
                                "push_failed_count=COALESCE(push_failed_count, 0)+1 WHERE id=?",
                                (now, err_msg, dev_id),
                            )
                        else:
                            push_st = (
                                "e2e_key_missing"
                                if reason == "E2EPublicKeyMissing"
                                else ("retrying" if requeued else "error")
                            )
                            if requeued:
                                conn.execute(
                                    "UPDATE devices SET last_push_error_at=?, last_push_status=?, last_error=? WHERE id=?",
                                    (now, push_st, err_msg, dev_id),
                                )
                            else:
                                conn.execute(
                                    "UPDATE devices SET last_push_error_at=?, last_push_status=?, last_error=?, "
                                    "push_failed_count=COALESCE(push_failed_count, 0)+1 WHERE id=?",
                                    (now, push_st, err_msg, dev_id),
                                )
            if any_requeued:
                self._wake_bg()
            if has_apns and sent > 0:
                logger.info(
                    "Push delivery completed: msg_id=%s channel=%s level=%s sent=%d failed=%d pruned=%d",
                    msg_id_log,
                    msg_ch_log,
                    msg_lvl_log,
                    sent,
                    failed,
                    pruned,
                )

        return {"sent": sent, "failed": failed, "pruned": pruned}

    # ---------- Persistent Outbox Recovery & Backoff Retries ----------

    def _recover_stuck_outbox(self, *, stale_only: bool = False) -> int:
        """恢复进程意外退出遗留的 processing 投递任务；已超 TTL 的直接标为 expired。"""
        if self._stop.is_set() or getattr(self.db, "_closed", False):
            return 0
        now = time.time()
        recovered = 0
        try:
            with self.db.tx(write=True) as conn:
                if stale_only:
                    cutoff = now - _OUTBOX_STALE_SECONDS
                    rows = conn.execute(
                        "SELECT id, expires_at FROM delivery_outbox WHERE status='processing' AND updated_at < ?",
                        (cutoff,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, expires_at FROM delivery_outbox WHERE status='processing'"
                    ).fetchall()
                for row in rows:
                    oid = int(row["id"])
                    exp_at = float(row["expires_at"] or 0)
                    if exp_at > 0 and now >= exp_at:
                        conn.execute(
                            "UPDATE delivery_outbox SET status='expired', last_error='投递超时已放弃', updated_at=? WHERE id=?",
                            (now, oid),
                        )
                    else:
                        conn.execute(
                            "UPDATE delivery_outbox SET status='pending', next_retry_at=?, updated_at=? WHERE id=?",
                            (now, now, oid),
                        )
                        recovered += 1
            if recovered:
                logger.info("Recovered %d interrupted outbox delivery task(s) to pending", recovered)
        except Exception:
            logger.exception("Failed to recover stuck delivery_outbox rows")
        return recovered

    def outbox_summary(self) -> dict[str, int]:
        """Return lightweight counts for admin overview & diagnostics."""
        now = time.time()
        cutoff_24h = now - 86400.0
        with self.db.tx(write=False) as conn:
            pending = int(
                conn.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status IN ('pending', 'processing')").fetchone()[0]
            )
            retrying = int(
                conn.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status='pending' AND attempts >= 1").fetchone()[0]
            )
            failed_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM delivery_outbox WHERE status='failed' AND updated_at >= ?", (cutoff_24h,)
                ).fetchone()[0]
            )
            expired_24h = int(
                conn.execute(
                    "SELECT COUNT(*) FROM delivery_outbox WHERE status='expired' AND updated_at >= ?", (cutoff_24h,)
                ).fetchone()[0]
            )
        return {
            "pending": pending,
            "retrying": retrying,
            "failed_24h": failed_24h,
            "expired_24h": expired_24h,
        }

    def process_due_outbox(self, limit: int = 30) -> dict[str, int]:
        """认领到期的持久化 Outbox 离线投递任务并执行指数退避重试。"""
        now = time.time()
        retried = 0
        succeeded = 0
        expired = 0
        failed = 0

        with self.db.tx(write=True) as conn:
            # 1. 先将已超 TTL 的 pending 标为 expired，避免半夜延迟补发
            cur_exp = conn.execute(
                "UPDATE delivery_outbox SET status='expired', last_error='超过投递有效窗口已放弃', updated_at=? "
                "WHERE status='pending' AND expires_at > 0 AND expires_at <= ?",
                (now, now),
            )
            expired = int(cur_exp.rowcount or 0)
            # 2. 清理 24 小时前的终态记录，保持表精简
            conn.execute(
                "DELETE FROM delivery_outbox WHERE status IN ('failed', 'expired', 'sent') AND updated_at < ?",
                (now - _OUTBOX_RETENTION_SECONDS,),
            )
            due_rows = conn.execute(
                "SELECT * FROM delivery_outbox WHERE status='pending' AND next_retry_at <= ? "
                "ORDER BY next_retry_at ASC LIMIT ?",
                (now, max(1, int(limit))),
            ).fetchall()
            claimed: list[dict[str, Any]] = []
            for r in due_rows:
                item = dict(r)
                cur_c = conn.execute(
                    "UPDATE delivery_outbox SET status='processing', attempts=attempts+1, updated_at=? "
                    "WHERE id=? AND status='pending'",
                    (now, item["id"]),
                )
                if cur_c.rowcount == 1:
                    item["attempts"] = int(item.get("attempts") or 0) + 1
                    claimed.append(item)

        if not claimed:
            return {"retried": 0, "succeeded": 0, "failed": 0, "expired": expired}

        priv_pem = self.get_setting("vapid_private_pem")
        pub_b64 = self.get_setting("vapid_public_b64")
        subject = self.get_setting("vapid_subject", "mailto:noreply@poster.app")
        if not is_valid_vapid_subject(subject):
            subject = "mailto:noreply@poster.app"

        for item in claimed:
            retried += 1
            oid = int(item["id"])
            msg_id = int(item["msg_id"])
            dev_id = str(item["device_id"])
            owner = int(item.get("owner_key_id") or 0)
            ch_name = str(item.get("channel_name") or "")
            attempts = int(item.get("attempts") or 1)
            exp_at = float(item.get("expires_at") or 0)

            msg = self.get_message(msg_id, owner_key_id=owner if owner > 0 else None)
            with self.db.tx(write=False) as conn:
                dev_row = conn.execute(
                    "SELECT * FROM devices WHERE id=? AND active=1 AND muted=0", (dev_id,)
                ).fetchone()
            if not msg or not dev_row:
                with self.db.tx(write=True) as conn:
                    conn.execute(
                        "UPDATE delivery_outbox SET status='expired', last_error='消息已删除或设备已停用/静音', updated_at=? WHERE id=?",
                        (time.time(), oid),
                    )
                expired += 1
                continue

            dev = dict(dev_row)
            push_payload = build_web_push_payload(msg, channel_name=ch_name)
            urgency = LEVEL_TO_URGENCY.get(msg.get("level", "active"), "normal")
            topic = msg.get("card_key") or ""
            apns_payload: dict[str, Any] | None = None
            apns_priority = 5 if msg.get("level") == "passive" else 10
            apns_expiration: int | None = None
            if msg.get("expires_at"):
                try:
                    ev = int(float(msg["expires_at"]))
                    if ev > 0:
                        apns_expiration = ev
                except (ValueError, TypeError):
                    apns_expiration = None
            if str(dev.get("channel_type") or "") == "apns":
                apns_payload = build_apns_payload(
                    msg,
                    channel_name=ch_name,
                    allow_critical=self._apns_config.critical_alerts_enabled,
                )
                should_attach_hydrate = (
                    self._apns_config.delivery_mode == "direct"
                    or self._apns_config.relay_zero_knowledge
                )
                if (
                    should_attach_hydrate
                    and msg_id > 0
                    and owner > 0
                    and not bool(msg.get("privacy"))
                    and isinstance(apns_payload.get("poster"), dict)
                ):
                    htok = self.issue_hydrate_token(msg_id, owner)
                    if htok:
                        apns_payload["poster"]["hydrate_token"] = htok

            try:
                res = self._deliver_one_device(
                    dev,
                    push_payload,
                    priv_pem,
                    pub_b64,
                    subject,
                    urgency,
                    topic,
                    apns_payload=apns_payload,
                    apns_push_type="alert",
                    apns_priority=apns_priority,
                    apns_expiration=apns_expiration,
                )
            except Exception as exc:
                res = {"ok": False, "status": 0, "gone": False, "error": f"{type(exc).__name__}: {exc}"}

            t_done = time.time()
            with self.db.tx(write=True) as conn:
                if res.get("ok"):
                    succeeded += 1
                    conn.execute("DELETE FROM delivery_outbox WHERE id=?", (oid,))
                    conn.execute(
                        "UPDATE devices SET last_seen_at=?, last_push_ok_at=?, last_push_status='ok', last_error='', "
                        "push_sent_count=COALESCE(push_sent_count, 0)+1 WHERE id=?",
                        (t_done, t_done, dev_id),
                    )
                else:
                    err_msg = str(res.get("error") or "")[:240]
                    reason = str(res.get("reason") or "").strip()
                    is_gone = bool(res.get("gone"))
                    is_perm = is_gone or (reason in _PERMANENT_DELIVERY_REASONS)
                    retry_idx = attempts - 1  # attempts=1 -> idx 0 (5s), 2 -> idx 1 (30s), 3 -> idx 2 (120s)
                    if not is_perm and retry_idx < len(_OUTBOX_RETRY_DELAYS):
                        next_at = t_done + _OUTBOX_RETRY_DELAYS[retry_idx]
                        if exp_at <= 0 or next_at < exp_at:
                            conn.execute(
                                "UPDATE delivery_outbox SET status='pending', next_retry_at=?, last_error=?, updated_at=? WHERE id=?",
                                (next_at, err_msg, t_done, oid),
                            )
                            conn.execute(
                                "UPDATE devices SET last_push_error_at=?, last_push_status='retrying', last_error=? WHERE id=?",
                                (t_done, err_msg, dev_id),
                            )
                            continue
                    failed += 1
                    final_st = "expired" if (exp_at > 0 and t_done >= exp_at and not is_perm) else "failed"
                    conn.execute(
                        "UPDATE delivery_outbox SET status=?, last_error=?, updated_at=? WHERE id=?",
                        (final_st, err_msg, t_done, oid),
                    )
                    if is_gone:
                        conn.execute(
                            "UPDATE devices SET active=0, last_push_error_at=?, last_push_status='gone', last_error=?, "
                            "push_failed_count=COALESCE(push_failed_count, 0)+1 WHERE id=?",
                            (t_done, err_msg, dev_id),
                        )
                    else:
                        push_st = "e2e_key_missing" if reason == "E2EPublicKeyMissing" else "error"
                        conn.execute(
                            "UPDATE devices SET last_push_error_at=?, last_push_status=?, last_error=?, "
                            "push_failed_count=COALESCE(push_failed_count, 0)+1 WHERE id=?",
                            (t_done, push_st, err_msg, dev_id),
                        )

        return {"retried": retried, "succeeded": succeeded, "failed": failed, "expired": expired}

    def send_device_test(self, dev_id: str, owner_key_id: int | None = None) -> dict[str, Any]:
        # owner_key_id=None 表示管理端：可测试任意信箱的设备。
        ch_type = "webpush"
        with self.db.tx(write=False) as conn:
            if owner_key_id is None:
                row = conn.execute("SELECT channel_type FROM devices WHERE id=?", (dev_id,)).fetchone()
            else:
                row = conn.execute(
                    "SELECT channel_type FROM devices WHERE id=? AND owner_key_id=?",
                    (dev_id, int(owner_key_id)),
                ).fetchone()
            if not row:
                raise KeyError("设备不存在")
            if row["channel_type"]:
                ch_type = str(row["channel_type"])
        if ch_type == "app_session":
            raise ValueError("该设备仅通过应用在线同步，尚未开启 APNs 远程推送")
        summary = (
            "APNs 原生推送通道连接正常，点开可查看实时富文本与数据卡片。"
            if ch_type == "apns"
            else "Web Push 通道连接正常，点开可查看实时富文本与数据卡片。"
        )
        test_msg = {
            "id": 0,
            "card_key": f"test-{dev_id}",
            "channel": "default",
            "title": "Poster 推送测试",
            "summary": summary,
            "icon": "",
            "level": "active",
            "badge": self.unread_count(owner_key_id=owner_key_id),
        }
        return self._deliver_web_push(test_msg, [dev_id], False, owner_key_id=owner_key_id)

    # ---------- Background Scheduler, TTL, Retention & Orphan Media GC ----------
    def gc_orphan_media(
        self,
        *,
        min_age_seconds: float = 300.0,
        ttl_seconds: float | None = None,
        burn_after_read_seconds: float | None = None,
        max_mb: float | None = None,
        media_dir: Path | None = None,
    ) -> int:
        """Delete orphan, read-burned, TTL-expired, or over-quota /media/<hash>.<ext> files."""
        media_dir = media_dir if media_dir is not None else (self.db.path.parent / "media")
        if not media_dir.is_dir():
            return 0
        now = time.time()
        if ttl_seconds is None:
            try:
                ttl_seconds = max(0.0, float(os.getenv("POSTER_MEDIA_TTL_SECONDS", "0")))
            except ValueError:
                ttl_seconds = 0.0
        if burn_after_read_seconds is None:
            try:
                burn_after_read_seconds = max(0.0, float(os.getenv("POSTER_MEDIA_BURN_AFTER_READ_SECONDS", "0")))
            except ValueError:
                burn_after_read_seconds = 0.0
        if max_mb is None:
            try:
                max_mb = max(0.0, float(os.getenv("POSTER_MEDIA_MAX_MB", "1024")))
            except ValueError:
                max_mb = 1024.0

        entries: list[tuple[os.DirEntry[str], float, int]] = []
        try:
            with os.scandir(media_dir) as it:
                for entry in it:
                    if not entry.is_file() or ".tmp." in entry.name:
                        continue
                    try:
                        st = entry.stat()
                        entries.append((entry, float(st.st_mtime), int(st.st_size)))
                    except OSError:
                        continue
        except OSError:
            return 0
        if not entries:
            return 0

        referenced: set[str] = set()
        protected: set[str] = set()
        read_burn_ready: set[str] = set()
        read_blocked: set[str] = set()
        index_ready = str(self.db.get_setting("media_index_ready", "0") or "0") == "1"
        if not index_ready:
            # 一次性将存量消息的媒体引用回填至索引表 message_media，之后所有 GC 永不再全表扫描 body/blocks_json。
            backfill_pairs: list[tuple[str, int]] = []
            with self.db.tx(write=False) as conn:
                for r in conn.execute("SELECT id, icon, image, images_json, body, blocks_json FROM messages"):
                    mid = int(r["id"])
                    found_bf: set[str] = set()
                    for col_val in (r["icon"], r["image"], r["images_json"], r["body"], r["blocks_json"]):
                        if col_val:
                            found_bf.update(_MEDIA_REF_RE.findall(str(col_val)))
                    for fn in found_bf:
                        backfill_pairs.append((fn, mid))
            with self.db.tx(write=True) as conn:
                if backfill_pairs:
                    conn.executemany(
                        "INSERT OR IGNORE INTO message_media(filename, message_id) VALUES (?,?)",
                        backfill_pairs,
                    )
                conn.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES ('media_index_ready', '1', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value='1', updated_at=excluded.updated_at",
                    (now,),
                )

        with self.db.tx(write=False) as conn:
            for r in conn.execute(
                "SELECT mm.filename, m.id, m.is_read, m.read_at, m.pinned, m.starred, m.read_later_at "
                "FROM message_media mm JOIN messages m ON m.id = mm.message_id"
            ):
                mid = int(r["id"])
                fname = str(r["filename"])
                is_prot = bool(r["pinned"]) or bool(r["starred"]) or (float(r["read_later_at"] or 0) > 0)
                is_unread = not bool(r["is_read"])
                with self._read_grace_lock:
                    mem_grace = self._read_grace.get(mid)
                db_read_at = float(r["read_at"] or 0.0)
                grace_start = mem_grace if mem_grace is not None else (db_read_at if db_read_at > 0.0 else None)
                in_read_grace = (grace_start is not None) and ((now - grace_start) < burn_after_read_seconds)
                referenced.add(fname)
                if is_prot:
                    protected.add(fname)
                if is_unread or in_read_grace:
                    read_blocked.add(fname)
                else:
                    read_burn_ready.add(fname)
            for sr in conn.execute("SELECT payload_json FROM scheduled_pushes WHERE status IN ('pending', 'processing')"):
                if sr[0]:
                    for fname in _MEDIA_REF_RE.findall(str(sr[0])):
                        referenced.add(fname)
                        protected.add(fname)

        with self._read_grace_lock:
            if len(self._read_grace) > 512:
                self._read_grace = {k: v for k, v in self._read_grace.items() if (now - v) < 3600}

        removed = 0
        survivors: list[tuple[os.DirEntry[str], float, int]] = []
        unlinked_names: list[str] = []
        for entry, mtime, fsize in entries:
            age = now - mtime
            if age < min_age_seconds:
                survivors.append((entry, mtime, fsize))
                continue
            fname = entry.name
            should_delete = False
            if fname not in referenced:
                should_delete = True
            elif fname not in protected:
                if ttl_seconds > 0 and age >= ttl_seconds:
                    should_delete = True
                elif (
                    burn_after_read_seconds > 0
                    and fname in read_burn_ready
                    and fname not in read_blocked
                    and age >= burn_after_read_seconds
                ):
                    should_delete = True

            if should_delete:
                try:
                    os.unlink(entry.path)
                    unlinked_names.append(fname)
                    removed += 1
                    continue
                except OSError:
                    pass
            survivors.append((entry, mtime, fsize))

        if max_mb > 0 and survivors:
            max_bytes = int(max_mb * 1024 * 1024)
            total_bytes = sum(sz for _, _, sz in survivors)
            if total_bytes > max_bytes:
                evictable = sorted(
                    [(e, mt, sz) for (e, mt, sz) in survivors if e.name not in protected and (now - mt) >= min_age_seconds],
                    key=lambda x: x[1],
                )
                for entry, _, fsize in evictable:
                    if total_bytes <= max_bytes:
                        break
                    try:
                        os.unlink(entry.path)
                        unlinked_names.append(entry.name)
                        total_bytes -= fsize
                        removed += 1
                    except OSError:
                        pass
        if unlinked_names:
            with self.db.tx(write=True) as conn:
                for i in range(0, len(unlinked_names), 400):
                    chunk = unlinked_names[i : i + 400]
                    ph = ",".join("?" for _ in chunk)
                    conn.execute(f"DELETE FROM media_owners WHERE filename IN ({ph})", tuple(chunk))
        return removed

    def cleanup_media_files(
        self,
        *,
        media_dir: Path | None = None,
        max_mb: float | None = None,
        min_age_seconds: float = 0.0,
    ) -> int:
        """Alias for quota-driven synchronous media cleanup during uploads."""
        return self.gc_orphan_media(
            min_age_seconds=min_age_seconds,
            max_mb=max_mb,
            media_dir=media_dir,
        )

    def _delete_message_rows(self, conn, rows) -> int:
        if not rows:
            return 0
        msg_ids: list[int] = []
        owned_card_keys: dict[int, list[str]] = {}
        unowned_card_keys: list[str] = []
        for r in rows:
            msg_ids.append(int(r["id"]))
            ck = r["card_key"]
            if ck:
                try:
                    owner = int(r["owner_key_id"] or 0)
                except (IndexError, KeyError, TypeError, ValueError):
                    owner = 0
                if owner:
                    owned_card_keys.setdefault(owner, []).append(str(ck))
                else:
                    unowned_card_keys.append(str(ck))

        # 批量分块删除（每批 400 条），将 O(3N) 次 SQLite 调用缩减为 O(3 * N/400)，删除大频道提速 10~50 倍。
        for i in range(0, len(msg_ids), 400):
            chunk = msg_ids[i : i + 400]
            ph = ",".join("?" for _ in chunk)
            conn.execute(f"DELETE FROM messages WHERE id IN ({ph})", tuple(chunk))
            conn.execute(f"DELETE FROM messages_fts WHERE rowid IN ({ph})", tuple(chunk))
            conn.execute(f"DELETE FROM message_media WHERE message_id IN ({ph})", tuple(chunk))

        for owner, keys in owned_card_keys.items():
            uniq_keys = list(dict.fromkeys(keys))
            for i in range(0, len(uniq_keys), 400):
                chunk = uniq_keys[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                conn.execute(
                    f"DELETE FROM card_history WHERE owner_key_id=? AND card_key IN ({ph})",
                    (owner, *chunk),
                )
        if unowned_card_keys:
            uniq_unowned = list(dict.fromkeys(unowned_card_keys))
            for i in range(0, len(uniq_unowned), 400):
                chunk = uniq_unowned[i : i + 400]
                ph = ",".join("?" for _ in chunk)
                conn.execute(f"DELETE FROM card_history WHERE card_key IN ({ph})", tuple(chunk))
        return len(msg_ids)

    def process_due_tasks(self) -> dict[str, int]:
        now = time.time()
        dispatched = 0
        purged = 0
        # 两阶段投递：同一事务把到期任务认领为 processing，事务外投递后再回写终态。
        # 若进程在 push 前崩溃，重启后任务被恢复为 pending 重新投递（不丢任务）；
        # 若在 push 后、回写 sent 前崩溃，则靠消息幂等检测避免重复通知。
        claim = f"{_SCHED_CLAIM_PREFIX}{now}"
        with self.db.tx(write=True) as conn:
            due = conn.execute(
                "SELECT * FROM scheduled_pushes WHERE status='pending' AND run_at<=? ORDER BY run_at ASC LIMIT 20",
                (now,),
            ).fetchall()
            due_list = [dict(r) for r in due]
            for item in due_list:
                conn.execute(
                    "UPDATE scheduled_pushes SET status='processing', last_error=? WHERE id=?",
                    (claim, item["id"]),
                )

        for item in due_list:
            try:
                raw_obj = json.loads(item["payload_json"])
                if isinstance(raw_obj, dict) and "__poster_meta__" in raw_obj and "payload" in raw_obj:
                    meta = raw_obj.get("__poster_meta__") or {}
                    scope = str(meta.get("channel_scope") or "")
                    sched_source = str(meta.get("source") or "scheduled")
                    sched_owner = meta.get("owner_key_id")
                    sched_sender = meta.get("sent_key_id")
                    payload = raw_obj["payload"]
                else:
                    scope = ""
                    sched_source = "scheduled"
                    sched_owner = None
                    sched_sender = None
                    payload = raw_obj
                # 旧版任务没有 __poster_meta__.owner_key_id：显式落到默认信箱并告警，
                # 避免把历史任务误投递到全量视图 / 串到别的信箱。
                try:
                    owner = int(sched_owner) if sched_owner is not None else 0
                except (TypeError, ValueError):
                    owner = 0
                if owner <= 0:
                    owner = self.default_owner_key_id()
                    logger.warning(
                        "scheduled push %s has no __poster_meta__.owner_key_id (legacy payload); "
                        "routing to default mailbox %s",
                        item["id"], owner,
                    )
                if not isinstance(payload, dict):
                    raise ValueError("scheduled payload must be a JSON object")

                # 无 card_key 的任务注入 sched-<id> 并强制归档，确保消息落库、可被幂等检测。
                has_card_key = any(
                    payload.get(k) not in (None, "")
                    for k in ("card_key", "collapse_key", "collapseKey", "id")
                )
                if not has_card_key:
                    payload = dict(payload)
                    payload["card_key"] = f"sched-{item['id']}"
                    payload["is_archive"] = True
                final_card_key = _normalize_slug(
                    str(
                        payload.get("card_key")
                        or payload.get("collapse_key")
                        or payload.get("collapseKey")
                        or payload.get("id")
                        or ""
                    ),
                    LIMITS["card_key"],
                    lower=False,
                )

                # 投递前检查 (owner_key_id, card_key) 是否已存在近期消息：
                # 从崩溃中恢复的任务（可能有「push 成功但状态未落库」的歧义窗口），
                # 以及注入了专属 sched-<id> 的新建任务，都靠该检测避免重复通知。
                # 自带 card_key 的 upsert/patch 任务不检测：其目标消息往往在调度前
                # 就已存在（例如延迟修改实时卡片），检测会误吞掉合法更新。
                recovered = str(item.get("last_error") or "").startswith(_SCHED_CLAIM_PREFIX)
                already_delivered = False
                if final_card_key and (recovered or not has_card_key):
                    with self.db.tx(write=False) as conn:
                        already_delivered = conn.execute(
                            "SELECT 1 FROM messages WHERE owner_key_id=? AND card_key=? "
                            "AND updated_at >= ? LIMIT 1",
                            (owner, final_card_key, float(item["run_at"]) - 2.0),
                        ).fetchone() is not None
                if already_delivered:
                    logger.info(
                        "scheduled push %s already delivered (message %s/%s exists); "
                        "marking sent without re-notify",
                        item["id"], owner, final_card_key,
                    )
                else:
                    try:
                        sender_kid = int(sched_sender) if sched_sender is not None else owner
                    except (TypeError, ValueError):
                        sender_kid = owner
                    self.push(
                        payload,
                        channel_scope=scope,
                        source=sched_source,
                        owner_key_id=owner,
                        sent_key_id=sender_kid if sender_kid > 0 else owner,
                        sync_delivery=False,
                    )
                with self.db.tx(write=True) as conn:
                    conn.execute(
                        "UPDATE scheduled_pushes SET status='sent', last_error='' "
                        "WHERE id=? AND status='processing'",
                        (item["id"],),
                    )
                dispatched += 1
            except Exception as exc:
                logger.warning("scheduled push %s failed: %s", item["id"], exc)
                with self.db.tx(write=True) as conn:
                    conn.execute(
                        "UPDATE scheduled_pushes SET status='failed', last_error=? "
                        "WHERE id=? AND status='processing'",
                        (str(exc)[:240], item["id"]),
                    )

        purged_records: list[tuple[int, int, str, str]] = []
        with self.db.tx(write=True) as conn:
            expired = conn.execute(
                "SELECT id, owner_key_id, card_key, kind FROM messages WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            ).fetchall()
            for r in expired:
                purged_records.append((int(r["id"]), int(r["owner_key_id"] or 0), str(r["card_key"] or ""), str(r["kind"] or "message")))
            purged += self._delete_message_rows(conn, expired)

            all_chs = conn.execute(
                "SELECT id, parent_id, retention_days, owner_key_id FROM channels"
            ).fetchall()
            ch_parent = {str(r["id"]): str(r["parent_id"] or "") for r in all_chs}
            ch_ret_raw = {str(r["id"]): int(r["retention_days"] or 0) for r in all_chs}
            ch_owner_map = {str(r["id"]): int(r["owner_key_id"] or 0) for r in all_chs}
            for cid in ch_ret_raw:
                eff_ret = ch_ret_raw[cid]
                if eff_ret <= 0:
                    seen = {cid}
                    pid = ch_parent.get(cid, "")
                    while pid and pid not in seen:
                        seen.add(pid)
                        if ch_ret_raw.get(pid, 0) > 0:
                            eff_ret = ch_ret_raw[pid]
                            break
                        pid = ch_parent.get(pid, "")
                if eff_ret <= 0:
                    continue
                cutoff = now - eff_ret * 86400
                # 保护已置顶、已收藏与稍后阅读消息不被留存清理误删；有归属的频道仅清理该归属信箱。
                ch_own = ch_owner_map.get(cid, 0)
                if ch_own > 0:
                    stale = conn.execute(
                        "SELECT id, owner_key_id, card_key, kind FROM messages "
                        "WHERE channel_id=? AND owner_key_id=? AND kind='message' AND pinned=0 AND starred=0 "
                        "AND read_later_at<=0 AND created_at <= ?",
                        (cid, ch_own, cutoff),
                    ).fetchall()
                else:
                    stale = conn.execute(
                        "SELECT id, owner_key_id, card_key, kind FROM messages "
                        "WHERE channel_id=? AND kind='message' AND pinned=0 AND starred=0 "
                        "AND read_later_at<=0 AND created_at <= ?",
                        (cid, cutoff),
                    ).fetchall()
                for r in stale:
                    purged_records.append((int(r["id"]), int(r["owner_key_id"] or 0), str(r["card_key"] or ""), str(r["kind"] or "message")))
                purged += self._delete_message_rows(conn, stale)

            # sent / failed 记录同样按 7 天保留期清理，避免失败任务永久堆积。
            conn.execute(
                "DELETE FROM scheduled_pushes WHERE status IN ('sent','failed') AND created_at < ?",
                (now - 7 * 86400,),
            )

        if purged:
            # 对单次清理数量温和的场景逐条下发删除增量事件，确保客户端立即移除内存与本地缓存中的过期条目。
            owner_channels_cache: dict[int, tuple[int, list[dict[str, Any]]]] = {}
            for msg_id, own_id, ck, kind_val in purged_records[:50]:
                if own_id not in owner_channels_cache:
                    self._invalidate_channels_cache(own_id)
                    owner_channels_cache[own_id] = (
                        self.unread_count(owner_key_id=own_id),
                        self.list_channels(owner_key_id=own_id),
                    )
                own_unread, own_chs = owner_channels_cache[own_id]
                self.hub.publish(
                    "message_delete",
                    {"id": msg_id, "card_key": ck, "unread": own_unread, "channels": own_chs},
                    owner_key_id=own_id,
                )
                self._emit_sync_event(
                    owner_key_id=own_id,
                    entity_type="live_card" if kind_val == "live_card" else "message",
                    entity_id=str(ck or msg_id),
                    op="delete",
                    payload={"id": msg_id, "card_key": ck, "unread": own_unread, "channels": own_chs},
                )
            self._publish_owner_scoped("badge_sync")
        if (purged and (now - self._last_media_gc >= 60.0)) or (now - self._last_media_gc >= 600.0):
            self._last_media_gc = now
            self.gc_orphan_media()
        outbox_res = self.process_due_outbox()
        return {"dispatched": dispatched, "purged": purged, "outbox": outbox_res}

    def _next_wakeup_delay(self) -> float:
        now = time.time()
        next_ts: float | None = None
        try:
            with self.db.tx(write=False) as conn:
                r1 = conn.execute(
                    "SELECT MIN(run_at) FROM scheduled_pushes WHERE status='pending'"
                ).fetchone()[0]
                if r1 is not None:
                    next_ts = float(r1)
                r_ob = conn.execute(
                    "SELECT MIN(next_retry_at) FROM delivery_outbox WHERE status='pending'"
                ).fetchone()[0]
                if r_ob is not None:
                    next_ts = min(next_ts, float(r_ob)) if next_ts is not None else float(r_ob)
                r2 = conn.execute(
                    "SELECT MIN(expires_at) FROM messages WHERE expires_at > 0"
                ).fetchone()[0]
                if r2 is not None:
                    next_ts = min(next_ts, float(r2)) if next_ts is not None else float(r2)
                has_ret = conn.execute(
                    "SELECT 1 FROM channels WHERE retention_days > 0 LIMIT 1"
                ).fetchone()
                if has_ret:
                    ret_due = now + 60.0
                    next_ts = min(next_ts, ret_due) if next_ts is not None else ret_due
        except Exception:
            return 5.0
        if next_ts is None:
            return 60.0
        return max(0.2, min(60.0, next_ts - now))

    def _background_loop(self) -> None:
        while not self._stop.is_set() and not getattr(self.db, "_closed", False):
            with self._bg_cond:
                gen_before = self._bg_gen
            try:
                self.process_due_tasks()
            except RuntimeError:
                if self._stop.is_set() or getattr(self.db, "_closed", False):
                    break
                logger.exception("Background task loop error")
            except Exception:
                logger.exception("Background task loop error")
            if self._stop.is_set() or getattr(self.db, "_closed", False):
                break
            try:
                self._recover_stuck_scheduled_pushes(stale_only=True)
                self._recover_stuck_outbox(stale_only=True)
            except RuntimeError:
                if self._stop.is_set() or getattr(self.db, "_closed", False):
                    break
                logger.exception("Failed to recover stuck scheduled pushes in background loop")
            except Exception:
                logger.exception("Failed to recover stuck scheduled pushes in background loop")
            now = time.time()
            if now - self._last_revoked_prune >= _REVOKED_PRUNE_INTERVAL:
                self._last_revoked_prune = now
                try:
                    self.prune_revoked_sessions()
                except RuntimeError:
                    if self._stop.is_set() or getattr(self.db, "_closed", False):
                        break
                    logger.exception("Failed to prune revoked sessions in background loop")
                except Exception:
                    logger.exception("Failed to prune revoked sessions in background loop")
            delay = self._next_wakeup_delay()
            with self._bg_cond:
                if not self._stop.is_set() and self._bg_gen == gen_before:
                    self._bg_cond.wait(timeout=delay)

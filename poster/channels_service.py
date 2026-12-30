"""Channel hierarchy, cached unread/channel rollups, and channel CRUD mixin for PosterService."""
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



from .sse import _EncodedSSEPayload, _encode_sse_frame


def _slim_blocks_for_list(blocks: Any):
    from .service import _slim_blocks_for_list as _impl
    return _impl(blocks)

class ChannelsServiceMixin:
    @staticmethod
    def _rollup_channel_stats(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach direct_unread/direct_active_unread/direct_total/direct_live_cards and roll up sub-channel counts up to all ancestors (up to 3 levels)."""
        by_id: dict[str, dict[str, Any]] = {}
        out: list[dict[str, Any]] = []
        for raw in items:
            item = dict(raw)
            item.setdefault("parent_id", "")
            item.setdefault("icon_locked", 0)
            u = int(item.get("unread") or 0)
            au = int(item.get("active_unread") or 0)
            t = int(item.get("total") or 0)
            lc = int(item.get("live_cards") or 0)
            item["direct_unread"] = u
            item["direct_active_unread"] = au
            item["direct_total"] = t
            item["direct_live_cards"] = lc
            item["unread"] = u
            item["active_unread"] = au
            item["total"] = t
            item["live_cards"] = lc
            out.append(item)
            by_id[str(item["id"])] = item
        for item in out:
            seen = {str(item["id"])}
            pid = str(item.get("parent_id") or "")
            while pid and pid in by_id and pid not in seen:
                seen.add(pid)
                ancestor = by_id[pid]
                ancestor["unread"] += item["direct_unread"]
                ancestor["active_unread"] += item["direct_active_unread"]
                ancestor["total"] += item["direct_total"]
                ancestor["live_cards"] += item["direct_live_cards"]
                pid = str(ancestor.get("parent_id") or "")
        return out

    _MAX_GLOBAL_CHANNELS = 200
    _MAX_CHANNEL_DEPTH = 3

    def _load_channel_parent_map(self, conn) -> dict[str, str]:
        rows = conn.execute("SELECT id, parent_id FROM channels").fetchall()
        return {str(r["id"]): str(r["parent_id"] or "") for r in rows}

    def _channel_depth(self, parent_map: dict[str, str], cid: str) -> int:
        depth = 1
        seen = {cid}
        cur = parent_map.get(cid, "")
        while cur and cur in parent_map and cur not in seen:
            seen.add(cur)
            depth += 1
            cur = parent_map.get(cur, "")
        return depth

    def _channel_subtree_height(self, parent_map: dict[str, str], cid: str) -> int:
        children_by_parent: dict[str, list[str]] = {}
        for node, pid in parent_map.items():
            if pid:
                children_by_parent.setdefault(pid, []).append(node)
        max_h = 1
        stack = [(cid, 1)]
        seen = {cid}
        while stack:
            node, h = stack.pop()
            if h > max_h:
                max_h = h
            for child in children_by_parent.get(node, ()):
                if child not in seen:
                    seen.add(child)
                    stack.append((child, h + 1))
        return max_h

    def _channel_subtree_ids(self, conn, channel_id: str) -> list[str]:
        parent_map = self._load_channel_parent_map(conn)
        children_by_parent: dict[str, list[str]] = {}
        for node, pid in parent_map.items():
            if pid:
                children_by_parent.setdefault(pid, []).append(node)
        result = [channel_id]
        seen = {channel_id}
        queue = [channel_id]
        while queue:
            cur = queue.pop(0)
            for child in children_by_parent.get(cur, ()):
                if child not in seen:
                    seen.add(child)
                    result.append(child)
                    queue.append(child)
        return result

    def ensure_channel(
        self,
        conn,
        channel_id: str,
        display_name: str = "",
        *,
        parent_id: str = "",
        parent_display: str = "",
        parent_icon: str = "",
        parent_color: str = "",
        icon: str = "",
        icon_force: bool = False,
        color: str = "",
        allow_mutate_existing: bool = True,
        owner_key_id: int | None = None,
        default_show_in_inbox: bool = True,
    ) -> dict[str, Any]:
        clean_parent = ""
        parent_row: dict[str, Any] | None = None
        if parent_id and parent_id != channel_id and channel_id != "default":
            clean_parent = _SAFE_SLUG_RE.sub("-", parent_id.strip()).strip("-").lower()[:48]
            if clean_parent and clean_parent != channel_id:
                parent_row = self.ensure_channel(
                    conn,
                    clean_parent,
                    parent_display or clean_parent,
                    icon=parent_icon,
                    icon_force=icon_force,
                    color=parent_color,
                    allow_mutate_existing=allow_mutate_existing,
                    owner_key_id=owner_key_id,
                    default_show_in_inbox=default_show_in_inbox,
                )
                parent_map = self._load_channel_parent_map(conn)
                # 最多三级分类：若父级本身已是三级分类，则回退至其父级（作为三级兄弟）。
                if self._channel_depth(parent_map, clean_parent) >= self._MAX_CHANNEL_DEPTH:
                    fallback_parent = str(parent_row.get("parent_id") or "")
                    if fallback_parent and fallback_parent != channel_id:
                        clean_parent = fallback_parent
                        parent_row = self.ensure_channel(
                            conn,
                            clean_parent,
                            clean_parent,
                            allow_mutate_existing=allow_mutate_existing,
                            owner_key_id=owner_key_id,
                            default_show_in_inbox=default_show_in_inbox,
                        )
                    else:
                        clean_parent = ""
                        parent_row = None
            else:
                clean_parent = ""

        clean_display = (display_name or "").strip()[:48]
        norm_icon = _normalize_channel_icon(icon, default="") if icon else ""
        norm_color = color if color in VALID_TONES else ""

        row = conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone()
        if row:
            rec = dict(row)
            updates: list[str] = []
            params: list[Any] = []
            can_fill_defaults = allow_mutate_existing
            if (
                not can_fill_defaults
                and owner_key_id is not None
                and not int(rec.get("icon_locked") or 0)
                and channel_id != "default"
            ):
                # 非默认密钥仅可为「无人共享且仍为默认占位」的自有频道补齐首次中文名/图标，
                # 绝不覆写已配置的非默认名称/图标，也绝不修改其他信箱在用的频道。
                subtree = self._channel_subtree_ids(conn, channel_id)
                ph = ",".join("?" for _ in subtree)
                other_row = conn.execute(
                    f"SELECT 1 FROM messages WHERE channel_id IN ({ph}) AND owner_key_id != ? LIMIT 1",
                    (*subtree, int(owner_key_id)),
                ).fetchone()
                can_fill_defaults = other_row is None

            # 仅允许管理员或默认信箱密钥在推送时覆写已有全局频道的父级/图标，
            # 防止任意自注册或普通推送密钥篡改全局频道图标或强行解锁 icon_locked。
            if allow_mutate_existing:
                if clean_parent and not str(rec.get("parent_id") or "") and channel_id != "default":
                    pmap = self._load_channel_parent_map(conn)
                    if self._channel_depth(pmap, clean_parent) + self._channel_subtree_height(pmap, channel_id) <= self._MAX_CHANNEL_DEPTH:
                        updates.append("parent_id=?")
                        params.append(clean_parent)
                if norm_icon and (icon_force or not int(rec.get("icon_locked") or 0)) and rec.get("icon") != norm_icon:
                    updates.append("icon=?")
                    params.append(norm_icon)
                    if icon_force:
                        updates.append("icon_locked=0")
            elif can_fill_defaults:
                if norm_icon and rec.get("icon") in ("", "📌") and rec.get("icon") != norm_icon:
                    updates.append("icon=?")
                    params.append(norm_icon)

            if can_fill_defaults and channel_id != "default":
                default_names = {"", channel_id}
                if "." in channel_id:
                    default_names.add(channel_id.rsplit(".", 1)[-1])
                if clean_display and clean_display not in default_names and rec.get("name") in default_names:
                    updates.append("name=?")
                    params.append(clean_display)
                if (
                    norm_color
                    and not int(rec.get("icon_locked") or 0)
                    and rec.get("color") in ("", "accent")
                    and rec.get("color") != norm_color
                ):
                    updates.append("color=?")
                    params.append(norm_color)
            if (
                default_show_in_inbox
                and not int(rec.get("show_in_inbox", 1))
                and not int(rec.get("inbox_locked") or 0)
            ):
                # 实时卡自动创建的隐藏频道（inbox_locked=0）在首次收到普通消息时自动恢复收件箱可见，
                # 用户手工关闭的隐藏频道（inbox_locked=1）绝不覆写。
                updates.append("show_in_inbox=1")
            if updates:
                params.append(channel_id)
                conn.execute(f"UPDATE channels SET {', '.join(updates)} WHERE id=?", params)
                rec = dict(conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone())
            if default_show_in_inbox and rec.get("parent_id"):
                seen_inb = {channel_id}
                anc_pid = str(rec.get("parent_id") or "")
                while anc_pid and anc_pid not in seen_inb:
                    seen_inb.add(anc_pid)
                    a_row = conn.execute(
                        "SELECT id, parent_id, show_in_inbox, inbox_locked FROM channels WHERE id=?",
                        (anc_pid,),
                    ).fetchone()
                    if not a_row:
                        break
                    if not int(a_row["show_in_inbox"]) and not int(a_row["inbox_locked"] or 0):
                        conn.execute("UPDATE channels SET show_in_inbox=1 WHERE id=?", (anc_pid,))
                    anc_pid = str(a_row["parent_id"] or "")
            # 子分类未配置免打扰时段时沿父链向上继承最近祖先的免打扰配置（三级 → 二级 → 一级）。
            if not rec.get("quiet_start") and not rec.get("quiet_end") and rec.get("parent_id"):
                seen_anc = {channel_id}
                cur_pid = str(rec.get("parent_id") or "")
                while cur_pid and cur_pid not in seen_anc:
                    seen_anc.add(cur_pid)
                    p_rec = (
                        parent_row
                        if parent_row and str(parent_row.get("id") or "") == cur_pid
                        else conn.execute("SELECT * FROM channels WHERE id=?", (cur_pid,)).fetchone()
                    )
                    if not p_rec:
                        break
                    if p_rec["quiet_start"] or p_rec["quiet_end"]:
                        rec["effective_quiet_start"] = p_rec["quiet_start"]
                        rec["effective_quiet_end"] = p_rec["quiet_end"]
                        break
                    cur_pid = str(p_rec["parent_id"] or "")
            return rec

        # 全局频道总数上限防护，防止恶意密钥批量推送随机频道名污染全局列表。
        ch_count = int(conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0])
        if ch_count >= self._MAX_GLOBAL_CHANNELS and channel_id != "default":
            fallback = conn.execute("SELECT * FROM channels WHERE id='default'").fetchone()
            if fallback:
                return dict(fallback)

        now = time.time()
        name = (display_name or channel_id).strip()[:48]
        init_icon = norm_icon or "📌"
        init_color = norm_color or (str(parent_row["color"]) if parent_row and parent_row.get("color") in VALID_TONES else "accent")
        init_show_in_inbox = 1 if (default_show_in_inbox or channel_id == "default") else 0
        init_owner = 0 if channel_id == "default" else int(owner_key_id or 0)
        conn.execute(
            "INSERT OR IGNORE INTO channels(id, name, icon, color, show_in_inbox, sort_order, parent_id, icon_locked, inbox_locked, owner_key_id, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,0,?,?)",
            (channel_id, name, init_icon, init_color, init_show_in_inbox, 50, clean_parent, 0, init_owner, now),
        )
        rec = dict(conn.execute("SELECT * FROM channels WHERE id=?", (channel_id,)).fetchone())
        if default_show_in_inbox and rec.get("parent_id"):
            seen_inb = {channel_id}
            anc_pid = str(rec.get("parent_id") or "")
            while anc_pid and anc_pid not in seen_inb:
                seen_inb.add(anc_pid)
                a_row = conn.execute(
                    "SELECT id, parent_id, show_in_inbox, inbox_locked FROM channels WHERE id=?",
                    (anc_pid,),
                ).fetchone()
                if not a_row:
                    break
                if not int(a_row["show_in_inbox"]) and not int(a_row["inbox_locked"] or 0):
                    conn.execute("UPDATE channels SET show_in_inbox=1 WHERE id=?", (anc_pid,))
                anc_pid = str(a_row["parent_id"] or "")
        if not rec.get("quiet_start") and not rec.get("quiet_end") and parent_row:
            rec["effective_quiet_start"] = parent_row.get("quiet_start", "")
            rec["effective_quiet_end"] = parent_row.get("quiet_end", "")
        return rec

    def default_owner_key_id(self) -> int:
        """Mailbox owner used for admin-originated pushes and anonymous reads."""
        cache = self._load_keys_cache()
        if cache:
            return min(int(rec["id"]) for rec in cache.values())
        with self.db.tx(write=False) as conn:
            row = conn.execute("SELECT id FROM push_keys ORDER BY id ASC LIMIT 1").fetchone()
        return int(row[0]) if row else 0

    def _owner_scoped_snapshot(self, owner_ids: list[int]) -> dict[str, Any]:
        """两次聚合查询构造所有订阅 owner 的未读/频道快照。

        替代原先每个 owner 各做 unread_count() + list_channels() 的 2N 次 DB 查询；
        频道统计按 (channel_id, owner_key_id) 分组，各 owner 只累加自己的消息，
        不会串数据。admin 视图为所有 owner 分组之和，等价于无 owner 过滤的全量查询。
        """
        now = time.time()
        with self.db.tx(write=False) as conn:
            unread_rows = conn.execute(
                "SELECT m.owner_key_id AS owner, COUNT(*) AS n FROM messages m "
                "WHERE m.is_read=0 AND m.kind='message' AND m.level != 'passive' AND (m.expires_at=0 OR m.expires_at>?) "
                "AND COALESCE((SELECT c.show_in_inbox FROM channels c WHERE c.id = m.channel_id), 1) = 1 "
                "GROUP BY m.owner_key_id",
                (now,),
            ).fetchall()
            ch_rows = conn.execute(
                """
                SELECT c.*, m.owner_key_id AS _owner,
                    COALESCE(SUM(CASE WHEN m.is_read=0 AND m.kind='message' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS unread,
                    COALESCE(SUM(CASE WHEN m.is_read=0 AND m.kind='message' AND m.level != 'passive' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS active_unread,
                    COALESCE(SUM(CASE WHEN m.id IS NOT NULL AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS total,
                    COALESCE(SUM(CASE WHEN m.kind='live_card' AND (m.expires_at=0 OR m.expires_at>?) THEN 1 ELSE 0 END), 0) AS live_cards
                FROM channels c
                LEFT JOIN messages m ON m.channel_id = c.id
                GROUP BY c.id, m.owner_key_id
                ORDER BY c.sort_order ASC, c.created_at ASC
                """,
                (now, now, now, now),
            ).fetchall()

        unread_by_owner = {
            int(r["owner"]): int(r["n"]) for r in unread_rows if r["owner"] is not None
        }
        wanted = {int(o) for o in owner_ids}
        zeros: dict[str, int] = {"unread": 0, "active_unread": 0, "total": 0, "live_cards": 0}
        channel_base: dict[str, dict[str, Any]] = {}
        owner_stats: dict[int, dict[str, dict[str, int]]] = {o: {} for o in wanted}
        admin_stats: dict[str, dict[str, int]] = {}
        for r in ch_rows:
            base = dict(r)
            cid = str(base["id"])
            owner_raw = base.pop("_owner", None)
            stats = {k: int(base.pop(k, 0) or 0) for k in ("unread", "active_unread", "total", "live_cards")}
            channel_base.setdefault(cid, base)
            agg_admin = admin_stats.setdefault(cid, dict(zeros))
            for k, v in stats.items():
                agg_admin[k] += v
            if owner_raw is not None and int(owner_raw) in owner_stats:
                agg_owner = owner_stats[int(owner_raw)].setdefault(cid, dict(zeros))
                for k, v in stats.items():
                    agg_owner[k] += v
        ordered = sorted(
            channel_base.items(),
            key=lambda kv: (
                int(kv[1].get("sort_order") or 0),
                float(kv[1].get("created_at") or 0),
                kv[0],
            ),
        )

        def build(
            stat_map: dict[str, dict[str, int]],
            *,
            isolate_other_owners: bool = False,
            target_owner: int | None = None,
        ) -> list[dict[str, Any]]:
            rolled = self._rollup_channel_stats([dict(base, **stat_map.get(cid, zeros)) for cid, base in ordered])
            if not isolate_other_owners:
                return rolled
            by_id = {str(it["id"]): it for it in rolled}
            other_rolled: dict[str, int] = {}
            for cid, _ in ordered:
                admin_tot = int(admin_stats.get(cid, zeros).get("total", 0))
                own_tot = int(stat_map.get(cid, zeros).get("total", 0))
                other_rolled[cid] = max(0, admin_tot - own_tot)
            for it in rolled:
                cid = str(it["id"])
                direct_other = other_rolled.get(cid, 0)
                if direct_other <= 0:
                    continue
                seen = {cid}
                pid = str(it.get("parent_id") or "")
                while pid and pid in by_id and pid not in seen:
                    seen.add(pid)
                    other_rolled[pid] = other_rolled.get(pid, 0) + direct_other
                    pid = str(by_id[pid].get("parent_id") or "")
            return [
                it
                for it in rolled
                if str(it["id"]) == "default"
                or int(it.get("total") or 0) > 0
                or (target_owner is not None and int(it.get("owner_key_id") or 0) == int(target_owner))
                or (int(it.get("owner_key_id") or 0) == 0 and other_rolled.get(str(it["id"]), 0) == 0)
            ]

        return {
            "unread": {o: unread_by_owner.get(o, 0) for o in wanted},
            "admin_unread": sum(unread_by_owner.values()),
            "channels": {o: build(st, isolate_other_owners=True, target_owner=o) for o, st in owner_stats.items()},
            "admin_channels": build(admin_stats),
        }

    def _publish_owner_scoped(self, event: str, extra: dict[str, Any] | None = None) -> None:
        """全局事件按订阅 owner 分别计算数据后投递；管理端单独收到一份全局事件。"""
        shared = dict(extra or {})
        owners = self.hub.owner_ids()
        snap = self._owner_scoped_snapshot(owners)
        for owner in owners:
            payload = {
                "unread": snap["unread"].get(owner, 0),
                "channels": snap["channels"].get(owner, []),
                **shared,
            }
            self.hub.publish(event, payload, owner_key_id=owner)
        self.hub.publish(
            event,
            {"unread": snap["admin_unread"], "channels": snap["admin_channels"], **shared},
            admin_only=True,
        )

    def _invalidate_channels_cache(self, owner_key_id: int | None = None) -> None:
        with self._channels_cache_lock:
            if owner_key_id is None:
                self._channels_cache.clear()
            else:
                self._channels_cache.pop(int(owner_key_id), None)
                self._channels_cache.pop(None, None)

    def _bump_channels_cache_on_new_message(
        self,
        owner_key_id: int,
        channel_id: str,
        *,
        level: str,
    ) -> list[dict[str, Any]] | None:
        """O(depth<=3) in-memory incremental rollup for high-frequency message inserts without full SQL GROUP BY."""
        now = time.time()
        is_active = level != "passive"
        with self._channels_cache_lock:
            entry = self._channels_cache.get(owner_key_id)
            if not entry or (now - entry[0]) > 30.0:
                self._channels_cache.pop(None, None)
                return None
            cached_list = entry[1]
            by_id = {str(it["id"]): it for it in cached_list}
            if channel_id not in by_id:
                self._channels_cache.pop(owner_key_id, None)
                self._channels_cache.pop(None, None)
                return None
            # Update direct counters on the target channel and rolled-up counters along its ancestor chain.
            target = by_id[channel_id]
            target["direct_total"] = int(target.get("direct_total") or 0) + 1
            target["direct_unread"] = int(target.get("direct_unread") or 0) + 1
            if is_active:
                target["direct_active_unread"] = int(target.get("direct_active_unread") or 0) + 1
            seen: set[str] = set()
            cur_id = channel_id
            while cur_id and cur_id in by_id and cur_id not in seen:
                seen.add(cur_id)
                node = by_id[cur_id]
                node["total"] = int(node.get("total") or 0) + 1
                node["unread"] = int(node.get("unread") or 0) + 1
                if is_active:
                    node["active_unread"] = int(node.get("active_unread") or 0) + 1
                cur_id = str(node.get("parent_id") or "")
            self._channels_cache[owner_key_id] = (now, cached_list)
            self._channels_cache.pop(None, None)
            return [dict(it) for it in cached_list]

    def _bump_channels_cache_on_read_toggle(
        self,
        owner_key_id: int,
        channel_id: str,
        *,
        level: str,
        delta: int,
    ) -> list[dict[str, Any]] | None:
        """O(depth<=3) in-memory unread rollup for read/unread mutations without full SQL GROUP BY."""
        if delta == 0:
            return None
        now = time.time()
        is_active = level != "passive"
        with self._channels_cache_lock:
            entry = self._channels_cache.get(owner_key_id)
            if not entry or (now - entry[0]) > 30.0:
                self._channels_cache.pop(None, None)
                return None
            cached_list = entry[1]
            by_id = {str(it["id"]): it for it in cached_list}
            if channel_id not in by_id:
                self._channels_cache.pop(owner_key_id, None)
                self._channels_cache.pop(None, None)
                return None
            target = by_id[channel_id]
            target["direct_unread"] = max(0, int(target.get("direct_unread") or 0) + delta)
            if is_active:
                target["direct_active_unread"] = max(0, int(target.get("direct_active_unread") or 0) + delta)
            seen: set[str] = set()
            cur_id = channel_id
            while cur_id and cur_id in by_id and cur_id not in seen:
                seen.add(cur_id)
                node = by_id[cur_id]
                node["unread"] = max(0, int(node.get("unread") or 0) + delta)
                if is_active:
                    node["active_unread"] = max(0, int(node.get("active_unread") or 0) + delta)
                cur_id = str(node.get("parent_id") or "")
            self._channels_cache[owner_key_id] = (now, cached_list)
            self._channels_cache.pop(None, None)
            return [dict(it) for it in cached_list]

    def _cached_unread_count(self, owner_key_id: int) -> int | None:
        now = time.time()
        with self._channels_cache_lock:
            entry = self._channels_cache.get(owner_key_id)
            if not entry or (now - entry[0]) > 30.0:
                return None
            return sum(
                int(c.get("direct_active_unread") or 0)
                for c in entry[1]
                if int(c.get("show_in_inbox", 1)) == 1
            )

    @staticmethod
    def _slim_message_for_sync(msg: dict[str, Any]) -> dict[str, Any]:
        """Shrink ordinary message payload for SSE/sync_events to avoid 38KB+ HTML bloat; keep live_card intact."""
        if str(msg.get("kind") or "message") == "live_card":
            return msg
        slim = dict(msg)
        slim_blocks, _ = _slim_blocks_for_list(msg.get("blocks"))
        body_str = str(msg.get("body") or "")
        body_truncated = len(body_str) > 400
        if body_truncated:
            slim["body"] = body_str[:400] + "…"
        if body_truncated or slim_blocks != (msg.get("blocks") or []):
            slim["blocks"] = slim_blocks
            slim["lite"] = True
        slim.pop("history", None)
        return slim

    def list_channels(self, owner_key_id: int | None = None) -> list[dict[str, Any]]:
        now = time.time()
        cache_key = None if owner_key_id is None else int(owner_key_id)
        with self._channels_cache_lock:
            hit = self._channels_cache.get(cache_key)
            if hit is not None and (now - hit[0]) <= 30.0:
                return [dict(it) for it in hit[1]]
        with self.db.tx(write=False) as conn:
            if owner_key_id is None:
                rows = conn.execute(
                    """
                    SELECT
                        c.*,
                        COALESCE(agg.unread, 0) AS unread,
                        COALESCE(agg.active_unread, 0) AS active_unread,
                        COALESCE(agg.total, 0) AS total,
                        COALESCE(agg.live_cards, 0) AS live_cards
                    FROM channels c
                    LEFT JOIN (
                        SELECT
                            channel_id,
                            SUM(CASE WHEN is_read=0 AND kind='message' THEN 1 ELSE 0 END) AS unread,
                            SUM(CASE WHEN is_read=0 AND kind='message' AND level != 'passive' THEN 1 ELSE 0 END) AS active_unread,
                            COUNT(*) AS total,
                            SUM(CASE WHEN kind='live_card' THEN 1 ELSE 0 END) AS live_cards
                        FROM messages
                        WHERE expires_at=0 OR expires_at>?
                        GROUP BY channel_id
                    ) agg ON agg.channel_id = c.id
                    ORDER BY c.sort_order ASC, c.created_at ASC
                    """,
                    [now],
                ).fetchall()
                result = self._rollup_channel_stats([dict(r) for r in rows])
                with self._channels_cache_lock:
                    self._channels_cache[None] = (now, [dict(it) for it in result])
                return result

            rows = conn.execute(
                """
                SELECT
                    c.*,
                    COALESCE(agg.unread, 0) AS unread,
                    COALESCE(agg.active_unread, 0) AS active_unread,
                    COALESCE(agg.total, 0) AS total,
                    COALESCE(agg.live_cards, 0) AS live_cards,
                    COALESCE(agg._other_total, 0) AS _other_total
                FROM channels c
                LEFT JOIN (
                    SELECT
                        channel_id,
                        SUM(CASE WHEN owner_key_id = ? AND is_read=0 AND kind='message' THEN 1 ELSE 0 END) AS unread,
                        SUM(CASE WHEN owner_key_id = ? AND is_read=0 AND kind='message' AND level != 'passive' THEN 1 ELSE 0 END) AS active_unread,
                        SUM(CASE WHEN owner_key_id = ? THEN 1 ELSE 0 END) AS total,
                        SUM(CASE WHEN owner_key_id = ? AND kind='live_card' THEN 1 ELSE 0 END) AS live_cards,
                        SUM(CASE WHEN owner_key_id != ? THEN 1 ELSE 0 END) AS _other_total
                    FROM messages
                    WHERE expires_at=0 OR expires_at>?
                    GROUP BY channel_id
                ) agg ON agg.channel_id = c.id
                ORDER BY c.sort_order ASC, c.created_at ASC
                """,
                [owner_key_id, owner_key_id, owner_key_id, owner_key_id, owner_key_id, now],
            ).fetchall()
            raw_items = [dict(r) for r in rows]
            rolled = self._rollup_channel_stats(raw_items)
            # 同步上卷其他信箱在各频道及子频道下的有效记录数，隐藏仅属于其他信箱的专属频道（含纯实时卡频道）。
            by_id = {str(it["id"]): it for it in rolled}
            other_rolled: dict[str, int] = {str(it["id"]): int(it.pop("_other_total", 0) or 0) for it in rolled}
            for it in rolled:
                cid = str(it["id"])
                direct_other = other_rolled.get(cid, 0)
                if direct_other <= 0:
                    continue
                seen = {cid}
                pid = str(it.get("parent_id") or "")
                while pid and pid in by_id and pid not in seen:
                    seen.add(pid)
                    other_rolled[pid] = other_rolled.get(pid, 0) + direct_other
                    pid = str(by_id[pid].get("parent_id") or "")
            result = [
                it
                for it in rolled
                if str(it["id"]) == "default"
                or int(it.get("total") or 0) > 0
                or int(it.get("owner_key_id") or 0) == int(owner_key_id)
                or (int(it.get("owner_key_id") or 0) == 0 and other_rolled.get(str(it["id"]), 0) == 0)
            ]
            with self._channels_cache_lock:
                self._channels_cache[cache_key] = (now, [dict(it) for it in result])
            return result

    def upsert_channel(
        self,
        payload: dict[str, Any],
        *,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        raw_id = str(payload.get("id") or payload.get("name") or "").strip()
        cid = _SAFE_SLUG_RE.sub("-", raw_id).strip("-").lower()[:48]
        if not cid:
            cid = "ch-" + secrets.token_hex(3)
        name = str(payload.get("name") or cid).strip()[:48]
        icon = _normalize_channel_icon(payload.get("icon"), default="📌")
        color = str(payload.get("color") or "accent").strip()
        if color not in VALID_TONES:
            color = "accent"
        q_start = str(payload.get("quiet_start") or "").strip()
        q_end = str(payload.get("quiet_end") or "").strip()
        if q_start and not _HHMM_RE.match(q_start):
            raise ValueError("免打扰开始时间格式须为 HH:MM")
        if q_end and not _HHMM_RE.match(q_end):
            raise ValueError("免打扰结束时间格式须为 HH:MM")
        retention = max(0, min(3650, _to_int(payload.get("retention_days"), 0)))
        sort_order = max(-1000, min(1000, _to_int(payload.get("sort_order"), 50)))
        if "show_in_inbox" in payload:
            raw_show = payload.get("show_in_inbox")
            if isinstance(raw_show, bool):
                show_in_inbox = 1 if raw_show else 0
            elif isinstance(raw_show, (int, float)):
                show_in_inbox = 1 if int(raw_show) != 0 else 0
            else:
                show_in_inbox = 0 if str(raw_show).strip().lower() in {"0", "false", "no", "off", ""} else 1
        else:
            show_in_inbox = 1

        has_parent_field = "parent_id" in payload
        raw_parent = str(payload.get("parent_id") or "").strip()
        parent_id = _SAFE_SLUG_RE.sub("-", raw_parent).strip("-").lower()[:48] if raw_parent else ""
        if parent_id == cid or cid == "default":
            parent_id = ""

        has_icon_locked_field = "icon_locked" in payload
        icon_locked_explicit = _to_bool(payload.get("icon_locked"), False) if has_icon_locked_field else None

        now = time.time()
        with self.db.tx(write=True) as conn:
            existing_ch = conn.execute(
                "SELECT show_in_inbox, parent_id, icon, icon_locked, inbox_locked, owner_key_id FROM channels WHERE id=?",
                (cid,),
            ).fetchone()
            if cid == "default":
                resolved_owner = 0
            elif existing_ch is not None and int(existing_ch["owner_key_id"] or 0) > 0:
                resolved_owner = int(existing_ch["owner_key_id"])
            elif owner_key_id is not None and int(owner_key_id) > 0:
                resolved_owner = int(owner_key_id)
            else:
                resolved_owner = 0
            if "show_in_inbox" in payload:
                inbox_locked = 1
            elif existing_ch is not None:
                show_in_inbox = int(existing_ch["show_in_inbox"])
                inbox_locked = int(existing_ch["inbox_locked"] or 0)
            else:
                inbox_locked = 0
            if not has_parent_field and existing_ch is not None:
                parent_id = str(existing_ch["parent_id"] or "")

            if parent_id:
                parent_map = self._load_channel_parent_map(conn)
                if parent_id not in parent_map:
                    raise ValueError("指定的父分类不存在")
                # 防环校验：不能将当前分类自身或其任意子孙设为父分类。
                cur = parent_id
                seen_anc = set()
                while cur and cur in parent_map and cur not in seen_anc:
                    if cur == cid:
                        raise ValueError("不能将当前分类的子分类设为父分类")
                    seen_anc.add(cur)
                    cur = parent_map.get(cur, "")
                parent_depth = self._channel_depth(parent_map, parent_id)
                if parent_depth >= self._MAX_CHANNEL_DEPTH:
                    raise ValueError("最多支持三级分类，三级子分类下不能再嵌套")
                sub_height = self._channel_subtree_height(parent_map, cid) if cid in parent_map else 1
                if parent_depth + sub_height > self._MAX_CHANNEL_DEPTH:
                    raise ValueError("该分类下已有子分类，移动后将超过最大三级分类深度")

            if icon_locked_explicit is not None:
                icon_locked = 1 if icon_locked_explicit else 0
            elif "icon" in payload and (existing_ch is None or str(existing_ch["icon"] or "") != icon):
                # 客户端显式修改了频道图标，锁定以防后续外部推送覆盖。
                icon_locked = 1
            elif existing_ch is not None:
                icon_locked = int(existing_ch["icon_locked"] or 0)
            else:
                icon_locked = 0

            conn.execute(
                "INSERT INTO channels(id, name, icon, color, quiet_start, quiet_end, retention_days, show_in_inbox, sort_order, parent_id, icon_locked, inbox_locked, owner_key_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, icon=excluded.icon, color=excluded.color, "
                "quiet_start=excluded.quiet_start, quiet_end=excluded.quiet_end, retention_days=excluded.retention_days, "
                "show_in_inbox=excluded.show_in_inbox, sort_order=excluded.sort_order, parent_id=excluded.parent_id, "
                "icon_locked=excluded.icon_locked, inbox_locked=excluded.inbox_locked, owner_key_id=excluded.owner_key_id",
                (cid, name, icon, color, q_start, q_end, retention, show_in_inbox, sort_order, parent_id, icon_locked, inbox_locked, resolved_owner, now),
            )
            if resolved_owner > 0 and icon.startswith("/media/"):
                for fname in set(self._MEDIA_URL_RE.findall(icon)):
                    conn.execute(
                        "INSERT OR IGNORE INTO media_owners(filename, owner_key_id, created_at) VALUES (?,?,?)",
                        (fname, resolved_owner, now),
                    )
            row = dict(conn.execute("SELECT * FROM channels WHERE id=?", (cid,)).fetchone())
        if retention > 0:
            self._wake_bg()
        self._invalidate_channels_cache(resolved_owner if resolved_owner > 0 else None)
        if resolved_owner > 0:
            self.hub.publish(
                "channel_update",
                {
                    "channel": row,
                    "unread": self.unread_count(owner_key_id=resolved_owner),
                    "channels": self.list_channels(owner_key_id=resolved_owner),
                },
                owner_key_id=resolved_owner,
            )
            self._emit_sync_event(
                owner_key_id=resolved_owner,
                entity_type="channel",
                entity_id=cid,
                op="upsert",
                payload={"channel": row},
            )
        else:
            self._publish_owner_scoped("channel_update", {"channel": row})
            self._emit_sync_event(
                owner_key_id=0,
                entity_type="channel",
                entity_id=cid,
                op="upsert",
                payload={"channel": row},
            )
        return row

    def _delete_channels_core(
        self,
        channel_ids: list[str],
        *,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        """Atomically delete one or more channels (and their full descendant subtrees) in a single transaction."""
        normalized: list[str] = []
        skipped: list[str] = []
        seen_in: set[str] = set()
        for raw_cid in channel_ids:
            cid = str(raw_cid or "").strip()
            if not cid or cid in seen_in:
                continue
            seen_in.add(cid)
            if cid == "default":
                skipped.append("default")
                continue
            normalized.append(cid)

        if not normalized:
            return {
                "ok": True,
                "deleted_roots": [],
                "deleted_channels": [],
                "not_found": [],
                "skipped": skipped,
                "purged_messages": 0,
                "unread": None,
                "channels": None,
            }

        with self.db.tx(write=True) as conn:
            existing_rows = conn.execute(
                f"SELECT id, owner_key_id FROM channels WHERE id IN ({','.join('?' for _ in normalized)})",
                tuple(normalized),
            ).fetchall()
            existing_set = {str(r["id"]) for r in existing_rows}
            found_roots = [cid for cid in normalized if cid in existing_set]
            not_found = [cid for cid in normalized if cid not in existing_set]

            subtree_ids: list[str] = []
            seen_sub: set[str] = set()
            if found_roots:
                parent_map = self._load_channel_parent_map(conn)
                children_by_parent: dict[str, list[str]] = {}
                for node, pid in parent_map.items():
                    if pid:
                        children_by_parent.setdefault(pid, []).append(node)
                for root_cid in found_roots:
                    queue = [root_cid]
                    while queue:
                        cur = queue.pop(0)
                        if cur == "default" or cur in seen_sub:
                            continue
                        seen_sub.add(cur)
                        subtree_ids.append(cur)
                        for child in children_by_parent.get(cur, ()):
                            if child not in seen_sub:
                                queue.append(child)

            purged_messages = 0
            deleted_any = False
            if subtree_ids:
                if owner_key_id is not None and int(owner_key_id) > 0:
                    own_int = int(owner_key_id)
                    msg_rows = []
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        msg_rows.extend(
                            conn.execute(
                                f"SELECT id, card_key, owner_key_id FROM messages WHERE channel_id IN ({ph}) AND owner_key_id=?",
                                (*chunk, own_int),
                            ).fetchall()
                        )
                    purged_messages = self._delete_message_rows(conn, msg_rows)

                    # 一次性批量查出仍被其他信箱占用的子频道，避免 O(N) 逐频道查询。
                    other_holders: dict[str, int] = {}
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        for hr in conn.execute(
                            f"SELECT channel_id, MIN(owner_key_id) AS other_owner FROM messages "
                            f"WHERE channel_id IN ({ph}) AND owner_key_id != ? GROUP BY channel_id",
                            (*chunk, own_int),
                        ).fetchall():
                            other_holders[str(hr["channel_id"])] = int(hr["other_owner"])

                    removable: list[str] = []
                    for sub_cid in subtree_ids:
                        if sub_cid in other_holders:
                            conn.execute(
                                "UPDATE channels SET owner_key_id=? WHERE id=? AND owner_key_id IN (0, ?)",
                                (other_holders[sub_cid], sub_cid, own_int),
                            )
                        else:
                            removable.append(sub_cid)

                    removed_count = 0
                    for i in range(0, len(removable), 400):
                        chunk = removable[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        cur = conn.execute(
                            f"DELETE FROM channels WHERE id IN ({ph}) AND owner_key_id IN (0, ?)",
                            (*chunk, own_int),
                        )
                        removed_count += max(0, int(cur.rowcount or 0))
                    deleted_any = (removed_count > 0) or (purged_messages > 0)
                else:
                    msg_rows = []
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        msg_rows.extend(
                            conn.execute(
                                f"SELECT id, card_key, owner_key_id FROM messages WHERE channel_id IN ({ph})",
                                tuple(chunk),
                            ).fetchall()
                        )
                    purged_messages = self._delete_message_rows(conn, msg_rows)
                    removed_count = 0
                    for i in range(0, len(subtree_ids), 400):
                        chunk = subtree_ids[i : i + 400]
                        ph = ",".join("?" for _ in chunk)
                        cur = conn.execute(f"DELETE FROM channels WHERE id IN ({ph})", tuple(chunk))
                        removed_count += max(0, int(cur.rowcount or 0))
                    deleted_any = removed_count > 0

        own_unread: int | None = None
        own_chs: list[dict[str, Any]] | None = None
        if deleted_any:
            self._invalidate_channels_cache(owner_key_id)
            primary_id = found_roots[0] if len(found_roots) == 1 else ",".join(found_roots[:5])
            if owner_key_id is not None and int(owner_key_id) > 0:
                own_int = int(owner_key_id)
                own_unread = self.unread_count(owner_key_id=own_int)
                own_chs = self.list_channels(owner_key_id=own_int)
                self.hub.publish(
                    "channel_update",
                    {
                        "deleted": primary_id,
                        "deleted_channels": subtree_ids,
                        "purged_messages": purged_messages,
                        "unread": own_unread,
                        "channels": own_chs,
                    },
                    owner_key_id=own_int,
                )
                if purged_messages > 0:
                    self.hub.publish(
                        "badge_sync",
                        {
                            "channel": primary_id,
                            "cleared": purged_messages,
                            "unread": own_unread,
                            "channels": own_chs,
                        },
                        owner_key_id=own_int,
                    )
                own_uid = self.auth.user_id_for_owner_key(own_int)
                self.auth.purge_view_history_for_channels(
                    subtree_ids,
                    user_id=own_uid,
                    clear_messages=True,
                    clear_live_cards=True,
                )
                self._emit_sync_event(
                    owner_key_id=own_int,
                    entity_type="channel",
                    entity_id=primary_id,
                    op="delete",
                    payload={"deleted": primary_id, "deleted_channels": subtree_ids, "purged_messages": purged_messages},
                )
            else:
                self._publish_owner_scoped(
                    "channel_update",
                    {
                        "deleted": primary_id,
                        "deleted_channels": subtree_ids,
                        "purged_messages": purged_messages,
                    },
                )
                if purged_messages > 0:
                    self._publish_owner_scoped(
                        "badge_sync", {"channel": primary_id, "cleared": purged_messages}
                    )
                self.auth.purge_view_history_for_channels(subtree_ids, clear_messages=True, clear_live_cards=True)
                self._emit_sync_event(
                    owner_key_id=0,
                    entity_type="channel",
                    entity_id=primary_id,
                    op="delete",
                    payload={"deleted": primary_id, "deleted_channels": subtree_ids, "purged_messages": purged_messages},
                )
        elif owner_key_id is not None and int(owner_key_id) > 0:
            own_int = int(owner_key_id)
            own_unread = self.unread_count(owner_key_id=own_int)
            own_chs = self.list_channels(owner_key_id=own_int)

        return {
            "ok": deleted_any,
            "deleted_roots": found_roots if deleted_any else [],
            "deleted_channels": subtree_ids if deleted_any else [],
            "not_found": not_found,
            "skipped": skipped,
            "purged_messages": purged_messages,
            "unread": own_unread,
            "channels": own_chs,
        }

    def delete_channel(self, channel_id: str, *, owner_key_id: int | None = None) -> bool:
        if channel_id == "default":
            raise ValueError("不能删除默认综合频道")
        res = self._delete_channels_core([channel_id], owner_key_id=owner_key_id)
        return bool(res["ok"])

    def delete_channels_batch(
        self,
        channel_ids: list[str],
        *,
        owner_key_id: int | None = None,
    ) -> dict[str, Any]:
        """Batch-delete multiple channels and all their descendant subtrees in a single atomic transaction."""
        if not isinstance(channel_ids, list):
            raise ValueError("ids 必须为频道 ID 列表")
        cleaned = [str(x or "").strip() for x in channel_ids if str(x or "").strip()]
        if not cleaned:
            raise ValueError("请至少选择一个待删除频道")
        if len(cleaned) > 200:
            raise ValueError("单次最多批量删除 200 个频道")
        res = self._delete_channels_core(cleaned, owner_key_id=owner_key_id)
        # 批量删除对“目标频道已被删除（not_found）”保持幂等成功，避免并发/重复操作报假错。
        return {
            "ok": True,
            "deleted_roots": res["deleted_roots"],
            "deleted_channels": res["deleted_channels"],
            "deleted_count": len(res["deleted_channels"]),
            "not_found": res["not_found"],
            "skipped": res["skipped"],
            "purged_messages": res["purged_messages"],
            "unread": res["unread"],
            "channels": res["channels"],
        }

    def clear_channel_messages(
        self,
        channel_id: str,
        *,
        owner_key_id: int | None = None,
        scope: str | None = None,
        include_live_cards: bool = False,
    ) -> dict[str, Any]:
        """清空指定频道（含其下全部多级子分类）在当前信箱中指定范围的内容。

        scope 取值：
        - "inbox" / "messages": 仅清空普通收件箱消息（kind='message'）
        - "live_cards" / "live" / "live_card": 仅清空实时卡及其历史（kind='live_card'）
        - "all": 清空普通消息与实时卡全部内容
        未显式传 scope 时回退到 include_live_cards 兼容旧调用方。
        """
        cid = str(channel_id or "").strip()
        if not cid:
            raise ValueError("缺少频道标识")
        raw_scope = "" if scope is None else str(scope).strip().lower()
        if not raw_scope:
            resolved_scope = "all" if include_live_cards else "inbox"
        elif raw_scope in ("inbox", "message", "messages"):
            resolved_scope = "inbox"
        elif raw_scope in ("live_cards", "live_card", "live"):
            resolved_scope = "live_cards"
        elif raw_scope == "all":
            resolved_scope = "all"
        else:
            raise ValueError(f"无效的清空范围: {raw_scope}")

        if resolved_scope == "inbox":
            kind_clause = "AND kind='message'"
        elif resolved_scope == "live_cards":
            kind_clause = "AND kind='live_card'"
        else:
            kind_clause = ""

        owner = self.default_owner_key_id() if owner_key_id is None else int(owner_key_id)
        with self.db.tx(write=True) as conn:
            ch_row = conn.execute("SELECT id FROM channels WHERE id=?", (cid,)).fetchone()
            if not ch_row:
                raise ValueError("频道不存在")
            subtree_ids = self._channel_subtree_ids(conn, cid)
            ph = ",".join("?" for _ in subtree_ids)
            rows = conn.execute(
                f"SELECT id, card_key, owner_key_id FROM messages "
                f"WHERE channel_id IN ({ph}) "
                f"AND owner_key_id=? {kind_clause}",
                (*subtree_ids, owner),
            ).fetchall()
            deleted = self._delete_message_rows(conn, rows)
            unread = self.unread_count(conn, owner_key_id=owner)
        if deleted > 0:
            self._invalidate_channels_cache(owner)
        channels = self.list_channels(owner_key_id=owner)
        if deleted > 0:
            self.hub.publish(
                "badge_sync",
                {
                    "unread": unread,
                    "channels": channels,
                    "channel": cid,
                    "scope": resolved_scope,
                    "cleared": deleted,
                },
                owner_key_id=owner,
            )
            own_uid = self.auth.user_id_for_owner_key(owner)
            self.auth.purge_view_history_for_channels(
                subtree_ids,
                user_id=own_uid,
                clear_messages=(resolved_scope in ("inbox", "all")),
                clear_live_cards=(resolved_scope in ("live_cards", "all")),
            )
            self._emit_sync_event(
                owner_key_id=owner,
                entity_type="channel",
                entity_id=cid,
                op="clear",
                payload={"channel": cid, "scope": resolved_scope, "deleted": deleted, "unread": unread},
            )
            self._dispatch_silent_badge_sync(owner, unread)
        return {
            "ok": True,
            "channel": cid,
            "scope": resolved_scope,
            "deleted": deleted,
            "unread": unread,
            "channels": channels,
        }

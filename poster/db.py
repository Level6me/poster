"""SQLite persistence layer (WAL + FTS5 trigram + bounded connection pool) for Poster."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import logging
import os
from pathlib import Path
import queue
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Iterator

from .schema import extract_blocks_search_text
from .webpush import generate_vapid_keypair

logger = logging.getLogger(__name__)

_SCHEMA_LOCK = threading.Lock()

DEFAULT_CHANNELS: tuple[tuple[str, str, str, str, int], ...] = (
    ("default", "综合", "📬", "accent", 0),
    ("social", "社媒动态", "🌐", "indigo", 1),
    ("market", "行情日报", "📈", "success", 2),
    ("ops", "运维监控", "⚡", "warning", 3),
)


def default_db_path() -> Path:
    raw = os.getenv("POSTER_DB_PATH", "").strip()
    if raw:
        return Path(raw)
    return Path.cwd() / "data" / "poster.db"


def env_default_push_key() -> str:
    """POSTER_DEFAULT_PUSH_KEY 太短时视为弱密钥并忽略，避免弱口令成为默认信箱凭证。"""
    raw = os.getenv("POSTER_DEFAULT_PUSH_KEY", "").strip()
    if not raw:
        return ""
    if len(raw) < 16:
        logger.warning("POSTER_DEFAULT_PUSH_KEY 长度不足 16，已忽略该弱密钥并生成随机密钥")
        return ""
    return raw


class PosterDB:
    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        pool_size: int = 16,
        max_connections: int | None = None,
        acquire_timeout: float = 15.0,
    ):
        self.path = Path(db_path) if db_path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        eff_pool_size = max(2, int(pool_size))
        self.max_connections = max(
            eff_pool_size,
            int(max_connections) if max_connections is not None else max(eff_pool_size * 2, 32),
        )
        self._acquire_timeout = max(0.05, float(acquire_timeout))
        self._pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=eff_pool_size)
        self._conn_sem = threading.BoundedSemaphore(self.max_connections)
        self._local = threading.local()
        self._conns_lock = threading.Lock()
        self._all_conns: set[sqlite3.Connection] = set()
        self._checked_out_conns: set[sqlite3.Connection] = set()
        self._write_lock = threading.RLock()
        self._closed = False
        self._init_schema()

    def _new_connection(self) -> sqlite3.Connection:
        # Use autocommit (isolation_level=None) and manage BEGIN / BEGIN IMMEDIATE explicitly.
        conn = sqlite3.connect(
            str(self.path),
            timeout=15.0,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA cache_size=-32000")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA mmap_size=67108864")
        with self._conns_lock:
            self._all_conns.add(conn)
        return conn

    def _close_conn(self, conn: sqlite3.Connection) -> None:
        release_slot = False
        with self._conns_lock:
            self._all_conns.discard(conn)
            if conn in self._checked_out_conns:
                self._checked_out_conns.discard(conn)
                release_slot = True
        try:
            if conn.in_transaction:
                conn.rollback()
        except sqlite3.Error:
            pass
        try:
            conn.close()
        except sqlite3.Error:
            pass
        if release_slot:
            self._conn_sem.release()

    def _acquire_conn(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("PosterDB is closed")
        if not self._conn_sem.acquire(timeout=self._acquire_timeout):
            raise TimeoutError(
                f"SQLite connection pool exhausted (max_connections={self.max_connections})"
            )
        try:
            if self._closed:
                raise RuntimeError("PosterDB is closed")
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                conn = self._new_connection()
            with self._conns_lock:
                self._checked_out_conns.add(conn)
            return conn
        except Exception:
            self._conn_sem.release()
            raise

    def _begin_with_retry(self, sql: str) -> sqlite3.Connection:
        conn = self._acquire_conn()
        try:
            conn.execute(sql)
            return conn
        except sqlite3.Error:
            self._close_conn(conn)
            conn = self._acquire_conn()
            try:
                conn.execute(sql)
                return conn
            except Exception:
                self._close_conn(conn)
                raise

    def _release_conn(self, conn: sqlite3.Connection) -> None:
        if self._closed:
            self._close_conn(conn)
            return
        release_slot = False
        with self._conns_lock:
            if conn in self._checked_out_conns:
                self._checked_out_conns.discard(conn)
                release_slot = True
        try:
            if conn.in_transaction:
                conn.rollback()
            self._pool.put_nowait(conn)
        except (queue.Full, sqlite3.Error):
            self._close_conn(conn)
        finally:
            if release_slot:
                self._conn_sem.release()

    def connect(self) -> sqlite3.Connection:
        """Return a standalone SQLite connection (caller owns lifecycle if used directly)."""
        return self._new_connection()

    def close(self) -> None:
        self._closed = True
        while True:
            try:
                conn = self._pool.get_nowait()
                self._close_conn(conn)
            except queue.Empty:
                break
        with self._conns_lock:
            remaining = list(self._all_conns)
            self._all_conns.clear()
        for conn in remaining:
            try:
                if conn.in_transaction:
                    conn.rollback()
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass

    @contextmanager
    def tx(self, *, write: bool = True) -> Iterator[sqlite3.Connection]:
        active: tuple[sqlite3.Connection, bool, int] | None = getattr(self._local, "active_tx", None)
        if active is not None:
            conn, is_write, depth = active
            if write and not is_write:
                raise RuntimeError("Cannot start a write transaction inside a read-only transaction")
            sp_name = f"poster_sp_{depth + 1}"
            self._local.active_tx = (conn, is_write, depth + 1)
            conn.execute(f"SAVEPOINT {sp_name}")
            try:
                yield conn
                conn.execute(f"RELEASE SAVEPOINT {sp_name}")
            except Exception:
                try:
                    conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                    conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                except sqlite3.Error:
                    pass
                raise
            finally:
                self._local.active_tx = (conn, is_write, depth)
            return

        if write:
            with self._write_lock:
                conn = self._begin_with_retry("BEGIN IMMEDIATE")
                try:
                    self._local.active_tx = (conn, True, 0)
                    try:
                        yield conn
                        if conn.in_transaction:
                            conn.execute("COMMIT")
                    except Exception:
                        if conn.in_transaction:
                            try:
                                conn.execute("ROLLBACK")
                            except sqlite3.Error:
                                pass
                        raise
                    finally:
                        self._local.active_tx = None
                finally:
                    self._release_conn(conn)
        else:
            conn = self._begin_with_retry("BEGIN")
            try:
                self._local.active_tx = (conn, False, 0)
                try:
                    yield conn
                    if conn.in_transaction:
                        conn.execute("COMMIT")
                except Exception:
                    if conn.in_transaction:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                    raise
                finally:
                    self._local.active_tx = None
            finally:
                self._release_conn(conn)

    def _supports_contentless_delete_fts(self, conn: sqlite3.Connection) -> bool:
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE temp._poster_fts_probe USING fts5("
                "c, content='', contentless_delete=1, tokenize='trigram')"
            )
            conn.execute("DROP TABLE temp._poster_fts_probe")
            return True
        except sqlite3.Error:
            return False

    def _ensure_fts_trigram(self, conn: sqlite3.Connection) -> None:
        can_slim = self._supports_contentless_delete_fts(conn)
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='messages_fts'"
        ).fetchone()
        sql_lower = str(row["sql"] or "").lower() if row else ""
        if row and "trigram" in sql_lower and (not can_slim or "contentless_delete" in sql_lower):
            return
        had_existing = bool(row)
        if had_existing:
            conn.execute("DROP TABLE IF EXISTS messages_fts")
        if can_slim:
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                    title, subtitle, summary, body, tags, thread,
                    content='', contentless_delete=1, tokenize='trigram'
                )
                """
            )
        else:
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                    title, subtitle, summary, body, tags, thread,
                    tokenize='trigram'
                )
                """
            )
        if had_existing:
            existing = conn.execute("SELECT * FROM messages").fetchall()
            for r in existing:
                self.sync_fts(conn, int(r["id"]), self.row_to_message(r))

    def _init_schema(self) -> None:
        with _SCHEMA_LOCK:
            conn_pre = self._acquire_conn()
            try:
                conn_pre.execute("PRAGMA journal_mode=WAL")
            finally:
                self._release_conn(conn_pre)
            self._init_schema_tx()

    @staticmethod
    def _legacy_owner_id(conn: sqlite3.Connection) -> int:
        """旧库统一归属到当前最小 id 的推送密钥；无密钥时先创建一个。"""
        row = conn.execute("SELECT id FROM push_keys ORDER BY id ASC LIMIT 1").fetchone()
        if row:
            return int(row[0])
        init_secret_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        conn.execute(
            "INSERT OR IGNORE INTO push_keys(name, token, channel_scope, device_secret_hash, created_at) VALUES (?,?,?,?,?)",
            ("默认密钥", env_default_push_key() or ("pst_" + secrets.token_urlsafe(18)), "", init_secret_hash, time.time()),
        )
        row = conn.execute("SELECT id FROM push_keys ORDER BY id ASC LIMIT 1").fetchone()
        return int(row[0]) if row else 0

    def _init_schema_tx(self) -> None:
        with self.tx(write=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS channels (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    icon TEXT NOT NULL DEFAULT '',
                    color TEXT NOT NULL DEFAULT 'accent',
                    quiet_start TEXT NOT NULL DEFAULT '',
                    quiet_end TEXT NOT NULL DEFAULT '',
                    retention_days INTEGER NOT NULL DEFAULT 0,
                    show_in_inbox INTEGER NOT NULL DEFAULT 1,
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    parent_id TEXT NOT NULL DEFAULT '',
                    icon_locked INTEGER NOT NULL DEFAULT 0,
                    inbox_locked INTEGER NOT NULL DEFAULT 0,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """
            )
            ch_cols = {r[1] for r in conn.execute("PRAGMA table_info(channels)").fetchall()}
            if "show_in_inbox" not in ch_cols:
                conn.execute("ALTER TABLE channels ADD COLUMN show_in_inbox INTEGER NOT NULL DEFAULT 1")
            if "parent_id" not in ch_cols:
                conn.execute("ALTER TABLE channels ADD COLUMN parent_id TEXT NOT NULL DEFAULT ''")
            if "icon_locked" not in ch_cols:
                conn.execute("ALTER TABLE channels ADD COLUMN icon_locked INTEGER NOT NULL DEFAULT 0")
            if "inbox_locked" not in ch_cols:
                conn.execute("ALTER TABLE channels ADD COLUMN inbox_locked INTEGER NOT NULL DEFAULT 0")
            ch_owner_added = "owner_key_id" not in ch_cols
            if ch_owner_added:
                conn.execute("ALTER TABLE channels ADD COLUMN owner_key_id INTEGER NOT NULL DEFAULT 0")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_channels_owner ON channels(owner_key_id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS push_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    token TEXT UNIQUE NOT NULL,
                    channel_scope TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL DEFAULT 0,
                    device_secret_hash TEXT NOT NULL DEFAULT '',
                    expires_at REAL NOT NULL DEFAULT 0
                )
                """
            )
            # 幂等迁移：旧库补上设备注册证明列。默认空串代表「旧密钥，尚无
            # device_secret」，注册入口会走一次性的 device_id 升级路径。
            pk_cols = {r[1] for r in conn.execute("PRAGMA table_info(push_keys)").fetchall()}
            if "device_secret_hash" not in pk_cols:
                conn.execute("ALTER TABLE push_keys ADD COLUMN device_secret_hash TEXT NOT NULL DEFAULT ''")
            if "user_id" not in pk_cols:
                conn.execute("ALTER TABLE push_keys ADD COLUMN user_id INTEGER NOT NULL DEFAULT 0")
            if "expires_at" not in pk_cols:
                conn.execute("ALTER TABLE push_keys ADD COLUMN expires_at REAL NOT NULL DEFAULT 0")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_push_keys_user_id ON push_keys(user_id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    name TEXT NOT NULL,
                    platform TEXT NOT NULL DEFAULT '',
                    endpoint TEXT UNIQUE NOT NULL,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    channel_type TEXT NOT NULL DEFAULT 'webpush',
                    apns_token TEXT NOT NULL DEFAULT '',
                    apns_env TEXT NOT NULL DEFAULT 'production',
                    bundle_id TEXT NOT NULL DEFAULT '',
                    app_version TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL DEFAULT '',
                    subscribed_channels TEXT NOT NULL DEFAULT '',
                    muted INTEGER NOT NULL DEFAULT 0,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    push_sent_count INTEGER NOT NULL DEFAULT 0,
                    push_failed_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            dev_cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
            dev_owner_added = "owner_key_id" not in dev_cols
            if dev_owner_added:
                conn.execute("ALTER TABLE devices ADD COLUMN owner_key_id INTEGER NOT NULL DEFAULT 0")
            if "channel_type" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN channel_type TEXT NOT NULL DEFAULT 'webpush'")
            if "apns_token" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN apns_token TEXT NOT NULL DEFAULT ''")
            if "apns_env" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN apns_env TEXT NOT NULL DEFAULT 'production'")
            if "bundle_id" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN bundle_id TEXT NOT NULL DEFAULT ''")
            if "app_version" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN app_version TEXT NOT NULL DEFAULT ''")
            if "device_id" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN device_id TEXT NOT NULL DEFAULT ''")
            if "enc_pub_key" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN enc_pub_key TEXT NOT NULL DEFAULT ''")
            if "enc_key_id" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN enc_key_id TEXT NOT NULL DEFAULT ''")
            if "enc_alg" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN enc_alg TEXT NOT NULL DEFAULT ''")
            if "last_push_ok_at" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN last_push_ok_at REAL NOT NULL DEFAULT 0")
            if "last_push_error_at" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN last_push_error_at REAL NOT NULL DEFAULT 0")
            if "last_push_status" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN last_push_status TEXT NOT NULL DEFAULT ''")
            if "push_sent_count" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN push_sent_count INTEGER NOT NULL DEFAULT 0")
            if "push_failed_count" not in dev_cols:
                conn.execute("ALTER TABLE devices ADD COLUMN push_failed_count INTEGER NOT NULL DEFAULT 0")
            if dev_owner_added:
                conn.execute("UPDATE devices SET owner_key_id=? WHERE owner_key_id=0", (self._legacy_owner_id(conn),))
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_owner_active ON devices(owner_key_id, active, muted)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_channel_type ON devices(channel_type, active)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_apns_token ON devices(apns_token)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_owner_device_id ON devices(owner_key_id, device_id)"
            )
            # Live Activity 的 APNs token 每次启动都会变化，与常规设备订阅分开存储，
            # 避免污染 devices 表的设备计数与频道订阅逻辑。
            _LA_SCHEMA = (
                """
                CREATE TABLE live_activity_tokens (
                    id TEXT PRIMARY KEY,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    apns_token TEXT NOT NULL,
                    apns_env TEXT NOT NULL DEFAULT 'production',
                    bundle_id TEXT NOT NULL DEFAULT '',
                    card_key TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    last_error TEXT NOT NULL DEFAULT '',
                    UNIQUE(owner_key_id, apns_token, card_key)
                )
                """
            )
            la_sql_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='live_activity_tokens'"
            ).fetchone()
            la_sql_norm = re.sub(r"\s+", "", str(la_sql_row[0] if la_sql_row else "")).upper()
            if la_sql_row is None:
                conn.execute(_LA_SCHEMA)
            elif "UNIQUE(OWNER_KEY_ID,APNS_TOKEN,CARD_KEY)" not in la_sql_norm:
                # 旧表 UNIQUE(apns_token, card_key) 会让跨信箱共用 card_key 时串台，重建并迁移。
                owner_id = self._legacy_owner_id(conn)
                conn.execute("ALTER TABLE live_activity_tokens RENAME TO live_activity_tokens_legacy")
                conn.execute(_LA_SCHEMA)
                conn.execute(
                    """
                    INSERT INTO live_activity_tokens(
                        id, owner_key_id, apns_token, apns_env, bundle_id, card_key, device_id,
                        active, created_at, last_seen_at, last_error
                    )
                    SELECT id, ?, apns_token, apns_env, bundle_id, card_key, device_id,
                           active, created_at, last_seen_at, last_error
                    FROM live_activity_tokens_legacy
                    """,
                    (owner_id,),
                )
                conn.execute("DROP TABLE live_activity_tokens_legacy")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_live_activity_card ON live_activity_tokens(card_key, active)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_live_activity_owner_card ON live_activity_tokens(owner_key_id, card_key, active)"
            )
            la_cols = {r[1] for r in conn.execute("PRAGMA table_info(live_activity_tokens)").fetchall()}
            if "token_kind" not in la_cols:
                conn.execute("ALTER TABLE live_activity_tokens ADD COLUMN token_kind TEXT NOT NULL DEFAULT 'update'")
            if "last_state_hash" not in la_cols:
                conn.execute("ALTER TABLE live_activity_tokens ADD COLUMN last_state_hash TEXT NOT NULL DEFAULT ''")
            if "last_pushed_at" not in la_cols:
                conn.execute("ALTER TABLE live_activity_tokens ADD COLUMN last_pushed_at REAL NOT NULL DEFAULT 0")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_live_activity_owner_kind ON live_activity_tokens(owner_key_id, token_kind, active)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    sent_key_id INTEGER NOT NULL DEFAULT 0,
                    kind TEXT NOT NULL DEFAULT 'message',
                    card_key TEXT,
                    channel_id TEXT NOT NULL DEFAULT 'default',
                    thread TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    subtitle TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    body TEXT NOT NULL DEFAULT '',
                    blocks_json TEXT NOT NULL DEFAULT '[]',
                    actions_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    icon TEXT NOT NULL DEFAULT '',
                    image TEXT NOT NULL DEFAULT '',
                    images_json TEXT NOT NULL DEFAULT '[]',
                    url TEXT NOT NULL DEFAULT '',
                    copy_text TEXT NOT NULL DEFAULT '',
                    auto_copy INTEGER NOT NULL DEFAULT 0,
                    tone TEXT NOT NULL DEFAULT 'accent',
                    level TEXT NOT NULL DEFAULT 'active',
                    privacy INTEGER NOT NULL DEFAULT 0,
                    pinned INTEGER NOT NULL DEFAULT 0,
                    starred INTEGER NOT NULL DEFAULT 0,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    revision INTEGER NOT NULL DEFAULT 1,
                    expires_at REAL NOT NULL DEFAULT 0,
                    footer TEXT NOT NULL DEFAULT '',
                    raw_meta_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    UNIQUE(owner_key_id, card_key)
                )
                """
            )
            # 独立密钥信箱隔离：每条消息必须归属某个推送密钥。
            # 旧库没有 owner_key_id，且 card_key 是全局 UNIQUE（跨密钥会互相顶掉），
            # 因此重建表并把历史消息统一归属到现有默认密钥。FTS 是 contentless 虚表，
            # rowid 与 messages.id 一致，重建后无需重新灌入。
            msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            if "owner_key_id" not in msg_cols:
                owner_id = self._legacy_owner_id(conn)
                conn.execute("ALTER TABLE messages RENAME TO messages_legacy")
                conn.execute(
                    """
                    CREATE TABLE messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        owner_key_id INTEGER NOT NULL DEFAULT 0,
                        kind TEXT NOT NULL DEFAULT 'message',
                        card_key TEXT,
                        channel_id TEXT NOT NULL DEFAULT 'default',
                        thread TEXT NOT NULL DEFAULT '',
                        title TEXT NOT NULL DEFAULT '',
                        subtitle TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL DEFAULT '',
                        body TEXT NOT NULL DEFAULT '',
                        blocks_json TEXT NOT NULL DEFAULT '[]',
                        actions_json TEXT NOT NULL DEFAULT '[]',
                        tags_json TEXT NOT NULL DEFAULT '[]',
                        icon TEXT NOT NULL DEFAULT '',
                        image TEXT NOT NULL DEFAULT '',
                        images_json TEXT NOT NULL DEFAULT '[]',
                        url TEXT NOT NULL DEFAULT '',
                        copy_text TEXT NOT NULL DEFAULT '',
                        auto_copy INTEGER NOT NULL DEFAULT 0,
                        tone TEXT NOT NULL DEFAULT 'accent',
                        level TEXT NOT NULL DEFAULT 'active',
                        privacy INTEGER NOT NULL DEFAULT 0,
                        pinned INTEGER NOT NULL DEFAULT 0,
                        starred INTEGER NOT NULL DEFAULT 0,
                        is_read INTEGER NOT NULL DEFAULT 0,
                        revision INTEGER NOT NULL DEFAULT 1,
                        expires_at REAL NOT NULL DEFAULT 0,
                        footer TEXT NOT NULL DEFAULT '',
                        raw_meta_json TEXT NOT NULL DEFAULT '{}',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        UNIQUE(owner_key_id, card_key)
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO messages (
                        id, owner_key_id, kind, card_key, channel_id, thread, title, subtitle,
                        summary, body, blocks_json, actions_json, tags_json, icon, image,
                        images_json, url, copy_text, auto_copy, tone, level, privacy,
                        pinned, starred, is_read, revision, expires_at, footer,
                        raw_meta_json, created_at, updated_at
                    )
                    SELECT
                        id, ?, kind, NULLIF(card_key, ''), channel_id, thread, title, subtitle,
                        summary, body, blocks_json, actions_json, tags_json, icon, image,
                        images_json, url, copy_text, auto_copy, tone, level, privacy,
                        pinned, starred, is_read, revision, expires_at, footer,
                        raw_meta_json, created_at, updated_at
                    FROM messages_legacy
                    """,
                    (owner_id,),
                )
                conn.execute("DROP TABLE messages_legacy")
                logger.info(
                    "Migrated %s existing messages to owner_key_id=%s",
                    conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], owner_id,
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_inbox ON messages(owner_key_id, pinned DESC, updated_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_channel_created ON messages(channel_id, created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_kind_updated ON messages(kind, updated_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_expires ON messages(expires_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(channel_id, thread, updated_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_inbox_sort ON messages(pinned DESC, updated_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_ch_inbox_sort ON messages(channel_id, pinned DESC, updated_at DESC, id DESC)"
            )
            msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
            if "read_later_at" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN read_later_at REAL NOT NULL DEFAULT 0")
            if "read_at" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN read_at REAL NOT NULL DEFAULT 0")
            if "sent_key_id" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN sent_key_id INTEGER NOT NULL DEFAULT 0")
                conn.execute("UPDATE messages SET sent_key_id = owner_key_id WHERE sent_key_id = 0")
            if "lite_blocks_json" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN lite_blocks_json TEXT NOT NULL DEFAULT ''")
            if "lite_trimmed" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN lite_trimmed INTEGER NOT NULL DEFAULT -1")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_sent_key_channel ON messages(sent_key_id, channel_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_sent_key_cov ON messages(sent_key_id, channel_id, expires_at, kind, is_read, level, updated_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_read_later ON messages(owner_key_id, read_later_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_unread_count ON messages(is_read, kind, expires_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_unread ON messages(owner_key_id, kind, is_read, level, expires_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_unread_cov ON messages(owner_key_id, kind, is_read, channel_id, level, expires_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_ch_stats ON messages(channel_id, owner_key_id, kind, is_read, level, expires_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_kind_sort ON messages(owner_key_id, kind, pinned DESC, updated_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_ch_sort ON messages(owner_key_id, channel_id, pinned DESC, updated_at DESC, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_starred ON messages(owner_key_id, pinned DESC, updated_at DESC, id DESC) WHERE starred=1"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_owner_inbox_cov ON messages(owner_key_id, channel_id, expires_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS message_media (
                    filename TEXT NOT NULL,
                    message_id INTEGER NOT NULL,
                    PRIMARY KEY (filename, message_id)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_message_media_msg ON message_media(message_id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS card_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    card_key TEXT NOT NULL,
                    metric_key TEXT NOT NULL,
                    value_num REAL NOT NULL,
                    recorded_at REAL NOT NULL
                )
                """
            )
            hist_cols = {r[1] for r in conn.execute("PRAGMA table_info(card_history)").fetchall()}
            hist_owner_added = "owner_key_id" not in hist_cols
            if hist_owner_added:
                conn.execute("ALTER TABLE card_history ADD COLUMN owner_key_id INTEGER NOT NULL DEFAULT 0")
                conn.execute(
                    "UPDATE card_history SET owner_key_id=? WHERE owner_key_id=0",
                    (self._legacy_owner_id(conn),),
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_card_history_lookup ON card_history(card_key, metric_key, recorded_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_card_history_owner_lookup ON card_history(owner_key_id, card_key, metric_key, recorded_at DESC)"
            )
            # 半迁移数据（旧版本写入 / 迁移中断）可能残留 owner_key_id=0 的孤儿行，
            # 每次启动都回填到当前默认信箱，保证这些数据对所属信箱可见。
            owner_id = self._legacy_owner_id(conn)
            conn.execute("UPDATE devices SET owner_key_id=? WHERE owner_key_id=0", (owner_id,))
            conn.execute("UPDATE card_history SET owner_key_id=? WHERE owner_key_id=0", (owner_id,))
            # live_activity_tokens 有 UNIQUE(owner_key_id, apns_token, card_key)，
            # 与已有行冲突时忽略该行，避免半迁移导致启动失败。
            conn.execute(
                "UPDATE OR IGNORE live_activity_tokens SET owner_key_id=? WHERE owner_key_id=0",
                (owner_id,),
            )
            # 一次性迁移旧库频道归属：default 保持全局 owner_key_id=0，其余旧频道按已有消息归属
            # 或回填到默认主信箱（消除空频道如历史遗留频道泄露给新注册用户的问题）。
            if ch_owner_added:
                legacy_chs = conn.execute(
                    "SELECT id FROM channels WHERE id != 'default' AND owner_key_id=0"
                ).fetchall()
                for ch_row in legacy_chs:
                    cid = str(ch_row["id"])
                    top_owner = conn.execute(
                        "SELECT owner_key_id, COUNT(*) AS cnt FROM messages "
                        "WHERE channel_id=? AND owner_key_id>0 "
                        "GROUP BY owner_key_id ORDER BY cnt DESC, owner_key_id ASC LIMIT 1",
                        (cid,),
                    ).fetchone()
                    target_owner = int(top_owner["owner_key_id"]) if top_owner else owner_id
                    if target_owner > 0:
                        conn.execute(
                            "UPDATE channels SET owner_key_id=? WHERE id=?",
                            (target_owner, cid),
                        )

            # 媒体文件归属表：支持多用户上传同一内容哈希并严格校验 /media/<hash>.<ext> 读取权限。
            media_tbl_exists = bool(
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='media_owners'"
                ).fetchone()
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS media_owners (
                    filename TEXT NOT NULL,
                    owner_key_id INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY (filename, owner_key_id)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_media_owners_owner ON media_owners(owner_key_id)"
            )
            if not media_tbl_exists:
                media_re = re.compile(r"/media/([a-f0-9]{16,64}\.(?:png|jpg|webp|gif))")
                now_ts = time.time()
                for mrow in conn.execute(
                    "SELECT owner_key_id, icon, image, images_json, blocks_json, body FROM messages WHERE owner_key_id > 0"
                ).fetchall():
                    m_owner = int(mrow["owner_key_id"] or 0)
                    if m_owner <= 0:
                        continue
                    blob = "\n".join(
                        str(mrow[k] or "")
                        for k in ("icon", "image", "images_json", "blocks_json", "body")
                    )
                    for fname in set(media_re.findall(blob)):
                        conn.execute(
                            "INSERT OR IGNORE INTO media_owners(filename, owner_key_id, created_at) VALUES (?,?,?)",
                            (fname, m_owner, now_ts),
                        )
                for crow in conn.execute(
                    "SELECT owner_key_id, icon FROM channels WHERE owner_key_id > 0 AND icon LIKE '/media/%'"
                ).fetchall():
                    c_owner = int(crow["owner_key_id"] or 0)
                    for fname in set(media_re.findall(str(crow["icon"] or ""))):
                        conn.execute(
                            "INSERT OR IGNORE INTO media_owners(filename, owner_key_id, created_at) VALUES (?,?,?)",
                            (fname, c_owner, now_ts),
                        )
            # 会话撤销表与 epoch：logout 只需撤销当前 jti，不必轮换全局 session_secret。
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_sessions (
                    jti TEXT PRIMARY KEY,
                    revoked_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_revoked_sessions_at ON revoked_sessions(revoked_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scheduled_pushes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload_json TEXT NOT NULL,
                    run_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scheduled_due ON scheduled_pushes(status, run_at)"
            )
            sched_cols = {r[1] for r in conn.execute("PRAGMA table_info(scheduled_pushes)").fetchall()}
            if "owner_key_id" not in sched_cols:
                conn.execute("ALTER TABLE scheduled_pushes ADD COLUMN owner_key_id INTEGER NOT NULL DEFAULT 0")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scheduled_owner ON scheduled_pushes(owner_key_id)"
            )
            # Lightweight persistent outbox for APNs/Web Push crash recovery & backoff retries.
            # Never stores plaintext notification bodies; rebuilds encrypted payload on retry.
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS delivery_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    msg_id INTEGER NOT NULL,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    device_id TEXT NOT NULL,
                    channel_type TEXT NOT NULL DEFAULT 'apns',
                    channel_name TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_retry_at REAL NOT NULL DEFAULT 0,
                    expires_at REAL NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_outbox_due ON delivery_outbox(status, next_retry_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_outbox_msg_dev ON delivery_outbox(msg_id, device_id)"
            )

            # Passwordless Passkey Auth & Multi-Device Real-time Sync tables
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'member',
                    status TEXT NOT NULL DEFAULT 'active',
                    webauthn_user_handle TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL DEFAULT '',
                    token_version INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            user_cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "password_hash" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS passkeys (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    name TEXT NOT NULL DEFAULT '',
                    credential_id TEXT UNIQUE NOT NULL,
                    public_key_cose BLOB NOT NULL,
                    sign_count INTEGER NOT NULL DEFAULT 0,
                    transports TEXT NOT NULL DEFAULT '[]',
                    backup_eligible INTEGER NOT NULL DEFAULT 0,
                    backup_state INTEGER NOT NULL DEFAULT 0,
                    aaguid TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS apple_identities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    apple_sub TEXT UNIQUE NOT NULL,
                    email TEXT NOT NULL DEFAULT '',
                    display_name TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_apple_identities_user ON apple_identities(user_id)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_challenges (
                    id TEXT PRIMARY KEY,
                    purpose TEXT NOT NULL,
                    user_id INTEGER NOT NULL DEFAULT 0,
                    challenge TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    expires_at REAL NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_invites (
                    id TEXT PRIMARY KEY,
                    code_hash TEXT UNIQUE NOT NULL,
                    purpose TEXT NOT NULL,
                    target_user_id INTEGER NOT NULL DEFAULT 0,
                    role TEXT NOT NULL DEFAULT 'member',
                    note TEXT NOT NULL DEFAULT '',
                    created_by_user_id INTEGER NOT NULL DEFAULT 0,
                    expires_at REAL NOT NULL,
                    used_at REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    session_id TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    pkce_challenge TEXT NOT NULL DEFAULT '',
                    redirect_uri TEXT NOT NULL DEFAULT '',
                    expires_at REAL NOT NULL,
                    used_at REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_sessions (
                    id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    refresh_hash TEXT UNIQUE NOT NULL,
                    prev_refresh_hash TEXT NOT NULL DEFAULT '',
                    auth_method TEXT NOT NULL DEFAULT 'passkey',
                    device_name TEXT NOT NULL DEFAULT '',
                    device_id TEXT NOT NULL DEFAULT '',
                    ip TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    expires_at REAL NOT NULL,
                    revoked_at REAL NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id, revoked_at, expires_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_preferences (
                    user_id INTEGER NOT NULL,
                    pref_key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    rev INTEGER NOT NULL DEFAULT 1,
                    updated_at REAL NOT NULL,
                    updated_by_device TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(user_id, pref_key)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_view_history (
                    user_id INTEGER NOT NULL,
                    item_id TEXT NOT NULL,
                    message_id INTEGER NOT NULL DEFAULT 0,
                    kind TEXT NOT NULL DEFAULT 'message',
                    card_key TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    subtitle TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    image TEXT NOT NULL DEFAULT '',
                    starred INTEGER NOT NULL DEFAULT 0,
                    viewed_at REAL NOT NULL,
                    read_page INTEGER NOT NULL DEFAULT 0,
                    read_ratio REAL NOT NULL DEFAULT 0.0,
                    read_full_text INTEGER NOT NULL DEFAULT 0,
                    read_anchor TEXT NOT NULL DEFAULT '',
                    read_updated_at REAL NOT NULL DEFAULT 0.0,
                    PRIMARY KEY(user_id, item_id)
                )
                """
            )
            vh_cols = {r[1] for r in conn.execute("PRAGMA table_info(user_view_history)").fetchall()}
            if "read_page" not in vh_cols:
                conn.execute("ALTER TABLE user_view_history ADD COLUMN read_page INTEGER NOT NULL DEFAULT 0")
            if "read_ratio" not in vh_cols:
                conn.execute("ALTER TABLE user_view_history ADD COLUMN read_ratio REAL NOT NULL DEFAULT 0.0")
            if "read_full_text" not in vh_cols:
                conn.execute("ALTER TABLE user_view_history ADD COLUMN read_full_text INTEGER NOT NULL DEFAULT 0")
            if "read_anchor" not in vh_cols:
                conn.execute("ALTER TABLE user_view_history ADD COLUMN read_anchor TEXT NOT NULL DEFAULT ''")
            if "read_updated_at" not in vh_cols:
                conn.execute("ALTER TABLE user_view_history ADD COLUMN read_updated_at REAL NOT NULL DEFAULT 0.0")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_user_view_history_time ON user_view_history(user_id, viewed_at DESC)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL DEFAULT 0,
                    owner_key_id INTEGER NOT NULL DEFAULT 0,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    op TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    origin_device_id TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sync_events_user_seq ON sync_events(user_id, seq)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sync_events_owner_seq ON sync_events(owner_key_id, seq)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sync_events_created ON sync_events(created_at)"
            )

            self._ensure_fts_trigram(conn)

            now = time.time()
            # 不再预置默认频道：全新部署的信箱应为空频道列表。
            # 当用户通过 Web/API 推送首个带 channel_id 的消息时，
            # service.ensure_channel() 会按需创建对应频道（含 'default'）。
            # 老库已存在的频道不受影响。
            # Ensure persistent session signing secret exists
            if not conn.execute("SELECT 1 FROM settings WHERE key='session_secret'").fetchone():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("session_secret", secrets.token_hex(32), now),
                )
            if not conn.execute("SELECT 1 FROM settings WHERE key='session_epoch'").fetchone():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("session_epoch", "1", now),
                )
            # Ensure VAPID keypair exists
            if not conn.execute("SELECT 1 FROM settings WHERE key='vapid_private_pem'").fetchone():
                priv_pem, pub_b64 = generate_vapid_keypair()
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("vapid_private_pem", priv_pem, now),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("vapid_public_b64", pub_b64, now),
                )
            # Ensure default push key exists
            if conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0] == 0:
                token = env_default_push_key() or ("pst_" + secrets.token_urlsafe(18))
                conn.execute(
                    "INSERT OR IGNORE INTO push_keys(name, token, channel_scope, created_at) VALUES (?,?,?,?)",
                    ("默认密钥", token, "", now),
                )
            # Sync optional env settings if not yet persisted
            vapid_subject = os.getenv("POSTER_VAPID_SUBJECT", "").strip()
            if not vapid_subject:
                raw_domain = os.getenv("POSTER_DOMAIN", "").strip()
                if raw_domain:
                    clean_dom = raw_domain.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
                    if clean_dom:
                        vapid_subject = f"https://{clean_dom}"
            if vapid_subject:
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("vapid_subject", vapid_subject, now),
                )

    def get_setting(self, key: str, default: str = "") -> str:
        with self.tx(write=False) as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.tx(write=True) as conn:
            conn.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value, time.time()),
            )

    def sync_fts(self, conn: sqlite3.Connection, row_id: int, row: dict[str, Any]) -> None:
        conn.execute("DELETE FROM messages_fts WHERE rowid=?", (row_id,))
        tags_str = " ".join(row.get("tags") or [])
        body_str = str(row.get("body") or "")
        blocks_text = extract_blocks_search_text(row.get("blocks"))
        indexed_body = f"{body_str}\n{blocks_text}".strip() if blocks_text else body_str
        conn.execute(
            "INSERT INTO messages_fts(rowid, title, subtitle, summary, body, tags, thread) VALUES (?,?,?,?,?,?,?)",
            (
                row_id,
                str(row.get("title") or ""),
                str(row.get("subtitle") or ""),
                str(row.get("summary") or ""),
                indexed_body,
                tags_str,
                str(row.get("thread") or ""),
            ),
        )

    def row_to_message(self, row: sqlite3.Row) -> dict[str, Any]:
        def _loads(col: str, raw: str, fallback: Any) -> Any:
            if not raw:
                return fallback
            try:
                return json.loads(raw)
            except Exception as exc:
                logger.warning("Corrupted JSON in messages.%s (id=%s): %s", col, row["id"], exc)
                return fallback

        # lite/threads 等查询用显式列清单，可能不含归属列，这里容错读取。
        try:
            owner_key_id = int(row["owner_key_id"] or 0)
        except (IndexError, KeyError, ValueError, TypeError):
            owner_key_id = 0

        meta = _loads("raw_meta_json", row["raw_meta_json"], {})
        if not isinstance(meta, dict):
            meta = {}

        msg_dict = {
            "id": row["id"],
            "owner_key_id": owner_key_id,
            "kind": row["kind"],
            "card_key": row["card_key"] or "",
            "card_mode": str(meta.get("card_mode") or "persistent"),
            "card_state": str(meta.get("card_state") or "live"),
            "state_label": str(meta.get("state_label") or ""),
            "stale_after": int(meta.get("stale_after") or 0),
            "auto_unpin_after": int(meta.get("auto_unpin_after") or 0),
            "hide_after": (
                int(meta["hide_after"])
                if "hide_after" in meta and meta["hide_after"] is not None
                else None
            ),
            "ends_at": float(meta.get("ends_at") or 0.0),
            "started_at": float(meta.get("started_at") or 0.0),
            "finished_at": float(meta.get("finished_at") or 0.0),
            "surface": meta.get("surface") if isinstance(meta.get("surface"), dict) else None,
            "card_layout": meta.get("card_layout") if isinstance(meta.get("card_layout"), dict) else None,
            "channel": row["channel_id"],
            "thread": row["thread"] or "",
            "title": row["title"] or "",
            "subtitle": row["subtitle"] or "",
            "summary": row["summary"] or "",
            "body": row["body"] or "",
            "blocks": _loads("blocks_json", row["blocks_json"], []),
            "actions": _loads("actions_json", row["actions_json"], []),
            "tags": _loads("tags_json", row["tags_json"], []),
            "icon": row["icon"] or "",
            "image": row["image"] or "",
            "images": _loads("images_json", row["images_json"], []),
            "url": row["url"] or "",
            "copy": row["copy_text"] or "",
            "auto_copy": bool(row["auto_copy"]),
            "tone": row["tone"] or "accent",
            "level": row["level"] or "active",
            "privacy": bool(row["privacy"]),
            "pinned": bool(row["pinned"]),
            "starred": bool(row["starred"]),
            "read_later": bool(float(row["read_later_at"] or 0) > 0) if "read_later_at" in row.keys() else False,
            "read_later_at": float(row["read_later_at"] or 0) if "read_later_at" in row.keys() else 0.0,
            "is_read": bool(row["is_read"]),
            "revision": row["revision"],
            "expires_at": row["expires_at"],
            "footer": row["footer"] or "",
            "meta": meta,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if msg_dict["kind"] == "live_card":
            from .schema import derive_surface_projection, extract_widget_mini_graphics
            msg_dict["surface_projection"] = derive_surface_projection(msg_dict)
            graphics = extract_widget_mini_graphics(msg_dict)
            if graphics:
                msg_dict["surface_graphics"] = graphics
        return msg_dict

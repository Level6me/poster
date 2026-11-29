"""SQLite persistence layer (WAL + FTS5 trigram + bounded connection pool) for Poster."""
from __future__ import annotations

from contextlib import contextmanager
import json
import logging
import os
from pathlib import Path
import queue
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


class PosterDB:
    def __init__(self, db_path: str | Path | None = None, *, pool_size: int = 16):
        self.path = Path(db_path) if db_path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(maxsize=max(2, pool_size))
        self._local = threading.local()
        self._conns_lock = threading.Lock()
        self._all_conns: set[sqlite3.Connection] = set()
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
        with self._conns_lock:
            self._all_conns.add(conn)
        return conn

    def _close_conn(self, conn: sqlite3.Connection) -> None:
        with self._conns_lock:
            self._all_conns.discard(conn)
        try:
            if conn.in_transaction:
                conn.rollback()
        except sqlite3.Error:
            pass
        try:
            conn.close()
        except sqlite3.Error:
            pass

    def _acquire_conn(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("PosterDB is closed")
        while True:
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                return self._new_connection()
            try:
                conn.execute("SELECT 1")
                return conn
            except sqlite3.Error:
                self._close_conn(conn)

    def _release_conn(self, conn: sqlite3.Connection) -> None:
        if self._closed:
            self._close_conn(conn)
            return
        try:
            if conn.in_transaction:
                conn.rollback()
            self._pool.put_nowait(conn)
        except (queue.Full, sqlite3.Error):
            self._close_conn(conn)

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
                conn = self._acquire_conn()
                try:
                    conn.execute("BEGIN IMMEDIATE")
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
            conn = self._acquire_conn()
            try:
                conn.execute("BEGIN")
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
                    created_at REAL NOT NULL
                )
                """
            )
            ch_cols = {r[1] for r in conn.execute("PRAGMA table_info(channels)").fetchall()}
            if "show_in_inbox" not in ch_cols:
                conn.execute("ALTER TABLE channels ADD COLUMN show_in_inbox INTEGER NOT NULL DEFAULT 1")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS push_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    token TEXT UNIQUE NOT NULL,
                    channel_scope TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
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
                    subscribed_channels TEXT NOT NULL DEFAULT '',
                    muted INTEGER NOT NULL DEFAULT 0,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    last_error TEXT NOT NULL DEFAULT ''
                )
                """
            )
            dev_cols = {r[1] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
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
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_channel_type ON devices(channel_type, active)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_devices_apns_token ON devices(apns_token)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL DEFAULT 'message',
                    card_key TEXT UNIQUE,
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
                    updated_at REAL NOT NULL
                )
                """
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
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_messages_unread_count ON messages(is_read, kind, expires_at)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS card_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    card_key TEXT NOT NULL,
                    metric_key TEXT NOT NULL,
                    value_num REAL NOT NULL,
                    recorded_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_card_history_lookup ON card_history(card_key, metric_key, recorded_at DESC)"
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

            self._ensure_fts_trigram(conn)

            now = time.time()
            # Seed default channels if none exist
            if conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0] == 0:
                for cid, name, icon, color, order in DEFAULT_CHANNELS:
                    conn.execute(
                        "INSERT OR IGNORE INTO channels(id, name, icon, color, sort_order, created_at) VALUES (?,?,?,?,?,?)",
                        (cid, name, icon, color, order, now),
                    )
            # Ensure persistent session signing secret exists
            if not conn.execute("SELECT 1 FROM settings WHERE key='session_secret'").fetchone():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("session_secret", secrets.token_hex(32), now),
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
                env_token = os.getenv("POSTER_DEFAULT_PUSH_KEY", "").strip()
                token = env_token or ("pst_" + secrets.token_urlsafe(18))
                conn.execute(
                    "INSERT OR IGNORE INTO push_keys(name, token, channel_scope, created_at) VALUES (?,?,?,?)",
                    ("默认密钥", token, "", now),
                )
            # Sync optional env settings if not yet persisted
            for env_name, key_name in (
                ("POSTER_VAPID_SUBJECT", "vapid_subject"),
                ("POSTER_CRITICAL_BARK_URL", "critical_bark_url"),
            ):
                val = os.getenv(env_name, "").strip()
                if val:
                    conn.execute(
                        "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                        (key_name, val, now),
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

        return {
            "id": row["id"],
            "kind": row["kind"],
            "card_key": row["card_key"] or "",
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
            "is_read": bool(row["is_read"]),
            "revision": row["revision"],
            "expires_at": row["expires_at"],
            "footer": row["footer"] or "",
            "meta": _loads("raw_meta_json", row["raw_meta_json"], {}),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

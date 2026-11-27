"""SQLite persistence layer (WAL + FTS5) for Poster."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any, Iterator

from .webpush import generate_vapid_keypair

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
    def __init__(self, db_path: str | Path | None = None):
        self.path = Path(db_path) if db_path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with _SCHEMA_LOCK, self.tx() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS channels (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    icon TEXT NOT NULL DEFAULT '',
                    color TEXT NOT NULL DEFAULT 'accent',
                    quiet_start TEXT NOT NULL DEFAULT '',
                    quiet_end TEXT NOT NULL DEFAULT '',
                    retention_days INTEGER NOT NULL DEFAULT 0,
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS push_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    token TEXT UNIQUE NOT NULL,
                    channel_scope TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    last_used_at REAL NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    platform TEXT NOT NULL DEFAULT '',
                    endpoint TEXT UNIQUE NOT NULL,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    subscribed_channels TEXT NOT NULL DEFAULT '',
                    muted INTEGER NOT NULL DEFAULT 0,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    last_error TEXT NOT NULL DEFAULT ''
                );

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
                );

                CREATE INDEX IF NOT EXISTS idx_messages_channel_created
                    ON messages(channel_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_kind_updated
                    ON messages(kind, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_expires
                    ON messages(expires_at);
                CREATE INDEX IF NOT EXISTS idx_messages_thread
                    ON messages(channel_id, thread, updated_at DESC);

                CREATE TABLE IF NOT EXISTS card_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    card_key TEXT NOT NULL,
                    metric_key TEXT NOT NULL,
                    value_num REAL NOT NULL,
                    recorded_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_card_history_lookup
                    ON card_history(card_key, metric_key, recorded_at DESC);

                CREATE TABLE IF NOT EXISTS scheduled_pushes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload_json TEXT NOT NULL,
                    run_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scheduled_due
                    ON scheduled_pushes(status, run_at);

                CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                    title, subtitle, summary, body, tags, thread,
                    tokenize='unicode61'
                );
                """
            )
            now = time.time()
            # Seed default channels if none exist
            if conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0] == 0:
                for cid, name, icon, color, order in DEFAULT_CHANNELS:
                    conn.execute(
                        "INSERT OR IGNORE INTO channels(id, name, icon, color, sort_order, created_at) VALUES (?,?,?,?,?,?)",
                        (cid, name, icon, color, order, now),
                    )
            # Ensure VAPID keypair exists
            if not conn.execute("SELECT 1 FROM settings WHERE key='vapid_private_pem'").fetchone():
                priv_pem, pub_b64 = generate_vapid_keypair()
                conn.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("vapid_private_pem", priv_pem, now),
                )
                conn.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?)",
                    ("vapid_public_b64", pub_b64, now),
                )
            # Ensure default push key exists
            if conn.execute("SELECT COUNT(*) FROM push_keys").fetchone()[0] == 0:
                env_token = os.getenv("POSTER_DEFAULT_PUSH_KEY", "").strip()
                token = env_token or ("pst_" + secrets.token_urlsafe(18))
                conn.execute(
                    "INSERT INTO push_keys(name, token, channel_scope, created_at) VALUES (?,?,?,?)",
                    ("默认密钥", token, "", now),
                )
            # Sync optional env settings if not yet persisted
            for env_name, key_name in (
                ("POSTER_VAPID_SUBJECT", "vapid_subject"),
                ("POSTER_CRITICAL_BARK_URL", "critical_bark_url"),
            ):
                val = os.getenv(env_name, "").strip()
                if val and not conn.execute("SELECT 1 FROM settings WHERE key=?", (key_name,)).fetchone():
                    conn.execute(
                        "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?)",
                        (key_name, val, now),
                    )

    def get_setting(self, key: str, default: str = "") -> str:
        with self.tx() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self.tx() as conn:
            conn.execute(
                "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value, time.time()),
            )

    def sync_fts(self, conn: sqlite3.Connection, row_id: int, row: dict[str, Any]) -> None:
        conn.execute("DELETE FROM messages_fts WHERE rowid=?", (row_id,))
        tags_str = " ".join(row.get("tags") or [])
        conn.execute(
            "INSERT INTO messages_fts(rowid, title, subtitle, summary, body, tags, thread) VALUES (?,?,?,?,?,?,?)",
            (
                row_id,
                str(row.get("title") or ""),
                str(row.get("subtitle") or ""),
                str(row.get("summary") or ""),
                str(row.get("body") or ""),
                tags_str,
                str(row.get("thread") or ""),
            ),
        )

    def row_to_message(self, row: sqlite3.Row) -> dict[str, Any]:
        def _loads(raw: str, fallback: Any) -> Any:
            try:
                return json.loads(raw) if raw else fallback
            except Exception:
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
            "blocks": _loads(row["blocks_json"], []),
            "actions": _loads(row["actions_json"], []),
            "tags": _loads(row["tags_json"], []),
            "icon": row["icon"] or "",
            "image": row["image"] or "",
            "images": _loads(row["images_json"], []),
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
            "meta": _loads(row["raw_meta_json"], {}),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

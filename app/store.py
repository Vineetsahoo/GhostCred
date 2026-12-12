"""SQLite history store. Holds redacted findings only; no raw secret column exists."""
from __future__ import annotations

import os
import secrets
import sqlite3

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, started_at REAL, duration REAL, roots TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, provider TEXT, source_kind TEXT,
  path TEXT NOT NULL, line INTEGER, slot TEXT NOT NULL DEFAULT '', redacted TEXT,
  blast_score REAL DEFAULT 0, status TEXT NOT NULL, first_seen REAL, last_seen REAL,
  replaced_by INTEGER,
  UNIQUE(fingerprint, path, slot));
"""


class Store:
    def __init__(self, path: str) -> None:
        if path != ":memory:":
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)

    def salt(self) -> str:
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('salt', ?)",
                (secrets.token_hex(16),),
            )
        return self.conn.execute("SELECT value FROM meta WHERE key='salt'").fetchone()["value"]

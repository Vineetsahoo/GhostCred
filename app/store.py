"""SQLite history store. Holds redacted findings only; no raw secret column exists."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, started_at REAL, duration REAL, roots TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, provider TEXT, source_kind TEXT,
  path TEXT NOT NULL, line INTEGER, slot TEXT NOT NULL DEFAULT '', redacted TEXT,
  blast_score REAL DEFAULT 0, status TEXT NOT NULL, first_seen REAL, last_seen REAL,
  replaced_by INTEGER, scope TEXT NOT NULL DEFAULT 'root',
  UNIQUE(fingerprint, path, slot));
"""


class Store:
    def __init__(self, path: str) -> None:
        if path != ":memory:":
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.lock = threading.RLock()  # one shared connection; every method takes this
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)

    def salt(self) -> str:
        with self.lock, self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('salt', ?)",
                (secrets.token_hex(16),),
            )
            return self.conn.execute("SELECT value FROM meta WHERE key='salt'").fetchone()["value"]

    def apply_scan(self, roots, records, started_at: float, duration: float, global_scanned: bool = False) -> int:
        """Record a finished scan and update statuses in one transaction.

        Call only after a scan completed; a failed scan must not reach here.
        """
        under = lambda path: any(Path(path).is_relative_to(root) for root in roots)  # noqa: E731
        seen, new_ids = set(), {}
        with self.lock, self.conn:
            rows = {(r["fingerprint"], r["path"], r["slot"]): r for r in self.conn.execute("SELECT * FROM findings")}
            cur = self.conn.execute(
                "INSERT INTO scans(started_at, duration, roots) VALUES(?,?,?)",
                (started_at, duration, json.dumps(list(roots))),
            )
            for r in records:
                key = (r.fingerprint, r.path, r.slot)
                seen.add(key)
                if key in rows:
                    self.conn.execute(
                        "UPDATE findings SET status='open', last_seen=?, line=?, redacted=?, blast_score=? WHERE id=?",
                        (started_at, r.line, r.redacted, r.blast_score, rows[key]["id"]),
                    )
                else:
                    c = self.conn.execute(
                        "INSERT INTO findings(fingerprint, provider, source_kind, path, line, slot, redacted,"
                        " blast_score, status, first_seen, last_seen, scope) VALUES(?,?,?,?,?,?,?,?,'new',?,?,?)",
                        (r.fingerprint, r.provider, r.source_kind, r.path, r.line, r.slot, r.redacted,
                         r.blast_score, started_at, started_at, "root" if under(r.path) else "global"),
                    )
                    new_ids[(r.path, r.slot)] = c.lastrowid
            for key, row in rows.items():
                if key in seen or row["status"] in ("gone", "rotated"):
                    continue
                if under(row["path"]) or (row["scope"] == "global" and global_scanned):
                    successor = new_ids.get((row["path"], row["slot"])) if row["slot"] else None
                    self.conn.execute(
                        "UPDATE findings SET status='gone', replaced_by=? WHERE id=?", (successor, row["id"])
                    )
        return cur.lastrowid

    def mark_rotated(self, finding_id: int) -> None:
        with self.lock, self.conn:
            self.conn.execute("UPDATE findings SET status='rotated' WHERE id=?", (finding_id,))

    def list_findings(self, status: str | None = None) -> list[sqlite3.Row]:
        q, args = "SELECT * FROM findings", ()
        if status:
            q, args = q + " WHERE status=?", (status,)
        with self.lock:
            return self.conn.execute(q + " ORDER BY id", args).fetchall()

    def get_finding(self, finding_id: int) -> sqlite3.Row | None:
        with self.lock:
            return self.conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()

"""SQLite store for call metadata, alerts and the tamper-evident audit log."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS calls (
    id TEXT PRIMARY KEY, case_id TEXT, start REAL, score INTEGER, saved REAL, record TEXT);
CREATE INDEX IF NOT EXISTS calls_start ON calls(start);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, case_id TEXT, ts REAL, level TEXT, saved REAL, record TEXT);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, ts REAL, operator TEXT, action TEXT, detail TEXT, mac TEXT);
"""


class Store:
    def __init__(self, path: Path | str, key: bytes, case_id: str = ""):
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.key, self.case_id = key, case_id
        self.lock = threading.RLock()
        with self.lock, self.db:
            self.db.executescript(SCHEMA)

    # ------------------------------------------------------------ records
    def save_call(self, rec: dict) -> None:
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO calls VALUES (?,?,?,?,?,?)",
                            (rec["id"], self.case_id, rec["start"], rec["score"], time.time(),
                             json.dumps(rec)))

    def save_alert(self, rec: dict) -> None:
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?)",
                            (rec["id"], self.case_id, rec["ts"], rec["level"], time.time(),
                             json.dumps(rec)))

    def call(self, call_id: str) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT record FROM calls WHERE id=? AND case_id=?",
                                  (call_id, self.case_id)).fetchone()
        return json.loads(row[0]) if row else None

    def calls(self, limit: int = 100_000) -> list[dict]:
        """Calls belonging to the current case only, newest first."""
        with self.lock:
            rows = self.db.execute("SELECT record FROM calls WHERE case_id=? "
                                   "ORDER BY start DESC LIMIT ?", (self.case_id, limit))
            return [json.loads(r[0]) for r in rows]

    def purge(self, unflagged_days: float, flagged_days: float, threshold: int) -> int:
        """Delete records past retention. Age counts from when the record was collected."""
        now = time.time()
        with self.lock, self.db:
            n = self.db.execute(
                "DELETE FROM calls WHERE (score < ? AND saved < ?) OR saved < ?",
                (threshold, now - unflagged_days * 86400, now - flagged_days * 86400)).rowcount
            n += self.db.execute("DELETE FROM alerts WHERE saved < ?",
                                 (now - flagged_days * 86400,)).rowcount
        return n

    # -------------------------------------------------------------- audit
    def _mac(self, prev: str, seq, ts, operator, action, detail) -> str:
        msg = json.dumps([prev, seq, ts, operator, action, detail]).encode()
        return hmac.new(self.key, msg, hashlib.sha256).hexdigest()

    def audit(self, operator: str, action: str, detail: str = "") -> None:
        with self.lock, self.db:
            last = self.db.execute(
                "SELECT seq, mac FROM audit ORDER BY seq DESC LIMIT 1").fetchone() or (0, "")
            seq, ts = last[0] + 1, time.time()
            self.db.execute("INSERT INTO audit VALUES (?,?,?,?,?,?)",
                            (seq, ts, operator, action, detail,
                             self._mac(last[1], seq, ts, operator, action, detail)))

    def audit_log(self, limit: int = 200) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT seq, ts, operator, action, detail FROM audit "
                                   "ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [dict(zip(("seq", "ts", "operator", "action", "detail"), r)) for r in rows]

    def verify_audit(self) -> tuple[bool, int]:
        """(intact, entries). Detects edits, insertions and removals before the last entry."""
        prev, count = "", 0
        with self.lock:
            for seq, ts, operator, action, detail, mac in self.db.execute(
                    "SELECT * FROM audit ORDER BY seq"):
                count += 1
                if seq != count or not hmac.compare_digest(
                        mac, self._mac(prev, seq, ts, operator, action, detail)):
                    return False, count
                prev = mac
        return True, count

    def close(self) -> None:
        with self.lock:
            self.db.close()

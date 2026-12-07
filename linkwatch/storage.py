import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path):
        self.connection = sqlite3.connect(path)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS latest (
                id INTEGER PRIMARY KEY CHECK(id = 1), at TEXT NOT NULL, detail TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reboots (
                id INTEGER PRIMARY KEY, started REAL NOT NULL, status TEXT NOT NULL
            );
        """)

    def close(self):
        self.connection.close()

    def _event(self, kind: str, detail: dict):
        self.connection.execute("INSERT INTO events (at, kind, detail) VALUES (?, ?, ?)",
                                (utc(time.time()), kind, json.dumps(detail)))

    def event(self, kind: str, detail: dict):
        with self.connection:
            self._event(kind, detail)

    def sample(self, detail: dict):
        with self.connection:
            self.connection.execute("INSERT OR REPLACE INTO latest VALUES (1, ?, ?)",
                                    (utc(time.time()), json.dumps(detail)))

    def last_reboot(self):
        return self.connection.execute(
            "SELECT id, started, status FROM reboots ORDER BY id DESC LIMIT 1"
        ).fetchone()

    def reserve_reboot(self, detail: dict, cooldown: int) -> int | None:
        # An attempt stays recorded even if the service dies during dispatch.
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            now = time.time()
            previous = self.last_reboot()
            if previous and (previous[2] != "recovered" or now - previous[1] < cooldown):
                return None
            row = self.connection.execute(
                "INSERT INTO reboots (started, status) VALUES (?, 'pending')", (now,))
            self._event("before_reboot", {"attempt_id": row.lastrowid, **detail})
            return row.lastrowid

    def reboot_result(self, attempt: int, status: str, detail: dict):
        with self.connection:
            self.connection.execute("UPDATE reboots SET status = ? WHERE id = ?", (status, attempt))
            self._event(f"reboot_{status}", {"attempt_id": attempt, **detail})


def read_records(path: Path, latest: bool, limit: int) -> list[dict]:
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        if latest:
            rows = connection.execute("SELECT at, detail FROM latest").fetchall()
        else:
            rows = connection.execute(
                "SELECT at, kind, detail FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{**row, "detail": json.loads(row["detail"])} for row in rows]

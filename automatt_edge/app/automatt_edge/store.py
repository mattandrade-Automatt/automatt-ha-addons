"""
Durable local queue and configuration cache (SDR §11).

This is what makes an internet outage a delay rather than data loss. It is NOT
the authoritative store — the cloud is — so it is bounded, disposable, and
optimised for one job: hold events until they are acknowledged, then forget
them.

Design decisions that matter:

  * event_id is the PRIMARY KEY, so re-queueing the same observation is a
    no-op. Combined with the cloud's idempotent ingest, an event can be
    written twice and stored once.
  * Priority is stored per row. When a queue drains after a long outage,
    a leak alert must not sit behind four thousand temperature readings.
  * Retention is enforced by BOTH count and age. A disk that fills up takes
    the whole appliance down, which is worse than losing old telemetry.
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    event_id      TEXT PRIMARY KEY,
    topic         TEXT NOT NULL,
    payload       TEXT NOT NULL,
    priority      INTEGER NOT NULL DEFAULT 5,
    created_at    REAL NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    sent_at       REAL
);
CREATE INDEX IF NOT EXISTS outbox_pending
    ON outbox (sent_at, priority, next_attempt_at);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

# Lower sorts first. A leak must overtake a backlog of temperature readings.
PRIORITY_CRITICAL = 0
PRIORITY_EVENT = 3
PRIORITY_STATE = 5
PRIORITY_DIAGNOSTIC = 8


@dataclass(slots=True)
class QueuedMessage:
    event_id: str
    topic: str
    payload: dict
    attempt_count: int


class EdgeStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(str(path), isolation_level=None, timeout=10)
        # WAL keeps reads from blocking the writer, which matters because the
        # publisher drains while the HA listener is still enqueueing.
        self._connection.execute("PRAGMA journal_mode=WAL")
        # NORMAL trades a tiny durability window for far less flash wear on an
        # appliance writing continuously for years.
        self._connection.execute("PRAGMA synchronous=NORMAL")
        self._connection.executescript(SCHEMA)

    def close(self) -> None:
        self._connection.close()

    # --- outbox ------------------------------------------------------------

    def enqueue(
        self,
        event_id: str,
        topic: str,
        payload: dict,
        priority: int = PRIORITY_STATE,
    ) -> bool:
        """Queues a message. Returns False if this event_id was already held."""
        try:
            self._connection.execute(
                "INSERT INTO outbox (event_id, topic, payload, priority, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (event_id, topic, json.dumps(payload), priority, time.time()),
            )
            return True
        except sqlite3.IntegrityError:
            # Same event_id already queued — idempotent by construction.
            return False

    def pending(self, limit: int = 200) -> list[QueuedMessage]:
        now = time.time()
        with closing(self._connection.cursor()) as cursor:
            rows = cursor.execute(
                "SELECT event_id, topic, payload, attempt_count FROM outbox "
                "WHERE sent_at IS NULL AND next_attempt_at <= ? "
                "ORDER BY priority ASC, created_at ASC LIMIT ?",
                (now, limit),
            ).fetchall()
        return [
            QueuedMessage(event_id=r[0], topic=r[1], payload=json.loads(r[2]), attempt_count=r[3])
            for r in rows
        ]

    def mark_sent(self, event_ids: list[str]) -> None:
        if not event_ids:
            return
        placeholders = ",".join("?" * len(event_ids))
        self._connection.execute(
            f"UPDATE outbox SET sent_at = ? WHERE event_id IN ({placeholders})",
            (time.time(), *event_ids),
        )

    def mark_failed(self, event_id: str) -> None:
        """Backs off exponentially, capped so a recovered link drains promptly."""
        with closing(self._connection.cursor()) as cursor:
            row = cursor.execute(
                "SELECT attempt_count FROM outbox WHERE event_id = ?", (event_id,)
            ).fetchone()
        attempts = (row[0] if row else 0) + 1
        delay = min(300.0, 2.0**min(attempts, 8))
        self._connection.execute(
            "UPDATE outbox SET attempt_count = ?, next_attempt_at = ? WHERE event_id = ?",
            (attempts, time.time() + delay, event_id),
        )

    def depth(self) -> int:
        with closing(self._connection.cursor()) as cursor:
            return int(
                cursor.execute("SELECT count(*) FROM outbox WHERE sent_at IS NULL").fetchone()[0]
            )

    def prune(self, max_events: int, max_age_hours: int) -> int:
        """
        Enforces the retention bound (OFF-003).

        Sent rows go first, then the OLDEST unsent — losing the stalest
        telemetry is strictly better than filling the disk and taking the
        appliance offline entirely.
        """
        cutoff = time.time() - max_age_hours * 3600
        removed = self._connection.execute(
            "DELETE FROM outbox WHERE sent_at IS NOT NULL OR created_at < ?", (cutoff,)
        ).rowcount

        overflow = self.depth() - max_events
        if overflow > 0:
            removed += self._connection.execute(
                "DELETE FROM outbox WHERE event_id IN ("
                "  SELECT event_id FROM outbox WHERE sent_at IS NULL "
                "  ORDER BY priority DESC, created_at ASC LIMIT ?"
                ")",
                (overflow,),
            ).rowcount
        return removed

    # --- key/value cache ---------------------------------------------------

    def get(self, key: str) -> dict | None:
        with closing(self._connection.cursor()) as cursor:
            row = cursor.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key: str, value: dict) -> None:
        self._connection.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)),
        )

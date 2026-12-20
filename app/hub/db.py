"""Hub SQLite storage for generalized sighting views only.

No column here can hold raw/high-sensitivity data (no exact GPS, no exact
timestamp, no reporter identity): this is the structural half of T6's
mitigation (docs/threat-model.md) - a Hub breach cannot expose raw data
because the schema has nowhere to put it.
"""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS generalized_sightings (
    id                      TEXT PRIMARY KEY,
    origin_org_id           TEXT NOT NULL,
    grid_cell               TEXT NOT NULL,
    time_bucket             TEXT NOT NULL,
    drone_type              TEXT NOT NULL,
    count                   INTEGER NOT NULL,
    generalization_level    TEXT NOT NULL,
    issued_at               TEXT NOT NULL,
    sequence_number         INTEGER,
    signature               TEXT,
    received_at             TEXT NOT NULL
);
"""

# GDPR-aligned retention (docs/policy-rules.md): a record of every purge
# run, not just the deletion itself, so "generalized records expire on a
# defined schedule" is evidenced the same way the rest of this system
# evidences its other claims (audit log, opa test, pytest), not just
# asserted in a doc.
_PURGE_LOG_SCHEMA = """
CREATE TABLE IF NOT EXISTS purge_log (
    id              TEXT PRIMARY KEY,
    retention_days  INTEGER NOT NULL,
    cutoff          TEXT NOT NULL,
    purged_count    INTEGER NOT NULL,
    run_at          TEXT NOT NULL
);
"""


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(_SCHEMA)
        conn.execute(_PURGE_LOG_SCHEMA)
        conn.commit()


@contextmanager
def connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def insert_generalized_sighting(db_path: Path, record: dict, received_at: str) -> str:
    row_id = str(uuid.uuid4())
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO generalized_sightings
                (id, origin_org_id, grid_cell, time_bucket, drone_type,
                 count, generalization_level, issued_at, sequence_number,
                 signature, received_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row_id,
                record["origin_org_id"],
                record["grid_cell"],
                record["time_bucket"],
                record["drone_type"],
                record["count"],
                record["generalization_level"],
                record["issued_at"],
                record.get("sequence_number"),
                record.get("signature"),
                received_at,
            ),
        )
        conn.commit()
    return row_id


def list_generalized_sightings(db_path: Path, limit: int = 1000) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM generalized_sightings ORDER BY time_bucket DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def count_generalized_sightings(db_path: Path) -> int:
    with connect(db_path) as conn:
        (n,) = conn.execute("SELECT COUNT(*) FROM generalized_sightings").fetchone()
        return int(n)


def oldest_received_at(db_path: Path) -> str | None:
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT MIN(received_at) AS oldest FROM generalized_sightings"
        ).fetchone()
        return row["oldest"] if row else None


def purge_expired_generalized_sightings(
    db_path: Path, retention_days: int, now: datetime | None = None
) -> dict:
    """Delete every generalized record received more than `retention_days`
    ago, and record the run in `purge_log` (GDPR-aligned retention,
    docs/policy-rules.md). Returns the logged entry, including
    `purged_count`.

    Deliberately keyed off `received_at` (when the Hub accepted the
    record), not `time_bucket` (when the underlying activity happened):
    retention is about how long the Hub holds data it was given, not
    about the age of what that data describes."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=retention_days)).isoformat()

    with connect(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM generalized_sightings WHERE received_at < ?", (cutoff,)
        )
        purged_count = cursor.rowcount
        entry_id = str(uuid.uuid4())
        run_at = now.isoformat()
        conn.execute(
            """
            INSERT INTO purge_log (id, retention_days, cutoff, purged_count, run_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (entry_id, retention_days, cutoff, purged_count, run_at),
        )
        conn.commit()

    return {
        "id": entry_id,
        "retention_days": retention_days,
        "cutoff": cutoff,
        "purged_count": purged_count,
        "run_at": run_at,
    }


def latest_purge(db_path: Path) -> dict | None:
    # rowid as a tiebreaker: two purge runs close enough together can
    # share the same `run_at` string, and only rowid (insertion order)
    # then reliably distinguishes "most recent".
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM purge_log ORDER BY run_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None


def list_purge_log(db_path: Path, limit: int = 100) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM purge_log ORDER BY run_at ASC, rowid ASC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

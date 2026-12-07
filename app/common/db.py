"""Minimal SQLite storage for raw sighting records.

Deliberately plain `sqlite3` (stdlib) rather than an ORM: zero-ops and
dependency-light. Each org's database is a separate file (see config.py),
so there is no way for one node's process to accidentally read another
node's raw data.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from app.common.models import SightingRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_sightings (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL,
    raw_lat         REAL NOT NULL,
    raw_lon         REAL NOT NULL,
    raw_timestamp   TEXT NOT NULL,
    drone_type      TEXT NOT NULL,
    reporter_id     TEXT NOT NULL,
    description     TEXT,
    ingested_at     TEXT NOT NULL,
    sensitivity_level TEXT NOT NULL
);
"""

# This node's own per-org monotonic counter for `sequence_number`
# (docs/dataset-schema.md section 2), used by the Hub for replay
# detection. Single-row table: one counter per node/org.
_SEQUENCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS sequence_counter (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    value INTEGER NOT NULL
);
"""


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(_SCHEMA)
        conn.execute(_SEQUENCE_SCHEMA)
        conn.commit()


def next_sequence_number(db_path: Path) -> int:
    """Atomically increment and return this node's own monotonic
    sequence counter. Never reused, never decreases."""
    init_db(db_path)
    with connect(db_path) as conn:
        conn.execute("INSERT OR IGNORE INTO sequence_counter (id, value) VALUES (1, 0)")
        conn.execute("UPDATE sequence_counter SET value = value + 1 WHERE id = 1")
        (value,) = conn.execute("SELECT value FROM sequence_counter WHERE id = 1").fetchone()
        conn.commit()
        return int(value)


@contextmanager
def connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def insert_sighting(db_path: Path, record: SightingRecord) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO raw_sightings
                (id, org_id, raw_lat, raw_lon, raw_timestamp, drone_type,
                 reporter_id, description, ingested_at, sensitivity_level)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.id,
                record.org_id,
                record.raw_lat,
                record.raw_lon,
                record.raw_timestamp.isoformat(),
                record.drone_type.value,
                record.reporter_id,
                record.description,
                record.ingested_at.isoformat(),
                record.sensitivity_level,
            ),
        )
        conn.commit()


def list_sightings(db_path: Path, limit: int = 200) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM raw_sightings ORDER BY raw_timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_sighting(db_path: Path, sighting_id: str) -> dict | None:
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM raw_sightings WHERE id = ?", (sighting_id,)
        ).fetchone()
        return dict(row) if row else None


def count_sightings(db_path: Path) -> int:
    with connect(db_path) as conn:
        (n,) = conn.execute("SELECT COUNT(*) FROM raw_sightings").fetchone()
        return int(n)

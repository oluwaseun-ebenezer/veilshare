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


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(_SCHEMA)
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

"""Hub-side tracking of the last-seen `sequence_number` per origin org, for
replay detection on `POST /generalized-sightings` (T3 in
docs/threat-model.md): a payload whose sequence number isn't strictly
greater than the last one accepted from that org is rejected as a replay
(or out-of-order delivery), regardless of whether its signature is valid.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sequence_state (
    org_id                TEXT PRIMARY KEY,
    last_sequence_number  INTEGER NOT NULL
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


def get_last_sequence_number(db_path: Path, org_id: str) -> int:
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT last_sequence_number FROM sequence_state WHERE org_id = ?", (org_id,)
        ).fetchone()
        return int(row["last_sequence_number"]) if row else 0


def set_last_sequence_number(db_path: Path, org_id: str, value: int) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO sequence_state (org_id, last_sequence_number) VALUES (?, ?)
            ON CONFLICT(org_id) DO UPDATE SET last_sequence_number = excluded.last_sequence_number
            """,
            (org_id, value),
        )
        conn.commit()

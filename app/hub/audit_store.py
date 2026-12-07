"""Hub-side storage for per-org audit chain-head anchors (T4 mitigation in
docs/threat-model.md): a compromised node can't silently regenerate its
own audit chain, because any mismatch against the last anchor recorded
here is detectable.
"""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_anchors (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL,
    chain_head  TEXT NOT NULL,
    anchored_at TEXT NOT NULL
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


def insert_anchor(db_path: Path, org_id: str, chain_head: str) -> dict:
    anchor_id = str(uuid.uuid4())
    anchored_at = datetime.now(timezone.utc).isoformat()
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_anchors (id, org_id, chain_head, anchored_at) VALUES (?, ?, ?, ?)",
            (anchor_id, org_id, chain_head, anchored_at),
        )
        conn.commit()
    return {"id": anchor_id, "org_id": org_id, "chain_head": chain_head, "anchored_at": anchored_at}


def list_anchors(db_path: Path, org_id: str, limit: int = 1000) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_anchors WHERE org_id = ? ORDER BY anchored_at ASC LIMIT ?",
            (org_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]


def latest_anchor(db_path: Path, org_id: str) -> dict | None:
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM audit_anchors WHERE org_id = ? ORDER BY anchored_at DESC LIMIT 1",
            (org_id,),
        ).fetchone()
        return dict(row) if row else None

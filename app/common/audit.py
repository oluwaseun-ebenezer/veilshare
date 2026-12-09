"""Append-only, hash-chained local audit log, one per node.

Every classification/policy/generalization/send event appended here
chains to the previous entry's hash (`entry_hash = sha256(prev_hash +
sha256(canonical_payload))`), so editing any entry after the fact changes
that entry's hash and breaks every entry chained after it. The chain head
is periodically anchored to the Hub (app/node/hub_client.anchor_chain_head)
so a compromised node can't silently regenerate its own chain undetected
(T4 in docs/threat-model.md).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

GENESIS_HASH = "0" * 64

CLASSIFICATION = "classification"
POLICY_DECISION = "policy_decision"
GENERALIZATION = "generalization"
SEND = "send"
REGISTRY_CHANGE = "registry_change"
CA_CERT_ISSUED = "ca_cert_issued"
CA_CERT_RENEWED = "ca_cert_renewed"
CA_CERT_REVOKED = "ca_cert_revoked"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type      TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    recorded_at     TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL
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


def canonical_json(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get_chain_head(db_path: Path) -> str:
    init_db(db_path)
    with connect(db_path) as conn:
        row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return row["entry_hash"] if row else GENESIS_HASH


def append_entry(db_path: Path, event_type: str, payload: dict) -> dict:
    """Append one audit entry, chained to the current head.

    Returns the stored entry, including `entry_hash` (the node's new
    chain head after this call).
    """
    init_db(db_path)
    payload_bytes = canonical_json(payload)
    payload_hash = _sha256_hex(payload_bytes)
    recorded_at = datetime.now(timezone.utc).isoformat()

    with connect(db_path) as conn:
        row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row["entry_hash"] if row else GENESIS_HASH
        entry_hash = _sha256_hex(f"{prev_hash}:{payload_hash}".encode("utf-8"))

        cursor = conn.execute(
            """
            INSERT INTO audit_log (event_type, payload_json, recorded_at, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?)
            """,
            (event_type, payload_bytes.decode("utf-8"), recorded_at, prev_hash, entry_hash),
        )
        conn.commit()
        seq = cursor.lastrowid

    return {
        "seq": seq,
        "event_type": event_type,
        "payload": payload,
        "recorded_at": recorded_at,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def list_entries(db_path: Path, limit: int = 1000) -> list[dict]:
    init_db(db_path)
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY seq ASC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def verify_chain(db_path: Path) -> tuple[bool, int | None]:
    """Recompute every entry's hash from scratch and check it against what
    was stored. Returns (is_valid, first_broken_seq_or_none)."""
    entries = list_entries(db_path)
    prev_hash = GENESIS_HASH
    for entry in entries:
        payload_hash = _sha256_hex(entry["payload_json"].encode("utf-8"))
        expected_entry_hash = _sha256_hex(f"{prev_hash}:{payload_hash}".encode("utf-8"))
        if entry["prev_hash"] != prev_hash or entry["entry_hash"] != expected_entry_hash:
            return False, entry["seq"]
        prev_hash = entry["entry_hash"]
    return True, None

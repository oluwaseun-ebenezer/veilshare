import sqlite3

import pytest

from app.common import audit


def test_chain_head_starts_at_genesis(tmp_path):
    db_path = tmp_path / "audit.db"
    assert audit.get_chain_head(db_path) == audit.GENESIS_HASH


def test_append_entry_advances_the_chain_head(tmp_path):
    db_path = tmp_path / "audit.db"
    first = audit.append_entry(db_path, audit.CLASSIFICATION, {"sighting_id": "a", "sensitivity_level": "high"})
    assert first["prev_hash"] == audit.GENESIS_HASH
    assert audit.get_chain_head(db_path) == first["entry_hash"]

    second = audit.append_entry(db_path, audit.POLICY_DECISION, {"sighting_id": "a", "allow": True})
    assert second["prev_hash"] == first["entry_hash"]
    assert audit.get_chain_head(db_path) == second["entry_hash"]
    assert second["entry_hash"] != first["entry_hash"]


def test_verify_chain_passes_for_untampered_log(tmp_path):
    db_path = tmp_path / "audit.db"
    for i in range(5):
        audit.append_entry(db_path, audit.SEND, {"i": i})

    is_valid, broken_seq = audit.verify_chain(db_path)
    assert is_valid is True
    assert broken_seq is None


def test_verify_chain_detects_payload_tampering(tmp_path):
    db_path = tmp_path / "audit.db"
    audit.append_entry(db_path, audit.CLASSIFICATION, {"sighting_id": "a"})
    audit.append_entry(db_path, audit.POLICY_DECISION, {"sighting_id": "a", "allow": True})

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_log SET payload_json = ? WHERE seq = 1",
            ('{"sighting_id":"a","allow":true}',),
        )
        conn.commit()

    is_valid, broken_seq = audit.verify_chain(db_path)
    assert is_valid is False
    assert broken_seq == 1


def test_verify_chain_detects_entry_hash_tampering(tmp_path):
    db_path = tmp_path / "audit.db"
    audit.append_entry(db_path, audit.CLASSIFICATION, {"sighting_id": "a"})
    audit.append_entry(db_path, audit.SEND, {"sighting_id": "a"})

    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE audit_log SET entry_hash = 'deadbeef' WHERE seq = 2")
        conn.commit()

    is_valid, broken_seq = audit.verify_chain(db_path)
    assert is_valid is False
    assert broken_seq == 2


def test_verify_chain_detects_deleted_entry_breaking_the_chain(tmp_path):
    """A compromised node that deletes an entry and tries to re-link its
    neighbors still can't make the remaining chain internally consistent
    without recomputing hashes it would need the original payload to
    reproduce - but even then, an anchored chain head (Hub-side) would
    catch a regenerated-from-scratch chain that no longer matches the last
    anchored value. This test only proves local chain-break detection."""
    db_path = tmp_path / "audit.db"
    audit.append_entry(db_path, audit.CLASSIFICATION, {"sighting_id": "a"})
    audit.append_entry(db_path, audit.POLICY_DECISION, {"sighting_id": "a"})
    audit.append_entry(db_path, audit.SEND, {"sighting_id": "a"})

    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM audit_log WHERE seq = 2")
        conn.commit()

    is_valid, broken_seq = audit.verify_chain(db_path)
    assert is_valid is False
    assert broken_seq == 3


def test_canonical_json_is_order_independent():
    a = audit.canonical_json({"b": 1, "a": 2})
    b = audit.canonical_json({"a": 2, "b": 1})
    assert a == b


def test_list_entries_preserves_insertion_order(tmp_path):
    db_path = tmp_path / "audit.db"
    audit.append_entry(db_path, audit.CLASSIFICATION, {"i": 1})
    audit.append_entry(db_path, audit.SEND, {"i": 2})

    entries = audit.list_entries(db_path)
    assert [e["event_type"] for e in entries] == [audit.CLASSIFICATION, audit.SEND]

import importlib
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.hub.db import (
    count_generalized_sightings,
    init_db,
    insert_generalized_sighting,
    latest_purge,
    list_purge_log,
    oldest_received_at,
    purge_expired_generalized_sightings,
)

BASE_RECORD = {
    "origin_org_id": "org-a",
    "grid_cell": "59.65,17.92",
    "time_bucket": "2026-12-08T14:30:00Z",
    "drone_type": "quadcopter",
    "count": 1,
    "generalization_level": "grid_15min",
    "issued_at": "2026-12-08T14:31:00Z",
    "sequence_number": 1,
    "signature": "irrelevant-for-retention-tests",
}


def _insert(db_path, received_at, **overrides):
    record = dict(BASE_RECORD, **overrides)
    return insert_generalized_sighting(db_path, record, received_at.isoformat())


def test_purge_deletes_only_records_older_than_retention(tmp_path):
    db_path = tmp_path / "hub-test.db"
    init_db(db_path)
    now = datetime.now(timezone.utc)

    old_id = _insert(db_path, now - timedelta(days=40))
    recent_id = _insert(db_path, now - timedelta(days=5))

    result = purge_expired_generalized_sightings(db_path, retention_days=30, now=now)

    assert result["purged_count"] == 1
    remaining_ids = {row["id"] for row in _list_all(db_path)}
    assert old_id not in remaining_ids
    assert recent_id in remaining_ids


def test_purge_keeps_everything_when_nothing_is_old_enough(tmp_path):
    db_path = tmp_path / "hub-test.db"
    init_db(db_path)
    now = datetime.now(timezone.utc)
    _insert(db_path, now - timedelta(days=1))

    result = purge_expired_generalized_sightings(db_path, retention_days=30, now=now)

    assert result["purged_count"] == 0
    assert count_generalized_sightings(db_path) == 1


def test_purge_records_a_log_entry(tmp_path):
    db_path = tmp_path / "hub-test.db"
    init_db(db_path)
    now = datetime.now(timezone.utc)
    _insert(db_path, now - timedelta(days=40))

    purge_expired_generalized_sightings(db_path, retention_days=30, now=now)
    purge_expired_generalized_sightings(db_path, retention_days=30, now=now)

    log = list_purge_log(db_path)
    assert len(log) == 2
    assert log[0]["purged_count"] == 1
    assert log[1]["purged_count"] == 0
    assert latest_purge(db_path)["purged_count"] == 0


def test_oldest_received_at_tracks_the_minimum(tmp_path):
    db_path = tmp_path / "hub-test.db"
    init_db(db_path)
    now = datetime.now(timezone.utc)
    _insert(db_path, now - timedelta(days=10))
    _insert(db_path, now - timedelta(days=1))

    assert oldest_received_at(db_path) == (now - timedelta(days=10)).isoformat()


def _list_all(db_path):
    from app.hub.db import list_generalized_sightings

    return list_generalized_sightings(db_path, limit=1000)


@pytest.fixture
def hub_client(tmp_path, monkeypatch):
    monkeypatch.setenv("ORG_ID", "hub")
    monkeypatch.setenv("SERVICE_ROLE", "hub")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "hub-test.db"))
    monkeypatch.setenv("KEYS_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("GENERALIZED_RETENTION_DAYS", "30")

    sys.modules.pop("app.hub.main", None)
    sys.modules.pop("app.hub.auth", None)
    module = importlib.import_module("app.hub.main")
    with TestClient(module.app) as client:
        yield client, module


def test_retention_status_on_empty_hub(hub_client):
    client, _module = hub_client
    resp = client.get("/retention/status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["retention_days"] == 30
    assert body["current_record_count"] == 0
    assert body["oldest_received_at"] is None
    assert body["last_purge"] is None


def test_retention_status_reports_oldest_record_and_last_purge(hub_client):
    client, module = hub_client
    now = datetime.now(timezone.utc)
    _insert(module.db_path, now - timedelta(days=40))
    _insert(module.db_path, now - timedelta(days=1))

    purge_expired_generalized_sightings(module.db_path, retention_days=30, now=now)

    resp = client.get("/retention/status")
    body = resp.json()
    assert body["current_record_count"] == 1
    assert body["last_purge"]["purged_count"] == 1

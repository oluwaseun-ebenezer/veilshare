import importlib
import sys

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def node_client(tmp_path, monkeypatch):
    """Fresh instance of the node app per test, pointed at a throwaway
    SQLite file, so tests never touch a real org's data/ directory."""
    db_file = tmp_path / "org-a-test.db"
    monkeypatch.setenv("ORG_ID", "org-a")
    monkeypatch.setenv("SERVICE_ROLE", "node")
    monkeypatch.setenv("DB_PATH", str(db_file))

    sys.modules.pop("app.node.main", None)
    module = importlib.import_module("app.node.main")
    with TestClient(module.app) as client:
        yield client


VALID_PAYLOAD = {
    "org_id": "org-a",
    "raw_lat": 59.6519,
    "raw_lon": 17.9186,
    "raw_timestamp": "2026-12-08T14:32:10Z",
    "drone_type": "quadcopter",
    "reporter_id": "reporter-1",
    "description": "Hovering near perimeter fence.",
}


def test_health_reports_org_and_zero_records(node_client):
    resp = node_client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["org_id"] == "org-a"
    assert body["role"] == "node"
    assert body["raw_record_count"] == 0


def test_ingest_then_read_back_by_id(node_client):
    resp = node_client.post("/sightings", json=VALID_PAYLOAD)
    assert resp.status_code == 201
    record = resp.json()
    assert record["org_id"] == "org-a"
    assert record["reporter_id"] == "reporter-1"
    assert "id" in record and record["id"]
    assert "ingested_at" in record

    resp2 = node_client.get(f"/sightings/{record['id']}")
    assert resp2.status_code == 200
    assert resp2.json()["id"] == record["id"]


def test_ingest_updates_listing_and_health_count(node_client):
    node_client.post("/sightings", json=VALID_PAYLOAD)
    second = dict(VALID_PAYLOAD, reporter_id="reporter-2")
    node_client.post("/sightings", json=second)

    listing = node_client.get("/sightings")
    assert listing.status_code == 200
    assert len(listing.json()) == 2

    health = node_client.get("/health")
    assert health.json()["raw_record_count"] == 2


def test_ingest_rejects_mismatched_org_id(node_client):
    payload = dict(VALID_PAYLOAD, org_id="org-b")
    resp = node_client.post("/sightings", json=payload)
    assert resp.status_code == 400


def test_ingest_rejects_invalid_latitude(node_client):
    payload = dict(VALID_PAYLOAD, raw_lat=999.0)
    resp = node_client.post("/sightings", json=payload)
    assert resp.status_code == 422


def test_read_missing_sighting_returns_404(node_client):
    resp = node_client.get("/sightings/does-not-exist")
    assert resp.status_code == 404

import importlib
import shutil
import sys

import pytest
from fastapi.testclient import TestClient

from app.common.crypto import generate_keypair
from app.common.jwt_auth import issue_token_from_file
from app.common.models import GeneralizedSighting
from app.common.signing import sign_payload
from app.policy import cert_registry as ca

BASE_PAYLOAD = {
    "origin_org_id": "org-a",
    "grid_cell": "59.65,17.92",
    "time_bucket": "2026-12-08T14:30:00Z",
    "drone_type": "quadcopter",
    "count": 1,
    "generalization_level": "grid_15min",
}


@pytest.fixture
def hub_keys(tmp_path):
    """Registers org-a and org-b public keys with this test Hub, issues
    each a valid CA cert record (app/hub/auth.py now requires one, see
    app/policy/cert_registry.py), and returns (keys_dir, token_for,
    sign_for): token_for mints a valid JWT (the node<->Hub auth layer);
    sign_for builds a fully signed, sequenced GeneralizedSighting dict
    ready to POST (the payload-integrity layer) - the same two things
    app/node/hub_client.py and app/node/sharing.py produce for a real
    node.
    """
    keys_dir = tmp_path / "keys"
    known_keys_dir = keys_dir / "hub" / "known_keys"
    known_keys_dir.mkdir(parents=True)

    _root_priv_path, _root_pub_path = generate_keypair(keys_dir / "ca", passphrase=b"test-passphrase")
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")

    priv_paths = {}
    for org in ("org-a", "org-b"):
        priv_path, pub_path = generate_keypair(keys_dir / org)
        priv_paths[org] = priv_path
        shutil.copy(pub_path, known_keys_dir / f"{org}.pub.pem")
        ca.issue_cert(keys_dir, org, root_private_key)

    def token_for(org_id: str) -> dict:
        return {"Authorization": f"Bearer {issue_token_from_file(priv_paths[org_id], org_id)}"}

    sequence_counters = {"org-a": 0, "org-b": 0}

    def sign_for(org_id: str, overrides: dict | None = None, sequence_number: int | None = None) -> dict:
        payload = dict(BASE_PAYLOAD, origin_org_id=org_id)
        if overrides:
            payload.update(overrides)
        if sequence_number is None:
            sequence_counters[org_id] += 1
            sequence_number = sequence_counters[org_id]
        sighting = GeneralizedSighting(**payload, sequence_number=sequence_number)
        signed = sign_payload(sighting, priv_paths[org_id])
        return signed.model_dump(mode="json")

    return keys_dir, token_for, sign_for


@pytest.fixture
def hub_client(tmp_path, monkeypatch, hub_keys):
    keys_dir, _token_for, _sign_for = hub_keys
    db_file = tmp_path / "hub-test.db"
    monkeypatch.setenv("ORG_ID", "hub")
    monkeypatch.setenv("SERVICE_ROLE", "hub")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("KEYS_DIR", str(keys_dir))

    sys.modules.pop("app.hub.main", None)
    sys.modules.pop("app.hub.auth", None)
    module = importlib.import_module("app.hub.main")
    with TestClient(module.app) as client:
        yield client


@pytest.fixture
def auth_headers(hub_client, hub_keys):
    _keys_dir, token_for, _sign_for = hub_keys
    return token_for


@pytest.fixture
def signed_payload(hub_client, hub_keys):
    _keys_dir, _token_for, sign_for = hub_keys
    return sign_for


def test_health_reports_zero_records(hub_client):
    resp = hub_client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["generalized_record_count"] == 0


def test_ingest_generalized_sighting(hub_client, auth_headers, signed_payload):
    resp = hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-a")
    )
    assert resp.status_code == 201
    assert "id" in resp.json()

    listing = hub_client.get("/generalized-sightings")
    assert len(listing.json()) == 1
    assert listing.json()[0]["origin_org_id"] == "org-a"
    assert listing.json()[0]["sequence_number"] == 1


def test_ingest_requires_auth(hub_client, signed_payload):
    resp = hub_client.post("/generalized-sightings", json=signed_payload("org-a"))
    assert resp.status_code == 422  # missing Authorization header


def test_ingest_rejects_invalid_token(hub_client, signed_payload):
    resp = hub_client.post(
        "/generalized-sightings",
        json=signed_payload("org-a"),
        headers={"Authorization": "Bearer not-a-real-jwt"},
    )
    assert resp.status_code == 401


def test_ingest_rejects_org_impersonation(hub_client, auth_headers, signed_payload):
    """org-b's own, validly-signed token must not be usable to submit data
    claiming to be org-a's (T3/trust-boundary-2 in docs/threat-model.md)."""
    resp = hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-b")
    )
    assert resp.status_code == 403


def test_ingest_rejects_unsigned_payload(hub_client, auth_headers):
    resp = hub_client.post(
        "/generalized-sightings", json=BASE_PAYLOAD, headers=auth_headers("org-a")
    )
    assert resp.status_code == 401


def test_ingest_rejects_tampered_payload(hub_client, auth_headers, signed_payload):
    payload = signed_payload("org-a")
    payload["count"] = payload["count"] + 100  # tamper after signing
    resp = hub_client.post("/generalized-sightings", json=payload, headers=auth_headers("org-a"))
    assert resp.status_code == 401


def test_ingest_rejects_payload_signed_by_a_different_org(hub_client, auth_headers, signed_payload):
    """A payload org-b legitimately signed for itself, replayed under
    org-a's own JWT and origin_org_id, must still fail: org-a's token
    can't make org-b's signature verify against org-a's public key."""
    payload = signed_payload("org-b")
    payload["origin_org_id"] = "org-a"
    resp = hub_client.post("/generalized-sightings", json=payload, headers=auth_headers("org-a"))
    assert resp.status_code == 401


def test_ingest_rejects_replayed_sequence_number(hub_client, auth_headers, signed_payload):
    first = signed_payload("org-a", sequence_number=1)
    resp1 = hub_client.post("/generalized-sightings", json=first, headers=auth_headers("org-a"))
    assert resp1.status_code == 201

    replay = signed_payload("org-a", sequence_number=1)
    resp2 = hub_client.post("/generalized-sightings", json=replay, headers=auth_headers("org-a"))
    assert resp2.status_code == 409


def test_ingest_rejects_non_increasing_sequence_number(hub_client, auth_headers, signed_payload):
    hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a", sequence_number=5), headers=auth_headers("org-a")
    )
    resp = hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a", sequence_number=3), headers=auth_headers("org-a")
    )
    assert resp.status_code == 409


def test_ingest_accepts_increasing_sequence_numbers(hub_client, auth_headers, signed_payload):
    resp1 = hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a", sequence_number=1), headers=auth_headers("org-a")
    )
    resp2 = hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a", sequence_number=2), headers=auth_headers("org-a")
    )
    assert resp1.status_code == 201
    assert resp2.status_code == 201


def test_sequence_numbers_are_tracked_independently_per_org(hub_client, auth_headers, signed_payload):
    resp_a = hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a", sequence_number=1), headers=auth_headers("org-a")
    )
    resp_b = hub_client.post(
        "/generalized-sightings",
        json=signed_payload("org-b", sequence_number=1),
        headers=auth_headers("org-b"),
    )
    assert resp_a.status_code == 201
    assert resp_b.status_code == 201


def test_ingest_rejects_raw_capable_payload(hub_client, auth_headers, signed_payload):
    """The GeneralizedSighting schema has no field for raw GPS/timestamp/
    reporter identity, so an attempt to smuggle one in a known field name
    is just ignored by Pydantic, never stored - this is the request-level
    half of the "no raw-capable columns" guarantee (see app/hub/db.py)."""
    payload = signed_payload("org-a")
    payload["reporter_id"] = "should-be-ignored"
    payload["raw_lat"] = 1.23
    resp = hub_client.post("/generalized-sightings", json=payload, headers=auth_headers("org-a"))
    assert resp.status_code == 201

    stored = hub_client.get("/generalized-sightings").json()[0]
    assert "reporter_id" not in stored
    assert "raw_lat" not in stored


def test_ingest_rejects_invalid_count(hub_client, auth_headers):
    payload = dict(BASE_PAYLOAD, count=0)
    resp = hub_client.post("/generalized-sightings", json=payload, headers=auth_headers("org-a"))
    assert resp.status_code == 422


def test_patterns_flags_multi_org_same_bucket(hub_client, auth_headers, signed_payload):
    hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-a")
    )
    hub_client.post(
        "/generalized-sightings",
        json=signed_payload("org-b", overrides={"origin_org_id": "org-b"}),
        headers=auth_headers("org-b"),
    )

    resp = hub_client.get("/patterns")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_generalized_records"] == 2
    assert len(body["patterns"]) == 1
    pattern = body["patterns"][0]
    assert pattern["flagged"] is True
    assert "multi_org" in pattern["flag_reasons"]
    assert pattern["distinct_orgs"] == ["org-a", "org-b"]
    assert pattern["total_count"] == 2


def test_patterns_flags_recurring_grid_cell(hub_client, auth_headers, signed_payload):
    hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-a")
    )
    hub_client.post(
        "/generalized-sightings",
        json=signed_payload("org-a", overrides={"time_bucket": "2026-12-09T14:30:00Z"}),
        headers=auth_headers("org-a"),
    )

    resp = hub_client.get("/patterns")
    patterns = resp.json()["patterns"]
    assert len(patterns) == 2
    assert all("recurring_time_bucket" in p["flag_reasons"] for p in patterns)


def test_patterns_flags_cross_org_temporal_correlation(hub_client, auth_headers, signed_payload):
    """The seeded demo scenario (docs/dataset-schema.md section 4): same
    drone type, different orgs, different grid cells (fixed sites are
    never in the same ~1km cell), close enough in time to be the same
    object moving between sites."""
    hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-a")
    )
    hub_client.post(
        "/generalized-sightings",
        json=signed_payload(
            "org-b",
            overrides={"grid_cell": "59.86,17.64", "time_bucket": "2026-12-08T15:00:00Z"},
        ),
        headers=auth_headers("org-b"),
    )

    resp = hub_client.get("/patterns")
    patterns = resp.json()["patterns"]
    assert len(patterns) == 2
    assert all("cross_org_temporal" in p["flag_reasons"] for p in patterns)
    assert all(p["correlated_with"] for p in patterns)


def test_patterns_unflagged_single_sighting(hub_client, auth_headers, signed_payload):
    hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-a")
    )

    resp = hub_client.get("/patterns")
    patterns = resp.json()["patterns"]
    assert len(patterns) == 1
    assert patterns[0]["flagged"] is False


def test_patterns_flagged_only_filter(hub_client, auth_headers, signed_payload):
    hub_client.post(
        "/generalized-sightings", json=signed_payload("org-a"), headers=auth_headers("org-a")
    )
    hub_client.post(
        "/generalized-sightings",
        json=signed_payload("org-a", overrides={"grid_cell": "60.00,18.00"}),
        headers=auth_headers("org-a"),
    )

    resp = hub_client.get("/patterns", params={"flagged_only": True})
    assert resp.json()["patterns"] == []


def test_create_and_read_audit_anchor(hub_client, auth_headers):
    resp = hub_client.post(
        "/audit/anchors",
        json={"org_id": "org-a", "chain_head": "a" * 64},
        headers=auth_headers("org-a"),
    )
    assert resp.status_code == 201

    listing = hub_client.get("/audit/anchors/org-a")
    assert listing.status_code == 200
    anchors = listing.json()["anchors"]
    assert len(anchors) == 1
    assert anchors[0]["chain_head"] == "a" * 64


def test_anchor_rejects_org_impersonation(hub_client, auth_headers):
    resp = hub_client.post(
        "/audit/anchors",
        json={"org_id": "org-a", "chain_head": "a" * 64},
        headers=auth_headers("org-b"),
    )
    assert resp.status_code == 403


def test_anchor_requires_auth(hub_client):
    resp = hub_client.post("/audit/anchors", json={"org_id": "org-a", "chain_head": "a" * 64})
    assert resp.status_code == 422


def test_read_anchors_for_unknown_org_is_empty(hub_client):
    listing = hub_client.get("/audit/anchors/org-does-not-exist")
    assert listing.status_code == 200
    assert listing.json()["anchors"] == []

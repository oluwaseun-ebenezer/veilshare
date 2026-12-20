import importlib
import shutil
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.common.crypto import generate_keypair, load_private_key
from app.common.jwt_auth import issue_token, issue_token_from_file
from app.policy import cert_registry as ca
from app.policy.engine import PolicyDecision, PolicyRequestContext

VALID_PAYLOAD = {
    "org_id": "org-a",
    "raw_lat": 59.6519,
    "raw_lon": 17.9186,
    "raw_timestamp": "2026-12-08T14:32:10Z",
    "drone_type": "quadcopter",
    "reporter_id": "reporter-1",
    "description": "Hovering near perimeter fence.",
}


class FakeEngine:
    """Stand-in for OPAPolicyEngine: policy *correctness* is proven by
    `opa test` against policies/sharing_test.rego; these tests only prove
    the /share endpoint wires trust lookup, data age, and the allow/deny
    outcome correctly."""

    def __init__(self, decision: PolicyDecision):
        self.decision = decision
        self.last_context: PolicyRequestContext | None = None

    def evaluate(self, context: PolicyRequestContext) -> PolicyDecision:
        self.last_context = context
        return self.decision


@pytest.fixture
def node_module(tmp_path, monkeypatch):
    db_file = tmp_path / "org-a-test.db"
    config_dir = tmp_path / "config"
    trust_tiers_dir = config_dir / "trust_tiers"
    trust_tiers_dir.mkdir(parents=True)
    # org-c is deliberately omitted: a registered, CA-trusted org that
    # this node's own trust-tier registry simply has no entry for,
    # exercising lookup_trust_tier's "defaults to untrusted" path
    # (test_share_unregistered_requester_defaults_to_untrusted) without
    # needing a forged/unregistered identity, which the auth layer below
    # would now reject before policy ever runs.
    (trust_tiers_dir / "org-a.json").write_text('{"org-b": "verified-partner"}')

    monkeypatch.setenv("ORG_ID", "org-a")
    monkeypatch.setenv("SERVICE_ROLE", "node")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CONFIG_DIR", str(config_dir))
    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "org-a-audit-test.db"))
    # A real keypair, isolated from any repo-level keys/ (so behavior is
    # deterministic regardless of whether a dev has run
    # scripts/generate_keys.py) - /share always signs the outgoing
    # payload, so a private key must exist for it to succeed at all.
    keys_dir = tmp_path / "keys"
    generate_keypair(keys_dir / "org-a")

    # Requester auth (T10, docs/threat-model.md): this node verifies a
    # caller's JWT against the same known-keys/CA state the Hub uses, so
    # every org that will ever call /share in these tests needs a
    # registered key and a valid CA cert, exactly like a real requester.
    known_keys_dir = keys_dir / "hub" / "known_keys"
    known_keys_dir.mkdir(parents=True)
    generate_keypair(keys_dir / "ca", passphrase=b"test-passphrase")
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")

    tokens = {}
    for org in ("org-b", "org-c"):
        priv_path, pub_path = generate_keypair(keys_dir / org)
        shutil.copy(pub_path, known_keys_dir / f"{org}.pub.pem")
        ca.issue_cert(keys_dir, org, root_private_key)
        tokens[org] = issue_token_from_file(priv_path, org)

    monkeypatch.setenv("KEYS_DIR", str(keys_dir))
    # Unreachable on purpose: these tests exercise /share's own wiring,
    # not Hub delivery (see test_share_pushes_generalized_sighting_to_hub
    # for that, with push_generalized_sighting patched out).
    monkeypatch.setenv("HUB_URL", "http://127.0.0.1:1")

    sys.modules.pop("app.node.main", None)
    sys.modules.pop("app.node.sharing", None)
    sys.modules.pop("app.node.auth", None)
    module = importlib.import_module("app.node.main")
    module.test_tokens = tokens  # test-only: see headers_for() below
    return module


@pytest.fixture
def node_client(node_module):
    with TestClient(node_module.app) as client:
        yield client


def headers_for(module, org_id: str) -> dict[str, str]:
    """Authorization header for a registered requester org, minted in the
    node_module fixture above (T10 requester auth)."""
    return {"Authorization": f"Bearer {module.test_tokens[org_id]}"}


def _ingest_one(client) -> str:
    resp = client.post("/sightings", json=VALID_PAYLOAD)
    assert resp.status_code == 201
    return resp.json()["id"]


def test_share_returns_granted_level_on_allow(node_module, node_client):
    sighting_id = _ingest_one(node_client)
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"]["allow"] is True
    assert body["decision"]["generalization_level"] == "grid_15min"
    assert body["sighting_ids"] == [sighting_id]

    node_module.app.dependency_overrides.clear()


def test_share_passes_resolved_trust_tier_to_engine(node_module, node_client):
    two_hours_ago = datetime.now(timezone.utc) - timedelta(hours=2)
    payload = dict(VALID_PAYLOAD, raw_timestamp=two_hours_ago.isoformat())
    sighting_id = node_client.post("/sightings", json=payload).json()["id"]

    fake = FakeEngine(PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection"))
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: fake

    node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-b"),
    )

    assert fake.last_context is not None
    assert fake.last_context.requester_trust_tier == "verified-partner"
    assert fake.last_context.requested_org_id == "org-a"
    assert 1.5 < fake.last_context.data_age_hours < 2.5

    node_module.app.dependency_overrides.clear()


def test_share_unregistered_requester_defaults_to_untrusted(node_module, node_client):
    """org-c is a real, CA-trusted org (so it authenticates fine) that
    this node's own trust-tier registry simply has no entry for - the
    "untrusted" default is about the trust-tier lookup, not about
    whether the caller is who it claims to be."""
    sighting_id = _ingest_one(node_client)
    fake = FakeEngine(PolicyDecision(allow=False, generalization_level=None, rule="default-deny"))
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: fake

    node_client.post(
        "/share",
        json={"requester_org_id": "org-c", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-c"),
    )

    assert fake.last_context.requester_trust_tier == "untrusted"
    node_module.app.dependency_overrides.clear()


def test_share_returns_403_on_deny(node_module, node_client):
    sighting_id = _ingest_one(node_client)
    deny_decision = PolicyDecision(allow=False, generalization_level=None, rule="default-deny")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(deny_decision)

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-c", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-c"),
    )
    assert resp.status_code == 403
    node_module.app.dependency_overrides.clear()


def test_share_generalizes_record_and_strips_identity(node_module, node_client):
    sighting_id = _ingest_one(node_client)
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-b"),
    )
    body = resp.json()
    assert len(body["generalized_sightings"]) == 1
    generalized = body["generalized_sightings"][0]
    assert generalized["origin_org_id"] == "org-a"
    assert generalized["generalization_level"] == "grid_15min"
    assert generalized["count"] == 1
    assert "reporter_id" not in generalized
    assert "raw_lat" not in generalized
    assert "raw_timestamp" not in generalized
    assert generalized["sequence_number"] == 1
    assert generalized["signature"] is not None

    node_module.app.dependency_overrides.clear()


def test_share_batch_aggregates_matching_bucket_into_one_count(node_module, node_client):
    """Two raw sightings close enough in time to share a grid-cell/time-
    bucket collapse into one generalized record with count=2, proving the
    aggregation fix end-to-end (not just at the generalize_record/
    aggregate_records unit level, see tests/test_generalization.py)."""
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    sighting_id_1 = _ingest_one(node_client)
    payload_2 = dict(VALID_PAYLOAD, raw_timestamp="2026-12-08T14:35:00Z")
    sighting_id_2 = node_client.post("/sightings", json=payload_2).json()["id"]

    resp = node_client.post(
        "/share",
        json={
            "requester_org_id": "org-b",
            "purpose": "pattern-detection",
            "sighting_ids": [sighting_id_1, sighting_id_2],
        },
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["sighting_ids"] == [sighting_id_1, sighting_id_2]
    assert len(body["generalized_sightings"]) == 1
    assert body["generalized_sightings"][0]["count"] == 2

    node_module.app.dependency_overrides.clear()


def test_share_batch_keeps_distinct_buckets_separate(node_module, node_client):
    """Two raw sightings far enough apart in time stay as two separate
    generalized records, each with count=1 - aggregation only collapses
    records that actually land in the same bucket."""
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    sighting_id_1 = _ingest_one(node_client)
    payload_2 = dict(VALID_PAYLOAD, raw_timestamp="2026-12-08T20:00:00Z")
    sighting_id_2 = node_client.post("/sightings", json=payload_2).json()["id"]

    resp = node_client.post(
        "/share",
        json={
            "requester_org_id": "org-b",
            "purpose": "pattern-detection",
            "sighting_ids": [sighting_id_1, sighting_id_2],
        },
        headers=headers_for(node_module, "org-b"),
    )
    body = resp.json()
    assert len(body["generalized_sightings"]) == 2
    assert all(g["count"] == 1 for g in body["generalized_sightings"])

    node_module.app.dependency_overrides.clear()


def test_share_batch_policy_uses_oldest_record_age(node_module, node_client):
    """The policy decision for a batch is driven by the oldest requested
    record's age, not the newest: batching a fresh record alongside an
    old one must never grant a finer generalization level than the old
    record's own age would permit on its own."""
    old_payload = dict(
        VALID_PAYLOAD,
        raw_timestamp=(datetime.now(timezone.utc) - timedelta(days=10)).isoformat(),
    )
    old_id = node_client.post("/sightings", json=old_payload).json()["id"]
    new_id = _ingest_one(node_client)

    fake = FakeEngine(
        PolicyDecision(allow=True, generalization_level="aggregate_count_only", rule="pattern-detection")
    )
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: fake

    node_client.post(
        "/share",
        json={
            "requester_org_id": "org-b",
            "purpose": "pattern-detection",
            "sighting_ids": [old_id, new_id],
        },
        headers=headers_for(node_module, "org-b"),
    )

    assert fake.last_context.data_age_hours > 24 * 7

    node_module.app.dependency_overrides.clear()


def test_share_rejects_both_sighting_id_and_sighting_ids(node_module, node_client):
    sighting_id = _ingest_one(node_client)
    resp = node_client.post(
        "/share",
        json={
            "requester_org_id": "org-b",
            "purpose": "pattern-detection",
            "sighting_id": sighting_id,
            "sighting_ids": [sighting_id],
        },
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 422


def test_share_without_explicit_ids_shares_everything_on_node(node_module, node_client):
    """A requester cannot legitimately know this node's own raw record
    ids (they're never shared with anyone - see the module docstring in
    app/node/sharing.py), so omitting both id fields is the normal case:
    this node decides to share every raw record it currently holds, not
    the requester naming one by id."""
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    sighting_id_1 = _ingest_one(node_client)
    payload_2 = dict(VALID_PAYLOAD, raw_timestamp="2026-12-08T20:00:00Z")
    sighting_id_2 = node_client.post("/sightings", json=payload_2).json()["id"]

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection"},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert set(body["sighting_ids"]) == {sighting_id_1, sighting_id_2}
    assert len(body["generalized_sightings"]) == 2

    node_module.app.dependency_overrides.clear()


def test_share_without_explicit_ids_and_no_sightings_returns_404(node_module, node_client):
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(
        PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    )

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection"},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 404
    node_module.app.dependency_overrides.clear()


def test_share_sequence_number_is_monotonic_per_node(node_module, node_client):
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    sighting_id_1 = _ingest_one(node_client)
    sighting_id_2 = _ingest_one(node_client)

    resp1 = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id_1},
        headers=headers_for(node_module, "org-b"),
    )
    resp2 = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id_2},
        headers=headers_for(node_module, "org-b"),
    )

    assert resp1.json()["generalized_sightings"][0]["sequence_number"] == 1
    assert resp2.json()["generalized_sightings"][0]["sequence_number"] == 2

    node_module.app.dependency_overrides.clear()


def test_share_pushes_generalized_sighting_to_hub(node_module, node_client, monkeypatch):
    sighting_id = _ingest_one(node_client)
    allow_decision = PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(allow_decision)

    calls = []

    def fake_push(hub_url, payload, org_id, private_key_path, timeout=5.0):
        calls.append((hub_url, payload, org_id))
        return True

    monkeypatch.setattr("app.node.sharing.push_generalized_sighting", fake_push)

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 200
    assert resp.json()["hub_push_ok"] is True
    assert len(calls) == 1
    assert calls[0][1].origin_org_id == "org-a"

    node_module.app.dependency_overrides.clear()


def test_share_denied_does_not_push_to_hub(node_module, node_client, monkeypatch):
    sighting_id = _ingest_one(node_client)
    deny_decision = PolicyDecision(allow=False, generalization_level=None, rule="default-deny")
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(deny_decision)

    calls = []
    monkeypatch.setattr(
        "app.node.sharing.push_generalized_sighting",
        lambda *a, **k: calls.append(1) or True,
    )

    node_client.post(
        "/share",
        json={"requester_org_id": "org-c", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-c"),
    )
    assert calls == []

    node_module.app.dependency_overrides.clear()


def test_share_missing_sighting_returns_404(node_module, node_client):
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: FakeEngine(
        PolicyDecision(allow=True, generalization_level="grid_15min", rule="pattern-detection")
    )

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": "does-not-exist"},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 404
    node_module.app.dependency_overrides.clear()


def test_share_requires_auth(node_module, node_client):
    """No Authorization header at all: rejected before policy, record
    lookup, or anything else in the handler runs (T10)."""
    sighting_id = _ingest_one(node_client)
    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
    )
    assert resp.status_code == 422  # missing Authorization header


def test_share_rejects_unregistered_token(node_module, node_client):
    """A syntactically valid JWT signed by a key the node has never
    registered must not authenticate as anyone (T10)."""
    rogue_priv, _rogue_pub = generate_keypair(node_module.settings.resolved_keys_dir() / "rogue")
    token = issue_token(load_private_key(rogue_priv), "org-b")
    sighting_id = _ingest_one(node_client)

    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 401


def test_share_rejects_requester_impersonation(node_module, node_client):
    """org-b's own, validly-signed token must not be usable to request a
    share claiming to be org-a (or any other org) - mirrors the Hub's own
    origin_org_id impersonation check (T10)."""
    sighting_id = _ingest_one(node_client)
    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-a", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 403


def test_share_rejects_revoked_requester(node_module, node_client):
    """org-b authenticates (valid key, valid JWT) but its CA cert has
    since been revoked: the same revocation the Hub already honors for
    node -> Hub calls now also blocks node -> node requester auth (T10)."""
    keys_dir = node_module.settings.resolved_keys_dir()
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")
    ca.revoke_cert(keys_dir, "org-b", root_private_key)

    sighting_id = _ingest_one(node_client)
    resp = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id},
        headers=headers_for(node_module, "org-b"),
    )
    assert resp.status_code == 401

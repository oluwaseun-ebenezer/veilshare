import importlib
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.common.crypto import generate_keypair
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
    monkeypatch.setenv("KEYS_DIR", str(keys_dir))
    # Unreachable on purpose: these tests exercise /share's own wiring,
    # not Hub delivery (see test_share_pushes_generalized_sighting_to_hub
    # for that, with push_generalized_sighting patched out).
    monkeypatch.setenv("HUB_URL", "http://127.0.0.1:1")

    sys.modules.pop("app.node.main", None)
    sys.modules.pop("app.node.sharing", None)
    return importlib.import_module("app.node.main")


@pytest.fixture
def node_client(node_module):
    with TestClient(node_module.app) as client:
        yield client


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
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"]["allow"] is True
    assert body["decision"]["generalization_level"] == "grid_15min"
    assert body["sighting_id"] == sighting_id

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
    )

    assert fake.last_context is not None
    assert fake.last_context.requester_trust_tier == "verified-partner"
    assert fake.last_context.requested_org_id == "org-a"
    assert 1.5 < fake.last_context.data_age_hours < 2.5

    node_module.app.dependency_overrides.clear()


def test_share_unregistered_requester_defaults_to_untrusted(node_module, node_client):
    sighting_id = _ingest_one(node_client)
    fake = FakeEngine(PolicyDecision(allow=False, generalization_level=None, rule="default-deny"))
    from app.node.sharing import get_policy_engine

    node_module.app.dependency_overrides[get_policy_engine] = lambda: fake

    node_client.post(
        "/share",
        json={"requester_org_id": "org-unknown", "purpose": "pattern-detection", "sighting_id": sighting_id},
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
        json={"requester_org_id": "org-unknown", "purpose": "pattern-detection", "sighting_id": sighting_id},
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
    )
    body = resp.json()
    generalized = body["generalized_sighting"]
    assert generalized["origin_org_id"] == "org-a"
    assert generalized["generalization_level"] == "grid_15min"
    assert generalized["count"] == 1
    assert "reporter_id" not in generalized
    assert "raw_lat" not in generalized
    assert "raw_timestamp" not in generalized
    assert generalized["sequence_number"] == 1
    assert generalized["signature"] is not None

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
    )
    resp2 = node_client.post(
        "/share",
        json={"requester_org_id": "org-b", "purpose": "pattern-detection", "sighting_id": sighting_id_2},
    )

    assert resp1.json()["generalized_sighting"]["sequence_number"] == 1
    assert resp2.json()["generalized_sighting"]["sequence_number"] == 2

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
        json={"requester_org_id": "org-unknown", "purpose": "pattern-detection", "sighting_id": sighting_id},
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
    )
    assert resp.status_code == 404
    node_module.app.dependency_overrides.clear()

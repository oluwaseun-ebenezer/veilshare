"""Tests for the CA wiring at the Hub's trust-enforcement point
(app/hub/auth.py -> app/common/jwt_auth.py -> app/policy/cert_registry.py):
a validly-signed JWT is no longer enough on its own, the signing org
also needs a currently valid CA cert record for its exact key.
"""
import importlib
import shutil
import sys

import pytest
from fastapi.testclient import TestClient

from app.common.crypto import generate_keypair
from app.common.jwt_auth import issue_token_from_file
from app.policy import cert_registry as ca


@pytest.fixture
def hub_with_ca(tmp_path, monkeypatch):
    """A Hub plus a CA whose root keypair and org-a's own keypair both
    exist, but no cert has been issued yet - callers decide what state
    (issued/revoked/expired/never-issued) org-a's cert is in."""
    keys_dir = tmp_path / "keys"
    known_keys_dir = keys_dir / "hub" / "known_keys"
    known_keys_dir.mkdir(parents=True)

    generate_keypair(keys_dir / "ca", passphrase=b"test-passphrase")
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")

    priv_path, pub_path = generate_keypair(keys_dir / "org-a")
    shutil.copy(pub_path, known_keys_dir / "org-a.pub.pem")

    db_file = tmp_path / "hub-test.db"
    monkeypatch.setenv("ORG_ID", "hub")
    monkeypatch.setenv("SERVICE_ROLE", "hub")
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("KEYS_DIR", str(keys_dir))

    sys.modules.pop("app.hub.main", None)
    sys.modules.pop("app.hub.auth", None)
    module = importlib.import_module("app.hub.main")

    token = issue_token_from_file(priv_path, "org-a")
    with TestClient(module.app) as client:
        yield client, keys_dir, root_private_key, token


def _create_anchor(client, token):
    return client.post(
        "/audit/anchors",
        json={"org_id": "org-a", "chain_head": "a" * 64},
        headers={"Authorization": f"Bearer {token}"},
    )


def test_rejects_an_org_with_no_cert_ever_issued(hub_with_ca):
    client, _keys_dir, _root_private_key, token = hub_with_ca
    resp = _create_anchor(client, token)
    assert resp.status_code == 401
    assert "CA trust check failed" in resp.json()["detail"]


def test_accepts_an_org_with_a_valid_cert(hub_with_ca):
    client, keys_dir, root_private_key, token = hub_with_ca
    ca.issue_cert(keys_dir, "org-a", root_private_key)

    resp = _create_anchor(client, token)
    assert resp.status_code == 201


def test_rejects_an_org_after_its_cert_is_revoked(hub_with_ca):
    """The core point of the CA: a key that still verifies its own
    signature perfectly fine stops being trusted once revoked."""
    client, keys_dir, root_private_key, token = hub_with_ca
    ca.issue_cert(keys_dir, "org-a", root_private_key)
    assert _create_anchor(client, token).status_code == 201

    ca.revoke_cert(keys_dir, "org-a", root_private_key)

    resp = _create_anchor(client, token)
    assert resp.status_code == 401
    assert "CA trust check failed" in resp.json()["detail"]


def test_rejects_an_org_with_an_expired_cert(hub_with_ca):
    from datetime import datetime, timedelta, timezone

    client, keys_dir, root_private_key, token = hub_with_ca
    issued_at = datetime.now(timezone.utc) - timedelta(days=30)
    ca.issue_cert(keys_dir, "org-a", root_private_key, validity_days=14, now=issued_at)

    resp = _create_anchor(client, token)
    assert resp.status_code == 401
    assert "CA trust check failed" in resp.json()["detail"]


def test_renewing_restores_trust_after_expiry(hub_with_ca):
    from datetime import datetime, timedelta, timezone

    client, keys_dir, root_private_key, token = hub_with_ca
    issued_at = datetime.now(timezone.utc) - timedelta(days=30)
    ca.issue_cert(keys_dir, "org-a", root_private_key, validity_days=14, now=issued_at)
    assert _create_anchor(client, token).status_code == 401

    ca.renew_cert(keys_dir, "org-a", root_private_key, validity_days=14)

    resp = _create_anchor(client, token)
    assert resp.status_code == 201

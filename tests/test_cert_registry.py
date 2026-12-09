import json
from datetime import datetime, timedelta, timezone

import pytest

from app.common.crypto import generate_keypair
from app.policy import cert_registry as ca


@pytest.fixture
def ca_and_org(tmp_path):
    """A keys_dir with a CA root keypair plus org-a's own keypair, ready
    for issue/renew/revoke/verify."""
    keys_dir = tmp_path / "keys"
    root_priv_path, _ = generate_keypair(keys_dir / "ca", passphrase=b"test-passphrase")
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")
    generate_keypair(keys_dir / "org-a")
    fingerprint = ca.fingerprint_public_key(keys_dir / "org-a" / "public.pem")
    return keys_dir, root_private_key, fingerprint


def test_issue_then_verify_succeeds(ca_and_org):
    keys_dir, root_private_key, fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)

    record = ca.verify_cert(keys_dir, "org-a", fingerprint)
    assert record["org_id"] == "org-a"
    assert record["revoked_at"] is None


def test_verify_fails_with_no_cert_on_file(ca_and_org):
    keys_dir, _root_private_key, fingerprint = ca_and_org
    with pytest.raises(ca.CertInvalidError):
        ca.verify_cert(keys_dir, "org-a", fingerprint)


def test_issue_refuses_to_overwrite_an_active_cert(ca_and_org):
    keys_dir, root_private_key, _fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)

    with pytest.raises(FileExistsError):
        ca.issue_cert(keys_dir, "org-a", root_private_key)


def test_issue_without_an_org_public_key_fails_clearly(tmp_path):
    keys_dir = tmp_path / "keys"
    generate_keypair(keys_dir / "ca", passphrase=b"test-passphrase")
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")

    with pytest.raises(FileNotFoundError):
        ca.issue_cert(keys_dir, "org-ghost", root_private_key)


def test_expired_cert_is_rejected(ca_and_org):
    keys_dir, root_private_key, fingerprint = ca_and_org
    issued_at = datetime.now(timezone.utc) - timedelta(days=30)
    ca.issue_cert(keys_dir, "org-a", root_private_key, validity_days=14, now=issued_at)

    with pytest.raises(ca.CertInvalidError, match="expired"):
        ca.verify_cert(keys_dir, "org-a", fingerprint)


def test_revoked_cert_is_rejected(ca_and_org):
    keys_dir, root_private_key, fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)
    ca.revoke_cert(keys_dir, "org-a", root_private_key)

    with pytest.raises(ca.CertInvalidError, match="revoked"):
        ca.verify_cert(keys_dir, "org-a", fingerprint)


def test_revoke_without_an_existing_cert_fails_clearly(ca_and_org):
    keys_dir, root_private_key, _fingerprint = ca_and_org
    with pytest.raises(FileNotFoundError):
        ca.revoke_cert(keys_dir, "org-a", root_private_key)


def test_renew_without_an_existing_cert_fails_clearly(ca_and_org):
    keys_dir, root_private_key, _fingerprint = ca_and_org
    with pytest.raises(FileNotFoundError):
        ca.renew_cert(keys_dir, "org-a", root_private_key)


def test_renew_supersedes_the_old_record_and_extends_expiry(ca_and_org):
    keys_dir, root_private_key, fingerprint = ca_and_org
    original_issued_at = datetime.now(timezone.utc) - timedelta(days=13)
    ca.issue_cert(keys_dir, "org-a", root_private_key, validity_days=14, now=original_issued_at)

    renewed = ca.renew_cert(keys_dir, "org-a", root_private_key, validity_days=14)
    assert renewed["issued_at"] != original_issued_at.isoformat()

    # Still valid "now" (renewal reset the clock), where the original
    # record would have been within a day of expiring.
    record = ca.verify_cert(keys_dir, "org-a", fingerprint)
    assert record["issued_at"] == renewed["issued_at"]


def test_renew_after_revoke_restores_validity(ca_and_org):
    keys_dir, root_private_key, fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)
    ca.revoke_cert(keys_dir, "org-a", root_private_key)
    ca.renew_cert(keys_dir, "org-a", root_private_key)

    record = ca.verify_cert(keys_dir, "org-a", fingerprint)
    assert record["revoked_at"] is None


def test_verify_rejects_fingerprint_mismatch(ca_and_org):
    """A valid cert record for org-a's old key must not validate a
    different key claiming to be org-a's (e.g. after a key rotation that
    never went through the CA)."""
    keys_dir, root_private_key, _fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)

    with pytest.raises(ca.CertInvalidError, match="does not match"):
        ca.verify_cert(keys_dir, "org-a", "0" * 64)


def test_verify_rejects_tampered_record(ca_and_org):
    """Editing a cert record on disk without re-signing it (e.g. to
    forge a later expires_at) must invalidate the CA signature."""
    keys_dir, root_private_key, fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)

    path = ca.cert_record_path(keys_dir, "org-a")
    record = json.loads(path.read_text())
    record["expires_at"] = (datetime.now(timezone.utc) + timedelta(days=3650)).isoformat()
    path.write_text(json.dumps(record))

    with pytest.raises(ca.CertInvalidError, match="invalid CA signature"):
        ca.verify_cert(keys_dir, "org-a", fingerprint)


def test_verify_fails_without_a_ca_root_public_key(tmp_path):
    keys_dir = tmp_path / "keys"
    (keys_dir / "ca" / "certs").mkdir(parents=True)
    (keys_dir / "ca" / "certs" / "org-a.json").write_text(
        '{"org_id": "org-a", "public_key_fingerprint": "x", "issued_at": "x", '
        '"expires_at": "x", "revoked_at": null, "issuer_signature": "x"}'
    )

    with pytest.raises(ca.CertInvalidError, match="CA root public key"):
        ca.verify_cert(keys_dir, "org-a", "x")


def test_root_key_cannot_be_loaded_without_the_correct_passphrase(ca_and_org):
    keys_dir, _root_private_key, _fingerprint = ca_and_org
    with pytest.raises(ValueError):
        ca.load_ca_root_private_key(keys_dir, b"wrong-passphrase")


def test_list_certs_reports_status_for_each_org(ca_and_org):
    keys_dir, root_private_key, _fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)

    listing = ca.list_certs(keys_dir)
    assert listing["org-a"]["status"] == "valid"


def test_list_certs_reports_revoked_status(ca_and_org):
    keys_dir, root_private_key, _fingerprint = ca_and_org
    ca.issue_cert(keys_dir, "org-a", root_private_key)
    ca.revoke_cert(keys_dir, "org-a", root_private_key)

    listing = ca.list_certs(keys_dir)
    assert "revoked" in listing["org-a"]["status"]


def test_list_certs_empty_when_nothing_issued(tmp_path):
    assert ca.list_certs(tmp_path / "keys") == {}

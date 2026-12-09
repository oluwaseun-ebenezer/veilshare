import shutil
import time

import pytest

from app.common.crypto import generate_keypair
from app.common.jwt_auth import (
    TokenInvalidError,
    issue_token_from_file,
    verify_token_against_known_keys,
)
from app.policy import cert_registry as ca


@pytest.fixture
def two_org_keys(tmp_path):
    priv_a, pub_a = generate_keypair(tmp_path / "org-a")
    priv_b, pub_b = generate_keypair(tmp_path / "org-b")
    known = tmp_path / "known_keys"
    known.mkdir()
    shutil.copy(pub_a, known / "org-a.pub.pem")
    shutil.copy(pub_b, known / "org-b.pub.pem")
    return {"org-a": priv_a, "org-b": priv_b, "known_keys": known}


def test_valid_token_verifies_and_returns_org(two_org_keys):
    token = issue_token_from_file(two_org_keys["org-a"], "org-a")
    claims = verify_token_against_known_keys(token, two_org_keys["known_keys"])
    assert claims["sub"] == "org-a"


def test_token_signed_by_org_b_cannot_claim_org_a_identity(two_org_keys):
    """The core Zero Trust property: no shared secret, so org-b's key can
    never produce a token the Hub accepts as org-a."""
    forged = issue_token_from_file(two_org_keys["org-b"], "org-a")
    with pytest.raises(TokenInvalidError):
        verify_token_against_known_keys(forged, two_org_keys["known_keys"])


def test_expired_token_is_rejected(two_org_keys):
    token = issue_token_from_file(two_org_keys["org-a"], "org-a", ttl_seconds=0)
    time.sleep(1.2)
    with pytest.raises(TokenInvalidError):
        verify_token_against_known_keys(token, two_org_keys["known_keys"])


def test_unregistered_org_is_rejected(two_org_keys, tmp_path):
    unregistered_priv, _ = generate_keypair(tmp_path / "org-ghost")
    token = issue_token_from_file(unregistered_priv, "org-ghost")
    with pytest.raises(TokenInvalidError):
        verify_token_against_known_keys(token, two_org_keys["known_keys"])


def test_malformed_token_is_rejected(two_org_keys):
    with pytest.raises(TokenInvalidError):
        verify_token_against_known_keys("not-a-jwt-at-all", two_org_keys["known_keys"])


def test_token_with_no_sub_claim_is_rejected(two_org_keys):
    import jwt as pyjwt

    from app.common.crypto import load_private_key

    private_key = load_private_key(two_org_keys["org-a"])
    token = pyjwt.encode({"not_sub": "org-a"}, private_key, algorithm="EdDSA")
    with pytest.raises(TokenInvalidError):
        verify_token_against_known_keys(token, two_org_keys["known_keys"])


@pytest.fixture
def two_org_keys_with_ca(two_org_keys, tmp_path):
    """Extends `two_org_keys` with a CA root keypair under the same
    keys_dir layout (keys_dir/<org>/, keys_dir/ca/), so cert issuance
    looks for org-a's/org-b's public key in the expected place."""
    keys_dir = tmp_path
    generate_keypair(keys_dir / "ca", passphrase=b"test-passphrase")
    root_private_key = ca.load_ca_root_private_key(keys_dir, b"test-passphrase")
    return {**two_org_keys, "keys_dir": keys_dir, "root_private_key": root_private_key}


def test_ca_keys_dir_none_skips_the_cert_check(two_org_keys_with_ca):
    """No cert has been issued for org-a at all; without ca_keys_dir the
    existing (pre-CA) behavior is preserved."""
    token = issue_token_from_file(two_org_keys_with_ca["org-a"], "org-a")
    claims = verify_token_against_known_keys(token, two_org_keys_with_ca["known_keys"])
    assert claims["sub"] == "org-a"


def test_ca_keys_dir_requires_a_valid_cert(two_org_keys_with_ca):
    token = issue_token_from_file(two_org_keys_with_ca["org-a"], "org-a")
    with pytest.raises(TokenInvalidError, match="CA trust check failed"):
        verify_token_against_known_keys(
            token, two_org_keys_with_ca["known_keys"], ca_keys_dir=two_org_keys_with_ca["keys_dir"]
        )


def test_ca_keys_dir_accepts_a_valid_cert(two_org_keys_with_ca):
    ca.issue_cert(two_org_keys_with_ca["keys_dir"], "org-a", two_org_keys_with_ca["root_private_key"])
    token = issue_token_from_file(two_org_keys_with_ca["org-a"], "org-a")

    claims = verify_token_against_known_keys(
        token, two_org_keys_with_ca["known_keys"], ca_keys_dir=two_org_keys_with_ca["keys_dir"]
    )
    assert claims["sub"] == "org-a"


def test_ca_keys_dir_rejects_a_revoked_cert(two_org_keys_with_ca):
    ca.issue_cert(two_org_keys_with_ca["keys_dir"], "org-a", two_org_keys_with_ca["root_private_key"])
    ca.revoke_cert(two_org_keys_with_ca["keys_dir"], "org-a", two_org_keys_with_ca["root_private_key"])
    token = issue_token_from_file(two_org_keys_with_ca["org-a"], "org-a")

    with pytest.raises(TokenInvalidError, match="CA trust check failed"):
        verify_token_against_known_keys(
            token, two_org_keys_with_ca["known_keys"], ca_keys_dir=two_org_keys_with_ca["keys_dir"]
        )

import shutil
import time

import pytest

from app.common.crypto import generate_keypair
from app.common.jwt_auth import (
    TokenInvalidError,
    issue_token_from_file,
    verify_token_against_known_keys,
)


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

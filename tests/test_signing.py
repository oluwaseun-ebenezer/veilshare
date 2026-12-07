from datetime import datetime, timezone

import pytest

from app.common.crypto import generate_keypair
from app.common.models import GeneralizationLevel, GeneralizedSighting
from app.common.signing import sign_payload, verify_payload


def make_sighting(**overrides) -> GeneralizedSighting:
    base = dict(
        origin_org_id="org-a",
        grid_cell="59.65,17.92",
        time_bucket=datetime(2026, 12, 8, 14, 30, tzinfo=timezone.utc),
        drone_type="quadcopter",
        count=1,
        generalization_level=GeneralizationLevel.grid_15min,
        sequence_number=1,
    )
    base.update(overrides)
    return GeneralizedSighting(**base)


@pytest.fixture
def org_a_keys(tmp_path):
    return generate_keypair(tmp_path / "org-a")


@pytest.fixture
def org_b_keys(tmp_path):
    return generate_keypair(tmp_path / "org-b")


def test_sign_then_verify_round_trip(org_a_keys):
    priv_path, pub_path = org_a_keys
    signed = sign_payload(make_sighting(), priv_path)

    assert signed.signature is not None
    assert verify_payload(signed, pub_path) is True


def test_verify_round_trips_through_json(org_a_keys):
    """The Hub reconstructs a GeneralizedSighting from the JSON it
    received over HTTP; verification must still succeed after that
    round trip, not just against the in-memory object that was signed."""
    priv_path, pub_path = org_a_keys
    signed = sign_payload(make_sighting(), priv_path)

    wire_json = signed.model_dump(mode="json")
    reconstructed = GeneralizedSighting(**wire_json)

    assert verify_payload(reconstructed, pub_path) is True


def test_verify_rejects_tampered_field(org_a_keys):
    priv_path, pub_path = org_a_keys
    signed = sign_payload(make_sighting(), priv_path)

    tampered = signed.model_copy(update={"count": signed.count + 1})
    assert verify_payload(tampered, pub_path) is False


def test_verify_rejects_tampered_sequence_number(org_a_keys):
    priv_path, pub_path = org_a_keys
    signed = sign_payload(make_sighting(), priv_path)

    tampered = signed.model_copy(update={"sequence_number": signed.sequence_number + 1})
    assert verify_payload(tampered, pub_path) is False


def test_verify_rejects_wrong_orgs_key(org_a_keys, org_b_keys):
    priv_a, _ = org_a_keys
    _, pub_b = org_b_keys
    signed = sign_payload(make_sighting(), priv_a)

    assert verify_payload(signed, pub_b) is False


def test_verify_rejects_missing_signature(org_a_keys):
    _, pub_path = org_a_keys
    unsigned = make_sighting()
    assert verify_payload(unsigned, pub_path) is False


def test_verify_rejects_malformed_signature(org_a_keys):
    _, pub_path = org_a_keys
    malformed = make_sighting().model_copy(update={"signature": "not-valid-base64!!"})
    assert verify_payload(malformed, pub_path) is False

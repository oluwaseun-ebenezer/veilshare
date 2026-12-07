"""Per-org Ed25519 signing of the generalized payload (T3 mitigation in
docs/threat-model.md), separate from node<->Hub JWT auth
(app/common/jwt_auth.py): this proves authenticity/integrity of the
*payload itself*, independent of whatever channel delivered it, and is
what lets the Hub reject a tampered or replayed payload outright.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from app.common.crypto import load_private_key, load_public_key, sign, verify
from app.common.models import GeneralizedSighting


def canonical_payload_bytes(sighting: GeneralizedSighting) -> bytes:
    """Deterministic bytes to sign/verify: every field except `signature`
    itself, which doesn't exist yet when signing and must be excluded when
    verifying (it isn't part of what it signs)."""
    data = sighting.model_dump(mode="json", exclude={"signature"})
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_payload(sighting: GeneralizedSighting, private_key_path: Path) -> GeneralizedSighting:
    """Return a copy of `sighting` with `signature` populated. `sighting`
    must already have its final `sequence_number` set, since that field is
    covered by the signature."""
    private_key = load_private_key(private_key_path)
    signature_bytes = sign(private_key, canonical_payload_bytes(sighting))
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")
    return sighting.model_copy(update={"signature": signature_b64})


def verify_payload(sighting: GeneralizedSighting, public_key_path: Path) -> bool:
    """Verify `sighting.signature` against `public_key_path`. False for a
    missing signature, a malformed signature, or one that just doesn't
    verify - never raises, so callers can treat this as a plain
    allow/reject check."""
    if not sighting.signature:
        return False
    try:
        signature_bytes = base64.b64decode(sighting.signature, validate=True)
    except (ValueError, TypeError):
        return False

    public_key = load_public_key(public_key_path)
    return verify(public_key, canonical_payload_bytes(sighting), signature_bytes)

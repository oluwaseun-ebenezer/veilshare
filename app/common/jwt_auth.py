"""Short-lived, per-org-signed JWTs for node<->Hub authentication
(EdDSA/Ed25519, reusing the keys in app/common/crypto.py).

No shared secret crosses the node-Hub boundary: each org signs with its
own private key, and the Hub verifies against that org's own registered
public key (`keys/hub/known_keys/<org_id>.pub.pem`) - trust boundary 2 in
docs/threat-model.md. No node can forge another node's identity without
that node's private key.

Being registered is not the same as being currently trusted: when
`ca_keys_dir` is given, `verify_token_against_known_keys` also checks
the minimal internal CA (app/policy/cert_registry.py) for a valid,
non-expired, non-revoked cert record for that org's exact public key, so
a revoked org's key stops working here even though the key itself still
verifies signatures fine.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.common.crypto import load_private_key, load_public_key
from app.policy.cert_registry import CertInvalidError, fingerprint_public_key, verify_cert

ALGORITHM = "EdDSA"
DEFAULT_TTL_SECONDS = 60


class TokenInvalidError(Exception):
    """Raised for any unverifiable, expired, malformed, or unregistered
    token. Callers must treat this as unauthenticated (401), never as an
    implicit allow."""


def issue_token(private_key: Ed25519PrivateKey, org_id: str, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
    now = datetime.now(timezone.utc)
    claims = {"sub": org_id, "iat": now, "exp": now + timedelta(seconds=ttl_seconds)}
    return jwt.encode(claims, private_key, algorithm=ALGORITHM)


def issue_token_from_file(private_key_path: Path, org_id: str, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
    return issue_token(load_private_key(private_key_path), org_id, ttl_seconds)


def verify_token(token: str, public_key: Ed25519PublicKey, expected_org_id: str | None = None) -> dict:
    try:
        claims = jwt.decode(token, public_key, algorithms=[ALGORITHM])
    except jwt.PyJWTError as exc:
        raise TokenInvalidError(str(exc)) from exc

    if expected_org_id is not None and claims.get("sub") != expected_org_id:
        raise TokenInvalidError(
            f"token subject {claims.get('sub')!r} does not match expected org {expected_org_id!r}"
        )
    return claims


def verify_token_against_known_keys(
    token: str, known_keys_dir: Path, *, ca_keys_dir: Path | None = None
) -> dict:
    """Verify `token` without knowing in advance which org signed it: read
    the claimed `sub` from the token (not yet trusted), then verify the
    signature for real against *that* org's own registered public key.

    This does not let a caller forge another org's identity: claiming
    `sub=org-b` while the token is actually signed by org-a's key fails
    verification against org-b's public key, same as any mismatched
    signature would.

    `ca_keys_dir`, when given, additionally requires a currently valid CA
    cert record for the claimed org's exact public key (see module
    docstring); omit it to skip that check (e.g. existing tests that
    don't set up a CA).
    """
    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise TokenInvalidError(str(exc)) from exc

    claimed_org_id = unverified.get("sub")
    if not claimed_org_id:
        raise TokenInvalidError("token has no 'sub' claim")

    key_path = known_keys_dir / f"{claimed_org_id}.pub.pem"
    if not key_path.exists():
        raise TokenInvalidError(f"no registered public key for org {claimed_org_id!r}")

    public_key = load_public_key(key_path)
    claims = verify_token(token, public_key, expected_org_id=claimed_org_id)

    if ca_keys_dir is not None:
        fingerprint = fingerprint_public_key(key_path)
        try:
            verify_cert(ca_keys_dir, claimed_org_id, fingerprint)
        except CertInvalidError as exc:
            raise TokenInvalidError(f"CA trust check failed: {exc}") from exc

    return claims

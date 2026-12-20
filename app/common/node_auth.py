"""Shared verification logic behind every "this request claims to be org
X" check in Veilshare: a per-org JWT (`app/common/jwt_auth.py`) verified
against a known-keys registry, plus (when `ca_keys_dir` is given) a
currently valid CA cert record for that same key
(`app/policy/cert_registry.py`).

Used identically by the Hub's node auth (`app/hub/auth.py`, trust
boundary 2: node -> Hub) and a node's own requester auth
(`app/node/auth.py`, trust boundary 5: node -> node, T10 in
`docs/threat-model.md`). Both are the same question - "is this really
org X, and is org X currently trusted" - so the check lives in one
place rather than two copies drifting apart.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import HTTPException

from app.common.jwt_auth import TokenInvalidError, verify_token_against_known_keys


def authenticate_org(authorization: str, known_keys_dir: Path, ca_keys_dir: Path | None) -> str:
    """Returns the authenticated org id (the JWT's verified `sub` claim).

    Raises `HTTPException(401)` for a missing/malformed `Authorization`
    header, or any token that is unverifiable, expired, unregistered, or
    (when `ca_keys_dir` is given) no longer CA-trusted. Callers must treat
    any of this as unauthenticated, never as an implicit allow.
    """
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="expected 'Authorization: Bearer <token>'")

    try:
        claims = verify_token_against_known_keys(token, known_keys_dir, ca_keys_dir=ca_keys_dir)
    except TokenInvalidError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc

    return claims["sub"]

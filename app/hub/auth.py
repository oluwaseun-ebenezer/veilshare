"""FastAPI dependency enforcing node<->Hub authentication on the Hub's
write endpoints (trust boundary 2 in docs/threat-model.md).
"""
from __future__ import annotations

from fastapi import Header, HTTPException

from app.common.config import get_settings
from app.common.jwt_auth import TokenInvalidError, verify_token_against_known_keys

settings = get_settings()


def require_node_auth(authorization: str = Header(...)) -> str:
    """Returns the authenticated org id: the JWT `sub` claim, only after
    its signature has been cryptographically verified against that org's
    own registered public key. Raises 401 on anything else."""
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="expected 'Authorization: Bearer <token>'")

    known_keys_dir = settings.resolved_keys_dir() / "hub" / "known_keys"
    try:
        claims = verify_token_against_known_keys(token, known_keys_dir)
    except TokenInvalidError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc

    return claims["sub"]

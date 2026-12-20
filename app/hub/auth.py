"""FastAPI dependency enforcing node<->Hub authentication on the Hub's
write endpoints (trust boundary 2 in docs/threat-model.md).

Being registered (a public key on file) is not enough on its own: the
Hub also requires a currently valid cert record from the minimal
internal CA (app/policy/cert_registry.py, issued/renewed/revoked only by
scripts/manage_ca.py) for that exact key, so a revoked org stops being
trusted here even though its key material is unchanged. Verification
itself lives in app/common/node_auth.py, shared with the node's own
requester auth on POST /share (app/node/auth.py, trust boundary 5).
"""
from __future__ import annotations

from fastapi import Header

from app.common.config import get_settings
from app.common.node_auth import authenticate_org

settings = get_settings()


def require_node_auth(authorization: str = Header(...)) -> str:
    """Returns the authenticated org id: the JWT `sub` claim, only after
    its signature has been cryptographically verified against that org's
    own registered public key, and a currently valid CA cert record for
    that key. Raises 401 on anything else."""
    known_keys_dir = settings.resolved_keys_dir() / "hub" / "known_keys"
    return authenticate_org(authorization, known_keys_dir, ca_keys_dir=settings.resolved_keys_dir())

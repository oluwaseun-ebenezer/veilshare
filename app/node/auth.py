"""FastAPI dependency enforcing node<->node requester authentication on
POST /share (trust boundary 5 in docs/threat-model.md, T10).

Before this existed, `requester_org_id` was a self-declared body field:
whatever called /share could claim to be any org, and the policy engine
evaluated against that unverified claim. This mirrors the Hub's own node
auth (app/hub/auth.py) exactly, via the shared check in
app/common/node_auth.py: the caller must present a per-org JWT that
verifies against a registered public key with a currently valid CA cert.
This node reads the same known-keys registry and CA state the Hub does
(identical bind mounts, see docker-compose.yml), so a requester revoked
by the CA is rejected here too, not just at the Hub.
"""
from __future__ import annotations

from fastapi import Header

from app.common.config import get_settings
from app.common.node_auth import authenticate_org

settings = get_settings()


def require_requester_auth(authorization: str = Header(...)) -> str:
    """Returns the authenticated requester org id: the JWT `sub` claim,
    only after its signature has been cryptographically verified against
    that org's own registered public key, and a currently valid CA cert
    record for that key. Raises 401 on anything else."""
    known_keys_dir = settings.resolved_keys_dir() / "hub" / "known_keys"
    return authenticate_org(authorization, known_keys_dir, ca_keys_dir=settings.resolved_keys_dir())

"""This node's own HTTP client for talking to the shared Pattern Hub,
authenticated with a short-lived, per-org Ed25519-signed JWT. No shared
secret crosses the node-Hub boundary (trust boundary 2 in
docs/threat-model.md): only this node's own private key can produce a
token the Hub accepts as this org.
"""
from __future__ import annotations

from pathlib import Path

import httpx

from app.common.jwt_auth import issue_token_from_file
from app.common.models import GeneralizedSighting


def _auth_headers(org_id: str, private_key_path: Path) -> dict[str, str] | None:
    try:
        token = issue_token_from_file(private_key_path, org_id)
    except (FileNotFoundError, OSError, ValueError):
        # No usable private key (e.g. keys never generated in this
        # environment): degrade to "not delivered" rather than crash the
        # caller - the policy decision and generalization already
        # happened and are correct regardless of Hub delivery.
        return None
    return {"Authorization": f"Bearer {token}"}


def push_generalized_sighting(
    hub_url: str,
    payload: GeneralizedSighting,
    org_id: str,
    private_key_path: Path,
    timeout: float = 5.0,
) -> bool:
    """POST one generalized record to the Hub. Returns whether it was
    accepted; never raises."""
    headers = _auth_headers(org_id, private_key_path)
    if headers is None:
        return False
    try:
        resp = httpx.post(
            f"{hub_url.rstrip('/')}/generalized-sightings",
            json=payload.model_dump(mode="json"),
            headers=headers,
            timeout=timeout,
        )
        return resp.status_code == 201
    except httpx.HTTPError:
        return False


def anchor_chain_head(
    hub_url: str,
    org_id: str,
    chain_head: str,
    private_key_path: Path,
    timeout: float = 5.0,
) -> bool:
    """POST this node's current audit chain head to the Hub (T4 in
    docs/threat-model.md). Returns whether it was accepted; never raises."""
    headers = _auth_headers(org_id, private_key_path)
    if headers is None:
        return False
    try:
        resp = httpx.post(
            f"{hub_url.rstrip('/')}/audit/anchors",
            json={"org_id": org_id, "chain_head": chain_head},
            headers=headers,
            timeout=timeout,
        )
        return resp.status_code == 201
    except httpx.HTTPError:
        return False

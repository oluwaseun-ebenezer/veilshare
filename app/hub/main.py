"""Pattern Hub: receives only generalized, signed views from registered
nodes, stores them in a schema with no raw-capable columns, and surfaces
cross-org pattern correlation.

Every `/generalized-sightings` submission must carry a valid per-org JWT
(trust boundary 2), a valid Ed25519 signature over the payload matching
that same org's registered public key, and a `sequence_number` strictly
greater than the last one accepted from that org (T3 in
docs/threat-model.md: unsigned, mis-signed, or out-of-sequence/replayed
payloads are all rejected before being stored).
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.common.config import get_settings
from app.common.models import GeneralizedSighting
from app.common.signing import verify_payload
from app.hub.audit_store import insert_anchor, list_anchors
from app.hub.audit_store import init_db as init_audit_anchors_db
from app.hub.auth import require_node_auth
from app.hub.db import (
    count_generalized_sightings,
    init_db,
    insert_generalized_sighting,
    latest_purge,
    list_generalized_sightings,
    oldest_received_at,
)
from app.hub.patterns import detect_patterns
from app.hub.sequence_store import get_last_sequence_number, set_last_sequence_number
from app.hub.sequence_store import init_db as init_sequence_db

settings = get_settings()
db_path = settings.resolved_db_path()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db(db_path)
    init_audit_anchors_db(db_path)
    init_sequence_db(db_path)
    yield


app = FastAPI(
    title="Veilshare Pattern Hub",
    description=(
        "Receives only generalized, signed views from registered nodes, "
        "and correlates them into cross-org drone-activity patterns."
    ),
    version="0.2.0",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "role": "hub",
        "generalized_record_count": count_generalized_sightings(db_path),
    }


@app.get("/registered-keys")
def registered_keys() -> dict:
    """List orgs whose public key the Hub has on file.

    Reads whatever `scripts/generate_keys.py` copied into
    keys/hub/known_keys/, proof that each node has its own keypair and the
    Hub can see (not hold) the private half of nobody's key.
    """
    known_keys_dir = settings.resolved_keys_dir() / "hub" / "known_keys"
    if not known_keys_dir.exists():
        return {"registered_orgs": []}
    return {
        "registered_orgs": sorted(
            p.stem for p in known_keys_dir.glob("*.pub.pem")
        )
    }


@app.post("/generalized-sightings", status_code=201)
def create_generalized_sighting(
    sighting: GeneralizedSighting, authenticated_org_id: str = Depends(require_node_auth)
) -> dict:
    """Ingest one generalized, policy-approved sighting view from a node.

    No raw field (exact GPS, exact timestamp, reporter identity) can even
    be expressed by the `GeneralizedSighting` schema, let alone stored
    here - see app/hub/db.py. Requires, in order: a valid per-org JWT
    (trust boundary 2) whose org matches the payload's claimed origin; a
    valid Ed25519 signature over the payload, verified against that same
    org's registered public key; and a `sequence_number` strictly greater
    than the last one accepted from that org (replay/out-of-order
    rejection). Any of these failing is a 401/403/409, never a silent
    downgrade to "accepted but unverified".
    """
    if sighting.origin_org_id != authenticated_org_id:
        raise HTTPException(
            status_code=403,
            detail=(
                f"authenticated org {authenticated_org_id!r} cannot submit data "
                f"as origin_org_id {sighting.origin_org_id!r}"
            ),
        )

    public_key_path = settings.resolved_keys_dir() / "hub" / "known_keys" / f"{authenticated_org_id}.pub.pem"
    if not public_key_path.exists() or not verify_payload(sighting, public_key_path):
        raise HTTPException(status_code=401, detail="payload signature missing or invalid")

    if sighting.sequence_number is None:
        raise HTTPException(status_code=401, detail="payload is missing sequence_number")

    last_seen = get_last_sequence_number(db_path, authenticated_org_id)
    if sighting.sequence_number <= last_seen:
        raise HTTPException(
            status_code=409,
            detail=(
                f"sequence_number {sighting.sequence_number} is not greater than "
                f"the last accepted value {last_seen} for {authenticated_org_id!r} "
                "(replayed or out-of-order payload)"
            ),
        )

    received_at = datetime.now(timezone.utc).isoformat()
    row_id = insert_generalized_sighting(
        db_path, sighting.model_dump(mode="json"), received_at
    )
    set_last_sequence_number(db_path, authenticated_org_id, sighting.sequence_number)
    return {"id": row_id, "received_at": received_at}


@app.get("/generalized-sightings", response_model=list[dict])
def read_generalized_sightings(limit: int = 1000) -> list[dict]:
    return list_generalized_sightings(db_path, limit=limit)


class AnchorIn(BaseModel):
    org_id: str = Field(..., min_length=1)
    chain_head: str = Field(..., min_length=1)


@app.post("/audit/anchors", status_code=201)
def create_anchor(
    anchor: AnchorIn, authenticated_org_id: str = Depends(require_node_auth)
) -> dict:
    """Record one node's current audit chain-head hash (T4 in
    docs/threat-model.md). Requires the same per-org JWT auth as
    /generalized-sightings; a node can only anchor its own chain."""
    if anchor.org_id != authenticated_org_id:
        raise HTTPException(
            status_code=403,
            detail=(
                f"authenticated org {authenticated_org_id!r} cannot anchor a "
                f"chain head as org_id {anchor.org_id!r}"
            ),
        )
    return insert_anchor(db_path, anchor.org_id, anchor.chain_head)


@app.get("/audit/anchors/{org_id}")
def read_anchors(org_id: str) -> dict:
    """Read-only anchor history for one org - no raw or generalized
    sighting content, just chain-head hashes and when they were recorded,
    so this endpoint carries no confidentiality requirement of its own."""
    return {"org_id": org_id, "anchors": list_anchors(db_path, org_id)}


@app.get("/patterns")
def patterns(flagged_only: bool = False) -> dict:
    """Cross-org grid/time-bucket correlation over everything received so
    far: flags buckets with 2+ distinct orgs, or a grid cell recurring
    across 2+ distinct time buckets (see app/hub/patterns.py)."""
    rows = list_generalized_sightings(db_path, limit=100_000)
    results = detect_patterns(rows)
    if flagged_only:
        results = [p for p in results if p["flagged"]]
    return {"patterns": results, "total_generalized_records": len(rows)}


@app.get("/retention/status")
def retention_status() -> dict:
    """GDPR-aligned retention (docs/policy-rules.md), evidenced rather
    than only documented: how long this Hub keeps a generalized record,
    how old the oldest one currently on file is, and when
    scripts/purge_expired_records.py last actually ran. Read-only, no
    auth - same rationale as /generalized-sightings and /patterns (see
    "Why the Hub's read endpoints stay open" in docs/threat-model.md):
    nothing here is more sensitive than a count and a timestamp.

    Purging itself is an admin-run script
    (scripts/purge_expired_records.py), not a scheduled task inside this
    service and not triggerable over the API - the same "admin tool,
    never a public endpoint" pattern as scripts/manage_trust_tiers.py and
    scripts/manage_ca.py.
    """
    return {
        "retention_days": settings.generalized_retention_days,
        "current_record_count": count_generalized_sightings(db_path),
        "oldest_received_at": oldest_received_at(db_path),
        "last_purge": latest_purge(db_path),
    }

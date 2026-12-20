"""Raw sighting ingestion API for a single simulated org ("node").

Validates and stores raw sightings locally. Does not classify sensitivity,
evaluate policy, generalize, sign, or talk to the Hub.

Run as Org A or Org B purely via the ORG_ID env var (see
docker-compose.yml); this is the same image/code for both.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from app.common import audit
from app.common.classification import classify_sensitivity
from app.common.config import get_settings
from app.common.db import (
    count_sightings,
    get_sighting,
    init_db,
    insert_sighting,
    list_sightings,
)
from app.common.models import SightingIn, SightingRecord
from app.node.sharing import router as sharing_router

settings = get_settings()
db_path = settings.resolved_db_path()
audit_db_path = settings.resolved_audit_db_path()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db(db_path)
    yield


app = FastAPI(
    title=f"Veilshare Node: {settings.org_id}",
    description="Raw sighting ingestion. Raw data never leaves this service.",
    version="0.1.0",
    lifespan=lifespan,
)
app.include_router(sharing_router)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "org_id": settings.org_id,
        "role": "node",
        "raw_record_count": count_sightings(db_path),
    }


@app.post("/sightings", response_model=SightingRecord, status_code=201)
def create_sighting(sighting: SightingIn) -> SightingRecord:
    """Ingest one raw sighting report.

    `org_id` in the body must match this node's own identity: a node only
    ever ingests reports on behalf of itself, never on behalf of another
    org (that would defeat the entire data-minimization premise).
    """
    if sighting.org_id != settings.org_id:
        raise HTTPException(
            status_code=400,
            detail=(
                f"org_id '{sighting.org_id}' does not match this node's "
                f"identity '{settings.org_id}'"
            ),
        )

    # SightingIn requires raw_lat/raw_lon, raw_timestamp, and a non-blank
    # reporter_id, so this always classifies "high" for today's schema (see
    # app/common/classification.py) - computed explicitly rather than
    # hardcoded, so it stays correct if the raw schema ever changes.
    sensitivity_level = classify_sensitivity(
        has_exact_gps=True,
        has_exact_timestamp=True,
        has_reporter_identity=bool(sighting.reporter_id.strip()),
    )
    record = SightingRecord(**sighting.model_dump(), sensitivity_level=sensitivity_level)
    insert_sighting(db_path, record)
    audit.append_entry(
        audit_db_path,
        audit.CLASSIFICATION,
        {
            "sighting_id": record.id,
            "org_id": record.org_id,
            "sensitivity_level": sensitivity_level,
        },
    )
    return record


@app.get("/sightings", response_model=list[dict])
def read_sightings(limit: int = 200) -> list[dict]:
    """Local debug/demo listing of this node's own raw data.

    Intentionally only ever exposed on the node's own process/container,
    never an endpoint another org or the Hub calls directly: sharing goes
    through the separate, policy-gated `POST /share` (app/node/sharing.py),
    never this one.
    """
    return list_sightings(db_path, limit=limit)


@app.get("/sightings/{sighting_id}")
def read_sighting(sighting_id: str) -> dict:
    record = get_sighting(db_path, sighting_id)
    if record is None:
        raise HTTPException(status_code=404, detail="sighting not found")
    return record

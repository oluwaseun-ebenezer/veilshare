"""Shared Pydantic models.

`SightingIn` / `SightingRecord` implement the raw sighting schema defined
in `docs/dataset-schema.md`. The generalized/shared schema in that same
file has no model yet; classification, policy, generalization, and
signing aren't implemented.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class DroneType(str, Enum):
    quadcopter = "quadcopter"
    fixed_wing = "fixed-wing"
    unknown = "unknown"


class SightingIn(BaseModel):
    """What a client POSTs to a node's ingestion endpoint."""

    org_id: str = Field(..., description="Must match the ingesting node's own org id")
    raw_lat: float = Field(..., ge=-90, le=90)
    raw_lon: float = Field(..., ge=-180, le=180)
    raw_timestamp: datetime = Field(..., description="Exact observed time, UTC")
    drone_type: DroneType
    reporter_id: str = Field(..., min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)

    @field_validator("raw_timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc)


class GeneralizationLevel(str, Enum):
    grid_15min = "grid_15min"
    grid_1h = "grid_1h"
    aggregate_count_only = "aggregate_count_only"


class GeneralizedSighting(BaseModel):
    """The generalized/shared record from docs/dataset-schema.md section 2.

    `app.common.generalization.generalize_record` builds one of these from
    a raw record, reading only the fields below - reporter_id,
    description, exact GPS, exact timestamp, and the raw record's own id
    are never in scope to leak here. `sequence_number` and `signature` are
    filled in afterwards, by app.common.db.next_sequence_number and
    app.common.signing.sign_payload respectively, once the node's policy
    decision and generalization are final.
    """

    origin_org_id: str
    grid_cell: str
    time_bucket: datetime
    drone_type: DroneType
    count: int = Field(..., ge=1)
    generalization_level: GeneralizationLevel
    issued_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    sequence_number: int | None = Field(
        default=None, ge=1, description="Per-org monotonic counter, for replay detection on the Hub"
    )
    signature: str | None = Field(
        default=None, description="Base64 Ed25519 signature over every other field, by the origin org's key"
    )


class SightingRecord(SightingIn):
    """Full stored record, as persisted and returned by the node."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    sensitivity_level: str = Field(
        ...,
        description=(
            "'high' or 'low', from app.common.classification.classify_sensitivity "
            "at ingestion time. Not re-derived later by the policy or "
            "generalization steps."
        ),
    )

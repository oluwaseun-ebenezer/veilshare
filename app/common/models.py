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


class SightingRecord(SightingIn):
    """Full stored record, as persisted and returned by the node."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

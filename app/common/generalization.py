"""Generalization/masking of raw sightings into the shared schema
(docs/dataset-schema.md section 2): grid-cell snapping, time-bucket
flooring, identity stripping, and count aggregation.

Implements the three generalization levels the policy engine
(app/policy/engine.py) can grant: `grid_15min`, `grid_1h`,
`aggregate_count_only`. "Identity stripping" is structural, not a separate
step: `generalize_record` only ever reads org id, GPS, timestamp, and
drone type off a raw record, so `reporter_id`, `description`, and the raw
record's own `id` never have a path into the output.
"""
from __future__ import annotations

from datetime import datetime, timezone

from app.common.models import GeneralizationLevel, GeneralizedSighting

# ~1km at these latitudes; a geohash-prefix would also satisfy
# docs/dataset-schema.md, fixed-precision rounding is simpler to reason
# about and test for this proof of concept.
GRID_PRECISION_DEGREES = 0.01

TIME_BUCKET_MINUTES: dict[GeneralizationLevel, int] = {
    GeneralizationLevel.grid_15min: 15,
    GeneralizationLevel.grid_1h: 60,
    # Coarsest level: no finer temporal structure than the 1h bucket;
    # aggregate_records() below is what makes this level actually carry
    # only a count, not per-event detail.
    GeneralizationLevel.aggregate_count_only: 60,
}


def snap_to_grid_cell(lat: float, lon: float, precision_degrees: float = GRID_PRECISION_DEGREES) -> str:
    """Round exact lat/lon to a fixed-precision grid-cell id."""
    snapped_lat = round(lat / precision_degrees) * precision_degrees
    snapped_lon = round(lon / precision_degrees) * precision_degrees
    return f"{snapped_lat:.2f},{snapped_lon:.2f}"


def floor_to_time_bucket(ts: datetime, bucket_minutes: int) -> datetime:
    """Floor `ts` (any tzinfo, naive treated as UTC) to the start of its
    `bucket_minutes`-wide UTC bucket."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    ts = ts.astimezone(timezone.utc)
    bucket_seconds = bucket_minutes * 60
    epoch = int(ts.timestamp())
    floored = epoch - (epoch % bucket_seconds)
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def generalize_record(
    raw_record: dict, generalization_level: GeneralizationLevel | str
) -> GeneralizedSighting:
    """Generalize one raw sighting (an app.common.db raw_sightings row, or
    anything with the same keys) into the shared schema, at the given
    policy-granted level."""
    level = GeneralizationLevel(generalization_level)
    bucket_minutes = TIME_BUCKET_MINUTES[level]

    raw_timestamp = raw_record["raw_timestamp"]
    if isinstance(raw_timestamp, str):
        raw_timestamp = datetime.fromisoformat(raw_timestamp)

    return GeneralizedSighting(
        origin_org_id=raw_record["org_id"],
        grid_cell=snap_to_grid_cell(raw_record["raw_lat"], raw_record["raw_lon"]),
        time_bucket=floor_to_time_bucket(raw_timestamp, bucket_minutes),
        drone_type=raw_record["drone_type"],
        count=1,
        generalization_level=level,
    )


def aggregate_records(
    raw_records: list[dict], generalization_level: GeneralizationLevel | str
) -> list[GeneralizedSighting]:
    """Fold multiple raw records into generalized, counted buckets: raw
    records that land in the same (org, grid cell, time bucket, drone
    type) collapse into one generalized record with `count` > 1, instead
    of being shared as separate rows. This is what makes
    `aggregate_count_only` share only rolling counts, never individual
    event records (docs/dataset-schema.md section 5)."""
    buckets: dict[tuple, GeneralizedSighting] = {}
    for raw_record in raw_records:
        generalized = generalize_record(raw_record, generalization_level)
        key = (
            generalized.origin_org_id,
            generalized.grid_cell,
            generalized.time_bucket,
            generalized.drone_type,
        )
        if key in buckets:
            buckets[key] = buckets[key].model_copy(update={"count": buckets[key].count + 1})
        else:
            buckets[key] = generalized
    return list(buckets.values())

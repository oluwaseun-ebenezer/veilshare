"""Cross-org pattern correlation over the Hub's generalized-sightings
store. Four deliberately simple, explainable signals, not ML:

1. ``multi_org`` - 2+ distinct orgs land in the exact same (grid cell,
   time bucket).
2. ``recurring_time_bucket`` - the same grid cell recurs across 2+
   distinct time buckets.
3. ``cross_org_temporal`` - the same drone type is reported by 2+
   distinct orgs in *different* grid cells, close enough in time to be
   the same object moving between sites. This is the actual "same drone,
   multiple sites" scenario the Hub exists to surface
   (docs/dataset-schema.md section 4): two fixed-site orgs are rarely in
   the same ~1km grid cell, so (1) alone would never catch it.
4. ``cross_org_recurring`` - the *same pair* of grid cells keeps
   satisfying (3) across 2+ distinct occurrences. (3) alone is noisy with
   only a handful of drone-type values and a large noise/signal ratio (a
   coincidental same-hour, same-drone-type report from two unrelated
   orgs is expected, not just possible, at this proof-of-concept's scale)
   - a single (3) match is a candidate, not evidence. The same site pair
   recurring is what actually distinguishes a real cross-org pattern from
   a one-off coincidence, so this is the signal worth trusting in the
   demo; (3) is kept as the raw, inspectable signal underneath it.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

# The seeded demo scenario separates the two sightings by 20-40 raw
# minutes (scripts/generate_synthetic_data.py). Flooring each side to its
# own time bucket (15 min or 1h, depending on the policy-granted
# generalization level) can shift either bucket's start by up to one
# bucket width, so a 90-minute window comfortably covers every
# generalization level in docs/dataset-schema.md without being so wide
# that "happened somewhere the same day" starts counting as a match.
CROSS_ORG_WINDOW = timedelta(minutes=90)


def _parse(ts: str | datetime) -> datetime:
    """Parse a time_bucket value. Accepts a trailing "Z" (what Pydantic's
    JSON mode emits for a UTC datetime) even on Python versions whose
    datetime.fromisoformat predates support for it."""
    if isinstance(ts, datetime):
        return ts
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def detect_patterns(rows: list[dict]) -> list[dict]:
    grouped: dict[tuple[str, str], dict] = {}
    for row in rows:
        key = (row["grid_cell"], row["time_bucket"])
        bucket = grouped.setdefault(
            key,
            {
                "grid_cell": row["grid_cell"],
                "time_bucket": row["time_bucket"],
                "orgs": set(),
                "drone_types": set(),
                "total_count": 0,
            },
        )
        bucket["orgs"].add(row["origin_org_id"])
        bucket["drone_types"].add(row["drone_type"])
        bucket["total_count"] += row["count"]

    buckets_per_grid_cell: dict[str, set[str]] = defaultdict(set)
    for grid_cell, time_bucket in grouped:
        buckets_per_grid_cell[grid_cell].add(time_bucket)

    # cross_org_temporal: O(n^2) over distinct (grid_cell, time_bucket)
    # groups, fine at this proof-of-concept scale (a real deployment with
    # many nodes would need a time-indexed join instead of an all-pairs
    # scan, noted here rather than built, since it isn't needed to prove
    # the mechanism).
    extra_reasons: dict[tuple[str, str], set[str]] = defaultdict(set)
    correlated_with: dict[tuple[str, str], list[dict]] = defaultdict(list)
    matches: list[tuple[tuple[str, str], tuple[str, str]]] = []
    keys = list(grouped)
    for i, key_a in enumerate(keys):
        bucket_a = grouped[key_a]
        for key_b in keys[i + 1 :]:
            if key_a[0] == key_b[0]:
                continue  # same grid cell is multi_org's signal, not this one
            bucket_b = grouped[key_b]
            if len(bucket_a["orgs"] | bucket_b["orgs"]) < 2:
                continue  # both sides are the same single org: not cross-org
            shared_types = bucket_a["drone_types"] & bucket_b["drone_types"]
            if not shared_types:
                continue
            if abs(_parse(key_a[1]) - _parse(key_b[1])) > CROSS_ORG_WINDOW:
                continue

            extra_reasons[key_a].add("cross_org_temporal")
            extra_reasons[key_b].add("cross_org_temporal")
            correlated_with[key_a].append(
                {"grid_cell": key_b[0], "time_bucket": key_b[1], "orgs": sorted(bucket_b["orgs"])}
            )
            correlated_with[key_b].append(
                {"grid_cell": key_a[0], "time_bucket": key_a[1], "orgs": sorted(bucket_a["orgs"])}
            )
            matches.append((key_a, key_b))

    # Group matches by the unordered pair of grid cells involved, and only
    # trust the ones whose cell pair recurred (2+ distinct occurrences) -
    # see point 4 above for why a single match isn't enough on its own.
    occurrences_per_cell_pair: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for key_a, key_b in matches:
        cell_pair = tuple(sorted((key_a[0], key_b[0])))
        occurrences_per_cell_pair[cell_pair].add(tuple(sorted((key_a[1], key_b[1]))))

    for key_a, key_b in matches:
        cell_pair = tuple(sorted((key_a[0], key_b[0])))
        if len(occurrences_per_cell_pair[cell_pair]) >= 2:
            extra_reasons[key_a].add("cross_org_recurring")
            extra_reasons[key_b].add("cross_org_recurring")

    patterns = []
    for key, bucket in grouped.items():
        grid_cell, time_bucket = key
        reasons = []
        if len(bucket["orgs"]) >= 2:
            reasons.append("multi_org")
        if len(buckets_per_grid_cell[grid_cell]) >= 2:
            reasons.append("recurring_time_bucket")
        reasons.extend(sorted(extra_reasons[key]))

        patterns.append(
            {
                "grid_cell": grid_cell,
                "time_bucket": time_bucket,
                "distinct_orgs": sorted(bucket["orgs"]),
                "drone_types": sorted(bucket["drone_types"]),
                "total_count": bucket["total_count"],
                "flagged": bool(reasons),
                "flag_reasons": reasons,
                "correlated_with": sorted(
                    correlated_with[key], key=lambda c: (c["grid_cell"], c["time_bucket"])
                ),
            }
        )

    patterns.sort(key=lambda p: (p["grid_cell"], p["time_bucket"]))
    return patterns

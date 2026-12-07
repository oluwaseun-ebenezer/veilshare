"""Cross-org pattern correlation over the Hub's generalized-sightings
store: group by (grid_cell, time_bucket) across orgs, and flag either 2+
distinct orgs in one bucket, or the same grid cell recurring across 2+
distinct time buckets.

Deliberately not ML: a transparent, explainable grouping is enough to
prove the "detect and understand patterns" payoff, and is far easier to
defend and debug than a trained model for this proof of concept.
"""
from __future__ import annotations

from collections import defaultdict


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

    patterns = []
    for (grid_cell, time_bucket), bucket in grouped.items():
        reasons = []
        if len(bucket["orgs"]) >= 2:
            reasons.append("multi_org")
        if len(buckets_per_grid_cell[grid_cell]) >= 2:
            reasons.append("recurring_time_bucket")

        patterns.append(
            {
                "grid_cell": grid_cell,
                "time_bucket": time_bucket,
                "distinct_orgs": sorted(bucket["orgs"]),
                "drone_types": sorted(bucket["drone_types"]),
                "total_count": bucket["total_count"],
                "flagged": bool(reasons),
                "flag_reasons": reasons,
            }
        )

    patterns.sort(key=lambda p: (p["grid_cell"], p["time_bucket"]))
    return patterns

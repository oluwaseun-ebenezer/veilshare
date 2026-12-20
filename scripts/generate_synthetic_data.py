#!/usr/bin/env python3
"""Generate synthetic raw sighting data for Org A and Org B.

Produces two ingestion-ready JSON files (one per org) matching the raw
schema in docs/dataset-schema.md, plus a manifest documenting which records
form a deliberately seeded cross-org pattern, for cross-node correlation
logic to have something real to find.

Usage:
    python scripts/generate_synthetic_data.py
    python scripts/generate_synthetic_data.py --seed 42 --noise-per-org 150

Security note: this module uses the stdlib `random` module throughout
(flagged by Bandit as B311). That is intentional and accepted here: this
is synthetic demo-data generation, not a security-sensitive context (no
keys, tokens, or secrets are derived from it). Actual cryptographic
randomness (key generation) uses the `cryptography` library instead, in
`app/common/crypto.py`.
"""
from __future__ import annotations

import argparse
import json
import random  # nosec B311 - synthetic demo data only, not security-sensitive
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from faker import Faker  # noqa: E402

DRONE_TYPES = ["quadcopter", "fixed-wing", "unknown"]

# Fixed "home" coordinates per org, so sightings cluster plausibly around a
# site instead of being scattered uniformly. Deliberately fictional: these
# are not any real airport's or grid operator's published coordinates, and
# don't sit on top of a specific named real-world site. Both are placed in
# the general Stockholm region (not any one named district) purely so a demo
# map reads as one coherent city rather than two unrelated towns.
# "Stockholm Airport Authority" / "Stockholm Grid Operator" are fictional
# org names, not real Swedish entities (the real Arlanda operator is
# Swedavia) - chosen to read as plausible civilian orgs, not as a claim
# about any specific real site or authority.
ORG_HOMES = {
    "org-a": {"lat": 59.7421, "lon": 18.2167, "label": "Stockholm Airport Authority (Org A)"},
    "org-b": {"lat": 59.2284, "lon": 17.6102, "label": "Stockholm Grid Operator (Org B)"},
}

PATTERN_DRONE_TYPE = "quadcopter"

# Noise spread deliberately wider than the ~1km grid-cell precision
# (app/common/generalization.py's GRID_PRECISION_DEGREES = 0.01), so
# background activity lands across several distinct grid cells around
# each org's site instead of collapsing into the exact same cell as the
# seeded pattern (PATTERN_SPREAD_DEG below) - that collapse is what let
# incidental noise coincidentally mimic a "recurring cross-org site pair"
# at the Hub's cross_org_recurring signal (app/hub/patterns.py).
NOISE_SPREAD_DEG = 0.025
PATTERN_SPREAD_DEG = 0.003


def jitter_coord(lat: float, lon: float, spread_deg: float) -> tuple[float, float]:
    return (
        round(lat + random.uniform(-spread_deg, spread_deg), 6),  # nosec B311
        round(lon + random.uniform(-spread_deg, spread_deg), 6),  # nosec B311
    )


def random_timestamp(start: datetime, days: int) -> datetime:
    offset_seconds = random.uniform(0, days * 24 * 3600)  # nosec B311
    return start + timedelta(seconds=offset_seconds)


def make_noise_record(fake: Faker, org_id: str, start: datetime, days: int) -> dict:
    home = ORG_HOMES[org_id]
    lat, lon = jitter_coord(home["lat"], home["lon"], spread_deg=NOISE_SPREAD_DEG)
    ts = random_timestamp(start, days)
    return {
        "org_id": org_id,
        "raw_lat": lat,
        "raw_lon": lon,
        "raw_timestamp": ts.isoformat(),
        "drone_type": random.choice(DRONE_TYPES),  # nosec B311
        "reporter_id": f"reporter-{fake.unique.random_int(min=1000, max=9999)}",
        "description": fake.sentence(nb_words=10),
        "pattern_tag": None,
    }


def make_pattern_pair(
    fake: Faker, start: datetime, days: int, pattern_index: int
) -> tuple[dict, dict]:
    """One recurring cross-org event: same drone type near Org A, then near
    Org B 20-40 minutes later. This is what grid-cell/time-bucket
    correlation in the Pattern Hub should be able to surface."""
    base_day = start + timedelta(days=random.uniform(0, days))  # nosec B311
    # Keep it in a plausible "active hours" window for a believable demo.
    hour = random.randint(6, 22)  # nosec B311
    t_a = base_day.replace(
        hour=hour, minute=random.randint(0, 59), second=0, microsecond=0  # nosec B311
    )
    t_b = t_a + timedelta(minutes=random.randint(20, 40))  # nosec B311

    home_a, home_b = ORG_HOMES["org-a"], ORG_HOMES["org-b"]
    lat_a, lon_a = jitter_coord(home_a["lat"], home_a["lon"], spread_deg=PATTERN_SPREAD_DEG)
    lat_b, lon_b = jitter_coord(home_b["lat"], home_b["lon"], spread_deg=PATTERN_SPREAD_DEG)

    tag = f"seeded-pattern-{pattern_index}"
    record_a = {
        "org_id": "org-a",
        "raw_lat": lat_a,
        "raw_lon": lon_a,
        "raw_timestamp": t_a.isoformat(),
        "drone_type": PATTERN_DRONE_TYPE,
        "reporter_id": f"reporter-{fake.unique.random_int(min=1000, max=9999)}",
        "description": "Recurring quadcopter sighting near site perimeter.",
        "pattern_tag": tag,
    }
    record_b = {
        "org_id": "org-b",
        "raw_lat": lat_b,
        "raw_lon": lon_b,
        "raw_timestamp": t_b.isoformat(),
        "drone_type": PATTERN_DRONE_TYPE,
        "reporter_id": f"reporter-{fake.unique.random_int(min=1000, max=9999)}",
        "description": "Recurring quadcopter sighting near substation access road.",
        "pattern_tag": tag,
    }
    return record_a, record_b


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261206)
    parser.add_argument("--days", type=int, default=21, help="Window the data spans")
    parser.add_argument("--noise-per-org", type=int, default=150)
    parser.add_argument("--pattern-count", type=int, default=10, help="Seeded recurring events")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "data"))
    args = parser.parse_args()

    random.seed(args.seed)
    fake = Faker()
    Faker.seed(args.seed)

    start = datetime.now(timezone.utc) - timedelta(days=args.days)

    org_a_records: list[dict] = [
        make_noise_record(fake, "org-a", start, args.days) for _ in range(args.noise_per_org)
    ]
    org_b_records: list[dict] = [
        make_noise_record(fake, "org-b", start, args.days) for _ in range(args.noise_per_org)
    ]

    pattern_pairs = [
        make_pattern_pair(fake, start, args.days, i) for i in range(args.pattern_count)
    ]
    for rec_a, rec_b in pattern_pairs:
        org_a_records.append(rec_a)
        org_b_records.append(rec_b)

    org_a_records.sort(key=lambda r: r["raw_timestamp"])
    org_b_records.sort(key=lambda r: r["raw_timestamp"])

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "synthetic_org_a.json").write_text(json.dumps(org_a_records, indent=2))
    (out_dir / "synthetic_org_b.json").write_text(json.dumps(org_b_records, indent=2))

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "window_days": args.days,
        "noise_per_org": args.noise_per_org,
        "pattern_count": args.pattern_count,
        "pattern_drone_type": PATTERN_DRONE_TYPE,
        "noise_spread_deg": NOISE_SPREAD_DEG,
        "pattern_spread_deg": PATTERN_SPREAD_DEG,
        "org_homes": ORG_HOMES,
        "note": (
            "Records tagged with the same pattern_tag form one seeded "
            "cross-org event (Org A sighting followed 20-40 min later by an "
            "Org B sighting of the same drone_type). The 'pattern_tag' "
            "field is generator-only metadata and is dropped by the "
            "ingestion API's schema, not part of the raw sighting schema."
        ),
    }
    (out_dir / "synthetic_data_manifest.json").write_text(json.dumps(manifest, indent=2))

    print(f"Wrote {len(org_a_records)} records to {out_dir / 'synthetic_org_a.json'}")
    print(f"Wrote {len(org_b_records)} records to {out_dir / 'synthetic_org_b.json'}")
    print(f"Wrote manifest to {out_dir / 'synthetic_data_manifest.json'}")
    print(f"Seeded {args.pattern_count} cross-org pattern pairs for the Hub demo.")


if __name__ == "__main__":
    main()

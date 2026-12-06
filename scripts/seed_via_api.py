#!/usr/bin/env python3
"""POST the generated synthetic data into each org's running ingestion API.

Run generate_synthetic_data.py first. Requires the node services to already
be up (docker-compose up, or run locally, see README.md).

Usage:
    python scripts/seed_via_api.py
    python scripts/seed_via_api.py --org-a-url http://localhost:8001 \
                                    --org-b-url http://localhost:8002
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]

# Fields accepted by SightingIn. `pattern_tag` is generator-only metadata
# and is stripped here rather than relying on server-side schema behavior.
INGEST_FIELDS = {
    "org_id",
    "raw_lat",
    "raw_lon",
    "raw_timestamp",
    "drone_type",
    "reporter_id",
    "description",
}


def seed_one(url: str, data_path: Path) -> None:
    records = json.loads(data_path.read_text())
    ok, failed = 0, 0
    with httpx.Client(timeout=10.0) as client:
        for record in records:
            payload = {k: v for k, v in record.items() if k in INGEST_FIELDS}
            resp = client.post(f"{url}/sightings", json=payload)
            if resp.status_code == 201:
                ok += 1
            else:
                failed += 1
                print(f"[fail] {resp.status_code}: {resp.text}", file=sys.stderr)
    print(f"{data_path.name} -> {url}: {ok} ingested, {failed} failed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org-a-url", default="http://localhost:8001")
    parser.add_argument("--org-b-url", default="http://localhost:8002")
    parser.add_argument("--data-dir", default=str(REPO_ROOT / "data"))
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    seed_one(args.org_a_url, data_dir / "synthetic_org_a.json")
    seed_one(args.org_b_url, data_dir / "synthetic_org_b.json")


if __name__ == "__main__":
    main()

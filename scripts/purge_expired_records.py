#!/usr/bin/env python3
"""Admin-only tool enforcing the Hub's GDPR-aligned retention policy
(docs/policy-rules.md): delete generalized records the Hub has held
longer than its retention window, and record the run in `purge_log`
(app/hub/db.py) so retention is evidenced, not just documented. Never a
public endpoint or a scheduled task inside the Hub service itself - same
"admin tool, run on demand" pattern as scripts/manage_trust_tiers.py and
scripts/manage_ca.py. A real deployment would run this on a cron/
scheduler instead of by hand.

Only ever touches the Hub's own generalized-sightings store, never a
node's raw database: raw retention is a documented, open limitation (see
"Honesty caveats" in docs/threat-model.md), not something this script
papers over.

Usage:
    python scripts/purge_expired_records.py --dry-run
    python scripts/purge_expired_records.py
    python scripts/purge_expired_records.py --retention-days 7
    python scripts/purge_expired_records.py --db-path data/hub/hub.db
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common.config import get_settings  # noqa: E402
from app.hub.db import (  # noqa: E402
    count_generalized_sightings,
    init_db,
    oldest_received_at,
    purge_expired_generalized_sightings,
)


def _default_db_path() -> Path:
    """Matches the Docker Compose demo topology's Hub mount
    (./data/hub:/app/data, DB_PATH=/app/data/hub.db -> host
    data/hub/hub.db), the only topology in this repo with a Hub database
    that persists across restarts. Override with --db-path for a local
    (non-Docker) run, where the Hub's own DB_PATH env var controls this
    instead (see app/common/config.py)."""
    return REPO_ROOT / "data" / "hub" / "hub.db"


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--db-path", default=str(_default_db_path()))
    parser.add_argument(
        "--retention-days",
        type=int,
        default=get_settings().generalized_retention_days,
        help="Defaults to the Hub's own GENERALIZED_RETENTION_DAYS setting",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be purged without deleting anything",
    )
    args = parser.parse_args()

    db_path = Path(args.db_path)
    if not db_path.exists():
        raise SystemExit(f"error: no Hub database at {db_path} (has the Hub ever run?)")

    init_db(db_path)
    before_count = count_generalized_sightings(db_path)
    oldest_before = oldest_received_at(db_path)

    print(f"[{db_path}] retention: {args.retention_days} days")
    print(f"           current records: {before_count}")
    print(f"           oldest received_at: {oldest_before or '(none)'}")

    if args.dry_run:
        print("[dry-run] no records deleted")
        return

    result = purge_expired_generalized_sightings(db_path, args.retention_days)
    print(
        f"[ok] purged {result['purged_count']} record(s) older than "
        f"{result['cutoff']} -> {count_generalized_sightings(db_path)} remaining"
    )


if __name__ == "__main__":
    main()

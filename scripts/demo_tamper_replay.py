#!/usr/bin/env python3
"""Demonstrate the Hub's tamper/replay rejection directly against
`POST /generalized-sightings`, without ad hoc interactive Python.

Mints a short-lived node->Hub JWT the same way a node would
(`app.common.jwt_auth.issue_token_from_file`), reuses one real signed
payload the Hub already accepted from `--org`, and either:

- `--mode tamper`: flips one field (`count`) and reposts it. The
  signature was computed over every other field, so it no longer
  verifies -> the Hub rejects it (401, invalid signature).
- `--mode replay`: reposts the exact same payload unmodified. Its
  `sequence_number` is no greater than the last one the Hub already
  accepted from that org -> the Hub rejects it as a replay.

Requires the Hub and this org's node to already be running, with at
least one `/share` already sent to the Hub for `--org` (e.g.
scripts/share_demo_data.py, or Act 2c in the demo script).

Usage:
    python scripts/demo_tamper_replay.py --org org-a --mode tamper
    python scripts/demo_tamper_replay.py --org org-a --mode replay
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common.jwt_auth import issue_token_from_file  # noqa: E402

# Fields the GeneralizedSighting schema accepts; the Hub's stored row
# carries extra bookkeeping columns (`id`, `received_at`) that were never
# part of the signed payload.
PAYLOAD_FIELDS = {
    "origin_org_id",
    "grid_cell",
    "time_bucket",
    "drone_type",
    "count",
    "generalization_level",
    "issued_at",
    "sequence_number",
    "signature",
}


def fetch_latest_payload(hub_url: str, org_id: str) -> dict:
    resp = httpx.get(
        f"{hub_url.rstrip('/')}/generalized-sightings",
        params={"limit": 100_000},
        timeout=10.0,
    )
    resp.raise_for_status()
    rows = [r for r in resp.json() if r["origin_org_id"] == org_id]
    if not rows:
        raise SystemExit(
            f"no generalized sightings on the Hub yet for {org_id!r}; run a "
            "/share for that org first (scripts/share_demo_data.py, or Act "
            "2c in the demo script)."
        )
    # The row with the highest sequence_number is what the Hub's replay
    # check currently compares against, regardless of fetch order.
    return max(rows, key=lambda r: r["sequence_number"])


def build_payload(row: dict, mode: str) -> dict:
    payload = {k: v for k, v in row.items() if k in PAYLOAD_FIELDS}
    if mode == "tamper":
        payload["count"] = payload["count"] + 1
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--org", default="org-a", help="Org whose already-accepted payload to reuse")
    parser.add_argument("--mode", choices=["tamper", "replay"], required=True)
    parser.add_argument("--hub-url", default="http://localhost:8000")
    parser.add_argument("--keys-dir", default=str(REPO_ROOT / "keys"))
    args = parser.parse_args()

    private_key_path = Path(args.keys_dir) / args.org / "private.pem"
    token = issue_token_from_file(private_key_path, args.org)

    row = fetch_latest_payload(args.hub_url, args.org)
    payload = build_payload(row, args.mode)

    label = (
        "tampered payload (count +1, signature now stale)"
        if args.mode == "tamper"
        else "unmodified replay (stale sequence_number)"
    )
    print(f"[{args.org}] reposting {label} to {args.hub_url}/generalized-sightings")
    print(json.dumps(payload, indent=2, default=str))

    resp = httpx.post(
        f"{args.hub_url.rstrip('/')}/generalized-sightings",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
        timeout=10.0,
    )
    print(f"-> HTTP {resp.status_code}")
    print(resp.text)

    if resp.status_code == 201:
        print(
            "[warn] the Hub accepted this payload; expected a rejection. If "
            f"this is {args.org}'s first /share, run it again first so "
            "there's an already-accepted payload to reuse.",
            file=sys.stderr,
        )
        raise SystemExit(1)


if __name__ == "__main__":
    main()

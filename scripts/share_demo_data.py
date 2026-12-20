#!/usr/bin/env python3
"""Share every sighting each org holds, with the other org as requester,
so the seeded cross-org pattern (scripts/generate_synthetic_data.py)
actually reaches the Hub.

One `POST /share` call per org, with no `sighting_id`/`sighting_ids`:
each org decides what "share everything for pattern-detection" covers on
its own node, since the requester has no legitimate way to know this
org's internal raw-record ids in the first place (see the module
docstring in app/node/sharing.py) - showing "pattern visible on the Hub"
never required curl-ing dozens of sighting ids by hand, it required the
batch/aggregation path that already existed to actually be reachable
without them.

`POST /share` authenticates its caller as the claimed requester org
(docs/threat-model.md T10): this script mints a short-lived JWT with the
requester's own private key (the same one scripts/generate_keys.py wrote
to `keys/<org>/private.pem`) for the call, exactly like a real requester
node would.

Requires the node services to already be up and seeded
(scripts/seed_via_api.py). Safe to re-run: resharing the same raw records
just repeats the same policy decision and generalization, each posted to
the Hub with a fresh sequence number.

Usage:
    python scripts/share_demo_data.py
    python scripts/share_demo_data.py --org-a-url http://localhost:8001 \\
                                       --org-b-url http://localhost:8002 \\
                                       --keys-dir keys
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common.jwt_auth import issue_token_from_file  # noqa: E402

PURPOSE = "pattern-detection"


def share_all(url: str, own_org: str, requester_org: str, keys_dir: Path) -> None:
    requester_token = issue_token_from_file(keys_dir / requester_org / "private.pem", requester_org)
    headers = {"Authorization": f"Bearer {requester_token}"}

    with httpx.Client(timeout=15.0) as client:
        resp = client.post(
            f"{url}/share",
            json={"requester_org_id": requester_org, "purpose": PURPOSE},
            headers=headers,
        )
        if resp.status_code == 200:
            body = resp.json()
            shared = len(body["sighting_ids"])
            if not body["decision"]["allow"]:
                print(f"{own_org}: denied ({body['decision']['rule']})")
            elif body.get("hub_push_ok"):
                print(
                    f"{own_org} -> Hub via requester {requester_org}: "
                    f"{shared} sightings folded into "
                    f"{len(body['generalized_sightings'])} generalized record(s)"
                )
            else:
                print(f"[warn] {own_org}: allowed but Hub push failed", file=sys.stderr)
        elif resp.status_code == 404:
            print(f"{own_org}: nothing to share yet (ingest sightings first)")
        else:
            print(f"[fail] {own_org} -> {resp.status_code}: {resp.text}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--org-a-url", default="http://localhost:8001")
    parser.add_argument("--org-b-url", default="http://localhost:8002")
    parser.add_argument("--keys-dir", default=str(REPO_ROOT / "keys"))
    args = parser.parse_args()
    keys_dir = Path(args.keys_dir)

    share_all(args.org_a_url, "org-a", "org-b", keys_dir)
    share_all(args.org_b_url, "org-b", "org-a", keys_dir)


if __name__ == "__main__":
    main()

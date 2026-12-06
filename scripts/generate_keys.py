#!/usr/bin/env python3
"""Generate a per-org Ed25519 keypair for each simulated node, and simulate
'registering' each public key with the Hub by copying it into
keys/hub/known_keys/.

Run once per org; re-run is safe (it will refuse to overwrite an existing
private key, see app/common/crypto.py).

Usage:
    python scripts/generate_keys.py
    python scripts/generate_keys.py --orgs org-a org-b org-c
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common.crypto import generate_keypair  # noqa: E402

DEFAULT_ORGS = ["org-a", "org-b"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--orgs", nargs="+", default=DEFAULT_ORGS)
    parser.add_argument(
        "--keys-dir",
        default=str(REPO_ROOT / "keys"),
        help="Root directory for all keys (default: ./keys)",
    )
    args = parser.parse_args()

    keys_dir = Path(args.keys_dir)
    known_keys_dir = keys_dir / "hub" / "known_keys"
    known_keys_dir.mkdir(parents=True, exist_ok=True)

    for org in args.orgs:
        org_dir = keys_dir / org
        try:
            priv_path, pub_path = generate_keypair(org_dir)
        except FileExistsError as exc:
            print(f"[skip] {org}: {exc}")
            continue

        registered_copy = known_keys_dir / f"{org}.pub.pem"
        shutil.copy(pub_path, registered_copy)

        print(f"[ok] {org}")
        print(f"       private key: {priv_path} (keep inside this org's boundary)")
        print(f"       public key:  {pub_path}")
        print(f"       registered with hub at: {registered_copy}")

    print(
        "\nDone. Private keys never leave keys/<org>/, only the public key "
        "is copied into keys/hub/known_keys/, simulating Hub registration."
    )


if __name__ == "__main__":
    main()

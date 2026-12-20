#!/usr/bin/env python3
"""CLI wrapper around app.common.audit.verify_chain(): recompute every
hash-chained entry in one or more audit-log SQLite files and report
whether each chain is intact, so the audit-chain demo beat is a single
clean command instead of inline `python3 -c`.

Usage:
    python scripts/verify_audit_chain.py data/org-a-audit.db
    python scripts/verify_audit_chain.py data/org-a-audit.db data/org-b-audit.db
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common.audit import verify_chain  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "db_path", nargs="+", help="One or more audit SQLite files to verify"
    )
    args = parser.parse_args()

    exit_code = 0
    for raw_path in args.db_path:
        path = Path(raw_path)
        if not path.exists():
            print(f"[{path}] not found")
            exit_code = 1
            continue
        valid, broken_seq = verify_chain(path)
        if valid:
            print(f"[{path}] valid")
        else:
            print(f"[{path}] BROKEN at seq={broken_seq}")
            exit_code = 1

    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()

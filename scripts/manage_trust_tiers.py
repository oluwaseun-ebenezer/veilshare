#!/usr/bin/env python3
"""Admin-only tool for editing one node's own trust-tier registry
(config/trust_tiers/<org_id>.json). Never exposed as a public, self-service
endpoint - see docs/policy-rules.md's "Trust tiers" table and threat T5
(policy creep) in docs/threat-model.md. Every change is also written to
that org's own hash-chained audit log (app/common/audit.py), alongside
classification/policy/generalization/send events.

Usage:
    python scripts/manage_trust_tiers.py org-a --set-tier org-b verified-partner
    python scripts/manage_trust_tiers.py org-a --revoke org-b
    python scripts/manage_trust_tiers.py org-a --list
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from app.common import audit  # noqa: E402
from app.policy.trust_registry import VALID_TIERS, load_registry, registry_path  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("org_id", help="Which node's own registry to edit, e.g. org-a")
    parser.add_argument("--config-dir", default=str(REPO_ROOT / "config"))
    parser.add_argument(
        "--audit-db-path",
        default=None,
        help="Defaults to data/<org_id>-audit.db, matching the running node's own audit log",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--set-tier",
        nargs=2,
        metavar=("REQUESTER_ORG_ID", "TIER"),
        help=f"Grant REQUESTER_ORG_ID one of {sorted(VALID_TIERS)}",
    )
    group.add_argument("--revoke", metavar="REQUESTER_ORG_ID")
    group.add_argument("--list", action="store_true")
    args = parser.parse_args()

    path = registry_path(Path(args.config_dir), args.org_id)
    registry = load_registry(path)

    if args.list:
        print(json.dumps(registry, indent=2, sort_keys=True))
        return

    if args.set_tier:
        requester_org_id, tier = args.set_tier
        if tier not in VALID_TIERS:
            parser.error(f"tier must be one of {sorted(VALID_TIERS)}, got {tier!r}")
        registry[requester_org_id] = tier
        action = f"set {requester_org_id} -> {tier}"
        audit_event = {"action": "set_tier", "requester_org_id": requester_org_id, "tier": tier}
    else:
        registry.pop(args.revoke, None)
        action = f"revoked {args.revoke}"
        audit_event = {"action": "revoke", "requester_org_id": args.revoke}

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2, sort_keys=True) + "\n")

    audit_db_path = Path(args.audit_db_path) if args.audit_db_path else (REPO_ROOT / "data" / f"{args.org_id}-audit.db")
    audit.append_entry(audit_db_path, audit.REGISTRY_CHANGE, audit_event)

    print(f"[{args.org_id}] {action} -> {path}")


if __name__ == "__main__":
    main()

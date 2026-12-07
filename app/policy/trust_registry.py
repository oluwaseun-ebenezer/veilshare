"""Per-node trust-tier registry: which trust tier *this* node grants each
requester org (`config/trust_tiers/<org_id>.json`, `requester_org_id ->
trust_tier`).

Per-node, not shared infrastructure: org-a's registry is mounted
read-only into only org-a's container, org-b never sees it (see
docs/deployment-model.md). Changed only by
`scripts/manage_trust_tiers.py`, never a public, self-service endpoint.
"""
from __future__ import annotations

import json
from pathlib import Path

UNTRUSTED = "untrusted"
VALID_TIERS = {"verified-partner", "basic", UNTRUSTED}


def registry_path(config_dir: Path, org_id: str) -> Path:
    return config_dir / "trust_tiers" / f"{org_id}.json"


def load_registry(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    return json.loads(path.read_text())


def lookup_trust_tier(path: Path, requester_org_id: str) -> str:
    """Trust tier this node grants `requester_org_id`.

    Unregistered requesters default to `untrusted` (docs/policy-rules.md),
    which the policy engine then denies by default.
    """
    registry = load_registry(path)
    return registry.get(requester_org_id, UNTRUSTED)

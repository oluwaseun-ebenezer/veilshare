"""Shared configuration for Veilshare node and hub services.

Every setting is read from the environment so the same Docker image can run
as Org A, Org B, or the Hub, distinguished only by env vars (see
docker-compose.yml), without baking org identity into the code.
"""
from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # "org-a", "org-b" for node services; "hub" for the Pattern Hub.
    org_id: str = "org-a"

    # "node" or "hub": selects which FastAPI app a shared entrypoint runs.
    service_role: str = "node"

    # SQLite file for this service. Defaults to data/<org_id>.db so each
    # simulated org/hub gets its own isolated store; raw data never
    # touches the shared Hub's database.
    db_path: str = ""

    # Hash-chained audit log, kept in its own SQLite file so it's never
    # confused with (or dropped alongside) the raw sightings table.
    audit_db_path: str = ""

    # Intentional (Bandit B104): each service runs inside its own Docker
    # container/process on an isolated demo network, not directly on a
    # host with other tenants. Binding all interfaces inside the
    # container is required for docker-compose port mapping to work at
    # all. Not a production posture statement.
    host: str = "0.0.0.0"  # nosec B104
    port: int = 8000

    # Directory holding this org's own keypair and (for the hub) every
    # registered org's public key. Kept out of version control.
    keys_dir: str = "keys"

    # This node's own OPA sidecar (e.g. http://org-a-opa:8181 in
    # docker-compose.yml). Never a shared OPA instance between orgs.
    opa_url: str = "http://localhost:8181"

    # Directory holding this node's own trust-tier registry
    # (config/trust_tiers/<org_id>.json). Per-node, not shared.
    config_dir: str = "config"

    # Base URL of the shared Pattern Hub, for node -> Hub calls (generalized
    # payload submission, audit-anchor posting).
    hub_url: str = "http://localhost:8000"

    # Hub only: how long a generalized record stays before
    # scripts/purge_expired_records.py considers it expired (GDPR-aligned
    # retention, docs/policy-rules.md). Meaningless for a node, which
    # keeps no generalized store of its own.
    generalized_retention_days: int = 30

    def resolved_db_path(self) -> Path:
        if self.db_path:
            return Path(self.db_path)
        return REPO_ROOT / "data" / f"{self.org_id}.db"

    def resolved_audit_db_path(self) -> Path:
        if self.audit_db_path:
            return Path(self.audit_db_path)
        return REPO_ROOT / "data" / f"{self.org_id}-audit.db"

    def resolved_keys_dir(self) -> Path:
        return REPO_ROOT / self.keys_dir

    def resolved_config_dir(self) -> Path:
        return REPO_ROOT / self.config_dir

    def resolved_private_key_path(self) -> Path:
        return self.resolved_keys_dir() / self.org_id / "private.pem"


def get_settings() -> Settings:
    return Settings()

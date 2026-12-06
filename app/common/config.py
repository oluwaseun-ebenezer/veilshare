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

    def resolved_db_path(self) -> Path:
        if self.db_path:
            return Path(self.db_path)
        return REPO_ROOT / "data" / f"{self.org_id}.db"

    def resolved_keys_dir(self) -> Path:
        return REPO_ROOT / self.keys_dir


def get_settings() -> Settings:
    return Settings()

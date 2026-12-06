"""Pattern Hub: skeleton.

The Hub process exists, is wired into docker-compose, and exposes a health
check plus a list of registered org public keys. Signature and
sequence-number verification, generalized-record storage, cross-node
correlation, and the central audit log are not yet implemented.
"""
from __future__ import annotations

from fastapi import FastAPI

from app.common.config import get_settings

settings = get_settings()

app = FastAPI(
    title="Veilshare Pattern Hub",
    description=(
        "Receives only generalized, signed views from registered nodes. "
        "Currently a skeleton: health check + registered-key visibility only."
    ),
    version="0.1.0",
)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "role": "hub"}


@app.get("/registered-keys")
def registered_keys() -> dict:
    """List orgs whose public key the Hub has on file.

    Reads whatever `scripts/generate_keys.py` copied into
    keys/hub/known_keys/, proof that each node has its own keypair and the
    Hub can see (not hold) the private half of nobody's key.
    """
    known_keys_dir = settings.resolved_keys_dir() / "hub" / "known_keys"
    if not known_keys_dir.exists():
        return {"registered_orgs": []}
    return {
        "registered_orgs": sorted(
            p.stem for p in known_keys_dir.glob("*.pub.pem")
        )
    }

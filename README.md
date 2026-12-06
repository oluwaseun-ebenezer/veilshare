# Veilshare

Privacy-preserving sharing of drone-sighting patterns across civilian
organizations: each "node" keeps its raw data local and only ever shares a
generalized, policy-approved, signed view with a shared Pattern Hub.

## Status

**Implemented:**
- Two simulated org nodes (Org A, Org B) and a Pattern Hub, built from one
  Docker image, distinguished by env vars.
- Raw sighting **ingestion** API per node (`POST /sightings`), with its own
  isolated SQLite store. Nothing is classified, policy-evaluated,
  generalized, signed, or shared between nodes yet.
- Per-org Ed25519 keypair generation, with the public key "registered"
  with the Hub (`GET /registered-keys`).
- A synthetic sighting dataset with a seeded cross-org pattern, for later
  pattern-detection testing.
- Threat model, policy-rule design, and the sighting schema ([docs/](docs/)).

**Not yet implemented:**
- Sensitivity classification of raw reports.
- Policy engine (OPA or equivalent) enforcing [docs/policy-rules.md](docs/policy-rules.md).
- Generalization/masking (grid-cell snap, time bucket, identity strip,
  aggregation) and the Pattern Hub's cross-node correlation.
- Hash-chained audit log with chain-head anchoring to the Hub.
- Payload signing ([app/common/crypto.py](app/common/crypto.py) has the primitives) and
  sequence-number replay protection.
- Node↔Hub authentication.
- Visualization.

## Repo layout

```
app/
  common/        config, Pydantic models, SQLite storage, Ed25519 crypto
  node/          FastAPI app: raw sighting ingestion (Org A / Org B)
  hub/           FastAPI app: health + registered-keys endpoint
docs/
  threat-model.md       assets, trust boundaries, threats and mitigations
  deployment-model.md   demo topology vs. a real multi-party deployment
  policy-rules.md       sharing-policy logic (trust tier / purpose / data age)
  dataset-schema.md     raw + generalized sighting schema, data dictionary
scripts/
  generate_keys.py            per-org Ed25519 keypair + hub "registration"
  generate_synthetic_data.py  Faker-based synthetic dataset generator
  seed_via_api.py              POSTs generated data into running node APIs
tests/           pytest: ingestion endpoint + crypto round-trip
data/            synthetic_*.json (committed); org-a/, org-b/ hold each
                 node's own *.db (gitignored, runtime only), bind-mounted
                 into only that node's container
keys/            generated keypairs (gitignored, never committed), one
                 subdirectory per org/hub, bind-mounted per service
```

## Setup

```bash
python3 -m venv .venv
# if that fails with an ensurepip error (common on Debian/Ubuntu without
# python3-venv installed), use virtualenv instead:
#   pip3 install --user virtualenv && python3 -m virtualenv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt   # runtime deps + scripts + tests
```

[requirements.txt](requirements.txt) alone (no dev tools) is what the Docker image installs.

## Quickstart

### Option A: Docker Compose (recommended)

Each container runs as a fixed non-root uid/gid (1000:1000 by default, see
[Dockerfile](Dockerfile)), writing into per-service bind mounts under
`./keys/<org>` and `./data/<org>` (see [docker-compose.yml](docker-compose.yml)).
If your host user's uid/gid isn't 1000, either `chown -R <uid>:<gid> keys/
data/` after step 1/2 below, or rebuild with
`docker compose build --build-arg APP_UID=$(id -u) --build-arg APP_GID=$(id -g)`.

```bash
# 1. Generate per-org keypairs (writes to ./keys, gitignored)
python3 scripts/generate_keys.py

# 2. Generate the synthetic dataset (writes to ./data, committed)
python3 scripts/generate_synthetic_data.py

# 3. Build and start Org A, Org B, and the Hub
docker compose up --build -d

# 4. Check health
curl http://localhost:8001/health   # org-a
curl http://localhost:8002/health   # org-b
curl http://localhost:8000/health   # hub
curl http://localhost:8000/registered-keys

# 5. Seed the synthetic data through the real ingestion API
python3 scripts/seed_via_api.py

# 6. Inspect what landed
curl http://localhost:8001/sightings?limit=5

docker compose down
```

### Option B: local processes (no Docker)

```bash
python scripts/generate_keys.py
python scripts/generate_synthetic_data.py

# Terminal 1
ORG_ID=org-a SERVICE_ROLE=node PORT=8001 uvicorn app.node.main:app --port 8001
# Terminal 2
ORG_ID=org-b SERVICE_ROLE=node PORT=8002 uvicorn app.node.main:app --port 8002
# Terminal 3
SERVICE_ROLE=hub PORT=8000 uvicorn app.hub.main:app --port 8000

# Terminal 4
python scripts/seed_via_api.py
```

## Tests

```bash
pytest -q
```

## Next

1. Classification engine (sensitivity tagging of raw reports).
2. Policy engine implementing [docs/policy-rules.md](docs/policy-rules.md), wired into a new
   sharing endpoint.
3. Generalization/masking + the Pattern Hub's aggregation/query endpoint.
4. Hash-chained audit log + chain-head anchoring to the Hub; node↔Hub
   authentication.
5. Per-org payload signing ([app/common/crypto.py](app/common/crypto.py)) + sequence-number
   replay checks on the Hub.

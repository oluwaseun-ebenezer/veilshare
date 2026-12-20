# Veilshare

Privacy-preserving sharing of drone-sighting patterns across civilian
organizations: each "node" keeps its raw data local and only ever shares a
generalized, policy-approved, signed view with a shared Pattern Hub.

## Status

**Implemented:**
- Two simulated org nodes (Org A, Org B) and a Pattern Hub, built from one
  Docker image, distinguished by env vars.
- Raw sighting **ingestion** API per node (`POST /sightings`), with its own
  isolated SQLite store, classifying each report's sensitivity at write
  time ([app/common/classification.py](app/common/classification.py)).
- Per-org Ed25519 keypair generation, with the public key "registered"
  with the Hub (`GET /registered-keys`).
- **Policy engine**: a per-node OPA sidecar evaluating
  [policies/sharing.rego](policies/sharing.rego) against each node's own
  trust-tier registry (`config/trust_tiers/<org_id>.json`, managed by
  [scripts/manage_trust_tiers.py](scripts/manage_trust_tiers.py)), wired into
  `POST /share`. Verified against the full decision table in
  [docs/policy-rules.md](docs/policy-rules.md) by `opa test`
  ([policies/sharing_test.rego](policies/sharing_test.rego)); the
  Python/YAML fallback described in [docs/policy-rules.md](docs/policy-rules.md)
  was not needed.
- **Generalization/masking** ([app/common/generalization.py](app/common/generalization.py)):
  grid-cell snap, time-bucket floor, identity stripping, count aggregation,
  applied at the policy-granted level inside `POST /share`. Normally
  called with neither `sighting_id` nor `sighting_ids`: a requester has no
  legitimate way to know this node's own internal record ids, so omitting
  both means "share everything this node currently holds" - this node's
  own choice, not the requester's (see the module docstring in
  [app/node/sharing.py](app/node/sharing.py)). Either field remains, for
  an operator or test to target specific records. Matching records in the
  same bucket are folded into one `count > 1` record, not shared as
  separate rows.
- **GDPR-aligned retention** ([app/hub/db.py](app/hub/db.py),
  [scripts/purge_expired_records.py](scripts/purge_expired_records.py)):
  the Hub purges a generalized record once it's older than
  `generalized_retention_days` (default 30), counted from when the Hub
  received it. Admin-run, same pattern as the trust-tier and CA tools
  below, never a scheduled task inside the Hub service itself. Every run
  is logged and visible at `GET /retention/status`. A node's own raw
  store still has no retention path - see
  [docs/threat-model.md](docs/threat-model.md)'s honesty caveats.
- **Pattern Hub**: `POST /generalized-sightings` (own SQLite store, no
  raw-capable columns) and `GET /patterns`
  ([app/hub/patterns.py](app/hub/patterns.py)), four explainable
  correlation signals: 2+ orgs in the same grid cell/time bucket
  (`multi_org`); a grid cell recurring over time (`recurring_time_bucket`);
  the same drone type reported by 2+ orgs in *different* cells close
  enough in time to be the same object moving between sites
  (`cross_org_temporal`) - the actual "same drone, multiple sites"
  scenario, since two fixed-site orgs are rarely ever in the same ~1km
  cell; and that site pair recurring 2+ times (`cross_org_recurring`),
  the signal worth trusting, since a single `cross_org_temporal` match
  can be coincidental at this proof-of-concept's data scale.
- **Hash-chained audit log** ([app/common/audit.py](app/common/audit.py)) per
  node, covering every classification/policy/generalization/send event,
  with the chain head anchored to the Hub on every `/share` call
  (`POST`/`GET /audit/anchors/{org_id}`).
- **Node↔Hub authentication**: short-lived, per-org EdDSA JWTs
  ([app/common/jwt_auth.py](app/common/jwt_auth.py)), required on the Hub's
  `/generalized-sightings` and `/audit/anchors` endpoints.
- **Node↔node requester authentication** ([app/node/auth.py](app/node/auth.py)):
  the same per-org JWT + CA-cert check, required on a node's own
  `POST /share`, so `requester_org_id` is a verified identity, not a
  self-declared body field (the Hub's read endpoints stay open by
  deliberate choice, see [docs/threat-model.md](docs/threat-model.md)).
- **Payload signing + replay protection**
  ([app/common/signing.py](app/common/signing.py)): each generalized payload
  is Ed25519-signed and carries a per-org monotonic `sequence_number`; the
  Hub rejects unsigned, mis-signed, or non-increasing-sequence payloads.
- **Minimal internal CA** ([app/policy/cert_registry.py](app/policy/cert_registry.py),
  [scripts/manage_ca.py](scripts/manage_ca.py)): a passphrase-encrypted
  root keypair issues, renews, and revokes a short-lived, signed cert
  record per org. Wired into the Hub's node auth
  ([app/hub/auth.py](app/hub/auth.py)): a registered, validly-signed key
  is no longer enough on its own, the signing org also needs a
  currently valid cert, so a revoked org stops being trusted immediately,
  without rotating or deleting its key.
- A synthetic sighting dataset with a seeded cross-org pattern.
- Threat model, policy-rule design, and the sighting schema ([docs/](docs/)).
- **Visualization** ([scripts/visualize.py](scripts/visualize.py)): a
  Streamlit map over the Hub's `GET /generalized-sightings` and
  `GET /patterns` - the same data any registered node or reviewer can
  already see, never a node's raw database (origin org id is still
  visible, deliberately - needed for signature verification and
  cross-org correlation; see T1 in
  [docs/threat-model.md](docs/threat-model.md) for what that can still
  reveal). Org and drone-type filters, a time-range slider, a fullscreen
  map toggle, and an audit/signature panel showing a real signed payload
  and each org's anchored chain head. Clicking a pattern in the
  high-confidence or other-flagged list snaps the map to that pattern's
  exact moment and location and draws its connection to any correlated
  site; a "Reset view" button, or clicking the same pattern again, clears
  that and returns to the filtered view. `cross_org_recurring` patterns
  (the trustworthy signal) render as small, fully solid red markers;
  other flagged patterns render amber and half-solid as a weaker signal;
  unflagged markers are a light, thin-bordered org color.

**Not yet implemented:**
- Authentication on a node's own raw ingestion API (`POST /sightings`) -
  see T9 in [docs/threat-model.md](docs/threat-model.md).

## Repo layout

```
app/
  common/        config, Pydantic models, SQLite storage, classification,
                 generalization, Ed25519 crypto + payload signing, JWT auth,
                 hash-chained audit log
  policy/        policy engine interface, OPA HTTP client, trust-tier registry
  node/          FastAPI app: ingestion, POST /share, Hub client
  hub/           FastAPI app: generalized-sightings store, patterns,
                 audit anchors, node auth
policies/
  sharing.rego        sharing-policy decision table (docs/policy-rules.md)
  sharing_test.rego   opa test cases, one per decision-table row
config/
  trust_tiers/<org_id>.json   per-node trust-tier registry (requester -> tier)
docs/
  threat-model.md       assets, trust boundaries, threats and mitigations
  deployment-model.md   demo topology vs. a real multi-party deployment
  policy-rules.md       sharing-policy logic (trust tier / purpose / data age)
  dataset-schema.md     raw + generalized sighting schema, data dictionary
scripts/
  generate_keys.py            per-org Ed25519 keypair + hub "registration"
  generate_synthetic_data.py  Faker-based synthetic dataset generator
  seed_via_api.py              POSTs generated data into running node APIs
  manage_trust_tiers.py        admin-only trust-tier registry editor
  manage_ca.py                  admin-only minimal CA (issue/renew/revoke/
                                list short-lived org cert records)
  purge_expired_records.py      admin-only GDPR retention purge for the
                                Hub's generalized-sightings store
  share_demo_data.py            bulk-shares every seeded sighting so the
                                demo pattern reaches the Hub (see Quickstart)
  verify_audit_chain.py         CLI wrapper around app.common.audit.verify_chain()
  demo_tamper_replay.py         reposts a real signed payload, tampered or
                                unmodified, to demonstrate the Hub's rejection
  visualize.py                  Streamlit map over the Hub's generalized
                                data (see "Visualization" below)
tests/           pytest: one module per component (see `pytest -q` below)
data/            synthetic_*.json (committed); org-a/, org-b/, hub/ each hold
                 that service's own *.db (gitignored, runtime only),
                 bind-mounted into only that service's container
keys/            generated keypairs (gitignored, never committed), one
                 subdirectory per org/hub, bind-mounted per service, plus
                 ca/ (the CA root keypair and per-org cert records, see
                 "Managing the CA" below)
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
[requirements-viz.txt](requirements-viz.txt) adds Streamlit/Folium on top of
[requirements-dev.txt](requirements-dev.txt), needed only for
[scripts/visualize.py](scripts/visualize.py), not for running the
services or test suite.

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

# 2. Generate the CA root keypair, then issue each org a cert record -
# the Hub's /generalized-sightings and /audit/anchors endpoints, and a
# node's own POST /share (step 7), all reject a caller with no valid
# cert, even if its key is registered.
# Prompts for a passphrase, or set VEILSHARE_CA_PASSPHRASE.
python3 scripts/manage_ca.py --init
python3 scripts/manage_ca.py --issue org-a
python3 scripts/manage_ca.py --issue org-b

# 3. Generate the synthetic dataset (writes to ./data, committed)
python3 scripts/generate_synthetic_data.py

# 4. Build and start Org A, Org B, their OPA sidecars, and the Hub
docker compose up --build -d

# 5. Check health
curl http://localhost:8001/health   # org-a
curl http://localhost:8002/health   # org-b
curl http://localhost:8000/health   # hub
curl http://localhost:8000/registered-keys

# 6. Seed the synthetic data through the real ingestion API
python3 scripts/seed_via_api.py

# 7. Ask Org A to share with Org B (policy -> generalize -> sign -> push
# to Hub -> anchor chain head), and inspect the result. POST /share
# authenticates its caller as the org it claims to be in
# requester_org_id (T10 in docs/threat-model.md), so Org B needs its own
# token, minted here with its own private key, same as a real requester.
# No sighting_id is given: Org B has no legitimate way to know Org A's
# internal record ids, so this shares everything Org A currently holds
# (see the module docstring in app/node/sharing.py).
ORG_B_TOKEN=$(python3 -c "
from pathlib import Path
from app.common.jwt_auth import issue_token_from_file
print(issue_token_from_file(Path('keys/org-b/private.pem'), 'org-b'))")
curl -X POST http://localhost:8001/share -H "Authorization: Bearer $ORG_B_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"requester_org_id": "org-b", "purpose": "pattern-detection"}'

curl http://localhost:8000/generalized-sightings
curl http://localhost:8000/patterns
curl http://localhost:8000/audit/anchors/org-a

docker compose down
```

### Option B: local processes (no Docker)

Also run an OPA server per node (download from
[openpolicyagent.org](https://www.openpolicyagent.org/docs/latest/#running-opa),
or reuse the official image with `docker run`):

```bash
python scripts/generate_keys.py
python scripts/manage_ca.py --init
python scripts/manage_ca.py --issue org-a
python scripts/manage_ca.py --issue org-b
python scripts/generate_synthetic_data.py

# Terminal 1: org-a's own OPA sidecar
opa run --server --addr localhost:8181 policies
# Terminal 2
ORG_ID=org-a SERVICE_ROLE=node PORT=8001 OPA_URL=http://localhost:8181 uvicorn app.node.main:app --port 8001
# Terminal 3
ORG_ID=org-b SERVICE_ROLE=node PORT=8002 OPA_URL=http://localhost:8181 uvicorn app.node.main:app --port 8002
# Terminal 4
SERVICE_ROLE=hub PORT=8000 uvicorn app.hub.main:app --port 8000

# Terminal 5
python scripts/seed_via_api.py
```

### Demo helpers

Three small scripts that make the demo flow a one-liner instead of
manual `curl`-ing:

```bash
# One /share call per org (requester token minted from
# keys/<org>/private.pem, no sighting_id needed - see "Generalization/
# masking" above), so the seeded cross-org pattern actually reaches the Hub
python scripts/share_demo_data.py
curl http://localhost:8000/patterns   # cross_org_recurring now present

# Verify a node's own hash-chained audit log is intact
python scripts/verify_audit_chain.py data/org-a/org-a-audit.db

# Demonstrate the Hub's tamper/replay rejection against a real signed
# payload already on the Hub (run share_demo_data.py or step 7 first)
python scripts/demo_tamper_replay.py --org org-a --mode tamper   # -> 401
python scripts/demo_tamper_replay.py --org org-a --mode replay   # -> 409
```

### Managing trust tiers

Each node's own trust-tier registry (`config/trust_tiers/<org_id>.json`) is
edited only by this script, never a public endpoint:

```bash
python scripts/manage_trust_tiers.py org-a --set-tier org-b verified-partner
python scripts/manage_trust_tiers.py org-a --list
python scripts/manage_trust_tiers.py org-a --revoke org-b
```

### Managing the CA

A minimal internal CA ([app/policy/cert_registry.py](app/policy/cert_registry.py))
issues, renews, and revokes a short-lived (14-day default), signed cert
record per org, attesting that org's registered public key is currently
trusted. Admin-run only, same pattern as `manage_trust_tiers.py` above:

```bash
# One-time: generate the CA root keypair. Prompts for a passphrase
# (or reads VEILSHARE_CA_PASSPHRASE) - this is the one key in the repo
# encrypted at rest for real; see scripts/manage_ca.py for why.
python scripts/manage_ca.py --init

python scripts/manage_ca.py --issue org-a
python scripts/manage_ca.py --renew org-a
python scripts/manage_ca.py --revoke org-a
python scripts/manage_ca.py --list
```

### Managing retention (GDPR)

The Hub's own retention purge, admin-run only, same pattern as the two
tools above:

```bash
python scripts/purge_expired_records.py --dry-run
python scripts/purge_expired_records.py
python scripts/purge_expired_records.py --retention-days 7
curl http://localhost:8000/retention/status
```

### Visualization

A Streamlit map over whatever the Hub has received so far (run after
seeding and sharing some sightings, Option A or B above):

```bash
pip install -r requirements-viz.txt
HUB_URL=http://localhost:8000 streamlit run scripts/visualize.py
```

One marker per generalized record (grid cell, colored by origin org;
red/amber for flagged patterns), org/drone-type/time-range filters,
tabbed high-confidence vs. other-flagged pattern lists where clicking a
pattern snaps the map to it and draws its correlated connections, an
audit/signature panel, and a sortable table of every generalized record
currently on the Hub. The Pattern Hub URL field lives behind the
sidebar's "Advanced" section.

## Tests

```bash
pytest -q

# Policy decision-table correctness (requires the opa binary or Docker):
docker run --rm -v "$(pwd)/policies:/policies:ro" openpolicyagent/opa:latest-static test /policies -v
```

## Next

1. Submission write-up, architecture diagram, demo video.

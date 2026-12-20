# Veilshare: Threat Model

System: Veilshare, a small network of simulated civilian-organization
"nodes" (Org A, Org B) that ingest raw drone-sighting reports locally, and a
shared "Pattern Hub" that only ever receives generalized, signed, policy-
approved views of those reports. This is the baseline against which the
policy, generalization, signing, and audit-log implementation is built and
tested.

Out of scope for this proof of concept: real drone sensor integration, real
partner data/organizations, a production PKI, more than 2-3 simulated
nodes.

## Assets

| Asset | Description | Sensitivity |
|---|---|---|
| Raw sighting record | Exact GPS, exact timestamp, drone descriptor, reporter id, free-text notes | High |
| Generalized sighting view | Grid-cell GPS, time-bucketed timestamp, aggregate counts, no reporter identity | Low (by design) |
| Org identity / reporter identity | Who observed/reported a sighting | High |
| Per-org private signing key (Ed25519) | Used to sign outgoing generalized payloads | High |
| Per-org JWT signing key | Used for node-Hub authentication | High |
| CA root private key (Ed25519) | Signs/issues the cert records that back the per-org key trust decision | High |
| Audit log (per node) | Hash-chained record of requests and policy decisions | Medium: integrity-critical, not confidentiality-critical |
| Policy files (`.rego` / fallback YAML) | Sharing rules | Medium: integrity-critical (tampering changes what's shared) |
| Pattern Hub generalized store | Aggregated cross-node view | Low per-record, but valuable in aggregate |

## Trust boundaries

1. **Within a node** (Org A, Org B): raw ingestion, classification, policy
   evaluation, generalization, signing, and the local audit log all happen
   inside this boundary. Nothing here is trusted by any other party.
2. **Node to Hub channel**: authenticated with per-org asymmetric JWTs;
   payload integrity independently verified via per-org Ed25519 signatures.
   No shared secret crosses this boundary.
3. **Hub**: trusted to verify signatures/sequence numbers, store only
   generalized data, and serve the central audit/compliance log read-only.
   The Hub is explicitly *not* trusted with raw data; its schema cannot
   hold raw/high-sensitivity fields at all.
4. **Reporter/sensor to node ingestion** (`POST /sightings`): whatever
   submits a raw sighting to a node's own ingestion API. Not trusted today;
   see T9. See also [deployment-model.md](deployment-model.md) for how this
   boundary maps onto the demo vs. a real deployment.
5. **Node to node** (`POST /share`): whatever calls another node's own
   `/share` endpoint, claiming to be a specific requester org. The
   pull model (a requester "asks" for a generalized view) only holds if
   the asker's identity is verified; see T10. Authenticated the same way
   as boundary 2 (per-org JWT, verified against a registered public key
   and a currently valid CA cert record) - `requester_org_id` in the
   request body must match the caller's verified identity, or the
   request is rejected.

## Threats and mitigations

| # | Threat | STRIDE category | Affected asset | Mitigation in Veilshare | Residual risk |
|---|---|---|---|---|---|
| T1 | A receiving org re-identifies the reporting org or individual from a "generalized" report | Information disclosure | Reporter/org identity | Identity stripped before generalization; k-anonymity-style bucketing (grid cell + time bucket), not simple field hiding | **Documented, not solved:** geography alone can still leak org identity. A grid cell matching a known fixed-site org's coordinates (e.g. an airport) is attributable regardless of field redaction. |
| T2 | A malicious or compromised node requests high-sensitivity data it isn't entitled to | Elevation of privilege | Raw sighting data | Policy decision evaluated per-request against trust tier, purpose, and data age; default-deny if no matching policy | Policy correctness depends on test coverage; a buggy policy could still over-grant, mitigated by policy unit tests, not eliminated |
| T3 | Replay or tampering of shared observations to inject false patterns | Tampering / Spoofing | Pattern Hub integrity | Each node signs its generalized payload with a per-org Ed25519 key before sending; Hub verifies the signature and a per-org monotonic sequence number, rejecting unsigned, mis-signed, or out-of-sequence (replayed) payloads | A compromised node's *own* genuine key can still sign malicious-but-plausible data. Signing proves authenticity of origin, not truthfulness of content. Out of scope for this proof of concept. |
| T4 | Audit log itself is altered to hide a policy violation | Repudiation / Tampering | Accountability | Append-only, hash-chained log; chain-head periodically anchored to the Hub so a compromised node can't silently regenerate its entire chain undetected | Anchoring interval creates a window; tampering between anchors is detectable only at the next anchor, not instantly |
| T5 | Over-sharing creep: policies loosened informally over time without review | Elevation of privilege (process) | Data minimization guarantee | Policies are code (`.rego`), version-controlled; every change visible in repo history | Process control, not a technical control; relies on actually reviewing diffs |
| T6 | Centralized Pattern Hub becomes a single point of compromise, exposing all generalized data at once | Information disclosure | Confidentiality at scale | Hub only ever receives already-generalized data, so a Hub breach cannot expose raw sensitive data by design | A Hub breach can still expose the *pattern* (which is the Hub's purpose) and traffic metadata (which org talked to the Hub when) |
| T7 | Denial of service against a node or the Hub disrupts pattern detection during an active incident | Denial of service | Availability | Out of scope for this proof of concept, noted as a limitation, not mitigated | Explicitly unmitigated; would need rate limiting / redundancy in a real deployment |
| T8 (root key) | The minimal internal CA's root signing key is stolen (laptop/demo environment compromise) | Spoofing | CA root Ed25519 key (`keys/ca/`) | Generated once, stored outside the repo (gitignored); genuinely passphrase-encrypted at rest (`cryptography`'s `BestAvailableEncryption`), decrypted only inside [scripts/manage_ca.py](../scripts/manage_ca.py), a human-run admin tool, never a long-running service - see "The root-key vs. org-key asymmetry" below | No HSM/KMS integration; passphrase strength and handling are the operator's responsibility, future work for a real deployment |
| T8 (org key) | A node's own private signing key is stolen (laptop/demo environment compromise) | Spoofing | Per-org Ed25519 / JWT keys | Keys generated once per org, stored outside the repo (`keys/`, gitignored); no key material committed to version control. A stolen key can now be revoked via the CA (`scripts/manage_ca.py --revoke`), cutting the org's trust immediately without needing to rotate the key itself | Still stored **unencrypted at rest**, deliberately, not an oversight: these keys are loaded automatically by long-running containers at startup, with nobody present to supply a passphrase safely - see "The root-key vs. org-key asymmetry" below. Revocation closes the "still trusted after compromise" gap; it does not make the key itself harder to steal |
| T9 | Unauthenticated party injects false raw sightings via a node's ingestion API | Spoofing / Tampering | Raw sighting record | None. `POST /sightings` has no auth; anything that can reach a node's port (8001/8002 in the demo) can submit sightings as that org | **Unmitigated, out of scope for this proof of concept** (no real sensor integration exists to authenticate). Also means [scripts/seed_via_api.py](../scripts/seed_via_api.py) would need a real credential before it could safely target anything other than `localhost` |
| T10 | An unauthenticated caller forges a trusted requester's identity when asking a node to share (`requester_org_id` in `POST /share` was a self-declared body field, not verified) | Spoofing | Policy-gated generalization level; Pattern Hub generalized store | `POST /share` requires a per-org JWT, verified the same way as boundary 2 (registered public key, currently valid CA cert); the requester's identity comes from the verified token's `sub` claim, and a mismatch against the request body's `requester_org_id` is rejected (403) - mirroring the Hub's own `origin_org_id` check in `POST /generalized-sightings` | The Hub's `GET /generalized-sightings` and `GET /patterns` remain unauthenticated reads, by deliberate choice - see "Why the Hub's read endpoints stay open" below. A revoked org immediately loses the ability to request *and* to submit, since both checks share the same CA state |

## The root-key vs. org-key asymmetry

T8 is split above into a root-key row (genuinely mitigated) and an
org-key row (still an honest, unmitigated limitation) deliberately, not
inconsistently:

- The CA root key is operated by a human
  ([scripts/manage_ca.py](../scripts/manage_ca.py), run on demand) -
  someone is present to type a passphrase.
- Org/service keys are loaded automatically by long-running containers at
  startup (`org-a`, `org-b`, the Hub) - nothing is present to supply a
  passphrase safely. "Fixing" this without real secrets infrastructure
  (Vault, a cloud KMS, an orchestrator's native secrets support) would
  just move the plaintext secret from a key file to a plaintext
  environment variable in [../docker-compose.yml](../docker-compose.yml),
  not a security improvement.

## Why the Hub's read endpoints stay open

`GET /generalized-sightings` and `GET /patterns` require no auth, even
though the Hub's write endpoints and a node's `POST /share` both do
(T10). Deliberate, not an oversight:

- This proof of concept's deployment model is a closed federation of
  known, pre-vetted orgs (see
  [deployment-model.md](deployment-model.md)), and both of these
  endpoints exist specifically so every member of that federation
  (and a human reviewer running [../scripts/visualize.py](../scripts/visualize.py))
  can see the cross-org pattern - that is the Hub's entire purpose, not
  a side effect to lock down.
- Everything these endpoints can return is already generalized data,
  "Low (by design)" in the assets table above: no exact GPS, timestamp,
  or reporter identity is representable in the stored schema at all
  (see [../app/hub/db.py](../app/hub/db.py)).
- Locking these down would require every reader - including
  [../scripts/visualize.py](../scripts/visualize.py), run by an analyst,
  not a registered node - to hold a registered org's private key, which
  doesn't fit who actually needs read access.

The residual risk this accepts: anyone who can reach the Hub's port can
read every generalized record and pattern ever shared, not just the ones
relevant to them. What T10 actually closes is the more serious gap - a
forged identity causing a *finer-than-policy-intended* generalization
level to be minted and pushed in the first place, not read access to data
that was already meant to be shared at that level.

## Honesty caveats

- With only 2-3 simulated orgs and synthetic data, Veilshare **cannot claim
  a rigorous k-anonymity guarantee**: there isn't enough population size
  for that to be statistically meaningful.
- Geographic generalization alone **does not prevent re-identification**
  when the generalizing org is a known, fixed-site entity (T1). This is a
  limitation of the mechanism, stated explicitly rather than implied away.
- This is a **proof-of-concept of the mechanism** (classification, policy,
  generalization, signing, audit), not a production-grade anonymity or
  availability guarantee.
- Raw sighting data has **no retention or purge path** once ingested: the
  data-age rule in [policy-rules.md](policy-rules.md) coarsens what a node
  *shares* as data ages, but [../app/common/db.py](../app/common/db.py)
  has no delete path for a node's own local raw store. Unbounded local
  retention is a known limitation, not addressed in this proof of
  concept. **This is deliberately narrower than the Hub's own retention**
  (below): the Hub purges what it was *given*; a node's own raw store is
  out of scope for the same reason T9 is - this proof of concept has no
  real sensor integration, so there's no realistic volume or governance
  model for raw retention to be built against yet.

## Where mitigations are implemented

- T2: policy design (trust tier, purpose, data age to generalization
  level), see [policy-rules.md](policy-rules.md). Implemented: per-node OPA
  sidecar evaluating [../policies/sharing.rego](../policies/sharing.rego)
  (verified against the full decision table by `opa test`, see
  [../policies/sharing_test.rego](../policies/sharing_test.rego)), wired into
  each node's `POST /share`.
- T3: per-org Ed25519 payload signing and sequence numbers on the Hub.
  Implemented in [../app/common/signing.py](../app/common/signing.py) and
  [../app/common/db.py](../app/common/db.py) (`next_sequence_number`); the
  Hub's `POST /generalized-sightings` rejects unsigned, mis-signed, or
  non-increasing-sequence payloads before storing anything.
- T4: hash-chained audit log and periodic chain-head anchoring to the Hub.
  Implemented in [../app/common/audit.py](../app/common/audit.py)
  (classification/policy/generalization/send events) and
  [../app/hub/audit_store.py](../app/hub/audit_store.py) (per-org anchor
  history), anchored on every `/share` call.
- T1: generalization logic (grid snap, time bucket, identity strip,
  aggregation). Implemented in
  [../app/common/generalization.py](../app/common/generalization.py); the
  geographic-inference limitation itself has no technical fix and must be
  stated plainly wherever this system is described.
- T9: not mitigated; no real sensor integration is in scope for this
  proof of concept, so this stays a documented, unmitigated limitation.
- T10: per-org JWT requester authentication on `POST /share`.
  Implemented in [../app/node/auth.py](../app/node/auth.py), sharing its
  verification logic with the Hub's own node auth via
  [../app/common/node_auth.py](../app/common/node_auth.py) - the same
  registered-key + CA-cert check in one place, not two copies that could
  drift apart.
- T8 (root key): passphrase-encrypted at rest for real, decrypted only
  inside the human-run [../scripts/manage_ca.py](../scripts/manage_ca.py).
  Implemented in [../app/common/crypto.py](../app/common/crypto.py)
  (`generate_keypair`/`load_private_key` passphrase support) and
  [../app/policy/cert_registry.py](../app/policy/cert_registry.py)
  (cert issuance/renewal/revocation/verification). T8 (org key)'s
  revocation gap is also closed by the same CA, wired into the Hub's
  node auth ([../app/hub/auth.py](../app/hub/auth.py)): a revoked org's
  key stops being trusted even though the key material itself is
  unchanged.

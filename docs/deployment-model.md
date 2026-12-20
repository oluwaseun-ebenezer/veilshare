# Veilshare: Deployment Model

States plainly how the local demo topology relates to a real deployment,
so neither is mistaken for the other. Cross-linked from
[threat-model.md](threat-model.md)'s trust-boundary section.

## Demo topology (this repo, [docker-compose.yml](../docker-compose.yml))

Five containers on one host, one Docker Compose project, for **local
development and demonstration only**: `org-a`, `org-b`, and `hub` (one
Docker image, distinguished by env vars), plus `org-a-opa` and `org-b-opa`
(official OPA image, one per node). Per-service bind mounts keep each
container's own key, trust-tier registry, and database file scoped to
that service (see trust boundary 1 in [threat-model.md](threat-model.md)):
`org-a-opa` is reachable only from `org-a`, never from `org-b` or the Hub,
mirroring the "no shared OPA server between orgs" rule in
[policy-rules.md](policy-rules.md). All five still run on the same
machine, under the same operator, on the same Docker daemon.

## Target topology (a real deployment)

A real deployment is **three independent deployments**: Org A, Org B, and
the Hub, each running its own OPA instance and trust-tier registry
alongside it:

- In its own environment (own host, own cloud account/project, or own
  on-prem network), operated by that party, not shared infrastructure.
- With no shared filesystem, shared Docker daemon, or shared host with any
  other party. Nothing but the network connects them.
- Communicating only over the network, authenticated per trust boundary 2
  in [threat-model.md](threat-model.md) (per-org asymmetric JWTs, per-org
  Ed25519 payload signatures). No shared secret crosses an org boundary.
- Managing its own key material independently. The minimal internal CA
  ([threat-model.md](threat-model.md) T8 (root key)) already demonstrates
  passphrase-encrypted key handling for the one key a human operates on
  demand; org/service keys stay unencrypted by design
  ([threat-model.md](threat-model.md) T8 (org key)), since a real
  deployment would need a KMS-backed key store for those, not a
  passphrase nobody is present to type.
- Running production node-Hub traffic over TLS (or mTLS). This is
  independent of the existing JWT/Ed25519 application-layer mechanisms
  ([threat-model.md](threat-model.md) trust boundary 2): those protect
  authenticity and integrity of a message, not confidentiality of the
  transport it travels over. The demo's plaintext HTTP, inside an
  isolated Docker network, says nothing about what a real deployment over
  the internet needs.

Scaling beyond 2-3 nodes, key/identity management at that scale, and the
governance process for admitting a new org (who sets its trust tier, how
revocation works) are the open questions for getting from the demo
topology to this one. The Pattern Hub's role here, a neutral party that
only ever receives sanitized, generalized data and redistributes pattern
insight back to contributors, is structurally the same model a sector
**ISAC/ISAO** (Information Sharing and Analysis Center/Organization) runs
for critical infrastructure (e.g. Aviation-ISAC, E-ISAC): a real-world
precedent for how the governance process above could actually be run.

## Legal and operational prerequisites for a real deployment

Beyond topology and governance, three things this proof of concept names
as required but does not build:

- **A Data Protection Impact Assessment (DPIA).** Sighting reports carry
  reporter identity and precise location, personal data under GDPR. A
  DPIA (GDPR Art. 35) covering this kind of systematic cross-org
  monitoring is a pre-deployment prerequisite, not an optional add-on.
- **Backup and disaster recovery.** The hash-chained audit log
  ([threat-model.md](threat-model.md) T4) covers security accountability,
  not operational durability; a real deployment needs its own
  backup/restore process for the Hub's data, independent of that
  mechanism.
- **An incident-response process.** A defined process for what happens
  once a key-compromise or policy-bug incident is actually detected (who
  is notified, how affected orgs are informed, how the issue is
  contained) is a prerequisite a real deployment needs and this proof of
  concept does not build.

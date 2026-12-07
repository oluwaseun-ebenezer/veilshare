# Veilshare: Deployment Model

States plainly how the local demo topology relates to a real deployment,
so neither is mistaken for the other. Cross-linked from
[threat-model.md](threat-model.md)'s trust-boundary section.

## Demo topology (this repo, `docker-compose.yml`)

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
- Managing its own key material independently (see T8's residual risk:
  unencrypted keys at rest is acceptable for a local demo, not for a real
  deployment, which needs a passphrase or KMS-backed key store).

Scaling beyond 2-3 nodes, key/identity management at that scale, and the
governance process for admitting a new org (who sets its trust tier, how
revocation works) are the open questions for getting from the demo
topology to this one.

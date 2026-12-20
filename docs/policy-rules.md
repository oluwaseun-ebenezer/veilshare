# Veilshare: Policy Rules

Defines the sharing-policy *logic* in plain language and tables.
Implemented as an OPA policy engine evaluating
[`../policies/sharing.rego`](../policies/sharing.rego) against this
decision table, verified by `opa test`
([`../policies/sharing_test.rego`](../policies/sharing_test.rego)).

This directly operationalizes **T2** (a node requests data it isn't
entitled to) and **T5** (policy creep) from [threat-model.md](threat-model.md).

## Inputs to every policy decision

A policy decision is evaluated per incoming request to a node's sharing
endpoint, with this request context:

| Field | Description | Example |
|---|---|---|
| `requester_org_id` | Which node is asking | `org-b` |
| `requester_trust_tier` | Pre-registered trust level of the requester | `verified-partner`, `basic`, `untrusted` |
| `purpose` | Declared reason for the request | `pattern-detection`, `incident-response`, `audit-review` |
| `data_age_hours` | Age of the sighting data being requested | `3` |
| `requested_org_id` | Whose data is being asked for (the responding node) | `org-a` |

## Trust tiers

| Tier | Meaning | Default generalization ceiling |
|---|---|---|
| `verified-partner` | Registered node with an active data-sharing agreement, public key on file | Grid cell + 15-min bucket (standard generalized view) |
| `basic` | Registered node, no formal agreement yet (e.g. a new pilot participant) | Grid cell + 1-hour bucket, counts only (coarser) |
| `untrusted` / unregistered | No registration, no key on file | **Deny by default** |

## Purpose tiers

| Purpose | Allowed when | Notes |
|---|---|---|
| `pattern-detection` | Trust tier ≥ `basic` | The normal, expected use case driving the Hub |
| `incident-response` | Trust tier ≥ `basic`, time-boxed | May justify a *finer* bucket temporarily: a separate, explicitly logged policy path, not a silent exception |
| `audit-review` | Trust tier = Hub only | Read-only access to the audit log itself, never to raw or generalized sighting content beyond what's already shared |
| Anything else / unspecified | Deny | Default-deny applies to unrecognized purposes too, not only unrecognized orgs |

## Data-age rule

| Data age | Rule |
|---|---|
| < 24h | Standard generalization ceiling per trust tier applies |
| 24h-7 days | One generalization level coarser than the standard ceiling (older data is less operationally sensitive but still bucketed, never raw) |
| > 7 days | Aggregate counts only, regardless of trust tier (supports a GDPR-aligned retention policy) |

This is a *sharing* rule (coarsens what crosses the node->Hub boundary as
data ages); the Hub's own *retention* of what it already received is a
separate, later control - see "Retention" in
[dataset-schema.md](dataset-schema.md).

## Decision table (combined, representative rows)

| Trust tier | Purpose | Data age | Decision | Generalization level returned |
|---|---|---|---|---|
| `verified-partner` | `pattern-detection` | < 24h | Allow | `grid_15min` (standard) |
| `verified-partner` | `pattern-detection` | 24h-7d | Allow | `grid_1h` (coarser) |
| `verified-partner` | `pattern-detection` | > 7d | Allow | `aggregate_count_only` |
| `basic` | `pattern-detection` | < 24h | Allow | `grid_1h` |
| `basic` | `pattern-detection` | > 7d | Allow | `aggregate_count_only` |
| `verified-partner` | `incident-response` | < 24h | Allow (logged as exception path) | `grid_15min` |
| any | `audit-review` | n/a | Allow, Hub only, log-only scope | n/a (no sighting content) |
| `untrusted` | any | any | **Deny** | n/a |
| any | unrecognized purpose | any | **Deny** | n/a |
| no matching rule | n/a | n/a | **Deny** (default-deny) | n/a |

## Relationship to TLP

The trust-tier/purpose vocabulary above is bespoke, not standardized, but
it mirrors the **Traffic Light Protocol (TLP)**'s RED/AMBER/GREEN/CLEAR
model for marking how far a piece of shared information may be
redistributed. No relabeling onto TLP's own tiers is planned; this is a
reference point for readers already familiar with TLP from other
information-sharing contexts.

## Implementation notes

- **Default-deny is structural, not the last rule in a list.** In Rego
  this means `allow` only ever becomes `true` through an explicit matching
  rule; there is no catch-all `allow := true`.
- Each decision returns **both** an allow/deny boolean **and** the
  permitted generalization level in one evaluation, so the node's
  generalization step has a single source of truth for how coarse to make
  the data; it does not re-derive this itself.
- Every decision (allow or deny) is written to the hash-chained audit log
  (T4), including which rule fired, not just the outcome.
- **Policy unit tests** (`opa test`) should assert each row of the decision
  table above as a test case; this table *is* the test plan.
- If OPA isn't the right fit, this same table can be implemented as a small
  versioned Python/YAML rule engine instead; the table itself doesn't
  change, only the evaluation engine.

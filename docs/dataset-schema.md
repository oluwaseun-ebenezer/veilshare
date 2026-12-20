# Veilshare: Synthetic Dataset Schema & Data Dictionary

Defines the raw sighting schema used by ingestion ([../app/node](../app/node)) and the
generalized schema a node's `POST /share` maps it to, once the policy
engine ([../policies](../policies)) grants a generalization level.

## 1. Raw sighting record (never leaves the originating node)

Stored only in each org's own local SQLite database.

| Field | Type | Description | Example |
|---|---|---|---|
| `id` | UUID (string) | Unique id, generated at ingestion | `b3f1...` |
| `org_id` | string | Owning org, must match the ingesting node's own identity | `org-a` |
| `raw_lat` | float | Exact observed latitude | `59.6519` |
| `raw_lon` | float | Exact observed longitude | `17.9186` |
| `raw_timestamp` | ISO 8601 datetime (UTC) | Exact observed time | `2026-12-08T14:32:10Z` |
| `drone_type` | string (enum) | Observed descriptor: `quadcopter`, `fixed-wing`, `unknown` | `quadcopter` |
| `reporter_id` | string | Internal id of the person/sensor that reported it | `emp-00231` or `sensor-07` |
| `description` | string, optional | Free-text notes | `"Hovering near perimeter fence, ~30m altitude"` |
| `ingested_at` | ISO 8601 datetime (UTC) | Server-assigned ingestion timestamp | `2026-12-08T14:33:00Z` |

**Sensitivity note:** every field above except `drone_type` and
`description`'s generic content is high-sensitivity (exact GPS + exact
timestamp + reporter identity → "high"). None of these raw fields is ever
transmitted to the Hub or to another node, see the generalized schema
below.

## 2. Generalized / shared record (what the Hub receives)

| Field | Type | Description | Derived from |
|---|---|---|---|
| `origin_org_id` | string | Which node this came from (needed for signature verification and cross-org correlation; this is *not* the reporter's identity) | `org_id` |
| `grid_cell` | string | Spatial bucket: geohash-prefix or rounded lat/lon pair, per the policy's granted generalization level | `raw_lat`, `raw_lon` |
| `time_bucket` | ISO 8601 datetime (UTC), bucket start | Temporal bucket: 15 min / 1 hour, per granted generalization level | `raw_timestamp` |
| `drone_type` | string (enum) | Carried through unchanged, not considered identity-sensitive | `drone_type` |
| `count` | integer | Number of raw reports folded into this bucket (≥ 1; this *is* the record at the coarsest, `aggregate_count_only` level) | aggregation over matching raw records |
| `generalization_level` | string (enum) | Which policy tier produced this view: `grid_15min`, `grid_1h`, `aggregate_count_only` | policy decision output |
| `sequence_number` | integer | Per-org monotonic counter, for replay detection | node's own counter |
| `signature` | base64 string | Ed25519 signature over the canonical payload, by the origin org's key | signing step |
| `issued_at` | ISO 8601 datetime (UTC) | When the node produced this generalized view | server-assigned |

**Explicitly absent from the generalized record:** `reporter_id`,
`description`, exact `raw_lat`/`raw_lon`, exact `raw_timestamp`, `id` (the
raw record's own id is never exposed, preventing linkage back to the raw
store even if grid cell + bucket happen to narrow things down).

## 3. Retention

The Hub purges a generalized record once it has held it longer than
`generalized_retention_days` (default 30, [../app/common/config.py](../app/common/config.py)),
counted from `received_at` (when the Hub accepted it), not `time_bucket`
(when the underlying activity happened) - this is GDPR-aligned retention
of *what the Hub was given*, separate from the data-age *sharing* rule in
[policy-rules.md](policy-rules.md) that coarsens what a node shares as
its own raw data ages. Enforced by an admin-run script
([../scripts/purge_expired_records.py](../scripts/purge_expired_records.py)),
never a scheduled task inside the Hub service itself - a real deployment
would run it on a cron/scheduler instead of by hand. Every run is logged
(`purge_log` in [../app/hub/db.py](../app/hub/db.py)) and visible at
`GET /retention/status`, so retention is evidenced, not just documented.

A node's own raw sighting store has no equivalent purge path - see the
"Honesty caveats" section of [threat-model.md](threat-model.md).

## 4. Synthetic data generation

- Synthetic raw sightings are generated with Faker for **Org A**
  (Stockholm Airport Authority, an airport-operator-style fixed site) and
  **Org B** (Stockholm Grid Operator, a grid-operator-style fixed site) -
  both fictional organizations. Their "home" coordinates are deliberately
  not any real airport's or grid operator's published location; they're
  placed in the general Stockholm region only so the demo map reads as one
  city, each clustered around its own fictional site, not uniformly random.
- One cross-org pattern is deliberately seeded: the same `drone_type`
  appearing near Org A's site and, 20-40 minutes later, near Org B's site,
  repeated across several days at similar times of day. This is what
  cross-node correlation logic should be able to surface.
- Unrelated "noise" sightings are mixed in at each org so the seeded
  pattern isn't the only data point.
- Output: [../data/synthetic_org_a.json](../data/synthetic_org_a.json),
  [../data/synthetic_org_b.json](../data/synthetic_org_b.json) (raw schema,
  Section 1) and
  [../data/synthetic_data_manifest.json](../data/synthetic_data_manifest.json),
  checked into the repo as a reproducible dataset, separate from each
  org's live SQLite database.

## 5. Field-level rationale

- **Why keep `reporter_id` in the raw schema at all** (vs. not collecting
  it)? A real deployment needs it for internal accountability within the
  org (e.g. "who filed this report"). The point is to make sure it never
  leaves the org, not to pretend it doesn't exist.
- **Why `count` instead of listing individual bucketed events** at the
  coarsest tier? At the highest sensitivity tier, only rolling counts per
  grid-cell/time-bucket should be shared, not per-event records, a
  stronger privacy property than bucketing alone.

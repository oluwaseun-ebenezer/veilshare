"""POST /share: a requester org asks this node for a generalized view of
its own raw sightings.

`sighting_id`/`sighting_ids` are an optional, explicit override for an
operator or test to target specific records. In the common case, neither
is given: the requester has no legitimate way to know this node's
internal raw-record ids in the first place (they're never shared with
anyone - see docs/dataset-schema.md section 1), so naming one would
require an out-of-band leak the rest of this design is built to prevent.
Omitting both means "share everything currently on this node for this
purpose" - this node, not the requester, decides which of its own raw
records that covers, the same way `scripts/seed_via_api.py` ingestion and
`GET /sightings` are both already this node's own data, never the
requester's.

Requires the caller to authenticate as the org it claims to be in
`requester_org_id` (trust boundary 5 in docs/threat-model.md, T10): a
per-org JWT verified the same way the Hub verifies node<->Hub calls (see
app/node/auth.py). A mismatch between the verified identity and the
claimed `requester_org_id` is a 403, mirroring the Hub's own
origin-org-impersonation check.

Wires together: this node's own trust-tier registry (who the requester
is, per docs/policy-rules.md), the oldest requested record's age, the
policy engine decision, generalization of every requested record at the
policy-granted level (aggregated into count-bearing buckets, not shared
as separate rows - see app.common.generalization.aggregate_records), a
per-org monotonic sequence number per resulting bucket, Ed25519 signing,
forwarding each signed bucket to the Hub (authenticated with a per-org
JWT), and anchoring this node's current audit chain head to the Hub.
Every classification/policy/generalization/send event is written to this
node's own hash-chained audit log regardless of allow/deny. Returns 403
on deny.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, model_validator

from app.common import audit
from app.common.config import get_settings
from app.common.db import get_sighting, list_sightings, next_sequence_number
from app.common.generalization import aggregate_records
from app.common.models import GeneralizedSighting
from app.common.signing import sign_payload
from app.node.auth import require_requester_auth
from app.node.hub_client import anchor_chain_head, push_generalized_sighting
from app.policy.engine import PolicyDecision, PolicyEngine, PolicyRequestContext
from app.policy.opa_client import OPAPolicyEngine
from app.policy.trust_registry import lookup_trust_tier, registry_path

settings = get_settings()
router = APIRouter()

# "Share everything" (no explicit sighting_id/sighting_ids) fetches up to
# this many of this node's own raw records. Comfortably above anything
# this proof-of-concept's synthetic dataset or demo seeding produces; a
# real deployment sharing more than this in one call would want a
# time-windowed query instead of one unbounded batch.
SHARE_ALL_LIMIT = 100_000


def get_policy_engine() -> PolicyEngine:
    """FastAPI dependency. Overridden in tests with a fake engine so
    endpoint-wiring tests (trust-tier lookup, data-age computation,
    allow/deny handling) don't require a live OPA sidecar; policy
    *correctness* is proven separately by `opa test` against
    policies/sharing_test.rego."""
    return OPAPolicyEngine(settings.opa_url)


class ShareRequest(BaseModel):
    requester_org_id: str = Field(..., min_length=1)
    purpose: str = Field(..., min_length=1)
    sighting_id: str | None = Field(default=None, min_length=1)
    sighting_ids: list[str] | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _not_both_id_fields(self) -> "ShareRequest":
        if self.sighting_id is not None and self.sighting_ids is not None:
            raise ValueError("give at most one of sighting_id or sighting_ids, not both")
        return self

    def explicit_sighting_ids(self) -> list[str] | None:
        """`None` means "no explicit ids given" - share() then shares
        every raw record this node currently holds, since the requester
        has no legitimate way to name one of this node's own record ids
        (see the module docstring)."""
        if self.sighting_id is not None:
            return [self.sighting_id]
        return self.sighting_ids


class ShareDecisionOut(BaseModel):
    sighting_ids: list[str]
    requester_org_id: str
    purpose: str
    data_age_hours: float
    decision: PolicyDecision
    generalized_sightings: list[GeneralizedSighting] = Field(default_factory=list)
    hub_push_ok: bool | None = None


def compute_data_age_hours(raw_timestamp_iso: str) -> float:
    raw_timestamp = datetime.fromisoformat(raw_timestamp_iso)
    if raw_timestamp.tzinfo is None:
        raw_timestamp = raw_timestamp.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - raw_timestamp).total_seconds() / 3600


@router.post("/share", response_model=ShareDecisionOut)
def share(
    body: ShareRequest,
    engine: PolicyEngine = Depends(get_policy_engine),
    authenticated_requester_org_id: str = Depends(require_requester_auth),
) -> ShareDecisionOut:
    if body.requester_org_id != authenticated_requester_org_id:
        raise HTTPException(
            status_code=403,
            detail=(
                f"authenticated org {authenticated_requester_org_id!r} cannot "
                f"request a share as requester_org_id {body.requester_org_id!r}"
            ),
        )

    db_path = settings.resolved_db_path()
    audit_db_path = settings.resolved_audit_db_path()

    explicit_ids = body.explicit_sighting_ids()
    if explicit_ids is not None:
        records = []
        for sighting_id in explicit_ids:
            record = get_sighting(db_path, sighting_id)
            if record is None:
                raise HTTPException(status_code=404, detail=f"sighting not found: {sighting_id}")
            records.append(record)
    else:
        # No sighting_id/sighting_ids given: this node decides what "share
        # everything for this purpose" means, since the requester cannot
        # legitimately have named one of our own record ids itself.
        records = list_sightings(db_path, limit=SHARE_ALL_LIMIT)
        if not records:
            raise HTTPException(status_code=404, detail="no sightings available to share yet")
    sighting_ids = [r["id"] for r in records]

    # One policy decision covers the whole batch. Data age uses the
    # *oldest* requested record, not an average or the newest: the
    # data-age rule (docs/policy-rules.md) is a coarsening ceiling, so no
    # record in the batch should end up generalized finer than its own
    # individual age would permit just because it was bundled with newer
    # ones.
    data_age_hours = max(compute_data_age_hours(r["raw_timestamp"]) for r in records)

    trust_path = registry_path(settings.resolved_config_dir(), settings.org_id)
    trust_tier = lookup_trust_tier(trust_path, body.requester_org_id)

    context = PolicyRequestContext(
        requester_org_id=body.requester_org_id,
        requester_trust_tier=trust_tier,
        purpose=body.purpose,
        data_age_hours=data_age_hours,
        requested_org_id=settings.org_id,
    )
    decision = engine.evaluate(context)

    # Every decision - allow or deny - is audited, including which rule
    # fired, per docs/policy-rules.md's implementation notes.
    audit.append_entry(
        audit_db_path,
        audit.POLICY_DECISION,
        {
            "sighting_ids": sighting_ids,
            "requester_org_id": body.requester_org_id,
            "requester_trust_tier": trust_tier,
            "purpose": body.purpose,
            "data_age_hours": data_age_hours,
            "decision": decision.model_dump(),
        },
    )

    if not decision.allow:
        raise HTTPException(status_code=403, detail=decision.model_dump())

    # aggregate_records folds every requested raw record into count-bearing
    # generalized buckets at the policy-granted level before anything is
    # signed - this is what makes aggregate_count_only (and any other
    # level, when multiple records land in the same bucket) genuinely
    # share only counts, never one row per raw event
    # (app.common.generalization.aggregate_records).
    generalized_list = aggregate_records(records, decision.generalization_level)
    private_key_path = settings.resolved_private_key_path()

    signed_list = []
    for generalized in generalized_list:
        generalized = generalized.model_copy(
            update={"sequence_number": next_sequence_number(db_path)}
        )
        signed_list.append(sign_payload(generalized, private_key_path))

    audit.append_entry(
        audit_db_path,
        audit.GENERALIZATION,
        {
            "sighting_ids": sighting_ids,
            "generalized_sightings": [s.model_dump(mode="json") for s in signed_list],
        },
    )

    push_results = [
        push_generalized_sighting(settings.hub_url, signed, settings.org_id, private_key_path)
        for signed in signed_list
    ]
    hub_push_ok = bool(push_results) and all(push_results)
    audit.append_entry(
        audit_db_path,
        audit.SEND,
        {
            "sighting_ids": sighting_ids,
            "requester_org_id": body.requester_org_id,
            "hub_push_ok": hub_push_ok,
        },
    )

    # Per-send anchoring (T4): this node's own new chain head, after the
    # three entries just appended, is itself what gets anchored.
    chain_head = audit.get_chain_head(audit_db_path)
    anchor_chain_head(settings.hub_url, settings.org_id, chain_head, private_key_path)

    return ShareDecisionOut(
        sighting_ids=sighting_ids,
        requester_org_id=body.requester_org_id,
        purpose=body.purpose,
        data_age_hours=data_age_hours,
        decision=decision,
        generalized_sightings=signed_list,
        hub_push_ok=hub_push_ok,
    )

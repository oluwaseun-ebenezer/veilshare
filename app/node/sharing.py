"""POST /share: a requester org asks this node for a generalized view of
one of its own raw sightings.

Requires the caller to authenticate as the org it claims to be in
`requester_org_id` (trust boundary 5 in docs/threat-model.md, T10): a
per-org JWT verified the same way the Hub verifies node<->Hub calls (see
app/node/auth.py). A mismatch between the verified identity and the
claimed `requester_org_id` is a 403, mirroring the Hub's own
origin-org-impersonation check.

Wires together: this node's own trust-tier registry (who the requester
is, per docs/policy-rules.md), the matching raw record's age, the policy
engine decision, generalization of the matching record at the
policy-granted level, a per-org monotonic sequence number, Ed25519
signing of the resulting payload, forwarding it to the Hub (authenticated
with a per-org JWT), and anchoring this node's current audit chain head to
the Hub. Every classification/policy/generalization/send event is written
to this node's own hash-chained audit log regardless of allow/deny.
Returns 403 on deny.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.common import audit
from app.common.config import get_settings
from app.common.db import get_sighting, next_sequence_number
from app.common.generalization import generalize_record
from app.common.models import GeneralizedSighting
from app.common.signing import sign_payload
from app.node.auth import require_requester_auth
from app.node.hub_client import anchor_chain_head, push_generalized_sighting
from app.policy.engine import PolicyDecision, PolicyEngine, PolicyRequestContext
from app.policy.opa_client import OPAPolicyEngine
from app.policy.trust_registry import lookup_trust_tier, registry_path

settings = get_settings()
router = APIRouter()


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
    sighting_id: str = Field(..., min_length=1)


class ShareDecisionOut(BaseModel):
    sighting_id: str
    requester_org_id: str
    purpose: str
    data_age_hours: float
    decision: PolicyDecision
    generalized_sighting: GeneralizedSighting | None = None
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

    record = get_sighting(db_path, body.sighting_id)
    if record is None:
        raise HTTPException(status_code=404, detail="sighting not found")

    data_age_hours = compute_data_age_hours(record["raw_timestamp"])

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
            "sighting_id": body.sighting_id,
            "requester_org_id": body.requester_org_id,
            "requester_trust_tier": trust_tier,
            "purpose": body.purpose,
            "data_age_hours": data_age_hours,
            "decision": decision.model_dump(),
        },
    )

    if not decision.allow:
        raise HTTPException(status_code=403, detail=decision.model_dump())

    generalized = generalize_record(record, decision.generalization_level)
    generalized = generalized.model_copy(
        update={"sequence_number": next_sequence_number(db_path)}
    )
    private_key_path = settings.resolved_private_key_path()
    signed = sign_payload(generalized, private_key_path)

    audit.append_entry(
        audit_db_path,
        audit.GENERALIZATION,
        {
            "sighting_id": body.sighting_id,
            "generalized_sighting": signed.model_dump(mode="json"),
        },
    )

    hub_push_ok = push_generalized_sighting(
        settings.hub_url, signed, settings.org_id, private_key_path
    )
    audit.append_entry(
        audit_db_path,
        audit.SEND,
        {
            "sighting_id": body.sighting_id,
            "requester_org_id": body.requester_org_id,
            "hub_push_ok": hub_push_ok,
        },
    )

    # Per-send anchoring (T4): this node's own new chain head, after the
    # three entries just appended, is itself what gets anchored.
    chain_head = audit.get_chain_head(audit_db_path)
    anchor_chain_head(settings.hub_url, settings.org_id, chain_head, private_key_path)

    return ShareDecisionOut(
        sighting_id=body.sighting_id,
        requester_org_id=body.requester_org_id,
        purpose=body.purpose,
        data_age_hours=data_age_hours,
        decision=decision,
        generalized_sighting=signed,
        hub_push_ok=hub_push_ok,
    )

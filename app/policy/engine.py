"""Policy engine interface, independent of which backend evaluates it.

`app/policy/opa_client.py` implements this interface against a node's own
OPA sidecar. docs/policy-rules.md's decision table is the single source of
truth for what `evaluate()` must return; `policies/sharing_test.rego`
(`opa test`) is what proves the OPA backend matches it.
"""
from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel


class PolicyRequestContext(BaseModel):
    """Everything a sharing decision is evaluated against, per
    docs/policy-rules.md's "Inputs to every policy decision" table."""

    requester_org_id: str
    requester_trust_tier: str
    purpose: str
    data_age_hours: float
    requested_org_id: str


class PolicyDecision(BaseModel):
    """One policy evaluation outcome. `rule` names which rule fired (or
    `default-deny`), for the audit log - "which rule fired, not just the
    outcome" per docs/policy-rules.md."""

    allow: bool
    generalization_level: str | None
    rule: str


class PolicyEngine(Protocol):
    def evaluate(self, context: PolicyRequestContext) -> PolicyDecision: ...

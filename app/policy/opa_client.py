"""HTTP backend for `PolicyEngine`, calling a node's own OPA sidecar.

Each node (org-a, org-b) runs its own OPA container in docker-compose.yml
(e.g. `org-a-opa`) with `policies/` mounted read-only; there is no shared
OPA instance between orgs (see docs/deployment-model.md). This client only
ever talks to the OPA instance reachable at this node's own `OPA_URL`.
"""
from __future__ import annotations

import httpx

from app.policy.engine import PolicyDecision, PolicyRequestContext

DATA_PATH = "/v1/data/veilshare/sharing/decision"


class OPAPolicyEngine:
    def __init__(self, opa_url: str, timeout: float = 2.0) -> None:
        self._opa_url = opa_url.rstrip("/")
        self._timeout = timeout

    def evaluate(self, context: PolicyRequestContext) -> PolicyDecision:
        """Evaluate against the OPA sidecar, failing closed (deny) on any
        transport error or malformed response rather than ever treating an
        unreachable policy engine as an implicit allow."""
        try:
            resp = httpx.post(
                f"{self._opa_url}{DATA_PATH}",
                json={"input": context.model_dump()},
                timeout=self._timeout,
            )
            resp.raise_for_status()
            result = resp.json()["result"]
            return PolicyDecision(**result)
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return PolicyDecision(
                allow=False,
                generalization_level=None,
                rule="policy-engine-unreachable",
            )

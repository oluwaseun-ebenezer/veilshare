from app.policy.engine import PolicyRequestContext
from app.policy.opa_client import OPAPolicyEngine

CONTEXT = PolicyRequestContext(
    requester_org_id="org-b",
    requester_trust_tier="verified-partner",
    purpose="pattern-detection",
    data_age_hours=3,
    requested_org_id="org-a",
)


def test_unreachable_opa_fails_closed():
    """No OPA sidecar listening on this port: must deny, never raise an
    unhandled exception or implicitly allow."""
    engine = OPAPolicyEngine("http://127.0.0.1:1", timeout=0.2)
    decision = engine.evaluate(CONTEXT)
    assert decision.allow is False
    assert decision.generalization_level is None
    assert decision.rule == "policy-engine-unreachable"


def test_malformed_response_fails_closed(monkeypatch):
    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"result": {"unexpected": "shape"}}

    def fake_post(*args, **kwargs):
        return FakeResponse()

    monkeypatch.setattr("app.policy.opa_client.httpx.post", fake_post)

    engine = OPAPolicyEngine("http://example.invalid")
    decision = engine.evaluate(CONTEXT)
    assert decision.allow is False
    assert decision.rule == "policy-engine-unreachable"


def test_well_formed_response_is_parsed(monkeypatch):
    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"result": {"allow": True, "generalization_level": "grid_15min", "rule": "pattern-detection"}}

    def fake_post(*args, **kwargs):
        return FakeResponse()

    monkeypatch.setattr("app.policy.opa_client.httpx.post", fake_post)

    engine = OPAPolicyEngine("http://example.invalid")
    decision = engine.evaluate(CONTEXT)
    assert decision.allow is True
    assert decision.generalization_level == "grid_15min"
    assert decision.rule == "pattern-detection"

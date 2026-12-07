from app.policy.trust_registry import lookup_trust_tier, registry_path


def test_registry_path_is_per_org(tmp_path):
    path_a = registry_path(tmp_path, "org-a")
    path_b = registry_path(tmp_path, "org-b")
    assert path_a != path_b
    assert path_a.name == "org-a.json"


def test_lookup_returns_registered_tier(tmp_path):
    path = registry_path(tmp_path, "org-a")
    path.parent.mkdir(parents=True)
    path.write_text('{"org-b": "verified-partner"}')

    assert lookup_trust_tier(path, "org-b") == "verified-partner"


def test_lookup_defaults_to_untrusted_when_unregistered(tmp_path):
    path = registry_path(tmp_path, "org-a")
    path.parent.mkdir(parents=True)
    path.write_text('{"org-b": "verified-partner"}')

    assert lookup_trust_tier(path, "org-c") == "untrusted"


def test_lookup_defaults_to_untrusted_when_registry_missing(tmp_path):
    path = registry_path(tmp_path, "org-a")
    assert lookup_trust_tier(path, "org-b") == "untrusted"

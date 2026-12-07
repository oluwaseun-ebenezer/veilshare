package veilshare.sharing

import rego.v1

# Each test is named after, and references the decision-table row in
# docs/policy-rules.md it asserts. This table *is* the test plan.

# decision-table row: verified-partner / pattern-detection / <24h
test_verified_partner_pattern_detection_recent if {
	decision == {"allow": true, "generalization_level": "grid_15min", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "pattern-detection",
		"data_age_hours": 3,
	}
}

# decision-table row: verified-partner / pattern-detection / 24h-7d
test_verified_partner_pattern_detection_mid_age if {
	decision == {"allow": true, "generalization_level": "grid_1h", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "pattern-detection",
		"data_age_hours": 48,
	}
}

# decision-table row: verified-partner / pattern-detection / >7d
test_verified_partner_pattern_detection_old if {
	decision == {"allow": true, "generalization_level": "aggregate_count_only", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "pattern-detection",
		"data_age_hours": 200,
	}
}

# decision-table row: basic / pattern-detection / <24h
test_basic_pattern_detection_recent if {
	decision == {"allow": true, "generalization_level": "grid_1h", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "basic",
		"purpose": "pattern-detection",
		"data_age_hours": 1,
	}
}

# decision-table row: basic / pattern-detection / >7d
test_basic_pattern_detection_old if {
	decision == {"allow": true, "generalization_level": "aggregate_count_only", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "basic",
		"purpose": "pattern-detection",
		"data_age_hours": 300,
	}
}

# Derived from the data-age rule (basic's standard ceiling, grid_1h,
# coarsened by one more step at 24h-7d): not an explicit row in the table,
# but a direct consequence of combining the two rules it does state.
test_basic_pattern_detection_mid_age_is_coarsened_to_aggregate if {
	decision == {"allow": true, "generalization_level": "aggregate_count_only", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "basic",
		"purpose": "pattern-detection",
		"data_age_hours": 72,
	}
}

# decision-table row: verified-partner / incident-response / <24h
test_verified_partner_incident_response_recent if {
	decision == {"allow": true, "generalization_level": "grid_15min", "rule": "incident-response-exception"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "incident-response",
		"data_age_hours": 2,
	}
}

# Purpose-tiers table: "incident-response ... Trust tier >= basic" - basic
# qualifies for the same time-boxed exception as verified-partner.
test_basic_incident_response_recent if {
	decision == {"allow": true, "generalization_level": "grid_15min", "rule": "incident-response-exception"} with input as {
		"requester_trust_tier": "basic",
		"purpose": "incident-response",
		"data_age_hours": 5,
	}
}

# incident-response is explicitly "time-boxed"; data 24h or older has no
# supporting table row, so it falls through to default-deny rather than
# reusing the pattern-detection ceiling under a different purpose label.
test_incident_response_not_recent_denies if {
	decision == {"allow": false, "generalization_level": null, "rule": "default-deny"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "incident-response",
		"data_age_hours": 48,
	}
}

# decision-table row: untrusted / any / any
test_untrusted_tier_denies_regardless_of_purpose if {
	decision == {"allow": false, "generalization_level": null, "rule": "default-deny"} with input as {
		"requester_trust_tier": "untrusted",
		"purpose": "pattern-detection",
		"data_age_hours": 1,
	}
}

# decision-table row: any / unrecognized purpose / any
test_unrecognized_purpose_denies if {
	decision == {"allow": false, "generalization_level": null, "rule": "default-deny"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "sell-to-third-party",
		"data_age_hours": 1,
	}
}

# decision-table row: any / audit-review / n/a
# Out of scope for this sighting-sharing policy (see the comment in
# sharing.rego): denies here, a separate audit-log endpoint handles it.
test_audit_review_denies_in_this_policy if {
	decision == {"allow": false, "generalization_level": null, "rule": "default-deny"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "audit-review",
		"data_age_hours": 1,
	}
}

# decision-table row: no matching rule / n/a / n/a
test_unregistered_requester_tier_denies if {
	decision == {"allow": false, "generalization_level": null, "rule": "default-deny"} with input as {
		"requester_trust_tier": "not-a-real-tier",
		"purpose": "pattern-detection",
		"data_age_hours": 1,
	}
}

# Boundary checks on the data-age rule's 24h / 7d edges.
test_exactly_24h_is_mid_age_not_recent if {
	decision == {"allow": true, "generalization_level": "grid_1h", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "pattern-detection",
		"data_age_hours": 24,
	}
}

test_exactly_7_days_is_still_mid_age if {
	decision == {"allow": true, "generalization_level": "grid_1h", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "pattern-detection",
		"data_age_hours": 168,
	}
}

test_just_over_7_days_is_old if {
	decision == {"allow": true, "generalization_level": "aggregate_count_only", "rule": "pattern-detection"} with input as {
		"requester_trust_tier": "verified-partner",
		"purpose": "pattern-detection",
		"data_age_hours": 168.01,
	}
}

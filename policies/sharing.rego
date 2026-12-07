package veilshare.sharing

import rego.v1

# Encodes docs/policy-rules.md's decision table exactly. Default-deny is
# structural: `decision` only ever becomes an allow through one of the
# rules below; there is no catch-all `allow := true`.

default decision := {"allow": false, "generalization_level": null, "rule": "default-deny"}

# Spatial/temporal generalization levels, finest to coarsest.
levels := ["grid_15min", "grid_1h", "aggregate_count_only"]

# Standard generalization ceiling per trust tier ("Trust tiers" table).
# A tier absent from this map (e.g. "untrusted") has no ceiling and can
# never produce an allow below.
tier_ceiling_index := {
	"verified-partner": 0,
	"basic": 1,
}

# Data-age coarsening steps ("Data-age rule" table): under 24h adds no
# extra coarsening, 24h-7d adds one step, over 7d is clamped to the
# coarsest level regardless of trust tier by the `min` in
# `coarsened_index` below.
age_steps(hours) := 0 if hours < 24

age_steps(hours) := 1 if {
	hours >= 24
	hours <= 168
}

age_steps(hours) := 2 if hours > 168

coarsened_index(ceiling_idx, hours) := idx if {
	idx := min([ceiling_idx + age_steps(hours), count(levels) - 1])
}

# pattern-detection: the normal, expected sharing path.
decision := {"allow": true, "generalization_level": level, "rule": "pattern-detection"} if {
	input.purpose == "pattern-detection"
	ceiling_idx := tier_ceiling_index[input.requester_trust_tier]
	idx := coarsened_index(ceiling_idx, input.data_age_hours)
	level := levels[idx]
}

# incident-response: a separate, explicitly logged exception path, not a
# silent one. Only for data younger than 24h ("time-boxed" per the
# purpose-tiers table); older incident-response requests fall back to
# default-deny rather than silently reusing the pattern-detection ceiling
# under a different purpose label.
decision := {"allow": true, "generalization_level": "grid_15min", "rule": "incident-response-exception"} if {
	input.purpose == "incident-response"
	input.requester_trust_tier in {"verified-partner", "basic"}
	input.data_age_hours < 24
}

# audit-review is intentionally NOT handled here: per docs/policy-rules.md
# it grants the Hub read-only access to the audit log itself, never to
# sighting content via this endpoint, so it has no allow rule in this
# sharing policy and falls through to default-deny.

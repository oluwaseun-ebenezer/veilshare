"""Deterministic sensitivity classification for raw sighting fields.

Per docs/dataset-schema.md section 1, a report is "high" sensitivity only
when it carries exact GPS, an exact timestamp, and a reporter identity all
at once; missing any one of those drops it to "low". Today's raw schema
(app/common/models.SightingIn) always supplies all three, so every
ingested record classifies as "high" - this function exists so that fact
is computed and auditable at ingestion, not hardcoded or re-derived later
by the policy/generalization steps.

A rule-based function rather than a model: deterministic and explainable,
so a given classification can always be traced back to exactly which
fields were present.
"""
from __future__ import annotations

Sensitivity = str  # "high" | "low"

HIGH = "high"
LOW = "low"


def classify_sensitivity(
    has_exact_gps: bool,
    has_exact_timestamp: bool,
    has_reporter_identity: bool,
) -> Sensitivity:
    """Classify a report's sensitivity from which identifying fields it carries.

    Returns "high" only when all three inputs are True, "low" otherwise.
    """
    if has_exact_gps and has_exact_timestamp and has_reporter_identity:
        return HIGH
    return LOW

import itertools

import pytest

from app.common.classification import classify_sensitivity

# Exhaustive truth table: all 8 combinations of the three field-presence
# inputs, per docs/dataset-schema.md section 1.
ALL_COMBINATIONS = list(itertools.product([True, False], repeat=3))


@pytest.mark.parametrize("has_gps,has_timestamp,has_identity", ALL_COMBINATIONS)
def test_classify_sensitivity_truth_table(has_gps, has_timestamp, has_identity):
    expected = "high" if (has_gps and has_timestamp and has_identity) else "low"
    assert classify_sensitivity(has_gps, has_timestamp, has_identity) == expected


def test_exactly_one_missing_field_is_never_high():
    assert classify_sensitivity(False, True, True) == "low"
    assert classify_sensitivity(True, False, True) == "low"
    assert classify_sensitivity(True, True, False) == "low"


def test_all_absent_is_low():
    assert classify_sensitivity(False, False, False) == "low"


def test_today_schema_always_classifies_high():
    """app/node/main.py always calls this with all three True, since
    SightingIn requires exact GPS, an exact timestamp, and a reporter id."""
    assert classify_sensitivity(True, True, True) == "high"

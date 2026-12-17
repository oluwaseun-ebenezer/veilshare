from app.hub.patterns import detect_patterns


def make_row(**overrides) -> dict:
    row = {
        "origin_org_id": "org-a",
        "grid_cell": "59.65,17.92",
        "time_bucket": "2026-12-08T14:30:00+00:00",
        "drone_type": "quadcopter",
        "count": 1,
    }
    row.update(overrides)
    return row


def test_single_row_is_not_flagged():
    patterns = detect_patterns([make_row()])
    assert len(patterns) == 1
    assert patterns[0]["flagged"] is False
    assert patterns[0]["flag_reasons"] == []
    assert patterns[0]["total_count"] == 1


def test_two_orgs_same_bucket_is_flagged_multi_org():
    rows = [make_row(origin_org_id="org-a"), make_row(origin_org_id="org-b")]
    patterns = detect_patterns(rows)
    assert len(patterns) == 1
    assert patterns[0]["flagged"] is True
    assert patterns[0]["flag_reasons"] == ["multi_org"]
    assert patterns[0]["distinct_orgs"] == ["org-a", "org-b"]
    assert patterns[0]["total_count"] == 2


def test_same_grid_cell_different_buckets_is_flagged_recurring():
    rows = [
        make_row(time_bucket="2026-12-08T14:30:00+00:00"),
        make_row(time_bucket="2026-12-09T14:30:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert len(patterns) == 2
    assert all(p["flag_reasons"] == ["recurring_time_bucket"] for p in patterns)


def test_different_grid_cells_are_independent():
    rows = [make_row(grid_cell="59.65,17.92"), make_row(grid_cell="60.00,18.00")]
    patterns = detect_patterns(rows)
    assert len(patterns) == 2
    assert all(p["flagged"] is False for p in patterns)


def test_counts_aggregate_within_a_bucket():
    rows = [make_row(count=2), make_row(count=3)]
    patterns = detect_patterns(rows)
    assert patterns[0]["total_count"] == 5


def test_empty_input_returns_empty_patterns():
    assert detect_patterns([]) == []


def test_results_sorted_by_grid_cell_then_time_bucket():
    rows = [
        make_row(grid_cell="60.00,18.00", time_bucket="2026-12-08T10:00:00+00:00"),
        make_row(grid_cell="59.65,17.92", time_bucket="2026-12-08T09:00:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert [p["grid_cell"] for p in patterns] == ["59.65,17.92", "60.00,18.00"]


def test_cross_org_same_drone_type_close_time_different_cells_is_flagged():
    """The actual seeded demo scenario: two fixed-site orgs, ~20km apart
    (always different grid cells), reporting the same drone type ~30
    minutes apart. multi_org alone would never catch this."""
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-08T14:30:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-08T15:00:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert len(patterns) == 2
    assert all("cross_org_temporal" in p["flag_reasons"] for p in patterns)
    assert all(p["flagged"] for p in patterns)
    a, b = patterns
    assert a["correlated_with"] == [{"grid_cell": "59.86,17.64", "time_bucket": "2026-12-08T15:00:00+00:00", "orgs": ["org-b"]}]
    assert b["correlated_with"] == [{"grid_cell": "59.65,17.92", "time_bucket": "2026-12-08T14:30:00+00:00", "orgs": ["org-a"]}]


def test_cross_org_far_apart_in_time_is_not_flagged():
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-08T09:00:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-08T15:00:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert all(p["flagged"] is False for p in patterns)


def test_cross_org_different_drone_type_is_not_flagged():
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-08T14:30:00+00:00", drone_type="quadcopter"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-08T15:00:00+00:00", drone_type="fixed-wing"),
    ]
    patterns = detect_patterns(rows)
    assert all(p["flagged"] is False for p in patterns)


def test_same_org_different_cells_close_in_time_is_not_cross_org():
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-08T14:30:00+00:00"),
        make_row(origin_org_id="org-a", grid_cell="59.86,17.64", time_bucket="2026-12-08T15:00:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert all("cross_org_temporal" not in p["flag_reasons"] for p in patterns)


def test_cross_org_single_occurrence_is_not_recurring():
    """A single cross_org_temporal match is a candidate, not confirmed -
    see point 4 in app/hub/patterns.py's docstring."""
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-08T14:30:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-08T15:00:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert all("cross_org_temporal" in p["flag_reasons"] for p in patterns)
    assert all("cross_org_recurring" not in p["flag_reasons"] for p in patterns)


def test_cross_org_recurring_site_pair_is_flagged():
    """The same pair of sites co-occurring more than once is the stronger,
    trustworthy signal (noise rarely repeats the same site pair)."""
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-01T14:30:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-01T15:00:00+00:00"),
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-08T09:00:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-08T09:30:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert all("cross_org_recurring" in p["flag_reasons"] for p in patterns)


def test_cross_org_recurring_requires_the_same_site_pair():
    """Two different, unrelated one-off cross-org matches (different site
    pairs) don't make each other "recurring" - only the same pair
    repeating does."""
    rows = [
        make_row(origin_org_id="org-a", grid_cell="59.65,17.92", time_bucket="2026-12-01T14:30:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="59.86,17.64", time_bucket="2026-12-01T15:00:00+00:00"),
        make_row(origin_org_id="org-a", grid_cell="60.00,18.00", time_bucket="2026-12-08T09:00:00+00:00"),
        make_row(origin_org_id="org-b", grid_cell="61.00,19.00", time_bucket="2026-12-08T09:30:00+00:00"),
    ]
    patterns = detect_patterns(rows)
    assert all("cross_org_temporal" in p["flag_reasons"] for p in patterns)
    assert all("cross_org_recurring" not in p["flag_reasons"] for p in patterns)

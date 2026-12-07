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

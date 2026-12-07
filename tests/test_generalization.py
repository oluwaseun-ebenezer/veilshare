from datetime import datetime, timezone

from app.common.generalization import (
    aggregate_records,
    floor_to_time_bucket,
    generalize_record,
    snap_to_grid_cell,
)

RAW_RECORD = {
    "id": "raw-id-should-never-appear",
    "org_id": "org-a",
    "raw_lat": 59.65187,
    "raw_lon": 17.91862,
    "raw_timestamp": "2026-12-08T14:37:21+00:00",
    "drone_type": "quadcopter",
    "reporter_id": "reporter-should-never-appear",
    "description": "should never appear",
}


def test_snap_to_grid_cell_rounds_to_fixed_precision():
    assert snap_to_grid_cell(59.65187, 17.91862) == "59.65,17.92"


def test_snap_to_grid_cell_is_stable_for_nearby_points():
    a = snap_to_grid_cell(59.65187, 17.91862)
    b = snap_to_grid_cell(59.65201, 17.91850)
    assert a == b


def test_floor_to_time_bucket_15min():
    ts = datetime(2026, 12, 8, 14, 37, 21, tzinfo=timezone.utc)
    bucket = floor_to_time_bucket(ts, 15)
    assert bucket == datetime(2026, 12, 8, 14, 30, 0, tzinfo=timezone.utc)


def test_floor_to_time_bucket_1h():
    ts = datetime(2026, 12, 8, 14, 37, 21, tzinfo=timezone.utc)
    bucket = floor_to_time_bucket(ts, 60)
    assert bucket == datetime(2026, 12, 8, 14, 0, 0, tzinfo=timezone.utc)


def test_floor_to_time_bucket_treats_naive_as_utc():
    naive = datetime(2026, 12, 8, 14, 37, 21)
    aware = datetime(2026, 12, 8, 14, 37, 21, tzinfo=timezone.utc)
    assert floor_to_time_bucket(naive, 15) == floor_to_time_bucket(aware, 15)


def test_generalize_record_strips_identity_and_exact_fields():
    generalized = generalize_record(RAW_RECORD, "grid_15min")
    dumped = generalized.model_dump()

    assert "reporter_id" not in dumped
    assert "description" not in dumped
    assert "id" not in dumped
    assert "raw_lat" not in dumped
    assert "raw_lon" not in dumped
    assert "raw_timestamp" not in dumped

    assert generalized.origin_org_id == "org-a"
    assert generalized.grid_cell == "59.65,17.92"
    assert generalized.drone_type.value == "quadcopter"
    assert generalized.count == 1
    assert generalized.generalization_level.value == "grid_15min"


def test_generalize_record_bucket_width_matches_granted_level():
    fine = generalize_record(RAW_RECORD, "grid_15min")
    coarse = generalize_record(RAW_RECORD, "grid_1h")
    assert fine.time_bucket == datetime(2026, 12, 8, 14, 30, tzinfo=timezone.utc)
    assert coarse.time_bucket == datetime(2026, 12, 8, 14, 0, tzinfo=timezone.utc)


def test_aggregate_records_collapses_matching_bucket_into_one_with_count():
    record_2 = dict(RAW_RECORD, raw_timestamp="2026-12-08T14:38:00+00:00")
    aggregated = aggregate_records([RAW_RECORD, record_2], "grid_15min")

    assert len(aggregated) == 1
    assert aggregated[0].count == 2


def test_aggregate_records_keeps_distinct_buckets_separate():
    record_far = dict(RAW_RECORD, raw_timestamp="2026-12-08T18:00:00+00:00")
    aggregated = aggregate_records([RAW_RECORD, record_far], "grid_15min")

    assert len(aggregated) == 2
    assert all(record.count == 1 for record in aggregated)


def test_aggregate_count_only_level_collapses_a_wider_time_window():
    record_2 = dict(RAW_RECORD, raw_timestamp="2026-12-08T14:58:00+00:00")
    aggregated = aggregate_records([RAW_RECORD, record_2], "aggregate_count_only")

    assert len(aggregated) == 1
    assert aggregated[0].count == 2
    assert aggregated[0].generalization_level.value == "aggregate_count_only"

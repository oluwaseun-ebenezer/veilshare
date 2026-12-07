from app.common.db import next_sequence_number


def test_sequence_starts_at_one(tmp_path):
    assert next_sequence_number(tmp_path / "node.db") == 1


def test_sequence_increments_monotonically(tmp_path):
    db_path = tmp_path / "node.db"
    values = [next_sequence_number(db_path) for _ in range(5)]
    assert values == [1, 2, 3, 4, 5]


def test_sequence_is_per_database_file(tmp_path):
    a = next_sequence_number(tmp_path / "org-a.db")
    b = next_sequence_number(tmp_path / "org-b.db")
    assert a == 1
    assert b == 1

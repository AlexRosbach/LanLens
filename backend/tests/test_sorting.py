"""Sorting paged lists by a column header (#193)."""
import re

from backend.services.patch_rows import DEVICE_COLUMNS, PATCH_COLUMNS
from backend.services.sorting import natural_key, sort_pattern, sort_rows


def order(values, direction="asc"):
    return [row["v"] for row in sort_rows([{"v": value} for value in values], "v", direction, {"v": lambda row: row["v"]})]


def test_numbers_inside_text_are_compared_by_value():
    assert order(["VM10", "vm2", "VM1"]) == ["VM1", "vm2", "VM10"]
    assert order(["10.0.0.10", "10.0.0.9", "9.0.0.1"]) == ["9.0.0.1", "10.0.0.9", "10.0.0.10"]
    assert order(["1.10.0", "1.9.2"], "desc") == ["1.10.0", "1.9.2"]
    assert natural_key("7zip") < natural_key("abc") and natural_key("a") < natural_key("a1")


def test_empty_values_stay_last_in_both_directions():
    assert order([None, "b", "", "a"]) == ["a", "b", None, ""]
    assert order([None, 2, 0, 1], "desc") == [2, 1, 0, None]


def test_equal_values_keep_the_default_order_and_unknown_columns_change_nothing():
    rows = [{"v": 1, "n": "first"}, {"v": 0, "n": "other"}, {"v": 1, "n": "second"}]
    for direction in ("asc", "desc"):
        assert [row["n"] for row in sort_rows(rows, "v", direction, {"v": lambda row: row["v"]}) if row["v"]] == ["first", "second"]
    assert sort_rows(rows, "missing", "asc", {}) == rows


def test_only_listed_columns_are_accepted():
    pattern = sort_pattern(*PATCH_COLUMNS, *DEVICE_COLUMNS)
    assert re.match(pattern, "") and re.match(pattern, "patch_count")
    assert not re.match(pattern, "name;drop") and not re.match(pattern, "unknown")

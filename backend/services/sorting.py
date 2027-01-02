"""Server-side sorting of paged lists by a column the user picked (#193).

A paged list must be sorted before it is cut into pages; sorting only the
visible page in the browser would be misleading. Only the standard library is
used.
"""
import re
from typing import Any, Callable, Iterable

DIRECTION_PATTERN = "^(asc|desc)$"
_DIGITS = re.compile(r"([0-9]+)")


def sort_pattern(*columns: str) -> str:
    """The validation pattern of a ``sort`` query parameter; empty keeps the default order."""
    return f"^(|{'|'.join(columns)})$"


def natural_key(value: Any) -> Any:
    """Compare text without case and numbers inside it by value (VM2 < VM10, also IP addresses)."""
    if isinstance(value, (tuple, list)):
        return tuple(natural_key(part) for part in value)
    if isinstance(value, str):
        return tuple((0, int(part), "") if index % 2 else (1, 0, part)
                     for index, part in enumerate(_DIGITS.split(value.casefold())) if part)
    return value


def sort_rows(rows: Iterable[Any], sort: str, direction: str, columns: dict[str, Callable[[Any], Any]]) -> list[Any]:
    """Sort by one column and keep the given order for equal values.

    Rows without a value come last in both directions. A column the list does
    not have leaves the order unchanged.
    """
    rows = list(rows)
    column = columns.get(sort)
    if column is None:
        return rows
    filled, empty = [], []
    for row in rows:
        value = column(row)
        if value is None or value == "" or value == [] or value == ():
            empty.append(row)
        else:
            filled.append((natural_key(value), row))
    filled.sort(key=lambda item: item[0], reverse=direction == "desc")
    return [row for _, row in filled] + empty

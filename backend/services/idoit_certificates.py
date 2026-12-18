"""Recognize a certificate LanLens already wrote to i-doit.

LanLens sends the expiration date as ``YYYY-MM-DD``. Depending on version and
language, i-doit can return it in another notation, as an object, or not at
all. Comparing the raw text made every sync create the same certificate again.
"""
from __future__ import annotations

import html
import re
from datetime import date, datetime, timezone
from typing import Any

LANLENS_MARKER = "discovered by lanlens"


def _texts(value: Any) -> list[str]:
    values = [value.get(key) for key in ("value", "title", "name")] if isinstance(value, dict) else [value]
    return [str(item).strip() for item in values if item not in (None, "")]


def _plain(value: Any) -> str:
    text = " ".join(_texts(value)[:1])
    text = html.unescape(re.sub(r"<[^>]*>", " ", text))
    return re.sub(r"\s+", " ", text).strip().lower()


def date_candidates(value: Any) -> set[date]:
    """All calendar days a returned date can mean; empty if it is unreadable.

    ``07/01/2026`` can be 7 January or 1 July, so both are returned. Dates
    before 1971 are placeholders for "not set".
    """
    result: set[date] = set()
    for text in _texts(value):
        parts: list[tuple[str, str, str]] = []
        if match := re.match(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?!\d)", text):
            parts.append(match.groups())
        elif match := re.match(r"(\d{1,2})([-/.])\s?(\d{1,2})\2\s?(\d{4})(?!\d)", text):
            first, separator, second, year = match.groups()
            parts.append((year, second, first))
            if separator != ".":
                parts.append((year, first, second))
        elif re.fullmatch(r"\d{9,11}", text):
            stamp = datetime.fromtimestamp(int(text), timezone.utc)
            parts.append((str(stamp.year), str(stamp.month), str(stamp.day)))
        for year, month, day in parts:
            try:
                candidate = date(int(year), int(month), int(day))
            except ValueError:
                continue
            if candidate.year > 1970:
                result.add(candidate)
    return result


def same_date(left: Any, right: Any) -> bool:
    return bool(date_candidates(left) & date_candidates(right))


def _entry_number(row: dict[str, Any]) -> int:
    match = re.search(r"\d+", str(row.get("id") or ""))
    return int(match.group()) if match else 2**31


def matching_certificates(rows: list[dict[str, Any]], data: dict[str, Any]) -> list[dict[str, Any]]:
    """Existing rows for the same certificate.

    Same name and same expiration date is the same certificate. Another
    readable date is a renewal and keeps its own row. A row written by LanLens
    whose date i-doit does not return in a readable form is reused instead of
    being created again on every sync.
    """
    name = _plain(data.get("common_name"))
    if not name:
        return []
    named = [row for row in rows if _plain(row.get("common_name")) == name]
    matches = [row for row in named if same_date(row.get("expire_date"), data.get("expire_date"))]
    if not matches:
        matches = [row for row in named if _written_by_lanlens(row) and not date_candidates(row.get("expire_date"))]
    if len(matches) > 1 and all(_written_by_lanlens(row) for row in matches):
        # Copies created by earlier versions: maintain the oldest one.
        return [min(matches, key=_entry_number)]
    return matches


def _written_by_lanlens(row: dict[str, Any]) -> bool:
    return LANLENS_MARKER in _plain(row.get("description"))

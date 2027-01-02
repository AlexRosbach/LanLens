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
    if thumbprint := description_thumbprint(data.get("description")):
        # The thumbprint identifies a certificate exactly. A row that carries
        # another one is another certificate, even with the same dates.
        known = [row for row in rows if description_thumbprint(row.get("description")) == thumbprint]
        if known:
            return [min(known, key=_entry_number)] if all(_written_by_lanlens(row) for row in known) else known
        named = [row for row in named if not description_thumbprint(row.get("description"))]
    matches = [row for row in named if same_date(row.get("expire_date"), data.get("expire_date"))]
    if not matches:
        matches = [row for row in named if _written_by_lanlens(row) and not date_candidates(row.get("expire_date"))]
    if len(matches) > 1 and all(_written_by_lanlens(row) for row in matches):
        # Copies created by earlier versions: maintain the oldest one.
        return [min(matches, key=_entry_number)]
    return matches


def description_thumbprint(description: Any) -> str:
    """The thumbprint LanLens wrote into a description, or an empty string."""
    for line in _description_lines(description):
        if match := re.fullmatch(r"thumbprint: ([0-9a-f]{40})", line):
            return match.group(1).upper()
    return ""


def _written_by_lanlens(row: dict[str, Any]) -> bool:
    return LANLENS_MARKER in _plain(row.get("description"))


# ── Superfluous copies ───────────────────────────────────────────────────────

_GENERATED_LABELS = ("subject:", "issuer:", "sans:", "endpoint:", "status:", "self-signed:", "error:",
                     "thumbprint:", "serial:", "valid from:", "store:", "purpose:", "key:", "private key:")
_IDENTITY_LABELS = ("subject:", "issuer:", "sans:", "thumbprint:")


def _description_lines(value: Any) -> list[str]:
    text = "\n".join(_texts(value)[:1])
    text = re.sub(r"(?i)<br\s*/?>|</(?:p|div|li)>", "\n", text)
    text = html.unescape(re.sub(r"<[^>]*>", "", text))
    return [line for line in (re.sub(r"\s+", " ", part).strip().lower() for part in text.splitlines()) if line]


def _only_generated(row: dict[str, Any]) -> bool:
    """LanLens wrote every line; nobody added a note."""
    lines = _description_lines(row.get("description"))
    return LANLENS_MARKER in lines and all(line == LANLENS_MARKER or line.startswith(_GENERATED_LABELS) for line in lines)


def superfluous_copies(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Group the identical certificates LanLens wrote to one object.

    The oldest entry of a group stays; it is also the one later syncs
    maintain. A copy qualifies only if name, expiration date, subject, issuer
    and SANs are equal and its description holds nothing but LanLens' own
    lines. Entries without an expiration date are never compared: they could
    be copies or renewals. Their number is returned as ``unclear``.
    """
    groups: dict[tuple, list[dict[str, Any]]] = {}
    undated: dict[str, int] = {}
    for row in rows:
        name = _plain(row.get("common_name"))
        if not name or not _written_by_lanlens(row):
            continue
        days = date_candidates(row.get("expire_date"))
        raw = _plain(row.get("expire_date"))
        # Placeholders such as 0000-00-00 or 01.01.1970 are no date.
        if not days and not re.search(r"(?<!\d)20\d\d(?!\d)", raw):
            undated[name] = undated.get(name, 0) + 1
            continue
        # 01/07 and 07/01 can be two days; there only the same text is equal.
        groups.setdefault((name, next(iter(days)) if len(days) == 1 else raw), []).append(row)
    result = []
    for members in groups.values():
        members.sort(key=_entry_number)
        keep = members[0]
        evidence = _identity(keep)
        copies = [row for row in members[1:] if _only_generated(row) and _identity(row) == evidence]
        if copies:
            result.append({
                "common_name": (_texts(keep.get("common_name")) or [""])[0],
                "expire_date": _shown_date(keep.get("expire_date")),
                "keep_entry_id": _entry_number(keep),
                "copy_entry_ids": [_entry_number(row) for row in copies],
            })
    return {"groups": result, "unclear": sum(count for count in undated.values() if count > 1)}


def _identity(row: dict[str, Any]) -> frozenset[str]:
    return frozenset(line for line in _description_lines(row.get("description")) if line.startswith(_IDENTITY_LABELS))


def _shown_date(value: Any) -> str:
    days = date_candidates(value)
    return days.pop().isoformat() if len(days) == 1 else (_texts(value) or [""])[0]

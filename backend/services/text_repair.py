"""Repair umlauts that older Windows Agents delivered in the wrong code page.

Up to build 20261217.0005 the Windows Agent read PowerShell output as
Windows-1252 although PowerShell had written it in the OEM code page (CP850).
"für" arrived as "f\\x81r" and "Qualitätsupdate" as "Qualit„tsupdate". Current
agents deliver correct text; this module repairs what is already stored and
what agents still send until they are updated.

Only words with unmistakable traces are changed. Correctly transmitted text,
including quotation marks and names with š, ž, á or ™, stays as it is.
The module only depends on the standard library.
"""
from __future__ import annotations

import re
from typing import Any

_LETTER = "A-Za-zÀ-ÖØ-öø-ÿ"


def _wrong_to_right() -> dict[int, str]:
    table = {}
    for byte in range(0x80, 0x100):
        raw = bytes([byte])
        try:
            wrong = raw.decode("cp1252")
        except UnicodeDecodeError:
            wrong = chr(byte)  # .NET keeps the five unassigned bytes as control characters.
        right = raw.decode("cp850")
        if right.isalpha():
            table[ord(wrong)] = right
    return table


_TABLE = _wrong_to_right()
# These control characters never occur in real text. „ ” ‚ inside a word are
# quotation marks in an impossible position.
_BROKEN_WORD = re.compile(
    r"[\x81\x8d\x8f\x90\x9d]"
    rf"|[{_LETTER}]„|[{_LETTER}][”‚][a-zá]"
    rf"|(?<![{_LETTER}š™Ž])(?:šber|Žnder|™ffn|™ster)")
# Ambiguous on their own, so only repaired next to an unmistakably broken word.
_AMBIGUOUS_WORD = re.compile(rf"[{_LETTER}]á|^\W*[šŽ™][a-z]")


def repair_text(value: str) -> str:
    if value.isascii():
        return value
    parts = re.split(r"(\s+)", value)
    broken = [bool(_BROKEN_WORD.search(part)) for part in parts]
    if not any(broken):
        return value
    return "".join(part.translate(_TABLE) if is_broken or _AMBIGUOUS_WORD.search(part) else part
                   for part, is_broken in zip(parts, broken))


def repair_value(value: Any) -> Any:
    """Apply repair_text to every string in decoded JSON data."""
    if isinstance(value, str):
        return repair_text(value)
    if isinstance(value, list):
        return [repair_value(item) for item in value]
    if isinstance(value, dict):
        return {key: repair_value(item) for key, item in value.items()}
    return value

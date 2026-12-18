"""Normalized patch history for Linux (apt/rpm) and Windows (Windows Update).

Collectors (SSH, WinRM, Linux Agent, Windows Agent) deliver raw output. This
module turns that output into one stable JSON shape that is stored as the
``patch/patch_history`` finding and reused by the UI, the change timeline and
the i-doit export:

    {
      "format": "apt" | "rpm" | "windows",
      "entries": [ { "id", "installed_at", "title", "category", "result",
                     "operation", "counts", "packages", "command", "source" } ],
      "reboot_required": true | false | null,
      "total_entries": int,
      "truncated": bool,
    }

Entries are ordered newest first. The module only depends on the standard
library so that it can also be exercised without the application stack.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

PATCH_FINDING_TYPE = "patch"
PATCH_FINDING_KEY = "patch_history"

MAX_ENTRIES = 200
MAX_PACKAGES_PER_ENTRY = 100
RPM_TRANSACTION_GAP_SECONDS = 600

APT_MARKER = "#lanlens-patch-format:apt-history"
RPM_MARKER = "#lanlens-patch-format:rpm-installtime"
REBOOT_MARKER = "#lanlens-reboot-required:yes"

# Categories that represent an actual patch (as opposed to a newly installed or
# removed package). Used for "last patch" and the 30/90 day counters.
PATCH_CATEGORIES = {
    "upgrade", "update", "security_update", "cumulative_update",
    "servicing_stack_update", "hotfix", "driver_update", "feature_update",
}

# Read-only and bounded: the newest ~150 KB of the apt history (rotated .gz
# files included, oldest first) or the newest 2500 rpm install records.
LINUX_PATCH_COMMAND = (
    "if [ -r /var/log/apt/history.log ]; then "
    f"echo '{APT_MARKER}'; "
    "for f in $(ls -1tr /var/log/apt/history.log* 2>/dev/null); do "
    "case \"$f\" in *.gz) gzip -dc \"$f\" 2>/dev/null;; *) cat \"$f\" 2>/dev/null;; esac; "
    "done | tail -c 150000; "
    "elif command -v rpm >/dev/null 2>&1; then "
    f"echo '{RPM_MARKER}'; "
    "rpm -qa --qf '%{INSTALLTIME}\\t%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n' 2>/dev/null "
    "| sort -n | tail -n 2500; "
    "fi; "
    f"if [ -f /var/run/reboot-required ]; then echo '{REBOOT_MARKER}'; fi; true"
)

# Windows Update history (with time, title, result) plus Get-HotFix as a
# fallback for systems where the update history is incomplete. Defender
# signature updates are skipped: they arrive several times a day and would hide
# the real patches. The command deliberately avoids double quotes because the
# Windows Agent passes it to powershell.exe -Command "...".
WINDOWS_PATCH_COMMAND = (
    "$ProgressPreference='SilentlyContinue'; "
    "$r=New-Object System.Collections.ArrayList; "
    "try { $q=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); "
    "$n=$q.GetTotalHistoryCount(); "
    "if ($n -gt 0) { foreach ($h in $q.QueryHistory(0, [Math]::Min($n, 1000))) { "
    "if ($h.Operation -ne 1 -and $h.Operation -ne 2) { continue }; "
    "if ($h.Title -match 'KB2267602|KB4052623|KB2461484|Security Intelligence Update|Definition Update') { continue }; "
    "$kb=''; if ($h.Title -match 'KB\\d{6,8}') { $kb=$Matches[0] }; "
    "[void]$r.Add([pscustomobject]@{Id=$kb; Title=$h.Title; InstalledOn=$h.Date.ToString('s')+'Z'; "
    "Operation=[int]$h.Operation; Result=[int]$h.ResultCode; Source='windows_update'}); "
    "if ($r.Count -ge 200) { break } } } } catch { }; "
    "try { foreach ($f in (Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 150)) { "
    "$d=''; if ($f.InstalledOn) { $d=([datetime]$f.InstalledOn).ToString('yyyy-MM-dd') }; "
    "[void]$r.Add([pscustomobject]@{Id=$f.HotFixID; Title=$f.Description; InstalledOn=$d; "
    "Operation=1; Result=2; Source='hotfix'}) } } catch { }; "
    "ConvertTo-Json -InputObject @($r) -Compress -Depth 3"
)

_WINDOWS_RESULTS = {
    0: "not_started", 1: "in_progress", 2: "succeeded",
    3: "succeeded_with_errors", 4: "failed", 5: "aborted",
}
_APT_ACTIONS = {
    "Upgrade": "upgraded", "Downgrade": "downgraded", "Install": "installed",
    "Reinstall": "reinstalled", "Remove": "removed", "Purge": "removed",
}
_APT_PACKAGE = re.compile(r"([^\s,()]+) \(([^)]*)\)")
_KB = re.compile(r"KB\d{6,8}", re.IGNORECASE)


def _text(value: Any, limit: int = 255) -> str:
    if value is None:
        return ""
    return str(value).replace("\r", " ").replace("\n", " ").strip()[:limit]


# ── Linux: apt ────────────────────────────────────────────────────────────────

def _apt_time(value: str) -> Optional[str]:
    try:
        return datetime.strptime(" ".join(value.split()), "%Y-%m-%d %H:%M:%S").isoformat()
    except ValueError:
        return None


def _apt_block(lines: list[str]) -> Optional[dict[str, Any]]:
    fields: dict[str, str] = {}
    for line in lines:
        if ":" in line:
            name, value = line.split(":", 1)
            fields[name.strip()] = value.strip()
    installed_at = _apt_time(fields.get("Start-Date", ""))
    if not installed_at:
        return None
    counts = {"upgraded": 0, "downgraded": 0, "installed": 0, "reinstalled": 0, "removed": 0}
    packages: list[str] = []
    for field, action in _APT_ACTIONS.items():
        for name, versions in _APT_PACKAGE.findall(fields.get(field, "")):
            parts = [part.strip() for part in versions.split(",") if part.strip() and part.strip() != "automatic"]
            name = name.split(":", 1)[0]
            counts[action] += 1
            if action in ("upgraded", "downgraded") and len(parts) >= 2:
                packages.append(f"{name} {parts[0]} → {parts[1]}")
            elif action == "removed":
                packages.append(f"{name} {parts[0]} (removed)" if parts else f"{name} (removed)")
            else:
                packages.append(f"{name} {parts[0]}" if parts else name)
    total = sum(counts.values())
    if not total:
        return None
    if counts["upgraded"] or counts["downgraded"]:
        category = "upgrade"
    elif counts["installed"] or counts["reinstalled"]:
        category = "install"
    else:
        category = "remove"
    summary = ", ".join(f"{count} {action}" for action, count in counts.items() if count)
    return {
        "id": f"apt:{installed_at}",
        "installed_at": installed_at,
        "title": f"apt: {summary}",
        "category": category,
        "result": "failed" if fields.get("Error") else "succeeded",
        "operation": "install",
        "counts": {action: count for action, count in counts.items() if count},
        "packages": packages[:MAX_PACKAGES_PER_ENTRY],
        "package_count": total,
        "command": _text(fields.get("Commandline"), 200),
        "source": "apt",
    }


def parse_apt_history(text: str) -> list[dict[str, Any]]:
    """Parse /var/log/apt/history.log content (possibly cut at the start)."""
    entries: list[dict[str, Any]] = []
    block: list[str] = []
    for line in text.splitlines():
        if line.startswith("Start-Date:"):
            if block:
                entry = _apt_block(block)
                if entry:
                    entries.append(entry)
            block = [line]
        elif block:
            block.append(line)
    if block:
        entry = _apt_block(block)
        if entry:
            entries.append(entry)
    return entries


# ── Linux: rpm ────────────────────────────────────────────────────────────────

def parse_rpm_installtimes(text: str, gap_seconds: int = RPM_TRANSACTION_GAP_SECONDS) -> list[dict[str, Any]]:
    """Group ``rpm -qa`` install times into transactions.

    rpm only knows the current package set, so a group means "packages whose
    current version was installed at about this time" (an update run).
    """
    records: list[tuple[int, str]] = []
    for line in text.splitlines():
        parts = line.strip().split("\t")
        if len(parts) < 3 or not parts[0].isdigit() or parts[1] == "gpg-pubkey":
            continue
        records.append((int(parts[0]), f"{parts[1]} {parts[2]}"))
    records.sort()
    groups: list[list[tuple[int, str]]] = []
    for record in records:
        if groups and record[0] - groups[-1][-1][0] <= gap_seconds:
            groups[-1].append(record)
        else:
            groups.append([record])
    entries = []
    for group in groups:
        started = datetime.fromtimestamp(group[0][0], tz=timezone.utc).replace(tzinfo=None).isoformat() + "Z"
        count = len(group)
        entries.append({
            "id": f"rpm:{group[0][0]}",
            "installed_at": started,
            "title": f"rpm: {count} package{'s' if count != 1 else ''} updated or installed",
            "category": "update",
            "result": "succeeded",
            "operation": "install",
            "counts": {"updated_or_installed": count},
            "packages": [name for _, name in group][:MAX_PACKAGES_PER_ENTRY],
            "package_count": count,
            "command": "",
            "source": "rpm",
        })
    return entries


# ── Windows ──────────────────────────────────────────────────────────────────

def _windows_category(title: str, source: str) -> str:
    lowered = title.lower()
    # Windows Update titles are localized; these are the English and German terms.
    if "security" in lowered or "sicherheits" in lowered:
        return "security_update"
    if "cumulative" in lowered or "kumulativ" in lowered:
        return "cumulative_update"
    if "servicing stack" in lowered or "stapelupdate" in lowered:
        return "servicing_stack_update"
    if "driver" in lowered or "treiber" in lowered:
        return "driver_update"
    if "feature update" in lowered or "funktionsupdate" in lowered:
        return "feature_update"
    if "hotfix" in lowered:
        return "hotfix"
    return "update"


def _windows_time(value: Any) -> str:
    text = _text(value, 40)
    if not text:
        return ""
    if match := re.fullmatch(r"/Date\((-?\d+)\)/", text):
        moment = datetime.fromtimestamp(int(match[1]) / 1000, tz=timezone.utc)
        return moment.replace(tzinfo=None, microsecond=0).isoformat() + "Z"
    for pattern in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%m/%d/%Y"):
        try:
            parsed = datetime.strptime(text, pattern)
        except ValueError:
            continue
        if pattern == "%Y-%m-%dT%H:%M:%SZ":
            return parsed.isoformat() + "Z"
        return parsed.date().isoformat() if pattern in ("%Y-%m-%d", "%m/%d/%Y") else parsed.isoformat()
    return ""


def parse_windows_updates(items: Iterable[Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    update_kbs: set[str] = set()
    hotfixes: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        source = _text(item.get("Source") or item.get("source"), 32) or "windows_update"
        title = _text(item.get("Title") or item.get("title") or item.get("Description"))
        kb = _text(item.get("Id") or item.get("id") or item.get("HotFixID"), 32).upper()
        if not kb and (match := _KB.search(title)):
            kb = match[0].upper()
        if not title and not kb:
            continue
        installed_at = _windows_time(item.get("InstalledOn") or item.get("installed_at") or item.get("Date"))
        try:
            result = _WINDOWS_RESULTS.get(int(item.get("Result", item.get("result", 2))), "unknown")
        except (TypeError, ValueError):
            result = "unknown"
        try:
            operation = "uninstall" if int(item.get("Operation", 1)) == 2 else "install"
        except (TypeError, ValueError):
            operation = "install"
        if source == "hotfix":
            display = f"{kb} – {title}" if kb and title and kb not in title.upper() else (kb or title)
        else:
            display = title or kb
        entry = {
            "id": f"{'hotfix' if source == 'hotfix' else 'wu'}:{kb or title[:80]}:{installed_at}",
            "installed_at": installed_at,
            "title": display,
            "kb": kb,
            "category": _windows_category(title, source),
            "result": result,
            "operation": operation,
            "counts": {},
            "packages": [],
            "package_count": 0,
            "command": "",
            "source": "hotfix" if source == "hotfix" else "windows_update",
        }
        if source == "hotfix":
            hotfixes.append(entry)
        else:
            if kb:
                update_kbs.add(kb)
            entries.append(entry)
    # Get-HotFix only adds KBs that the Windows Update history does not know.
    seen_hotfixes: set[str] = set()
    for entry in hotfixes:
        if entry["kb"] in update_kbs or entry["kb"] in seen_hotfixes:
            continue
        seen_hotfixes.add(entry["kb"])
        entries.append(entry)
    return entries


# ── Entry point ──────────────────────────────────────────────────────────────

def _sort_key(entry: dict[str, Any]) -> tuple[str, str]:
    return (str(entry.get("installed_at") or ""), str(entry.get("id") or ""))


def _finish(fmt: str, entries: list[dict[str, Any]], reboot_required: Optional[bool]) -> dict[str, Any]:
    unique: dict[str, dict[str, Any]] = {}
    for entry in entries:
        unique.setdefault(entry["id"], entry)
    ordered = sorted(unique.values(), key=_sort_key, reverse=True)
    return {
        "format": fmt,
        "entries": ordered[:MAX_ENTRIES],
        "reboot_required": reboot_required,
        "total_entries": len(ordered),
        "truncated": len(ordered) > MAX_ENTRIES,
    }


def normalize_patch_history(raw: Any) -> Optional[dict[str, Any]]:
    """Return the normalized patch history, or ``None`` if nothing usable.

    ``None`` means "collector unavailable": callers must then keep the previous
    observation instead of storing an empty history.
    """
    for _ in range(2):
        if not isinstance(raw, str):
            break
        stripped = raw.strip()
        if not stripped.startswith(("[", "{", '"')):
            break
        try:
            raw = json.loads(stripped)
        except ValueError:
            break
    if isinstance(raw, dict) and isinstance(raw.get("entries"), list):
        # Already normalized (idempotent re-normalization of stored values).
        entries = [entry for entry in raw["entries"] if isinstance(entry, dict) and entry.get("id")]
        reboot = raw.get("reboot_required")
        return _finish(_text(raw.get("format"), 16) or "unknown", entries, reboot if isinstance(reboot, bool) else None)
    if isinstance(raw, dict):
        raw = [raw]
    if isinstance(raw, list):
        return _finish("windows", parse_windows_updates(raw), None)
    if not isinstance(raw, str):
        return None
    reboot_required = True if REBOOT_MARKER in raw else None
    text = raw.replace(REBOOT_MARKER, "")
    if APT_MARKER in text:
        body = text.split(APT_MARKER, 1)[1]
        return _finish("apt", parse_apt_history(body), bool(reboot_required))
    if RPM_MARKER in text:
        body = text.split(RPM_MARKER, 1)[1]
        return _finish("rpm", parse_rpm_installtimes(body), reboot_required)
    return None


def patch_entries(value: Any) -> list[dict[str, Any]]:
    normalized = normalize_patch_history(value)
    return list(normalized["entries"]) if normalized else []


IDOIT_PATCH_FIELDS = (
    "patch_summary", "last_patch_at", "patch_last_title", "patch_count_30d", "patch_count_90d",
    "patch_failed_count", "patch_reboot_required", "patch_kb_numbers", "patch_list",
)


# ── Summaries (UI, timeline, i-doit) ─────────────────────────────────────────

def _entry_moment(entry: dict[str, Any]) -> Optional[datetime]:
    text = str(entry.get("installed_at") or "").rstrip("Z")
    for pattern in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, pattern)
        except ValueError:
            continue
    return None


def is_patch(entry: dict[str, Any]) -> bool:
    return (entry.get("category") in PATCH_CATEGORIES and entry.get("operation", "install") == "install"
            and entry.get("result") in ("succeeded", "succeeded_with_errors", None))


def summarize_patch_history(value: Any, now: Optional[datetime] = None) -> Optional[dict[str, Any]]:
    normalized = normalize_patch_history(value)
    if normalized is None:
        return None
    now = now or datetime.utcnow()
    patches = [entry for entry in normalized["entries"] if is_patch(entry)]
    latest = patches[0] if patches else None

    def within(days: int) -> int:
        border = now - timedelta(days=days)
        return sum(1 for entry in patches if (moment := _entry_moment(entry)) and moment >= border)

    return {
        "format": normalized["format"],
        "last_patch_at": latest.get("installed_at") if latest else None,
        "last_patch_title": latest.get("title") if latest else None,
        "patches_30d": within(30),
        "patches_90d": within(90),
        "failed": sum(1 for entry in normalized["entries"] if entry.get("result") in ("failed", "aborted")),
        "total_entries": normalized["total_entries"],
        "reboot_required": normalized["reboot_required"],
    }


def _display_time(value: Any) -> str:
    text = str(value or "").rstrip("Z").replace("T", " ")
    return text[:16] if len(text) >= 16 else text or "unknown date"


def _package_preview(entry: dict[str, Any], limit: int = 3) -> str:
    packages = entry.get("packages") or []
    if not packages:
        return ""
    preview = ", ".join(str(package) for package in packages[:limit])
    remaining = int(entry.get("package_count") or len(packages)) - min(limit, len(packages))
    return preview + (f" (+{remaining})" if remaining > 0 else "")


def patch_summary_text(value: Any, recent: int = 10, now: Optional[datetime] = None) -> Optional[str]:
    summary = summarize_patch_history(value, now)
    if summary is None:
        return None
    lines = ["LanLens patch history"]
    if summary["last_patch_at"]:
        lines.append(f"Last patch: {_display_time(summary['last_patch_at'])} ({summary['last_patch_title']})")
    else:
        lines.append("Last patch: none recorded")
    lines.append(f"Patches in the last 30 days: {summary['patches_30d']} · 90 days: {summary['patches_90d']}")
    if summary["failed"]:
        lines.append(f"Failed or aborted installations: {summary['failed']}")
    if summary["reboot_required"] is not None:
        lines.append(f"Reboot required: {'yes' if summary['reboot_required'] else 'no'}")
    entries = patch_entries(value)[:recent]
    if entries:
        lines.append("Recent changes:")
        for entry in entries:
            detail = _package_preview(entry)
            result = "" if entry.get("result") in ("succeeded", None) else f" [{entry.get('result')}]"
            lines.append(f"- {_display_time(entry.get('installed_at'))} · {entry.get('title')}{result}"
                         + (f" · {detail}" if detail else ""))
    return "\n".join(lines)[:4000]


def last_patch_date(value: Any) -> Optional[str]:
    summary = summarize_patch_history(value)
    if not summary or not summary["last_patch_at"]:
        return None
    return str(summary["last_patch_at"])[:10]


def idoit_patch_values(value: Any, now: Optional[datetime] = None) -> dict[str, Optional[str]]:
    """Mapping sources for i-doit. Without a patch history every value is None."""
    summary = summarize_patch_history(value, now) if value is not None else None
    if summary is None:
        return dict.fromkeys(IDOIT_PATCH_FIELDS)
    patches = [entry for entry in patch_entries(value) if is_patch(entry)]
    kbs = list(dict.fromkeys(str(entry["kb"]) for entry in patches if entry.get("kb")))
    lines = []
    for entry in patches[:50]:
        detail = _package_preview(entry, limit=100)
        lines.append(f"{_display_time(entry.get('installed_at'))} · {entry.get('title')}" + (f" · {detail}" if detail else ""))
    reboot = summary["reboot_required"]
    return {
        "patch_summary": patch_summary_text(value, now=now),
        "last_patch_at": last_patch_date(value),
        "patch_last_title": summary["last_patch_title"],
        "patch_count_30d": str(summary["patches_30d"]),
        "patch_count_90d": str(summary["patches_90d"]),
        "patch_failed_count": str(summary["failed"]),
        "patch_reboot_required": None if reboot is None else "yes" if reboot else "no",
        "patch_kb_numbers": ", ".join(kbs) or None,
        "patch_list": _whole_lines(lines, 8000) or None,
    }


def _whole_lines(lines: list[str], limit: int) -> str:
    """Join complete lines only; a truncated entry would state something false."""
    result: list[str] = []
    size = 0
    for line in lines:
        size += len(line) + 1
        if size > limit:
            break
        result.append(line)
    return "\n".join(result)


# ── i-doit logbook planning ──────────────────────────────────────────────────

LOGBOOK_INITIAL_BACKFILL = 25
LOGBOOK_MAX_PER_SYNC = 50


def logbook_message(entry: dict[str, Any]) -> str:
    prefix = "Patch" if entry.get("category") in PATCH_CATEGORIES else "Software change"
    if entry.get("operation") == "uninstall":
        prefix += " removed"
    if entry.get("result") not in ("succeeded", None):
        prefix += f" ({entry.get('result')})"
    message = f"LanLens: {prefix}: {entry.get('title') or entry.get('id')}"
    names = [str(package).split(" ", 1)[0] for package in (entry.get("packages") or [])[:3]]
    if names:
        more = int(entry.get("package_count") or 0) - len(names)
        message += f" ({', '.join(names)}{f' +{more}' if more > 0 else ''})"
    return message[:255]


def logbook_description(entry: dict[str, Any]) -> str:
    lines = [
        f"Installed: {_display_time(entry.get('installed_at'))}",
        f"Category: {entry.get('category') or '-'}",
        f"Result: {entry.get('result') or '-'}",
        f"Source: {entry.get('source') or '-'}",
    ]
    if entry.get("kb"):
        lines.append(f"KB: {entry['kb']}")
    if entry.get("command"):
        lines.append(f"Command: {entry['command']}")
    packages = entry.get("packages") or []
    if packages:
        lines.append(f"Packages ({entry.get('package_count') or len(packages)}):")
        lines.extend(f"- {package}" for package in packages[:60])
        if len(packages) > 60:
            lines.append(f"- … {len(packages) - 60} more")
    return "\n".join(lines)[:4000]


def pending_logbook_entries(value: Any, cursor: Optional[list[str]],
                            initial_backfill: int = LOGBOOK_INITIAL_BACKFILL,
                            limit: int = LOGBOOK_MAX_PER_SYNC) -> list[dict[str, Any]]:
    """Entries not yet written to the i-doit logbook, oldest first.

    ``cursor`` is ``[installed_at, id]`` of the newest transferred entry. Without
    a cursor only the most recent ``initial_backfill`` entries are transferred
    so that enabling the option does not flood the logbook with years of
    history.
    """
    entries = sorted(patch_entries(value), key=_sort_key)
    if cursor and len(cursor) == 2:
        marker = (str(cursor[0]), str(cursor[1]))
        entries = [entry for entry in entries if _sort_key(entry) > marker]
    else:
        entries = entries[-initial_backfill:] if initial_backfill > 0 else []
    return [{
        "id": entry["id"],
        "installed_at": entry.get("installed_at") or "",
        "message": logbook_message(entry),
        "description": logbook_description(entry),
    } for entry in entries[:limit]]

"""Turn normalized patch histories into comparable patch rows and group them.

Only the standard library is used so the rules can be tested on their own;
``patch_inventory`` supplies the observations from the database.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

from .patch_history import PATCH_CATEGORIES, patch_entries, summarize_patch_history
from .sorting import sort_rows
from .text_repair import repair_text, repair_value

PATCH_RESULTS = ("succeeded", "succeeded_with_errors", "failed", "aborted", "in_progress", "not_started", "unknown")
FAILED_RESULTS = {"failed", "aborted"}
PATCH_COLUMNS = {
    "name": lambda row: row["name"],
    "platform": lambda row: row["platform"],
    "category": lambda row: row["category"],
    "installed_on": lambda row: len(row["succeeded"]),
    "last_installed_at": lambda row: row["last_installed_at"],
    "state": lambda row: len(row["devices"]) - len(row["succeeded"]),
}
DEVICE_COLUMNS = {
    "name": lambda row: row["name"],
    "segment_name": lambda row: row["segment_name"],
    "last_installed_at": lambda row: row["last_installed_at"],
    "patch_count": lambda row: len(row["patches"]),
    "state": lambda row: (row["unresolved_count"], row["reboot_required"] is True),
}
_PACKAGE_UPGRADE = re.compile(r"^(\S+) (\S+) → (\S+)$")
_PACKAGE_VERSION = re.compile(r"^(\S+) (\S+)$")


def patch_id(platform: str, identity: str) -> str:
    return hashlib.sha256(f"{platform}\0{identity.casefold()}".encode()).hexdigest()


def _windows_name(title: str) -> str:
    """"2026-12 Cumulative Update for ... (KB5031364)" without the repeated KB."""
    return re.sub(r"\s*\(KB\d{6,8}\)\s*$", "", title, flags=re.IGNORECASE).strip() or title


def patch_rows(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Rows of one history entry: a Windows update, or each updated package.

    Newly installed or removed packages are software changes, not patches.
    """
    category = str(entry.get("category") or "update")
    if category not in PATCH_CATEGORIES:
        return []
    common = {
        "installed_at": str(entry.get("installed_at") or ""),
        "category": category,
        "result": entry.get("result") or "unknown",
        "operation": entry.get("operation") or "install",
    }
    if entry.get("source") not in ("apt", "rpm"):
        kb = str(entry.get("kb") or "")
        title = str(entry.get("title") or kb)
        return [{**common, "platform": "windows", "id": patch_id("windows", kb or title), "kb": kb,
                 "name": _windows_name(title), "version": "", "previous_version": ""}]
    rows = []
    for package in entry.get("packages") or []:
        text = str(package)
        if match := _PACKAGE_UPGRADE.match(text):
            name, previous, version = match.groups()
        elif entry.get("source") == "rpm" and (match := _PACKAGE_VERSION.match(text)):
            # rpm only records the current version, not the replaced one.
            (name, version), previous = match.groups(), ""
        else:
            continue
        rows.append({**common, "platform": "linux", "id": patch_id("linux", name), "kb": "",
                     "name": name, "version": version, "previous_version": previous})
    return rows


def omitted_packages(entry: dict[str, Any]) -> int:
    """Packages of a large update run that the history does not name."""
    if entry.get("source") not in ("apt", "rpm") or entry.get("category") not in PATCH_CATEGORIES:
        return 0
    try:
        return max(0, int(entry.get("package_count") or 0) - len(entry.get("packages") or []))
    except (TypeError, ValueError):
        return 0


def _outcome(rows: Iterable[dict[str, Any]]) -> tuple[set[str], set[str]]:
    """Patch IDs that were installed, and those that only ever failed."""
    succeeded, failed = set(), set()
    for row in rows:
        if row["result"] in FAILED_RESULTS:
            failed.add(row["id"])
        elif row["result"] not in ("in_progress", "not_started") and row["operation"] != "uninstall":
            succeeded.add(row["id"])
    return succeeded, failed - succeeded


def group_patches(observations: Iterable[dict[str, Any]], *, search="", device="", patch="", version="",
                  device_class="", source="", category="", result="", platform="", days=0,
                  group_by="patch", selected_patch_id=None, selected_device_id=None,
                  offset=0, limit=25, sort="", direction="asc", now: Optional[datetime] = None) -> dict[str, Any]:
    """Filter and group observations ``{device fields, "source", "value"}``."""
    terms = {key: repair_text(value.strip()).casefold() for key, value in
             {"search": search, "device": device, "patch": patch, "version": version,
              "device_class": device_class, "source": source}.items()}

    def contains(term: str, *values: Any) -> bool:
        return not term or any(term in str(value or "").casefold() for value in values)

    since = ((now or datetime.utcnow()) - timedelta(days=days)).isoformat()[:19] if days else ""
    patches: dict[str, dict[str, Any]] = {}
    devices: dict[int, dict[str, Any]] = {}
    installations: list[dict[str, Any]] = []
    installation_count = omitted = 0
    # The state of the whole fleet in this period, whatever else is filtered.
    summary = {"devices": 0, "patched": 0, "failed": 0, "reboot_required": 0}
    for item in observations:
        device_fields = (item["device_name"], item.get("hostname"), item.get("ip_address"), item["device_id"])
        value = repair_value(item["value"])
        reboot_required = (summarize_patch_history(value) or {}).get("reboot_required")
        entries = []
        for entry in patch_entries(value):
            installed_at = str(entry.get("installed_at") or "").rstrip("Z")
            if not since or installed_at >= since[:len(installed_at)]:
                entries.append((entry, patch_rows(entry)))
        succeeded, unresolved = _outcome(row for _, rows in entries for row in rows)
        summary["devices"] += 1
        summary["patched"] += bool(succeeded)
        summary["failed"] += bool(unresolved)
        summary["reboot_required"] += reboot_required is True
        if not (contains(terms["device"], *device_fields) and contains(terms["device_class"], item.get("device_class"))
                and contains(terms["source"], item.get("source"))):
            continue
        device_hit = not terms["search"] or contains(terms["search"], *device_fields, item.get("device_class"), item.get("source"))
        for entry, entry_rows in entries:
            if (category and entry.get("category") != category) or (result and (entry.get("result") or "unknown") != result):
                continue
            matched = False
            for row in entry_rows:
                if platform and row["platform"] != platform:
                    continue
                if not (contains(terms["patch"], row["name"], row["kb"])
                        and contains(terms["version"], row["version"], row["previous_version"])
                        and (device_hit or contains(terms["search"], row["name"], row["kb"], row["version"]))):
                    continue
                if selected_patch_id and row["id"] != selected_patch_id:
                    continue
                matched = True
                installation_count += 1
                failed = row["result"] in FAILED_RESULTS
                group = patches.setdefault(row["id"], {
                    "id": row["id"], "name": row["name"], "kb": row["kb"], "platform": row["platform"],
                    "category": row["category"], "versions": set(), "devices": set(), "succeeded": set(), "installation_count": 0,
                    "failed_count": 0, "last_installed_at": ""})
                if row["kb"] and row["name"].upper().startswith("KB") < group["name"].upper().startswith("KB"):
                    # Prefer the Windows Update title over the bare "KB… – Update" of Get-HotFix.
                    group["name"], group["category"] = row["name"], row["category"]
                if row["version"]:
                    group["versions"].add(row["version"])
                group["devices"].add(item["device_id"])
                if row["id"] in succeeded:
                    group["succeeded"].add(item["device_id"])
                group["installation_count"] += 1
                group["failed_count"] += failed
                group["last_installed_at"] = max(group["last_installed_at"], row["installed_at"])
                host = devices.get(item["device_id"])
                if host is None:
                    host = devices[item["device_id"]] = {
                        "id": item["device_id"], "name": item["device_name"], "ip_address": item.get("ip_address"),
                        "device_class": item.get("device_class"), "segment_name": item.get("segment_name"),
                        "patches": set(), "installation_count": 0, "failed_count": 0, "unresolved_count": len(unresolved),
                        "last_installed_at": "", "reboot_required": reboot_required}
                host["patches"].add(row["id"])
                host["installation_count"] += 1
                host["failed_count"] += failed
                host["last_installed_at"] = max(host["last_installed_at"], row["installed_at"])
                if selected_patch_id or selected_device_id is not None:
                    installations.append({
                        "device_id": item["device_id"], "device_name": item["device_name"],
                        "ip_address": item.get("ip_address"), "source": item.get("source"),
                        "patch_id": row["id"], "patch_name": row["name"],
                        **{key: row[key] for key in ("kb", "platform", "version", "previous_version",
                                                     "installed_at", "category", "result", "operation")}})
            if matched:
                omitted += omitted_packages(entry)
    common = {"patch_count": len(patches), "device_count": len(devices), "installation_count": installation_count,
              "omitted_packages": omitted, "summary": summary, "patches": [], "devices": [], "installations": []}
    page = slice(offset, offset + limit)
    if selected_patch_id or selected_device_id is not None:
        installations.sort(key=lambda row: (row["device_name"].casefold(), row["patch_name"].casefold(), row["version"]))
        installations.sort(key=lambda row: row["installed_at"], reverse=True)
        if selected_patch_id:
            # Failed attempts first: that is what the detail view is opened for.
            installations.sort(key=lambda row: row["result"] not in FAILED_RESULTS)
        return {**common, "installations": installations[page], "total": len(installations)}
    if group_by == "device":
        rows = sorted(devices.values(), key=lambda row: (
            not row["unresolved_count"], row["reboot_required"] is not True, row["name"].casefold(), row["id"]))
        rows = sort_rows(rows, sort, direction, DEVICE_COLUMNS)
        return {**common, "total": len(rows), "devices": [
            {**{key: value for key, value in row.items() if key != "patches"}, "patch_count": len(row["patches"])}
            for row in rows[page]]}
    ordered = sorted(patches.values(), key=lambda row: (row["name"].casefold(), row["id"]))
    ordered.sort(key=lambda row: row["last_installed_at"], reverse=True)
    ordered = sort_rows(ordered, sort, direction, PATCH_COLUMNS)
    return {**common, "total": len(ordered), "patches": [
        {**{key: value for key, value in row.items() if key not in ("devices", "succeeded")},
         "versions": sorted(row["versions"]), "device_count": len(row["devices"]),
         "succeeded_device_count": len(row["succeeded"])}
        for row in ordered[page]]}

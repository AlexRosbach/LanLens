"""Choose an OS without turning a VMware observation into a device edit."""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy import func

from ..models import DeepScanFinding, DeepScanRun
from .hardware_inventory import decode_hardware_value


def os_title(raw: Any) -> str | None:
    """Read an OS name from an agent, WinRM, os-release or a documented value."""
    value = decode_hardware_value(raw)
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    if isinstance(value, dict):
        name = next((value[k].strip() for k in ("Caption", "caption", "PRETTY_NAME", "pretty_name", "Name", "name")
                     if isinstance(value.get(k), str) and value[k].strip()), "")
        version = value.get("Version") or value.get("version")
        if name and isinstance(version, str) and version.strip() and not name.endswith(version.strip()):
            name += " " + version.strip()
    elif isinstance(value, str):
        name = value.strip()
        if re.search(r"(?m)^\s*[A-Z_]+=", name):
            fields = {}
            for line in name.splitlines():
                key, _, part = line.strip().partition("=")
                if key in {"PRETTY_NAME", "NAME", "VERSION_ID"}:
                    fields[key] = part.strip().strip("\"'")
            name = fields.get("PRETTY_NAME") or fields.get("NAME", "")
            if name and not fields.get("PRETTY_NAME") and fields.get("VERSION_ID"):
                name += " " + fields["VERSION_ID"]
    else:
        return None
    if not name or len(name) > 255 or any(c in name for c in "\r\n{}[]<>|="):
        return None
    # A display architecture is not a release number.
    name = re.sub(r"\s+\((?:32[- ]?bit|64[- ]?bit|x86_64|x64|arm64)\)$", "", " ".join(name.split()), flags=re.I).strip()
    if (name.casefold() in {"", "-", "unknown", "none", "null", "n/a", "na", "not available", "not specified",
                            "unavailable", "other", "other os", "unknown os", "not installed"}
            or not any(c.isalpha() for c in name)
            or re.match(r"(?i)^(?:unknown\b|(?:linux\s+)?\d+\.\d+\.\d+)", name)
            or re.match(r"(?i)^(?:error:|cat:|sh:|access (?:is )?denied|permission denied|Get-CimInstance\b|#< CLIXML)", name)):
        return None
    return name


def vmware_os_title(raw: Any) -> str | None:
    """Only specific guest-reported names can identify an OS in the CMDB."""
    name = os_title(raw) if isinstance(raw, str) else None
    if not name or re.search(r"(?i)^(?:other|unknown|generic|unspecified)\b|\bor (?:later|newer|higher|earlier|above)\b", name):
        return None
    if (name.casefold() in {"linux", "windows", "microsoft windows", "windows server", "microsoft windows server",
                            "unix", "guest os", "linux guest", "linux kernel", "vmware tools"}
            or re.fullmatch(r"[A-Za-z0-9_]+Guest|[A-Za-z0-9]+(?:_[A-Za-z0-9]+)+", name, re.I)
            or re.match(r"(?i)^(?:linux\s+)?\d+(?:\.\d+)+", name)):
        return None
    return name


def latest_guest_os_by_device(db, device_ids):
    """Newest usable guest observation, independent of the last VMware poll."""
    if db is None or not device_ids:
        return {}
    finding = DeepScanFinding
    candidates = (db.query(finding.device_id, finding.id, finding.observed_at, finding.value_json)
                  .join(DeepScanRun, DeepScanRun.id == finding.run_id)
                  .filter(finding.device_id.in_(device_ids), DeepScanRun.device_id == finding.device_id,
                          DeepScanRun.status == "done", finding.finding_type == "os",
                          finding.key.in_(("release", "operating_system"))))
    order = (finding.observed_at.desc(), finding.id.desc())
    ranked = candidates.add_columns(func.row_number().over(
        partition_by=finding.device_id, order_by=order).label("rank")).subquery()
    result = {}
    incomplete = set()
    for device_id, value in db.query(ranked.c.device_id, ranked.c.value_json).filter(ranked.c.rank == 1):
        if title := os_title(value):
            result[device_id] = title
        else:
            incomplete.add(device_id)
    # Some agents send only a kernel. Look further back only for those devices,
    # never fetch the entire OS history for every device on the dashboard.
    if incomplete:
        older = candidates.filter(finding.device_id.in_(list(incomplete))).order_by(*order)
        for device_id, _, _, value in older.yield_per(128):
            if device_id in incomplete and (title := os_title(value)):
                result[device_id] = title
                incomplete.remove(device_id)
                if not incomplete:
                    break
    return result


def effective_os(device, guest_os, vmware):
    """Successful guest observation, then device documentation, then VMware."""
    if guest_os:
        return guest_os, "deep_scan"
    if documented := os_title(device.os_info):
        return documented, "device"
    if reported := vmware.get("guest_os"):
        return reported, "vmware"
    if host := vmware.get("host"):
        if version := os_title(host.get("hardware", {}).get("os_version")):
            return version, "vmware"
    return None, None

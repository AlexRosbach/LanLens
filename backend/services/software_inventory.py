"""Read-only software inventory derived from the latest successful software observation."""
import json
import re

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import DeepScanFinding, DeepScanRun, Device
from .idoit_application_status import (
    application_key, installation_status, status_context, summarize_status,
)
from .sorting import sort_rows

def parse_software(raw):
    """Accept agent/WinRM JSON and Linux package-manager text."""
    for _ in range(2):
        if not isinstance(raw, str):
            break
        try:
            raw = json.loads(raw)
        except (ValueError, TypeError):
            break
    if isinstance(raw, dict):
        raw = [raw]
    if isinstance(raw, str):
        items = []
        for line in raw.splitlines()[:2000]:
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                items.append({"name": parts[0], "version": parts[1], "architecture": parts[2] if len(parts) > 2 else ""})
            elif match := re.fullmatch(r"(.+?)-(\d[^ ]*-r\d+)", line):
                items.append({"name": match[1], "version": match[2]})
            else:
                items.append({"name": line})
        raw = items
    if not isinstance(raw, list):
        return
    for item in raw[:2000]:
        if not isinstance(item, dict):
            continue
        def field(*keys):
            for key in keys:
                value = item.get(key)
                if isinstance(value, (str, int, float)) and str(value).strip():
                    return str(value).strip()[:255]
            return ""
        name = field("Name", "name", "DisplayName", "display_name")
        if name:
            yield (name, field("Publisher", "publisher"), field("Version", "version", "DisplayVersion"),
                   field("Architecture", "architecture", "arch"))

def current_software_rows(db: Session, device_ids=None):
    """One current successful software observation per active device, everywhere."""
    latest = (
        db.query(DeepScanFinding.id.label("finding_id"),
                 func.row_number().over(
                     partition_by=DeepScanFinding.device_id,
                     order_by=(DeepScanFinding.observed_at.desc(), DeepScanFinding.id.desc()),
                 ).label("position"))
        .join(DeepScanRun, DeepScanRun.id == DeepScanFinding.run_id)
        .filter(DeepScanRun.status == "done", DeepScanFinding.key == "installed_software")
        .subquery()
    )
    rows = (db.query(DeepScanFinding, Device.id, Device.label, Device.hostname, Device.ip_address, Device.device_class)
            .join(latest, latest.c.finding_id == DeepScanFinding.id)
            .join(Device, Device.id == DeepScanFinding.device_id)
            .filter(latest.c.position == 1, Device.is_archived.is_(False), Device.ignored.is_(False)))
    if device_ids is not None:
        rows = rows.filter(Device.id.in_(device_ids))
    return rows.yield_per(50)


def application_catalog_rows(db: Session, device_ids=None):
    """Current installation rows with cached evidence for dashboard predicates."""
    context = status_context(db, device_ids)
    result = {}
    for finding, device_id, *_ in current_software_rows(db, device_ids):
        rows = result.setdefault(device_id, [])
        seen = set()
        for name, publisher, version, architecture in parse_software(finding.value_json):
            key = (application_key(name, publisher), version.casefold(), architecture.casefold())
            if key in seen:
                continue
            seen.add(key)
            rows.append({"name": name, "publisher": publisher, "version": version,
                         "architecture": architecture,
                         **installation_status(context, device_id, name, publisher, version)})
    return result


# Products, devices and installations share the names of their columns.
SORT_COLUMNS = {key: (lambda row, key=key: row.get(key)) for key in (
    "name", "publisher", "versions", "installation_count", "product_count", "ip_address", "device_class",
    "device_name", "version", "architecture", "observed_at", "catalog_status", "sync_status")}


def list_software_inventory(db: Session, search="", offset=0, limit=25, application_id=None,
                            device="", application="", publisher="", version="", architecture="",
                            device_class="", source="", group_by="application", selected_device_id=None,
                            catalog_status="", sync_status="", sort="", direction="asc"):
    def contains(term, *values):
        return not term or any(term in str(value or "").casefold() for value in values)

    terms = [value.strip().casefold() for value in
             (search, device, application, publisher, version, architecture, device_class, source)]
    search_term, device_term, application_term, publisher_term, version_term, arch_term, class_term, source_term = terms
    device_ids = [selected_device_id] if selected_device_id is not None else None
    context = status_context(db, device_ids)
    rows = current_software_rows(db, device_ids)
    groups = {}
    devices = set()
    device_groups = {}
    partial_by_device = sync_status == "partial" and (group_by == "device" or selected_device_id is not None)
    partial_device_rows = {}
    for finding, device_id, label, hostname, ip_address, classification in rows:
        if selected_device_id is not None and device_id != selected_device_id:
            continue
        device_name = label or hostname or ip_address or f"Device #{device_id}"
        if not (contains(device_term, device_name, hostname, ip_address, device_id)
                and contains(class_term, classification)
                and contains(source_term, finding.source)):
            continue
        for name, publisher, version, architecture in parse_software(finding.value_json):
            # All filters must match the same installation.
            if not (contains(application_term, name)
                    and contains(publisher_term, publisher)
                    and contains(version_term, version)
                    and contains(arch_term, architecture)
                    and contains(search_term, name, publisher, version, architecture,
                                 device_name, hostname, ip_address, classification, finding.source)):
                continue
            status = installation_status(context, device_id, name, publisher, version)
            if catalog_status and status["catalog_status"] != catalog_status:
                continue
            if sync_status and sync_status != "partial" and status["sync_status"] != sync_status:
                continue
            key = application_key(name, publisher)
            if partial_by_device:
                # Preserve the selected device's group when drilling into one
                # product; the other filters still match this same installation.
                partial_device_rows.setdefault(device_id, {})[(key, version.casefold(), architecture.casefold())] = status
            if application_id and key != application_id:
                continue
            devices.add(device_id)
            device_group = device_groups.setdefault(device_id, {
                "id": device_id, "name": device_name, "ip_address": ip_address,
                "device_class": classification, "products": set(), "installations": {},
            })
            device_group["products"].add(key)
            device_group["installations"][(key, version.casefold(), architecture.casefold())] = status
            group = groups.setdefault(key, {"id": key, "name": name, "publisher": publisher,
                                            "versions": set(), "devices": set(), "installations": {}})
            group["versions"].add(version)
            group["devices"].add(device_id)
            if application_id == key or not application_id:
                identity = (device_id, version.casefold(), architecture.casefold())
                group["installations"][identity] = {
                    "device_id": device_id, "device_name": device_name, "ip_address": ip_address,
                    "version": version, "architecture": architecture,
                    "observed_at": finding.observed_at.isoformat() + "Z" if finding.observed_at else None,
                    "source": finding.source,
                    **status,
                }
    if sync_status == "partial":
        # Partial belongs to the displayed grouping, never to an individual
        # assignment. Keep all contributing installations for its drilldown.
        if partial_by_device:
            eligible = {device_id for device_id, statuses in partial_device_rows.items()
                        if summarize_status(statuses.values())["sync_status"] == "partial"}
            for group in groups.values():
                group["installations"] = {key: row for key, row in group["installations"].items()
                                          if row["device_id"] in eligible}
                group["devices"] = {row["device_id"] for row in group["installations"].values()}
                group["versions"] = {row["version"] for row in group["installations"].values()}
            groups = {key: group for key, group in groups.items() if group["installations"]}
            device_groups = {key: group for key, group in device_groups.items() if key in eligible}
        else:
            groups = {key: group for key, group in groups.items()
                      if summarize_status(group["installations"].values())["sync_status"] == "partial"}
        devices = set()
        for group in device_groups.values():
            group["products"].intersection_update(groups)
            group["installations"] = {key: status for key, status in group["installations"].items() if key[0] in groups}
            if group["installations"]:
                devices.add(group["id"])
        device_groups = {key: group for key, group in device_groups.items() if key in devices}
    product_count = len(groups)
    installation_count = sum(len(g["installations"]) for g in groups.values())
    common = {"device_count": len(devices), "product_count": product_count,
              "installation_count": installation_count,
              "idoit_configured": context["configured"], "catalog_refreshed_at": context["refreshed_at"]}
    if group_by == "device" and not application_id and selected_device_id is None:
        device_rows = [
            {"id": g["id"], "name": g["name"], "ip_address": g["ip_address"],
             "device_class": g["device_class"], "product_count": len(g["products"]),
             "installation_count": len(g["installations"]),
             **summarize_status(g["installations"].values())}
            for g in device_groups.values()
        ]
        device_rows.sort(key=lambda g: (g["name"].casefold(), g["id"]))
        device_rows = sort_rows(device_rows, sort, direction, SORT_COLUMNS)
        return {**common, "products": [], "installations": [],
                "devices": device_rows[offset:offset+limit], "total": len(device_rows)}
    if application_id:
        installs = list(groups.get(application_id, {}).get("installations", {}).values())
        installs.sort(key=lambda i: (i["device_name"].casefold(), i["device_id"], i["version"], i["architecture"]))
        installs = sort_rows(installs, sort, direction, SORT_COLUMNS)
        return {**common, "products": [], "devices": [], "installations": installs[offset:offset+limit], "total": len(installs)}
    products = []
    for g in groups.values():
        products.append({"id": g["id"], "name": g["name"], "publisher": g["publisher"],
                         "versions": sorted(v for v in g["versions"] if v), "device_count": len(g["devices"]),
                         "installation_count": len(g["installations"]),
                         **summarize_status(g["installations"].values())})
    products.sort(key=lambda g: (g["name"].casefold(), g["publisher"].casefold(), g["id"]))
    products = sort_rows(products, sort, direction, SORT_COLUMNS)
    return {**common, "products": products[offset:offset+limit], "devices": [], "installations": [], "total": len(products)}

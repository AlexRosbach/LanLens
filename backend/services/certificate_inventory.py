"""All certificates LanLens knows about, from devices and from TLS ports (#191)."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import DeepScanFinding, DeepScanRun, Device, Notification, Segment, Service, Setting, TlsEndpoint
from .agent_queue import Locations
from .certificates import (
    CERTIFICATE_FINDING_KEY, CERTIFICATE_FINDING_TYPE, MAX_CERTIFICATES, STATUSES, certificate_entries, certificate_status, parse_time,
)
from .settings_helpers import get_setting_value, is_advanced_feature_enabled
from .sorting import sort_rows

logger = logging.getLogger(__name__)

FEATURE = "show_certificates_nav"
# Setting keys; all are off until an administrator turns them on.
CONFIG_KEYS = {
    "endpoint_scan_enabled": "certificate_endpoint_scan_enabled",
    "expiry_notifications_enabled": "certificate_expiry_notifications_enabled",
    "idoit_sync_enabled": "certificate_idoit_sync_enabled",
}
SOURCES = ("device", "endpoint")
NOTIFICATION_STAGES = ("expired", "critical", "expiring")
_ALERTS_KEY = "certificate_expiry_alerts"
_LAST_SCAN_KEY = "certificate_endpoint_scan_at"
_LAST_NOTIFY_KEY = "certificate_expiry_checked_at"


def get_config(db: Session) -> dict[str, Any]:
    return {**{name: get_setting_value(db, key, "false") == "true" for name, key in CONFIG_KEYS.items()},
            "last_endpoint_scan_at": get_setting_value(db, _LAST_SCAN_KEY)}


def set_value(db: Session, key: str, value: str) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value


def latest_findings(db: Session, device_ids: Optional[Iterable[int]] = None) -> list[tuple[DeepScanFinding, Device]]:
    """The newest certificate observation of every active device."""
    ranked = (db.query(DeepScanFinding.id.label("finding_id"), func.row_number().over(
                  partition_by=DeepScanFinding.device_id,
                  order_by=(DeepScanFinding.observed_at.desc(), DeepScanFinding.id.desc())).label("position"))
              .join(DeepScanRun, DeepScanRun.id == DeepScanFinding.run_id)
              .filter(DeepScanRun.status == "done", DeepScanFinding.finding_type == CERTIFICATE_FINDING_TYPE,
                      DeepScanFinding.key == CERTIFICATE_FINDING_KEY)).subquery()
    query = (db.query(DeepScanFinding, Device).join(ranked, ranked.c.finding_id == DeepScanFinding.id)
             .join(Device, Device.id == DeepScanFinding.device_id)
             .filter(ranked.c.position == 1, Device.is_archived.is_(False), Device.ignored.is_(False)))
    if device_ids is not None:
        query = query.filter(Device.id.in_(list(device_ids)))
    return query.all()


def _json(raw: Optional[str]) -> Any:
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def retain_unreadable(db: Session, device_id: int, report: dict[str, Any]) -> None:
    """Merge a partial collector result with the last known facts for inaccessible stores."""
    unreadable = set(report.get("unreadable") or [])
    incomplete = report.get("invalid") or report.get("omitted")
    if not unreadable and not incomplete:
        return  # An explicitly empty, complete report really does clear the inventory.
    previous = (db.query(DeepScanFinding)
                .join(DeepScanRun, DeepScanRun.id == DeepScanFinding.run_id)
                .filter(DeepScanFinding.device_id == device_id, DeepScanRun.status == "done",
                        DeepScanFinding.finding_type == CERTIFICATE_FINDING_TYPE, DeepScanFinding.key == CERTIFICATE_FINDING_KEY)
                .order_by(DeepScanFinding.observed_at.desc(), DeepScanFinding.id.desc()).first())
    if previous is None:
        return
    entries = report["certificates"]
    known = {entry["sha256"]: entry for entry in entries}
    for old in certificate_entries(_json(previous.value_json)):
        current = known.get(old["sha256"])
        observed = current["stores"] if current else []
        # The same certificate can be readable in one store but inaccessible in another.
        # Keep each missing copy's own timestamp across successive partial reports.
        prior_dates = old.get("retained_stores") or {}
        retained = {}
        for path in old.get("stores") or []:
            if path in observed:
                continue
            if incomplete or any(path == root or path.startswith(root + "/") for root in unreadable):
                retained[path] = prior_dates.get(path) or old.get("retained_at") or previous.observed_at.isoformat() + "Z"
        if not retained:
            continue
        if current:
            current["stores"] = sorted([*observed, *retained])
            current["retained_stores"] = retained
        elif len(entries) < MAX_CERTIFICATES:
            entries.append({**old, "stores": sorted(retained), "retained_stores": retained,
                            "retained_at": max(retained.values(), key=parse_time)})
        else:
            report["omitted"] += 1


def endpoint_observations(db: Session, device_ids: Optional[Iterable[int]] = None) -> list[dict[str, Any]]:
    """TLS ports and checked services with the protocol, cipher and certificate they offered."""
    result = []
    endpoints = db.query(TlsEndpoint, Device).join(Device, Device.id == TlsEndpoint.device_id)
    services = db.query(Service, Device).join(Device, Device.id == Service.device_id).filter(Service.tls_details_json.isnot(None))
    for query, source in ((endpoints, "port"), (services, "service")):
        query = query.filter(Device.is_archived.is_(False), Device.ignored.is_(False))
        if device_ids is not None:
            query = query.filter(Device.id.in_(list(device_ids)))
        for row, device in query:
            if source == "port":
                certificate, protocol, cipher = _json(row.details_json), row.protocol, row.cipher
                location, checked = f"{device.ip_address or '-'}:{row.port}", row.last_success_at
            else:
                details = _json(row.tls_details_json) or {}
                certificate, protocol, cipher = details.get("certificate"), details.get("protocol"), details.get("cipher")
                location, checked = row.url or f"{row.name}:{row.port or 443}", row.tls_checked_at
            if isinstance(certificate, dict) and certificate.get("sha256"):
                result.append({"device": device, "location": location, "protocol": protocol, "cipher": cipher,
                               "certificate": certificate, "observed_at": checked,
                               "unavailable": source == "port" and row.status == "unavailable"})
    return result


def collect_certificates(db: Session, device_ids: Optional[Iterable[int]] = None, now: Optional[datetime] = None) -> list[dict[str, Any]]:
    """One row per certificate and device, whatever number of places it was found in."""
    device_ids = None if device_ids is None else list(device_ids)
    now = now or datetime.utcnow()
    locations = Locations(db.query(Segment).all())
    rows: dict[tuple[int, str], dict[str, Any]] = {}

    def add(device: Device, certificate: dict[str, Any], source: str, places: list[str], observed_at: Optional[datetime]) -> dict[str, Any]:
        key = (device.id, certificate["sha256"])
        row = rows.get(key)
        if row is None:
            end = parse_time(certificate.get("not_after"))
            row = rows[key] = {
                **{name: certificate.get(name) for name in (
                    "sha256", "thumbprint", "common_name", "subject", "issuer", "serial", "not_before", "not_after", "sans", "purposes",
                    "is_ca", "self_signed", "key_algorithm", "key_size", "curve", "signature_algorithm")},
                "id": f"{device.id}-{certificate['sha256']}", "status": certificate_status(certificate, now),
                "days_left": (end - now).days if end else None, "friendly_name": None, "has_private_key": None,
                "device_id": device.id, "device_name": device.label or device.hostname or device.ip_address or f"Device #{device.id}",
                "ip_address": device.ip_address, "device_class": device.device_class,
                "segment_name": locations.names[locations.find([device.ip_address])],
                "sources": [], "stores": [], "endpoints": [], "unavailable_endpoints": [], "observed_at": observed_at,
            }
        if source not in row["sources"]:
            row["sources"].append(source)
        target = row["stores" if source == "device" else "endpoints"]
        target.extend(place for place in places if place and place not in target)
        row["friendly_name"] = row["friendly_name"] or certificate.get("friendly_name") or None
        if certificate.get("has_private_key") is not None:
            row["has_private_key"] = bool(row["has_private_key"] or certificate["has_private_key"])
        if observed_at and (row["observed_at"] is None or observed_at > row["observed_at"]):
            row["observed_at"] = observed_at
        return row

    for finding, device in latest_findings(db, device_ids):
        for entry in certificate_entries(_json(finding.value_json)):
            retained_at = parse_time(entry["retained_at"]) if entry.get("retained_at") else None
            row = add(device, entry, "device", list(entry.get("stores") or []), retained_at or finding.observed_at)
            if retained_at:
                row["retained_at"] = entry["retained_at"]
    for item in endpoint_observations(db, device_ids):
        row = add(item["device"], item["certificate"], "endpoint", [item["location"]], item["observed_at"])
        if item["unavailable"]:
            row["unavailable_endpoints"].append(item["location"])
    return list(rows.values())


COLUMNS = {
    "common_name": lambda row: row["common_name"],
    "device_name": lambda row: row["device_name"],
    "segment_name": lambda row: row["segment_name"],
    "issuer": lambda row: row["issuer"],
    "not_after": lambda row: row["not_after"],
    "key": lambda row: (row["key_algorithm"] or "", row["key_size"] or 0),
    "status": lambda row: STATUSES.index(row["status"]),
}


def list_certificates(db: Session, *, search: str = "", status: str = "", source: str = "", device_id: Optional[int] = None,
                      include_ca: bool = True, sort: str = "", direction: str = "asc", offset: int = 0, limit: int = 25) -> dict[str, Any]:
    rows = collect_certificates(db, [device_id] if device_id is not None else None)
    if not include_ca:
        rows = [row for row in rows if not row["is_ca"]]
    summary = {name: sum(row["status"] == name for row in rows) for name in STATUSES}
    term = search.strip().casefold()
    thumbprint = term.replace(":", "").replace(" ", "")

    def matches(row: dict[str, Any]) -> bool:
        if status == "attention":
            if row["status"] not in NOTIFICATION_STAGES:
                return False
        elif status and row["status"] != status:
            return False
        if source and source not in row["sources"]:
            return False
        return not term or any(term in str(value or "").casefold() for value in (
            row["common_name"], row["subject"], row["issuer"], row["friendly_name"], row["device_name"], row["ip_address"],
            row["segment_name"], *(row["sans"] or []), *row["stores"], *row["endpoints"])) or (
            len(thumbprint) >= 6 and (thumbprint in row["sha256"] or thumbprint in str(row["thumbprint"]).casefold()
                                      or thumbprint == str(row["serial"]).casefold()))
    found = sorted(filter(matches, rows), key=lambda row: (row["not_after"] or "", row["common_name"] or "", row["id"]))
    found = sort_rows(found, sort, direction, COLUMNS)
    return {"items": found[offset:offset + limit], "total": len(found), "summary": {**summary, "total": len(rows)},
            "devices": len({row["device_id"] for row in rows})}


# ── Recurring work ───────────────────────────────────────────────────────────

def _due(db: Session, key: str, now: datetime) -> bool:
    last = parse_time(get_setting_value(db, key) or "")
    return last is None or now - last >= timedelta(hours=23, minutes=30)


def notify_expiring(db: Session, now: Optional[datetime] = None) -> int:
    """One notification per certificate and stage: 30 days, 7 days and expired."""
    now = now or datetime.utcnow()
    sent = _json(get_setting_value(db, _ALERTS_KEY)) or {}
    current: dict[str, str] = {}
    created = 0
    for row in collect_certificates(db, now=now):
        # Authorities and expired leftovers without a key need no reminder.
        if row["status"] not in NOTIFICATION_STAGES or row["is_ca"]:
            continue
        key = f"{row['device_id']}:{row['sha256'][:32]}"
        current[key] = row["status"]
        if sent.get(key) == row["status"]:
            continue
        place = (row["endpoints"] or row["stores"] or ["-"])[0]
        when = "expired on" if row["status"] == "expired" else "expires on"
        db.add(Notification(device_id=row["device_id"], event_type="network_change", event_subtype="certificate_expiring",
                            message=f"Certificate {row['common_name']} on {row['device_name']} ({place}) {when} {str(row['not_after'])[:10]}"))
        created += 1
    set_value(db, _ALERTS_KEY, json.dumps(current))
    db.commit()
    return created


def maintenance(db: Session, now: Optional[datetime] = None) -> dict[str, Any]:
    """Daily endpoint check and expiry reminders, if turned on."""
    now = now or datetime.utcnow()
    result: dict[str, Any] = {}
    if not is_advanced_feature_enabled(db, FEATURE):
        return result
    config = get_config(db)
    if config["endpoint_scan_enabled"] and _due(db, _LAST_SCAN_KEY, now):
        result["endpoints"] = run_endpoint_scan(db, now=now)
    if config["expiry_notifications_enabled"] and _due(db, _LAST_NOTIFY_KEY, now):
        set_value(db, _LAST_NOTIFY_KEY, now.isoformat() + "Z")
        result["notifications"] = notify_expiring(db, now)
    return result


def run_endpoint_scan(db: Session, device_id: Optional[int] = None, now: Optional[datetime] = None) -> dict[str, int]:
    from .tls_probe import endpoint_targets, scan_endpoints
    if device_id is None:
        set_value(db, _LAST_SCAN_KEY, (now or datetime.utcnow()).isoformat() + "Z")
    return scan_endpoints(db, endpoint_targets(db, device_id))

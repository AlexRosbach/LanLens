"""Apply the device type estimate to the inventory (#131).

An estimate is stored next to the documented class and never replaces one.
Only an operator's decision, or the optional automatic rule for devices whose
class is still Unknown, changes ``Device.device_class``.
"""
from __future__ import annotations

import json
import logging
from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import (
    Device, DeviceChangeEvent, DeviceDnsName, DeviceHostRelationship, DeviceTypeInference, DeviceTypeReview, DhcpObservation,
    PassiveDiscoveryObservation, PortScan, SnmpInterface, SnmpMacTableEntry, SnmpSwitch,
)
from .device_type_engine import base_class, bounded_features, calibration, estimate
from .mac_vendor import normalize_mac
from .passive_discovery import linked_devices_for_observations
from .settings_helpers import get_setting_value, is_advanced_feature_enabled

logger = logging.getLogger(__name__)

FEATURE = "show_device_type_estimates"
DEFAULTS = {"high_threshold": 0.85, "medium_threshold": 0.6, "auto_apply": False}
REVIEW_STATES = ("pending", "unknown", "documented", "accepted", "rejected", "applied")
_OBSERVATION_LIMIT = 5000


def is_enabled(db: Session) -> bool:
    return is_advanced_feature_enabled(db, FEATURE)


def get_config(db: Session) -> dict[str, Any]:
    result = dict(DEFAULTS)
    for name in ("high_threshold", "medium_threshold"):
        try:
            value = float(get_setting_value(db, f"device_type_{name}") or DEFAULTS[name])
        except ValueError:
            continue
        if 0.5 <= value <= 1:
            result[name] = value
    result["auto_apply"] = get_setting_value(db, "device_type_auto_apply", "false") == "true"
    return result


def _capability(name: str) -> Optional[str]:
    text = name.casefold()
    for part, capability in (("wlan", "wlan"), ("access_point", "wlan"), ("phone", "telephone"), ("router", "router"),
                             ("switch", "bridge"), ("bridge", "bridge"), ("station", "station"), ("host", "station")):
        if part in text:
            return capability
    return None


def collect_features(db: Session, devices: list[Device]) -> dict[int, dict[str, Any]]:
    """Feature records without credentials, notes, descriptions or packet data."""
    ids = [device.id for device in devices]
    chosen = set(ids)
    result: dict[int, dict[str, Any]] = {}
    for device in devices:
        result[device.id] = {
            "vendor": device.effective_vendor, "vendor_source": "manual" if device.vendor_override else "oui",
            "names": [device.hostname] if device.hostname else [], "ports": [], "discovery": [], "capabilities": [],
        }
    latest = (db.query(PortScan.id.label("scan_id"), func.row_number().over(
        partition_by=PortScan.device_id, order_by=(PortScan.scanned_at.desc(), PortScan.id.desc())).label("position"))).subquery()
    for device_id, raw in (db.query(PortScan.device_id, PortScan.open_ports).join(latest, latest.c.scan_id == PortScan.id)
                           .filter(latest.c.position == 1)):
        if device_id in chosen:
            try:
                ports = json.loads(raw or "[]")
            except ValueError:
                continue
            result[device_id]["ports"] = [port.get("port") if isinstance(port, dict) else port for port in ports if port]
    for device_id, name in db.query(DeviceDnsName.device_id, DeviceDnsName.name):
        if device_id in chosen and len(result[device_id]["names"]) < 8:
            result[device_id]["names"].append(str(name).split(".")[0])
    observations = db.query(PassiveDiscoveryObservation).order_by(PassiveDiscoveryObservation.observed_at.desc()).limit(_OBSERVATION_LIMIT).all()
    linked = linked_devices_for_observations(db, observations) if observations else {}
    for row in observations:
        device = linked.get(row.id)
        if device is None or device.id not in chosen:
            continue
        item = result[device.id]
        if row.protocol in ("mdns", "ssdp"):
            item["discovery"].extend(str(row.service_type or "").split(","))
        elif row.protocol in ("lldp", "cdp"):
            try:
                metadata = json.loads(row.metadata_json or "{}")
            except ValueError:
                metadata = {}
            names = metadata.get("enabled_capabilities") or metadata.get("capabilities") or []
            item["capabilities"].extend(filter(None, (_capability(str(name)) for name in names)))
    by_mac = {normalize_mac(device.mac_address): device.id for device in devices if device.mac_address}
    for mac, raw in (db.query(DhcpObservation.client_mac, DhcpObservation.options_json).filter(DhcpObservation.client_mac.isnot(None))
                     .order_by(DhcpObservation.observed_at.desc()).limit(_OBSERVATION_LIMIT)):
        device_id = by_mac.get(normalize_mac(mac))
        if device_id is None or result[device_id].get("dhcp_vendor"):
            continue
        try:
            result[device_id]["dhcp_vendor"] = str(json.loads(raw or "{}").get("vendor_class_id") or "")
        except (ValueError, AttributeError):
            continue
    interfaces = dict(db.query(SnmpInterface.switch_id, func.count(SnmpInterface.id)).group_by(SnmpInterface.switch_id).all())
    macs = dict(db.query(SnmpMacTableEntry.switch_id, func.count(SnmpMacTableEntry.id)).group_by(SnmpMacTableEntry.switch_id).all())
    for switch_id, device_id in db.query(SnmpSwitch.id, SnmpSwitch.device_id).filter(SnmpSwitch.device_id.isnot(None)):
        if device_id in chosen:
            result[device_id].update(snmp_interfaces=interfaces.get(switch_id, 0), learned_macs=macs.get(switch_id, 0))
    guests: dict[int, int] = defaultdict(int)
    for host_id, child_id in db.query(DeviceHostRelationship.host_device_id, DeviceHostRelationship.child_device_id):
        guests[host_id] += 1
        if child_id in chosen:
            result[child_id]["is_guest"] = True
    for host_id, count in guests.items():
        if host_id in chosen:
            result[host_id]["guests"] = count
    return {device_id: bounded_features(features) for device_id, features in result.items()}


def _is_unknown(device: Device) -> bool:
    return (device.device_class or "Unknown").strip().casefold() in ("", "unknown")


def _record(db: Session, device: Device, row: DeviceTypeInference, decision: str, features: dict[str, Any], username: Optional[str],
            previous: Optional[str]) -> None:
    db.add(DeviceTypeReview(device_id=device.id, decision=decision, predicted_class=row.predicted_class, confidence=row.confidence,
                            previous_class=previous, provider=row.provider, model_version=row.model_version,
                            features_json=json.dumps(features), username=username))


def _set_class(db: Session, device: Device, value: str, source: str, message: str) -> None:
    previous = device.device_class
    if previous == value:
        return
    device.device_class = value
    db.add(DeviceChangeEvent(device_id=device.id, event_type="device_class_changed", field_name="device_class",
                             old_value=previous, new_value=value, source=source, message=message))


def recalculate(db: Session, device_ids: Optional[Iterable[int]] = None, now: Optional[datetime] = None) -> dict[str, int]:
    """Estimate again. Decisions stay unless the estimate names another class."""
    config, now = get_config(db), now or datetime.utcnow()
    query = db.query(Device).filter(Device.is_archived.is_(False), Device.ignored.is_(False))
    if device_ids is not None:
        query = query.filter(Device.id.in_(list(device_ids)))
    devices = query.all()
    features = collect_features(db, devices)
    known = {row.device_id: row for row in db.query(DeviceTypeInference).all()}
    counts = {"evaluated": 0, "pending": 0, "applied": 0}
    for device in devices:
        result = estimate(features[device.id])
        row = known.get(device.id)
        previous_class, previous_state = (row.predicted_class, row.review_status) if row else (None, None)
        if row is None:
            row = DeviceTypeInference(device_id=device.id)
            db.add(row)
        row.predicted_class, row.confidence = result["predicted_class"], result["confidence"]
        row.distribution_json, row.evidence_json = json.dumps(result["distribution"]), json.dumps(result["evidence"])
        row.provider, row.model_version, row.evaluated_at = result["provider"], result["model_version"], now
        counts["evaluated"] += 1
        if previous_state == "rejected" and previous_class == row.predicted_class:
            continue
        if not _is_unknown(device):
            # Documented by a person, a scan or an accepted estimate.
            row.review_status = previous_state if previous_state in ("accepted", "applied") and previous_class == row.predicted_class else "documented"
            continue
        row.reviewed_by = row.reviewed_at = None
        if row.predicted_class == "Unknown" or row.confidence < config["medium_threshold"]:
            row.review_status = "unknown"
        elif config["auto_apply"] and row.confidence >= config["high_threshold"]:
            row.review_status, row.reviewed_at = "applied", now
            _record(db, device, row, "applied", features[device.id], None, device.device_class)
            _set_class(db, device, row.predicted_class, "device_type_estimate",
                       f"Estimated with {row.confidence:.0%} confidence and applied automatically ({row.provider}, {row.model_version})")
            counts["applied"] += 1
        else:
            row.review_status = "pending"
            counts["pending"] += 1
    db.commit()
    return counts


def review(db: Session, device_ids: Iterable[int], decision: str, username: str, device_class: Optional[str] = None) -> dict[str, int]:
    """Accept, reject or clear estimates. ``device_class`` corrects the estimate."""
    rows = (db.query(DeviceTypeInference, Device).join(Device, Device.id == DeviceTypeInference.device_id)
            .filter(DeviceTypeInference.device_id.in_(list(device_ids))).all())
    features = collect_features(db, [device for _, device in rows])
    now, changed = datetime.utcnow(), 0
    for row, device in rows:
        if decision == "accept":
            value = device_class or row.predicted_class
            if base_class(value) == "Unknown":
                continue
            previous = device.device_class
            # A correction is a rejected estimate with a known right answer.
            row.review_status = "accepted" if base_class(value) == row.predicted_class else "rejected"
            _record(db, device, row, row.review_status, features[device.id], username, previous)
            _set_class(db, device, value, "manual", f"Device type {'confirmed' if row.review_status == 'accepted' else 'corrected'} by {username}; estimate was {row.predicted_class} ({row.confidence:.0%})")
            row.reviewed_by, row.reviewed_at = username, now
        elif decision == "reject":
            row.review_status, row.reviewed_by, row.reviewed_at = "rejected", username, now
            _record(db, device, row, "rejected", features[device.id], username, device.device_class)
        else:
            _record(db, device, row, "cleared", features[device.id], username, device.device_class)
            db.delete(row)
        changed += 1
    db.commit()
    return {"changed": changed}


def response(row: DeviceTypeInference) -> dict[str, Any]:
    distribution = json.loads(row.distribution_json)
    return {
        "predicted_class": row.predicted_class, "confidence": row.confidence, "review_status": row.review_status,
        "alternatives": [{"device_class": name, "probability": value} for name, value in distribution.items() if name != row.predicted_class],
        "evidence": json.loads(row.evidence_json), "provider": row.provider, "model_version": row.model_version,
        "evaluated_at": row.evaluated_at, "reviewed_by": row.reviewed_by, "reviewed_at": row.reviewed_at,
    }


def device_estimate(db: Session, device_id: int) -> Optional[dict[str, Any]]:
    if not is_enabled(db):
        return None
    row = db.get(DeviceTypeInference, device_id)
    return response(row) if row else None


def local_quality(db: Session) -> dict[str, Any]:
    """Compare with classes people documented or confirmed; estimates applied automatically do not count."""
    rows = (db.query(Device.device_class, DeviceTypeInference).join(DeviceTypeInference, DeviceTypeInference.device_id == Device.id)
            .filter(Device.is_registered.is_(True), DeviceTypeInference.review_status != "applied").all())
    examples = [(base_class(documented), row.predicted_class, row.confidence) for documented, row in rows if base_class(documented) != "Unknown"]
    decided = [item for item in examples if item[1] != "Unknown"]
    return {**calibration(examples), "undecided": len(examples) - len(decided), "accuracy_decided": calibration(decided)["accuracy"],
            "reviews": dict(db.query(DeviceTypeReview.decision, func.count(DeviceTypeReview.id)).group_by(DeviceTypeReview.decision).all())}

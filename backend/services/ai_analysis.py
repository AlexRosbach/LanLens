"""Optional analysis of the inventory by a language model (#96)."""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy.orm import Session

from ..database import SessionLocal
from ..models import AiAnalysis, Device, DeviceChangeEvent, DeviceHostRelationship, Notification, PassiveDiscoveryObservation, PortScan, Segment, SnmpInterface, SnmpSwitch
from .ai_prompt import KINDS, Pseudonyms, accept, fit, references, restore, system_prompt
from .ai_provider import PROVIDERS, AiError, AiSettings, complete, parse_json, validate_base_url
from .crypto import decrypt_secret
from .settings_helpers import get_setting_value, is_advanced_feature_enabled
from .snmp import bulk_identities_for_devices

logger = logging.getLogger(__name__)

FEATURE = "show_ai_analysis_nav"
KEEP_ANALYSES = 50
_running = asyncio.Lock()


def get_config(db: Session) -> dict[str, Any]:
    """The stored settings; the key itself is never returned."""
    provider = get_setting_value(db, "ai_provider") or "ollama"
    timeout = get_setting_value(db, "ai_timeout_seconds") or ""
    return {"provider": provider if provider in PROVIDERS else "ollama", "base_url": get_setting_value(db, "ai_base_url") or PROVIDERS.get(provider, ""),
            "model": get_setting_value(db, "ai_model") or "", "timeout_seconds": int(timeout) if timeout.isdigit() else 120,
            "allow_external": get_setting_value(db, "ai_allow_external") == "true", "pseudonymize": get_setting_value(db, "ai_pseudonymize", "true") != "false",
            "has_api_key": bool(get_setting_value(db, "ai_api_key"))}


def provider_settings(db: Session) -> AiSettings:
    config = get_config(db)
    if not config["model"]:
        raise AiError("No model is configured")
    secret = get_setting_value(db, "ai_api_key")
    try:
        return AiSettings(provider=config["provider"], base_url=validate_base_url(config["provider"], config["base_url"]), model=config["model"],
                          api_key=decrypt_secret(secret) if secret else "", timeout_seconds=config["timeout_seconds"], allow_external=config["allow_external"])
    except ValueError as exc:
        raise AiError(str(exc)) from exc


def _name(device: Device) -> str:
    return device.label or device.hostname or device.ip_address or f"Device #{device.id}"


def _pseudonyms(db: Session, devices: list[Device], segments: dict[int, str], enabled: bool) -> Pseudonyms:
    names: dict[str, str] = {}
    for device in devices:
        for value in (device.label, device.hostname, (device.hostname or "").split(".")[0], device.preferred_name, device.ip_address, device.mac_address):
            if value:
                names.setdefault(value, f"device-{device.id}")
    for key, name in segments.items():
        names.setdefault(name, f"segment-{key}")
    return Pseudonyms(names, enabled)


def build_payload(db: Session, kind: str, hours: int, now: Optional[datetime] = None) -> tuple[dict[str, Any], dict[str, str], int]:
    """The document to send, stand-ins that are not derived from an ID, and what was left out.

    Deliberately not included: credentials, password locations, notes,
    descriptions, responsible persons, serial numbers and raw scan output.
    """
    now = now or datetime.utcnow()
    since = now - timedelta(hours=hours)
    devices = db.query(Device).filter(Device.is_archived.is_(False), Device.ignored.is_(False)).order_by(Device.last_seen.desc(), Device.id).limit(2000).all()
    by_id = {device.id: device for device in devices}
    segments = {row.id: row.name for row in db.query(Segment)}
    names = _pseudonyms(db, devices, segments, get_config(db)["pseudonymize"])
    shown = (lambda device: f"device-{device.id}") if names.enabled else (lambda device: names.text(_name(device)))

    def describe(device: Device) -> dict[str, Any]:
        row = {"ref": f"D{device.id}", "name": shown(device), "class": names.plain(device.device_class, 64), "vendor": names.plain(device.effective_vendor, 64), "online": bool(device.is_online)}
        if not names.enabled:
            row["ip"] = device.ip_address
        if device.segment_id in segments:
            row["segment"] = f"segment-{device.segment_id}" if names.enabled else names.text(segments[device.segment_id])
        if device.first_seen and device.first_seen >= since:
            row["new"] = True
        return row
    sections: dict[str, list[dict[str, Any]]] = {}
    if kind == "anomalies":
        events = (db.query(DeviceChangeEvent).filter(DeviceChangeEvent.created_at >= since).order_by(DeviceChangeEvent.id.desc()).limit(400).all())
        sections["events"] = [
            {"ref": f"E{row.id}", "device": f"D{row.device_id}", "time": row.created_at.strftime("%Y-%m-%d %H:%M"), "type": names.plain(row.event_type, 64),
             **({"field": names.plain(row.field_name)} if row.field_name else {}),
             **{key: names.text(value) for key, value in (("from", row.old_value), ("to", row.new_value)) if value}}
            for row in events if row.device_id in by_id]
        involved = {int(row["device"][1:]) for row in sections["events"]}
        picked = [device for device in devices if device.id in involved or (device.first_seen and device.first_seen >= since)]
        ports = {}
        for scan in db.query(PortScan).filter(PortScan.device_id.in_([device.id for device in picked])).order_by(PortScan.scanned_at):
            ports[scan.device_id] = scan.open_ports
        sections["devices"] = []
        for device in picked:
            row = describe(device)
            try:
                numbers = sorted({int(item["port"]) for item in json.loads(ports.get(device.id) or "[]")})
            except (ValueError, KeyError, TypeError):
                numbers = []
            sections["devices"].append({**row, **({"open_ports": numbers[:40]} if numbers else {})})
    elif kind == "topology":
        identities = bulk_identities_for_devices(db, devices)
        hosts = {row.child_device_id: row.host_device_id for row in db.query(DeviceHostRelationship)}
        sections["switches"] = []
        for switch in db.query(SnmpSwitch):
            count = db.query(SnmpInterface).filter(SnmpInterface.switch_id == switch.id).count()
            sections["switches"].append({"ref": f"S{switch.id}", "name": f"device-{switch.device_id}" if names.enabled and switch.device_id in by_id else names.text(switch.name),
                                         "interfaces": count, "polled": bool(switch.last_poll_at), **({"device": f"D{switch.device_id}"} if switch.device_id else {}),
                                         **({"error": names.text(switch.last_error, 300)} if switch.last_error else {})})
        sections["devices"] = []
        for device in devices:
            identity = identities.get(device.id) or {}
            row = {**describe(device), "found_by": "address" if str(device.mac_address or "").startswith("ip:") else "ARP"}
            if identity.get("interface_name") or identity.get("if_index"):
                row["switch_port"] = names.text(f"{identity.get('switch_name') or ''} {identity.get('interface_name') or identity.get('if_index')}", 100)
            if hosts.get(device.id) in by_id:
                row["runs_on"] = f"D{hosts[device.id]}"
            sections["devices"].append(row)
        rows = (db.query(PassiveDiscoveryObservation).filter(PassiveDiscoveryObservation.protocol.in_(("lldp", "cdp", "stp")))
                .order_by(PassiveDiscoveryObservation.observed_at.desc()).limit(100))
        sections["neighbors"] = [{"ref": f"N{row.id}", "protocol": row.protocol, "from": names.text(row.source_mac), "text": names.text(row.summary, 200)} for row in rows]
    else:
        rows = db.query(Notification).filter(Notification.created_at >= since).order_by(Notification.id.desc()).limit(300)
        sections["notifications"] = [
            {"ref": f"M{row.id}", "time": row.created_at.strftime("%Y-%m-%d %H:%M"), "type": names.plain(row.event_subtype or row.event_type, 64), "text": names.text(row.message, 300),
             **({"device": f"D{row.device_id}"} if row.device_id in by_id else {})} for row in rows]
        involved = {int(row["device"][1:]) for row in sections["notifications"] if "device" in row}
        sections["devices"] = [describe(device) for device in devices if device.id in involved]
    payload, omitted = fit(sections)
    return {"period_hours": hours, **payload}, names.originals(), omitted


def _lookup(db: Session, stand_ins: dict[str, str]):
    devices = {device.id: _name(device) for device in db.query(Device)}
    segments = {row.id: row.name for row in db.query(Segment)}

    def find(token: str) -> Optional[str]:
        kind, _, number = token.rpartition("-")
        return stand_ins.get(token) if kind == "host" else (devices if kind == "device" else segments).get(int(number))
    return find


def describe_evidence(db: Session, refs: set[str]) -> dict[str, dict[str, Any]]:
    """Readable labels and links for the references of a result."""
    def ids(prefix: str) -> list[int]:
        return [int(ref[1:]) for ref in refs if ref[:1] == prefix and ref[1:].isdigit()]
    result: dict[str, dict[str, Any]] = {}
    for device in db.query(Device).filter(Device.id.in_(ids("D"))):
        result[f"D{device.id}"] = {"label": _name(device), "device_id": device.id}
    for row in db.query(DeviceChangeEvent).filter(DeviceChangeEvent.id.in_(ids("E"))):
        change = f": {row.old_value or '–'} → {row.new_value or '–'}" if row.old_value or row.new_value else ""
        result[f"E{row.id}"] = {"label": f"{row.event_type.replace('_', ' ')}{change}"[:200], "device_id": row.device_id, "time": row.created_at}
    for row in db.query(SnmpSwitch).filter(SnmpSwitch.id.in_(ids("S"))):
        result[f"S{row.id}"] = {"label": f"SNMP {row.name}", "device_id": row.device_id}
    for row in db.query(PassiveDiscoveryObservation).filter(PassiveDiscoveryObservation.id.in_(ids("N"))):
        result[f"N{row.id}"] = {"label": f"{row.protocol.upper()} {row.summary or row.source_mac or ''}"[:200], "device_id": None, "time": row.observed_at}
    for row in db.query(Notification).filter(Notification.id.in_(ids("M"))):
        result[f"M{row.id}"] = {"label": row.message[:200], "device_id": row.device_id, "time": row.created_at}
    return result


def response(db: Session, row: AiAnalysis, full: bool = False) -> dict[str, Any]:
    result = {name: getattr(row, name) for name in ("id", "kind", "provider", "model", "status", "error", "created_by", "created_at", "finished_at")}
    stored = json.loads(row.result_json) if row.result_json else None
    result["finding_count"] = len(stored["findings"]) if stored else 0
    if full:
        sent = json.loads(row.payload_json)
        if stored:
            result["result"] = restore(stored, _lookup(db, sent.get("stand_ins") or {}))
            result["evidence"] = describe_evidence(db, {ref for finding in stored["findings"] for ref in finding["evidence"]})
        result["sent"] = {"system": sent["system"], "data": sent["data"]}
    return result


def prepare(db: Session, kind: str, hours: int, language: str) -> dict[str, Any]:
    """Exactly what a run would send; also used for the preview."""
    data, stand_ins, omitted = build_payload(db, kind, hours)
    return {"system": system_prompt(kind, language), "data": data, "stand_ins": stand_ins, "omitted": omitted}


async def run(analysis_id: int, settings: AiSettings) -> None:
    """Background work of one analysis. A failure ends here and is stored with it."""
    async with _running:
        with SessionLocal() as db:
            row = db.get(AiAnalysis, analysis_id)
            if row is None:
                return
            sent = json.loads(row.payload_json)
        result, error = None, None
        try:
            answer = await complete(settings, sent["system"], json.dumps(sent["data"], ensure_ascii=False))
            result = accept(parse_json(answer), references(sent["data"]))
        except AiError as exc:
            error = str(exc)
        except asyncio.CancelledError:
            error = "The analysis was interrupted"
            raise
        except Exception:
            logger.exception("AI analysis failed")
            error = "The analysis failed; see the server log"
        finally:
            with SessionLocal() as db:
                row = db.get(AiAnalysis, analysis_id)
                if row is not None:
                    row.status, row.error, row.finished_at = "done" if result else "error", error, datetime.utcnow()
                    row.result_json = json.dumps(result, ensure_ascii=False) if result else None
                    db.commit()


def prune(db: Session) -> None:
    old = [row[0] for row in db.query(AiAnalysis.id).filter(AiAnalysis.status != "running").order_by(AiAnalysis.id.desc()).offset(KEEP_ANALYSES)]
    if old:
        db.query(AiAnalysis).filter(AiAnalysis.id.in_(old)).delete(synchronize_session=False)


def mark_interrupted(db: Session) -> None:
    """A restart ends running analyses."""
    db.query(AiAnalysis).filter(AiAnalysis.status == "running").update(
        {AiAnalysis.status: "error", AiAnalysis.error: "The analysis was interrupted", AiAnalysis.finished_at: datetime.utcnow()}, synchronize_session=False)
    db.commit()


def is_enabled(db: Session) -> bool:
    return is_advanced_feature_enabled(db, FEATURE)


__all__ = ["KINDS", "build_payload", "get_config", "is_enabled", "mark_interrupted", "prepare", "provider_settings", "prune", "response", "run"]

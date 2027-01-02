"""Complete device records for integrations, in one paged call.

Every section reuses the response of its own route, so the export can never
show less, or anything else, than the individual calls.
"""
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import exists, or_
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import Device, DeviceChangeEvent, DhcpAuthorizedServer, DhcpObservation, User
from ..services.dhcp_monitor import observation_to_response as dhcp_response
from ..services.idoit_application_status import installation_status, status_context
from ..services.certificate_inventory import FEATURE as CERTIFICATE_FEATURE, collect_certificates
from ..services.certificates import CERTIFICATE_FINDING_TYPE
from ..services.patch_history import PATCH_FINDING_KEY, PATCH_FINDING_TYPE, patch_entries, summarize_patch_history
from ..services.plugin_registry import is_plugin_enabled
from ..services.settings_helpers import get_setting_value, is_advanced_feature_enabled, is_advanced_view_enabled
from ..services.software_inventory import parse_software
from ..services.text_repair import repair_value
from . import deep_scan, devices, dns_names, snmp

router = APIRouter(prefix="/api/inventory", tags=["inventory"])

SOFTWARE_KEY = "installed_software"
SECTIONS = (
    "services_and_ports", "ip_history", "findings", "software", "patches", "certificates", "agent", "relationships",
    "dns_names", "passive_discovery", "dhcp", "snmp",
)


def _latest(findings: list[Any], matches: Callable[[Any], bool]) -> Optional[Any]:
    return max((item for item in findings if matches(item)), key=lambda item: (item.observed_at, item.id), default=None)


def _is_software(item: Any) -> bool:
    return item.key == SOFTWARE_KEY


def _is_patch_history(item: Any) -> bool:
    return item.finding_type == PATCH_FINDING_TYPE and item.key == PATCH_FINDING_KEY


def _software(findings: list[Any], device_id: int, db: Session) -> Optional[dict[str, Any]]:
    finding = _latest(findings, _is_software)
    if finding is None:
        return None
    context = status_context(db, [device_id])
    return {"observed_at": finding.observed_at, "source": finding.source, "items": [
        {"name": name, "publisher": publisher, "version": version, "architecture": architecture,
         **installation_status(context, device_id, name, publisher, version)}
        for name, publisher, version, architecture in parse_software(finding.value)]}


def _patches(findings: list[Any]) -> Optional[dict[str, Any]]:
    finding = _latest(findings, _is_patch_history)
    if finding is None:
        return None
    value = repair_value(finding.value)
    return {"observed_at": finding.observed_at, "source": finding.source,
            "summary": summarize_patch_history(value), "entries": patch_entries(value)}


def _dhcp(device: Device, db: Session) -> list[dict[str, Any]]:
    rows = (db.query(DhcpObservation).filter(DhcpObservation.client_mac == device.mac_address)
            .order_by(DhcpObservation.observed_at.desc(), DhcpObservation.id.desc()).limit(100).all())
    servers = db.query(DhcpAuthorizedServer).filter(DhcpAuthorizedServer.enabled.is_(True)).all() if rows else []
    return [dhcp_response(row, servers) for row in rows]


def _disabled_sections(db: Session) -> dict[str, str]:
    """Sections whose module is switched off, with the responsible setting."""
    disabled = {}
    if get_setting_value(db, "dns_names_enabled", "false") != "true":
        disabled["dns_names"] = "dns_names_enabled"
    if not is_advanced_feature_enabled(db, CERTIFICATE_FEATURE):
        disabled["certificates"] = CERTIFICATE_FEATURE
    if not is_plugin_enabled(db, "passive-discovery"):
        disabled["passive_discovery"] = "show_passive_discovery"
    if not is_advanced_feature_enabled(db, "show_dhcp_monitor_nav"):
        disabled["dhcp"] = "show_dhcp_monitor_nav"
    if not is_advanced_view_enabled(db):
        disabled["snmp"] = "advanced_view_enabled"
    return disabled


@router.get("/export")
def export_inventory(
    include: Annotated[str, Query(max_length=300, description="Comma-separated sections; empty returns all")] = "",
    device_id: Annotated[Optional[int], Query(ge=1)] = None,
    changed_since: Optional[datetime] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return everything LanLens knows about each device."""
    wanted = {name.strip() for name in include.split(",") if name.strip()} or set(SECTIONS)
    if unknown := sorted(wanted - set(SECTIONS)):
        raise HTTPException(status_code=400, detail=f"Unknown sections: {', '.join(unknown)}. Available: {', '.join(SECTIONS)}")
    disabled = {name: setting for name, setting in _disabled_sections(db).items() if name in wanted}
    active = wanted - disabled.keys()
    query = db.query(Device)
    if device_id is not None:
        query = query.filter(Device.id == device_id)
    if changed_since is not None:
        since = devices._to_naive_utc(changed_since)
        query = query.filter(or_(Device.last_seen >= since, exists().where(
            DeviceChangeEvent.device_id == Device.id, DeviceChangeEvent.created_at >= since)))
    total = query.count()
    items = []
    for device in query.order_by(Device.id).offset(offset).limit(limit).all():
        detail = devices.get_device(device.id, db, user).model_dump()
        # The full histories below replace the shortened copies.
        detail.pop("ip_history", None)
        services, connections = detail.pop("services", []), detail.pop("manual_connect_entries", [])
        latest_scan = detail.pop("latest_scan", None)
        record: dict[str, Any] = {"device": detail}
        if "services_and_ports" in active:
            record["services_and_ports"] = {"services": services, "manual_connections": connections, "latest_port_scan": latest_scan}
        if "ip_history" in active:
            record["ip_history"] = [
                {column.name: getattr(row, column.name) for column in row.__table__.columns}
                for row in devices.get_device_ip_history(device.id, db, user)]
        if active & {"findings", "software", "patches"}:
            findings = deep_scan.get_findings(device.id, None, db, user)
            if "findings" in active:
                # Installed software and patches have their own, readable sections.
                record["findings"] = [item for item in findings if not _is_software(item) and not _is_patch_history(item)
                                      and item.finding_type != CERTIFICATE_FINDING_TYPE]
            if "software" in active:
                record["software"] = _software(findings, device.id, db)
            if "patches" in active:
                record["patches"] = _patches(findings)
        if "certificates" in active:
            record["certificates"] = collect_certificates(db, [device.id])
        if "agent" in active:
            record["agent"] = deep_scan.get_agent_status(device.id, db, user)
        if "relationships" in active:
            record["relationships"] = deep_scan.get_relationships(device.id, db, user)
        if "dns_names" in active:
            record["dns_names"] = dns_names.list_device_names(device.id, False, db, user)
        if "passive_discovery" in active:
            record["passive_discovery"] = devices.get_device_passive_discovery(device.id, 200, db, user)
        if "dhcp" in active:
            record["dhcp"] = _dhcp(device, db)
        if "snmp" in active:
            record["snmp"] = {
                "switch_port": snmp.get_device_snmp_identity(device.id, db, user),
                "custom_results": snmp.list_custom_results(device_id=device.id, limit=1000, db=db, _=user),
            }
        items.append(record)
    return {
        "items": items, "total": total, "limit": limit, "offset": offset,
        "next_offset": offset + len(items) if offset + len(items) < total else None,
        "sections": sorted(active), "disabled_sections": disabled,
    }

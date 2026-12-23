import asyncio
import csv
import io
import json
from datetime import datetime, timedelta
from typing import Annotated, Any, Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db, SessionLocal
from ..models import Device, DeviceChangeEvent, DeviceHostRelationship, DeviceIgnoreRule, DeviceTypeInference, PassiveDiscoveryObservation, Segment, Service, Setting, User
from ..schemas import (
    DeviceIgnoreRuleCreate,
    DeviceIgnoreRuleResponse,
    DeviceIgnoreRuleUpdate,
    MessageResponse,
    NetworkChangeEventResponse,
    TopologyEdge,
    TopologyNode,
    TopologyResponse,
)
from ..services.device_type_inference import is_enabled as estimates_enabled
from ..services.pagination import TOTAL_HEADER, paged
from ..services.patch_inventory import list_patch_inventory
from ..services.patch_rows import DEVICE_COLUMNS, PATCH_COLUMNS
from ..services.software_inventory import SORT_COLUMNS, list_software_inventory
from ..services.sorting import DIRECTION_PATTERN, sort_pattern
from ..services.text_repair import repair_text
from ..services.settings_helpers import is_advanced_feature_enabled
from ..services.snmp import bulk_identities_for_devices
from ..services.mac_vendor import normalize_mac
from ..services.passive_discovery import linked_devices_for_observations

router = APIRouter(prefix="/api/inventory", tags=["inventory"])
ignore_router = APIRouter(prefix="/api/ignore-rules", tags=["ignore-rules"])
backup_router = APIRouter(prefix="/api/backups", tags=["backups"])

SAFE_SETTING_PREFIXES = (
    "scan_",
    "dhcp_",
    "cmdb_",
    "show_",
    "auto_scan_",
    "server_",
    "notify_",
    "smtp_",
    "telegram_",
    "webhook_",
    "port_scan_",
    "agent_reports_",
    "agent_updates_",
)
SAFE_SETTING_KEYS = {"network_interface"}
SECRET_SETTING_KEY_PARTS = (
    "token",
    "password",
    "secret",
    "api_key",
    "credential",
    "webhook_url",
    "header_value",
    "auth",
    "bearer",
)
INVENTORY_CHANGE_EVENT_TYPES = (
    "inventory_finding_changed",
    "agent_inventory_received",
)


def _device_label(device: Device) -> str:
    return device.label or device.hostname or device.ip_address or device.mac_address or f"Device #{device.id}"


def _change_event_response(event: DeviceChangeEvent, device: Device) -> NetworkChangeEventResponse:
    return NetworkChangeEventResponse(
        id=event.id,
        device_id=event.device_id,
        event_type=event.event_type,
        field_name=event.field_name,
        old_value=event.old_value,
        new_value=event.new_value,
        source=event.source,
        message=event.message,
        created_at=event.created_at,
        device_label=_device_label(device),
        device_ip=device.ip_address,
        device_mac=device.mac_address,
        device_class=device.device_class,
    )


def _network_changes_query(
    db: Session,
    event_type: Optional[str] = None,
    change_category: Optional[str] = None,
    device_id: Optional[int] = None,
    source: Optional[str] = None,
    since_hours: Optional[int] = None,
    search: Optional[str] = None,
):
    query = (
        db.query(DeviceChangeEvent, Device)
        .join(Device, Device.id == DeviceChangeEvent.device_id)
    )
    if event_type:
        query = query.filter(DeviceChangeEvent.event_type == event_type)
    if change_category == "inventory":
        query = query.filter(DeviceChangeEvent.event_type.in_(INVENTORY_CHANGE_EVENT_TYPES))
    if device_id is not None:
        query = query.filter(DeviceChangeEvent.device_id == device_id)
    if source:
        query = query.filter(DeviceChangeEvent.source == source)
    if since_hours is not None:
        query = query.filter(DeviceChangeEvent.created_at >= datetime.utcnow() - timedelta(hours=since_hours))
    stripped_search = search.strip() if search else ""
    if stripped_search:
        like = f"%{stripped_search}%"
        query = query.filter(or_(
            Device.label.ilike(like),
            Device.hostname.ilike(like),
            Device.ip_address.ilike(like),
            Device.mac_address.ilike(like),
            Device.device_class.ilike(like),
            DeviceChangeEvent.event_type.ilike(like),
            DeviceChangeEvent.field_name.ilike(like),
            DeviceChangeEvent.message.ilike(like),
            DeviceChangeEvent.source.ilike(like),
        ))
    return query


def _network_change_export_row(event: DeviceChangeEvent, device: Device) -> dict[str, Any]:
    return {
        "event_id": event.id,
        "timestamp": event.created_at.isoformat() if event.created_at else "",
        "device_id": event.device_id,
        "device": _device_label(device),
        "ip_address": device.ip_address or "",
        "mac_address": device.mac_address or "",
        "device_class": device.device_class or "",
        "event_type": event.event_type,
        "field": event.field_name or "",
        "old_value": repair_text(event.old_value or ""),
        "new_value": repair_text(event.new_value or ""),
        "source": event.source,
        "message": repair_text(event.message or ""),
    }


def _is_secret_setting(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in SECRET_SETTING_KEY_PARTS)


def _safe_csv_cell(value: Any) -> Any:
    if value is None:
        return ""
    if not isinstance(value, str):
        return value
    candidate = value.lstrip(" \t\r\n")
    if candidate.startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r")):
        return f"'{value}"
    return value


def _backup_records(payload: dict[str, Any], key: str, errors: list[str]) -> list[dict[str, Any]]:
    value = payload.get(key, [])
    if not isinstance(value, list):
        errors.append(f"{key} must be a list")
        return []
    records = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            errors.append(f"{key}[{index}] must be an object")
            continue
        records.append(item)
    return records


def _required_text(item: dict[str, Any], key: str, path: str, errors: list[str]) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{path}.{key} is required")
        return ""
    return value.strip()


@router.get("/applications")
def get_applications(
    search: str = Query("", max_length=200),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    application_id: Optional[str] = Query(None, pattern=r"^[a-f0-9]{64}$"),
    device: str = Query("", max_length=200),
    application: str = Query("", max_length=200),
    publisher: str = Query("", max_length=200),
    version: str = Query("", max_length=200),
    architecture: str = Query("", max_length=200),
    device_class: str = Query("", max_length=200),
    source: str = Query("", max_length=200),
    catalog_status: str = Query("", pattern="^(|present|missing|ambiguous|unknown)$"),
    sync_status: str = Query("", pattern="^(|synced|partial|not_synced|error|unknown)$"),
    group_by: str = Query("application", pattern="^(application|device)$"),
    selected_device_id: Optional[int] = Query(None, ge=1),
    sort: str = Query("", pattern=sort_pattern(*SORT_COLUMNS)),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if not is_advanced_feature_enabled(db, "show_applications_nav"):
        raise HTTPException(status_code=403, detail="Software inventory is disabled")
    return list_software_inventory(db, search=search, offset=offset, limit=limit,
                                   application_id=application_id, device=device, application=application,
                                   publisher=publisher, version=version, architecture=architecture,
                                   device_class=device_class, source=source, group_by=group_by,
                                   selected_device_id=selected_device_id,
                                   catalog_status=catalog_status, sync_status=sync_status,
                                   sort=sort, direction=direction)


@router.get("/patches")
def get_patches(
    search: str = Query("", max_length=200),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    patch_id: Optional[str] = Query(None, pattern=r"^[a-f0-9]{64}$"),
    device: str = Query("", max_length=200),
    patch: str = Query("", max_length=200),
    version: str = Query("", max_length=200),
    device_class: str = Query("", max_length=200),
    source: str = Query("", max_length=200),
    category: str = Query("", pattern="^[a-z_]{0,40}$"),
    result: str = Query("", pattern="^[a-z_]{0,40}$"),
    platform: str = Query("", pattern="^(|windows|linux)$"),
    days: int = Query(0, ge=0, le=3650),
    group_by: str = Query("patch", pattern="^(patch|device)$"),
    selected_device_id: Optional[int] = Query(None, ge=1),
    sort: str = Query("", pattern=sort_pattern(*dict.fromkeys((*PATCH_COLUMNS, *DEVICE_COLUMNS)))),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if not is_advanced_feature_enabled(db, "show_patches_nav"):
        raise HTTPException(status_code=403, detail="Patch inventory is disabled")
    return list_patch_inventory(db, selected_device_id=selected_device_id, search=search, offset=offset, limit=limit,
                                selected_patch_id=patch_id, device=device, patch=patch, version=version,
                                device_class=device_class, source=source, category=category, result=result,
                                platform=platform, days=days, group_by=group_by, sort=sort, direction=direction)


_catalog_refresh_jobs: dict[str, dict[str, Any]] = {}
_catalog_refresh_tasks: set = set()


def _require_application_catalog(db):
    if not is_advanced_feature_enabled(db, "show_applications_nav"):
        raise HTTPException(status_code=403, detail="Software inventory is disabled")
    if not is_advanced_feature_enabled(db, "show_cmdb_integrations"):
        raise HTTPException(status_code=403, detail="CMDB integrations are disabled")
    from ..services.idoit import get_config
    from ..services.idoit_application_status import configured
    if not configured(get_config(db)):
        raise HTTPException(status_code=400, detail="Configure and enable i-doit first")


async def _run_catalog_refresh(job_id):
    from ..services.idoit_application_status import refresh_application_catalog
    job = _catalog_refresh_jobs[job_id]
    try:
        with SessionLocal() as db:
            _require_application_catalog(db)
            job["status"] = "running"
            result = await refresh_application_catalog(db)
            job.update(result)
    except asyncio.CancelledError:
        job["status"] = "failed"
        raise
    except Exception:
        # A failed job never exposes credentials, URLs or upstream response text.
        job["status"] = "failed"


@router.post("/applications/refresh-catalog", status_code=202)
async def refresh_application_catalog(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_application_catalog(db)
    for job in _catalog_refresh_jobs.values():
        if job["status"] in {"queued", "running"}:
            return {"job_id": job["job_id"], "status": job["status"]}
    while len(_catalog_refresh_jobs) >= 8:
        _catalog_refresh_jobs.pop(next(iter(_catalog_refresh_jobs)))
    job_id = uuid4().hex
    _catalog_refresh_jobs[job_id] = {"job_id": job_id, "status": "queued", "checked": 0,
                                    "counts": {key: 0 for key in ("present", "missing", "ambiguous", "unknown")},
                                    "checked_at": None}
    task = asyncio.create_task(_run_catalog_refresh(job_id))
    _catalog_refresh_tasks.add(task)
    task.add_done_callback(_catalog_refresh_tasks.discard)
    return {"job_id": job_id, "status": "queued"}


@router.get("/applications/catalog-refresh/{job_id}")
def catalog_refresh_status(job_id: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_application_catalog(db)
    job = _catalog_refresh_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Catalog refresh not found or backend restarted")
    return dict(job)


@router.get("/topology", response_model=TopologyResponse)
def get_topology(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    devices = db.query(Device).all()
    segments = {s.id: s for s in db.query(Segment).all()}
    counts = dict(
        db.query(Service.device_id, func.count(Service.id))
        .group_by(Service.device_id)
        .all()
    )
    identities = bulk_identities_for_devices(db, devices)
    nodes = []
    for device in devices:
        segment = segments.get(device.segment_id) if device.segment_id else None
        identity = identities.get(device.id) or {}
        nodes.append(TopologyNode(
            id=device.id,
            label=_device_label(device),
            ip_address=device.ip_address,
            device_class=device.device_class,
            is_online=bool(device.is_online),
            segment_id=segment.id if segment else None,
            segment_name=segment.name if segment else None,
            service_count=counts.get(device.id, 0),
            snmp_switch=identity.get("switch_name") or None,
            snmp_interface=identity.get("interface_name") or None,
            snmp_vlan=identity.get("vlan") or None,
        ))
    edges = [
        TopologyEdge(
            source=rel.host_device_id,
            target=rel.child_device_id,
            relationship_type=rel.relationship_type,
            label=rel.match_source,
        )
        for rel in db.query(DeviceHostRelationship).all()
    ]
    for device in devices:
        identity = identities.get(device.id) or {}
        switch_device_id = identity.get("switch_device_id")
        port_label = identity.get("interface_name") or (
            f"ifIndex {identity.get('if_index')}" if identity.get("if_index") is not None else ""
        )
        if switch_device_id and switch_device_id != device.id:
            if not port_label:
                continue
            edges.append(TopologyEdge(
                source=switch_device_id,
                target=device.id,
                relationship_type="snmp_port",
                label=port_label,
                metadata=identity,
            ))
    passive_rows = (
        db.query(PassiveDiscoveryObservation)
        .filter(PassiveDiscoveryObservation.protocol.in_(("lldp", "cdp", "stp", "ospf", "vrrp", "hsrp")))
        .order_by(PassiveDiscoveryObservation.observed_at.desc())
        .limit(500)
        .all()
    )
    if passive_rows:
        linked_by_row = linked_devices_for_observations(db, passive_rows)
        devices_by_ip = {device.ip_address: device for device in devices if device.ip_address}
        devices_by_mac = {
            normalize_mac(device.mac_address): device
            for device in devices
            if device.mac_address and normalize_mac(device.mac_address)
        }
        devices_by_name = {
            value.strip().lower(): device
            for device in devices
            for value in (device.label, device.hostname)
            if value and value.strip()
        }
        seen_passive_edges: set[tuple[int, int, str, str]] = set()

        def add_passive_edge(source_device: Device | None, target_device: Device | None, relationship: str, label: str, metadata: dict[str, Any]) -> None:
            if not source_device or not target_device or source_device.id == target_device.id:
                return
            key = (source_device.id, target_device.id, relationship, label)
            if key in seen_passive_edges:
                return
            seen_passive_edges.add(key)
            edges.append(TopologyEdge(
                source=source_device.id,
                target=target_device.id,
                relationship_type=relationship,
                label=label,
                metadata=metadata,
            ))

        for row in passive_rows:
            source_device = linked_by_row.get(row.id)
            try:
                metadata = json.loads(row.metadata_json or "{}")
            except Exception:
                metadata = {}
            protocol = (row.protocol or "").lower()
            if protocol == "ospf":
                for neighbor in metadata.get("neighbors") or []:
                    target = devices_by_ip.get(str(neighbor))
                    add_passive_edge(source_device, target, "ospf_neighbor", str(neighbor), metadata)
                for key in ("designated_router", "backup_designated_router"):
                    target = devices_by_ip.get(str(metadata.get(key) or ""))
                    add_passive_edge(source_device, target, f"ospf_{key}", str(metadata.get(key) or ""), metadata)
            elif protocol in {"vrrp", "hsrp"}:
                virtual_ip = metadata.get("virtual_ip")
                target = devices_by_ip.get(str(virtual_ip or ""))
                add_passive_edge(source_device, target, f"{protocol}_virtual_ip", str(virtual_ip or row.destination_ip or protocol.upper()), metadata)
            elif protocol == "stp":
                root_bridge = str(metadata.get("root_bridge_id") or "")
                root_mac = normalize_mac(root_bridge.split(".")[-1]) if "." in root_bridge else None
                add_passive_edge(source_device, devices_by_mac.get(root_mac), "stp_root_bridge", root_bridge, metadata)
            elif protocol in {"lldp", "cdp"}:
                target = None
                chassis = normalize_mac(str(metadata.get("chassis_id") or ""))
                if chassis:
                    target = devices_by_mac.get(chassis)
                if not target:
                    for key in ("system_name", "device_id"):
                        value = str(metadata.get(key) or "").strip().lower()
                        if value:
                            target = devices_by_name.get(value)
                            if target:
                                break
                label = str(metadata.get("port_id") or metadata.get("port_description") or protocol.upper())
                add_passive_edge(source_device, target, f"{protocol}_advertisement", label, metadata)
    return TopologyResponse(nodes=nodes, edges=edges)


@router.get("/changes", response_model=list[NetworkChangeEventResponse])
def list_network_changes(
    event_type: Optional[str] = Query(None, max_length=64),
    change_category: Optional[str] = Query(None, pattern="^(inventory)$"),
    device_id: Optional[int] = None,
    source: Optional[str] = Query(None, max_length=64),
    since_hours: Optional[int] = Query(None, ge=1, le=24 * 90),
    search: Optional[str] = Query(None, max_length=120),
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    response: Response = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = _network_changes_query(db, event_type, change_category, device_id, source, since_hours, search)
    rows = paged(query.order_by(DeviceChangeEvent.created_at.desc(), DeviceChangeEvent.id.desc()), response, offset, limit)
    return [_change_event_response(event, device) for event, device in rows]


@router.get("/changes/export")
def export_network_changes(
    format: str = Query("csv", pattern="^(csv|json)$"),
    event_type: Optional[str] = Query(None, max_length=64),
    change_category: Optional[str] = Query(None, pattern="^(inventory)$"),
    device_id: Optional[int] = None,
    source: Optional[str] = Query(None, max_length=64),
    since_hours: Optional[int] = Query(None, ge=1, le=24 * 90),
    search: Optional[str] = Query(None, max_length=120),
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    counted = Response()
    rows = paged(
        _network_changes_query(db, event_type, change_category, device_id, source, since_hours, search)
        .order_by(DeviceChangeEvent.created_at.desc(), DeviceChangeEvent.id.desc()),
        counted, offset, limit)
    total = counted.headers[TOTAL_HEADER]
    export_rows = [_network_change_export_row(event, device) for event, device in rows]

    if format == "json":
        stripped_search = search.strip() if search else ""
        payload = {
            "format": "lanlens-network-change-audit-v1",
            "generated_at": datetime.utcnow().isoformat(),
            "filters": {
                "event_type": event_type,
                "change_category": change_category,
                "device_id": device_id,
                "source": source,
                "since_hours": since_hours,
                "search": stripped_search or None,
                "limit": limit,
            },
            "changes": export_rows,
        }
        return Response(json.dumps(payload, indent=2, default=str), media_type="application/json", headers={"Content-Disposition": "attachment; filename=lanlens-network-change-audit.json", TOTAL_HEADER: total})

    output = io.StringIO()
    writer = csv.writer(output)
    columns = [
        "Event ID",
        "Timestamp",
        "Device ID",
        "Device",
        "IP",
        "MAC",
        "Class",
        "Event Type",
        "Field",
        "Old Value",
        "New Value",
        "Source",
        "Message",
    ]
    writer.writerow(columns)
    for row in export_rows:
        writer.writerow([_safe_csv_cell(value) for value in [
            row["event_id"],
            row["timestamp"],
            row["device_id"],
            row["device"],
            row["ip_address"],
            row["mac_address"],
            row["device_class"],
            row["event_type"],
            row["field"],
            row["old_value"],
            row["new_value"],
            row["source"],
            row["message"],
        ]])
    return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=lanlens-network-change-audit.csv", TOTAL_HEADER: total})


@router.get("/report")
def export_report(
    format: str = Query("markdown", pattern="^(markdown|csv|json)$"),
    segment_id: Optional[int] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    query = db.query(Device)
    if segment_id is not None:
        query = query.filter(Device.segment_id == segment_id)
    devices = query.order_by(Device.device_class.asc(), Device.ip_address.asc()).all()
    services_by_device: dict[int, list[Service]] = {}
    for service in db.query(Service).all():
        services_by_device.setdefault(service.device_id, []).append(service)
    # Estimates are labeled as such and never replace the documented class.
    estimates = {row.device_id: row for row in db.query(DeviceTypeInference)} if estimates_enabled(db) else {}

    if format == "json":
        payload = {
            "generated_at": datetime.utcnow().isoformat(),
            "devices": [_safe_device_export(device, services_by_device.get(device.id, []), estimates.get(device.id)) for device in devices],
        }
        return payload

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["CMDB ID", "Name", "IP", "MAC", "Class", "Vendor", "Online", "Location", "Responsible", "OS / Version", "Kernel Version", "Services", *(["Estimated Class", "Estimate Confidence"] if estimates else [])])
        for device in devices:
            writer.writerow([_safe_csv_cell(value) for value in [
                device.cmdb_id or "",
                _device_label(device),
                device.ip_address or "",
                device.mac_address or "",
                device.device_class or "",
                device.effective_vendor or "",
                "yes" if device.is_online else "no",
                device.location or "",
                device.responsible or "",
                device.os_info or "",
                device.kernel_version or "",
                ", ".join(s.name for s in services_by_device.get(device.id, [])),
                *([estimates[device.id].predicted_class, f"{estimates[device.id].confidence:.2f}"] if device.id in estimates else ["", ""] if estimates else []),
            ]])
        return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=lanlens-report.csv"})

    lines = ["# LanLens Network Report", "", f"Generated: {datetime.utcnow().isoformat()} UTC", ""]
    for device in devices:
        lines.extend([
            f"## {_device_label(device)}",
            "",
            f"- CMDB ID: {device.cmdb_id or '—'}",
            f"- IP: {device.ip_address or '—'}",
            f"- MAC: {device.mac_address or '—'}",
            f"- Class: {device.device_class or '—'}",
            *([f"- Estimated class: {estimates[device.id].predicted_class} ({estimates[device.id].confidence:.0%}, not confirmed)"]
              if device.id in estimates and estimates[device.id].review_status in ("pending", "documented") else []),
            f"- Vendor: {device.effective_vendor or '—'}",
            f"- Online: {'yes' if device.is_online else 'no'}",
            f"- Location: {device.location or '—'}",
            f"- Responsible: {device.responsible or '—'}",
            f"- OS / Version: {device.os_info or '—'}",
            f"- Kernel Version: {device.kernel_version or '—'}",
        ])
        if device.purpose:
            lines.append(f"- Purpose: {device.purpose}")
        if device.description:
            lines.extend(["", device.description])
        services = services_by_device.get(device.id, [])
        if services:
            lines.extend(["", "Services:"])
            for service in services:
                target = service.url or (f"{service.protocol}://{device.ip_address}:{service.port}" if service.port and device.ip_address else "")
                lines.append(f"- {service.name} ({service.service_type}) {target}".strip())
        lines.append("")
    return Response("\n".join(lines), media_type="text/markdown", headers={"Content-Disposition": "attachment; filename=lanlens-report.md"})


def _safe_device_export(device: Device, services: list[Service], estimate: Optional[DeviceTypeInference] = None) -> dict[str, Any]:
    return {
        "id": device.id,
        "cmdb_id": device.cmdb_id,
        "label": device.label,
        "hostname": device.hostname,
        "ip_address": device.ip_address,
        "mac_address": device.mac_address,
        "device_class": device.device_class,
        **({"device_type_estimate": {"predicted_class": estimate.predicted_class, "confidence": estimate.confidence,
                                     "review_status": estimate.review_status, "provider": estimate.provider,
                                     "model_version": estimate.model_version}} if estimate else {}),
        "vendor": device.effective_vendor,
        "purpose": device.purpose,
        "description": device.description,
        "location": device.location,
        "responsible": device.responsible,
        "os_info": device.os_info,
        "kernel_version": device.kernel_version,
        "asset_tag": device.asset_tag,
        "notes": device.notes,
        "is_registered": device.is_registered,
        "is_online": device.is_online,
        "ignored": device.ignored,
        "notifications_muted": device.notifications_muted,
        "maintenance_until": device.maintenance_until.isoformat() if device.maintenance_until else None,
        "maintenance_note": device.maintenance_note,
        "services": [
            {
                "name": s.name,
                "service_type": s.service_type,
                "url": s.url,
                "port": s.port,
                "protocol": s.protocol,
                "description": s.description,
                "version": s.version,
                "username_hint": s.username_hint,
                "notes": s.notes,
            }
            for s in services
        ],
    }


@ignore_router.get("", response_model=list[DeviceIgnoreRuleResponse])
def list_ignore_rules(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return db.query(DeviceIgnoreRule).order_by(DeviceIgnoreRule.created_at.desc()).all()


@ignore_router.post("", response_model=DeviceIgnoreRuleResponse)
def create_ignore_rule(payload: DeviceIgnoreRuleCreate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    if payload.rule_type not in {"mac", "ip", "hostname", "segment", "device_class"}:
        raise HTTPException(status_code=400, detail="Unsupported ignore rule type")
    rule = DeviceIgnoreRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@ignore_router.put("/{rule_id}", response_model=DeviceIgnoreRuleResponse)
def update_ignore_rule(rule_id: int, payload: DeviceIgnoreRuleUpdate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    rule = db.query(DeviceIgnoreRule).filter(DeviceIgnoreRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Ignore rule not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(rule, field, value)
    db.commit()
    db.refresh(rule)
    return rule


@ignore_router.delete("/{rule_id}", response_model=MessageResponse)
def delete_ignore_rule(rule_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    rule = db.query(DeviceIgnoreRule).filter(DeviceIgnoreRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Ignore rule not found")
    db.delete(rule)
    db.commit()
    return MessageResponse(message="Ignore rule deleted")


@backup_router.get("/selective")
def export_selective_backup(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    services_by_device: dict[int, list[Service]] = {}
    for service in db.query(Service).all():
        services_by_device.setdefault(service.device_id, []).append(service)
    settings = {
        row.key: row.value
        for row in db.query(Setting).all()
        if (row.key.startswith(SAFE_SETTING_PREFIXES) or row.key in SAFE_SETTING_KEYS) and not _is_secret_setting(row.key)
    }
    payload = {
        "format": "lanlens-selective-backup-v1",
        "generated_at": datetime.utcnow().isoformat(),
        "settings": settings,
        "segments": [
            {"name": s.name, "description": s.description, "ip_start": s.ip_start, "ip_end": s.ip_end, "color": s.color,
             "agent_report_limit": s.agent_report_limit}
            for s in db.query(Segment).order_by(Segment.name.asc()).all()
        ],
        "devices": [_safe_device_export(device, services_by_device.get(device.id, [])) for device in db.query(Device).all()],
        "ignore_rules": [
            {
                "name": r.name,
                "rule_type": r.rule_type,
                "pattern": r.pattern,
                "enabled": r.enabled,
                "mute_notifications": r.mute_notifications,
                "ignore_discovery": r.ignore_discovery,
                "note": r.note,
            }
            for r in db.query(DeviceIgnoreRule).all()
        ],
    }
    return Response(json.dumps(payload, indent=2, default=str), media_type="application/json", headers={"Content-Disposition": "attachment; filename=lanlens-selective-backup.json"})


@backup_router.post("/selective/import-preview")
def preview_selective_import(payload: dict[str, Any], db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    if payload.get("format") != "lanlens-selective-backup-v1":
        raise HTTPException(status_code=400, detail="Unsupported backup format")
    errors: list[str] = []
    warnings: list[str] = []
    conflicts: list[dict[str, Any]] = []

    settings = payload.get("settings", {})
    if not isinstance(settings, dict):
        errors.append("settings must be an object")
        settings = {}
    for key in settings:
        if not isinstance(key, str) or not key.strip():
            errors.append("settings keys must be non-empty strings")
        elif _is_secret_setting(key):
            errors.append(f"settings.{key} looks like secret material and cannot be imported from selective backups")
        elif not (key.startswith(SAFE_SETTING_PREFIXES) or key in SAFE_SETTING_KEYS):
            warnings.append(f"settings.{key} is not part of the selective backup allowlist")

    segments = _backup_records(payload, "segments", errors)
    for index, segment in enumerate(segments):
        name = _required_text(segment, "name", f"segments[{index}]", errors)
        if name and db.query(Segment.id).filter(Segment.name == name).first():
            conflicts.append({"type": "segment", "key": name, "action": "update_existing"})

    devices = _backup_records(payload, "devices", errors)
    for index, device in enumerate(devices):
        if not any(device.get(key) for key in ("cmdb_id", "mac_address", "ip_address", "hostname", "label")):
            errors.append(f"devices[{index}] needs at least one identity field")
            continue
        match_filters = []
        if device.get("cmdb_id"):
            match_filters.append(Device.cmdb_id == str(device["cmdb_id"]))
        if device.get("mac_address"):
            match_filters.append(Device.mac_address == str(device["mac_address"]))
        if device.get("ip_address"):
            match_filters.append(Device.ip_address == str(device["ip_address"]))
        if match_filters and db.query(Device.id).filter(or_(*match_filters)).first():
            conflicts.append({"type": "device", "key": device.get("cmdb_id") or device.get("mac_address") or device.get("ip_address"), "action": "update_existing"})

    ignore_rules = _backup_records(payload, "ignore_rules", errors)
    for index, rule in enumerate(ignore_rules):
        name = _required_text(rule, "name", f"ignore_rules[{index}]", errors)
        _required_text(rule, "rule_type", f"ignore_rules[{index}]", errors)
        _required_text(rule, "pattern", f"ignore_rules[{index}]", errors)
        if name and db.query(DeviceIgnoreRule.id).filter(DeviceIgnoreRule.name == name).first():
            conflicts.append({"type": "ignore_rule", "key": name, "action": "update_existing"})

    if errors:
        raise HTTPException(status_code=400, detail={"message": "Selective backup import preview failed validation", "errors": errors})

    return {
        "write_performed": False,
        "settings": len(settings),
        "segments": len(segments),
        "devices": len(devices),
        "ignore_rules": len(ignore_rules),
        "conflicts": conflicts,
        "warnings": warnings,
        "secrets_included": False,
    }

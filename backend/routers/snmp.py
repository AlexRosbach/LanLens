from datetime import datetime
import re
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import Device, SnmpCustomQuery, SnmpCustomResult, SnmpInterface, SnmpMacTableEntry, SnmpProfile, SnmpSwitch, User
from ..schemas import MessageResponse
from ..services.pagination import paged
from ..services.settings_helpers import is_advanced_view_enabled
from ..services.snmp import detect_vendor, identity_for_device, poll_custom_queries, poll_switch

router = APIRouter(prefix="/api/snmp", tags=["snmp"])

MASK = "••••••••"
SNMP_VERSIONS = {"1", "2c", "3"}
SNMP_V3_SECURITY_LEVELS = {"noAuthNoPriv", "authNoPriv", "authPriv"}
SNMP_AUTH_PROTOCOLS = {"MD5", "SHA"}
SNMP_PRIVACY_PROTOCOLS = {"DES", "AES"}
SNMP_CUSTOM_QUERY_TYPES = {"scalar", "table"}
SNMP_CUSTOM_VALUE_TYPES = {"text", "integer", "counter", "gauge", "numeric"}
SNMP_OID_RE = re.compile(r"^\d+(?:\.\d+)*(?:\.0)?$")


def _require_snmp_enabled(db: Session) -> None:
    if not is_advanced_view_enabled(db):
        raise HTTPException(status_code=403, detail="SNMP is disabled")


class SnmpProfilePayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    version: str = "2c"
    community: str = Field(default="", max_length=255)
    username: str = Field(default="", max_length=255)
    security_level: str = "noAuthNoPriv"
    auth_protocol: str = Field(default="SHA", max_length=32)
    auth_password: str = Field(default="", max_length=255)
    privacy_protocol: str = Field(default="AES", max_length=32)
    privacy_password: str = Field(default="", max_length=255)
    port: int = Field(default=161, ge=1, le=65535)
    enabled: bool = True


class SnmpSwitchPayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    host: str = Field(..., min_length=1, max_length=255)
    profile_id: int
    device_id: Optional[int] = None
    enabled: bool = True


class SnmpCustomQueryPayload(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    target_tag: str = Field(default="*", max_length=64)
    oid: str = Field(..., min_length=3, max_length=255)
    query_type: str = "scalar"
    value_type: str = "text"
    enabled: bool = True


def _profile_response(profile: SnmpProfile) -> dict:
    return {
        "id": profile.id,
        "name": profile.name,
        "version": profile.version,
        "community": MASK if profile.community else "",
        "username": profile.username or "",
        "security_level": profile.security_level or "noAuthNoPriv",
        "auth_protocol": profile.auth_protocol or "",
        "auth_password": MASK if profile.auth_password else "",
        "privacy_protocol": profile.privacy_protocol or "",
        "privacy_password": MASK if profile.privacy_password else "",
        "port": profile.port,
        "enabled": profile.enabled,
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
    }


def _switch_response(switch: SnmpSwitch, interface_count: Optional[int] = None, mac_count: Optional[int] = None) -> dict:
    vendor = detect_vendor(switch.sys_descr or "", switch.sys_object_id or "")
    return {
        "id": switch.id,
        "name": switch.name,
        "host": switch.host,
        "device_id": switch.device_id,
        "profile_id": switch.profile_id,
        "enabled": switch.enabled,
        "sys_name": switch.sys_name,
        "sys_descr": switch.sys_descr,
        "sys_object_id": switch.sys_object_id,
        "vendor": vendor.label,
        "vendor_key": vendor.key,
        "vendor_notes": vendor.notes,
        "last_poll_at": switch.last_poll_at,
        "last_error": switch.last_error,
        "last_diagnostics": switch.last_diagnostics,
        "interface_count": interface_count if interface_count is not None else len(switch.interfaces or []),
        "mac_count": mac_count if mac_count is not None else len(switch.mac_entries or []),
    }


def _custom_query_response(query: SnmpCustomQuery) -> dict:
    return {
        "id": query.id,
        "name": query.name,
        "target_tag": query.target_tag or "*",
        "oid": query.oid,
        "query_type": query.query_type,
        "value_type": query.value_type,
        "enabled": query.enabled,
        "created_at": query.created_at,
        "updated_at": query.updated_at,
    }


def _custom_result_response(row: SnmpCustomResult, query: Optional[SnmpCustomQuery], switch: Optional[SnmpSwitch], device: Optional[Device]) -> dict:
    return {
        "id": row.id,
        "query_id": row.query_id,
        "query_name": query.name if query else "",
        "target_tag": (query.target_tag if query else "") or "*",
        "switch_id": row.switch_id,
        "switch_name": switch.name if switch else "",
        "switch_host": switch.host if switch else "",
        "device_id": row.device_id,
        "device_label": (device.label or device.hostname or device.ip_address or device.mac_address) if device else "",
        "oid": row.oid,
        "oid_suffix": row.oid_suffix or "",
        "value": row.value or "",
        "numeric_value": row.numeric_value,
        "status": row.status,
        "error": row.error,
        "polled_at": row.polled_at,
    }


def _validate_custom_query_payload(payload: SnmpCustomQueryPayload, db: Session, query_id: Optional[int] = None) -> None:
    oid = payload.oid.strip().lstrip(".")
    query_type = payload.query_type.strip().lower()
    value_type = payload.value_type.strip().lower()
    if not SNMP_OID_RE.match(oid):
        raise HTTPException(status_code=400, detail="SNMP OID must be numeric, for example 1.3.6.1.2.1.1.5.0")
    if query_type not in SNMP_CUSTOM_QUERY_TYPES:
        raise HTTPException(status_code=400, detail="SNMP custom query type must be scalar or table")
    if value_type not in SNMP_CUSTOM_VALUE_TYPES:
        raise HTTPException(status_code=400, detail="SNMP custom value type is invalid")
    existing = db.query(SnmpCustomQuery).filter(SnmpCustomQuery.name == payload.name.strip())
    if query_id is not None:
        existing = existing.filter(SnmpCustomQuery.id != query_id)
    if existing.first():
        raise HTTPException(status_code=409, detail="SNMP custom query name already exists")


VIRTUAL_IF_TYPES = {24, 53, 131, 135, 136, 161, 209}
PHYSICAL_PORT_IF_TYPES = {
    6,    # ethernetCsmacd
    22,   # propPointToPointSerial
    23,   # ppp
    62,   # fastEther
    69,   # fastEtherFX
    71,   # ieee80211
    117,  # gigabitEthernet
    127,  # docsCableMaclayer
}


def _is_real_switch_port(iface: SnmpInterface) -> bool:
    label = " ".join(part for part in [iface.name, iface.description, iface.alias] if part).lower()
    if iface.if_type in VIRTUAL_IF_TYPES:
        return False
    if re.search(
        r"\b(loopback|lo\d*|null|vlan|svi|tunnel|tun\d*|gre|bvi|bridge|br\d*|"
        r"port-channel|portchannel|po\d+|ae\d+|lag\d+|bond\d+|team\d+|irb|ve\d+|"
        r"mgmt\d*|management\d*|cpu|stack|stackport|software loopback)\b",
        label,
    ):
        return False
    if re.search(
        r"\b(gigabitethernet[-/\\.0-9]*|tengigabitethernet[-/\\.0-9]*|"
        r"twentyfivegigabitethernet[-/\\.0-9]*|fortygigabitethernet[-/\\.0-9]*|"
        r"hundredgigabitethernet[-/\\.0-9]*|fastethernet[-/\\.0-9]*|ethernet[-/\\.0-9]*|"
        r"gigabit|tengigabit|twentyfivegig|fortygigabit|hundredgig|"
        r"fa\d|gi\d|te\d|tw\d|hu\d|eth\d|ge[-/\\.0-9]*|xe[-/\\.0-9]*|et[-/\\.0-9]*|"
        r"ether\d|port\d|xg\d|sfp\d|qsfp\d|wan\d|lan\d|radio\d|wlan\d|wifi\d|ppp\d|serial\d)\b",
        label,
    ):
        return True
    if iface.if_type is None:
        return bool(label)
    return iface.if_type in PHYSICAL_PORT_IF_TYPES


def _build_switch_port_visualization(db: Session, switch: SnmpSwitch) -> dict:
    interfaces = (
        db.query(SnmpInterface)
        .filter(SnmpInterface.switch_id == switch.id)
        .order_by(SnmpInterface.if_index.asc())
        .all()
    )
    mac_entries = (
        db.query(SnmpMacTableEntry, Device)
        .outerjoin(Device, func.lower(SnmpMacTableEntry.mac_address) == func.lower(Device.mac_address))
        .filter(SnmpMacTableEntry.switch_id == switch.id)
        .order_by(SnmpMacTableEntry.last_seen_at.desc())
        .all()
    )

    has_mac_vlan_context = False
    endpoints_by_if_index: dict[int, list[dict]] = {}
    for entry, device in mac_entries:
        if entry.if_index is None:
            continue
        if entry.vlan:
            has_mac_vlan_context = True
        endpoints_by_if_index.setdefault(entry.if_index, []).append({
            "mac_address": entry.mac_address,
            "vlan": entry.vlan or "",
            "device_id": device.id if device else None,
            "device_label": (device.label or device.hostname or device.ip_address or device.mac_address) if device else "",
            "last_seen_at": entry.last_seen_at,
        })

    ports = []
    visible_interfaces = [iface for iface in interfaces if _is_real_switch_port(iface)]
    for iface in visible_interfaces:
        endpoints = endpoints_by_if_index.get(iface.if_index, [])
        is_active = iface.oper_status == "up" or bool(endpoints)
        ports.append({
            "if_index": iface.if_index,
            "name": iface.name or "",
            "description": iface.description or "",
            "alias": iface.alias or "",
            "if_type": iface.if_type,
            "admin_status": iface.admin_status or "",
            "oper_status": iface.oper_status or "",
            "speed_bps": iface.speed_bps,
            "in_unicast_packets": iface.in_unicast_packets,
            "in_non_unicast_packets": iface.in_non_unicast_packets,
            "out_unicast_packets": iface.out_unicast_packets,
            "out_non_unicast_packets": iface.out_non_unicast_packets,
            "in_discards": iface.in_discards,
            "out_discards": iface.out_discards,
            "in_errors": iface.in_errors,
            "out_errors": iface.out_errors,
            "unknown_protocols": iface.unknown_protocols,
            "crc_errors": iface.crc_errors,
            "collision_errors": iface.collision_errors,
            "fragment_errors": iface.fragment_errors,
            "in_packets_per_second": iface.in_packets_per_second,
            "out_packets_per_second": iface.out_packets_per_second,
            "errors_per_minute": iface.errors_per_minute,
            "discards_per_minute": iface.discards_per_minute,
            "layer1_errors_per_minute": iface.layer1_errors_per_minute,
            "is_active": is_active,
            "endpoints": endpoints,
            "last_seen_at": iface.last_seen_at,
        })

    return {
        "switch": _switch_response(switch, interface_count=len(interfaces), mac_count=len(mac_entries)),
        "has_visualization": bool(ports),
        "ports": ports,
    }


@router.get("/profiles")
def list_profiles(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    return [_profile_response(profile) for profile in db.query(SnmpProfile).order_by(SnmpProfile.name.asc()).all()]


@router.post("/profiles")
def create_profile(payload: SnmpProfilePayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    version = payload.version.strip()
    security_level = payload.security_level.strip() or "noAuthNoPriv"
    auth_protocol = payload.auth_protocol.strip().upper() or "SHA"
    privacy_protocol = payload.privacy_protocol.strip().upper() or "AES"
    if version not in SNMP_VERSIONS:
        raise HTTPException(status_code=400, detail="SNMP version must be 1, 2c, or 3")
    if version in {"1", "2c"} and not payload.community.strip():
        raise HTTPException(status_code=400, detail="SNMP community is required for v1/v2c profiles")
    if version == "3":
        if not payload.username.strip():
            raise HTTPException(status_code=400, detail="SNMPv3 username is required")
        if security_level not in SNMP_V3_SECURITY_LEVELS:
            raise HTTPException(status_code=400, detail="Invalid SNMPv3 security level")
        if security_level in {"authNoPriv", "authPriv"}:
            if auth_protocol not in SNMP_AUTH_PROTOCOLS:
                raise HTTPException(status_code=400, detail="Invalid SNMPv3 auth protocol")
            if not payload.auth_password.strip():
                raise HTTPException(status_code=400, detail="SNMPv3 auth password is required")
        if security_level == "authPriv":
            if privacy_protocol not in SNMP_PRIVACY_PROTOCOLS:
                raise HTTPException(status_code=400, detail="Invalid SNMPv3 privacy protocol")
            if not payload.privacy_password.strip():
                raise HTTPException(status_code=400, detail="SNMPv3 privacy password is required")
    if db.query(SnmpProfile).filter(SnmpProfile.name == payload.name.strip()).first():
        raise HTTPException(status_code=409, detail="SNMP profile name already exists")
    profile = SnmpProfile(
        name=payload.name.strip(),
        version=version,
        community=payload.community.strip(),
        username=payload.username.strip() or None,
        security_level=security_level if version == "3" else None,
        auth_protocol=auth_protocol if version == "3" and security_level in {"authNoPriv", "authPriv"} else None,
        auth_password=payload.auth_password.strip() if version == "3" and security_level in {"authNoPriv", "authPriv"} else None,
        privacy_protocol=privacy_protocol if version == "3" and security_level == "authPriv" else None,
        privacy_password=payload.privacy_password.strip() if version == "3" and security_level == "authPriv" else None,
        port=payload.port,
        enabled=payload.enabled,
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return _profile_response(profile)


@router.delete("/profiles/{profile_id}", response_model=MessageResponse)
def delete_profile(profile_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> MessageResponse:
    _require_snmp_enabled(db)
    profile = db.query(SnmpProfile).filter(SnmpProfile.id == profile_id).first()
    if not profile:
        raise HTTPException(status_code=404, detail="SNMP profile not found")

    db.query(SnmpSwitch).filter(SnmpSwitch.profile_id == profile_id).update(
        {SnmpSwitch.profile_id: None},
        synchronize_session=False,
    )
    db.delete(profile)
    db.commit()
    return MessageResponse(message="SNMP profile deleted")


@router.get("/custom-queries")
def list_custom_queries(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    return [
        _custom_query_response(query)
        for query in db.query(SnmpCustomQuery).order_by(SnmpCustomQuery.name.asc()).all()
    ]


@router.post("/custom-queries")
def create_custom_query(payload: SnmpCustomQueryPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    _validate_custom_query_payload(payload, db)
    query = SnmpCustomQuery(
        name=payload.name.strip(),
        target_tag=payload.target_tag.strip() or "*",
        oid=payload.oid.strip().lstrip("."),
        query_type=payload.query_type.strip().lower(),
        value_type=payload.value_type.strip().lower(),
        enabled=payload.enabled,
    )
    db.add(query)
    db.commit()
    db.refresh(query)
    return _custom_query_response(query)


@router.put("/custom-queries/{query_id}")
def update_custom_query(query_id: int, payload: SnmpCustomQueryPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    query = db.query(SnmpCustomQuery).filter(SnmpCustomQuery.id == query_id).first()
    if not query:
        raise HTTPException(status_code=404, detail="SNMP custom query not found")
    _validate_custom_query_payload(payload, db, query_id=query_id)
    query.name = payload.name.strip()
    query.target_tag = payload.target_tag.strip() or "*"
    query.oid = payload.oid.strip().lstrip(".")
    query.query_type = payload.query_type.strip().lower()
    query.value_type = payload.value_type.strip().lower()
    query.enabled = payload.enabled
    db.commit()
    db.refresh(query)
    return _custom_query_response(query)


@router.delete("/custom-queries/{query_id}", response_model=MessageResponse)
def delete_custom_query(query_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> MessageResponse:
    _require_snmp_enabled(db)
    query = db.query(SnmpCustomQuery).filter(SnmpCustomQuery.id == query_id).first()
    if not query:
        raise HTTPException(status_code=404, detail="SNMP custom query not found")
    db.delete(query)
    db.commit()
    return MessageResponse(message="SNMP custom query deleted")


@router.post("/switches/{switch_id}/custom-queries/poll")
def poll_snmp_custom_queries_for_switch(switch_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    switch = db.query(SnmpSwitch).filter(SnmpSwitch.id == switch_id).first()
    if not switch:
        raise HTTPException(status_code=404, detail="SNMP switch not found")
    if not switch.enabled:
        raise HTTPException(status_code=400, detail="SNMP switch is disabled")
    try:
        result = poll_custom_queries(db, switch)
        db.commit()
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=502, detail=str(exc))
    return {"message": "SNMP custom queries completed", **result}


@router.get("/custom-results")
def list_custom_results(
    switch_id: Optional[int] = None,
    device_id: Optional[int] = None,
    limit: int = 200,
    offset: Annotated[int, Query(ge=0)] = 0,
    response: Response = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _require_snmp_enabled(db)
    limit = max(1, min(limit, 1000))
    query = (
        db.query(SnmpCustomResult, SnmpCustomQuery, SnmpSwitch, Device)
        .join(SnmpCustomQuery, SnmpCustomResult.query_id == SnmpCustomQuery.id)
        .join(SnmpSwitch, SnmpCustomResult.switch_id == SnmpSwitch.id)
        .outerjoin(Device, SnmpCustomResult.device_id == Device.id)
    )
    if switch_id is not None:
        query = query.filter(SnmpCustomResult.switch_id == switch_id)
    if device_id is not None:
        query = query.filter(SnmpCustomResult.device_id == device_id)
    rows = paged(query.order_by(SnmpCustomResult.polled_at.desc(), SnmpCustomResult.id.desc()), response, offset, limit)
    return [_custom_result_response(row, custom_query, switch, device) for row, custom_query, switch, device in rows]


@router.get("/switches")
def list_switches(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    switches = db.query(SnmpSwitch).order_by(SnmpSwitch.name.asc()).all()
    if not switches:
        return []
    switch_ids = [s.id for s in switches]
    interface_counts = {
        row.switch_id: row.cnt
        for row in db.query(
            SnmpInterface.switch_id,
            func.count(SnmpInterface.id).label("cnt"),
        )
        .filter(SnmpInterface.switch_id.in_(switch_ids))
        .group_by(SnmpInterface.switch_id)
        .all()
    }
    mac_counts = {
        row.switch_id: row.cnt
        for row in db.query(
            SnmpMacTableEntry.switch_id,
            func.count(SnmpMacTableEntry.id).label("cnt"),
        )
        .filter(SnmpMacTableEntry.switch_id.in_(switch_ids))
        .group_by(SnmpMacTableEntry.switch_id)
        .all()
    }
    return [
        _switch_response(switch, interface_counts.get(switch.id, 0), mac_counts.get(switch.id, 0))
        for switch in switches
    ]


@router.post("/switches")
def create_switch(payload: SnmpSwitchPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    host = payload.host.strip()
    if db.query(SnmpSwitch).filter(SnmpSwitch.host == host).first():
        raise HTTPException(status_code=409, detail="SNMP switch host already exists")
    profile = db.query(SnmpProfile).filter(SnmpProfile.id == payload.profile_id).first()
    if not profile:
        raise HTTPException(status_code=404, detail="SNMP profile not found")
    device = db.query(Device).filter(Device.id == payload.device_id).first() if payload.device_id else None
    switch = SnmpSwitch(
        name=payload.name.strip(),
        host=host,
        profile_id=profile.id,
        device_id=device.id if device else None,
        enabled=payload.enabled,
    )
    db.add(switch)
    db.commit()
    db.refresh(switch)
    return _switch_response(switch, interface_count=0, mac_count=0)


@router.put("/switches/{switch_id}")
def update_switch(switch_id: int, payload: SnmpSwitchPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    switch = db.query(SnmpSwitch).filter(SnmpSwitch.id == switch_id).first()
    if not switch:
        raise HTTPException(status_code=404, detail="SNMP switch not found")

    host = payload.host.strip()
    if db.query(SnmpSwitch).filter(SnmpSwitch.host == host, SnmpSwitch.id != switch_id).first():
        raise HTTPException(status_code=409, detail="SNMP switch host already exists")

    profile = db.query(SnmpProfile).filter(SnmpProfile.id == payload.profile_id).first()
    if not profile:
        raise HTTPException(status_code=404, detail="SNMP profile not found")

    device = db.query(Device).filter(Device.id == payload.device_id).first() if payload.device_id else None
    if device and db.query(SnmpSwitch).filter(SnmpSwitch.device_id == device.id, SnmpSwitch.id != switch_id).first():
        raise HTTPException(status_code=409, detail="Device is already assigned to another SNMP switch")

    switch.name = payload.name.strip()
    switch.host = host
    switch.profile_id = profile.id
    switch.device_id = device.id if device else None
    switch.enabled = payload.enabled
    db.commit()
    db.refresh(switch)

    interface_count = db.query(SnmpInterface).filter(SnmpInterface.switch_id == switch.id).count()
    mac_count = db.query(SnmpMacTableEntry).filter(SnmpMacTableEntry.switch_id == switch.id).count()
    return _switch_response(switch, interface_count=interface_count, mac_count=mac_count)


@router.delete("/switches/{switch_id}", response_model=MessageResponse)
def delete_switch(switch_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> MessageResponse:
    _require_snmp_enabled(db)
    switch = db.query(SnmpSwitch).filter(SnmpSwitch.id == switch_id).first()
    if not switch:
        raise HTTPException(status_code=404, detail="SNMP switch not found")

    db.delete(switch)
    db.commit()
    return MessageResponse(message="SNMP switch deleted")


@router.post("/switches/{switch_id}/poll")
def poll_snmp_switch(switch_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    switch = db.query(SnmpSwitch).filter(SnmpSwitch.id == switch_id).first()
    if not switch:
        raise HTTPException(status_code=404, detail="SNMP switch not found")
    if not switch.enabled:
        raise HTTPException(status_code=400, detail="SNMP switch is disabled")
    try:
        result = poll_switch(db, switch)
        db.commit()
    except Exception as exc:
        switch.last_error = str(exc)
        switch.last_diagnostics = str(exc)
        switch.last_poll_at = datetime.utcnow()
        db.commit()
        raise HTTPException(status_code=502, detail=str(exc))
    return {
        "message": "SNMP poll completed",
        "interfaces": result.interfaces,
        "mac_entries": result.mac_entries,
        "diagnostics": result.diagnostics,
        "switch": _switch_response(switch, interface_count=result.interfaces, mac_count=result.mac_entries),
    }


@router.get("/switches/{switch_id}/interfaces")
def list_switch_interfaces(switch_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    rows = (
        db.query(SnmpInterface)
        .filter(SnmpInterface.switch_id == switch_id)
        .order_by(SnmpInterface.if_index.asc())
        .all()
    )
    return [
        {
            "if_index": row.if_index,
            "name": row.name,
            "description": row.description,
            "alias": row.alias,
            "admin_status": row.admin_status,
            "oper_status": row.oper_status,
            "speed_bps": row.speed_bps,
            "last_seen_at": row.last_seen_at,
        }
        for row in rows
    ]


@router.get("/devices/{device_id}/ports")
def get_device_switch_ports(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    filters = [SnmpSwitch.device_id == device_id]
    if device.ip_address:
        filters.append(SnmpSwitch.host == device.ip_address)
    switch = (
        db.query(SnmpSwitch)
        .filter(or_(*filters))
        .order_by(SnmpSwitch.device_id.is_(None).asc(), SnmpSwitch.last_poll_at.is_(None).asc(), SnmpSwitch.last_poll_at.desc(), SnmpSwitch.name.asc())
        .first()
    )
    if not switch:
        return {"switch": None, "has_visualization": False, "ports": []}
    return _build_switch_port_visualization(db, switch)


@router.get("/topology/endpoints")
def list_snmp_endpoints(
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
    offset: Annotated[int, Query(ge=0)] = 0,
    response: Response = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _require_snmp_enabled(db)
    rows = paged(
        db.query(SnmpMacTableEntry, SnmpSwitch, SnmpInterface, Device)
        .join(SnmpSwitch, SnmpMacTableEntry.switch_id == SnmpSwitch.id)
        .outerjoin(
            SnmpInterface,
            (SnmpMacTableEntry.switch_id == SnmpInterface.switch_id)
            & (SnmpMacTableEntry.if_index == SnmpInterface.if_index),
        )
        .outerjoin(Device, SnmpMacTableEntry.mac_address == Device.mac_address)
        .order_by(SnmpMacTableEntry.last_seen_at.desc(), SnmpMacTableEntry.id.desc()),
        response, offset, limit)
    return [
        {
            "mac_address": entry.mac_address,
            "device_id": device.id if device else None,
            "device_label": (device.label or device.hostname or device.ip_address) if device else "",
            "switch_name": switch.name,
            "switch_host": switch.host,
            "if_index": entry.if_index,
            "interface_name": iface.name if iface else "",
            "interface_alias": iface.alias if iface else "",
            "vlan": entry.vlan or "",
            "last_seen_at": entry.last_seen_at,
        }
        for entry, switch, iface, device in rows
    ]


@router.get("/devices/{device_id}/identity")
def get_device_snmp_identity(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_snmp_enabled(db)
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return identity_for_device(db, device) or {}

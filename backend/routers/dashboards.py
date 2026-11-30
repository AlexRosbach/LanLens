"""Saved, filter-driven device dashboards.

The filter DSL deliberately maps only known Device columns.  This keeps saved
queries portable and prevents arbitrary SQL from being persisted or executed.
"""
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import and_, func, not_, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import CustomDashboard, Device, SavedDeviceQuery, User
from ..schemas import (
    CustomDashboardCreate,
    CustomDashboardResponse,
    CustomDashboardUpdate,
    DashboardDeviceResponse,
    DashboardPreviewResponse,
    DeviceFilterRule,
    MessageResponse,
    SavedDeviceQueryCreate,
    SavedDeviceQueryResponse,
    SavedDeviceQueryUpdate,
)
from ..services.dns_names import device_display_name
from ..services.settings_helpers import is_advanced_feature_enabled

router = APIRouter(prefix="/api/dashboards", tags=["dashboards"])

_STRING_FIELDS = {
    "mac_address": Device.mac_address, "ip_address": Device.ip_address,
    "hostname": Device.hostname, "preferred_name": Device.preferred_name,
    "label": Device.label, "device_class": Device.device_class,
    "vendor": Device.vendor, "vendor_override": Device.vendor_override,
    "purpose": Device.purpose, "description": Device.description,
    "location": Device.location, "responsible": Device.responsible,
    "password_location": Device.password_location, "os_info": Device.os_info,
    "kernel_version": Device.kernel_version, "asset_tag": Device.asset_tag,
    "notes": Device.notes, "cmdb_id": Device.cmdb_id,
}
_BOOLEAN_FIELDS = {
    "is_registered": Device.is_registered, "is_online": Device.is_online,
    "is_archived": Device.is_archived, "ignored": Device.ignored,
    "notifications_muted": Device.notifications_muted,
    "idoit_sync_enabled": Device.idoit_sync_enabled,
}
_NUMBER_FIELDS = {"id": Device.id, "segment_id": Device.segment_id}
_DATE_FIELDS = {"first_seen": Device.first_seen, "last_seen": Device.last_seen, "archived_at": Device.archived_at}
_OPERATORS = {"is", "is_not", "contains", "not_contains", "starts_with", "ends_with", "is_empty", "is_not_empty", "gt", "gte", "lt", "lte", "in"}


def _enabled(db: Session) -> None:
    if not is_advanced_feature_enabled(db, "show_custom_dashboards"):
        raise HTTPException(status_code=404, detail="Custom dashboards are disabled")


def _filters_json(filters: list[DeviceFilterRule]) -> str:
    return json.dumps([item.model_dump() for item in filters], separators=(",", ":"))


def _filters_from_json(raw: str | None) -> list[DeviceFilterRule]:
    try:
        return [DeviceFilterRule.model_validate(item) for item in json.loads(raw or "[]")]
    except (TypeError, ValueError):
        return []


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def _parsed_value(field: str, value: Any) -> Any:
    if field in _BOOLEAN_FIELDS:
        return _as_bool(value)
    if field in _NUMBER_FIELDS:
        try:
            return int(value)
        except (TypeError, ValueError):
            raise HTTPException(422, detail=f"{field} needs a numeric value")
    if field in _DATE_FIELDS:
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            raise HTTPException(422, detail=f"{field} needs an ISO date/time")
    return str(value or "")


def _condition(rule: DeviceFilterRule):
    if rule.field not in (_STRING_FIELDS.keys() | _BOOLEAN_FIELDS.keys() | _NUMBER_FIELDS.keys() | _DATE_FIELDS.keys()):
        raise HTTPException(422, detail=f"Unsupported dashboard field: {rule.field}")
    if rule.operator not in _OPERATORS:
        raise HTTPException(422, detail=f"Unsupported dashboard operator: {rule.operator}")
    column = (_STRING_FIELDS | _BOOLEAN_FIELDS | _NUMBER_FIELDS | _DATE_FIELDS)[rule.field]
    if rule.operator == "is_empty":
        return or_(column.is_(None), column == "")
    if rule.operator == "is_not_empty":
        return and_(column.is_not(None), column != "")
    value = _parsed_value(rule.field, rule.value)
    if rule.operator == "is": return column == value
    if rule.operator == "is_not": return column != value
    if rule.operator == "contains": return func.lower(column).like(f"%{value.lower()}%")
    if rule.operator == "not_contains": return not_(func.lower(column).like(f"%{value.lower()}%"))
    if rule.operator == "starts_with": return func.lower(column).like(f"{value.lower()}%")
    if rule.operator == "ends_with": return func.lower(column).like(f"%{value.lower()}")
    if rule.operator == "gt": return column > value
    if rule.operator == "gte": return column >= value
    if rule.operator == "lt": return column < value
    if rule.operator == "lte": return column <= value
    if rule.operator == "in":
        values = rule.value if isinstance(rule.value, list) else str(rule.value or "").split(",")
        return column.in_([_parsed_value(rule.field, item) for item in values if str(item).strip()])
    raise HTTPException(422, detail="Invalid dashboard filter")


def _preview(db: Session, filters: list[DeviceFilterRule]) -> DashboardPreviewResponse:
    query = db.query(Device)
    for item in filters:
        query = query.filter(_condition(item))
    total = query.count()
    online = query.filter(Device.is_online.is_(True)).count()
    registered = query.filter(Device.is_registered.is_(True)).count()
    devices = query.order_by(Device.last_seen.desc()).limit(500).all()
    return DashboardPreviewResponse(
        total=total, online=online, offline=total - online, registered=registered,
        devices=[DashboardDeviceResponse(
            id=device.id, name=device_display_name(device), ip_address=device.ip_address,
            mac_address=device.mac_address, device_class=device.device_class,
            vendor=device.effective_vendor, location=device.location, responsible=device.responsible,
            segment_id=device.segment_id, is_online=device.is_online,
            is_registered=device.is_registered, is_archived=device.is_archived,
            last_seen=device.last_seen,
        ) for device in devices],
    )


@router.get("/fields")
def list_filter_fields(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    return {"fields": [
        {"key": key, "type": "text"} for key in _STRING_FIELDS
    ] + [{"key": key, "type": "boolean"} for key in _BOOLEAN_FIELDS] + [
        {"key": key, "type": "number"} for key in _NUMBER_FIELDS
    ] + [{"key": key, "type": "date"} for key in _DATE_FIELDS]}


@router.post("/preview", response_model=DashboardPreviewResponse)
def preview_dashboard(filters: list[DeviceFilterRule], db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    return _preview(db, filters)


@router.get("/queries", response_model=list[SavedDeviceQueryResponse])
def list_queries(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    rows = db.query(SavedDeviceQuery).order_by(SavedDeviceQuery.name).all()
    return [SavedDeviceQueryResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), created_at=row.created_at, updated_at=row.updated_at) for row in rows]


@router.post("/queries", response_model=SavedDeviceQueryResponse, status_code=201)
def create_query(data: SavedDeviceQueryCreate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    row = SavedDeviceQuery(name=data.name.strip(), description=data.description, filters_json=_filters_json(data.filters))
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, detail="A saved query with this name already exists")
    db.refresh(row)
    return SavedDeviceQueryResponse(id=row.id, name=row.name, description=row.description, filters=data.filters, created_at=row.created_at, updated_at=row.updated_at)


@router.put("/queries/{query_id}", response_model=SavedDeviceQueryResponse)
def update_query(query_id: int, data: SavedDeviceQueryUpdate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(SavedDeviceQuery, query_id)
    if not row: raise HTTPException(404, detail="Saved query not found")
    if data.name is not None: row.name = data.name.strip()
    if "description" in data.model_fields_set: row.description = data.description
    if data.filters is not None: row.filters_json = _filters_json(data.filters)
    try: db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, detail="A saved query with this name already exists")
    db.refresh(row)
    return SavedDeviceQueryResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), created_at=row.created_at, updated_at=row.updated_at)


@router.delete("/queries/{query_id}", response_model=MessageResponse)
def delete_query(query_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(SavedDeviceQuery, query_id)
    if not row: raise HTTPException(404, detail="Saved query not found")
    db.delete(row); db.commit(); return MessageResponse(message="Saved query removed")


@router.get("", response_model=list[CustomDashboardResponse])
def list_dashboards(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); rows = db.query(CustomDashboard).order_by(CustomDashboard.name).all()
    return [CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), created_at=row.created_at, updated_at=row.updated_at) for row in rows]


@router.post("", response_model=CustomDashboardResponse, status_code=201)
def create_dashboard(data: CustomDashboardCreate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = CustomDashboard(name=data.name.strip(), description=data.description, filters_json=_filters_json(data.filters)); db.add(row)
    try: db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, detail="A dashboard with this name already exists")
    db.refresh(row)
    return CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=data.filters, created_at=row.created_at, updated_at=row.updated_at)


@router.get("/{dashboard_id}", response_model=CustomDashboardResponse)
def get_dashboard(dashboard_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    return CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), created_at=row.created_at, updated_at=row.updated_at)


@router.get("/{dashboard_id}/preview", response_model=DashboardPreviewResponse)
def preview_saved_dashboard(dashboard_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    return _preview(db, _filters_from_json(row.filters_json))


@router.put("/{dashboard_id}", response_model=CustomDashboardResponse)
def update_dashboard(dashboard_id: int, data: CustomDashboardUpdate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    if data.name is not None: row.name = data.name.strip()
    if "description" in data.model_fields_set: row.description = data.description
    if data.filters is not None: row.filters_json = _filters_json(data.filters)
    try: db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, detail="A dashboard with this name already exists")
    db.refresh(row)
    return CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), created_at=row.created_at, updated_at=row.updated_at)


@router.delete("/{dashboard_id}", response_model=MessageResponse)
def delete_dashboard(dashboard_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    db.delete(row); db.commit(); return MessageResponse(message="Dashboard removed")

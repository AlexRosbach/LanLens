"""Saved, filter-driven device dashboards.

The filter DSL deliberately maps only known Device columns.  This keeps saved
queries portable and prevents arbitrary SQL from being persisted or executed.
"""
import json
import re
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import and_, func, not_, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import CustomDashboard, DeepScanFinding, DeepScanRun, Device, IdoitDeviceSync, SavedDeviceQuery, User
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
from ..services.software_inventory import application_catalog_rows, parse_software
from ..services.settings_helpers import is_advanced_feature_enabled

router = APIRouter(prefix="/api/dashboards", tags=["dashboards"])

_STRING_FIELDS = {
    "mac_address": Device.mac_address, "ip_address": Device.ip_address,
    "hostname": Device.hostname, "preferred_name": Device.preferred_name,
    "label": Device.label, "device_class": Device.device_class,
    "vendor": func.coalesce(func.nullif(Device.vendor_override, ""), Device.vendor), "vendor_override": Device.vendor_override,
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
_SPECIAL_FIELDS = {"idoit_sysid", "application", "application_idoit_catalog"}
_CATALOG_STATES = ("present", "missing", "ambiguous", "unknown")
_DISPLAYABLE_FIELDS = set(_STRING_FIELDS) | set(_BOOLEAN_FIELDS) | set(_NUMBER_FIELDS) | set(_DATE_FIELDS) | _SPECIAL_FIELDS
_TEXT_OPERATORS = {"is", "is_not", "contains", "not_contains", "starts_with", "ends_with", "is_empty", "is_not_empty", "in"}
_ORDERED_OPERATORS = {"is", "is_not", "gt", "gte", "lt", "lte", "is_empty", "is_not_empty"}


def _operators_for(field: str) -> set[str]:
    if field == "application_idoit_catalog":
        return {"is", "is_not", "in"}
    if field in _BOOLEAN_FIELDS:
        return {"is", "is_not"}
    if field in _NUMBER_FIELDS:
        return _ORDERED_OPERATORS | {"in"}
    if field in _DATE_FIELDS:
        return _ORDERED_OPERATORS
    if field in _STRING_FIELDS or field in _SPECIAL_FIELDS:
        return _TEXT_OPERATORS
    raise HTTPException(422, detail=f"Unsupported dashboard field: {field}")


def _list_values(value: Any) -> list[Any]:
    values = value if isinstance(value, list) else str(value).split(",") if isinstance(value, (str, int)) and not isinstance(value, bool) else []
    values = [item.strip() if isinstance(item, str) else item for item in values]
    if not values or len(values) > 100 or any(item is None or item == "" for item in values):
        raise HTTPException(422, detail="A list filter needs between 1 and 100 nonempty values")
    return values


def _validate_rule(rule: DeviceFilterRule) -> None:
    if rule.operator not in _operators_for(rule.field):
        raise HTTPException(422, detail=f"Operator {rule.operator} is not supported for {rule.field}")
    if rule.operator in {"is_empty", "is_not_empty"}:
        return
    values = _list_values(rule.value) if rule.operator == "in" else [rule.value]
    for value in values:
        parsed = _parsed_value(rule.field, value)
        if rule.operator in {"contains", "not_contains", "starts_with", "ends_with"} and not parsed:
            raise HTTPException(422, detail="Text matching needs a nonempty value")


def _validate_filters(filters: list[DeviceFilterRule]) -> None:
    if len(filters) > 30:
        raise HTTPException(422, detail="A dashboard supports at most 30 filters")
    for rule in filters:
        _validate_rule(rule)


def _validated_name(value: str) -> str:
    name = value.strip()
    if not name:
        raise HTTPException(422, detail="A name must contain non-whitespace characters")
    return name


def _enabled(db: Session) -> None:
    if not is_advanced_feature_enabled(db, "show_custom_dashboards"):
        raise HTTPException(status_code=404, detail="Custom dashboards are disabled")


def _filters_json(filters: list[DeviceFilterRule]) -> str:
    _validate_filters(filters)
    return json.dumps([item.model_dump() for item in filters], separators=(",", ":"))


def _filters_from_json(raw: str | None) -> list[DeviceFilterRule]:
    try:
        return [DeviceFilterRule.model_validate(item) for item in json.loads(raw or "[]")]
    except (TypeError, ValueError):
        return []


def _columns_from_json(raw: str | None) -> list[str]:
    try:
        values = json.loads(raw or "[]")
        return [value for value in values if isinstance(value, str) and value in _DISPLAYABLE_FIELDS][:20]
    except (TypeError, ValueError):
        return []


def _columns_json(columns: list[str]) -> str:
    if len(columns) > 20 or any(value not in _DISPLAYABLE_FIELDS for value in columns):
        raise HTTPException(422, detail="Choose at most 20 supported dashboard columns")
    safe = list(dict.fromkeys(columns))
    return json.dumps(safe, separators=(",", ":"))


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    normalised = str(value).strip().lower()
    if normalised in {"true", "1", "yes", "on"}:
        return True
    if normalised in {"false", "0", "no", "off"}:
        return False
    raise HTTPException(422, detail="Boolean filters need true or false")


def _parsed_value(field: str, value: Any) -> Any:
    if field == "application_idoit_catalog":
        if not isinstance(value, str) or value not in _CATALOG_STATES:
            raise HTTPException(422, detail="Application catalog status must be present, missing, ambiguous or unknown")
        return value
    if field in _BOOLEAN_FIELDS:
        return _as_bool(value)
    if field in _NUMBER_FIELDS:
        try:
            if isinstance(value, bool) or not re.fullmatch(r"[+-]?\d+", str(value).strip()):
                raise ValueError()
            result = int(value)
            if not -(2 ** 63) <= result < 2 ** 63:
                raise ValueError()
            return result
        except (TypeError, ValueError):
            raise HTTPException(422, detail=f"{field} needs a numeric value")
    if field in _DATE_FIELDS:
        try:
            result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return result.astimezone(timezone.utc).replace(tzinfo=None) if result.tzinfo else result
        except (TypeError, ValueError):
            raise HTTPException(422, detail=f"{field} needs an ISO date/time")
    if not isinstance(value, (str, int, float, bool)) or len(str(value)) > 2000:
        raise HTTPException(422, detail=f"{field} needs a scalar text value of at most 2000 characters")
    return str(value)


def _column_condition(field: str, column, rule: DeviceFilterRule):
    _validate_rule(rule)
    text_field = field in _STRING_FIELDS or field in _SPECIAL_FIELDS
    if rule.operator == "is_empty":
        return or_(column.is_(None), column == "") if text_field else column.is_(None)
    if rule.operator == "is_not_empty":
        return and_(column.is_not(None), column != "") if text_field else column.is_not(None)
    if rule.operator == "in":
        return column.in_([_parsed_value(field, item) for item in _list_values(rule.value)])
    value = _parsed_value(field, rule.value)
    if rule.operator == "is": return column == value
    if rule.operator == "is_not": return or_(column.is_(None), column != value)
    if rule.operator in {"contains", "not_contains", "starts_with", "ends_with"}:
        literal = value.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = ("%" if rule.operator != "starts_with" else "") + literal + ("%" if rule.operator != "ends_with" else "")
        matching = func.lower(column).like(pattern, escape="\\")
        return or_(column.is_(None), not_(matching)) if rule.operator == "not_contains" else matching
    if rule.operator == "gt": return column > value
    if rule.operator == "gte": return column >= value
    if rule.operator == "lt": return column < value
    if rule.operator == "lte": return column <= value
    raise HTTPException(422, detail="Invalid dashboard filter")


def _application_values(db: Session) -> dict[int, list[str]]:
    latest = (
        db.query(DeepScanFinding.id.label("finding_id"), func.row_number().over(
            partition_by=DeepScanFinding.device_id,
            order_by=(DeepScanFinding.observed_at.desc(), DeepScanFinding.id.desc()),
        ).label("position"))
        .join(DeepScanRun, DeepScanRun.id == DeepScanFinding.run_id)
        .filter(DeepScanRun.status == "done", DeepScanFinding.key == "installed_software")
        .subquery()
    )
    values: dict[int, list[str]] = {}
    for finding in (db.query(DeepScanFinding).join(latest, latest.c.finding_id == DeepScanFinding.id)
                    .filter(latest.c.position == 1).all()):
        values[finding.device_id] = sorted({name for name, *_ in parse_software(finding.value_json)}, key=str.casefold)
    return values


def _condition(db: Session, rule: DeviceFilterRule):
    _validate_rule(rule)
    if rule.field == "application_idoit_catalog":
        return _application_catalog_condition([rule], application_catalog_rows(db))
    if rule.field == "idoit_sysid":
        populated = db.query(IdoitDeviceSync.device_id).filter(
            IdoitDeviceSync.idoit_sysid.is_not(None), IdoitDeviceSync.idoit_sysid != ""
        )
        if rule.operator == "is_empty":
            return not_(Device.id.in_(populated))
        if rule.operator == "is_not_empty":
            return Device.id.in_(populated)
        positive = rule.model_copy(update={"operator": {"is_not": "is", "not_contains": "contains"}.get(rule.operator, rule.operator)})
        condition = _column_condition(rule.field, IdoitDeviceSync.idoit_sysid, positive)
        matched = Device.id.in_(db.query(IdoitDeviceSync.device_id).filter(condition))
        return not_(matched) if rule.operator in {"is_not", "not_contains"} else matched
    if rule.field == "application":
        applications = _application_values(db)
        if rule.operator in {"is_empty", "is_not_empty"}:
            populated = Device.id.in_([device_id for device_id, names in applications.items() if names])
            return not_(populated) if rule.operator == "is_empty" else populated
        terms = _list_values(rule.value) if rule.operator == "in" else [rule.value]
        terms = [_parsed_value(rule.field, term).casefold() for term in terms]
        def matches(name: str) -> bool:
            candidate = name.casefold()
            if rule.operator in {"is", "is_not", "in"}: return any(candidate == term for term in terms)
            if rule.operator == "starts_with": return any(candidate.startswith(term) for term in terms)
            if rule.operator == "ends_with": return any(candidate.endswith(term) for term in terms)
            return any(term in candidate for term in terms)
        matching = {device_id for device_id, names in applications.items() if any(matches(name) for name in names)}
        matched = Device.id.in_(matching)
        return not_(matched) if rule.operator in {"is_not", "not_contains"} else matched
    column = (_STRING_FIELDS | _BOOLEAN_FIELDS | _NUMBER_FIELDS | _DATE_FIELDS)[rule.field]
    return _column_condition(rule.field, column, rule)


def _application_name_matches(name: str, rule: DeviceFilterRule) -> bool:
    candidate = name.casefold()
    if rule.operator == "is_empty":
        return not candidate
    if rule.operator == "is_not_empty":
        return bool(candidate)
    terms = _list_values(rule.value) if rule.operator == "in" else [rule.value]
    terms = [_parsed_value("application", term).casefold() for term in terms]
    if rule.operator in {"is", "is_not", "in"}:
        matched = candidate in terms
    elif rule.operator == "starts_with":
        matched = any(candidate.startswith(term) for term in terms)
    elif rule.operator == "ends_with":
        matched = any(candidate.endswith(term) for term in terms)
    else:
        matched = any(term in candidate for term in terms)
    return not matched if rule.operator in {"is_not", "not_contains"} else matched


def _application_catalog_condition(filters: list[DeviceFilterRule], rows: dict[int, list[dict]]):
    """Keep a named application and its catalog state on the same observation.

    Negative catalog rules exclude devices with a matching application in the
    excluded state. Devices without software observations do not masquerade as
    applications with an unknown/missing catalog result.
    """
    names = [rule for rule in filters if rule.field == "application"]
    states = [rule for rule in filters if rule.field == "application_idoit_catalog"]
    positive = [rule for rule in states if rule.operator != "is_not"]
    excluded = {rule.value for rule in states if rule.operator == "is_not"}
    matching = []
    for device_id, applications in rows.items():
        candidates = [row for row in applications
                      if all(_application_name_matches(row["name"], rule) for rule in names)]
        if not candidates or any(row["catalog_status"] in excluded for row in candidates):
            continue
        if any(all(row["catalog_status"] in (_list_values(rule.value) if rule.operator == "in" else [rule.value])
                   for rule in positive) for row in candidates):
            matching.append(device_id)
    return Device.id.in_(matching)


def _device_column_values(db: Session, devices: list[Device], columns: list[str], catalog_rows=None) -> dict[int, dict[str, Any]]:
    device_ids = [device.id for device in devices]
    sysids = {}
    applications = {}
    if "idoit_sysid" in columns and device_ids:
        sysids = {device_id: value for device_id, value in db.query(IdoitDeviceSync.device_id, IdoitDeviceSync.idoit_sysid)
                  .filter(IdoitDeviceSync.device_id.in_(device_ids)).all()}
    if "application" in columns:
        applications = _application_values(db)
    if "application_idoit_catalog" in columns and catalog_rows is None:
        catalog_rows = application_catalog_rows(db, device_ids=device_ids) if device_ids else {}
    result: dict[int, dict[str, Any]] = {}
    for device in devices:
        values: dict[str, Any] = {}
        for column in columns:
            if column == "idoit_sysid": values[column] = sysids.get(device.id)
            elif column == "application": values[column] = ", ".join(applications.get(device.id, [])[:20]) or None
            elif column == "application_idoit_catalog":
                counts = {state: 0 for state in _CATALOG_STATES}
                identities = set()
                for row in (catalog_rows or {}).get(device.id, []):
                    identity = tuple(str(row.get(key) or "").casefold() for key in ("name", "publisher", "version", "architecture"))
                    if identity not in identities:
                        counts[row["catalog_status"]] += 1
                        identities.add(identity)
                values[column] = counts
            elif column == "vendor": values[column] = device.effective_vendor
            else: values[column] = getattr(device, column, None)
        result[device.id] = values
    return result


def _preview(db: Session, filters: list[DeviceFilterRule], columns: list[str] | None = None, limit: int = 1000) -> DashboardPreviewResponse:
    _validate_filters(filters)
    _columns_json(columns or [])
    query = db.query(Device)
    catalog_rows = None
    if any(item.field == "application_idoit_catalog" for item in filters):
        catalog_rows = application_catalog_rows(db)
        query = query.filter(_application_catalog_condition(filters, catalog_rows))
    for item in filters:
        if item.field == "application_idoit_catalog":
            continue
        query = query.filter(_condition(db, item))
    total = query.count()
    online = query.filter(Device.is_online.is_(True)).count()
    registered = query.filter(Device.is_registered.is_(True)).count()
    devices = query.order_by(Device.last_seen.desc()).limit(limit).all()
    selected_columns = [column for column in (columns or []) if column in _DISPLAYABLE_FIELDS][:20]
    column_values = _device_column_values(db, devices, selected_columns, catalog_rows)
    return DashboardPreviewResponse(
        total=total, online=online, offline=total - online, registered=registered,
        devices=[DashboardDeviceResponse(
            id=device.id, name=device_display_name(device), ip_address=device.ip_address,
            mac_address=device.mac_address, device_class=device.device_class,
            vendor=device.effective_vendor, location=device.location, responsible=device.responsible,
            segment_id=device.segment_id, is_online=device.is_online,
            is_registered=device.is_registered, is_archived=device.is_archived,
            last_seen=device.last_seen, values=column_values.get(device.id, {}),
        ) for device in devices],
        columns=selected_columns,
    )


@router.get("/fields")
def list_filter_fields(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    return {"fields": [
        {"key": key, "type": "text", "operators": sorted(_operators_for(key))} for key in _STRING_FIELDS
    ] + [{"key": key, "type": "boolean", "operators": sorted(_operators_for(key))} for key in _BOOLEAN_FIELDS] + [
        {"key": key, "type": "number", "operators": sorted(_operators_for(key))} for key in _NUMBER_FIELDS
    ] + [{"key": key, "type": "date", "operators": sorted(_operators_for(key))} for key in _DATE_FIELDS] + [
        {"key": key, "type": "enum" if key == "application_idoit_catalog" else "text",
         "operators": sorted(_operators_for(key)),
         **({"values": list(_CATALOG_STATES)} if key == "application_idoit_catalog" else {})}
        for key in sorted(_SPECIAL_FIELDS)
    ]}


@router.post("/preview", response_model=DashboardPreviewResponse)
def preview_dashboard(filters: Annotated[list[DeviceFilterRule], Body(max_length=30)], columns: str = Query(""), limit: int = Query(1000, ge=1, le=5000), db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    return _preview(db, filters, [column for column in columns.split(",") if column], limit)


@router.get("/queries", response_model=list[SavedDeviceQueryResponse])
def list_queries(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    rows = db.query(SavedDeviceQuery).order_by(SavedDeviceQuery.name).all()
    return [SavedDeviceQueryResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), created_at=row.created_at, updated_at=row.updated_at) for row in rows]


@router.post("/queries", response_model=SavedDeviceQueryResponse, status_code=201)
def create_query(data: SavedDeviceQueryCreate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db)
    row = SavedDeviceQuery(name=_validated_name(data.name), description=data.description, filters_json=_filters_json(data.filters))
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
    if data.name is not None: row.name = _validated_name(data.name)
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
    return [CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), columns=_columns_from_json(row.columns_json), created_at=row.created_at, updated_at=row.updated_at) for row in rows]


@router.post("", response_model=CustomDashboardResponse, status_code=201)
def create_dashboard(data: CustomDashboardCreate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = CustomDashboard(name=_validated_name(data.name), description=data.description, filters_json=_filters_json(data.filters), columns_json=_columns_json(data.columns)); db.add(row)
    try: db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, detail="A dashboard with this name already exists")
    db.refresh(row)
    return CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=data.filters, columns=_columns_from_json(row.columns_json), created_at=row.created_at, updated_at=row.updated_at)


@router.get("/{dashboard_id}", response_model=CustomDashboardResponse)
def get_dashboard(dashboard_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    return CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), columns=_columns_from_json(row.columns_json), created_at=row.created_at, updated_at=row.updated_at)


@router.get("/{dashboard_id}/preview", response_model=DashboardPreviewResponse)
def preview_saved_dashboard(dashboard_id: int, limit: int = Query(1000, ge=1, le=5000), db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    return _preview(db, _filters_from_json(row.filters_json), _columns_from_json(row.columns_json), limit)


@router.put("/{dashboard_id}", response_model=CustomDashboardResponse)
def update_dashboard(dashboard_id: int, data: CustomDashboardUpdate, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    if data.name is not None: row.name = _validated_name(data.name)
    if "description" in data.model_fields_set: row.description = data.description
    if data.filters is not None: row.filters_json = _filters_json(data.filters)
    if data.columns is not None: row.columns_json = _columns_json(data.columns)
    try: db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(409, detail="A dashboard with this name already exists")
    db.refresh(row)
    return CustomDashboardResponse(id=row.id, name=row.name, description=row.description, filters=_filters_from_json(row.filters_json), columns=_columns_from_json(row.columns_json), created_at=row.created_at, updated_at=row.updated_at)


@router.delete("/{dashboard_id}", response_model=MessageResponse)
def delete_dashboard(dashboard_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _enabled(db); row = db.get(CustomDashboard, dashboard_id)
    if not row: raise HTTPException(404, detail="Dashboard not found")
    db.delete(row); db.commit(); return MessageResponse(message="Dashboard removed")

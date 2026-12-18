from datetime import datetime, timezone
import json
from typing import Annotated, Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import exists, or_
from sqlalchemy.orm import Session, joinedload

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import CmdbSyncLog, Device, DeviceChangeEvent, User
from ..services.pagination import paged
from ..services.cmdb import (
    build_payload,
    device_export,
    get_config,
    import_preview,
    push_device,
    test_connection,
    update_config,
    validate_mapping,
)
from ..services.notification import validate_webhook_url
from ..services.settings_helpers import is_advanced_feature_enabled

router = APIRouter(prefix="/api/cmdb", tags=["cmdb"])

TOKEN_MASK = "••••••••"
URL_SECRET_QUERY_PARTS = ("token", "password", "secret", "api_key", "apikey", "key", "credential")


def _require_cmdb_enabled(db: Session) -> None:
    if not is_advanced_feature_enabled(db, "show_cmdb_integrations"):
        raise HTTPException(status_code=403, detail="CMDB integrations are disabled")


def _to_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _device_display_name(device: Optional[Device], fallback_id: Optional[int]) -> str:
    if device:
        return device.label or device.hostname or device.ip_address or device.mac_address or f"Device #{device.id}"
    if fallback_id:
        return f"Device #{fallback_id}"
    return "System"


class CmdbConfigPayload(BaseModel):
    cmdb_rest_enabled: Optional[bool] = None
    cmdb_rest_target_url: Optional[str] = None
    cmdb_rest_import_url: Optional[str] = None
    cmdb_rest_method: Optional[str] = None
    cmdb_rest_auth_type: Optional[str] = None
    cmdb_rest_bearer_token: Optional[str] = None
    cmdb_rest_basic_username: Optional[str] = None
    cmdb_rest_basic_password: Optional[str] = None
    cmdb_rest_header_name: Optional[str] = None
    cmdb_rest_header_value: Optional[str] = None
    cmdb_rest_timeout_seconds: Optional[int] = None
    cmdb_rest_identity_field: Optional[str] = None
    cmdb_rest_import_conflict_strategy: Optional[str] = None
    cmdb_rest_mapping_json: Optional[Any] = None


def _has_secret_query_params(url: str) -> bool:
    query_keys = [key.lower() for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    return any(any(part in key for part in URL_SECRET_QUERY_PARTS) for key in query_keys)


def _redact_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlsplit(url)
    netloc = parsed.netloc
    if parsed.username or parsed.password:
        host = parsed.hostname or ""
        try:
            port_value = parsed.port
        except ValueError:
            port_value = None
        port = f":{port_value}" if port_value else ""
        netloc = f"{TOKEN_MASK}@{host}{port}"
    query = urlencode([
        (key, TOKEN_MASK if any(part in key.lower() for part in URL_SECRET_QUERY_PARTS) else value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ])
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


def _validate_cmdb_url(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="CMDB REST URL must not contain embedded credentials")
    if _has_secret_query_params(url):
        raise HTTPException(status_code=400, detail="CMDB REST URL must not contain secret query parameters")


def _config_response(db: Session) -> dict[str, Any]:
    cfg = get_config(db)
    return {
        "cmdb_rest_enabled": cfg.enabled,
        "cmdb_rest_target_url": _redact_url(cfg.target_url),
        "cmdb_rest_target_url_configured": bool(cfg.target_url),
        "cmdb_rest_import_url": _redact_url(cfg.import_url),
        "cmdb_rest_import_url_configured": bool(cfg.import_url),
        "cmdb_rest_method": cfg.method,
        "cmdb_rest_auth_type": cfg.auth_type,
        "cmdb_rest_bearer_token_configured": bool(cfg.bearer_token),
        "cmdb_rest_basic_username": cfg.basic_username,
        "cmdb_rest_basic_password_configured": bool(cfg.basic_password),
        "cmdb_rest_header_name": cfg.header_name,
        "cmdb_rest_header_value_configured": bool(cfg.header_value),
        "cmdb_rest_timeout_seconds": cfg.timeout_seconds,
        "cmdb_rest_identity_field": cfg.identity_field,
        "cmdb_rest_import_conflict_strategy": cfg.import_conflict_strategy,
        "cmdb_rest_mapping_json": cfg.mapping_raw,
        "cmdb_rest_mapping_parsed": cfg.mapping,
        "cmdb_rest_mapping_parse_error": cfg.mapping_error,
        "mapping_errors": validate_mapping(cfg),
    }


@router.get("/config")
def read_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    return _config_response(db)


@router.put("/config")
async def save_config(payload: CmdbConfigPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    data = payload.model_dump(exclude_unset=True)
    for key in ("cmdb_rest_target_url", "cmdb_rest_import_url"):
        url = (data.get(key) or "").strip()
        if url:
            _validate_cmdb_url(url)
            valid, reason = await validate_webhook_url(url, "CMDB REST URL")
            if not valid:
                raise HTTPException(status_code=400, detail=reason)
    update_config(db, data)
    return _config_response(db)


@router.post("/test-connection")
async def test_rest_connection(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    cfg = get_config(db)
    url = cfg.target_url or cfg.import_url
    if url:
        valid, reason = await validate_webhook_url(url, "CMDB REST URL")
        if not valid:
            raise HTTPException(status_code=400, detail=reason)
    return await test_connection(cfg)


@router.post("/test-mapping")
def test_mapping(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    cfg = get_config(db)
    fields = cfg.mapping.get("fields") if isinstance(cfg.mapping, dict) else {}
    fields = fields if isinstance(fields, dict) else {}
    return {
        "ok": not validate_mapping(cfg),
        "errors": validate_mapping(cfg),
        "fieldCount": len(fields),
        "identityField": cfg.identity_field,
        "scope": "local_structure_only",
    }


@router.get("/devices")
def export_devices(
    changed_since: Optional[datetime] = None,
    segment_id: Optional[int] = None,
    online: Optional[bool] = None,
    registered: Optional[bool] = None,
    device_class: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _require_cmdb_enabled(db)
    query = db.query(Device).options(joinedload(Device.segment))
    if changed_since:
        changed_since_utc = _to_naive_utc(changed_since)
        # Incremental CMDB exports must include manual documentation,
        # maintenance, and merge changes as well as scan/refresh sightings.
        query = query.filter(or_(
            Device.last_seen >= changed_since_utc,
            exists().where(
                DeviceChangeEvent.device_id == Device.id,
                DeviceChangeEvent.created_at >= changed_since_utc,
            ),
        ))
    if segment_id is not None:
        query = query.filter(Device.segment_id == segment_id)
    if online is not None:
        query = query.filter(Device.is_online == online)
    if registered is not None:
        query = query.filter(Device.is_registered == registered)
    if device_class:
        query = query.filter(Device.device_class == device_class)
    total = query.count()
    rows = query.order_by(Device.last_seen.desc(), Device.id.asc()).offset(offset).limit(limit).all()
    return {
        "items": [device_export(device) for device in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": offset + len(rows) if offset + len(rows) < total else None,
    }


@router.post("/devices/{device_id}/dry-run")
def dry_run_device(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    device = db.query(Device).options(joinedload(Device.segment)).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    cfg = get_config(db)
    errors = validate_mapping(cfg)
    return {
        "ok": not errors,
        "errors": errors,
        "write_performed": False,
        "payload": build_payload(device, cfg),
    }


@router.post("/devices/{device_id}/push")
async def push_rest_device(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    device = db.query(Device).options(joinedload(Device.segment)).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    cfg = get_config(db)
    if cfg.target_url:
        valid, reason = await validate_webhook_url(cfg.target_url, "CMDB REST URL")
        if not valid:
            raise HTTPException(status_code=400, detail=reason)
    return await push_device(db, device, cfg)


@router.post("/import/preview")
async def preview_import(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    cfg = get_config(db)
    url = cfg.import_url or cfg.target_url
    if url:
        valid, reason = await validate_webhook_url(url, "CMDB REST import URL")
        if not valid:
            raise HTTPException(status_code=400, detail=reason)
    try:
        return await import_preview(cfg, limit=limit)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"CMDB REST import preview failed: {exc}")


@router.get("/logs")
def list_logs(limit: int = 50, offset: Annotated[int, Query(ge=0)] = 0, response: Response = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_cmdb_enabled(db)
    rows = paged(
        db.query(CmdbSyncLog, Device)
        .outerjoin(Device, CmdbSyncLog.device_id == Device.id)
        .order_by(CmdbSyncLog.created_at.desc(), CmdbSyncLog.id.desc()),
        response, offset, min(max(limit, 1), 200))
    return [
        {
            "id": row.id,
            "device_id": row.device_id,
            "device_name": _device_display_name(device, row.device_id),
            "mode": row.mode,
            "result": row.result,
            "message": row.message,
            "details": json.loads(row.details_json or "{}"),
            "created_at": row.created_at,
        }
        for row, device in rows
    ]

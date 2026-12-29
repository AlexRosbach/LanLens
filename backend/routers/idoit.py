import asyncio
import json
from uuid import uuid4
from typing import Annotated, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session, joinedload

from ..auth.dependencies import get_current_user
from ..database import get_db, SessionLocal
from ..models import Device, IdoitSyncLog, User
from ..services.pagination import paged
from ..services.idoit import (
    IdoitConfig,
    IdoitSyncCondition,
    IdoitSyncMatch,
    IdoitSyncScope,
    idoit_sync_lock,
    IdoitClient,
    IdoitConnectionError,
    build_object_url,
    dry_run,
    build_export_rows,
    device_payload,
    get_config,
    get_or_create_state,
    rows_to_export_csv,
    sync_all_registered_devices_to_idoit,
    sync_device_to_idoit,
    update_config,
    validate_mapping,
    validate_idoit_https_url,
    _normalized_default_object_type,
)
from ..services.idoit_certificate_cleanup import certificate_cleanup
from ..services.notification import validate_webhook_url
from ..services.idoit_scheduler import get_idoit_scheduler_status, update_idoit_interval
from ..services.settings_helpers import is_advanced_feature_enabled
from ..services.dns_names import device_display_name

router = APIRouter(prefix="/api/idoit", tags=["idoit"])


def _require_idoit_enabled(db: Session) -> None:
    if not is_advanced_feature_enabled(db, "show_cmdb_integrations"):
        raise HTTPException(status_code=403, detail="i-doit integrations are disabled")


def _device_display_name(device: Optional[Device], fallback_id: Optional[int]) -> str:
    if device:
        return device_display_name(device)
    if fallback_id:
        return f"Device #{fallback_id}"
    return "System"


class IdoitConfigPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idoit_enabled: Optional[bool] = None
    idoit_base_url: Optional[str] = None
    idoit_jsonrpc_path: Optional[str] = None
    idoit_portal_url: Optional[str] = None
    idoit_api_key: Optional[str] = None
    idoit_basic_username: Optional[str] = None
    idoit_basic_password: Optional[str] = None
    idoit_timeout_seconds: Optional[int] = None
    idoit_verify_tls: Optional[bool] = None
    idoit_default_object_type: Optional[str] = None
    idoit_auto_sync_enabled: Optional[bool] = None
    idoit_sync_scope: IdoitSyncScope = "all"
    idoit_sync_conditions: list[IdoitSyncCondition] = Field(default_factory=list, max_length=3)
    idoit_sync_match: IdoitSyncMatch = "all"
    idoit_create_policy: Optional[str] = None
    idoit_overwrite_existing: Optional[bool] = None
    idoit_sync_interval_minutes: Optional[int] = None
    idoit_offline_retire_days: Optional[int] = None
    idoit_sync_status_field: Optional[str] = None
    idoit_patch_logbook_enabled: Optional[bool] = None
    idoit_mapping_json: Optional[Any] = None


class IdoitExportRow(BaseModel):
    include: bool = True
    device_id: Optional[int] = None
    object_type: str = ""
    title: str = ""
    ip_address: str = ""
    mac_address: str = ""
    hostname: str = ""
    manufacturer: str = ""
    model: str = ""
    serial: str = ""
    os_info: str = ""
    inventory_no: str = ""
    cmdb_id: str = ""
    location: str = ""
    responsible: str = ""
    notes: str = ""
    snmp_switch: str = ""
    snmp_port: str = ""
    tls_certificates: str = ""
    identity_confidence: str = ""
    lanlens_id: str = ""


class IdoitExportPayload(BaseModel):
    rows: list[IdoitExportRow]


class IdoitSysidLookupPayload(BaseModel):
    sysid: Optional[str] = None


def _config_response(db: Session) -> dict[str, Any]:
    cfg = get_config(db)
    return {
        "idoit_enabled": cfg.enabled,
        "idoit_base_url": cfg.base_url,
        "idoit_jsonrpc_path": cfg.jsonrpc_path,
        "idoit_portal_url": cfg.portal_url,
        "idoit_api_key_configured": bool(cfg.api_key),
        "idoit_basic_username": cfg.basic_username,
        "idoit_basic_password_configured": bool(cfg.basic_password),
        "idoit_timeout_seconds": cfg.timeout_seconds,
        "idoit_verify_tls": cfg.verify_tls,
        "idoit_default_object_type": cfg.default_object_type,
        "idoit_auto_sync_enabled": cfg.auto_sync_enabled,
        "idoit_sync_scope": cfg.sync_scope,
        "idoit_sync_conditions": cfg.sync_conditions,
        "idoit_sync_match": cfg.sync_match,
        "idoit_create_policy": cfg.create_policy,
        "idoit_overwrite_existing": cfg.overwrite_existing,
        "idoit_sync_interval_minutes": cfg.sync_interval_minutes,
        "idoit_offline_retire_days": cfg.offline_retire_days,
        "idoit_sync_status_field": cfg.sync_status_field,
        "idoit_patch_logbook_enabled": cfg.patch_logbook_enabled,
        # Keep the editable setting as a string and expose the parsed object
        # separately. That avoids clients guessing whether idoit_mapping_json is
        # raw JSON text or already-decoded data.
        "idoit_mapping_json": cfg.mapping_raw,
        "idoit_mapping_raw": cfg.mapping_raw,
        "idoit_mapping_parsed": cfg.mapping,
        "idoit_mapping_parse_error": cfg.mapping_error,
        "mapping_errors": validate_mapping(cfg.mapping, cfg.sync_status_field, cfg.default_object_type, cfg.mapping_error),
        "scheduler": get_idoit_scheduler_status(),
    }


def _validate_sync_selection(cfg: IdoitConfig, data: dict[str, Any]) -> None:
    # Config updates may be partial, so check the resulting selection.
    conditions = data.get("idoit_sync_conditions", cfg.sync_conditions)
    if data.get("idoit_sync_scope", cfg.sync_scope) == "custom" and not conditions:
        raise HTTPException(status_code=422, detail="Choose at least one i-doit sync condition")
    if len(set(conditions)) != len(conditions):
        raise HTTPException(status_code=422, detail="Duplicate i-doit sync conditions")


def _config_with_overrides(cfg: IdoitConfig, data: dict[str, Any]) -> IdoitConfig:
    _validate_sync_selection(cfg, data)
    api_key = data.get("idoit_api_key", cfg.api_key)
    if api_key == "••••••••":
        api_key = cfg.api_key
    basic_password = data.get("idoit_basic_password", cfg.basic_password)
    if basic_password == "••••••••":
        basic_password = cfg.basic_password
    try:
        timeout = max(3, min(120, int(data.get("idoit_timeout_seconds", cfg.timeout_seconds) or 15)))
    except ValueError:
        timeout = cfg.timeout_seconds
    try:
        sync_interval = max(5, min(1440, int(data.get("idoit_sync_interval_minutes", cfg.sync_interval_minutes) or 60)))
    except ValueError:
        sync_interval = cfg.sync_interval_minutes
    try:
        offline_retire_days = max(1, min(3650, int(data.get("idoit_offline_retire_days", cfg.offline_retire_days) or 7)))
    except ValueError:
        offline_retire_days = cfg.offline_retire_days
    return IdoitConfig(
        enabled=bool(data.get("idoit_enabled", cfg.enabled)),
        base_url=(data.get("idoit_base_url", cfg.base_url) or "").strip().rstrip("/"),
        jsonrpc_path=(data.get("idoit_jsonrpc_path", cfg.jsonrpc_path) or "/src/jsonrpc.php").strip() or "/src/jsonrpc.php",
        portal_url=(data.get("idoit_portal_url", cfg.portal_url) or "").strip().rstrip("/"),
        api_key=api_key or "",
        basic_username=(data.get("idoit_basic_username", cfg.basic_username) or "").strip(),
        basic_password=basic_password or "",
        timeout_seconds=timeout,
        verify_tls=bool(data.get("idoit_verify_tls", cfg.verify_tls)),
        default_object_type=_normalized_default_object_type(data.get("idoit_default_object_type", cfg.default_object_type)),
        auto_sync_enabled=bool(data.get("idoit_auto_sync_enabled", cfg.auto_sync_enabled)),
        sync_scope=data.get("idoit_sync_scope", cfg.sync_scope),
        sync_conditions=data.get("idoit_sync_conditions", cfg.sync_conditions),
        sync_match=data.get("idoit_sync_match", cfg.sync_match),
        create_policy="create_missing" if data.get("idoit_create_policy", cfg.create_policy) == "create_missing" else "match_only",
        overwrite_existing=bool(data.get("idoit_overwrite_existing", cfg.overwrite_existing)),
        sync_interval_minutes=sync_interval,
        offline_retire_days=offline_retire_days,
        sync_status_field=data.get("idoit_sync_status_field", cfg.sync_status_field) or "",
        mapping=cfg.mapping,
        mapping_error=cfg.mapping_error,
        mapping_raw=cfg.mapping_raw,
        patch_logbook_enabled=bool(data.get("idoit_patch_logbook_enabled", cfg.patch_logbook_enabled)),
    )


@router.get("/config")
def read_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    return _config_response(db)


@router.put("/config")
async def save_config(payload: IdoitConfigPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    data = payload.model_dump(exclude_unset=True)
    if "idoit_api_key" in data and data["idoit_api_key"] == "••••••••":
        data.pop("idoit_api_key")
    if "idoit_basic_password" in data and data["idoit_basic_password"] == "••••••••":
        data.pop("idoit_basic_password")
    if "idoit_basic_username" in data:
        data["idoit_basic_username"] = (data.get("idoit_basic_username") or "").strip()
    if "idoit_base_url" in data:
        data["idoit_base_url"] = (data.get("idoit_base_url") or "").strip()
    if "idoit_portal_url" in data:
        data["idoit_portal_url"] = (data.get("idoit_portal_url") or "").strip()
    if "idoit_jsonrpc_path" in data:
        data["idoit_jsonrpc_path"] = (data.get("idoit_jsonrpc_path") or "").strip() or "/src/jsonrpc.php"
    if "idoit_create_policy" in data:
        data["idoit_create_policy"] = "create_missing" if data.get("idoit_create_policy") == "create_missing" else "match_only"
    current = get_config(db)
    _validate_sync_selection(current, data)
    if base_url := data.get("idoit_base_url", current.base_url):
        try:
            validate_idoit_https_url(base_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        valid, reason = await validate_webhook_url(base_url, "i-doit base URL")
        if not valid:
            raise HTTPException(status_code=400, detail=reason)
    if portal_url := data.get("idoit_portal_url"):
        valid, reason = await validate_webhook_url(portal_url, "i-doit portal URL")
        if not valid:
            raise HTTPException(status_code=400, detail=reason)
    update_config(db, data)
    if "idoit_sync_interval_minutes" in data:
        update_idoit_interval(get_config(db).sync_interval_minutes)
    return _config_response(db)


@router.post("/test-connection")
async def test_connection(payload: Optional[IdoitConfigPayload] = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    cfg = get_config(db)
    if payload:
        data = payload.model_dump(exclude_unset=True)
        cfg = _config_with_overrides(cfg, data)
    if not cfg.base_url or not cfg.api_key:
        missing = []
        if not cfg.base_url:
            missing.append("Base URL")
        if not cfg.api_key:
            missing.append("API key")
        raise HTTPException(status_code=400, detail={"message": f"Missing required i-doit setting(s): {', '.join(missing)}", "stage": "configuration", "endpoint": ""})
    try:
        validate_idoit_https_url(cfg.base_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    valid, reason = await validate_webhook_url(cfg.base_url, "i-doit base URL")
    if not valid:
        raise HTTPException(status_code=400, detail=reason)
    try:
        return await IdoitClient(cfg).test_connection()
    except IdoitConnectionError as exc:
        raise HTTPException(status_code=502, detail=exc.to_detail())
    except Exception as exc:
        raise HTTPException(status_code=502, detail={"message": str(exc), "stage": "unexpected", "endpoint": ""})


@router.get("/test-application")
async def test_application(
    title: str = Query(..., min_length=1, max_length=255),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _require_idoit_enabled(db)
    cfg = get_config(db)
    if not cfg.base_url or not cfg.api_key:
        raise HTTPException(status_code=400, detail="Configure and save i-doit URL and API key first")
    client = IdoitClient(cfg)
    try:
        await client.login()
        return await client.diagnose_application(title)
    except IdoitConnectionError as exc:
        raise HTTPException(status_code=502, detail=exc.to_detail())
    finally:
        await client.logout_best_effort()


@router.post("/test-mapping")
def test_mapping(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    cfg = get_config(db)
    errors = validate_mapping(cfg.mapping, cfg.sync_status_field, cfg.default_object_type, cfg.mapping_error)
    mapping = cfg.mapping if isinstance(cfg.mapping, dict) else {}
    fields = mapping.get("fields") if isinstance(mapping.get("fields"), dict) else {}
    return {
        "ok": not errors,
        "errors": errors,
        "objectType": mapping.get("objectType") or cfg.default_object_type,
        "syncStatusField": cfg.sync_status_field,
        "fieldCount": len(fields),
        "scope": "local_structure_only",
        "remoteValidation": "not_performed",
    }


@router.get("/export/preview")
def preview_export(
    registered_only: bool = Query(True),
    include_offline: bool = Query(True),
    limit: Annotated[int, Query(ge=1, le=1000)] = 250,
    offset: Annotated[int, Query(ge=0)] = 0,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _require_idoit_enabled(db)
    query = db.query(Device).options(
        joinedload(Device.segment),
        joinedload(Device.idoit_sync),
    )
    if registered_only:
        query = query.filter(Device.is_registered == True)  # noqa: E712
    if not include_offline:
        query = query.filter(Device.is_online == True)  # noqa: E712
    devices = query.order_by(Device.label.asc(), Device.hostname.asc(), Device.id.asc()).offset(offset).limit(limit).all()
    rows = build_export_rows(db, devices, get_config(db))
    return {
        "rows": rows,
        "total": len(rows),
        "registered_only": registered_only,
        "include_offline": include_offline,
    }


@router.post("/export/csv")
def export_csv(payload: IdoitExportPayload, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    csv_body = rows_to_export_csv([row.model_dump() for row in payload.rows])
    return Response(
        csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=lanlens-idoit-export.csv"},
    )


@router.post("/devices/{device_id}/dry-run")
def dry_run_device(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return dry_run(db, device)


@router.post("/devices/{device_id}/test-sysid")
async def test_device_sysid_lookup(
    device_id: int,
    payload: Optional[IdoitSysidLookupPayload] = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _require_idoit_enabled(db)
    cfg = get_config(db)
    if not cfg.enabled:
        raise HTTPException(status_code=400, detail={"message": "i-doit integration is disabled", "stage": "configuration", "endpoint": ""})
    if not cfg.base_url or not cfg.api_key:
        missing = []
        if not cfg.base_url:
            missing.append("Base URL")
        if not cfg.api_key:
            missing.append("API key")
        raise HTTPException(status_code=400, detail={"message": f"Missing required i-doit setting(s): {', '.join(missing)}", "stage": "configuration", "endpoint": ""})
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    state = get_or_create_state(db, device)
    requested_sysid = (payload.sysid if payload else None) or state.idoit_sysid or ""
    requested_sysid = requested_sysid.strip()
    if not requested_sysid:
        raise HTTPException(status_code=400, detail={"message": "No i-doit SYSID is stored for this device", "stage": "configuration", "endpoint": ""})
    try:
        validate_idoit_https_url(cfg.base_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    valid, reason = await validate_webhook_url(cfg.base_url, "i-doit base URL")
    if not valid:
        raise HTTPException(status_code=400, detail=reason)
    try:
        client = IdoitClient(cfg)
        await client.login()
        payload_data = device_payload(device, cfg, db)
        object_id = await client.find_object_by_sysid(
            requested_sysid,
            payload_data.get("objectType") if isinstance(payload_data.get("objectType"), str) else None,
        )
        debug = getattr(client, "last_identity_match_debug", {})
        result = {
            "ok": bool(object_id),
            "sysid": requested_sysid,
            "object_id": object_id,
            "object_url": build_object_url(cfg.portal_url, object_id),
            "message": "i-doit SYSID lookup found an existing object" if object_id else "i-doit SYSID lookup did not find a visible object",
            "debug": debug.get("sysid_lookup", debug),
        }
        if object_id:
            try:
                result["object"] = await client.read_object(object_id)
            except IdoitConnectionError as exc:
                result["object_read_error"] = exc.to_detail()
        return result
    except IdoitConnectionError as exc:
        raise HTTPException(status_code=502, detail=exc.to_detail())
    except Exception as exc:
        raise HTTPException(status_code=502, detail={"message": str(exc), "stage": "sysid_lookup", "endpoint": ""})
    finally:
        if "client" in locals():
            await client.logout_best_effort()


# Manual jobs are process-local and use their own DB session. The global lock
# serializes manual and scheduled writers so snapshots cannot race each other.
_sync_jobs: dict[str, dict[str, Any]] = {}
_sync_tasks: set = set()


def _job_progress(job, summary):
    job["progress"] = {key: summary[key] for key in ("total", "success", "failure", "skipped")}
    job["progress"]["warnings"] = summary.get("warnings", 0)
    job["progress"]["current"] = summary.get("current", len(summary["results"]))


def _sync_job_outcome(result: dict[str, Any], bulk: bool) -> tuple[str, Optional[dict[str, Any]]]:
    """A finished task is not necessarily a successful synchronization."""
    if bulk:
        failed = result.get("failure", 0)
        succeeded = result.get("success", 0)
        if failed and not succeeded:
            error = next((entry.get("error") for entry in result.get("results", [])
                          if isinstance(entry, dict) and isinstance(entry.get("error"), dict)), {})
            return "failed", {**error, "stage": error.get("stage", "sync"),
                              "message": f"i-doit sync failed: {failed} failed, {result.get('skipped', 0)} skipped. "
                                         + (str(error["message"]) if error.get("message") else "See sync logs for details."),
                              "summary": result}
        has_warnings = result.get("warnings", 0) or any(
            entry.get("status") == "synced_with_warnings" or entry.get("warnings")
            for entry in result.get("results", []) if isinstance(entry, dict)
        )
        return ("partial" if failed or has_warnings or result.get("skipped") else "completed"), None
    if result.get("status") in {"error", "mapping_error"} or result.get("errors"):
        error = result.get("error") if isinstance(result.get("error"), dict) else {}
        return "failed", {**error, "stage": error.get("stage", "sync"),
                          "message": error.get("message") or "; ".join(str(value) for value in result.get("errors", [])) or "i-doit sync failed; see sync logs"}
    if result.get("skipped") or result.get("status") in {"match_required", "skipped"}:
        return "partial", None
    if result.get("status") == "synced_with_warnings" or result.get("warnings"):
        return "partial", None
    if result.get("status") == "synced" and (
        result.get("upstream_write_performed") or result.get("action") in {"unchanged", "link_existing"}
    ):
        return "completed", None
    return "failed", {"message": "i-doit sync did not complete successfully; see sync logs", "stage": "sync"}


async def _run_sync_job(job_id, device_id, work=None):
    job = _sync_jobs[job_id]
    try:
        async with idoit_sync_lock:
            job["status"] = "running"
            with SessionLocal() as db:
                _require_idoit_enabled(db)
                if work is not None:
                    result = await work(db, lambda summary: _job_progress(job, summary))
                    partial = result["failure"] or result["skipped"]
                    job.update(status="partial" if partial else "completed", result=result)
                    return
                if device_id is None:
                    result = await sync_all_registered_devices_to_idoit(
                        db, mode="manual", skip_unchanged=False,
                        on_progress=lambda summary: _job_progress(job, summary),
                    )
                else:
                    device = db.get(Device, device_id)
                    if not device:
                        raise HTTPException(404, "Device not found")
                    result = await sync_device_to_idoit(db, device, mode="manual")
                status, error = _sync_job_outcome(result, bulk=device_id is None)
                job.update(status=status, result=result, error=error)
    except IdoitConnectionError as exc:
        job.update(status="failed", error=exc.to_detail())
    except HTTPException as exc:
        job.update(status="failed", error={"message": str(exc.detail), "stage": "sync"})
    except Exception:
        job.update(status="failed", error={"message": "i-doit sync failed; see sync logs", "stage": "sync"})


_ACTIVE_SYNC_JOB_STATES = ("queued", "running")
# Upper bound for waiting + running manual jobs; finished jobs beyond the
# history limit are dropped oldest first, active jobs never are.
_MAX_ACTIVE_SYNC_JOBS = 32
_SYNC_JOB_HISTORY_LIMIT = 32


def _start_sync_job(device_id, work=None):
    """Queue a manual sync; jobs run one after another behind idoit_sync_lock.

    asyncio.Lock wakes waiters in FIFO order, so several manual requests for
    different devices (or a bulk sync) simply wait for their turn instead of
    being rejected. A second request for a target that is already queued or
    running reuses that job rather than syncing the same device twice.

    ``work`` is another i-doit task that must not overlap with a sync. Such a
    job is always queued as requested.
    """
    active = [job for job in _sync_jobs.values() if job["status"] in _ACTIVE_SYNC_JOB_STATES]
    for job in active:
        if work is None and job["device_id"] == device_id and not job.get("task"):
            return {"job_id": job["job_id"], "status": job["status"]}
    if len(active) >= _MAX_ACTIVE_SYNC_JOBS:
        raise HTTPException(429, "Too many manual i-doit syncs are waiting; please try again shortly")
    finished = [job_id for job_id, job in _sync_jobs.items() if job["status"] not in _ACTIVE_SYNC_JOB_STATES]
    while len(_sync_jobs) >= _SYNC_JOB_HISTORY_LIMIT and finished:
        _sync_jobs.pop(finished.pop(0))
    job_id = uuid4().hex
    _sync_jobs[job_id] = {"job_id": job_id, "device_id": device_id, "status": "queued",
                          "progress": None, "result": None, "error": None}
    if work is not None:
        _sync_jobs[job_id]["task"] = "certificate_cleanup"
    task = asyncio.create_task(_run_sync_job(job_id, device_id, work))
    _sync_tasks.add(task)
    task.add_done_callback(_sync_tasks.discard)
    return {"job_id": job_id, "status": "queued"}


@router.post("/devices/{device_id}/sync", status_code=202)
async def sync_device(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    if not db.get(Device, device_id):
        raise HTTPException(404, "Device not found")
    return _start_sync_job(device_id)


@router.post("/sync-all", status_code=202)
async def sync_all_devices(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    return _start_sync_job(None)


class CertificateCopies(BaseModel):
    model_config = ConfigDict(extra="forbid")

    object_id: int = Field(ge=1)
    entry_ids: list[Annotated[int, Field(ge=1)]] = Field(min_length=1, max_length=5000)


class CertificateCleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objects: list[CertificateCopies] = Field(min_length=1, max_length=20000)


@router.post("/certificate-copies/search", status_code=202)
async def search_certificate_copies(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    """Find superfluous copies of certificates LanLens wrote. Reads only."""
    _require_idoit_enabled(db)
    return _start_sync_job(None, lambda session, progress: certificate_cleanup(session, None, progress))


@router.post("/certificate-copies/archive", status_code=202)
async def archive_certificate_copies(payload: CertificateCleanupRequest, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    """Archive selected copies after checking each object again."""
    _require_idoit_enabled(db)
    selected: dict[int, set[int]] = {}
    for item in payload.objects:
        selected.setdefault(item.object_id, set()).update(item.entry_ids)
    return _start_sync_job(None, lambda session, progress: certificate_cleanup(session, selected, progress))


@router.get("/sync-jobs/{job_id}")
def sync_job_status(job_id: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    job = _sync_jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Sync job not found or backend restarted")
    response = dict(job)
    if job["status"] == "queued":
        # Manual jobs (queued or running) that were requested before this one.
        waiting = [entry for entry in _sync_jobs.values() if entry["status"] in _ACTIVE_SYNC_JOB_STATES]
        response["jobs_ahead"] = next(
            (index for index, entry in enumerate(waiting) if entry["job_id"] == job_id), 0
        )
    return response


@router.post("/devices/enable-sync-all")
def enable_sync_for_all_registered_devices(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    query = db.query(Device).filter(Device.is_registered == True)  # noqa: E712
    total = query.count()
    updated = query.filter(Device.idoit_sync_enabled == False).update(  # noqa: E712
        {Device.idoit_sync_enabled: True},
        synchronize_session=False,
    )
    db.commit()
    return {"total": total, "updated": updated}


def _read_log_details(raw: Optional[str]) -> dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
        if isinstance(value, dict):
            return value
    except (ValueError, TypeError, RecursionError):
        pass
    return {"truncated": True, "invalid_legacy_details": True,
            "message": "Stored log details are invalid or truncated; run a new sync for current diagnostics."}


@router.get("/logs")
def list_logs(limit: int = 50, offset: Annotated[int, Query(ge=0)] = 0, response: Response = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _require_idoit_enabled(db)
    rows = paged(
        db.query(IdoitSyncLog, Device)
        .outerjoin(Device, IdoitSyncLog.device_id == Device.id)
        .order_by(IdoitSyncLog.created_at.desc(), IdoitSyncLog.id.desc()),
        response, offset, min(max(limit, 1), 200))
    return [
        {
            "id": row.id,
            "device_id": row.device_id,
            "device_name": _device_display_name(device, row.device_id),
            "mode": row.mode,
            "result": row.result,
            "idoit_object_id": row.idoit_object_id,
            "message": row.message,
            "details": _read_log_details(row.details_json),
            "created_at": row.created_at,
        }
        for row, device in rows
    ]

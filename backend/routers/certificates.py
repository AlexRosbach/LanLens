"""Certificates of all devices and the cryptographic inventory (#191, #192, #195)."""
import asyncio
import logging
from datetime import datetime
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import SessionLocal, get_db
from ..models import Device, TlsEndpoint, User
from ..services import certificate_inventory
from ..services.cbom import build_inventory, cyclonedx
from ..services.certificate_inventory import (
    COLUMNS, CONFIG_KEYS, FEATURE, collect_certificates, endpoint_observations, get_config, latest_findings, list_certificates,
)
from ..services.certificates import STATUSES
from ..services.settings_helpers import is_advanced_feature_enabled
from ..services.software_inventory import current_software_rows, parse_software
from ..services.sorting import DIRECTION_PATTERN, sort_pattern, sort_rows
from ..version import APP_VERSION

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/certificates", tags=["certificates"])
_job: dict[str, Any] = {"status": "idle", "result": None, "error": None, "finished_at": None}
_tasks: set = set()


def _require(db: Session) -> None:
    if not is_advanced_feature_enabled(db, FEATURE):
        raise HTTPException(status_code=403, detail="Certificates are disabled")


@router.get("")
def get_certificates(
    search: str = Query("", max_length=200),
    status: str = Query("", pattern=f"^(|attention|{'|'.join(STATUSES)})$"),
    source: str = Query("", pattern="^(|device|endpoint)$"),
    device_id: Optional[int] = Query(None, ge=1),
    include_ca: bool = True,
    sort: str = Query("", pattern=sort_pattern(*COLUMNS)),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Certificates from device stores, files and TLS ports, by default the next to expire first."""
    _require(db)
    return list_certificates(db, search=search, status=status, source=source, device_id=device_id, include_ca=include_ca,
                             sort=sort, direction=direction, offset=offset, limit=limit)


# ── Cryptographic inventory ──────────────────────────────────────────────────

def _crypto(db: Session) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    certificates = collect_certificates(db)
    endpoints = [{"device_id": item["device"].id, "location": item["location"], "protocol": item["protocol"], "cipher": item["cipher"]}
                 for item in endpoint_observations(db)]
    software, with_software = [], set()
    for finding, device_id, *_names in current_software_rows(db):
        with_software.add(device_id)
        software.extend((device_id, name, publisher, version) for name, publisher, version, _arch in parse_software(finding.value_json))
    devices = [{"id": device.id, "name": device.label or device.hostname or device.ip_address or f"Device #{device.id}",
                "ip_address": device.ip_address, "device_class": device.device_class}
               for device in db.query(Device).filter(Device.is_archived.is_(False), Device.ignored.is_(False))]
    evidence = {
        "certificates": {device.id for _, device in latest_findings(db)},
        "endpoints": {row[0] for row in db.query(TlsEndpoint.device_id).distinct()},
        "software": with_software,
    }
    return build_inventory(certificates, endpoints, software, devices, evidence), certificates, endpoints


ASSET_COLUMNS = {
    "name": lambda row: row["name"], "kind": lambda row: row["kind"], "device_count": lambda row: row["device_count"],
    "issues": lambda row: len(row["issues"]),
}


@router.get("/cbom")
def get_crypto_inventory(
    search: str = Query("", max_length=200),
    kind: str = Query("", pattern="^(|key|signature|protocol|cipher|library)$"),
    only_issues: bool = False,
    sort: str = Query("", pattern=sort_pattern(*ASSET_COLUMNS)),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Algorithms, protocols and crypto libraries in use, and the devices using them."""
    _require(db)
    inventory, _certificates, _endpoints = _crypto(db)
    names = {item["id"]: item["name"] for item in inventory["coverage"]}
    term = search.strip().casefold()
    rows = [row for row in inventory["assets"] if (not kind or row["kind"] == kind) and (not only_issues or row["issues"])
            and (not term or term in row["name"].casefold() or any(term in names.get(device, "").casefold() for device in row["devices"]))]
    rows = sort_rows(rows, sort, direction, ASSET_COLUMNS)
    return {"summary": inventory["summary"], "total": len(rows), "items": [
        {**{key: row[key] for key in ("kind", "name", "issues", "quantum_safe", "device_count", "occurrences", "details")},
         "devices": [{"id": device, "name": names.get(device, str(device))} for device in row["devices"][:50]]}
        for row in rows[offset:offset + limit]]}


@router.get("/cbom/coverage")
def get_crypto_coverage(
    missing: bool = True,
    search: str = Query("", max_length=200),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Which devices still lack certificate, TLS or software data."""
    _require(db)
    term = search.strip().casefold()
    rows = [row for row in _crypto(db)[0]["coverage"] if (not missing or not row["complete"])
            and (not term or any(term in str(row[key] or "").casefold() for key in ("name", "ip_address", "device_class")))]
    return {"items": rows[offset:offset + limit], "total": len(rows)}


@router.get("/cbom/export")
def export_cbom(response: Response, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """The inventory as CycloneDX 1.6 JSON."""
    _require(db)
    inventory, certificates, endpoints = _crypto(db)
    names = {item["id"]: item["name"] for item in inventory["coverage"]}
    response.headers["Content-Disposition"] = f"attachment; filename=lanlens-cbom-{datetime.utcnow():%Y%m%d}.cdx.json"
    return cyclonedx(inventory, certificates, endpoints, APP_VERSION, device_name=lambda key: names.get(key, str(key)))


# ── Settings and endpoint check ──────────────────────────────────────────────

class CertificateConfig(BaseModel):
    endpoint_scan_enabled: Optional[bool] = None
    expiry_notifications_enabled: Optional[bool] = None
    idoit_sync_enabled: Optional[bool] = None


@router.get("/config")
def read_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    return get_config(db)


@router.put("/config")
def write_config(payload: CertificateConfig, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    for name, value in payload.model_dump(exclude_none=True).items():
        certificate_inventory.set_value(db, CONFIG_KEYS[name], "true" if value else "false")
    db.commit()
    return get_config(db)


def _run_scan(device_id: Optional[int]) -> dict[str, int]:
    with SessionLocal() as db:
        return certificate_inventory.run_endpoint_scan(db, device_id)


async def _scan_job(device_id: Optional[int]) -> None:
    try:
        result = await asyncio.to_thread(_run_scan, device_id)
        _job.update(status="completed", result=result, error=None)
    except Exception:
        logger.exception("TLS endpoint check failed")
        _job.update(status="failed", result=None, error="The check failed; see the server log")
    finally:
        _job["finished_at"] = datetime.utcnow().isoformat() + "Z"


@router.post("/scan-endpoints", status_code=202)
async def scan_endpoints(device_id: Optional[int] = Query(None, ge=1), db: Session = Depends(get_db),
                         _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Read the certificate of every open TLS port found by the last port scans."""
    _require(db)
    if _job["status"] != "running":
        _job.update(status="running", result=None, error=None)
        task = asyncio.create_task(_scan_job(device_id))
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
    return dict(_job)


@router.get("/scan-endpoints/status")
def scan_status(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    return dict(_job)

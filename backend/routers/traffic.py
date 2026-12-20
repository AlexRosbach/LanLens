"""Communication between devices from NetFlow, IPFIX and sFlow (#85)."""
import asyncio
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import FlowExporter, User
from ..services import traffic
from ..services.flow_collector import FEATURE, LIMITS, get_config, normalized, save_config, service
from ..services.settings_helpers import is_advanced_feature_enabled
from ..services.sorting import DIRECTION_PATTERN, sort_pattern

router = APIRouter(prefix="/api/traffic", tags=["traffic"])


def _require(db: Session) -> None:
    if not is_advanced_feature_enabled(db, FEATURE):
        raise HTTPException(status_code=403, detail="Traffic analysis is disabled")


class Filters:
    """The same filters for the list, the map and the course over time."""

    def __init__(
        self,
        hours: int = Query(24, ge=1, le=8760),
        search: str = Query("", max_length=200),
        device_id: Optional[int] = Query(None, ge=1),
        segment_id: Optional[int] = Query(None, ge=1),
        protocol: Optional[int] = Query(None, ge=0, le=255),
        port: Optional[int] = Query(None, ge=0, le=65535),
        scope: str = Query("", pattern="^(|internal|internet)$"),
        only_new: bool = False,
    ) -> None:
        self.hours = hours
        self.values = {"search": search, "device_id": device_id, "segment_id": segment_id, "protocol": protocol, "port": port,
                       "scope": scope, "only_new": only_new}


@router.get("/relations")
def list_relations(
    filters: Filters = Depends(),
    sort: str = Query("", pattern=sort_pattern(*traffic.COLUMNS)),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Client, server and service with their traffic, the largest first."""
    _require(db)
    return traffic.list_relations(db, filters.hours, sort, direction, offset, limit, **filters.values)


@router.get("/map")
def dependency_map(filters: Filters = Depends(), limit: int = Query(60, ge=1, le=300), db: Session = Depends(get_db),
                   _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Dependencies between systems as nodes and edges."""
    _require(db)
    return traffic.dependency_map(db, filters.hours, limit, **filters.values)


@router.get("/timeline")
def timeline(filters: Filters = Depends(), db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Traffic per hour, or per day for more than three days."""
    _require(db)
    selected = None
    if any(filters.values.values()):
        selected = [row["id"] for row in traffic.collect(db, filters.hours, **filters.values)][:20_000]
    return {"points": traffic.timeline(db, filters.hours, selected)}


def _exporter(row: FlowExporter) -> dict[str, Any]:
    return {column.name: getattr(row, column.name) for column in FlowExporter.__table__.columns}


@router.get("/status")
def status(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """Collector state and the exporters with their counters."""
    _require(db)
    return {**service.status(), "enabled": get_config(db)["enabled"],
            "exporters": [_exporter(row) for row in db.query(FlowExporter).order_by(FlowExporter.name, FlowExporter.address)]}


class TrafficConfig(BaseModel):
    enabled: bool
    netflow_port: int = Field(ge=LIMITS["netflow_port"][0], le=LIMITS["netflow_port"][1])
    sflow_port: int = Field(ge=LIMITS["sflow_port"][0], le=LIMITS["sflow_port"][1])
    retention_days: int = Field(ge=LIMITS["retention_days"][0], le=LIMITS["retention_days"][1])
    keep_external: bool = False
    notify_new_relations: bool = False


@router.get("/config")
def read_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    return get_config(db)


@router.put("/config")
async def write_config(payload: TrafficConfig, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    save_config(db, payload.model_dump())
    db.commit()
    await asyncio.to_thread(service.restart)
    return {**get_config(db), "error": service.error}


class ExporterInput(BaseModel):
    address: str = Field(max_length=45)
    name: Optional[str] = Field(default=None, max_length=128)
    enabled: bool = True
    sampling_rate: Optional[int] = Field(default=None, ge=1, le=1_000_000)

    @field_validator("address")
    @classmethod
    def one_address(cls, value: str) -> str:
        return normalized(value.strip())


async def _save(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="This exporter already exists") from None
    await asyncio.to_thread(service.restart)


@router.post("/exporters", status_code=201)
async def create_exporter(payload: ExporterInput, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    row = FlowExporter(**payload.model_dump())
    db.add(row)
    await _save(db)
    return _exporter(row)


@router.put("/exporters/{exporter_id}")
async def update_exporter(exporter_id: int, payload: ExporterInput, db: Session = Depends(get_db),
                          _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    row = db.get(FlowExporter, exporter_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Exporter not found")
    for name, value in payload.model_dump().items():
        setattr(row, name, value)
    await _save(db)
    return _exporter(row)


@router.delete("/exporters/{exporter_id}")
async def delete_exporter(exporter_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, str]:
    """Remove an exporter together with the traffic only it reported."""
    _require(db)
    row = db.get(FlowExporter, exporter_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Exporter not found")
    from ..models import FlowBucket
    db.query(FlowBucket).filter(FlowBucket.exporter_id == exporter_id).delete(synchronize_session=False)
    db.delete(row)
    await _save(db)
    return {"message": "Exporter removed"}

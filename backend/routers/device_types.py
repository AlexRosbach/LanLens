"""Review device type estimates (#131)."""
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func, literal, or_
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import Device, DeviceTypeInference, DeviceTypeReview, User
from ..services import device_type_inference as service
from ..services.certificate_inventory import set_value
from ..services.dns_names import device_display_name
from ..services.sorting import DIRECTION_PATTERN, sort_pattern

router = APIRouter(prefix="/api/device-types", tags=["device-types"])


def _require(db: Session) -> None:
    if not service.is_enabled(db):
        raise HTTPException(status_code=403, detail="Device type estimates are disabled")


SORT = {"name": func.coalesce(Device.label, Device.hostname, Device.ip_address), "predicted_class": DeviceTypeInference.predicted_class,
        "confidence": DeviceTypeInference.confidence, "device_class": Device.device_class}


@router.get("")
def list_estimates(
    status: str = Query("pending", pattern=f"^(|{'|'.join(service.REVIEW_STATES)}|differs)$"),
    search: str = Query("", max_length=200),
    sort: str = Query("", pattern=sort_pattern(*SORT)),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Estimates next to the documented class, by default those waiting for a decision."""
    _require(db)
    rows = db.query(DeviceTypeInference, Device).join(Device, Device.id == DeviceTypeInference.device_id).filter(Device.is_archived.is_(False))
    counts = dict(rows.with_entities(DeviceTypeInference.review_status, func.count()).group_by(DeviceTypeInference.review_status).all())
    # "Linux Server" agrees with "Server"; everything else is worth a look.
    differs = (DeviceTypeInference.review_status == "documented", DeviceTypeInference.predicted_class != "Unknown",
               DeviceTypeInference.confidence >= service.get_config(db)["high_threshold"],
               Device.device_class != DeviceTypeInference.predicted_class,
               Device.device_class.notlike(literal("% ").concat(DeviceTypeInference.predicted_class)))
    counts["differs"] = rows.filter(*differs).count()
    if status == "differs":
        rows = rows.filter(*differs)
    elif status:
        rows = rows.filter(DeviceTypeInference.review_status == status)
    if term := search.strip():
        like = f"%{term}%"
        rows = rows.filter(or_(Device.label.ilike(like), Device.hostname.ilike(like), Device.ip_address.ilike(like),
                               Device.vendor.ilike(like), DeviceTypeInference.predicted_class.ilike(like)))
    column = SORT.get(sort)
    order = (column.desc() if direction == "desc" else column.asc()) if column is not None else DeviceTypeInference.confidence.desc()
    total = rows.count()
    return {"total": total, "counts": counts, "items": [
        {"device_id": device.id, "name": device_display_name(device), "ip_address": device.ip_address, "vendor": device.effective_vendor,
         "device_class": device.device_class, **service.response(row)}
        for row, device in rows.order_by(order, DeviceTypeInference.device_id).offset(offset).limit(limit)]}


class EstimateConfig(BaseModel):
    high_threshold: float = Field(ge=0.5, le=1)
    medium_threshold: float = Field(ge=0.5, le=1)
    auto_apply: bool = False

    @model_validator(mode="after")
    def ordered(self):
        if self.medium_threshold > self.high_threshold:
            raise ValueError("medium_threshold must not exceed high_threshold")
        return self


@router.get("/config")
def read_config(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    return {**service.get_config(db), "quality": service.local_quality(db)}


@router.put("/config")
def write_config(payload: EstimateConfig, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    set_value(db, "device_type_high_threshold", str(payload.high_threshold))
    set_value(db, "device_type_medium_threshold", str(payload.medium_threshold))
    set_value(db, "device_type_auto_apply", "true" if payload.auto_apply else "false")
    db.commit()
    return {**service.get_config(db), "quality": service.local_quality(db)}


class RecalculateRequest(BaseModel):
    device_ids: Optional[list[int]] = Field(default=None, max_length=10_000)


@router.post("/recalculate")
def recalculate(payload: RecalculateRequest, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, int]:
    _require(db)
    return service.recalculate(db, payload.device_ids)


class ReviewRequest(BaseModel):
    device_ids: list[int] = Field(min_length=1, max_length=1000)
    decision: Literal["accept", "reject", "clear"]
    device_class: Optional[str] = Field(default=None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def one_correction(self):
        if self.device_class is not None and (self.decision != "accept" or len(self.device_ids) != 1):
            raise ValueError("A corrected class needs exactly one accepted device")
        return self


@router.post("/review")
def review(payload: ReviewRequest, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict[str, int]:
    """Confirm, reject or clear estimates. Every decision is recorded."""
    _require(db)
    return service.review(db, payload.device_ids, payload.decision, user.username, payload.device_class)


@router.get("/reviews")
def list_reviews(device_id: Optional[int] = Query(None, ge=1), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500),
                 db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    """The decision log; confirmed and corrected entries are local labeled examples."""
    _require(db)
    rows = db.query(DeviceTypeReview)
    if device_id is not None:
        rows = rows.filter(DeviceTypeReview.device_id == device_id)
    return {"total": rows.count(), "items": [
        {column.name: getattr(row, column.name) for column in DeviceTypeReview.__table__.columns if column.name != "features_json"}
        for row in rows.order_by(DeviceTypeReview.id.desc()).offset(offset).limit(limit)]}


@router.get("/{device_id}")
def get_estimate(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    _require(db)
    estimate = service.device_estimate(db, device_id)
    if estimate is None:
        raise HTTPException(status_code=404, detail="No estimate for this device")
    return estimate

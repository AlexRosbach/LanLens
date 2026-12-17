from typing import List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import Device, Segment, User
from ..schemas import MessageResponse, SegmentCreate, SegmentResponse, SegmentUpdate
from ..services.access_control import is_admin

router = APIRouter(prefix="/api/segments", tags=["segments"])


def _require_limit_permission(user: User) -> None:
    # Operators may maintain segments; agent limits are LanLens configuration.
    if not is_admin(user):
        raise HTTPException(status_code=403, detail="Only administrators can change the agent report limit")


@router.get("", response_model=List[SegmentResponse])
def list_segments(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return db.query(Segment).order_by(Segment.name).all()


@router.post("", response_model=SegmentResponse, status_code=201)
def create_segment(
    data: SegmentCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if data.agent_report_limit is not None:
        _require_limit_permission(user)
    segment = Segment(**data.model_dump())
    db.add(segment)
    db.commit()
    db.refresh(segment)
    return segment


@router.put("/{segment_id}", response_model=SegmentResponse)
def update_segment(
    segment_id: int,
    data: SegmentUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    segment = db.query(Segment).filter(Segment.id == segment_id).first()
    if not segment:
        raise HTTPException(status_code=404, detail="Segment not found")
    if "agent_report_limit" in data.model_fields_set and data.agent_report_limit != segment.agent_report_limit:
        _require_limit_permission(user)
    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(segment, field, value)
    db.commit()
    db.refresh(segment)
    return segment


@router.delete("/{segment_id}", response_model=MessageResponse)
def delete_segment(
    segment_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    segment = db.query(Segment).filter(Segment.id == segment_id).first()
    if not segment:
        raise HTTPException(status_code=404, detail="Segment not found")
    # Explicitly null out devices assigned to this segment.
    # SQLite only enforces ON DELETE SET NULL when PRAGMA foreign_keys=ON,
    # which is set in database.py — but we do this explicitly to be safe.
    db.query(Device).filter(Device.segment_id == segment_id).update({"segment_id": None})
    db.delete(segment)
    db.commit()
    return MessageResponse(message="Segment deleted")

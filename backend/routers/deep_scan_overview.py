"""Summary of every Deep Scan source for the start page of the Deep Scan section."""
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import User
from ..services.deep_scan_overview import deep_scan_overview
from ..services.settings_helpers import is_advanced_view_enabled
from .vsphere import _config, _next_scan_at

router = APIRouter(prefix="/api/deep-scan", tags=["deep_scan"])


@router.get("/overview")
def get_deep_scan_overview(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, Any]:
    connection = _config(db) if is_advanced_view_enabled(db) else None
    if connection is not None and not connection.enabled:
        connection = None
    next_scan = _next_scan_at(connection, datetime.utcnow()) if connection is not None else None
    return deep_scan_overview(db, connection, next_scan)

"""Read-only patch view across all devices, from the latest patch histories."""
import json

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import DeepScanFinding, DeepScanRun, Device, Segment
from .agent_queue import Locations
from .patch_history import PATCH_FINDING_KEY, PATCH_FINDING_TYPE
from .patch_rows import group_patches


def current_patch_rows(db: Session, device_ids=None):
    """The latest successful patch history of every active device."""
    latest = (
        db.query(DeepScanFinding.id.label("finding_id"),
                 func.row_number().over(
                     partition_by=DeepScanFinding.device_id,
                     order_by=(DeepScanFinding.observed_at.desc(), DeepScanFinding.id.desc()),
                 ).label("position"))
        .join(DeepScanRun, DeepScanRun.id == DeepScanFinding.run_id)
        .filter(DeepScanRun.status == "done", DeepScanFinding.finding_type == PATCH_FINDING_TYPE,
                DeepScanFinding.key == PATCH_FINDING_KEY)
        .subquery()
    )
    rows = (db.query(DeepScanFinding.value_json, DeepScanFinding.source, Device.id, Device.label, Device.hostname,
                     Device.ip_address, Device.device_class)
            .join(latest, latest.c.finding_id == DeepScanFinding.id)
            .join(Device, Device.id == DeepScanFinding.device_id)
            .filter(latest.c.position == 1, Device.is_archived.is_(False), Device.ignored.is_(False)))
    if device_ids is not None:
        rows = rows.filter(Device.id.in_(device_ids))
    locations = Locations(db.query(Segment).all())
    for value_json, source, device_id, label, hostname, ip_address, device_class in rows.yield_per(50):
        try:
            value = json.loads(value_json)
        except (TypeError, ValueError):
            continue
        yield {"value": value, "source": source, "device_id": device_id,
               "device_name": label or hostname or ip_address or f"Device #{device_id}",
               "hostname": hostname, "ip_address": ip_address, "device_class": device_class,
               "segment_name": locations.names[locations.find([ip_address])]}


def list_patch_inventory(db: Session, selected_device_id=None, **filters):
    device_ids = [selected_device_id] if selected_device_id is not None else None
    return group_patches(current_patch_rows(db, device_ids), selected_device_id=selected_device_id, **filters)

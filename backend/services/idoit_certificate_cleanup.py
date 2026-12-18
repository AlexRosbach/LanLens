"""Archive superfluous copies of certificates that LanLens wrote to i-doit.

Earlier versions could create the same certificate on every sync. The search
only reads. The cleanup archives what an administrator selected, and only if
a fresh read of the object still shows the entry as a superfluous copy.
"""
from __future__ import annotations

from typing import Any, Callable, Optional

from sqlalchemy.orm import Session

from ..models import Device, IdoitDeviceSync
from .dns_names import device_display_name
from .idoit import (
    IdoitClient, IdoitConnectionError, _category_entries, _category_entry_id, _category_row_active,
    _object_id_as_int, get_config, log_sync,
)
from .idoit_certificates import superfluous_copies

CATEGORY = "C__CATG__CERTIFICATE"
# Stop instead of waiting for the timeout of every object when i-doit is gone.
MAX_CONNECTION_FAILURES = 3
_CONNECTION_STAGES = {"network", "http_status", "tls_verification", "url_validation", "configuration"}


def linked_objects(db: Session) -> list[dict[str, Any]]:
    """Every linked i-doit object once, also if several devices share it."""
    rows = (db.query(Device, IdoitDeviceSync.idoit_object_id)
            .join(IdoitDeviceSync, IdoitDeviceSync.device_id == Device.id)
            .filter(IdoitDeviceSync.idoit_object_id.is_not(None))
            .order_by(Device.id).all())
    result: dict[int, dict[str, Any]] = {}
    for device, raw in rows:
        try:
            object_id = _object_id_as_int(raw)
        except IdoitConnectionError:
            continue
        result.setdefault(object_id, {"object_id": object_id, "device_id": device.id, "device_name": device_display_name(device)})
    return sorted(result.values(), key=lambda item: str(item["device_name"]).casefold())


async def _copies_of(client: IdoitClient, object_id: int) -> dict[str, Any]:
    raw = await client.read_category(str(object_id), CATEGORY)
    if not isinstance(raw, (dict, list)) or (isinstance(raw, dict) and (
            raw.get("error") or str(raw.get("success", True)).lower() in ("false", "0"))):
        raise IdoitConnectionError("Category read returned no valid snapshot", stage="category_read")
    rows = [{**row, "id": _category_entry_id(row)} for row in _category_entries(raw)
            if _category_row_active(row) and _category_entry_id(row)]
    return superfluous_copies(rows)


async def certificate_cleanup(db: Session, selected: Optional[dict[int, set[int]]] = None,
                              on_progress: Optional[Callable[[dict[str, Any]], None]] = None) -> dict[str, Any]:
    """Search all linked objects, or archive ``selected`` {object: entry IDs}."""
    config = get_config(db)
    if not config.enabled:
        raise IdoitConnectionError("i-doit integration is disabled", stage="configuration")
    objects = linked_objects(db)
    # End the read transaction before the remote calls.
    db.commit()
    if selected is not None:
        objects = [item for item in objects if item["object_id"] in selected]
    summary: dict[str, Any] = {"total": len(objects), "success": 0, "failure": 0, "skipped": 0, "warnings": 0, "results": [],
                               "copies": 0, "unclear": 0, "archived": 0, "changed": 0, "errors": []}
    if selected is not None:
        # Objects that are no longer linked are left alone.
        known = {item["object_id"] for item in objects}
        summary["changed"] = sum(len(ids) for object_id, ids in selected.items() if object_id not in known)
    client = IdoitClient(config)
    unreachable = 0
    try:
        await client.login()
        for number, item in enumerate(objects, start=1):
            archived: list[int] = []
            error: Optional[dict[str, Any]] = None
            try:
                found = await _copies_of(client, item["object_id"])
                if selected is None:
                    summary["unclear"] += found["unclear"]
                    for group in found["groups"]:
                        summary["copies"] += len(group["copy_entry_ids"])
                        summary["results"].append({**item, **group})
                else:
                    current = {entry for group in found["groups"] for entry in group["copy_entry_ids"]}
                    wanted = selected[item["object_id"]]
                    summary["changed"] += len(wanted - current)
                    for entry in sorted(wanted & current):
                        await client.archive_category_entry(str(item["object_id"]), CATEGORY, str(entry))
                        archived.append(entry)
                summary["success"] += 1
                unreachable = 0
            except IdoitConnectionError as exc:
                error = exc.to_detail()
                summary["failure"] += 1
                summary["errors"].append({**item, "message": error.get("message"), "stage": error.get("stage")})
                unreachable = unreachable + 1 if exc.stage in _CONNECTION_STAGES else 0
            if selected is not None and (archived or error):
                summary["archived"] += len(archived)
                details = {"category": CATEGORY, "archived_entry_ids": archived, "upstream_write_performed": bool(archived)}
                if error:
                    details["error"] = error
                log_sync(db, item["device_id"], "manual", "failure" if error else "success",
                         f"i-doit certificate cleanup: {len(archived)} duplicate entries archived",
                         details, str(item["object_id"]))
                db.commit()
            if unreachable >= MAX_CONNECTION_FAILURES:
                summary["skipped"] = len(objects) - number
                break
            if on_progress:
                on_progress({**summary, "current": number})
    finally:
        await client.logout_best_effort()
    return summary

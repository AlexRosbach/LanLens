"""Figures about agents, scan rules, credentials and VMware in one place."""
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import AutoScanRule, Credential, DeepScanRun, Device, VsphereConnection, VsphereInventoryObject
from . import agent_queue
from .deep_scanner import rule_covers_class

REPORT_WINDOW_HOURS = 24


def _results(runs: Iterable[Any]) -> dict[str, Any]:
    """Outcome of the latest scan per device."""
    runs = list(runs)
    failed = [run for run in runs if run.status == "error"]
    messages = Counter(run.error_message for run in failed if run.error_message)
    return {
        "succeeded": sum(run.status == "done" for run in runs), "failed": len(failed),
        "last_run_at": max((run.started_at for run in runs), default=None),
        "last_error": messages.most_common(1)[0][0][:300] if messages else None,
    }


def _agents(db: Session, now: datetime) -> dict[str, Any]:
    # The same states as the agent list, so a figure and the list behind it always agree.
    fleet = agent_queue.overview(db, limit=None, now=now)
    since = now - timedelta(hours=REPORT_WINDOW_HOURS)
    totals = Counter()
    platforms = {name: {"agents": 0, "reported": 0, "failed": 0, "last_report_at": None} for name in ("windows", "linux")}
    for agent in fleet["items"]:
        last_seen, failed = agent["last_report_at"], agent["state"] == "failed"
        reported = not failed and last_seen is not None and last_seen >= since
        totals.update(failed=failed, reported=reported)
        entry = platforms.get(agent["platform"] or "")
        if entry is None:
            continue
        entry["agents"] += 1
        entry["reported"] += reported
        entry["failed"] += failed
        if last_seen is not None and (entry["last_report_at"] is None or last_seen > entry["last_report_at"]):
            entry["last_report_at"] = last_seen
    return {"total": fleet["agents"], "window_hours": REPORT_WINDOW_HOURS, "reported": totals["reported"], "failed": totals["failed"],
            "outdated": fleet["updates"]["outdated"], "manual_updates": fleet["updates"]["manual"],
            "failed_updates": fleet["updates"]["failed"] + fleet["updates"]["rolled_back"],
            "available": fleet["available"], "platforms": platforms}


def _vmware(db: Session, connection: Optional[VsphereConnection], next_scan: Optional[datetime]) -> Optional[dict[str, Any]]:
    if connection is None:
        return None
    counts = dict(db.query(VsphereInventoryObject.match_status, func.count()).filter_by(connection_id=connection.id, kind="vm")
                  .group_by(VsphereInventoryObject.match_status).all())
    attempt, discovery = connection.last_scan_attempt_at, connection.last_discovery_at
    return {"configured": bool(connection.endpoint and connection.username and connection.encrypted_secret),
            "vms": sum(counts.values()), "ambiguous": counts.get("ambiguous", 0),
            "last_discovery_at": discovery, "next_scan_at": next_scan,
            # An attempt that never became a discovery failed or is still running.
            "last_attempt_at": attempt, "incomplete": attempt is not None and (discovery is None or discovery < attempt)}


def deep_scan_overview(db: Session, connection: Optional[VsphereConnection], next_vmware_scan: Optional[datetime]) -> dict[str, Any]:
    now = datetime.utcnow()
    classes = {device_id: device_class for device_id, device_class in db.query(Device.id, Device.device_class)}
    latest = (db.query(func.max(DeepScanRun.id).label("id"))
              .filter(DeepScanRun.credential_id.isnot(None), DeepScanRun.status.in_(("done", "error")))
              .group_by(DeepScanRun.device_id, DeepScanRun.credential_id).subquery())
    runs = db.query(DeepScanRun.device_id, DeepScanRun.credential_id, DeepScanRun.status, DeepScanRun.started_at,
                    DeepScanRun.error_message).join(latest, latest.c.id == DeepScanRun.id).all()
    credentials = db.query(Credential).order_by(Credential.name).all()
    types = {credential.id: credential.credential_type for credential in credentials}

    rules, scanned = [], set()
    covered_by_credential: dict[int, set[int]] = {}
    rules_by_credential = Counter()
    for rule in db.query(AutoScanRule).order_by(AutoScanRule.created_at).all():
        covered = {device_id for device_id, device_class in classes.items()
                   if rule_covers_class(rule.device_class, types.get(rule.credential_id), device_class)}
        rules_by_credential[rule.credential_id] += 1
        covered_by_credential.setdefault(rule.credential_id, set()).update(covered)
        if rule.enabled:
            scanned |= covered
        rules.append({"rule_id": rule.id, "devices": len(covered),
                      **_results(run for run in runs if run.credential_id == rule.credential_id and run.device_id in covered)})
    return {
        "agents": _agents(db, now),
        "rules": rules,
        "credentials": [{"credential_id": item.id, "rules": rules_by_credential[item.id],
                         "devices": len(covered_by_credential.get(item.id, ())),
                         **_results(run for run in runs if run.credential_id == item.id)} for item in credentials],
        "agentless": {"devices": len(scanned), **_results(runs)},
        # Lets the rule editor show how many devices a choice covers.
        "device_classes": dict(Counter(device_class or "" for device_class in classes.values())),
        "vmware": _vmware(db, connection, next_vmware_scan),
    }

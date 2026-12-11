"""Shared reachability evidence for scanner, ping monitor and device API.

Kept free of scanner/vsphere imports so both can use it without cycles.
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from ..models import Device, DevicePingSample, VsphereConnection, VsphereInventoryObject, WindowsAgent

REACHABILITY_SOURCES = ("vmware", "agent", "network")
VMWARE_CURRENT_MATCHES = ("existing", "created")
AGENT_DEFAULT_INTERVAL_MINUTES = 60
AGENT_MIN_WINDOW = timedelta(minutes=15)
AGENT_MAX_WINDOW = timedelta(hours=24)
MAX_IN_CLAUSE_IDS = 500


def vmware_powered_on_device_ids(db: Session, device_ids: Iterable[Optional[int]]) -> set[int]:
    """Devices uniquely linked to one current VMware VM that reports POWERED_ON.

    A device linked to more than one current VM row is ambiguous and never
    treated as VMware-reachable.
    """
    ids = {device_id for device_id in device_ids if device_id is not None}
    if not ids:
        return set()
    query = (
        db.query(VsphereInventoryObject.device_id, VsphereInventoryObject.metadata_json)
        .join(VsphereConnection, VsphereConnection.id == VsphereInventoryObject.connection_id)
        .filter(
            VsphereConnection.enabled.is_(True),
            VsphereInventoryObject.kind == "vm",
            VsphereInventoryObject.device_id.is_not(None),
            VsphereInventoryObject.match_status.in_(VMWARE_CURRENT_MATCHES),
        )
    )
    # Whole-inventory callers (scan, ping monitor) would exceed SQL parameter
    # limits with one IN list; the VM inventory is small, so filter in Python.
    if len(ids) <= MAX_IN_CLAUSE_IDS:
        query = query.filter(VsphereInventoryObject.device_id.in_(ids))
    by_device: dict[int, list[str]] = defaultdict(list)
    for device_id, metadata_json in query.all():
        if device_id in ids:
            by_device[device_id].append(metadata_json)
    powered_on = set()
    for device_id, payloads in by_device.items():
        if len(payloads) != 1:
            continue
        try:
            metadata = json.loads(payloads[0] or "{}")
        except (TypeError, ValueError):
            continue
        if isinstance(metadata, dict) and metadata.get("power_state") == "POWERED_ON":
            powered_on.add(device_id)
    return powered_on


def agent_report_window(agent: WindowsAgent) -> timedelta:
    """How long an accepted agent report counts as current reachability evidence."""
    mode = agent.effective_schedule_mode or agent.desired_schedule_mode
    interval = agent.effective_report_interval_minutes or agent.desired_report_interval_minutes
    if mode != "interval" or not interval or interval <= 0:
        # Weekly schedules report rarely; only a fresh report proves reachability.
        interval = AGENT_DEFAULT_INTERVAL_MINUTES
    window = timedelta(minutes=2 * interval)
    return min(max(window, AGENT_MIN_WINDOW), AGENT_MAX_WINDOW)


def agent_reporting(agent: Optional[WindowsAgent], now: datetime) -> bool:
    if agent is None or agent.revoked_at is not None or agent.last_seen_at is None:
        return False
    return now - agent.last_seen_at <= agent_report_window(agent)


def device_reachability_sources(db: Session, device: Device, now: Optional[datetime] = None) -> list[str]:
    """Active reachability sources for one device, in REACHABILITY_SOURCES order."""
    now = now or datetime.utcnow()
    sources = []
    if device.id in vmware_powered_on_device_ids(db, [device.id]):
        sources.append("vmware")
    if agent_reporting(device.inventory_agent, now):
        sources.append("agent")
    if device.is_online:
        latest_ping = (
            db.query(DevicePingSample.success)
            .filter(DevicePingSample.device_id == device.id)
            .order_by(DevicePingSample.checked_at.desc(), DevicePingSample.id.desc())
            .first()
        )
        if latest_ping and latest_ping.success:
            sources.append("network")
    return sources

"""Authoritative hostname selection across inventory sources.

DNS names are evidence, not an identity authority.  A current VMware inventory
association wins for VMs; otherwise installed agents and successful WinRM deep
scans win over reverse DNS / scan names.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import DeepScanFinding, VsphereConnection, VsphereInventoryObject, WindowsAgent


def _clean(value: str | None) -> str:
    return (value or "").strip().rstrip(".")


def has_active_vsphere_name(db: Session, device_id: int) -> bool:
    return db.query(VsphereInventoryObject.id).join(
        VsphereConnection, VsphereConnection.id == VsphereInventoryObject.connection_id
    ).filter(
        VsphereInventoryObject.device_id == device_id,
        VsphereInventoryObject.kind == "vm",
        VsphereInventoryObject.match_status.in_(("existing", "created")),
        VsphereConnection.enabled.is_(True),
    ).first() is not None


def has_agent_name(db: Session, device_id: int) -> bool:
    return db.query(WindowsAgent.id).filter(WindowsAgent.device_id == device_id, WindowsAgent.revoked_at.is_(None)).first() is not None


def has_winrm_name(db: Session, device_id: int) -> bool:
    return db.query(DeepScanFinding.id).filter(
        DeepScanFinding.device_id == device_id,
        DeepScanFinding.key == "hostname",
        DeepScanFinding.source == "winrm/ps",
    ).first() is not None


def may_apply_hostname(db: Session, device_id: int, source: str) -> bool:
    """Whether `source` may replace the device's displayed hostname."""
    if source == "vsphere":
        return True
    if has_active_vsphere_name(db, device_id):
        return False
    if source in {"agent", "winrm"}:
        return True
    # Discovery / PTR must never churn an agent or WinRM-confirmed name.
    return not has_agent_name(db, device_id) and not has_winrm_name(db, device_id)


def apply_hostname(db: Session, device, value: str | None, source: str) -> bool:
    """Apply an authoritative hostname only when it can outrank current data."""
    name = _clean(value)
    if not name or not may_apply_hostname(db, device.id, source):
        return False
    if _clean(device.hostname) == name:
        return False
    device.hostname = name
    return True

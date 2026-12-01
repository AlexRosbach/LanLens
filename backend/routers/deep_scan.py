"""Deep scan trigger, configuration, run history, and findings retrieval."""

import json
import secrets
from datetime import datetime
from typing import List, Literal, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user, get_session_user
from ..database import get_db
from ..models import (
    Credential,
    AgentEnrollmentToken,
    Device,
    DeviceChangeEvent,
    DeviceDeepScanConfig,
    DeviceHostRelationship,
    DeepScanFinding,
    DeepScanRun,
    WindowsAgent,
    User,
)
from ..schemas import (
    DeepScanConfigResponse,
    DeepScanConfigUpdate,
    DeepScanFindingResponse,
    DeepScanRunResponse,
    DeviceHostRelationshipResponse,
    ManualRelationshipCreate,
    MessageResponse,
    SCAN_PROFILES,
)
from ..services.deep_scanner import run_deep_scan
from ..services.inventory_timeline import finding_source
from ..services.agent_updates import ACTIVE_UPDATE_STATES, agent_update_view, get_agent_manifest

router = APIRouter(prefix="/api/devices/{device_id}/deep-scan", tags=["deep_scan"])

PROFILE_ALLOWED_CREDENTIAL_TYPES = {
    "hardware_only": {"linux_ssh", "windows_winrm"},
    "os_services": {"linux_ssh", "windows_winrm"},
    "linux_container_host": {"linux_ssh"},
    "windows_audit": {"windows_winrm"},
    "hypervisor_inventory": {"linux_ssh"},
    "full": {"linux_ssh", "windows_winrm"},
}


def _get_device_or_404(device_id: int, db: Session) -> Device:
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


def _get_or_create_config(device_id: int, db: Session) -> DeviceDeepScanConfig:
    config = db.query(DeviceDeepScanConfig).filter(
        DeviceDeepScanConfig.device_id == device_id
    ).first()
    if not config:
        config = DeviceDeepScanConfig(device_id=device_id)
        db.add(config)
        db.commit()
        db.refresh(config)
    return config


def _validate_profile_credential_compatibility(scan_profile: str, credential: Credential) -> None:
    allowed_types = PROFILE_ALLOWED_CREDENTIAL_TYPES.get(scan_profile)
    if allowed_types is None:
        raise HTTPException(status_code=400, detail=f"Invalid scan_profile. Must be one of: {SCAN_PROFILES}")
    if credential.credential_type not in allowed_types:
        allowed_label = ", ".join(sorted(allowed_types))
        raise HTTPException(
            status_code=400,
            detail=(
                f"Scan profile '{scan_profile}' is not compatible with credential type "
                f"'{credential.credential_type}'. Allowed: {allowed_label}"
            ),
        )


def _run_to_response(run: DeepScanRun) -> DeepScanRunResponse:
    summary = None
    if run.summary_json:
        try:
            summary = json.loads(run.summary_json)
        except (json.JSONDecodeError, TypeError):
            summary = run.summary_json
    return DeepScanRunResponse(
        id=run.id,
        device_id=run.device_id,
        credential_id=run.credential_id,
        profile=run.profile,
        status=run.status,
        started_at=run.started_at,
        finished_at=run.finished_at,
        summary=summary,
        error_message=run.error_message,
        triggered_by=run.triggered_by,
    )


def _finding_to_response(f: DeepScanFinding, collection_source: str | None = None) -> DeepScanFindingResponse:
    value = None
    if f.value_json:
        try:
            value = json.loads(f.value_json)
        except (json.JSONDecodeError, TypeError):
            value = f.value_json
    return DeepScanFindingResponse(
        id=f.id,
        device_id=f.device_id,
        run_id=f.run_id,
        finding_type=f.finding_type,
        key=f.key,
        value=value,
        source=f.source,
        collection_source=collection_source,
        observed_at=f.observed_at,
    )


# ── Config ────────────────────────────────────────────────────────────────────

@router.get("/config", response_model=DeepScanConfigResponse)
def get_deep_scan_config(
    device_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DeepScanConfigResponse:
    _get_device_or_404(device_id, db)
    config = _get_or_create_config(device_id, db)
    return DeepScanConfigResponse(
        device_id=config.device_id,
        enabled=config.enabled,
        credential_id=config.credential_id,
        scan_profile=config.scan_profile,
        auto_scan_enabled=config.auto_scan_enabled,
        interval_minutes=config.interval_minutes,
        last_scan_at=config.last_scan_at,
    )


@router.put("/config", response_model=DeepScanConfigResponse)
def update_deep_scan_config(
    device_id: int,
    data: DeepScanConfigUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DeepScanConfigResponse:
    _get_device_or_404(device_id, db)

    if data.scan_profile is not None and data.scan_profile not in SCAN_PROFILES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid scan_profile. Must be one of: {SCAN_PROFILES}",
        )
    if data.interval_minutes is not None and data.interval_minutes < 5:
        raise HTTPException(status_code=400, detail="interval_minutes must be >= 5")

    config = _get_or_create_config(device_id, db)

    # Use model_fields_set so credential_id: null can explicitly clear the assignment
    fields = data.model_fields_set

    if "enabled" in fields and data.enabled is not None:
        config.enabled = data.enabled
    credential = None
    next_credential_id = config.credential_id
    next_scan_profile = config.scan_profile

    if "credential_id" in fields:
        next_credential_id = data.credential_id
        if data.credential_id is not None:
            credential = db.query(Credential).filter(Credential.id == data.credential_id).first()
            if not credential:
                raise HTTPException(status_code=404, detail="Credential not found")
        # null means "no credential assigned" — allowed to unset
        config.credential_id = data.credential_id
    if "scan_profile" in fields and data.scan_profile is not None:
        next_scan_profile = data.scan_profile
        config.scan_profile = data.scan_profile

    if next_credential_id is not None:
        if credential is None:
            credential = db.query(Credential).filter(Credential.id == next_credential_id).first()
            if not credential:
                raise HTTPException(status_code=404, detail="Credential not found")
        _validate_profile_credential_compatibility(next_scan_profile, credential)
    if "auto_scan_enabled" in fields and data.auto_scan_enabled is not None:
        config.auto_scan_enabled = data.auto_scan_enabled
    if "interval_minutes" in fields and data.interval_minutes is not None:
        config.interval_minutes = data.interval_minutes

    db.commit()
    db.refresh(config)
    return DeepScanConfigResponse(
        device_id=config.device_id,
        enabled=config.enabled,
        credential_id=config.credential_id,
        scan_profile=config.scan_profile,
        auto_scan_enabled=config.auto_scan_enabled,
        interval_minutes=config.interval_minutes,
        last_scan_at=config.last_scan_at,
    )


# ── Run trigger ───────────────────────────────────────────────────────────────

@router.post("/run", response_model=MessageResponse)
async def trigger_deep_scan(
    device_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> MessageResponse:
    device = _get_device_or_404(device_id, db)

    if not device.ip_address:
        raise HTTPException(status_code=400, detail="Device has no IP address to scan")

    config = _get_or_create_config(device_id, db)
    if not config.enabled:
        raise HTTPException(status_code=400, detail="Deep scan is not enabled for this device")
    if not config.credential_id:
        raise HTTPException(
            status_code=400, detail="No credential assigned. Configure the deep scan first."
        )

    # Prevent concurrent scans for the same device
    running = (
        db.query(DeepScanRun)
        .filter(DeepScanRun.device_id == device_id, DeepScanRun.status == "running")
        .first()
    )
    if running:
        raise HTTPException(status_code=409, detail="A deep scan is already running for this device")

    background_tasks.add_task(run_deep_scan, device_id, "manual")
    return MessageResponse(message="Deep scan started")


# ── Run history ───────────────────────────────────────────────────────────────

@router.get("/runs", response_model=List[DeepScanRunResponse])
def list_runs(
    device_id: int,
    limit: int = Query(default=10, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[DeepScanRunResponse]:
    _get_device_or_404(device_id, db)
    runs = (
        db.query(DeepScanRun)
        .filter(DeepScanRun.device_id == device_id)
        .order_by(DeepScanRun.started_at.desc())
        .limit(limit)
        .all()
    )
    return [_run_to_response(r) for r in runs]


@router.get("/runs/{run_id}", response_model=DeepScanRunResponse)
def get_run(
    device_id: int,
    run_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DeepScanRunResponse:
    _get_device_or_404(device_id, db)
    run = (
        db.query(DeepScanRun)
        .filter(DeepScanRun.id == run_id, DeepScanRun.device_id == device_id)
        .first()
    )
    if not run:
        raise HTTPException(status_code=404, detail="Scan run not found")
    return _run_to_response(run)


# ── Findings ──────────────────────────────────────────────────────────────────

@router.get("/findings", response_model=List[DeepScanFindingResponse])
def get_findings(
    device_id: int,
    finding_type: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[DeepScanFindingResponse]:
    _get_device_or_404(device_id, db)

    # Keep the newest successful observation of each finding per transport.
    # A credential scan must not hide agent data, nor vice versa.
    source = finding_source()
    q = (db.query(DeepScanFinding.id.label("finding_id"), source.label("collection_source"),
                  func.row_number().over(
                      partition_by=(DeepScanFinding.finding_type, DeepScanFinding.key, source),
                      order_by=(DeepScanFinding.observed_at.desc(), DeepScanFinding.id.desc()),
                  ).label("rank"))
         .join(DeepScanRun, DeepScanRun.id == DeepScanFinding.run_id)
         .outerjoin(Credential, Credential.id == DeepScanRun.credential_id)
         .filter(DeepScanFinding.device_id == device_id, DeepScanRun.status == "done"))
    if finding_type:
        q = q.filter(DeepScanFinding.finding_type == finding_type)
    ranked = q.subquery()
    rows = (db.query(DeepScanFinding, ranked.c.collection_source)
            .join(ranked, ranked.c.finding_id == DeepScanFinding.id)
            .filter(ranked.c.rank == 1)
            .order_by(DeepScanFinding.finding_type, ranked.c.collection_source, DeepScanFinding.key).all())
    return [_finding_to_response(f, collection_source) for f, collection_source in rows]


@router.get("/agent-status")
def get_agent_status(device_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _get_device_or_404(device_id, db)
    agent = db.query(WindowsAgent).filter(WindowsAgent.device_id == device_id).first()
    if not agent:
        return None
    run = (db.query(DeepScanRun)
           .filter(DeepScanRun.device_id == device_id, DeepScanRun.triggered_by == "agent", DeepScanRun.status == "done")
           .order_by(DeepScanRun.id.desc()).first())
    return {"device_id": device_id, "agent_id": agent.agent_id, "platform": agent.platform, "revoked": agent.revoked_at is not None,
            "last_seen_at": agent.last_seen_at, "last_sequence": agent.last_sequence,
            "report_interval_minutes": agent.desired_report_interval_minutes,
            "schedule_mode": agent.desired_schedule_mode or "interval",
            "schedule_days": [int(day) for day in (agent.desired_schedule_days or "").split(",") if day != ""],
            "schedule_time": agent.desired_schedule_time,
            "schedule_owner": agent.schedule_owner,
            "effective_report_interval_minutes": agent.effective_report_interval_minutes,
            "effective_schedule_mode": agent.effective_schedule_mode,
            "effective_schedule_days": [int(day) for day in (agent.effective_schedule_days or "").split(",") if day != ""],
            "effective_schedule_time": agent.effective_schedule_time,
            "schedule_timezone": agent.schedule_timezone,
            "update": agent_update_view(agent),
            "last_run_id": run.id if run and agent.last_seen_at else None,
            "summary": _run_to_response(run).summary if run and agent.last_seen_at else None}


class AgentRevocationRequest(BaseModel):
    # Bind the action to the registration the operator inspected. A delayed
    # browser request must never disable a replacement registration.
    agent_id: str = Field(min_length=1, max_length=64)


@router.post("/agent-revoke")
def revoke_device_agent(
    device_id: int,
    data: AgentRevocationRequest,
    db: Session = Depends(get_db),
    _: User = Depends(get_session_user),
):
    """Disable one registration while preserving inventory and fleet tokens."""
    _get_device_or_404(device_id, db)
    agent = db.query(WindowsAgent).filter(WindowsAgent.device_id == device_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="No outbound agent is enrolled for this device")
    if agent.agent_id != data.agent_id:
        raise HTTPException(status_code=409, detail="The agent registration changed; refresh the device before revoking it")
    result = {"device_id": device_id, "agent_id": data.agent_id, "revoked": True}
    if agent.revoked_at is not None:
        return result
    now = datetime.utcnow()
    if agent.enrollment_token_id is not None:
        # Keep the token-before-agent lock order used by enrollment. Shared
        # rollout tokens remain valid for the other fleet endpoints.
        db.query(AgentEnrollmentToken).filter(
            AgentEnrollmentToken.id == agent.enrollment_token_id,
            AgentEnrollmentToken.reusable.is_(False),
            AgentEnrollmentToken.revoked_at.is_(None),
        ).update({AgentEnrollmentToken.revoked_at: now}, synchronize_session=False)
    changed = db.query(WindowsAgent).filter(
        WindowsAgent.id == agent.id, WindowsAgent.agent_id == data.agent_id,
        WindowsAgent.revoked_at.is_(None),
    ).update({WindowsAgent.revoked_at: now}, synchronize_session=False)
    if changed != 1:
        db.rollback()
        current = db.query(WindowsAgent).filter(WindowsAgent.device_id == device_id).first()
        if current and current.agent_id == data.agent_id and current.revoked_at is not None:
            return result
        raise HTTPException(status_code=409, detail="The agent registration changed; refresh the device before revoking it")
    db.add(DeviceChangeEvent(
        device_id=device_id, event_type="agent_revoked", source="manual",
        message="Agent registration revoked centrally; stored inventory retained",
    ))
    db.commit()
    return result


class AgentReportIntervalUpdate(BaseModel):
    report_interval_minutes: int = Field(ge=5, le=1440)
    schedule_mode: Literal["interval", "weekly"] = "interval"
    schedule_days: list[int] = Field(default_factory=list, max_length=7)
    schedule_time: Optional[str] = Field(default=None, pattern=r"^([01]\d|2[0-3]):[0-5]\d$")

    @model_validator(mode="after")
    def validate_schedule(self):
        if self.schedule_mode == "weekly" and (not self.schedule_days or self.schedule_time is None):
            raise ValueError("weekly schedule requires at least one day and a time")
        if any(day < 0 or day > 6 for day in self.schedule_days) or len(set(self.schedule_days)) != len(self.schedule_days):
            raise ValueError("schedule_days must be unique weekdays from 0 through 6")
        return self


@router.put("/agent-report-interval")
def update_agent_report_interval(
    device_id: int,
    data: AgentReportIntervalUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _get_device_or_404(device_id, db)
    agent = db.query(WindowsAgent).filter(WindowsAgent.device_id == device_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="No outbound agent is enrolled for this device")
    if agent.revoked_at is not None:
        raise HTTPException(status_code=409, detail="The outbound agent enrollment is revoked")
    if agent.schedule_owner == "local":
        raise HTTPException(status_code=409, detail="This agent manages its schedule locally. Select central management in the Windows tray settings or Linux CLI first, then synchronize.")
    agent.desired_report_interval_minutes = data.report_interval_minutes
    agent.desired_schedule_mode = data.schedule_mode
    agent.desired_schedule_days = ",".join(str(day) for day in sorted(data.schedule_days)) if data.schedule_mode == "weekly" else None
    agent.desired_schedule_time = data.schedule_time if data.schedule_mode == "weekly" else None
    db.commit()
    return {"report_interval_minutes": agent.desired_report_interval_minutes, "schedule_mode": agent.desired_schedule_mode,
            "schedule_days": [int(day) for day in (agent.desired_schedule_days or "").split(",") if day != ""], "schedule_time": agent.desired_schedule_time}


@router.post("/agent-update")
def request_agent_update(
    device_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Queue the bundle shipped by this server; no remote command is accepted."""
    _get_device_or_404(device_id, db)
    agent = db.query(WindowsAgent).filter(WindowsAgent.device_id == device_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="No outbound agent is enrolled for this device")
    if agent.revoked_at is not None:
        raise HTTPException(status_code=409, detail="The outbound agent enrollment is revoked")
    if not agent.update_capable or agent.platform not in {"windows", "linux"}:
        raise HTTPException(status_code=409, detail="Run the current installation command once to enable centrally managed updates")
    if agent.update_status in ACTIVE_UPDATE_STATES:
        return agent_update_view(agent)
    manifest = get_agent_manifest(agent.platform)
    if agent.agent_release_id == manifest["release_id"]:
        raise HTTPException(status_code=409, detail="The agent already runs the current bundle")
    now = datetime.utcnow()
    previous_request = agent.update_request_id
    updated = db.query(WindowsAgent).filter(
        WindowsAgent.id == agent.id, WindowsAgent.agent_id == agent.agent_id,
        WindowsAgent.revoked_at.is_(None), WindowsAgent.update_capable.is_(True),
        WindowsAgent.update_request_id == previous_request,
    ).update({
        WindowsAgent.update_request_id: secrets.token_hex(16), WindowsAgent.update_release_id: manifest["release_id"],
        WindowsAgent.update_version: manifest["version"], WindowsAgent.update_build: manifest["build"],
        WindowsAgent.update_status: "queued", WindowsAgent.update_error_code: None,
        WindowsAgent.update_requested_at: now, WindowsAgent.update_updated_at: now,
    }, synchronize_session=False)
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Agent update request changed concurrently; refresh the device")
    db.commit()
    db.refresh(agent)
    return agent_update_view(agent)



# ── Host/Guest relationships ───────────────────────────────────────────────────

@router.get("/relationships", response_model=List[DeviceHostRelationshipResponse])
def get_relationships(
    device_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[DeviceHostRelationshipResponse]:
    _get_device_or_404(device_id, db)
    rels = (
        db.query(DeviceHostRelationship)
        .filter(
            (DeviceHostRelationship.child_device_id == device_id)
            | (DeviceHostRelationship.host_device_id == device_id)
        )
        .all()
    )
    return [
        DeviceHostRelationshipResponse(
            id=r.id,
            child_device_id=r.child_device_id,
            host_device_id=r.host_device_id,
            relationship_type=r.relationship_type,
            match_source=r.match_source,
            vm_identifier=r.vm_identifier,
            observed_at=r.observed_at,
            last_confirmed_at=r.last_confirmed_at,
        )
        for r in rels
    ]


@router.post("/relationships", response_model=DeviceHostRelationshipResponse, status_code=201)
def create_manual_relationship(
    device_id: int,
    data: ManualRelationshipCreate,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> DeviceHostRelationshipResponse:
    """Manually link this device (as guest/VM) to a host device."""
    _get_device_or_404(device_id, db)
    host = db.query(Device).filter(Device.id == data.host_device_id).first()
    if not host:
        raise HTTPException(status_code=404, detail="Host device not found")
    if data.host_device_id == device_id:
        raise HTTPException(status_code=400, detail="A device cannot be its own host")

    # Check for existing relationship
    existing = db.query(DeviceHostRelationship).filter(
        DeviceHostRelationship.child_device_id == device_id,
        DeviceHostRelationship.host_device_id == data.host_device_id,
    ).first()

    from datetime import datetime as _dt
    if existing:
        # Update vm_identifier if provided
        if data.vm_identifier is not None:
            existing.vm_identifier = data.vm_identifier
        existing.match_source = "manual"
        existing.last_confirmed_at = _dt.utcnow()
        db.commit()
        db.refresh(existing)
        rel = existing
    else:
        rel = DeviceHostRelationship(
            child_device_id=device_id,
            host_device_id=data.host_device_id,
            relationship_type="vm_on_host",
            match_source="manual",
            vm_identifier=data.vm_identifier,
        )
        db.add(rel)
        db.commit()
        db.refresh(rel)

    return DeviceHostRelationshipResponse(
        id=rel.id,
        child_device_id=rel.child_device_id,
        host_device_id=rel.host_device_id,
        relationship_type=rel.relationship_type,
        match_source=rel.match_source,
        vm_identifier=rel.vm_identifier,
        observed_at=rel.observed_at,
        last_confirmed_at=rel.last_confirmed_at,
    )


@router.delete("/relationships/{rel_id}", response_model=MessageResponse)
def delete_relationship(
    device_id: int,
    rel_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> MessageResponse:
    """Delete a host/guest relationship (manual or auto-detected)."""
    _get_device_or_404(device_id, db)
    rel = db.query(DeviceHostRelationship).filter(
        DeviceHostRelationship.id == rel_id,
        (DeviceHostRelationship.child_device_id == device_id)
        | (DeviceHostRelationship.host_device_id == device_id),
    ).first()
    if not rel:
        raise HTTPException(status_code=404, detail="Relationship not found")
    db.delete(rel)
    db.commit()
    return MessageResponse(message="Relationship deleted")

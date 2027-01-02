"""Outbound Windows and Linux inventory-agent enrolment and reporting API.

The agent opens HTTPS connections to LanLens.  LanLens never opens a WinRM
connection to an enrolled endpoint, which also makes remote/off-LAN inventory
possible when the endpoint can reach the configured public LanLens URL.
"""

import hashlib
import ipaddress
import json
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user, get_session_user
from ..database import get_db
from ..models import AgentEnrollmentToken, DeepScanFinding, DeepScanRun, Device, DeviceChangeEvent, DeviceHostRelationship, Segment, User, WindowsAgent
from ..schemas import AgentEnrollmentTokenCreate, AgentEnrollmentTokenCreated, AgentEnrollmentTokenResponse
from ..services.certificate_inventory import retain_unreadable
from ..services.certificates import CERTIFICATE_FINDING_KEY, CERTIFICATE_FINDING_TYPE, normalize_certificates
from ..services.inventory_timeline import record_inventory_changes
from ..services.agent_management import AgentSchedule, apply_schedule, revoke_agents, selected_agents
from ..services.agent_queue import (
    AGENT_COLUMNS, AGENT_VIEWS, Locations, agent_policy, complete_slot, load_settings, offer_agent_update, overview, release_slot, request_slot,
)
from ..services.agent_updates import (
    ACTIVE_UPDATE_STATES, get_agent_manifest, queue_agent_update, record_update_event, release_label,
)
from ..services.hostname_authority import apply_hostname
from ..services.patch_history import PATCH_FINDING_KEY, PATCH_FINDING_TYPE, normalize_patch_history
from ..services.sorting import DIRECTION_PATTERN, sort_pattern
from ..services.text_repair import repair_value

router = APIRouter(prefix="/api/agents", tags=["agents"])
_ASSET_DIR = Path(__file__).resolve().parents[1] / "assets" / "windows_agent"
_MAX_SOFTWARE_ITEMS = 2000
_MAX_FINDING_BYTES = 160_000
_MAX_REPORT_BYTES = 900_000
_MIN_REPORT_INTERVAL = timedelta(seconds=30)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalise_mac(value: str) -> str:
    compact = re.sub(r"[^0-9a-fA-F]", "", value or "")
    if len(compact) != 12:
        return ""
    return ":".join(compact[index:index + 2].upper() for index in range(0, 12, 2))


def _token_response(token: AgentEnrollmentToken) -> AgentEnrollmentTokenResponse:
    return AgentEnrollmentTokenResponse(
        id=token.id, name=token.name, expires_at=token.expires_at,
        reusable=token.reusable, usage_count=token.usage_count,
        revoked_at=token.revoked_at, created_at=token.created_at,
        last_used_at=token.last_used_at,
    )


@router.get("/enrollment-tokens", response_model=list[AgentEnrollmentTokenResponse])
def list_enrollment_tokens(
    db: Session = Depends(get_db), _: User = Depends(get_current_user),
) -> list[AgentEnrollmentTokenResponse]:
    tokens = db.query(AgentEnrollmentToken).order_by(AgentEnrollmentToken.created_at.desc()).all()
    return [_token_response(token) for token in tokens]


@router.post("/enrollment-tokens", response_model=AgentEnrollmentTokenCreated, status_code=201)
def create_enrollment_token(
    data: AgentEnrollmentTokenCreate,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> AgentEnrollmentTokenCreated:
    name = data.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Token name must not be empty")
    if data.expires_in_minutes is not None and not 1 <= data.expires_in_minutes <= 5256000:
        raise HTTPException(status_code=400, detail="expires_in_minutes must be between 1 and 5256000")
    raw_token = secrets.token_urlsafe(32)
    token = AgentEnrollmentToken(
        name=name,
        token_hash=_sha256(raw_token),
        expires_at=(datetime.utcnow() + timedelta(minutes=data.expires_in_minutes)) if data.expires_in_minutes else None,
        reusable=data.reusable,
    )
    db.add(token)
    db.commit()
    db.refresh(token)
    response = _token_response(token).model_dump()
    return AgentEnrollmentTokenCreated(**response, token=raw_token)


@router.post("/enrollment-tokens/{token_id}/revoke", response_model=AgentEnrollmentTokenResponse)
def revoke_enrollment_token(
    token_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user),
) -> AgentEnrollmentTokenResponse:
    token = db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.id == token_id).first()
    if not token:
        raise HTTPException(status_code=404, detail="Enrollment token not found")
    if token.revoked_at is None:
        now = datetime.utcnow()
        # Lock the token row before touching agents, serializing against enrollment.
        db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.id == token.id,
                                              AgentEnrollmentToken.revoked_at.is_(None)).update(
            {AgentEnrollmentToken.revoked_at: now}, synchronize_session=False)
        # A reusable token may be shared across a fleet. Revoking it prevents
        # future enrolments but must not unexpectedly disable every endpoint
        # that was installed with it. Legacy/single-use tokens retain their
        # original "revoke token = disable its agent" behaviour.
        if not token.reusable:
            db.query(WindowsAgent).filter(WindowsAgent.enrollment_token_id == token.id,
                                         WindowsAgent.revoked_at.is_(None)).update(
                {WindowsAgent.revoked_at: now}, synchronize_session=False)
        db.commit()
        db.refresh(token)
    return _token_response(token)


@router.delete("/enrollment-tokens/{token_id}", status_code=204)
def delete_revoked_enrollment_token(
    token_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user),
) -> Response:
    """Remove historical revoked tokens without allowing active credentials to vanish."""
    token = db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.id == token_id).first()
    if not token:
        raise HTTPException(status_code=404, detail="Enrollment token not found")
    if token.revoked_at is None:
        raise HTTPException(status_code=409, detail="Only revoked enrollment tokens can be deleted")
    db.delete(token)
    db.commit()
    return Response(status_code=204)


class AgentEnrollRequest(BaseModel):
    token: str = Field(min_length=20, max_length=512)
    hostname: str = Field(min_length=1, max_length=255)
    primary_mac: str = Field(min_length=12, max_length=32)
    os_info: Optional[str] = Field(default=None, max_length=255)
    kernel_version: Optional[str] = Field(default=None, max_length=255)
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)
    platform: Literal["windows", "linux"] = "windows"
    report_interval_minutes: int = Field(default=60, ge=5, le=1440)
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

    @field_validator("ip_addresses")
    @classmethod
    def validate_ips(cls, values):
        return [str(ipaddress.ip_address(value)) for value in values]


class AgentFinding(BaseModel):
    finding_type: Literal["hardware", "os", "software", "service", "container", "audit", "hypervisor", "patch", "certificate"]
    key: str = Field(min_length=1, max_length=256)
    value: Any = None
    source: Optional[str] = Field(default=None, max_length=64)

    @field_validator("value")
    @classmethod
    def validate_size(cls, value):
        if len(json.dumps(value, ensure_ascii=False).encode("utf-8")) > _MAX_FINDING_BYTES:
            raise ValueError("Finding exceeds maximum size")
        return value


class AgentReportRequest(BaseModel):
    sequence: int = Field(ge=1)
    hostname: str = Field(min_length=1, max_length=255)
    primary_mac: str = Field(min_length=12, max_length=32)
    os_info: Optional[str] = Field(default=None, max_length=255)
    kernel_version: Optional[str] = Field(default=None, max_length=255)
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)
    software: list[dict[str, Any]] = Field(default_factory=list, max_length=_MAX_SOFTWARE_ITEMS)
    software_collected: bool = True
    findings: list[AgentFinding] = Field(default_factory=list, max_length=128)
    platform: Literal["windows", "linux"] = "windows"
    schedule_owner: Optional[Literal["server", "local"]] = None
    effective_report_interval_minutes: Optional[int] = Field(default=None, ge=5, le=1440, strict=True)
    effective_schedule_mode: Optional[Literal["interval", "weekly"]] = None
    effective_schedule_days: Optional[list[int]] = Field(default=None, max_length=7)
    effective_schedule_time: Optional[str] = Field(default=None, pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    schedule_timezone: Optional[str] = Field(default=None, min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$")
    agent_version: Optional[str] = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+-]+$")
    agent_build: Optional[str] = Field(default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._+-]+$")
    agent_release_id: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    update_capable: bool = Field(default=False, strict=True)

    @field_validator("effective_schedule_days", mode="before")
    @classmethod
    def validate_effective_days(cls, values):
        if values is not None and (not isinstance(values, list) or any(type(day) is not int or day < 0 or day > 6 for day in values) or len(set(values)) != len(values)):
            raise ValueError("effective_schedule_days must be unique weekdays from 0 through 6")
        return values

    @field_validator("ip_addresses")
    @classmethod
    def validate_ips(cls, values):
        return [str(ipaddress.ip_address(value)) for value in values]

    @model_validator(mode="after")
    def validate_inventory(self):
        if (self.update_capable or self.agent_release_id is not None) and (not self.agent_version or not self.agent_build):
            raise ValueError("An update-capable agent or reported release requires version and build metadata")
        if self.schedule_owner is not None:
            if self.effective_report_interval_minutes is None or self.effective_schedule_mode is None or self.effective_schedule_days is None:
                raise ValueError("A reported schedule owner requires a complete effective schedule")
            if self.effective_schedule_mode == "weekly" and (not self.effective_schedule_days or self.effective_schedule_time is None):
                raise ValueError("An effective weekly schedule requires weekdays and a time")
            if self.effective_schedule_mode == "interval" and (self.effective_schedule_days or self.effective_schedule_time is not None):
                raise ValueError("An effective interval schedule must not include weekdays or a time")
        elif any(value is not None for value in (self.effective_report_interval_minutes, self.effective_schedule_mode, self.effective_schedule_days, self.effective_schedule_time, self.schedule_timezone)):
            raise ValueError("An effective schedule requires its owner")
        if len(self.model_dump_json().encode("utf-8")) > _MAX_REPORT_BYTES:
            raise ValueError("Inventory report exceeds maximum size")
        return self


class AgentReportResponse(BaseModel):
    status: Literal["accepted"] = "accepted"
    device_id: int
    run_id: int
    finding_count: int
    software_count: int
    changed_count: int
    report_interval_minutes: int
    schedule_mode: Literal["interval", "weekly"]
    schedule_days: list[int]
    schedule_time: Optional[str] = None
    update: Optional[dict[str, str]] = None


class AgentUpdateProgress(BaseModel):
    request_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    status: Literal["downloading", "installing", "succeeded", "failed", "rolled_back"]
    error_code: Optional[Literal["download_failed", "verification_failed", "install_failed", "restart_failed",
                                 "rollback_failed", "interrupted", "unsupported", "configuration_failed"]] = None
    agent_version: Optional[str] = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._+-]+$")
    agent_build: Optional[str] = Field(default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._+-]+$")
    agent_release_id: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def _active_token(raw_token: str, db: Session) -> AgentEnrollmentToken:
    token = db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.token_hash == _sha256(raw_token)).first()
    if not token or token.revoked_at is not None or (not token.reusable and token.last_used_at is not None) or (token.expires_at and token.expires_at <= datetime.utcnow()):
        raise HTTPException(status_code=401, detail="Invalid, used, expired, or revoked enrollment token")
    return token


def _find_or_create_device(payload: AgentEnrollRequest | AgentReportRequest, db: Session) -> Device:
    mac_address = _normalise_mac(payload.primary_mac)
    if not mac_address:
        raise HTTPException(status_code=400, detail="A valid primary MAC address is required")
    device = db.query(Device).filter(Device.mac_address == mac_address).first()
    primary_ip = next((ip for ip in payload.ip_addresses if len(ip) <= 45), None)
    if device is None:
        device = Device(
            mac_address=mac_address, hostname=payload.hostname.strip(), ip_address=primary_ip,
            os_info=payload.os_info, kernel_version=payload.kernel_version,
            device_class="Windows Server" if payload.platform == "windows" else "Linux Server",
            is_registered=True, is_online=True,
        )
        db.add(device)
        db.flush()
    else:
        apply_hostname(db, device, payload.hostname, "agent")
        device.ip_address = primary_ip or device.ip_address
        device.os_info = payload.os_info or device.os_info
        device.kernel_version = payload.kernel_version or device.kernel_version
        device.is_online = True
        device.last_seen = datetime.utcnow()
    return device


@router.post("/enroll")
def enroll_agent(payload: AgentEnrollRequest, db: Session = Depends(get_db)) -> dict[str, str | int]:
    token = _active_token(payload.token, db)
    now = datetime.utcnow()
    # Record every use atomically. Single-use tokens keep their historic
    # one-time guard; reusable tokens can safely enroll more than one device.
    eligibility = [
        AgentEnrollmentToken.id == token.id,
        AgentEnrollmentToken.revoked_at.is_(None),
        or_(AgentEnrollmentToken.expires_at.is_(None), AgentEnrollmentToken.expires_at > now),
    ]
    if not token.reusable:
        eligibility.append(AgentEnrollmentToken.last_used_at.is_(None))
    consumed = db.query(AgentEnrollmentToken).filter(*eligibility).update({
        AgentEnrollmentToken.last_used_at: now,
        AgentEnrollmentToken.usage_count: func.coalesce(AgentEnrollmentToken.usage_count, 0) + 1,
    }, synchronize_session=False)
    if consumed != 1:
        db.rollback()
        raise HTTPException(status_code=401, detail="Enrollment token is no longer valid")
    device = _find_or_create_device(payload, db)
    agent = db.query(WindowsAgent).filter(WindowsAgent.device_id == device.id).first()
    if agent is not None and agent.revoked_at is None:
        db.rollback()
        raise HTTPException(status_code=409, detail="Revoke the existing agent in Device > Deep Scan before re-enrolling")
    if agent is not None and token.reusable and (
        agent.enrollment_token_id == token.id or token.created_at <= agent.revoked_at
    ):
        # A rollout credential retained by a lost/compromised endpoint must not
        # immediately undo a central revocation of that same registration.
        db.rollback()
        raise HTTPException(status_code=409, detail="Create a new installation token to replace a revoked agent registration")
    agent_id = secrets.token_urlsafe(18)
    agent_secret = secrets.token_urlsafe(32)
    if agent is None:
        agent = WindowsAgent(
            agent_id=agent_id, device_id=device.id, enrollment_token_id=token.id,
            platform=payload.platform, secret_hash=_sha256(f"{agent_id}.{agent_secret}"),
            desired_report_interval_minutes=payload.report_interval_minutes,
            desired_schedule_mode=payload.schedule_mode,
            desired_schedule_days=",".join(str(day) for day in sorted(payload.schedule_days)) if payload.schedule_mode == "weekly" else None,
            desired_schedule_time=payload.schedule_time if payload.schedule_mode == "weekly" else None,
        )
        db.add(agent)
    else:
        replaced = db.query(WindowsAgent).filter(
            WindowsAgent.id == agent.id, WindowsAgent.agent_id == agent.agent_id,
            WindowsAgent.revoked_at == agent.revoked_at,
        ).update({
            WindowsAgent.agent_id: agent_id, WindowsAgent.enrollment_token_id: token.id,
            WindowsAgent.secret_hash: _sha256(f"{agent_id}.{agent_secret}"), WindowsAgent.platform: payload.platform,
            WindowsAgent.last_sequence: 0, WindowsAgent.last_seen_at: None, WindowsAgent.revoked_at: None,
            WindowsAgent.desired_report_interval_minutes: payload.report_interval_minutes,
            WindowsAgent.desired_schedule_mode: payload.schedule_mode,
            WindowsAgent.desired_schedule_days: ",".join(str(day) for day in sorted(payload.schedule_days)) if payload.schedule_mode == "weekly" else None,
            WindowsAgent.desired_schedule_time: payload.schedule_time if payload.schedule_mode == "weekly" else None,
            WindowsAgent.schedule_owner: None,
            WindowsAgent.effective_report_interval_minutes: None,
            WindowsAgent.effective_schedule_mode: None,
            WindowsAgent.effective_schedule_days: None,
            WindowsAgent.effective_schedule_time: None,
            WindowsAgent.schedule_timezone: None,
            WindowsAgent.agent_version: None,
            WindowsAgent.agent_build: None,
            WindowsAgent.agent_release_id: None,
            WindowsAgent.update_capable: False,
            WindowsAgent.update_request_id: None,
            WindowsAgent.update_release_id: None,
            WindowsAgent.update_version: None,
            WindowsAgent.update_build: None,
            WindowsAgent.update_status: None,
            WindowsAgent.update_error_code: None,
            WindowsAgent.update_requested_at: None,
            WindowsAgent.update_updated_at: None,
            WindowsAgent.update_offered_at: None,
            WindowsAgent.slot_capable: False,
            WindowsAgent.last_report_seconds: None,
            WindowsAgent.last_slot_result: None,
            WindowsAgent.last_slot_result_at: None,
        }, synchronize_session=False)
        if replaced != 1:
            db.rollback()
            raise HTTPException(status_code=409, detail="Agent identity already replaced")
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Agent identity already exists")
    return {"agent_id": agent_id, "agent_secret": agent_secret, "device_id": device.id, "report_path": "/api/agents/report"}


def _authenticated_agent(authorization: Optional[str], db: Session) -> WindowsAgent:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Agent authentication required")
    credential = authorization[7:].strip()
    if "." not in credential:
        raise HTTPException(status_code=401, detail="Invalid agent authentication")
    agent_id, _ = credential.split(".", 1)
    agent = db.query(WindowsAgent).filter(WindowsAgent.agent_id == agent_id).first()
    if not agent or agent.revoked_at is not None or not secrets.compare_digest(agent.secret_hash, _sha256(credential)):
        raise HTTPException(status_code=401, detail="Invalid or revoked agent")
    return agent


@router.get("/identity")
def get_agent_identity(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, str | int]:
    """Read-only installer preflight; revoked credentials are rejected.

    A failed preflight does not consume an installation token, advance the report
    sequence or change device inventory. Recovery still requires a fresh token
    through the normal enrollment endpoint.
    """
    agent = _authenticated_agent(authorization, db)
    device = db.get(Device, agent.device_id)
    if device is None:
        raise HTTPException(status_code=409, detail="Agent device binding is unavailable")
    return {
        "status": "active",
        "agent_id": agent.agent_id,
        "device_id": device.id,
        "platform": agent.platform or "windows",
        "primary_mac": device.mac_address,
        "last_sequence": agent.last_sequence,
    }


@router.get("/connection")
def agent_connection_info() -> dict[str, str | int]:
    """Credential-free compatibility probe used before changing an endpoint."""
    return {"service": "LanLens", "agent_api": 1}


@router.get("/{platform}/manifest")
def agent_update_manifest(platform: Literal["windows", "linux"], response: Response):
    response.headers["Cache-Control"] = "no-store"
    return get_agent_manifest(platform)


@router.get("/settings")
def get_agent_settings(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Read the central schedule without uploading inventory.

    A queued agent update is only handed out while fewer than the configured
    number of updates are running.
    """
    agent = _authenticated_agent(authorization, db)
    update = offer_agent_update(db, agent)
    return {
        "report_interval_minutes": agent.desired_report_interval_minutes,
        "schedule_mode": agent.desired_schedule_mode or "interval",
        "schedule_days": [int(day) for day in (agent.desired_schedule_days or "").split(",") if day != ""],
        "schedule_time": agent.desired_schedule_time,
        "reporting": agent_policy(load_settings(db)),
        "update": update,
    }


class AgentSlotRequest(BaseModel):
    reason: Literal["scheduled", "manual", "initial", "retry", "update"] = "scheduled"
    ip_addresses: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("ip_addresses")
    @classmethod
    def validate_ips(cls, values):
        return [str(ipaddress.ip_address(value)) for value in values]


class AgentSlotRelease(BaseModel):
    lease_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    result: Literal["failed", "cancelled"] = "failed"


@router.post("/report-slot")
def request_report_slot(
    payload: AgentSlotRequest,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ask before collecting inventory. The answer is either go, or when to ask again."""
    return request_slot(db, _authenticated_agent(authorization, db), payload.reason, payload.ip_addresses)


@router.post("/report-slot/release")
def release_report_slot(
    payload: AgentSlotRelease,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    return {"released": release_slot(db, _authenticated_agent(authorization, db), payload.lease_id, payload.result)}


@router.get("/overview")
def get_agent_overview(
    view: str = Query("all", max_length=32),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    search: str = Query("", max_length=200),
    platform: str = Query("", pattern="^(|windows|linux)$"),
    segment_id: Optional[int] = Query(None, ge=0),
    token_id: Optional[int] = Query(None, ge=1),
    include_ids: bool = False,
    sort: str = Query("", pattern=sort_pattern(*AGENT_COLUMNS)),
    direction: str = Query("asc", pattern=DIRECTION_PATTERN),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> dict[str, Any]:
    if view not in AGENT_VIEWS:
        raise HTTPException(status_code=400, detail="Unknown agent view")
    return overview(db, view, limit, offset=offset, search=search, platform=platform,
                    segment_id=segment_id, token_id=token_id, include_ids=include_ids,
                    sort=sort, direction=direction)


class AgentSelection(BaseModel):
    # Agent IDs, not device IDs: a delayed request must never change a
    # registration that replaced the one the operator saw.
    agent_ids: list[str] = Field(min_length=1, max_length=10000)


class AgentBulkSchedule(AgentSelection, AgentSchedule):
    pass


@router.post("/bulk/schedule")
def set_agent_schedules(payload: AgentBulkSchedule, db: Session = Depends(get_db),
                        _: User = Depends(get_current_user)) -> dict[str, int]:
    result = {"changed": 0, "local": 0, "unavailable": len(set(payload.agent_ids))}
    for agent in selected_agents(db, payload.agent_ids):
        if agent.revoked_at is not None:
            continue
        result["unavailable"] -= 1
        if agent.schedule_owner == "local":
            # Only the endpoint can hand its schedule back to LanLens.
            result["local"] += 1
            continue
        apply_schedule(agent, payload)
        result["changed"] += 1
    db.commit()
    return result


@router.post("/bulk/update")
def update_selected_agents(payload: AgentSelection, db: Session = Depends(get_db),
                           user: User = Depends(get_current_user)) -> dict[str, int]:
    """Queue the shipped bundle for the selection, including failed attempts.

    The gradual rollout and its limit apply as for all other updates.
    """
    releases = {platform: get_agent_manifest(platform)["release_id"] for platform in ("windows", "linux")}
    result = {"queued": 0, "current": 0, "active": 0, "manual": 0, "unavailable": len(set(payload.agent_ids))}
    for agent in selected_agents(db, payload.agent_ids):
        if agent.revoked_at is not None:
            continue
        release = releases.get(agent.platform or "")
        if agent.agent_release_id is not None and agent.agent_release_id == release:
            key = "current"
        elif release is None or not agent.update_capable:
            key = "manual"
        elif agent.update_status in ACTIVE_UPDATE_STATES:
            key = "active"
        elif queue_agent_update(db, agent, user.username):
            key = "queued"
        else:
            continue
        result["unavailable"] -= 1
        result[key] += 1
    db.commit()
    return result


@router.post("/bulk/revoke")
def revoke_selected_agents(payload: AgentSelection, db: Session = Depends(get_db),
                           _: User = Depends(get_session_user)) -> dict[str, int]:
    """Disable registrations; stored inventory and shared tokens are retained."""
    revoked = revoke_agents(db, payload.agent_ids)
    return {"revoked": revoked, "unavailable": len(set(payload.agent_ids)) - revoked}


class AgentRolloutRequest(BaseModel):
    platform: Optional[Literal["windows", "linux"]] = None
    segment_id: Optional[int] = None
    limit: Optional[int] = Field(default=None, ge=1, le=10000)
    retry_failed: bool = False


@router.post("/updates")
def request_agent_rollout(
    payload: AgentRolloutRequest, db: Session = Depends(get_db), user: User = Depends(get_current_user),
) -> dict[str, int]:
    """Queue the bundle shipped by this server for every outdated agent.

    Only the request is stored here. Agents receive it gradually, see
    ``offer_agent_update``. Agents whose last attempt at this exact bundle
    failed are skipped unless a retry is explicitly requested.
    """
    releases = {platform: get_agent_manifest(platform)["release_id"] for platform in ("windows", "linux")}
    locations = Locations(db.query(Segment).all()) if payload.segment_id is not None else None
    pairs = (db.query(WindowsAgent, Device.ip_address).join(Device, Device.id == WindowsAgent.device_id)
             .filter(WindowsAgent.revoked_at.is_(None)).order_by(WindowsAgent.id).all())
    result = {"queued": 0, "current": 0, "active": 0, "manual": 0, "failed_before": 0}
    for agent, ip_address in pairs:
        if payload.platform and agent.platform != payload.platform:
            continue
        if locations is not None and locations.find([ip_address]) != payload.segment_id:
            continue
        release = releases.get(agent.platform or "")
        if release is None or not agent.update_capable:
            result["manual"] += 1
        elif agent.agent_release_id == release:
            result["current"] += 1
        elif agent.update_status in ACTIVE_UPDATE_STATES:
            result["active"] += 1
        elif agent.update_status in {"failed", "rolled_back"} and agent.update_release_id == release and not payload.retry_failed:
            result["failed_before"] += 1
        elif (payload.limit is None or result["queued"] < payload.limit) and queue_agent_update(db, agent, user.username):
            result["queued"] += 1
    db.commit()
    return result


@router.post("/updates/cancel")
def cancel_agent_rollout(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict[str, int]:
    """Stop a rollout: withdraw requests no endpoint has received yet."""
    now = datetime.utcnow()
    cancelled = 0
    waiting = db.query(WindowsAgent).filter(
        WindowsAgent.update_status == "queued", WindowsAgent.update_offered_at.is_(None)).all()
    for agent in waiting:
        changed = db.query(WindowsAgent).filter(
            WindowsAgent.id == agent.id, WindowsAgent.update_request_id == agent.update_request_id,
            WindowsAgent.update_status == "queued", WindowsAgent.update_offered_at.is_(None),
        ).update({WindowsAgent.update_status: "cancelled", WindowsAgent.update_updated_at: now}, synchronize_session=False)
        if changed:
            cancelled += 1
            record_update_event(db, agent, f"Agent update cancelled by {user.username}", source="manual",
                                target=release_label(agent.update_version, agent.update_build))
    db.commit()
    return {"cancelled": cancelled}


@router.post("/update-status")
def record_agent_update_progress(
    payload: AgentUpdateProgress,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    agent = _authenticated_agent(authorization, db)
    if not agent.update_capable or agent.update_request_id != payload.request_id:
        raise HTTPException(status_code=409, detail="Update request is no longer current")
    if payload.status == "succeeded" and payload.agent_release_id != agent.update_release_id:
        raise HTTPException(status_code=409, detail="The running agent does not match the requested release")
    if payload.status == "succeeded" and payload.agent_version is not None and payload.agent_version != agent.update_version:
        raise HTTPException(status_code=409, detail="The agent version does not match the requested release")
    # Progress may skip steps after a network interruption, but a delayed
    # downloading/installing message must never revert a terminal result.
    if agent.update_status not in ACTIVE_UPDATE_STATES and agent.update_status != payload.status:
        raise HTTPException(status_code=409, detail="The update already has a terminal result")
    if agent.update_status == "installing" and payload.status == "downloading":
        raise HTTPException(status_code=409, detail="The update has already started installing")
    previous_status = agent.update_status
    values = {WindowsAgent.update_status: payload.status, WindowsAgent.update_updated_at: datetime.utcnow(),
              WindowsAgent.update_error_code: payload.error_code if payload.status in {"failed", "rolled_back"} else None}
    if payload.status in {"succeeded", "rolled_back"}:
        for field in ("agent_version", "agent_build", "agent_release_id"):
            value = getattr(payload, field)
            if value is not None:
                values[getattr(WindowsAgent, field)] = value
    if payload.status == "succeeded":
        # Older completion clients may omit the display metadata. The queued
        # target is authoritative for the verified release; do not retain the
        # previous version while displaying an update as successful.
        values[WindowsAgent.agent_version] = payload.agent_version or agent.update_version
        values[WindowsAgent.agent_build] = payload.agent_build or agent.update_build
    changed = db.query(WindowsAgent).filter(
        WindowsAgent.id == agent.id, WindowsAgent.agent_id == agent.agent_id, WindowsAgent.revoked_at.is_(None),
        WindowsAgent.update_request_id == payload.request_id, WindowsAgent.update_status == previous_status,
    ).update(values, synchronize_session=False)
    if changed != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Update state changed concurrently")
    if payload.status != previous_status:
        target = release_label(agent.update_version, agent.update_build)
        messages = {"downloading": f"Agent update to {target} is downloading",
                    "installing": f"Agent update to {target} is being installed",
                    "succeeded": f"Agent update to {target} installed",
                    "failed": f"Agent update to {target} failed ({payload.error_code or 'no details reported'})",
                    "rolled_back": f"Agent update to {target} failed ({payload.error_code or 'no details reported'}); previous version restored"}
        record_update_event(db, agent, messages[payload.status], source=f"lanlens_{agent.platform or 'windows'}_agent", target=target)
    db.commit()
    return {"status": "recorded"}


@router.post("/unenroll")
def unenroll_agent(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)):
    agent = _authenticated_agent(authorization, db)
    now = datetime.utcnow()
    changed = db.query(WindowsAgent).filter(WindowsAgent.id == agent.id,
        WindowsAgent.agent_id == agent.agent_id, WindowsAgent.revoked_at.is_(None)).update(
        {WindowsAgent.revoked_at: now}, synchronize_session=False)
    if changed != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Agent identity changed")
    if agent.enrollment_token_id:
        # Removing one fleet endpoint must not invalidate the shared installer
        # credential for the other endpoints.
        db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.id == agent.enrollment_token_id,
            AgentEnrollmentToken.reusable.is_(False), AgentEnrollmentToken.revoked_at.is_(None)).update(
                {AgentEnrollmentToken.revoked_at: now}, synchronize_session=False)
    db.add(DeviceChangeEvent(device_id=agent.device_id, event_type="agent_unenrolled",
        source=f"lanlens_{agent.platform or 'windows'}_agent", message="Agent registration revoked by local uninstall"))
    db.commit()
    return {"status": "revoked"}


@router.post("/report", response_model=AgentReportResponse)
def report_agent_inventory(
    payload: AgentReportRequest,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    agent = _authenticated_agent(authorization, db)
    if payload.sequence <= agent.last_sequence:
        raise HTTPException(status_code=409, detail="Stale or replayed agent report")
    device = db.get(Device, agent.device_id)
    if device is None or device.mac_address != _normalise_mac(payload.primary_mac):
        raise HTTPException(status_code=409, detail="Agent identity does not match the reported device")
    if agent.platform is not None and agent.platform != payload.platform:
        raise HTTPException(status_code=409, detail="Agent platform does not match enrollment")
    now = datetime.utcnow()
    if agent.last_seen_at and now - agent.last_seen_at < _MIN_REPORT_INTERVAL:
        raise HTTPException(status_code=429, detail="Agent reporting too frequently")
    # Compare-and-set guards against concurrent reports and concurrent revocation.
    observed_schedule = {
        WindowsAgent.schedule_owner: payload.schedule_owner,
        WindowsAgent.effective_report_interval_minutes: payload.effective_report_interval_minutes,
        WindowsAgent.effective_schedule_mode: payload.effective_schedule_mode,
        WindowsAgent.effective_schedule_days: ",".join(str(day) for day in sorted(payload.effective_schedule_days or [])) if payload.schedule_owner else None,
        WindowsAgent.effective_schedule_time: payload.effective_schedule_time,
        WindowsAgent.schedule_timezone: payload.schedule_timezone,
        WindowsAgent.agent_version: payload.agent_version,
        WindowsAgent.agent_build: payload.agent_build,
        WindowsAgent.agent_release_id: payload.agent_release_id,
        WindowsAgent.update_capable: payload.update_capable,
    }
    update_observation = {}
    # A successful inventory from the requested bundle also acknowledges the
    # update when the separate completion POST was lost during restart. Apply
    # this through its own request-bound CAS below: another operator request
    # may have replaced the one seen by this report's initial authentication.
    if (agent.update_request_id and payload.agent_release_id == agent.update_release_id and payload.agent_release_id
            and payload.agent_version == agent.update_version):
        update_observation = {WindowsAgent.update_status: "succeeded", WindowsAgent.update_error_code: None,
                              WindowsAgent.update_updated_at: now}
    elif agent.update_status in ACTIVE_UPDATE_STATES and not payload.update_capable:
        update_observation = {WindowsAgent.update_status: "failed", WindowsAgent.update_error_code: "unsupported",
                              WindowsAgent.update_updated_at: now}
    updated = db.query(WindowsAgent).filter(
        WindowsAgent.id == agent.id, WindowsAgent.agent_id == agent.agent_id,
        WindowsAgent.revoked_at.is_(None), WindowsAgent.last_sequence == agent.last_sequence,
    ).update({WindowsAgent.last_sequence: payload.sequence, WindowsAgent.last_seen_at: now,
              WindowsAgent.platform: payload.platform, **observed_schedule}, synchronize_session=False)
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Agent identity or sequence changed")
    if update_observation:
        observed = db.query(WindowsAgent).filter(
            WindowsAgent.id == agent.id, WindowsAgent.agent_id == agent.agent_id,
            WindowsAgent.revoked_at.is_(None), WindowsAgent.last_sequence == payload.sequence,
            WindowsAgent.update_request_id == agent.update_request_id,
            WindowsAgent.update_release_id == agent.update_release_id,
            WindowsAgent.update_status == agent.update_status,
        ).update(update_observation, synchronize_session=False)
        if observed and agent.update_status != update_observation[WindowsAgent.update_status]:
            target = release_label(agent.update_version, agent.update_build)
            record_update_event(
                db, agent, f"Agent update to {target} confirmed by an inventory report"
                if update_observation[WindowsAgent.update_status] == "succeeded"
                else f"Agent update to {target} failed (unsupported)",
                source=f"lanlens_{payload.platform}_agent", target=target)
    complete_slot(db, agent.id, now)
    previous_identity = {field: getattr(device, field) for field in ("hostname", "ip_address", "os_info", "kernel_version")}
    device = _find_or_create_device(payload, db)
    identity_changes = [f"device/{field}" for field, old in previous_identity.items() if getattr(device, field) != old]
    run = DeepScanRun(
        device_id=device.id, profile=f"{payload.platform}_agent", status="done", triggered_by="agent",
        finished_at=datetime.utcnow(),
    )
    db.add(run)
    db.flush()
    source = f"lanlens_{payload.platform}_agent"
    findings = [
        DeepScanFinding(device_id=device.id, run_id=run.id, finding_type="os", key="operating_system",
                        value_json=json.dumps({"name": payload.os_info, "kernel": payload.kernel_version}), source=source),
    ]
    if payload.software_collected:
        findings.append(DeepScanFinding(device_id=device.id, run_id=run.id, finding_type="software", key="installed_software",
                                       value_json=json.dumps(payload.software), source=source))
    seen = {("os", "operating_system"), ("software", "installed_software")}
    for finding in payload.findings:
        identity = (finding.finding_type, finding.key)
        if identity in seen:
            continue
        # Windows Agents before build 20261217.0008 send umlauts in the wrong code page.
        value = repair_value(finding.value) if payload.platform == "windows" else finding.value
        if finding.finding_type == PATCH_FINDING_TYPE:
            # Agents send raw apt/rpm text or Windows Update JSON. Only the
            # known key is accepted, and only once it parses; otherwise the
            # previous patch history is retained.
            if finding.key != PATCH_FINDING_KEY:
                continue
            value = normalize_patch_history(value)
            if value is None:
                continue
        if finding.finding_type == CERTIFICATE_FINDING_TYPE:
            # Public certificates only; parsed here, so both agents agree.
            value = normalize_certificates(value) if finding.key == CERTIFICATE_FINDING_KEY else None
            if value is None:
                continue
            retain_unreadable(db, device.id, value)
        seen.add(identity)
        findings.append(DeepScanFinding(
            device_id=device.id, run_id=run.id, finding_type=finding.finding_type,
            key=finding.key, value_json=json.dumps(value), source=source,
        ))
    db.add_all(findings)
    # Outbound hypervisor observations use the same reconciliation contract as
    # SSH. Only identity fields from supported collectors are admitted; agent
    # input never becomes a remote command or creates a guest device by itself.
    if payload.platform == "linux":
        _reconcile_agent_guests(db, device.id, run.id, payload.findings)
    run.summary_json = json.dumps({
        "software_count": len(payload.software), "finding_count": len(findings),
        "software_collected": payload.software_collected,
        "transport": "outbound_agent", "platform": payload.platform,
    })
    changed = record_inventory_changes(db, run, f"{payload.platform}_agent", source)
    for field, before in previous_identity.items():
        after = getattr(device, field)
        if before != after:
            db.add(DeviceChangeEvent(device_id=device.id, event_type="inventory_finding_changed",
                field_name=field, old_value=before, new_value=after, source=source,
                message=f"Scan #{run.id}: device field updated"))
    changed.extend(identity_changes)
    # Existing installations may already have accepted reports but no timeline
    # entries from older builds. Record the next report once, even if identical.
    recorded = (db.query(DeviceChangeEvent.id).filter_by(device_id=device.id,
                source=source, event_type="agent_inventory_received").first())
    if not recorded or changed:
        message = ("First recorded inventory report accepted" if not recorded else "Agent inventory changed")
        software_status = f"{len(payload.software)} applications" if payload.software_collected else "software collector unavailable"
        message += f"; scan #{run.id}; {len(findings)} findings; {software_status}"
        if changed:
            message += "; changed: " + ", ".join(changed[:20])[:1000]
        db.add(DeviceChangeEvent(device_id=device.id, event_type="agent_inventory_received",
                                 source=source, message=message, created_at=now))
    db.commit()
    update = offer_agent_update(db, agent)
    return {"status": "accepted", "device_id": device.id, "run_id": run.id,
            "finding_count": len(findings), "software_count": len(payload.software), "changed_count": len(changed),
            "report_interval_minutes": agent.desired_report_interval_minutes,
            "schedule_mode": agent.desired_schedule_mode,
            "schedule_days": [int(day) for day in (agent.desired_schedule_days or "").split(",") if day != ""],
            "schedule_time": agent.desired_schedule_time,
            "update": update}


def _reconcile_agent_guests(db: Session, device_id: int, run_id: int, findings: list[AgentFinding]) -> None:
    from ..services.deep_scanner import _parse_hypervisor_guests, _reconcile_vm_guests

    guests = []
    supported = {"proxmox_qemu", "proxmox_ct", "proxmox_qemu_configs", "proxmox_ct_configs"}
    for finding in findings:
        if finding.finding_type != "hypervisor":
            continue
        if finding.key in supported and isinstance(finding.value, str):
            guests.extend(_parse_hypervisor_guests(finding.key, finding.value, None))
        elif finding.key == "libvirt_guests" and isinstance(finding.value, list):
            guests.extend(finding.value[:512])
    # Match only reported MACs. Unresolved names remain inventory findings, and
    # an agent cannot attach a guest merely by claiming a reused IP address.
    safe_guests = []
    for guest in guests[:2048]:
        if not isinstance(guest, dict):
            continue
        name, mac = guest.get("name"), guest.get("mac")
        if not isinstance(name, str) or not name.strip() or not isinstance(mac, str):
            continue
        mac = _normalise_mac(mac)
        if not mac or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
            continue
        safe_guests.append({"name": name.strip()[:255], "mac": mac, "ip": None})
    if safe_guests:
        macs = {guest["mac"] for guest in safe_guests}
        devices = db.query(Device.id, Device.mac_address).filter(
            Device.id != device_id, func.upper(Device.mac_address).in_(macs),
        ).all()
        by_mac = {mac.upper(): identifier for identifier, mac in devices}
        manual = {identifier for (identifier,) in db.query(DeviceHostRelationship.child_device_id).filter(
            DeviceHostRelationship.match_source == "manual",
            DeviceHostRelationship.child_device_id.in_({identifier for identifier, _ in devices}),
        ).all()}
        grouped = {}
        for guest in safe_guests:
            grouped.setdefault(guest["name"].casefold(), []).append(guest)
        confirmed = []
        for observations in grouped.values():
            matches = {by_mac[item["mac"]] for item in observations if item["mac"] in by_mac}
            if len(matches) != 1 or matches & manual:
                continue
            confirmed.append(next(item for item in observations if item["mac"] in by_mac))
        if confirmed:
            _reconcile_vm_guests(db, device_id, run_id, confirmed)


@router.get("/windows/uninstall.ps1", response_class=PlainTextResponse)
def windows_uninstall_script() -> PlainTextResponse:
    return FileResponse(_ASSET_DIR / "uninstall.ps1", media_type="text/plain; charset=utf-8")


@router.get("/windows/install.ps1", response_class=PlainTextResponse)
def windows_install_script() -> PlainTextResponse:
    return FileResponse(_ASSET_DIR / "install.ps1", media_type="text/plain; charset=utf-8")


@router.get("/windows/LanLensAgent.cs", response_class=PlainTextResponse)
def windows_agent_source() -> PlainTextResponse:
    return FileResponse(_ASSET_DIR / "LanLensAgent.cs", media_type="text/plain; charset=utf-8")


@router.get("/windows/LanLensAgentTray.cs", response_class=PlainTextResponse)
def windows_agent_tray_source() -> PlainTextResponse:
    return FileResponse(_ASSET_DIR / "LanLensAgentTray.cs", media_type="text/plain; charset=utf-8")


@router.get("/windows/LanLensAgent.ico")
def windows_agent_icon() -> FileResponse:
    return FileResponse(_ASSET_DIR / "LanLensAgent.ico", media_type="image/x-icon")


@router.get("/linux/install.sh", response_class=PlainTextResponse)
def linux_install_script() -> PlainTextResponse:
    asset_dir = Path(__file__).resolve().parents[1] / "assets" / "linux_agent"
    return FileResponse(asset_dir / "install.sh", media_type="text/plain; charset=utf-8")


@router.get("/linux/lanlens-agent.py", response_class=PlainTextResponse)
def linux_agent_source() -> PlainTextResponse:
    asset_dir = Path(__file__).resolve().parents[1] / "assets" / "linux_agent"
    return FileResponse(asset_dir / "lanlens-agent.py", media_type="text/plain; charset=utf-8")

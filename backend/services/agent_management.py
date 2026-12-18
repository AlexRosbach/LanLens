"""Changes to registered agents, shared by the device page and bulk actions."""
from datetime import datetime
from typing import Iterable, Iterator, Literal, Optional

from pydantic import BaseModel, Field, model_validator
from sqlalchemy.orm import Session

from ..models import AgentEnrollmentToken, DeviceChangeEvent, WindowsAgent

CHUNK = 500  # stays below the bind-parameter limit of every supported database


class AgentSchedule(BaseModel):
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


def apply_schedule(agent: WindowsAgent, data: AgentSchedule) -> None:
    """Store the central schedule. The caller checks eligibility and commits."""
    weekly = data.schedule_mode == "weekly"
    agent.desired_report_interval_minutes = data.report_interval_minutes
    agent.desired_schedule_mode = data.schedule_mode
    agent.desired_schedule_days = ",".join(str(day) for day in sorted(data.schedule_days)) if weekly else None
    agent.desired_schedule_time = data.schedule_time if weekly else None


def schedule_days(value: Optional[str]) -> list[int]:
    return [int(day) for day in (value or "").split(",") if day.strip().isdigit()]


def revoke_agent(db: Session, agent: WindowsAgent, agent_id: str) -> bool:
    """Disable exactly this registration and commit. False if it changed meanwhile."""
    now = datetime.utcnow()
    device_id = agent.device_id
    if agent.enrollment_token_id is not None:
        # Keep the token-before-agent lock order used by enrollment. Shared
        # rollout tokens remain valid for the other fleet endpoints.
        db.query(AgentEnrollmentToken).filter(
            AgentEnrollmentToken.id == agent.enrollment_token_id,
            AgentEnrollmentToken.reusable.is_(False),
            AgentEnrollmentToken.revoked_at.is_(None),
        ).update({AgentEnrollmentToken.revoked_at: now}, synchronize_session=False)
    changed = db.query(WindowsAgent).filter(
        WindowsAgent.id == agent.id, WindowsAgent.agent_id == agent_id,
        WindowsAgent.revoked_at.is_(None),
    ).update({WindowsAgent.revoked_at: now}, synchronize_session=False)
    if changed != 1:
        db.rollback()
        return False
    db.add(DeviceChangeEvent(
        device_id=device_id, event_type="agent_revoked", source="manual",
        message="Agent registration revoked centrally; stored inventory retained",
    ))
    db.commit()
    return True


def revoke_agents(db: Session, agent_ids: Iterable[str]) -> int:
    """Short transactions: agents keep reporting while a large selection is disabled."""
    count = 0
    for agent_id in dict.fromkeys(agent_ids):
        agent = db.query(WindowsAgent).filter(WindowsAgent.agent_id == agent_id, WindowsAgent.revoked_at.is_(None)).first()
        if agent is not None and revoke_agent(db, agent, agent_id):
            count += 1
    return count


def selected_agents(db: Session, agent_ids: Iterable[str]) -> Iterator[WindowsAgent]:
    """Registrations by agent ID, so a replaced registration is never touched."""
    unique = list(dict.fromkeys(agent_ids))
    for start in range(0, len(unique), CHUNK):
        yield from (db.query(WindowsAgent).filter(WindowsAgent.agent_id.in_(unique[start:start + CHUNK]))
                    .order_by(WindowsAgent.id).all())

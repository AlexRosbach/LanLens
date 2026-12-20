"""Staggered agent reporting (#196).

Agents keep their configured schedule. Before collecting inventory a due agent
asks for a report slot. LanLens grants a limited number of slots, overall and
per location, and tells everyone else when to ask again. The queue lives in the
database, so a LanLens restart neither loses an agent nor causes a new rush.

Slots are granted under one process lock. LanLens deliberately runs a single
API worker (see scripts/entrypoint.sh), therefore that lock covers every request.
"""
from __future__ import annotations

import ipaddress
import math
import random
import secrets
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from ..models import AgentReportSlot, Device, Segment, Setting, WindowsAgent
from .agent_management import schedule_days
from .agent_updates import ACTIVE_UPDATE_STATES, get_agent_manifest, pending_agent_update
from .sorting import sort_rows

REASON_PRIORITY = {"manual": 2, "initial": 2, "scheduled": 0, "retry": 0, "update": 0}
DEFAULT_REPORT_SECONDS = 60
MIN_RETRY_SECONDS = 10
MAX_RETRY_SECONDS = 300
# A waiting agent that misses its next request by this much is offline. It keeps
# its place, but no longer holds back the agents behind it.
STALE_SECONDS = 120
# A free slot is kept for agents further ahead whose next request is this close.
RESERVE_SECONDS = 15
FORGET_AFTER = timedelta(hours=24)
UPDATE_OFFER_VALID = timedelta(minutes=10)
UPDATE_RUN_VALID = timedelta(minutes=30)

_slot_lock = threading.Lock()
_update_lock = threading.Lock()


@dataclass(frozen=True)
class ReportingSettings:
    enabled: bool = True
    max_overall: int = 4
    max_per_location: int = 2
    start_delay_seconds: int = 30
    lease_minutes: int = 15
    max_retry_minutes: int = 30
    max_parallel_updates: int = 10


# field -> (settings key, minimum, maximum)
SETTING_FIELDS: dict[str, tuple[str, int, int]] = {
    "max_overall": ("agent_reports_max_overall", 1, 200),
    "max_per_location": ("agent_reports_max_per_location", 1, 200),
    "start_delay_seconds": ("agent_reports_start_delay_seconds", 0, 600),
    "lease_minutes": ("agent_reports_lease_minutes", 5, 60),
    "max_retry_minutes": ("agent_reports_max_retry_minutes", 5, 240),
    "max_parallel_updates": ("agent_updates_max_parallel", 1, 200),
}
ENABLED_KEY = "agent_reports_staggered"


def load_settings(db: Session) -> ReportingSettings:
    keys = [ENABLED_KEY, *(entry[0] for entry in SETTING_FIELDS.values())]
    stored = {row.key: row.value for row in db.query(Setting.key, Setting.value).filter(Setting.key.in_(keys))}
    defaults = ReportingSettings()
    values: dict[str, Any] = {"enabled": stored.get(ENABLED_KEY, "true") != "false"}
    for field, (key, minimum, maximum) in SETTING_FIELDS.items():
        try:
            values[field] = min(maximum, max(minimum, int(stored[key])))
        except (KeyError, TypeError, ValueError):
            values[field] = getattr(defaults, field)
    return ReportingSettings(**values)


def save_settings(db: Session, value: ReportingSettings) -> None:
    now = datetime.utcnow()
    pairs = {ENABLED_KEY: "true" if value.enabled else "false"}
    pairs.update({key: str(getattr(value, field)) for field, (key, _, _) in SETTING_FIELDS.items()})
    for key, stored in pairs.items():
        row = db.get(Setting, key)
        if row is None:
            db.add(Setting(key=key, value=stored, updated_at=now))
        else:
            row.value, row.updated_at = stored, now


def agent_policy(value: ReportingSettings) -> dict[str, int]:
    """Values an endpoint needs locally; delivered with its settings request."""
    return {"start_delay_seconds": value.start_delay_seconds if value.enabled else 0,
            "max_retry_seconds": value.max_retry_minutes * 60}


# ── Locations ───────────────────────────────────────────────────────────────

class Locations:
    """Resolve an agent address to a segment; the smallest matching range wins."""

    def __init__(self, segments: Iterable[Segment]):
        self.names: dict[Optional[int], Optional[str]] = {None: None}
        self.limits: dict[Optional[int], Optional[int]] = {None: None}
        self._ranges: list[tuple[int, int, int, int]] = []
        for segment in segments:
            self.names[segment.id] = segment.name
            self.limits[segment.id] = segment.agent_report_limit
            try:
                start, end = int(ipaddress.IPv4Address(segment.ip_start)), int(ipaddress.IPv4Address(segment.ip_end))
            except ValueError:
                continue
            self._ranges.append((end - start, segment.id, start, end))
        self._ranges.sort()

    def find(self, addresses: Iterable[Optional[str]]) -> Optional[int]:
        for address in addresses:
            try:
                number = int(ipaddress.IPv4Address(address or ""))
            except ValueError:
                continue
            for _, segment_id, start, end in self._ranges:
                if start <= number <= end:
                    return segment_id
        return None

    def limit(self, segment_id: Optional[int], settings: ReportingSettings) -> int:
        own = self.limits.get(segment_id)
        return own if own is not None else settings.max_per_location


# ── Queue ───────────────────────────────────────────────────────────────────

def average_report_seconds(db: Session) -> tuple[int, bool]:
    """Average of each agent's latest report; the flag is False without data."""
    value = db.query(func.avg(WindowsAgent.last_report_seconds)).filter(
        WindowsAgent.revoked_at.is_(None), WindowsAgent.last_report_seconds.isnot(None)).scalar()
    return (max(1, round(float(value))), True) if value is not None else (DEFAULT_REPORT_SECONDS, False)


def _cleanup(db: Session, now: datetime) -> None:
    """Free abandoned slots and forget agents that have been away for a day."""
    expired = [row.agent_row_id for row in db.query(AgentReportSlot.agent_row_id).filter(
        AgentReportSlot.state == "running", AgentReportSlot.lease_expires_at <= now)]
    for start in range(0, len(expired), 500):
        chunk = expired[start:start + 500]
        db.query(WindowsAgent).filter(WindowsAgent.id.in_(chunk)).update(
            {WindowsAgent.last_slot_result: "expired", WindowsAgent.last_slot_result_at: now}, synchronize_session=False)
        db.query(AgentReportSlot).filter(
            AgentReportSlot.agent_row_id.in_(chunk), AgentReportSlot.state == "running",
            AgentReportSlot.lease_expires_at <= now).delete(synchronize_session=False)
    db.query(AgentReportSlot).filter(
        AgentReportSlot.state == "waiting", AgentReportSlot.next_poll_at < now - FORGET_AFTER).delete(synchronize_session=False)


def _running(db: Session) -> Counter:
    rows = db.query(AgentReportSlot.segment_id, func.count(AgentReportSlot.id)).filter(
        AgentReportSlot.state == "running").group_by(AgentReportSlot.segment_id).all()
    return Counter({segment_id: count for segment_id, count in rows})


def _waiting(db: Session, now: datetime, include: Optional[int] = None) -> list[Any]:
    present = AgentReportSlot.next_poll_at >= now - timedelta(seconds=STALE_SECONDS)
    if include is not None:
        present = or_(present, AgentReportSlot.agent_row_id == include)
    return db.query(
        AgentReportSlot.id, AgentReportSlot.agent_row_id, AgentReportSlot.segment_id, AgentReportSlot.priority,
        AgentReportSlot.requested_at, AgentReportSlot.next_poll_at,
    ).filter(AgentReportSlot.state == "waiting", present).all()


def order_queue(rows: Iterable[Any], running: Counter) -> list[Any]:
    """First come, first served per location, alternating between locations.

    Counting running reports as places already used lets a small site take its
    turn while a large one is still working through hundreds of agents.
    """
    used = Counter(running)
    ranked = []
    for row in sorted(rows, key=lambda item: (-item.priority, item.requested_at, item.id)):
        ranked.append((-row.priority, used[row.segment_id], row.requested_at, row.id, row))
        used[row.segment_id] += 1
    return [entry[-1] for entry in sorted(ranked, key=lambda entry: entry[:-1])]


def _retry_seconds(position: int, location_position: int, overall: int, per_location: int, average: int) -> int:
    rounds = max(math.ceil(position / overall), math.ceil(location_position / per_location))
    if rounds <= 1:
        return MIN_RETRY_SECONDS + random.randint(0, 5)  # next in line; a slot may free up any moment
    # Return a little early: reports can be faster than their average.
    estimate = (rounds - 0.5) * average * 0.8
    return int(min(MAX_RETRY_SECONDS, max(MIN_RETRY_SECONDS, estimate)) * random.uniform(0.9, 1.1)) or MIN_RETRY_SECONDS


def request_slot(db: Session, agent: WindowsAgent, reason: str, ip_addresses: Iterable[str] = (),
                 now: Optional[datetime] = None) -> dict[str, Any]:
    """Grant a slot or tell the agent when to ask again."""
    agent_row_id, device_id = agent.id, agent.device_id
    addresses = list(ip_addresses)
    with _slot_lock:
        # Start a fresh snapshot: authentication ran before waiting for the lock.
        db.rollback()
        now = now or datetime.utcnow()
        settings = load_settings(db)
        db.query(WindowsAgent).filter(WindowsAgent.id == agent_row_id, WindowsAgent.slot_capable.is_(False)).update(
            {WindowsAgent.slot_capable: True}, synchronize_session=False)
        if not settings.enabled:
            db.query(AgentReportSlot).filter(AgentReportSlot.agent_row_id == agent_row_id).delete(synchronize_session=False)
            db.commit()
            return {"decision": "go", "lease_id": None, "lease_seconds": None}
        _cleanup(db, now)
        lease = timedelta(minutes=settings.lease_minutes)
        slot = db.query(AgentReportSlot).filter(AgentReportSlot.agent_row_id == agent_row_id).first()
        if slot is not None and slot.state == "running":
            # The previous answer was lost or the agent restarted: same slot.
            slot.lease_expires_at = now + lease
            result = {"decision": "go", "lease_id": slot.lease_id, "lease_seconds": int(lease.total_seconds())}
            db.commit()
            return result

        locations = Locations(db.query(Segment).all())
        if not addresses:
            addresses = [db.query(Device.ip_address).filter(Device.id == device_id).scalar()]
        segment_id = locations.find(addresses)
        if slot is None:
            slot = AgentReportSlot(agent_row_id=agent_row_id, state="waiting", requested_at=now, priority=0)
            db.add(slot)
        slot.segment_id, slot.reason = segment_id, reason
        slot.priority = max(slot.priority or 0, REASON_PRIORITY.get(reason, 0))
        slot.next_poll_at = now
        db.flush()

        running = _running(db)
        queue = order_queue(_waiting(db, now, include=agent_row_id), running)
        position = next(index for index, row in enumerate(queue) if row.agent_row_id == agent_row_id)
        free = settings.max_overall - sum(running.values())
        taken = Counter(running)
        window = timedelta(seconds=RESERVE_SECONDS)
        for row in queue[:position]:
            if free <= 0:
                break
            if now - window <= row.next_poll_at <= now + window and taken[row.segment_id] < locations.limit(row.segment_id, settings):
                taken[row.segment_id] += 1
                free -= 1
        limit = locations.limit(segment_id, settings)
        if free > 0 and taken[segment_id] < limit:
            slot.state, slot.lease_id = "running", secrets.token_hex(16)
            slot.granted_at, slot.lease_expires_at = now, now + lease
            result = {"decision": "go", "lease_id": slot.lease_id, "lease_seconds": int(lease.total_seconds())}
        else:
            same_location = sum(1 for row in queue[:position + 1] if row.segment_id == segment_id)
            average, _ = average_report_seconds(db)
            retry = _retry_seconds(position + 1, same_location, settings.max_overall, limit, average)
            slot.next_poll_at = now + timedelta(seconds=retry)
            result = {"decision": "wait", "retry_after_seconds": retry, "position": position + 1}
        db.commit()
        return result


def release_slot(db: Session, agent: WindowsAgent, lease_id: str, result: str, now: Optional[datetime] = None) -> bool:
    """Give a slot back early, for example after a failed collection."""
    released = db.query(AgentReportSlot).filter(
        AgentReportSlot.agent_row_id == agent.id, AgentReportSlot.state == "running",
        AgentReportSlot.lease_id == lease_id).delete(synchronize_session=False)
    if released:
        db.query(WindowsAgent).filter(WindowsAgent.id == agent.id).update(
            {WindowsAgent.last_slot_result: result, WindowsAgent.last_slot_result_at: now or datetime.utcnow()},
            synchronize_session=False)
    db.commit()
    return bool(released)


def complete_slot(db: Session, agent_row_id: int, now: datetime) -> None:
    """Free the slot of an accepted report; the caller commits with the report."""
    granted_at = db.query(AgentReportSlot.granted_at).filter(
        AgentReportSlot.agent_row_id == agent_row_id, AgentReportSlot.state == "running").scalar()
    values: dict[Any, Any] = {WindowsAgent.last_slot_result: "succeeded", WindowsAgent.last_slot_result_at: now}
    if granted_at is not None:
        values[WindowsAgent.last_report_seconds] = min(86400, max(1, round((now - granted_at).total_seconds())))
    db.query(AgentReportSlot).filter(AgentReportSlot.agent_row_id == agent_row_id).delete(synchronize_session=False)
    db.query(WindowsAgent).filter(WindowsAgent.id == agent_row_id).update(values, synchronize_session=False)


# ── Gradual updates ─────────────────────────────────────────────────────────

def offer_agent_update(db: Session, agent: WindowsAgent, now: Optional[datetime] = None) -> Optional[dict[str, str]]:
    """Hand out a queued update only while fewer than the allowed number run."""
    pending = pending_agent_update(agent)
    if pending is None or agent.update_status != "queued":
        return pending
    now = now or datetime.utcnow()
    if agent.update_offered_at is not None and agent.update_offered_at >= now - UPDATE_OFFER_VALID:
        return pending
    agent_row_id, request_id = agent.id, agent.update_request_id
    with _update_lock:
        db.rollback()
        limit = load_settings(db).max_parallel_updates
        active = db.query(func.count(WindowsAgent.id)).filter(
            WindowsAgent.id != agent_row_id, WindowsAgent.revoked_at.is_(None),
            or_(and_(WindowsAgent.update_status.in_(("downloading", "installing")),
                     WindowsAgent.update_updated_at >= now - UPDATE_RUN_VALID),
                and_(WindowsAgent.update_status == "queued",
                     WindowsAgent.update_offered_at >= now - UPDATE_OFFER_VALID))).scalar() or 0
        if active >= limit:
            return None
        offered = db.query(WindowsAgent).filter(
            WindowsAgent.id == agent_row_id, WindowsAgent.update_request_id == request_id,
            WindowsAgent.update_status == "queued").update({WindowsAgent.update_offered_at: now}, synchronize_session=False)
        db.commit()
        return pending if offered == 1 else None


# ── Overview ────────────────────────────────────────────────────────────────

def _interval_seconds(agent: WindowsAgent) -> int:
    """Shortest time between two scheduled reports of this agent."""
    local = agent.schedule_owner is not None
    mode = agent.effective_schedule_mode if local else agent.desired_schedule_mode
    if mode != "weekly":
        minutes = agent.effective_report_interval_minutes if local else agent.desired_report_interval_minutes
        return max(5, minutes or 60) * 60
    raw = agent.effective_schedule_days if local else agent.desired_schedule_days
    days = sorted({int(day) for day in (raw or "").split(",") if day.strip().isdigit()}) or [0]
    gaps = [later - earlier for earlier, later in zip(days, days[1:])] + [days[0] + 7 - days[-1]]
    return min(gaps) * 86400


AGENT_VIEWS = ("all", "waiting", "running", "failed", "outdated", "updating", "update_failed", "update_manual", "not_capable", "local", "revoked")


def _state_rank(item: dict[str, Any]) -> tuple[int, int]:
    """The state shown in the list, the most urgent first."""
    if item["revoked"]:
        rank = 7
    elif item["state"] == "failed":
        rank = 0
    elif item["update_status"] in ("failed", "rolled_back"):
        rank = 1
    elif item["update_status"] in ("queued", "downloading", "installing"):
        rank = 3
    elif item["state"] in ("running", "waiting"):
        rank = 4 if item["state"] == "running" else 5
    else:
        rank = 2 if item["outdated"] else 6
    return rank, item["position"] or 0


AGENT_COLUMNS = {
    "name": lambda item: item["name"],
    "segment_name": lambda item: item["segment_name"],
    "schedule": lambda item: (item["schedule"]["mode"], item["schedule"]["time"] or ""
                              if item["schedule"]["mode"] == "weekly" else item["schedule"]["interval_minutes"] or 0),
    "last_report_at": lambda item: item["last_report_at"],
    "version": lambda item: (item["version"], item["build"] or "") if item["version"] else None,
    "state": _state_rank,
}


def _schedule(agent: Any) -> dict[str, Any]:
    """The schedule in force, and whether a central change has not arrived yet."""
    desired = {"mode": agent.desired_schedule_mode or "interval", "interval_minutes": agent.desired_report_interval_minutes,
               "days": schedule_days(agent.desired_schedule_days), "time": agent.desired_schedule_time}
    if agent.schedule_owner is None or not agent.effective_schedule_mode:
        return {**desired, "pending": False}
    effective = {"mode": agent.effective_schedule_mode, "interval_minutes": agent.effective_report_interval_minutes,
                 "days": schedule_days(agent.effective_schedule_days), "time": agent.effective_schedule_time}
    if agent.schedule_owner == "local":
        return {**effective, "pending": False}
    fields = ("mode", "days", "time") if desired["mode"] == "weekly" else ("mode", "interval_minutes")
    return {**desired, "pending": any(desired[field] != effective[field] for field in fields)}


def overview(db: Session, view: str = "all", limit: Optional[int] = 100, now: Optional[datetime] = None, *, offset: int = 0,
             search: str = "", platform: str = "", segment_id: Optional[int] = None, token_id: Optional[int] = None,
             include_ids: bool = False, sort: str = "", direction: str = "asc") -> dict[str, Any]:
    """Fleet figures for all active agents, plus the filtered list.

    ``segment_id`` 0 selects agents without a segment, ``token_id`` the agents
    that enrolled with one installation token. Counters never depend
    on the filters.
    """
    term = search.strip().casefold()
    now = now or datetime.utcnow()
    settings = load_settings(db)
    locations = Locations(db.query(Segment).all())
    average, measured = average_report_seconds(db)
    releases = {platform: get_agent_manifest(platform) for platform in ("windows", "linux")}
    # Only the columns shown here: the page refreshes while thousands report.
    rows = (db.query(
        WindowsAgent.id, WindowsAgent.agent_id, WindowsAgent.device_id, WindowsAgent.platform, WindowsAgent.schedule_owner,
        WindowsAgent.effective_schedule_time, WindowsAgent.desired_schedule_time, WindowsAgent.revoked_at,
        WindowsAgent.enrollment_token_id, WindowsAgent.created_at,
        WindowsAgent.effective_schedule_mode, WindowsAgent.effective_report_interval_minutes, WindowsAgent.effective_schedule_days,
        WindowsAgent.desired_schedule_mode, WindowsAgent.desired_report_interval_minutes, WindowsAgent.desired_schedule_days,
        WindowsAgent.agent_version, WindowsAgent.agent_build, WindowsAgent.agent_release_id, WindowsAgent.update_capable,
        WindowsAgent.update_status, WindowsAgent.update_error_code, WindowsAgent.update_version,
        WindowsAgent.update_requested_at, WindowsAgent.update_updated_at, WindowsAgent.slot_capable,
        WindowsAgent.last_seen_at, WindowsAgent.last_report_seconds, WindowsAgent.last_slot_result, WindowsAgent.last_slot_result_at,
        Device.ip_address, Device.label, Device.hostname, Device.mac_address,
    ).join(Device, Device.id == WindowsAgent.device_id)
        .order_by(WindowsAgent.id).all())
    revoked = [row for row in rows if row.revoked_at is not None]
    rows = [row for row in rows if row.revoked_at is None]
    slots = {slot.agent_row_id: slot for slot in db.query(AgentReportSlot).all()
             if slot.state == "waiting" or slot.lease_expires_at is None or slot.lease_expires_at > now}
    running = Counter(slot.segment_id for slot in slots.values() if slot.state == "running")
    present = [slot for slot in slots.values() if slot.state == "waiting" and slot.next_poll_at is not None
               and slot.next_poll_at >= now - timedelta(seconds=STALE_SECONDS)]
    positions: dict[int, int] = {}
    expected: dict[int, int] = {}  # estimated seconds until the report starts
    ahead = Counter()
    for index, row in enumerate(order_queue(present, running), start=1):
        ahead[row.segment_id] += 1
        rounds = max(math.ceil(index / settings.max_overall),
                     math.ceil(ahead[row.segment_id] / locations.limit(row.segment_id, settings)))
        positions[row.agent_row_id], expected[row.agent_row_id] = index, round((rounds - 0.5) * average)

    per_location: dict[Optional[int], dict[str, Any]] = {}
    counts, updates, versions = Counter(), Counter(), Counter()
    items: list[dict[str, Any]] = []

    def listed(agent: Any, location: Optional[int]) -> bool:
        return ((not platform or agent.platform == platform)
                and (segment_id is None or (location or 0) == segment_id)
                and (token_id is None or agent.enrollment_token_id == token_id)
                and (not term or any(term in str(value or "").casefold() for value in (
                    agent.label, agent.hostname, agent.ip_address, agent.mac_address, agent.agent_version, agent.agent_build))))

    def identity(agent: Any, location: Optional[int]) -> dict[str, Any]:
        return {
            "agent_id": agent.agent_id, "device_id": agent.device_id, "ip_address": agent.ip_address,
            "name": agent.label or agent.hostname or agent.ip_address or agent.mac_address, "platform": agent.platform,
            "segment_id": location, "segment_name": locations.names[location], "revoked": agent.revoked_at is not None,
            "schedule_owner": agent.schedule_owner, "schedule": _schedule(agent), "last_report_at": agent.last_seen_at, "enrolled_at": agent.created_at,
            "version": agent.agent_version, "build": agent.agent_build, "update_capable": bool(agent.update_capable),
        }

    if view == "revoked":
        for agent in revoked:
            location = locations.find([agent.ip_address])
            if listed(agent, location):
                items.append({**identity(agent, location), "state": "revoked", "position": None, "last_report_seconds": None,
                              "slot_capable": bool(agent.slot_capable), "outdated": False, "update_status": None,
                              "update_error": None, "update_target": None, "update_updated_at": None})
    for agent in rows:
        slot = slots.get(agent.id)
        location = slot.segment_id if slot is not None else locations.find([agent.ip_address])
        if location not in locations.names:
            location = None  # the segment was deleted while the agent waited
        entry = per_location.setdefault(location, {
            "segment_id": location, "name": locations.names[location], "own_limit": locations.limits[location],
            "agents": 0, "running": 0, "waiting": 0, "reports_per_second": 0.0})
        entry["agents"] += 1
        entry["reports_per_second"] += 1 / _interval_seconds(agent)
        report_state = "idle"
        if slot is not None and slot.state == "running":
            report_state = "running"
        elif agent.id in positions:
            report_state = "waiting"
        elif agent.last_slot_result in ("failed", "expired"):
            report_state = "failed"
        if report_state in ("running", "waiting"):
            entry[report_state] += 1
        counts[report_state] += 1
        release = releases.get(agent.platform or "")
        outdated = bool(release and agent.agent_release_id != release["release_id"])
        tags = {report_state}
        if not agent.slot_capable:
            tags.add("not_capable")
            counts["not_capable"] += 1
        if outdated:
            tags.add("outdated")
            updates["outdated"] += 1
            if not agent.update_capable:
                updates["manual"] += 1
                tags.add("update_manual")
        if agent.schedule_owner == "local":
            tags.add("local")
        if agent.update_status in ACTIVE_UPDATE_STATES:
            tags.add("updating")
        if agent.update_status in ("failed", "rolled_back"):
            tags.add("update_failed")
        if agent.update_status:
            updates[agent.update_status] += 1
        versions[(agent.platform or "unknown", agent.agent_version or "", agent.agent_build or "")] += 1
        if (view == "all" or view in tags) and listed(agent, location):
            items.append({
                **identity(agent, location),
                "state": report_state, "position": positions.get(agent.id),
                "expected_seconds": expected.get(agent.id), "reason": slot.reason if slot is not None else None,
                "since": (slot.granted_at if slot.state == "running" else slot.requested_at) if slot is not None else None,
                "last_report_seconds": agent.last_report_seconds,
                "last_result": agent.last_slot_result, "last_result_at": agent.last_slot_result_at,
                "slot_capable": bool(agent.slot_capable), "outdated": outdated, "update_status": agent.update_status,
                "update_error": agent.update_error_code, "update_target": agent.update_version,
                "update_requested_at": agent.update_requested_at, "update_updated_at": agent.update_updated_at,
            })
    order = {"running": 0, "waiting": 1, "failed": 2, "idle": 3, "revoked": 4}
    # The full list stays in place while agents report; the queue views follow the queue.
    by_queue = view in ("waiting", "running", "failed")
    items.sort(key=lambda item: ((order[item["state"]], item["position"] or 0) if by_queue else (0, 0), (item["name"] or "").lower(), item["device_id"]))
    items = sort_rows(items, sort, direction, AGENT_COLUMNS)
    return {
        "agents": len(rows), "expected_end_seconds": max(expected.values()) + average if expected else None,
        "average_report_seconds": average, "average_measured": measured,
        "counts": {key: counts[key] for key in ("running", "waiting", "failed", "not_capable")},
        "updates": {key: updates[key] for key in ("outdated", "manual", "queued", "downloading", "installing",
                                                  "succeeded", "failed", "rolled_back")},
        "versions": [{"platform": key[0], "version": key[1] or None, "build": key[2] or None, "agents": count}
                     for key, count in versions.most_common(20)],
        "available": {platform: {"version": release["version"], "build": release["build"]}
                      for platform, release in releases.items()},
        "locations": sorted(per_location.values(), key=lambda entry: (entry["segment_id"] is None, entry["name"] or "")),
        "revoked": len(revoked), "items": items[offset:] if limit is None else items[offset:offset + limit], "item_total": len(items),
        **({"matching_ids": [item["agent_id"] for item in items]} if include_ids else {}), "settings": settings.__dict__,
    }

"""Staggered agent reports and gradual updates (#196)."""
import heapq
import os
import random
import threading
import time
import warnings
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest

os.environ.setdefault("SECRET_KEY", "agent-queue-tests-only-not-a-production-secret")

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import AgentReportSlot, Device, DeviceChangeEvent, Segment, Setting, User, WindowsAgent
from backend.routers import agents, deep_scan, segments, settings
from backend.services import agent_queue
from backend.services.access_control import role_allows
from backend.services.agent_updates import get_agent_manifest

NOW = datetime(2026, 12, 17, 5, 0, 0)


def add_agent(db, index, ip="10.0.0.1", **values):
    device = Device(mac_address="02:00:%02X:%02X:%02X:%02X" % tuple(index.to_bytes(4, "big")), hostname=f"server-{index}", ip_address=ip)
    db.add(device)
    db.flush()
    raw = f"agent-{index}.secret-{index}"
    agent = WindowsAgent(agent_id=f"agent-{index}", device_id=device.id, secret_hash=agents._sha256(raw), platform="linux",
                         desired_schedule_mode="weekly", desired_schedule_days="0,1,2,3,4,5,6", desired_schedule_time="05:00", **values)
    db.add(agent)
    db.commit()
    return agent.id


@pytest.fixture
def api():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)

    def database():
        with sessions() as db:
            yield db
    app = FastAPI()
    for router in (agents.router, deep_scan.router, settings.router, segments.router):
        app.include_router(router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: User(username="fixture-admin", role="admin")
    with TestClient(app) as client:
        yield client, sessions
    engine.dispose()


def limits(db, **values):
    agent_queue.save_settings(db, agent_queue.ReportingSettings(**values))
    db.commit()


def ask(sessions, agent_id, now=NOW, reason="scheduled", ips=()):
    with sessions() as db:
        return agent_queue.request_slot(db, db.get(WindowsAgent, agent_id), reason, ips, now)


def auth(index):
    return {"Authorization": f"Bearer agent-{index}.secret-{index}"}


def report(client, index, sequence=1):
    return client.post("/api/agents/report", headers=auth(index), json={
        "hostname": f"server-{index}", "primary_mac": "02:00:%02X:%02X:%02X:%02X" % tuple(index.to_bytes(4, "big")),
        "platform": "linux", "sequence": sequence})


def test_http_slot_is_freed_by_the_accepted_report_and_shown_in_the_overview(api):
    client, sessions = api
    with sessions() as db:
        limits(db, max_overall=1, max_per_location=1)
        for index in (1, 2):
            add_agent(db, index)
    assert client.post("/api/agents/report-slot", json={}).status_code == 401
    first = client.post("/api/agents/report-slot", headers=auth(1), json={"reason": "scheduled", "ip_addresses": ["10.0.0.1"]}).json()
    assert first["decision"] == "go" and first["lease_seconds"] == 900
    # A lost answer returns the same slot instead of occupying a second one.
    assert client.post("/api/agents/report-slot", headers=auth(1), json={}).json()["lease_id"] == first["lease_id"]
    second = client.post("/api/agents/report-slot", headers=auth(2), json={}).json()
    assert second["decision"] == "wait" and second["position"] == 1 and 10 <= second["retry_after_seconds"] <= 300
    view = client.get("/api/agents/overview").json()
    assert view["counts"] == {"running": 1, "waiting": 1, "failed": 0, "not_capable": 0}
    assert [(item["name"], item["state"], item["position"]) for item in view["items"]] == [("server-1", "running", None), ("server-2", "waiting", 1)]
    assert view["average_measured"] is False
    assert view["items"][1]["expected_seconds"] == 30 and view["expected_end_seconds"] == 90
    assert report(client, 1).status_code == 200
    assert client.post("/api/agents/report-slot", headers=auth(2), json={}).json()["decision"] == "go"
    with sessions() as db:
        agent = db.query(WindowsAgent).filter_by(agent_id="agent-1").one()
        assert agent.last_slot_result == "succeeded" and agent.last_report_seconds >= 1
    assert client.get("/api/agents/overview?view=failed").json()["items"] == []
    assert client.get("/api/agents/overview?view=other").status_code == 400


def test_location_limits_override_and_alternation(api):
    _, sessions = api
    with sessions() as db:
        limits(db, max_overall=4, max_per_location=3)
        db.add_all([Segment(name="Site", ip_start="10.0.0.0", ip_end="10.0.255.255", agent_report_limit=1),
                    Segment(name="Data center", ip_start="10.0.1.0", ip_end="10.0.1.255")])
        db.commit()
        site = [add_agent(db, index, "10.0.0.5") for index in range(1, 4)]
        center = [add_agent(db, index, "10.0.1.5") for index in range(11, 16)]
        other = [add_agent(db, index, "192.0.2.5") for index in range(21, 23)]
    assert [ask(sessions, agent)["decision"] for agent in site] == ["go", "wait", "wait"]
    assert [ask(sessions, agent)["decision"] for agent in center] == ["go", "go", "go", "wait", "wait"]  # smallest range wins
    assert ask(sessions, other[0])["decision"] == "wait"  # overall limit of 4
    with sessions() as db:
        running = Counter({1: 1, 2: 3})
        queue = agent_queue.order_queue(agent_queue._waiting(db, NOW), running)
    # The location without any running report comes first, then the small site.
    assert [row.agent_row_id for row in queue] == [other[0], site[1], site[2], center[3], center[4]]


def test_manual_reports_go_first_and_offline_agents_do_not_block(api):
    _, sessions = api
    with sessions() as db:
        limits(db, max_overall=1, max_per_location=1)
        ids = [add_agent(db, index) for index in range(1, 5)]
    lease = ask(sessions, ids[0])
    assert ask(sessions, ids[1])["position"] == 1
    assert ask(sessions, ids[2], reason="manual")["position"] == 1
    assert ask(sessions, ids[1])["position"] == 2
    with sessions() as db:
        assert agent_queue.release_slot(db, db.get(WindowsAgent, ids[0]), lease["lease_id"], "failed", NOW)
        assert not agent_queue.release_slot(db, db.get(WindowsAgent, ids[0]), lease["lease_id"], "failed", NOW)
    # Agent 3 is due back within seconds, so its place is kept …
    assert ask(sessions, ids[3])["decision"] == "wait"
    # … but once it stays away the next agent takes the slot.
    assert ask(sessions, ids[3], NOW + timedelta(minutes=10))["decision"] == "go"


def test_abandoned_slot_expires_and_is_reported_as_failed(api):
    _, sessions = api
    with sessions() as db:
        limits(db, max_overall=1, max_per_location=1, lease_minutes=5)
        ids = [add_agent(db, index) for index in (1, 2)]
    assert ask(sessions, ids[0])["decision"] == "go"
    assert ask(sessions, ids[1], NOW + timedelta(minutes=4))["decision"] == "wait"
    assert ask(sessions, ids[1], NOW + timedelta(minutes=5, seconds=1))["decision"] == "go"
    with sessions() as db:
        assert db.get(WindowsAgent, ids[0]).last_slot_result == "expired"
        view = agent_queue.overview(db, "failed", now=NOW + timedelta(minutes=6))
        assert [item["device_id"] for item in view["items"]] == [db.get(WindowsAgent, ids[0]).device_id]


def test_changed_limits_apply_during_a_round_and_the_queue_can_be_turned_off(api):
    client, sessions = api
    with sessions() as db:
        limits(db, max_overall=1, max_per_location=1)
        ids = [add_agent(db, index) for index in (1, 2, 3, 4)]
    assert [ask(sessions, agent)["decision"] for agent in ids[:3]] == ["go", "wait", "wait"]
    value = client.get("/api/settings/agent-reporting").json()
    assert value["max_overall"] == 1 and value["enabled"] is True
    assert client.put("/api/settings/agent-reporting", json={**value, "max_overall": 2, "max_per_location": 2}).status_code == 200
    assert ask(sessions, ids[1])["decision"] == "go"
    # Lowering a limit never aborts running reports.
    assert client.put("/api/settings/agent-reporting", json={**value, "max_overall": 1}).status_code == 200
    with sessions() as db:
        assert db.query(AgentReportSlot).filter_by(state="running").count() == 2
    assert ask(sessions, ids[2])["decision"] == "wait"
    assert client.put("/api/settings/agent-reporting", json={**value, "enabled": False}).status_code == 200
    assert ask(sessions, ids[2]) == {"decision": "go", "lease_id": None, "lease_seconds": None}
    policy = client.get("/api/agents/settings", headers=auth(1)).json()["reporting"]
    assert policy == {"start_delay_seconds": 0, "max_retry_seconds": 1800}


@pytest.mark.parametrize("field,value", [
    ("max_overall", 0), ("max_overall", 201), ("max_per_location", 0), ("start_delay_seconds", 601), ("start_delay_seconds", -1),
    ("lease_minutes", 4), ("lease_minutes", 61), ("max_retry_minutes", 241), ("max_parallel_updates", 0)])
def test_invalid_limits_are_rejected(api, field, value):
    client, sessions = api
    current = client.get("/api/settings/agent-reporting").json()
    assert client.put("/api/settings/agent-reporting", json={**current, field: value}).status_code == 422
    with sessions() as db:
        assert db.query(Setting).count() == 0


def test_only_administrators_change_limits(api):
    client, sessions = api
    assert not role_allows("operator", "PUT", "/api/settings/agent-reporting")
    assert not role_allows("operator", "POST", "/api/agents/updates")
    created = client.post("/api/segments", json={"name": "A", "ip_start": "10.0.0.1", "ip_end": "10.0.0.9", "agent_report_limit": 1}).json()
    assert created["agent_report_limit"] == 1
    client.app.dependency_overrides[get_current_user] = lambda: User(username="op", role="operator")
    path = f"/api/segments/{created['id']}"
    assert client.put(path, json={"name": "B", "agent_report_limit": 1}).status_code == 200
    assert client.put(path, json={"agent_report_limit": None}).status_code == 403
    assert client.put(path, json={"agent_report_limit": 500}).status_code == 422
    assert client.post("/api/segments", json={"name": "C", "ip_start": "10.0.1.1", "ip_end": "10.0.1.9", "agent_report_limit": 3}).status_code == 403


def test_rollout_is_gradual_traceable_and_can_be_stopped(api):
    client, sessions = api
    old = {"update_capable": True, "agent_version": "1.7.0", "agent_build": "old", "agent_release_id": "a" * 64}
    with sessions() as db:
        limits(db, max_parallel_updates=1)
        for index in (1, 2, 3):
            add_agent(db, index, **old)
        add_agent(db, 4)  # installed before managed updates existed
        add_agent(db, 5, **{**old, "agent_release_id": get_agent_manifest("linux")["release_id"]})
        add_agent(db, 6, **old, update_status="failed", update_request_id="b" * 32, update_release_id=get_agent_manifest("linux")["release_id"])
    assert client.post("/api/agents/updates", json={"limit": 1}).json() == {"queued": 1, "current": 1, "active": 0, "manual": 1, "failed_before": 1}
    assert client.post("/api/agents/updates", json={}).json() == {"queued": 2, "current": 1, "active": 1, "manual": 1, "failed_before": 1}

    def offered(index):
        return client.get("/api/agents/settings", headers=auth(index)).json()["update"]
    first = offered(1)
    assert first and offered(1) == first  # the same endpoint may ask again
    assert offered(2) is None  # only one at a time
    for status in ("downloading", "installing"):
        assert client.post("/api/agents/update-status", headers=auth(1), json={"request_id": first["request_id"], "status": status}).status_code == 200
    assert offered(2) is None
    done = {"request_id": first["request_id"], "status": "succeeded", "agent_release_id": first["release_id"],
            "agent_version": first["version"], "agent_build": first["build"]}
    assert client.post("/api/agents/update-status", headers=auth(1), json=done).status_code == 200
    assert client.post("/api/agents/update-status", headers=auth(1), json=done).status_code == 200  # repeated confirmation
    second = offered(2)
    assert second
    # Requests already handed out continue; the others are withdrawn.
    assert client.post("/api/agents/updates/cancel").json() == {"cancelled": 1}
    assert offered(3) is None
    failed = {"request_id": second["request_id"], "status": "rolled_back", "error_code": "restart_failed"}
    assert client.post("/api/agents/update-status", headers=auth(2), json=failed).status_code == 200
    view = client.get("/api/agents/overview?view=update_failed").json()
    assert {item["name"]: item["update_error"] for item in view["items"]} == {"server-2": "restart_failed", "server-6": None}
    assert view["updates"]["succeeded"] == 1 and view["updates"]["manual"] == 1 and view["updates"]["outdated"] == 4
    with sessions() as db:
        def messages(index):
            device = db.query(Device).filter_by(hostname=f"server-{index}").one()
            return [(row.source, row.message) for row in db.query(DeviceChangeEvent).filter_by(
                device_id=device.id, event_type="agent_update").order_by(DeviceChangeEvent.id)]
        target = f"{first['version']} (build {first['build']})"
        assert messages(1) == [
            ("manual", f"Agent update to {target} requested by fixture-admin"),
            ("lanlens_linux_agent", f"Agent update to {target} is downloading"),
            ("lanlens_linux_agent", f"Agent update to {target} is being installed"),
            ("lanlens_linux_agent", f"Agent update to {target} installed")]
        assert messages(2)[-1][1] == f"Agent update to {target} failed (restart_failed); previous version restored"
        assert messages(3)[-1][1] == "Agent update cancelled by fixture-admin"
    assert client.post("/api/agents/updates", json={"retry_failed": True}).json()["queued"] == 3


def test_stalled_update_does_not_block_the_rollout_forever(api):
    _, sessions = api
    with sessions() as db:
        limits(db, max_parallel_updates=1)
        common = {"update_capable": True, "update_status": "queued", "update_release_id": "c" * 64, "update_version": "1", "update_build": "1"}
        first = add_agent(db, 1, update_request_id="1" * 32, **common)
        second = add_agent(db, 2, update_request_id="2" * 32, **common)
    for agent_id, minutes, expected in ((first, 0, True), (second, 5, False), (second, 11, True)):
        with sessions() as db:
            assert bool(agent_queue.offer_agent_update(db, db.get(WindowsAgent, agent_id), NOW + timedelta(minutes=minutes))) is expected


def test_interval_calculation_uses_the_effective_schedule():
    agent = WindowsAgent(desired_schedule_mode="interval", desired_report_interval_minutes=60)
    assert agent_queue._interval_seconds(agent) == 3600
    agent.schedule_owner, agent.effective_schedule_mode, agent.effective_schedule_days = "local", "weekly", "0,2"
    assert agent_queue._interval_seconds(agent) == 2 * 86400
    agent.effective_schedule_days = "6"
    assert agent_queue._interval_seconds(agent) == 7 * 86400


def test_parallel_requests_never_exceed_the_limits(tmp_path):
    """Real threads and connections against a WAL database, as in production."""
    engine = create_engine(f"sqlite:///{tmp_path}/queue.db", connect_args={"check_same_thread": False, "timeout": 30})

    @event.listens_for(engine, "connect")
    def pragmas(connection, _):
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    with sessions() as db:
        limits(db, max_overall=5, max_per_location=3)
        db.add(Segment(name="Site", ip_start="10.0.0.0", ip_end="10.0.0.255", agent_report_limit=1))
        db.commit()
        pending = [(add_agent(db, index, "10.0.0.5" if index % 4 == 0 else "192.0.2.5"), index % 4 == 0) for index in range(1, 61)]
    guard, active, peak, finished = threading.Lock(), Counter(), Counter(), []

    def work(item):
        agent_id, site = item
        while True:
            with sessions() as db:
                answer = agent_queue.request_slot(db, db.get(WindowsAgent, agent_id), "scheduled")
            if answer["decision"] == "go":
                break
            with sessions() as db:  # the test does not wait the real interval
                db.query(AgentReportSlot).filter_by(agent_row_id=agent_id).update({"next_poll_at": datetime.utcnow() - timedelta(seconds=60)})
                db.commit()
            time.sleep(0.01)
        with guard:
            active["all"] += 1
            active[site] += 1
            for key in ("all", site):
                peak[key] = max(peak[key], active[key])
        time.sleep(0.01)
        with guard:
            active["all"] -= 1
            active[site] -= 1
        with sessions() as db:
            agent_queue.complete_slot(db, agent_id, datetime.utcnow())
            db.commit()
        finished.append(agent_id)
    with ThreadPoolExecutor(12) as pool:
        list(pool.map(work, pending))
    engine.dispose()
    assert len(set(finished)) == 60
    assert peak["all"] <= 4 and peak[True] == 1 and peak[False] <= 3


def run_round(sessions, agent_ids, rng, restart_at=None):
    """Simulated clock: every agent is due at 05:00 and behaves like the real one."""
    queue = [(rng.uniform(0, 30), index, "ask") for index in range(len(agent_ids))]
    heapq.heapify(queue)
    finished, requests, running, peak = {}, 0, 0, 0
    while queue:
        second, index, action = heapq.heappop(queue)
        now = NOW + timedelta(seconds=second)
        if restart_at and second >= restart_at:
            restart_at = None
            # LanLens is gone for two minutes; nothing but the database survives.
            queue = [(when if what == "done" else max(when, second + 120) + rng.uniform(0, 30), who, what) for when, who, what in queue]
            heapq.heapify(queue)
            second += 120
            now = NOW + timedelta(seconds=second)
        if action == "done":
            with sessions() as db:
                agent_queue.complete_slot(db, agent_ids[index], now)
                db.commit()
            running -= 1
            finished[index] = second
            continue
        requests += 1
        answer = ask(sessions, agent_ids[index], now)
        if answer["decision"] == "go":
            running += 1
            peak = max(peak, running)
            heapq.heappush(queue, (second + rng.uniform(20, 40), index, "done"))
        else:
            heapq.heappush(queue, (second + answer["retry_after_seconds"], index, "ask"))
    return finished, requests, peak


def test_round_of_2000_agents_finishes_within_the_limits(api):
    _, sessions = api
    with sessions() as db:
        limits(db, max_overall=40, max_per_location=40)
        db.add(Segment(name="Branch", ip_start="10.9.0.0", ip_end="10.9.0.255", agent_report_limit=2))
        for index in range(1, 2001):
            device = Device(mac_address="02:00:%02X:%02X:%02X:%02X" % tuple(index.to_bytes(4, "big")),
                            ip_address="10.9.0.7" if index % 40 == 0 else "192.0.2.7")
            db.add(WindowsAgent(agent_id=f"agent-{index}", secret_hash="x", device=device, platform="linux"))
        db.commit()
        agent_ids = [row.id for row in db.query(WindowsAgent.id).order_by(WindowsAgent.id)]
    rng = random.Random(196)
    random.seed(196)
    started = time.perf_counter()
    finished, requests, peak = run_round(sessions, agent_ids, rng, restart_at=600)
    elapsed = time.perf_counter() - started
    assert len(finished) == 2000
    assert peak <= 40
    # Ideal: 2000 / 40 * 30 s = 25 minutes, plus the simulated 2 minute outage.
    assert max(finished.values()) < 40 * 60
    summary = (f"2,000 agents, limit 40, ~30 s per report: {max(finished.values()) / 60:.1f} min simulated, "
               f"{requests} slot requests, {elapsed / requests * 1000:.1f} ms per request")
    warnings.warn(summary, stacklevel=1)  # visible in the CI log
    assert requests < 30000


def test_agents_can_be_filtered_and_changed_together(api):
    client, sessions = api
    release = get_agent_manifest("linux")["release_id"]
    with sessions() as db:
        db.add(Segment(name="Branch", ip_start="10.9.0.1", ip_end="10.9.0.254"))
        add_agent(db, 1, update_capable=True, agent_release_id="old")
        add_agent(db, 2, ip="10.9.0.5", update_capable=True, agent_release_id="old", schedule_owner="local",
                  effective_schedule_mode="interval", effective_report_interval_minutes=30)
        add_agent(db, 3, ip="10.9.0.6", agent_release_id="old", schedule_owner="central",
                  effective_schedule_mode="weekly", effective_schedule_days="0,1,2,3,4,5,6", effective_schedule_time="05:00")
        add_agent(db, 4, update_capable=True, agent_release_id=release)
        add_agent(db, 5, revoked_at=NOW)
        branch = db.query(Segment).one().id

    def listed(**params):
        return [item["name"] for item in client.get("/api/agents/overview", params=params).json()["items"]]
    assert listed() == ["server-1", "server-2", "server-3", "server-4"]
    assert listed(segment_id=branch) == ["server-2", "server-3"] and listed(segment_id=0) == ["server-1", "server-4"]
    assert listed(search="SERVER-3") == ["server-3"] and listed(search="10.9.0.5") == ["server-2"]
    assert listed(platform="windows") == [] and listed(view="local") == ["server-2"] and listed(view="revoked") == ["server-5"]
    page = client.get("/api/agents/overview", params={"limit": 1, "offset": 2, "include_ids": True}).json()
    assert [item["name"] for item in page["items"]] == ["server-3"] and page["item_total"] == 4
    assert page["matching_ids"] == ["agent-1", "agent-2", "agent-3", "agent-4"]
    assert (page["agents"], page["revoked"]) == (4, 1)

    everything = [f"agent-{index}" for index in range(1, 7)]
    weekly = {"schedule_mode": "weekly", "schedule_days": [4, 0], "schedule_time": "22:15"}
    assert client.post("/api/agents/bulk/schedule", json={"agent_ids": everything, **weekly}).json() == {"changed": 3, "local": 1, "unavailable": 2}
    items = {item["name"]: item for item in client.get("/api/agents/overview").json()["items"]}
    assert items["server-3"]["schedule"] == {"mode": "weekly", "interval_minutes": 60, "days": [0, 4], "time": "22:15", "pending": True}
    assert items["server-1"]["schedule"]["pending"] is False  # older agents do not report their schedule
    assert items["server-2"]["schedule"]["interval_minutes"] == 30 and items["server-2"]["schedule_owner"] == "local"
    for invalid in ({"schedule_mode": "weekly"}, {"report_interval_minutes": 1}):
        assert client.post("/api/agents/bulk/schedule", json={"agent_ids": everything, **invalid}).status_code == 422
    assert client.post("/api/agents/bulk/update", json={"agent_ids": []}).status_code == 422

    result = client.post("/api/agents/bulk/update", json={"agent_ids": everything}).json()
    assert result == {"queued": 2, "current": 1, "active": 0, "manual": 1, "unavailable": 2}
    assert client.post("/api/agents/bulk/update", json={"agent_ids": ["agent-1"]}).json()["active"] == 1
    with sessions() as db:  # a chosen agent is retried although its last attempt failed
        db.query(WindowsAgent).filter_by(agent_id="agent-1").update({"update_status": "failed"})
        db.commit()
    assert client.post("/api/agents/bulk/update", json={"agent_ids": ["agent-1"]}).json()["queued"] == 1

    assert client.post("/api/agents/bulk/revoke", json={"agent_ids": ["agent-1", "agent-5", "replaced"]}).json() == {"revoked": 1, "unavailable": 2}
    assert client.post("/api/agents/report-slot", headers=auth(1), json={}).status_code in (401, 403)
    assert client.post("/api/agents/report-slot", headers=auth(4), json={}).status_code == 200
    assert listed(view="revoked") == ["server-1", "server-5"]
    with sessions() as db:
        assert db.query(DeviceChangeEvent).filter_by(event_type="agent_revoked").count() == 1
    for path in ("schedule", "update", "revoke"):
        assert not role_allows("operator", "POST", f"/api/agents/bulk/{path}")


def test_agent_list_is_sorted_across_pages(api):
    client, sessions = api
    with sessions() as db:
        for index, version in ((1, "1.9.0"), (2, None), (3, "1.10.0"), (10, "1.8.0")):
            add_agent(db, index, ip=f"10.0.0.{index}", agent_version=version)

    def names(**params):
        response = client.get("/api/agents/overview", params=params)
        assert response.status_code == 200, response.text
        return [item["name"] for item in response.json()["items"]]
    assert names(sort="name") == ["server-1", "server-2", "server-3", "server-10"]
    assert names(sort="version", direction="desc", limit=2) == ["server-3", "server-1"]
    assert names(sort="version", direction="desc", limit=2, offset=2) == ["server-10", "server-2"]
    for column in ("segment_name", "schedule", "last_report_at", "state"):
        assert len(names(sort=column)) == 4
    assert client.get("/api/agents/overview", params={"sort": "secret_hash"}).status_code == 422

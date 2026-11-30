"""Exercise the real agent HTTP boundary, including response validation."""
import os
from datetime import datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ.setdefault("SECRET_KEY", "agent-http-tests-only-not-a-production-secret")

from backend.database import Base, get_db
from backend.models import AgentEnrollmentToken, DeepScanFinding, DeepScanRun, Device, DeviceHostRelationship, WindowsAgent
from backend.routers.agents import _sha256, router


@pytest.fixture
def agent_api():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)

    def database():
        with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = database
    with TestClient(app) as client:
        yield client, sessions
    engine.dispose()


def enroll(client, sessions, platform="windows", **schedule):
    raw = "test-http-enrollment-token-not-a-credential"
    with sessions() as db:
        db.add(AgentEnrollmentToken(name="HTTP fixture", token_hash=_sha256(raw)))
        db.commit()
    response = client.post("/api/agents/enroll", json={
        "token": raw, "hostname": "fixture", "primary_mac": "02:00:00:00:00:01",
        "platform": platform, **schedule,
    })
    assert response.status_code == 200
    identity = response.json()
    return identity, {"Authorization": "Bearer " + identity["agent_id"] + "." + identity["agent_secret"]}


@pytest.mark.parametrize("platform", ["windows", "linux"])
@pytest.mark.parametrize("schedule", [
    {"schedule_mode": "interval", "schedule_days": [], "schedule_time": None},
    {"schedule_mode": "weekly", "schedule_days": [0, 2, 4], "schedule_time": "09:30"},
])
def test_report_acknowledgement_survives_http_response_validation(agent_api, platform, schedule):
    client, sessions = agent_api
    identity, headers = enroll(client, sessions, platform, **schedule)
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01",
               "platform": platform, "sequence": 1, "software": []}
    response = client.post("/api/agents/report", headers=headers, json=payload)
    assert response.status_code == 200
    acknowledgement = response.json()
    assert acknowledgement["status"] == "accepted"
    assert acknowledgement["device_id"] == identity["device_id"]
    assert {key: acknowledgement[key] for key in schedule} == schedule
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        assert agent.last_sequence == 1
        assert db.query(DeepScanRun).count() == 1
        agent.last_seen_at = datetime.utcnow() - timedelta(minutes=1)
        agent.desired_schedule_mode = "weekly"
        agent.desired_schedule_days = "1,3"
        agent.desired_schedule_time = "18:15"
        db.commit()
    # A new report returns schedule changes without changing the interval.
    payload["sequence"] = 2
    acknowledgement = client.post("/api/agents/report", headers=headers, json=payload).json()
    assert acknowledgement["schedule_days"] == [1, 3]
    assert acknowledgement["schedule_time"] == "18:15"
    assert acknowledgement["report_interval_minutes"] == 60
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 409


def test_linux_report_reconciles_supported_guests_without_creating_devices(agent_api):
    client, sessions = agent_api
    identity, headers = enroll(client, sessions, "linux")
    with sessions() as db:
        db.add_all([Device(mac_address="02:00:00:00:00:02", hostname="qemu-guest"),
                    Device(mac_address="02:00:00:00:00:03", hostname="lxc-guest"),
                    Device(mac_address="02:00:00:00:00:04", hostname="libvirt-guest")])
        db.commit()
    findings = [
        {"finding_type": "hypervisor", "key": "proxmox_qemu_configs",
         "value": "VMID:101\nname: qemu-guest\nnet0: virtio=02:00:00:00:00:02\n---"},
        {"finding_type": "hypervisor", "key": "proxmox_ct_configs",
         "value": "CTID:201\nhostname: lxc-guest\nnet0: name=eth0,hwaddr=02:00:00:00:00:03\n---"},
        {"finding_type": "hypervisor", "key": "libvirt_guests", "value": [
            {"name": "libvirt-guest", "mac": "02:00:00:00:00:04"},
            {"name": "unmatched", "mac": "02:00:00:00:00:05"},
            {"name": "unsafe", "mac": "ff:ff:ff:ff:ff:ff"},
            {"name": "ip-only", "ip": "192.0.2.10"},
        ]},
    ]
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01",
               "platform": "linux", "sequence": 1, "findings": findings}
    response = client.post("/api/agents/report", headers=headers, json=payload)
    assert response.status_code == 200
    with sessions() as db:
        assert db.query(Device).count() == 4
        links = db.query(DeviceHostRelationship).all()
        assert len(links) == 3
        assert {link.host_device_id for link in links} == {identity["device_id"]}
        assert {link.match_source for link in links} == {"mac"}
        agent = db.query(WindowsAgent).one()
        agent.last_seen_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    payload["sequence"] = 2
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        assert db.query(DeviceHostRelationship).count() == 3


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_unavailable_software_collector_does_not_replace_previous_inventory(agent_api, platform):
    client, sessions = agent_api
    _, headers = enroll(client, sessions, platform)
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "platform": platform,
               "sequence": 1, "software": [{"name": "fixture-package", "version": "1.0"}]}
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        db.query(WindowsAgent).one().last_seen_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    payload.update(sequence=2, software=[], software_collected=False)
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        observations = db.query(DeepScanFinding).filter_by(key="installed_software").all()
        assert len(observations) == 1
        assert "fixture-package" in observations[0].value_json

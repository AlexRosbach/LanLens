"""Exercise the real agent HTTP boundary, including response validation."""
import json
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


def test_unreadable_store_preserves_agent_inventory_until_a_complete_report(agent_api):
    from backend.services.certificate_inventory import collect_certificates
    from backend.tests.certificate_fixtures import make_certificate, windows_payload

    client, sessions = agent_api
    _, headers = enroll(client, sessions)
    cert, _ = make_certificate()
    reports = [windows_payload(cert), {**windows_payload(), "Unreadable": ["My"]}, windows_payload()]
    for sequence, value in enumerate(reports, 1):
        payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "sequence": sequence,
                   "findings": [{"finding_type": "certificate", "key": "local_certificates", "value": value}]}
        assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
        with sessions() as db:
            rows = collect_certificates(db)
            if sequence == 1:
                first_seen = rows[0]["observed_at"]
            elif sequence == 2:
                assert len(rows) == 1 and rows[0]["observed_at"] == first_seen
                assert rows[0]["retained_at"] and rows[0]["stores"] == ["My"]
            else:
                assert not rows
            db.query(WindowsAgent).one().last_seen_at = datetime.utcnow() - timedelta(minutes=1)
            db.commit()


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


def test_connection_probe_and_authenticated_settings_do_not_change_inventory(agent_api):
    client, sessions = agent_api
    assert client.get("/api/agents/connection").json() == {"service": "LanLens", "agent_api": 1}
    identity, headers = enroll(client, sessions, "linux", report_interval_minutes=45,
                               schedule_mode="weekly", schedule_days=[0, 4], schedule_time="08:15")
    assert client.get("/api/agents/settings").status_code == 401
    assert client.get("/api/agents/settings", headers={"Authorization": "Bearer invalid.credential"}).status_code == 401
    settings = client.get("/api/agents/settings", headers=headers)
    assert settings.status_code == 200
    assert settings.json() == {"report_interval_minutes": 45, "schedule_mode": "weekly",
                               "schedule_days": [0, 4], "schedule_time": "08:15", "reporting": {"start_delay_seconds": 30, "max_retry_seconds": 1800}, "update": None}
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        assert agent.last_sequence == 0
        assert agent.last_seen_at is None
        assert db.query(DeepScanRun).count() == 0
    assert client.post("/api/agents/unenroll", headers=headers).status_code == 200
    assert client.get("/api/agents/settings", headers=headers).status_code == 401


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_local_schedule_is_observed_without_overwriting_central_policy(agent_api, platform):
    from fastapi import HTTPException
    from backend.routers.deep_scan import AgentReportIntervalUpdate, get_agent_status, update_agent_report_interval

    client, sessions = agent_api
    identity, headers = enroll(client, sessions, platform, report_interval_minutes=60)
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "platform": platform,
               "sequence": 1, "schedule_owner": "local", "effective_report_interval_minutes": 25,
               "effective_schedule_mode": "weekly", "effective_schedule_days": [4, 0],
               "effective_schedule_time": "10:15", "schedule_timezone": "Europe/Berlin"}
    response = client.post("/api/agents/report", headers=headers, json=payload)
    assert response.status_code == 200, response.text
    assert response.json()["report_interval_minutes"] == 60
    assert response.json()["schedule_mode"] == "interval"
    with sessions() as db:
        status = get_agent_status(identity["device_id"], db, None)
        assert status["schedule_owner"] == "local"
        assert status["effective_schedule_days"] == [0, 4]
        assert status["effective_schedule_time"] == "10:15"
        assert status["effective_report_interval_minutes"] == 25
        assert status["schedule_timezone"] == "Europe/Berlin"
        assert status["report_interval_minutes"] == 60
        with pytest.raises(HTTPException) as blocked:
            update_agent_report_interval(identity["device_id"], AgentReportIntervalUpdate(report_interval_minutes=15), db, None)
        assert blocked.value.status_code == 409
        db.query(WindowsAgent).one().last_seen_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    payload.update(sequence=2, schedule_owner="server", effective_report_interval_minutes=60,
                   effective_schedule_mode="interval", effective_schedule_days=[], effective_schedule_time=None)
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        assert get_agent_status(identity["device_id"], db, None)["schedule_owner"] == "server"
        result = update_agent_report_interval(identity["device_id"], AgentReportIntervalUpdate(report_interval_minutes=15), db, None)
        assert result["report_interval_minutes"] == 15
    assert client.get("/api/agents/settings", headers=headers).json()["report_interval_minutes"] == 15


@pytest.mark.parametrize("invalid", [
    {"schedule_owner": "local"},
    {"schedule_owner": "invalid"},
    {"effective_report_interval_minutes": 60},
    {"schedule_owner": "local", "effective_report_interval_minutes": True, "effective_schedule_mode": "interval", "effective_schedule_days": []},
    {"schedule_owner": "local", "effective_report_interval_minutes": 4, "effective_schedule_mode": "interval", "effective_schedule_days": []},
    {"schedule_owner": "local", "effective_report_interval_minutes": 60, "effective_schedule_mode": "weekly", "effective_schedule_days": []},
    {"schedule_owner": "local", "effective_report_interval_minutes": 60, "effective_schedule_mode": "weekly", "effective_schedule_days": [1, 1], "effective_schedule_time": "09:00"},
    {"schedule_owner": "local", "effective_report_interval_minutes": 60, "effective_schedule_mode": "weekly", "effective_schedule_days": [True], "effective_schedule_time": "09:00"},
    {"schedule_owner": "local", "effective_report_interval_minutes": 60, "effective_schedule_mode": "interval", "effective_schedule_days": [1]},
    {"schedule_owner": "local", "effective_report_interval_minutes": 60, "effective_schedule_mode": "interval", "effective_schedule_days": [], "schedule_timezone": "UTC\nunsafe"},
])
def test_invalid_effective_schedule_is_rejected_before_inventory_changes(agent_api, invalid):
    client, sessions = agent_api
    _, headers = enroll(client, sessions)
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "sequence": 1, **invalid}
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 422
    with sessions() as db:
        assert db.query(WindowsAgent).one().last_sequence == 0
        assert db.query(DeepScanRun).count() == 0


def test_legacy_report_clears_obsolete_schedule_ownership(agent_api):
    client, sessions = agent_api
    _, headers = enroll(client, sessions)
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        agent.schedule_owner = "local"
        agent.effective_report_interval_minutes = 17
        db.commit()
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "sequence": 1}
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        assert agent.schedule_owner is None
        assert agent.effective_report_interval_minutes is None
        assert agent.desired_report_interval_minutes == 60


@pytest.mark.parametrize("platform,raw,expected_format", [
    ("linux", "#lanlens-patch-format:apt-history\nStart-Date: 2026-12-01  06:25:13\n"
              "Upgrade: openssl:amd64 (3.0.1, 3.0.2)\nEnd-Date: 2026-12-01  06:25:20\n", "apt"),
    ("windows", [{"Id": "KB5048667", "Title": "2024-12 Cumulative Update (KB5048667)",
                  "InstalledOn": "2024-12-11T03:14:00Z", "Operation": 1, "Result": 2, "Source": "windows_update"}], "windows"),
])
def test_agent_patch_history_is_normalized_and_unusable_output_keeps_previous(agent_api, platform, raw, expected_format):
    client, sessions = agent_api
    _, headers = enroll(client, sessions, platform)
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "platform": platform, "sequence": 1,
               "findings": [{"finding_type": "patch", "key": "patch_history", "value": raw},
                            {"finding_type": "patch", "key": "unexpected", "value": raw}]}
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        stored = db.query(DeepScanFinding).filter_by(finding_type="patch").all()
        assert [finding.key for finding in stored] == ["patch_history"]
        value = json.loads(stored[0].value_json)
        assert value["format"] == expected_format
        assert len(value["entries"]) == 1
        db.query(WindowsAgent).one().last_seen_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    payload.update(sequence=2, findings=[{"finding_type": "patch", "key": "patch_history", "value": "no package manager"}])
    assert client.post("/api/agents/report", headers=headers, json=payload).status_code == 200
    with sessions() as db:
        assert db.query(DeepScanFinding).filter_by(finding_type="patch").count() == 1

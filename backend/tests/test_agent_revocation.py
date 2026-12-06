"""Central revocation uses real operator auth and preserves fleet inventory."""
import os
from datetime import datetime

import pytest

os.environ.setdefault("SECRET_KEY", "agent-revocation-tests-only-not-a-production-secret")

from backend.auth.jwt_handler import create_access_token
from backend.config import settings
from backend.models import AgentEnrollmentToken, DeepScanFinding, DeepScanRun, Device, DeviceChangeEvent, Setting, User, WindowsAgent
from backend.routers import api_tokens, deep_scan
from backend.tests.test_agent_http import agent_api


@pytest.fixture
def revocation_api(agent_api, monkeypatch):
    client, sessions = agent_api
    monkeypatch.setattr(settings, "api_token", "")
    monkeypatch.setattr(settings, "api_token_read_only", True)
    client.app.include_router(deep_scan.router)
    client.app.include_router(api_tokens.router)
    with sessions() as db:
        db.add_all([User(username="operator", password_hash="unused", force_password_change=False),
                    Setting(key="rest_api_enabled", value="true")])
        db.commit()
    yield client, sessions


def operator():
    return {"Authorization": "Bearer " + create_access_token("operator")}


def installation_token(client, reusable=True):
    response = client.post("/api/agents/enrollment-tokens", headers=operator(),
                           json={"name": "fixture rollout", "reusable": reusable})
    assert response.status_code == 201, response.text
    return response.json()


def enroll(client, token, platform="linux", suffix="01"):
    payload = {"token": token["token"], "hostname": "fleet-fixture-" + suffix,
               "primary_mac": "02:00:00:00:00:" + suffix, "platform": platform}
    response = client.post("/api/agents/enroll", json=payload)
    assert response.status_code == 200, response.text
    identity = response.json()
    headers = {"Authorization": "Bearer " + identity["agent_id"] + "." + identity["agent_secret"]}
    return identity, headers, payload


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_central_revocation_preserves_inventory_and_other_fleet_agents(revocation_api, platform):
    client, sessions = revocation_api
    token = installation_token(client)
    identity, headers, enrollment = enroll(client, token, platform)
    other, other_headers, _ = enroll(client, token, platform, "02")
    report = {key: value for key, value in enrollment.items() if key != "token"}
    report.update(sequence=1, software=[{"name": "Example program", "version": "1.0"}],
                  update_capable=True, agent_version="1.7.0", agent_build="old", agent_release_id="a" * 64)
    assert client.post("/api/agents/report", headers=headers, json=report).status_code == 200
    path = f"/api/devices/{identity['device_id']}/deep-scan"
    queued = client.post(path + "/agent-update", headers=operator())
    assert queued.status_code == 200, queued.text
    with sessions() as db:
        original_findings = {row.id for row in db.query(DeepScanFinding).all()}
        original_runs = {row.id for row in db.query(DeepScanRun).all()}

    # Browser session cookies and signed-in access tokens use the same guard.
    client.cookies.set("lanlens_session", create_access_token("operator"))
    status = client.get(path + "/agent-status").json()
    assert status["agent_id"] == identity["agent_id"] and not status["revoked"]
    response = client.post(path + "/agent-revoke", json={"agent_id": identity["agent_id"]})
    assert response.status_code == 200, response.text
    assert response.json() == {"device_id": identity["device_id"], "agent_id": identity["agent_id"], "revoked": True}
    assert client.post(path + "/agent-revoke", json={"agent_id": identity["agent_id"]}).status_code == 200
    status = client.get(path + "/agent-status").json()
    assert status["revoked"] and status["last_sequence"] == 1 and status["summary"]["software_count"] == 1
    assert client.post(path + "/agent-update").status_code == 409
    assert client.put(path + "/agent-report-interval", json={"report_interval_minutes": 15}).status_code == 409
    client.cookies.clear()

    for endpoint in ("identity", "settings"):
        assert client.get("/api/agents/" + endpoint, headers=headers).status_code == 401
    assert client.post("/api/agents/report", headers=headers, json={**report, "sequence": 2}).status_code == 401
    assert client.post("/api/agents/unenroll", headers=headers).status_code == 401
    assert client.post("/api/agents/update-status", headers=headers,
                       json={"request_id": queued.json()["request_id"], "status": "installing"}).status_code == 401
    assert client.get("/api/agents/identity", headers=other_headers).json()["agent_id"] == other["agent_id"]
    assert client.get("/api/agents/settings", headers=other_headers).status_code == 200

    # Possessing the original reusable installer cannot undo this revocation.
    rejected = client.post("/api/agents/enroll", json={**enrollment, "hostname": "must-not-be-saved"})
    assert rejected.status_code == 409
    with sessions() as db:
        assert db.query(Device).count() == 2
        assert db.get(Device, identity["device_id"]).hostname == enrollment["hostname"]
        assert {row.id for row in db.query(DeepScanFinding).all()} == original_findings
        assert {row.id for row in db.query(DeepScanRun).all()} == original_runs
        assert db.query(DeviceChangeEvent).filter_by(event_type="agent_revoked").count() == 1
        saved = db.get(AgentEnrollmentToken, token["id"])
        assert saved.revoked_at is None and saved.usage_count == 2

    # A deliberately issued fresh token rotates credentials on the same device.
    fresh_token = installation_token(client, reusable=False)
    replacement, replacement_headers, _ = enroll(client, fresh_token, platform)
    assert replacement["device_id"] == identity["device_id"]
    assert replacement["agent_id"] != identity["agent_id"]
    assert client.get("/api/agents/identity", headers=headers).status_code == 401
    # A delayed/retried old browser action must not revoke the replacement.
    assert client.post(path + "/agent-revoke", headers=operator(), json={"agent_id": identity["agent_id"]}).status_code == 409
    assert client.get("/api/agents/identity", headers=replacement_headers).status_code == 200
    with sessions() as db:
        assert db.get(AgentEnrollmentToken, fresh_token["id"]).revoked_at is None
        assert db.query(DeviceChangeEvent).filter_by(event_type="agent_revoked").count() == 1
        assert {row.id for row in db.query(DeepScanFinding).all()} == original_findings

    # Earlier reusable credentials remain blocked across multiple rotations;
    # comparing only the current enrollment_token_id would reopen this hole.
    assert client.post(path + "/agent-revoke", headers=operator(), json={"agent_id": replacement["agent_id"]}).status_code == 200
    assert client.post("/api/agents/enroll", json=enrollment).status_code == 409
    with sessions() as db:
        assert db.query(WindowsAgent).filter_by(device_id=identity["device_id"]).one().revoked_at is not None
        assert db.get(AgentEnrollmentToken, token["id"]).usage_count == 2
    # The original rollout token can still enroll a different fleet device.
    third, third_headers, _ = enroll(client, token, platform, "03")
    assert third["device_id"] != identity["device_id"]
    assert client.get("/api/agents/settings", headers=third_headers).status_code == 200
    newer_reusable = installation_token(client)
    restored, restored_headers, _ = enroll(client, newer_reusable, platform)
    assert restored["device_id"] == identity["device_id"]
    assert client.get("/api/agents/settings", headers=restored_headers).status_code == 200


def test_only_signed_in_operator_can_revoke_an_agent(revocation_api, monkeypatch):
    client, sessions = revocation_api
    token = installation_token(client)
    identity, headers, _ = enroll(client, token)
    path = f"/api/devices/{identity['device_id']}/deep-scan/agent-revoke"
    payload = {"agent_id": identity["agent_id"]}
    assert client.post(path, json=payload).status_code == 401
    assert client.post(path, headers=headers, json=payload).status_code == 401
    managed = client.post("/api/api-tokens", headers=operator(),
                          json={"name": "scoped fixture", "scopes": ["inventory:read", "scans:trigger"]})
    assert managed.status_code == 201
    assert client.post(path, headers={"Authorization": "Bearer " + managed.json()["token"]}, json=payload).status_code == 403
    monkeypatch.setattr(settings, "api_token", "legacy-fixture-token-not-a-credential")
    monkeypatch.setattr(settings, "api_token_read_only", False)
    assert client.post(path, headers={"Authorization": "Bearer " + settings.api_token}, json=payload).status_code == 403
    with sessions() as db:
        assert db.query(WindowsAgent).one().revoked_at is None
        assert db.get(AgentEnrollmentToken, token["id"]).revoked_at is None
        assert db.query(DeviceChangeEvent).filter_by(event_type="agent_revoked").count() == 0
    assert client.post(path, headers=operator(), json=payload).status_code == 200


def test_revocation_handles_single_use_and_removed_tokens_without_deleting_devices(revocation_api):
    client, sessions = revocation_api
    for suffix in ("01", "02"):
        token = installation_token(client, reusable=False)
        identity, headers, _ = enroll(client, token, suffix=suffix)
        if suffix == "02":
            with sessions() as db:
                # Legacy records can survive deletion of their token history.
                db.query(WindowsAgent).filter_by(agent_id=identity["agent_id"]).one().enrollment_token_id = None
                db.commit()
        path = f"/api/devices/{identity['device_id']}/deep-scan/agent-revoke"
        assert client.post(path, headers=operator(), json={}).status_code == 422
        assert client.post(path, headers=operator(), json={"agent_id": "stale-registration"}).status_code == 409
        response = client.post(path, headers=operator(), json={"agent_id": identity["agent_id"]})
        assert response.status_code == 200
        assert client.get("/api/agents/settings", headers=headers).status_code == 401
        with sessions() as db:
            assert db.get(Device, identity["device_id"]) is not None
            if suffix == "01":
                assert isinstance(db.get(AgentEnrollmentToken, token["id"]).revoked_at, datetime)
    assert client.post("/api/devices/999/deep-scan/agent-revoke", headers=operator(),
                       json={"agent_id": "unknown-registration"}).status_code == 404
    with sessions() as db:
        device = Device(mac_address="02:00:00:00:00:99", hostname="agentless")
        db.add(device)
        db.commit()
        device_id = device.id
    assert client.post(f"/api/devices/{device_id}/deep-scan/agent-revoke", headers=operator(),
                       json={"agent_id": "unknown-registration"}).status_code == 404

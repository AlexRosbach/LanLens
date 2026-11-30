"""Exercise the complete authenticated update queue and bounded asset contract."""
import hashlib
from datetime import datetime, timedelta

import pytest
from backend.routers import agents

from backend.auth.dependencies import get_current_user
from backend.models import DeepScanRun, User, WindowsAgent
from backend.routers.deep_scan import router as device_router
from backend.services.agent_updates import AGENT_FILES, ASSET_ROOT
from backend.tests.test_agent_http import agent_api, enroll  # shared real HTTP fixture


@pytest.fixture
def update_api(agent_api):
    client, sessions = agent_api
    client.app.include_router(device_router)
    yield client, sessions


def authenticate_ui(client):
    client.app.dependency_overrides[get_current_user] = lambda: User(username="fixture-operator")


def capable_agent(client, sessions, platform):
    identity, headers = enroll(client, sessions, platform)
    response = client.post("/api/agents/report", headers=headers, json={
        "hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "platform": platform, "sequence": 1,
        "update_capable": True, "agent_version": "1.7.0", "agent_build": "previous-build", "agent_release_id": "a" * 64,
    })
    assert response.status_code == 200, response.text
    return identity, headers


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_manifest_contains_only_shipped_fixed_assets_and_matching_hashes(update_api, platform):
    client, _ = update_api
    response = client.get(f"/api/agents/{platform}/manifest")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    manifest = response.json()
    assert manifest["protocol"] == 1
    assert manifest["platform"] == platform
    assert len(manifest["release_id"]) == 64
    assert {item["name"] for item in manifest["files"]} == set(AGENT_FILES[platform])
    for asset in manifest["files"]:
        assert asset["path"] == f"/api/agents/{platform}/{asset['name']}"
        content = (ASSET_ROOT / (platform + "_agent") / asset["name"]).read_bytes()
        assert asset["size"] == len(content)
        assert asset["sha256"] == hashlib.sha256(content).hexdigest()
        served = client.get(asset["path"])
        assert served.status_code == 200
        assert hashlib.sha256(served.content).hexdigest() == asset["sha256"]
    assert client.get("/api/agents/other/manifest").status_code == 422


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_update_requires_operator_and_capability_then_completes_without_inventory_upload(update_api, platform):
    client, sessions = update_api
    identity, headers = capable_agent(client, sessions, platform)
    target = f"/api/devices/{identity['device_id']}/deep-scan/agent-update"
    assert client.post(target).status_code == 401
    assert client.post(target, headers=headers).status_code == 401  # agent auth cannot request execution
    authenticate_ui(client)
    queued = client.post(target).json()
    assert queued["status"] == "queued"
    assert queued["installed_build"] == "previous-build"
    assert queued["available"] is True
    assert client.post(target).json()["request_id"] == queued["request_id"]
    descriptor = client.get("/api/agents/settings", headers=headers).json()["update"]
    assert descriptor["request_id"] == queued["request_id"]
    assert descriptor["manifest_path"] == f"/api/agents/{platform}/manifest"
    for state in ("downloading", "installing"):
        assert client.post("/api/agents/update-status", headers=headers,
                           json={"request_id": descriptor["request_id"], "status": state}).status_code == 200
    wrong = {"request_id": descriptor["request_id"], "status": "succeeded", "agent_release_id": "b" * 64}
    assert client.post("/api/agents/update-status", headers=headers, json=wrong).status_code == 409
    complete = {**wrong, "agent_release_id": descriptor["release_id"], "agent_version": descriptor["version"], "agent_build": descriptor["build"]}
    assert client.post("/api/agents/update-status", headers=headers, json=complete).status_code == 200
    assert client.post("/api/agents/update-status", headers=headers, json=complete).status_code == 200
    assert client.get("/api/agents/settings", headers=headers).json()["update"] is None
    assert client.post(target).status_code == 409
    view = client.get(f"/api/devices/{identity['device_id']}/deep-scan/agent-status").json()["update"]
    assert view["status"] == "succeeded"
    assert view["installed_release_id"] == descriptor["release_id"]
    assert view["available"] is False
    with sessions() as db:
        assert db.query(WindowsAgent).one().last_sequence == 1
        assert db.query(DeepScanRun).count() == 1


def test_failed_update_needs_explicit_retry_and_stale_results_cannot_override_new_request(update_api):
    client, sessions = update_api
    identity, headers = capable_agent(client, sessions, "linux")
    authenticate_ui(client)
    target = f"/api/devices/{identity['device_id']}/deep-scan/agent-update"
    first = client.post(target).json()
    failed = {"request_id": first["request_id"], "status": "failed", "error_code": "verification_failed"}
    assert client.post("/api/agents/update-status", headers=headers, json=failed).status_code == 200
    assert client.get("/api/agents/settings", headers=headers).json()["update"] is None
    assert client.post("/api/agents/update-status", headers=headers, json={**failed, "status": "downloading"}).status_code == 409
    second = client.post(target).json()
    assert second["request_id"] != first["request_id"]
    assert second["status"] == "queued"
    assert second["error_code"] is None
    assert client.post("/api/agents/update-status", headers=headers, json=failed).status_code == 409
    assert client.get("/api/agents/settings", headers=headers).json()["update"]["request_id"] == second["request_id"]


def test_completion_fills_missing_version_metadata_from_verified_target(update_api):
    client, sessions = update_api
    identity, headers = capable_agent(client, sessions, "linux")
    authenticate_ui(client)
    queued = client.post(f"/api/devices/{identity['device_id']}/deep-scan/agent-update").json()
    complete = {"request_id": queued["request_id"], "status": "succeeded", "agent_release_id": queued["available_release_id"]}
    assert client.post("/api/agents/update-status", headers=headers, json={**complete, "agent_version": "1.0.0"}).status_code == 409
    assert client.post("/api/agents/update-status", headers=headers, json=complete).status_code == 200
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        assert agent.agent_version == queued["available_version"]
        assert agent.agent_build == queued["available_build"]


def test_new_bundle_inventory_recovers_lost_completion_post(update_api):
    client, sessions = update_api
    identity, headers = capable_agent(client, sessions, "windows")
    authenticate_ui(client)
    queued = client.post(f"/api/devices/{identity['device_id']}/deep-scan/agent-update").json()
    with sessions() as db:
        db.query(WindowsAgent).one().last_seen_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    response = client.post("/api/agents/report", headers=headers, json={
        "hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "platform": "windows", "sequence": 2,
        "update_capable": True, "agent_version": queued["available_version"],
        "agent_build": queued["available_build"], "agent_release_id": queued["available_release_id"],
    })
    assert response.status_code == 200
    assert response.json()["update"] is None
    with sessions() as db:
        assert db.query(WindowsAgent).one().update_status == "succeeded"


@pytest.mark.parametrize("capable", [True, False])
def test_stale_report_cannot_complete_or_fail_a_newer_update_request(update_api, monkeypatch, capable):
    client, sessions = update_api
    _, headers = enroll(client, sessions, "windows")
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        agent.update_capable = True
        agent.update_request_id = "1" * 32
        agent.update_release_id = "a" * 64
        agent.update_version = "1.7.0"
        agent.update_build = "old-build"
        agent.update_status = "failed" if capable else "queued"
        db.commit()
    original = agents._authenticated_agent

    def newer_request_after_authentication(authorization, db):
        agent = original(authorization, db)
        # Model a queue write after the report's read while its ORM snapshot
        # stays stale. The accepted inventory must not overwrite this request.
        db.query(WindowsAgent).filter_by(id=agent.id).update({
            WindowsAgent.update_request_id: "2" * 32, WindowsAgent.update_release_id: "b" * 64,
            WindowsAgent.update_status: "queued", WindowsAgent.update_version: "1.8.0",
            WindowsAgent.update_build: "new-build",
        }, synchronize_session=False)
        return agent

    monkeypatch.setattr(agents, "_authenticated_agent", newer_request_after_authentication)
    payload = {"hostname": "fixture", "primary_mac": "02:00:00:00:00:01", "platform": "windows", "sequence": 1}
    if capable:
        payload.update(update_capable=True, agent_release_id="a" * 64, agent_version="1.7.0", agent_build="old-build")
    response = client.post("/api/agents/report", headers=headers, json=payload)
    assert response.status_code == 200, response.text
    with sessions() as db:
        agent = db.query(WindowsAgent).one()
        assert agent.last_sequence == 1
        assert agent.update_request_id == "2" * 32
        assert agent.update_release_id == "b" * 64
        assert agent.update_status == "queued"


def test_legacy_and_revoked_agents_cannot_receive_update_commands(update_api):
    client, sessions = update_api
    identity, headers = enroll(client, sessions)
    authenticate_ui(client)
    target = f"/api/devices/{identity['device_id']}/deep-scan/agent-update"
    assert client.post(target).status_code == 409
    assert client.get("/api/agents/settings", headers=headers).json()["update"] is None
    with sessions() as db:
        db.query(WindowsAgent).one().update_capable = True
        db.commit()
    assert client.post(target).status_code == 200
    assert client.post("/api/agents/unenroll", headers=headers).status_code == 200
    assert client.post(target).status_code == 409
    assert client.get("/api/agents/settings", headers=headers).status_code == 401

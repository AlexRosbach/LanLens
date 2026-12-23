"""The Deep Scan start page counts what the scheduler would really scan."""
import json
import os
from datetime import datetime, timedelta

os.environ.setdefault("SECRET_KEY", "deep-scan-overview-tests-only-not-a-production-secret")

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import (
    AgentEnrollmentToken, AutoScanRule, Credential, DeepScanRun, Device, Setting, User, VsphereConnection,
    VsphereInventoryObject, WindowsAgent,
)
from backend.routers import agents, deep_scan_overview, vsphere
from backend.services.deep_scanner import rule_covers_class

NOW = datetime.utcnow()


@pytest.fixture
def api():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)

    def database():
        with sessions() as db:
            yield db
    app = FastAPI()
    for router in (agents.router, deep_scan_overview.router, vsphere.router):
        app.include_router(router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: User(username="fixture-admin", role="admin")
    with TestClient(app) as client, sessions() as db:
        yield client, db
    engine.dispose()


def add_device(db, index, device_class=None):
    device = Device(mac_address=f"02:00:00:00:00:{index:02X}", hostname=f"device-{index}", device_class=device_class)
    db.add(device)
    db.flush()
    return device


@pytest.mark.parametrize("rule_class,credential,device_class,expected", [
    (None, "linux_ssh", "NAS", True), (None, "linux_ssh", "Windows Server", False), (None, "linux_ssh", None, True),
    (None, "windows_winrm", "Windows VM", True), (None, "windows_winrm", "Server", False),
    ("NAS", "linux_ssh", "Server", False), ("Windows Server", "windows_winrm", "Windows Server", True),
])
def test_rule_coverage(rule_class, credential, device_class, expected):
    assert rule_covers_class(rule_class, credential, device_class) is expected


def test_empty_installation(api):
    client, _ = api
    result = client.get("/api/deep-scan/overview").json()
    assert result["agents"]["total"] == 0 and result["rules"] == [] and result["credentials"] == []
    assert result["agentless"] == {"devices": 0, "succeeded": 0, "failed": 0, "last_run_at": None, "last_error": None}
    assert result["vmware"] is None


def test_rules_and_credentials_use_the_latest_scan_of_each_device(api):
    client, db = api
    credential = Credential(name="linux", credential_type="linux_ssh", username="reader", encrypted_secret="do-not-export")
    unused = Credential(name="spare", credential_type="windows_winrm", username="reader", encrypted_secret="do-not-export")
    db.add_all([credential, unused])
    db.flush()
    first, second = add_device(db, 1, "Linux Server"), add_device(db, 2, "Linux Server")
    add_device(db, 3, "NAS")
    db.add_all([AutoScanRule(name="Linux", device_class="Linux Server", credential_id=credential.id),
                AutoScanRule(name="Paused", device_class="NAS", credential_id=credential.id, enabled=False)])
    for device, status, hours, message in ((first, "error", 5, "old"), (first, "done", 3, None),
                                           (second, "done", 4, None), (second, "error", 2, "Authentication failed"),
                                           (second, "running", 0, None)):
        db.add(DeepScanRun(device_id=device.id, credential_id=credential.id, profile="os_services", status=status,
                           started_at=NOW - timedelta(hours=hours), error_message=message))
    db.add(DeepScanRun(device_id=first.id, profile="windows_agent", status="error", triggered_by="agent"))
    db.commit()
    response = client.get("/api/deep-scan/overview")
    assert "do-not-export" not in response.text
    result = response.json()
    linux, paused = result["rules"]
    assert (linux["devices"], linux["succeeded"], linux["failed"], linux["last_error"]) == (2, 1, 1, "Authentication failed")
    assert (paused["devices"], paused["last_run_at"]) == (1, None)
    assert [(item["rules"], item["devices"], item["failed"]) for item in result["credentials"]] == [(2, 3, 1), (0, 0, 0)]
    assert result["agentless"]["devices"] == 2  # a paused rule scans nothing
    assert result["device_classes"] == {"Linux Server": 2, "NAS": 1}


def test_agents_by_state_and_installation_token(api):
    client, db = api
    token = AgentEnrollmentToken(name="rollout", token_hash="hash", reusable=True)
    db.add(token)
    db.flush()
    for index, platform, hours, result, token_id in ((1, "windows", 1, "succeeded", token.id), (2, "linux", 30, "succeeded", None),
                                                     (3, "linux", 2, "failed", None)):
        db.add(WindowsAgent(agent_id=f"agent-{index}", device_id=add_device(db, index).id, secret_hash="do-not-export",
                            platform=platform, last_seen_at=NOW - timedelta(hours=hours), last_slot_result=result,
                            enrollment_token_id=token_id))
    db.commit()
    result = client.get("/api/deep-scan/overview").json()["agents"]
    assert (result["total"], result["reported"], result["failed"], result["manual_updates"]) == (3, 1, 1, 3)
    assert result["platforms"]["linux"]["agents"] == 2 and result["platforms"]["linux"]["reported"] == 0
    listed = client.get("/api/agents/overview", params={"token_id": token.id}).json()
    assert [item["agent_id"] for item in listed["items"]] == ["agent-1"] and listed["agents"] == 3
    assert listed["items"][0]["enrolled_at"]
    assert client.get("/api/agents/overview?view=update_manual").json()["item_total"] == 3


def test_vmware_filters_and_counters(api):
    client, db = api
    db.add_all([Setting(key="advanced_view_enabled", value="true"),
                VsphereConnection(id=1, enabled=True, last_scan_attempt_at=NOW, last_discovery_at=NOW - timedelta(hours=1))])
    db.flush()
    for index, (name, status, cluster, ip) in enumerate((("db-01", "existing", "domain-c1", "192.0.2.31"),
                                                         ("web-01", "ambiguous", "domain-c1", "192.0.2.70"),
                                                         ("test-01", "ambiguous", "domain-c2", "192.0.2.90"))):
        db.add(VsphereInventoryObject(connection_id=1, kind="vm", external_id=f"vm-{index}", name=name, match_status=status,
                                      metadata_json=json.dumps({"cluster_id": cluster, "ips": [ip], "macs": ["02:00:00:AA:BB:0%d" % index]})))
    db.add(VsphereInventoryObject(connection_id=1, kind="host", external_id="host-1", name="esx-01", match_status="unmatched"))
    db.commit()
    vmware = client.get("/api/deep-scan/overview").json()["vmware"]
    assert (vmware["vms"], vmware["ambiguous"], vmware["incomplete"], vmware["configured"]) == (3, 2, True, False)

    def names(**params):
        result = client.get("/api/vsphere/inventory", params=params).json()
        assert result["kinds"] == {"vm": 3, "host": 1} and result["statuses"] == {"existing": 1, "ambiguous": 2}
        assert result["total"] >= len(result["items"])
        return [item["name"] for item in result["items"]]
    assert names() == ["db-01", "test-01", "web-01"]
    assert names(search="192.0.2.70") == ["web-01"] and names(search="aa:bb:00") == ["db-01"] and names(search="TEST") == ["test-01"]
    assert names(match_status="ambiguous") == ["test-01", "web-01"]
    assert names(match_status="ambiguous", cluster_id="domain-c1") == ["web-01"]
    assert names(cluster_id="domain-c1", limit=1, offset=1) == ["web-01"]
    assert names(sort="ips", direction="desc", limit=2) == ["test-01", "web-01"]
    assert names(sort="match_status", direction="desc") == ["db-01", "test-01", "web-01"]
    for column in ("host_id", "cluster_id", "equipment", "tags", "disks", "hardware", "attribute:12"):
        assert sorted(names(sort=column)) == ["db-01", "test-01", "web-01"]
    assert client.get("/api/vsphere/inventory", params={"sort": "metadata_json"}).status_code == 422

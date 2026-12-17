"""Run by CI against the database in DATABASE_URL: the real application with one agent."""
import os

from fastapi.testclient import TestClient

from backend.auth.dependencies import get_current_user
from backend.database import IS_SQLITE, SessionLocal
from backend.main import app
from backend.models import DeepScanFinding, User, WindowsAgent

assert not IS_SQLITE, "DATABASE_URL is not set"
MAC = "02:00:00:00:00:77"


def check(response, status=200):
    assert response.status_code == status, f"{response.request.url}: {response.status_code} {response.text[:500]}"
    return response.json()


# No context manager: background discovery jobs are not part of this check.
client = TestClient(app)
assert check(client.post("/api/auth/login", json={"username": "admin", "password": os.environ.get("DEFAULT_ADMIN_PASSWORD", "admin")}))
app.dependency_overrides[get_current_user] = lambda: User(id=1, username="admin", role="admin")
database = check(client.get("/api/settings/database"))
assert database["type"] in {"PostgreSQL", "MariaDB"} and database["version"], database
for path in ("/api/health", "/api/settings", "/api/devices", "/api/segments", "/api/agents/overview", "/api/notifications"):
    check(client.get(path))
check(client.post("/api/segments", json={"name": "CI", "ip_start": "10.0.0.1", "ip_end": "10.0.0.254", "agent_report_limit": 1}), 201)

token = check(client.post("/api/agents/enrollment-tokens", json={"name": "ci", "expires_in_minutes": 60, "reusable": False}), 201)["token"]
identity = check(client.post("/api/agents/enroll", json={"token": token, "hostname": "ci-agent", "primary_mac": MAC,
                                                        "ip_addresses": ["10.0.0.5"], "platform": "linux"}))
headers = {"Authorization": f"Bearer {identity['agent_id']}.{identity['agent_secret']}"}
check(client.get("/api/agents/settings", headers=headers))
slot = check(client.post("/api/agents/report-slot", headers=headers, json={"reason": "initial", "ip_addresses": ["10.0.0.5"]}))
assert slot["decision"] == "go" and slot["lease_id"], slot
software = [{"name": f"package-{index}-" + "x" * 60, "version": "1.0"} for index in range(1500)]  # more than 64 KB
check(client.post("/api/agents/report", headers=headers, json={
    "sequence": 1, "hostname": "ci-agent", "primary_mac": MAC, "ip_addresses": ["10.0.0.5"], "platform": "linux",
    "software": software, "findings": [{"finding_type": "hardware", "key": "cpu", "value": {"model": "CI"}}]}))
overview = check(client.get("/api/agents/overview"))
assert overview["agents"] == 1 and overview["locations"][0]["name"] == "CI", overview
assert overview["items"][0]["last_result"] == "succeeded"
check(client.get(f"/api/devices/{identity['device_id']}/deep-scan/findings"))
check(client.get(f"/api/devices/{identity['device_id']}"))
with SessionLocal() as db:
    assert db.query(WindowsAgent).one().last_sequence == 1
    assert len(db.query(DeepScanFinding).filter_by(key="installed_software").one().value_json) > 100_000
print(f"PASS: {database['type']} {database['version']}")

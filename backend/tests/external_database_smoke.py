"""Run by CI against the database in DATABASE_URL: the real application with one agent and network scans."""
import asyncio
import os

from fastapi.testclient import TestClient

from backend.auth.dependencies import get_current_user
from backend.database import IS_SQLITE, SessionLocal
from backend.main import app
from backend.models import DeepScanFinding, Device, DeviceIpHistory, DevicePingSample, Setting, User, WindowsAgent
from backend.services import scanner

assert not IS_SQLITE, "DATABASE_URL is not set"
MAC = "02:00:00:00:00:77"


def check(response, status=200):
    assert response.status_code == status, f"{response.request.url}: {response.status_code} {response.text[:500]}"
    return response.json()


# No context manager: background discovery jobs are not part of this check.
client = TestClient(app, raise_server_exceptions=False)
assert check(client.post("/api/auth/login", json={"username": "admin", "password": os.environ.get("DEFAULT_ADMIN_PASSWORD", "admin")}))
app.dependency_overrides[get_current_user] = lambda: User(
    id=1, username="admin", role="admin", force_password_change=False, is_active=True, auth_source="local")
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

# Network scans with the real processing. Only the network itself is replaced.
def scan(hosts, routed=()):
    async def latencies(results):
        return {result.ip: 1.5 for result in results}
    scanner._arp_scan = lambda targets: [scanner.DiscoveryResult(ip=ip, mac=mac, source="direct") for ip, mac in hosts]
    scanner._nmap_ping_scan = lambda targets: [scanner.DiscoveryResult(ip=ip, mac=None, source="routed") for ip in routed]
    scanner._detect_local_host_result = lambda start, end: None
    scanner._measure_scan_latencies = latencies
    scanner._get_hostname = lambda ip: "scanned-" + ip.replace(".", "-")
    run = asyncio.run(scanner.run_scan("manual"))
    assert run.status == "done", run.error_message
    return run


with SessionLocal() as db:
    for key, value in {"scan_start": "198.51.100.1", "scan_end": "198.51.100.254", "scan_additional_targets": "203.0.113.0/24",
                       "dns_names_enabled": "true", "device_archive_after_days": "30"}.items():
        db.merge(Setting(key=key, value=value))
    db.commit()
first = scan([("198.51.100.10", "02:00:00:00:01:10"), ("198.51.100.11", "02:00:00:00:01:11")], ["203.0.113.5"])
assert (first.devices_found, first.devices_new) == (3, 3), (first.devices_found, first.devices_new)
second = scan([("198.51.100.20", "02:00:00:00:01:10"), ("198.51.100.11", "02:00:00:00:01:12")], ["203.0.113.5"])
assert second.devices_new == 1, second.devices_new  # address change of a known device, one replaced device
with SessionLocal() as db:
    moved = db.query(Device).filter_by(mac_address="02:00:00:00:01:10").one()
    assert moved.ip_address == "198.51.100.20"
    assert db.query(DeviceIpHistory).filter_by(device_id=moved.id).count() == 2
    assert db.query(DevicePingSample).filter_by(device_id=moved.id).count() == 2

# Every readable page and list. Databases differ most in grouping and sorting.
values = {"device_id": identity["device_id"], "segment_id": 1, "platform": "linux"}
skipped = {"/api/settings/update/check", "/api/admin/export/database"}  # internet access; SQLite only by design
checked, problems = 0, []
for path, methods in sorted(app.openapi()["paths"].items()):
    if "get" not in methods or path in skipped:
        continue
    target = path
    for name, value in values.items():
        target = target.replace("{" + name + "}", str(value))
    if "{" in target:
        continue
    response = client.get(target)
    checked += 1
    if response.status_code == 500:
        problems.append(target)
assert checked > 40 and not problems, (checked, problems)
with SessionLocal() as db:
    for key in ("advanced_view_enabled", "show_applications_nav", "show_patches_nav"):
        db.merge(Setting(key=key, value="true"))
    db.commit()
for path in ("/api/devices?search=scan&sort=hostname", "/api/inventory/applications?group_by=device", "/api/inventory/applications?group_by=application&search=package",
             "/api/inventory/patches?group_by=device", "/api/inventory/patches?search=kb&days=90", "/api/inventory/export?limit=50"):
    response = client.get(path)
    assert response.status_code == 200, f"{path}: {response.status_code}"
print(f"PASS: {checked} pages, {database['type']} {database['version']}")

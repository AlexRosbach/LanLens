"""Integrations can read everything LanLens stores, except secrets and administration."""
import importlib
import json
import os
import pkgutil
import unittest
from datetime import datetime, timedelta

os.environ.setdefault("SECRET_KEY", "api-coverage-tests-only-not-a-production-secret")

import httpx
from fastapi import APIRouter, FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend import routers
from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import (
    DeepScanFinding, DeepScanRun, Device, DeviceChangeEvent, DeviceIpHistory, Notification, PortScan, Service, Setting,
    User, WindowsAgent,
)
from backend.routers import agents, devices, inventory, inventory_export, notifications
from backend.services.api_tokens import READ_ROUTES
from backend.services.idoit import DEFAULT_MAPPING, _allowed_device_mapping_fields, device_payload, get_config
from backend.services.patch_history import IDOIT_PATCH_FIELDS, idoit_patch_values, normalize_patch_history

# GET routes integrations deliberately cannot call, each with its reason.
NOT_FOR_TOKENS = {
    "/api/admin/export/settings": "contains credentials",
    "/api/admin/export/database": "contains credentials",
    "/api/backups/selective": "backup with configuration",
    "/api/api-tokens": "token administration",
    "/api/agents/enrollment-tokens": "token administration",
    "/api/auth/me": "browser session",
    "/api/auth/providers": "sign-in page",
    "/api/auth/entra/start": "sign-in flow",
    "/api/auth/entra/callback": "sign-in flow",
    "/api/auth-providers/ldap": "sign-in configuration",
    "/api/auth-providers/entra": "sign-in configuration",
    "/api/auth-providers/audit": "account administration",
    "/api/users": "account administration",
    "/api/credentials": "credentials",
    "/api/credentials/{credential_id}": "credentials",
    "/api/snmp/profiles": "credentials",
    "/api/vsphere/config": "connection settings",
    "/api/cmdb/config": "connection settings",
    "/api/idoit/config": "connection settings",
    "/api/dns-names/config": "connection settings",
    "/api/settings": "server settings",
    "/api/settings/database": "server settings",
    "/api/certificates/config": "server settings",
    "/api/device-types/config": "server settings",
    "/api/traffic/config": "server settings",
    "/api/ai-analysis/config": "server settings",
    "/api/certificates/scan-endpoints/status": "progress of an action in the interface",
    "/api/settings/agent-reporting": "included in /api/agents/overview",
    "/api/settings/update/check": "server settings",
    "/api/debug/logs": "diagnostic log",
    "/api/connect/{device_id}/rdp": "file for a desktop client",
    "/api/idoit/test-application": "calls i-doit",
    "/api/vsphere/custom-fields": "calls vCenter",
    "/api/vsphere/tag-categories": "calls vCenter",
    "/api/idoit/sync-jobs/{job_id}": "progress of an action in the interface",
    "/api/inventory/applications/catalog-refresh/{job_id}": "progress of an action in the interface",
    "/api/agents/identity": "agent protocol",
    "/api/agents/connection": "agent protocol",
    "/api/agents/settings": "agent protocol",
    "/api/agents/{platform}/manifest": "agent protocol",
    "/api/agents/windows/install.ps1": "agent protocol",
    "/api/agents/windows/uninstall.ps1": "agent protocol",
    "/api/agents/windows/LanLensAgent.cs": "agent protocol",
    "/api/agents/windows/LanLensAgentTray.cs": "agent protocol",
    "/api/agents/windows/LanLensAgent.ico": "agent protocol",
    "/api/agents/linux/install.sh": "agent protocol",
    "/api/agents/linux/lanlens-agent.py": "agent protocol",
}
PATCHES = [
    {"Id": f"KB500000{index}", "Title": f"Update {index} (KB500000{index})", "Operation": 1, "Source": "windows_update",
     "Result": 4 if index == 3 else 2, "InstalledOn": f"2026-12-1{index}T03:00:00Z"} for index in range(1, 4)]


def registered_get_routes():
    found = set()
    for module in pkgutil.iter_modules(routers.__path__):
        loaded = importlib.import_module(f"backend.routers.{module.name}")
        for value in vars(loaded).values():
            if isinstance(value, APIRouter):
                found |= {route.path for route in value.routes if "GET" in (getattr(route, "methods", None) or ())}
    return found


class ApiCoverageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        user = User(username="tester", password_hash="unused")
        self.device = Device(mac_address="02:00:00:00:00:01", hostname="srv-01", ip_address="192.0.2.1", is_registered=True)
        self.other = Device(mac_address="02:00:00:00:00:02", hostname="srv-02", is_archived=True, is_registered=True,
                            last_seen=datetime.utcnow() - timedelta(days=30))
        self.db.add_all([user, self.device, self.other])
        self.db.flush()
        run = DeepScanRun(device_id=self.device.id, profile="windows_agent", status="done", triggered_by="agent")
        self.db.add(run)
        self.db.flush()
        for kind, key, value in (("hardware", "processor", {"Name": "Example CPU"}),
                                 ("software", "installed_software", [{"name": "7-Zip", "publisher": "Example", "version": "26.01"}]),
                                 ("patch", "patch_history", normalize_patch_history(PATCHES))):
            self.db.add(DeepScanFinding(device_id=self.device.id, run_id=run.id, finding_type=kind, key=key,
                                        value_json=json.dumps(value), source="lanlens_windows_agent"))
        self.db.add_all([
            WindowsAgent(agent_id="agent-1", device_id=self.device.id, secret_hash="do-not-export", platform="windows"),
            Service(device_id=self.device.id, name="Web", url="https://srv-01.example"),
            PortScan(device_id=self.device.id, open_ports=json.dumps([{"port": 443, "protocol": "tcp", "service": "https", "state": "open"}])),
            DeviceIpHistory(device_id=self.device.id, ip_address="192.0.2.1"),
        ])
        self.db.add_all([DeviceChangeEvent(device_id=self.device.id, event_type="test", source="test", message=str(index)) for index in range(5)])
        self.db.add_all([Notification(device_id=self.device.id, event_type="test", message=str(index)) for index in range(3)])
        self.db.commit()
        app = FastAPI()
        for module in (agents, devices, inventory, inventory_export, notifications):
            app.include_router(module.router)

        def database():
            with self.Session() as db:
                yield db
        app.dependency_overrides[get_db] = database
        app.dependency_overrides[get_current_user] = lambda: User(id=user_id, username="tester", password_hash="unused")
        user_id = user.id
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")

    async def asyncTearDown(self):
        await self.http.aclose()
        self.db.close()
        self.engine.dispose()

    def test_every_read_route_is_available_to_tokens_or_excluded_for_a_reason(self):
        routes = registered_get_routes()
        self.assertEqual(sorted(routes - set(READ_ROUTES) - NOT_FOR_TOKENS.keys()), [],
                         "Add new GET routes to READ_ROUTES, or to NOT_FOR_TOKENS with a reason")
        self.assertEqual(sorted(NOT_FOR_TOKENS.keys() & set(READ_ROUTES)), [])
        self.assertEqual(sorted(NOT_FOR_TOKENS.keys() - routes), [])

    async def test_export_contains_the_complete_device(self):
        response = await self.http.get("/api/inventory/export")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual((data["total"], data["next_offset"]), (2, None))
        record = data["items"][0]
        self.assertEqual(record["device"]["hostname"], "srv-01")
        self.assertEqual(record["services_and_ports"]["services"][0]["name"], "Web")
        self.assertEqual(record["services_and_ports"]["latest_port_scan"]["open_ports"][0]["port"], 443)
        self.assertEqual(record["ip_history"][0]["ip_address"], "192.0.2.1")
        self.assertEqual([item["key"] for item in record["findings"]], ["processor"])
        self.assertEqual(record["software"]["items"][0]["name"], "7-Zip")
        self.assertEqual((len(record["patches"]["entries"]), record["patches"]["summary"]["failed"]), (3, 1))
        self.assertEqual(record["agent"]["agent_id"], "agent-1")
        self.assertIsNone(data["items"][1]["patches"])
        self.assertTrue(data["items"][1]["device"]["is_archived"])
        self.assertIn("dhcp", data["disabled_sections"])
        self.assertNotIn("do-not-export", response.text)

    async def test_export_can_be_paged_narrowed_and_incremental(self):
        first = (await self.http.get("/api/inventory/export", params={"limit": 1, "include": "patches"})).json()
        self.assertEqual((len(first["items"]), first["next_offset"], set(first["items"][0])), (1, 1, {"device", "patches"}))
        since = (datetime.utcnow() - timedelta(days=1)).isoformat()
        self.assertEqual((await self.http.get("/api/inventory/export", params={"changed_since": since})).json()["total"], 1)
        self.assertEqual((await self.http.get("/api/inventory/export", params={"device_id": self.other.id})).json()["total"], 1)
        self.assertEqual((await self.http.get("/api/inventory/export", params={"include": "passwords"})).status_code, 400)

    async def test_lists_state_their_total_and_can_be_read_to_the_end(self):
        for path, total in ((f"/api/devices/{self.device.id}/timeline", 5), ("/api/inventory/changes", 5), ("/api/notifications", 3),
                            (f"/api/devices/{self.device.id}/ports", 1), ("/api/inventory/changes/export?format=json", 5)):
            with self.subTest(path=path):
                page = await self.http.get(path, params={"limit": 2} if "?" not in path else None)
                self.assertEqual(page.headers["x-total-count"], str(total))
        seen = []
        for offset in (0, 2, 4):
            seen += [row["id"] for row in (await self.http.get("/api/inventory/changes", params={"limit": 2, "offset": offset})).json()]
        self.assertEqual((len(seen), len(set(seen))), (5, 5))

    def test_all_patch_values_can_be_mapped_to_idoit(self):
        self.assertLessEqual(set(IDOIT_PATCH_FIELDS), _allowed_device_mapping_fields())
        self.assertTrue(all(DEFAULT_MAPPING["fields"][field] == "" for field in IDOIT_PATCH_FIELDS))
        config = get_config(self.db)
        config.mapping = {**DEFAULT_MAPPING, "fields": {field: f"C__CATG__CUSTOM_FIELDS_PATCH.f_{field}" for field in IDOIT_PATCH_FIELDS}}
        fields = device_payload(self.device, config, self.db)["fields"]
        self.assertEqual(fields["C__CATG__CUSTOM_FIELDS_PATCH.f_last_patch_at"], "2026-12-12")
        self.assertEqual(fields["C__CATG__CUSTOM_FIELDS_PATCH.f_patch_kb_numbers"], "KB5000002, KB5000001")
        self.assertEqual(fields["C__CATG__CUSTOM_FIELDS_PATCH.f_patch_failed_count"], "1")
        self.assertIn("Update 2", fields["C__CATG__CUSTOM_FIELDS_PATCH.f_patch_list"])
        # Windows did not report a reboot state, so nothing is claimed.
        self.assertNotIn("C__CATG__CUSTOM_FIELDS_PATCH.f_patch_reboot_required", fields)
        self.assertEqual(set(idoit_patch_values(None).values()), {None})


if __name__ == "__main__":
    unittest.main()

"""i-doit receives what a collector reported, corrected and complete, or nothing."""
import copy
import json
import os
import unittest
from datetime import datetime
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "idoit-accuracy-tests-only-not-a-production-secret")

import httpx
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import DeepScanFinding, DeepScanRun, Device, DeviceChangeEvent, IdoitDeviceSync, Setting, User
from backend.routers import inventory
from backend.services.idoit import (
    IdoitClient, IdoitConnectionError, _application_title_candidates, _cpu_details, _dialog_rows, _memory_entries,
    device_payload, get_config, sync_device_to_idoit, update_config,
)
from backend.services.patch_history import normalize_patch_history
from backend.tests.test_idoit_reconciliation_regressions import SnapshotClient

UNITS = {1: "KHz", 2: "MHz", 3: "GHz", 4: "THz"}
VMWARE_MODULES = [{"Capacity": 16 * 1024 ** 3, "DeviceLocator": f"RAM slot #{index}", "Manufacturer": "VMware Virtual RAM",
                   "PartNumber": "VMW-16384MB", "SMBIOSMemoryType": 2} for index in range(3)]


class IdoitServer(SnapshotClient):
    """Returns units as i-doit does and archives category entries."""
    dialog = [[{"id": "1", "title": "KHz"}, {"id": "2", "title": "MHz"},
               {"id": "3", "const": "C__FREQUENCY_UNIT__GHZ", "title": "GHz"}, {"id": "4", "title": "THz"}], []]
    unit_names = UNITS

    def __init__(self, config):
        super().__init__(config)
        self.archived = []

    async def call(self, method, params=None):
        if method == "cmdb.dialog.read":
            if isinstance(self.dialog, Exception):
                raise self.dialog
            return copy.deepcopy(self.dialog)
        if method == "cmdb.category.delete":
            self.archived.append(params["cateID"])
            rows = self.rows[params["category"]]
            next(row for row in rows if int(row["id"]) == params["cateID"])["status"] = "3"
            return {"success": True}
        result = await super().call(method, params)
        if method == "cmdb.category.read" and params["category"] == "C__CATG__CPU":
            for row in result:
                unit = row.get("frequency_unit")
                if isinstance(unit, int):
                    row["frequency_unit"] = {"id": str(unit), "title": self.unit_names[unit],
                                             "const": f"C__FREQUENCY_UNIT__{self.unit_names[unit].upper()}"}
        return result


class IdoitAccuracyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        self.device = Device(mac_address="02:00:00:00:00:11", hostname="host-01", is_registered=True)
        self.db.add(self.device)
        self.db.flush()
        self.db.add(IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42"))
        self.db.commit()
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test", "idoit_api_key": "synthetic"})
        self.client = IdoitServer(get_config(self.db))

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def finding(self, key, value, finding_type="hardware", source="lanlens_windows_agent"):
        run = DeepScanRun(device_id=self.device.id, profile="windows_agent", status="done")
        self.db.add(run)
        self.db.flush()
        self.db.add(DeepScanFinding(device_id=self.device.id, run_id=run.id, finding_type=finding_type,
                                    key=key, value_json=json.dumps(value), source=source))
        self.db.commit()

    async def sync(self):
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), \
                patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            return await sync_device_to_idoit(self.db, self.device)

    # ── CPU clock ────────────────────────────────────────────────────────────

    async def test_wrong_clock_speeds_in_idoit_are_corrected_with_value_and_unit(self):
        self.finding("processor", {"Name": "Example CPU", "NumberOfCores": 4, "MaxClockSpeed": 2500})
        for wrong in ({"frequency": 0, "frequency_unit": 3}, {"frequency": 2.5, "frequency_unit": 4}, {"frequency": 2.5}):
            with self.subTest(wrong=wrong):
                self.client.rows["C__CATG__CPU"] = [{"id": "7", "status": "2", "title": "Example CPU", **wrong}]
                self.client.writes.clear()
                result = await self.sync()
                self.assertEqual(result["warnings"], [])
                write = next(call for call in self.client.writes if call["category"] == "C__CATG__CPU")
                self.assertEqual((write["entry"], write["data"]["frequency"], write["data"]["frequency_unit"]), (7, 2.5, 3))
                self.client.writes.clear()
                await self.sync()
                self.assertFalse([call for call in self.client.writes if call["category"] == "C__CATG__CPU"])

    async def test_unreadable_unit_dialog_uses_the_documented_unit_and_verifies_it(self):
        self.finding("processor", {"Name": "Example CPU", "NumberOfCores": 4, "MaxClockSpeed": 2500})
        self.client.dialog = IdoitConnectionError("dialog unavailable", stage="dialog_read")
        self.client.rows["C__CATG__CPU"] = [{"id": "7", "status": "2", "title": "Example CPU", "frequency": 2.5, "frequency_unit": 4}]
        result = await self.sync()
        self.assertEqual(result["warnings"], [])
        self.assertEqual(self.client.rows["C__CATG__CPU"][0]["frequency_unit"], 3)
        # An installation with other numbers is noticed, not silently accepted.
        self.client.unit_names = {1: "Hz", 2: "KHz", 3: "MHz", 4: "GHz"}
        self.client.rows["C__CATG__CPU"] = []
        self.assertIn("stored the clock speed as MHz instead of GHz", " ".join((await self.sync())["warnings"]))
        # Its own entries show the right number, which then wins.
        self.client.rows["C__CATG__CPU"] = [{"id": "8", "status": "2", "title": "Other CPU", "frequency_unit": 4}]
        self.assertEqual((await self.sync())["warnings"], [])
        self.assertEqual(self.client.rows["C__CATG__CPU"][-1]["frequency_unit"], 4)

    async def test_dialog_without_ghz_names_the_reason(self):
        self.finding("processor", {"Name": "Example CPU", "NumberOfCores": 4, "MaxClockSpeed": 2500})
        self.client.dialog = [{"id": "1", "title": "MHz"}]
        warnings = " ".join((await self.sync())["warnings"])
        self.assertIn("only contains MHz", warnings)
        self.assertNotIn("frequency", self.client.rows["C__CATG__CPU"][0])

    def test_missing_clock_and_core_data_is_not_invented(self):
        for clock in (0, "0", None, 4294967295, "unknown"):
            self.assertNotIn("frequency", _cpu_details(json.dumps({"Name": "Example CPU", "MaxClockSpeed": clock})))
        self.assertEqual(_cpu_details(json.dumps({"Name": "Example @ 2.50GHz", "MaxClockSpeed": 0}))["frequency"], 2.5)
        details = _cpu_details("CPU(s): 8\nModel name: Example CPU @ 2.10GHz\nCPU MHz: 1197.4")
        self.assertEqual(details["frequency"], 2.1)
        self.assertNotIn("cores", details)
        self.assertEqual(_cpu_details("Architecture: aarch64\nCPU(s): 4"), {"description": "Logical processors: 4"})

    def test_dialog_rows_ignore_empty_wrapper_entries(self):
        self.assertEqual([row["id"] for row in _dialog_rows(IdoitServer.dialog)], ["1", "2", "3", "4"])
        self.assertIsNone(_dialog_rows([["GHz"]]))
        self.assertIsNone(_dialog_rows(None))

    # ── Memory ───────────────────────────────────────────────────────────────

    async def test_virtual_machine_has_one_memory_entry_and_old_modules_are_archived(self):
        category = "C__CATG__MEMORY"
        self.finding("physical_memory", VMWARE_MODULES)
        fields = device_payload(self.device, get_config(self.db), self.db)["fields"]
        self.assertEqual(fields["C__CATG__MEMORY.title"], [{"quantity": 1, "title": "System memory", "capacity": 48.0, "unit": 3}])
        self.client.rows[category] = [
            {"id": str(index + 1), "status": "2", "title": f"VMW-16384MB [LanLens memory: RAM slot #{index}]",
             "type": {"id": "2", "title": "DDR3"}, "capacity": 16, "unit": 3} for index in range(3)
        ] + [{"id": "9", "status": "2", "title": "Operator note", "capacity": 1, "unit": 3}]
        await self.sync()
        active = [row for row in self.client.rows[category] if row["status"] == "2"]
        self.assertEqual(sorted(row["title"] for row in active), ["Operator note", "System memory"])
        self.assertEqual(self.client.archived, [1, 2, 3])
        self.client.writes.clear()
        await self.sync()
        self.assertEqual(self.client.archived, [1, 2, 3])
        self.assertFalse([call for call in self.client.writes if call["category"] == category])

    async def test_physical_server_keeps_its_modules_with_the_real_type(self):
        category = "C__CATG__MEMORY"
        self.finding("computer_system", {"Manufacturer": "Dell Inc.", "Model": "PowerEdge R650"})
        self.finding("physical_memory", [
            {"Capacity": 32 * 1024 ** 3, "DeviceLocator": "A1", "Manufacturer": "Vendor", "PartNumber": "P-1", "SMBIOSMemoryType": 26},
            {"Capacity": 32 * 1024 ** 3, "DeviceLocator": "A2", "Manufacturer": "Unknown", "PartNumber": "Not Specified", "SMBIOSMemoryType": 2},
        ])
        self.client.rows[category] = [
            {"id": "1", "status": "2", "title": "P-1 [LanLens memory: A1]", "type": {"id": "26", "title": "Other"}, "capacity": 32, "unit": 3},
            {"id": "2", "status": "2", "title": "A2 [LanLens memory: A2]", "type": {"id": "2", "title": "DDR3"}, "capacity": 32, "unit": 3},
        ]
        await self.sync()
        rows = {row["id"]: row for row in self.client.rows[category]}
        self.assertEqual(rows["1"]["type"], "DDR4")
        self.assertIsNone(rows["2"]["type"])
        self.assertNotIn("manufacturer", rows["2"])
        self.assertEqual(self.client.archived, [])
        self.assertFalse(any("_legacy_type_id" in call["data"] for call in self.client.writes))
        # A type maintained by the operator is not cleared.
        rows["2"]["type"] = {"id": "5", "title": "DDR5"}
        await self.sync()
        self.assertEqual(rows["2"]["type"]["title"], "DDR5")

    def test_memory_is_only_taken_from_real_amounts(self):
        self.assertEqual(_memory_entries("               total        used\nMem:            15Gi       2.0Gi"),
                         [{"quantity": 1, "title": "System memory", "capacity": 15.0, "unit": 3}])
        for raw in ("", "command not found: 127", '[{"Capacity":171798', json.dumps([{"DeviceLocator": "B1"}]),
                    "# dmidecode 3.3\nMemory Device\n\tSize: No Module Installed\n\tType: Unknown\n"):
            self.assertEqual(_memory_entries(raw), [], raw)

    # ── Application matching ─────────────────────────────────────────────────

    async def test_windows_titles_and_container_images_match_their_application(self):
        names = {"1": "7-zip", "2": "LanLens", "3": "n8n", "4": "Portainer", "5": "Pi-hole", "6": "PostgreSQL",
                 "7": "Vaultwarden", "8": "Grafana", "9": "Notepad++"}

        class Catalog(IdoitClient):
            async def read_objects(self, params):
                title = params["filter"].get("title")
                return [{"id": oid, "title": name, "type_const": "C__OBJTYPE__APPLICATION"} for oid, name in names.items()
                        if not title or title == name]

            async def create_object(self, title, object_type):
                raise AssertionError("existing applications must be reused: " + title)

        client = Catalog(get_config(self.db))
        for title, expected in {
            "7-Zip 26.01 (x64 edition)": "1", "7-Zip 26.01 (x64)": "1", "Notepad++ (64-bit x64)": "9",
            "alexrosbach/lanlens": "2", "docker.io/alexrosbach/lanlens": "2", "n8nio/n8n": "3", "docker.n8n.io/n8nio/n8n": "3",
            "portainer/portainer-ce": "4", "pihole/pihole": "5", "postgres": "6", "vaultwarden/server": "7", "grafana/grafana-oss": "8",
        }.items():
            with self.subTest(title=title):
                self.assertEqual((await client.resolve_application(title, create_missing=True))["object_id"], expected)
        for title in ("grafana/agent", "example/other", "alexrosbach/lanlens-tools"):
            self.assertIsNone((await client.resolve_application(title))["object_id"], title)
        self.assertEqual(_application_title_candidates("Example Editor Enterprise Edition"), ["Example Editor Enterprise Edition"])


class PatchInventoryApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        app = FastAPI()
        app.include_router(inventory.router)

        def db_dependency():
            with self.Session() as db:
                yield db

        app.dependency_overrides[get_db] = db_dependency
        app.dependency_overrides[get_current_user] = lambda: User(username="tester", password_hash="unused")
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")

    async def asyncTearDown(self):
        await self.http.aclose()
        self.db.close()
        self.engine.dispose()

    def report(self, device, entries, status="done"):
        run = DeepScanRun(device_id=device.id, profile="windows_agent", status=status)
        self.db.add(run)
        self.db.flush()
        value = normalize_patch_history(json.dumps(entries))
        self.db.add(DeepScanFinding(device_id=device.id, run_id=run.id, finding_type="patch", key="patch_history",
                                    value_json=json.dumps(value), source="lanlens_windows_agent"))
        self.db.commit()

    async def test_endpoint_follows_the_feature_switch_and_lists_current_patches(self):
        self.assertEqual((await self.http.get("/api/inventory/patches")).status_code, 403)
        self.db.add_all([Setting(key=key, value="true") for key in ("advanced_view_enabled", "show_patches_nav")])
        hosts = [Device(mac_address=f"02:00:00:00:01:0{index}", hostname=f"win-{index}", is_registered=True) for index in range(3)]
        hosts[2].is_archived = True
        self.db.add_all(hosts)
        self.db.commit()
        patch_item = {"Id": "KB5031364", "Title": "Kumulatives Update (KB5031364)", "InstalledOn": datetime.utcnow().strftime("%Y-%m-%d"),
                      "Operation": 1, "Result": 2, "Source": "windows_update"}
        self.report(hosts[0], [{**patch_item, "Id": "KB1000001", "Title": "Superseded report (KB1000001)"}])
        for host in hosts:
            self.report(host, [patch_item])
        self.report(hosts[1], [], status="error")
        data = (await self.http.get("/api/inventory/patches")).json()
        self.assertEqual([(row["kb"], row["device_count"]) for row in data["patches"]], [("KB5031364", 2)])
        detail = (await self.http.get("/api/inventory/patches", params={"patch_id": data["patches"][0]["id"], "days": 30})).json()
        self.assertEqual([row["device_name"] for row in detail["installations"]], ["win-0", "win-1"])
        devices = (await self.http.get("/api/inventory/patches", params={"group_by": "device", "device": "win-1"})).json()
        self.assertEqual([(row["name"], row["patch_count"]) for row in devices["devices"]], [("win-1", 1)])
        own = (await self.http.get("/api/inventory/patches", params={"selected_device_id": hosts[0].id})).json()
        self.assertEqual(own["total"], 1)
        self.assertEqual((await self.http.get("/api/inventory/patches", params={"platform": "macos"})).status_code, 422)

    async def test_umlauts_of_existing_timeline_entries_are_readable(self):
        device = Device(mac_address="02:00:00:00:02:01", hostname="win", is_registered=True)
        self.db.add(device)
        self.db.flush()
        self.db.add(DeviceChangeEvent(device_id=device.id, event_type="inventory_finding_changed", field_name="patch/patch_history",
                                      source="lanlens_windows_agent", message="new: Qualit\u201etsupdate f\x81r Windows"))
        self.db.commit()
        self.assertEqual((await self.http.get("/api/inventory/changes")).json()[0]["message"], "new: Qualit\u00e4tsupdate f\u00fcr Windows")
        export = await self.http.get("/api/inventory/changes/export", params={"format": "json"})
        self.assertIn("f\u00fcr Windows", json.dumps(export.json(), ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()

"""Exercise resolved identities against a persistent, isolated CMDB snapshot."""
import copy
import json
import unittest
from collections import Counter
from unittest.mock import AsyncMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.database import Base
from backend.models import DeepScanFinding, DeepScanRun, Device, IdoitDeviceSync, VsphereConnection, VsphereInventoryObject
from backend.services.idoit import (
    IdoitClient, VMWARE_CPU_TITLE, _category_payloads, _coalesce_application_assignments,
    _container_entries, _resolve_operating_system_entry, device_payload, get_config, sync_all_registered_devices_to_idoit,
    sync_device_to_idoit, update_config,
)


class SnapshotClient(IdoitClient):
    def __init__(self, config):
        super().__init__(config)
        self.rows = {}
        self.reads = Counter()
        self.writes = []
        self.object = {"id": "42", "type_title": "Client", "sysid": "SYS-42"}
        self.title_updates = []
        self.applications = [{"id": "101", "title": "Example Runtime", "type_const": "C__OBJTYPE__APPLICATION", "status": "2"}]

    async def call(self, method, params=None):
        params = params or {}
        if method == "idoit.login":
            return {"session-id": "synthetic-session"}
        if method == "idoit.logout":
            return True
        if method == "cmdb.object.update":
            self.title_updates.append(params["title"])
            self.object["title"] = params["title"]
            return True
        if method == "cmdb.object.read":
            return copy.deepcopy(self.object)
        if method == "cmdb.objects.read":
            title = params.get("filter", {}).get("title")
            return copy.deepcopy([row for row in self.applications if not title or title == row["title"]])
        category = params["category"]
        rows = self.rows.setdefault(category, [])
        if method == "cmdb.category.read":
            self.reads[category] += 1
            return copy.deepcopy(rows)
        if method != "cmdb.category.save":
            raise AssertionError((method, params))
        self.writes.append(copy.deepcopy(params))
        if params.get("entry"):
            row = next(row for row in rows if int(row["id"]) == params["entry"])
            row.update(params["data"])
        else:
            next_id = max((int(row["id"]) for row in rows), default=0) + 1
            row = {"id": str(next_id), "status": "2", **params["data"]}
            rows.append(row)
        return {"success": True, "entry": int(row["id"])}


class IdoitReconciliationRegressions(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()
        self.device = Device(mac_address="00:11:22:33:44:55", hostname="review-vm", is_registered=True)
        self.db.add(self.device)
        self.db.commit()
        self.config = get_config(self.db)
        self.client = SnapshotClient(self.config)

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def cpu_payload(self, count):
        with patch("backend.services.idoit.vmware_hardware_inventory", return_value=({}, {self.device.id: {"cpu_count": count}})):
            categories, _ = _category_payloads(device_payload(self.device, self.config, self.db)["fields"])
        return categories["C__CATG__CPU"]

    def finding(self, finding_type, key, value):
        run = DeepScanRun(device_id=self.device.id, profile="linux_agent", status="done")
        self.db.add(run)
        self.db.flush()
        self.db.add(DeepScanFinding(device_id=self.device.id, run_id=run.id, finding_type=finding_type,
                                   key=key, value_json=json.dumps(value), source="lanlens_linux_agent"))
        self.db.commit()

    async def test_vmware_os_promoted_in_place_by_deep_scan_without_repeat_writes(self):
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test",
                                "idoit_api_key": "synthetic"})
        self.device.idoit_sync_enabled = True
        state = IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42", idoit_sysid="SYS-42")
        self.db.add_all([state, VsphereConnection(id=1, enabled=True),
                         VsphereInventoryObject(connection_id=1, device_id=self.device.id, kind="vm",
                                                external_id="vm-42", name="review-vm", match_status="existing",
                                                metadata_json=json.dumps({"guest_os": "Debian GNU/Linux 12 (64-bit)",
                                                                          "guest_os_source": "guest"}))])
        self.db.commit()
        self.client.object["title"] = "review-vm"
        self.client.applications = [{"id": str(i), "title": title, "type_const": "C__OBJTYPE__OPERATING_SYSTEM", "status": "2"}
                                    for i, title in enumerate(("Debian GNU/Linux 12", "Ubuntu 24.04 LTS"), 150)]
        category = "C__CATG__OPERATING_SYSTEM"
        unrelated = {"id": "5", "application": 149, "status": "2", "description": "Manual"}
        self.client.rows[category] = [unrelated.copy()]
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), \
                patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            first = await sync_device_to_idoit(self.db, self.device)
            self.assertTrue(first["upstream_write_performed"], first)
            rows = self.client.rows[category]
            self.assertEqual(len(rows), 2, first)
            self.assertEqual((rows[1]["application"], rows[1]["assigned_version"]), (150, "12"))
            self.assertEqual(json.loads(state.vmware_os_assignment)["entry_id"], rows[1]["id"])
            self.client.writes.clear()
            await sync_device_to_idoit(self.db, self.device)
            self.assertEqual(self.client.writes, [])

            self.finding("os", "release", 'PRETTY_NAME="Ubuntu 24.04 LTS"')
            changed = await sync_device_to_idoit(self.db, self.device)
            self.assertEqual(len(rows), 2, changed)
            self.assertEqual(rows[0], unrelated)
            self.assertEqual((rows[1]["application"], rows[1]["assigned_version"]), (151, "24.04"))
            self.assertEqual([w["entry"] for w in self.client.writes if w["category"] == category], [6])
            self.assertIsNone(state.vmware_os_assignment)
            self.client.writes.clear()
            await sync_device_to_idoit(self.db, self.device)
            self.assertEqual(self.client.writes, [])

    async def test_vmware_fallback_never_redirects_modified_or_licensed_os(self):
        category = "C__CATG__OPERATING_SYSTEM"
        previous = {"entry_id": "17", "data": {"application": 101, "assigned_version": "12"}}
        for change in ({"description": "Operator note"}, {"assigned_license": {"ref_id": 88}},
                       {"installDate": "2026-01-01"}, {"application": 103}):
            with self.subTest(change=change):
                client = SnapshotClient(self.config)
                manual = {"id": "17", "status": "2", **previous["data"], **change}
                client.rows[category] = [manual.copy()]
                await client.reconcile_category("42", category, [{"application": 102}], vmware_os_assignment=previous)
                self.assertEqual(client.rows[category][0], manual)

    async def test_non_windows_os_respects_creation_policy_and_cache(self):
        self.client.create_object = AsyncMock(return_value="150")
        run = {}
        os = {"title": "Debian GNU/Linux 12", "assigned_version": "12"}
        entry, _, warnings = await _resolve_operating_system_entry(self.client, os, False, run)
        self.assertIsNone(entry)
        self.assertTrue(warnings)
        self.client.create_object.assert_not_awaited()
        for _ in range(2):
            entry, _, warnings = await _resolve_operating_system_entry(self.client, os, True, run)
            self.assertEqual(entry, {"application": 150, "assigned_version": "12"})
            self.assertEqual(warnings, [])
        self.client.create_object.assert_awaited_once_with(os["title"], "C__OBJTYPE__OPERATING_SYSTEM")

    async def test_repeat_sync_does_not_write_and_real_changes_are_sent_once(self):
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test",
                                "idoit_api_key": "synthetic", "idoit_patch_logbook_enabled": True})
        self.device.idoit_sync_enabled = True
        self.db.add(IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42", idoit_sysid="SYS-42"))
        self.db.commit()
        self.client.object["title"] = " review-vm "
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), \
                patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            first = await sync_device_to_idoit(self.db, self.device)
            self.assertTrue(first["upstream_write_performed"])  # first category inserts
            self.assertEqual(self.client.title_updates, [])
            self.client.writes.clear()

            # Full, manual comparisons and the scheduled fast path are all read-only.
            for type_title in ("Client", "Server"):
                self.client.object["type_title"] = type_title
                bulk = await sync_all_registered_devices_to_idoit(self.db)
                self.assertEqual((bulk["success"], bulk["failure"], bulk["skipped"]), (1, 0, 0))
                self.assertEqual(bulk["results"][0]["action"], "unchanged")
                self.assertFalse(bulk["results"][0]["upstream_write_performed"])
            auto = await sync_device_to_idoit(self.db, self.device, mode="auto", skip_unchanged=True)
            self.assertTrue(auto["skipped"])
            self.assertEqual(self.client.title_updates, [])
            self.assertEqual(self.client.writes, [])

            # A label change affects the title only, even when the object type differs.
            self.device.label = "Review-VM"
            self.db.commit()
            renamed = await sync_device_to_idoit(self.db, self.device, mode="auto", skip_unchanged=True)
            self.assertTrue(renamed["upstream_write_performed"])
            self.assertEqual(self.client.title_updates, ["Review-VM"])
            self.assertEqual(self.client.writes, [])

            self.device.purpose = "Test lab"
            self.db.commit()
            changed = await sync_device_to_idoit(self.db, self.device)
            self.assertTrue(changed["upstream_write_performed"])
            again = await sync_device_to_idoit(self.db, self.device)
            self.assertFalse(again["upstream_write_performed"])
            self.assertEqual(self.client.title_updates, ["Review-VM"])
            self.assertEqual([call["data"] for call in self.client.writes], [{"purpose": "Test lab"}])

    async def test_explicit_global_title_mapping_does_not_fight_device_label(self):
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test",
                                "idoit_api_key": "synthetic",
                                "idoit_mapping_json": {"fields": {"hostname": "C__CATG__GLOBAL.title"}}})
        self.device.label = "Different display name"
        self.db.add(IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42"))
        self.db.commit()
        self.client.object["title"] = self.device.hostname
        self.client.rows["C__CATG__GLOBAL"] = [{"id": "7", "title": self.device.hostname}]
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), \
                patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            result = await sync_device_to_idoit(self.db, self.device)
        self.assertEqual(result["action"], "unchanged")
        self.assertEqual(self.client.title_updates, [])
        self.assertEqual(self.client.writes, [])

    async def test_dialog_ids_and_line_endings_do_not_trigger_writes(self):
        global_category, drive = "C__CATG__GLOBAL", "C__CATG__DRIVE"
        self.client.rows[global_category] = [{"id": "7", "cmdb_status": {"id": "10", "title": "Out of operation"},
                                              "description": "First\r\nSecond"}]
        self.client.rows[drive] = [{"id": "8", "status": {"id": "2", "title": "Normal"}, "serial": "AB123"}]
        for category, data in ((global_category, {"cmdb_status": 10, "description": "First\nSecond"}),
                               (drive, {"serial": "AB123"})):
            result = await self.client.reconcile_category("42", category, [data])
            self.assertEqual(result[0]["status"], "unchanged")
        self.assertEqual(self.client.writes, [])
        await self.client.reconcile_category("42", global_category, [{"cmdb_status": 6}])
        self.assertEqual([call["data"] for call in self.client.writes], [{"cmdb_status": 6}])

    async def test_vmware_resize_and_later_guest_model_keep_one_cpu_identity(self):
        category = "C__CATG__CPU"
        for count, expected in ((2, "created"), (4, "updated"), (4, "unchanged")):
            self.client.category_snapshot = {}
            self.client.reads.clear()
            result = await self.client.reconcile_category("42", category, [self.cpu_payload(count)])
            self.assertEqual(result[0]["status"], expected)
            self.assertEqual(self.client.reads[category], 1)
            self.assertEqual(len(self.client.rows[category]), 1)
            self.assertEqual(self.client.rows[category][0]["cores"], count)
            self.assertEqual(self.client.rows[category][0]["title"], VMWARE_CPU_TITLE)
        self.finding("hardware", "processor", {"Name": "Guest CPU model", "NumberOfCores": 1})
        self.client.category_snapshot = {}
        result = await self.client.reconcile_category("42", category, [self.cpu_payload(8)])
        self.assertEqual(result[0]["status"], "updated")
        self.assertEqual(len(self.client.rows[category]), 1)
        self.assertEqual(self.client.rows[category][0]["title"], "Guest CPU model")
        self.assertEqual(self.client.rows[category][0]["cores"], 8)

    async def test_certificate_is_not_created_again_when_idoit_returns_another_date_notation(self):
        category = "C__CATG__CERTIFICATE"
        data = {"type": "SSL/TLS", "common_name": "srv.example.test", "expire_date": "2026-07-01",
                "description": "Subject: CN=srv.example.test\nDiscovered by LanLens"}
        for returned in ("2026-07-01", "01.07.2026", {"title": "01.07.2026", "prop_type": "date"}, "07/01/2026"):
            with self.subTest(returned=returned):
                self.client.rows[category] = []
                self.client.category_snapshot = {}
                result = await self.client.reconcile_category("42", category, [dict(data)])
                self.assertEqual(result[0]["status"], "created")
                self.client.rows[category][0]["expire_date"] = returned
                for _ in range(3):
                    self.client.category_snapshot = {}
                    result = await self.client.reconcile_category("42", category, [dict(data)])
                    self.assertEqual(result[0]["status"], "unchanged")
                self.assertEqual(len(self.client.rows[category]), 1)
        self.client.category_snapshot = {}
        renewed = await self.client.reconcile_category("42", category, [{**data, "expire_date": "2026-10-01"}])
        self.assertEqual(renewed[0]["status"], "created")
        self.assertEqual(len(self.client.rows[category]), 2)

    async def test_unique_legacy_count_cpu_migrates_but_foreign_rows_are_preserved(self):
        category = "C__CATG__CPU"
        foreign = {"id": "10", "status": "2", "title": "2 vCPU", "cores": 2, "description": "Operator-managed CPU"}
        legacy = {"id": "11", "status": "2", "title": "2 vCPU", "cores": "2", "description": "Virtual CPUs: 2 (VMware)"}
        self.client.rows[category] = [copy.deepcopy(foreign), legacy]
        self.client.category_snapshot = {}
        result = await self.client.reconcile_category("42", category, [self.cpu_payload(4)])
        self.assertEqual(result[0]["status"], "updated")
        self.assertEqual(result[0]["entry_id"], "11")
        self.assertEqual(self.client.rows[category][0], foreign)
        self.assertEqual(len(self.client.rows[category]), 2)
        self.assertEqual(self.client.reads[category], 1)
        self.assertEqual((await self.client.reconcile_category("42", category, [self.cpu_payload(4)]))[0]["status"], "unchanged")
        self.assertEqual(self.client.reads[category], 1)

    async def test_ambiguous_legacy_cpu_inventory_is_not_modified_or_extended(self):
        category = "C__CATG__CPU"
        self.client.rows[category] = [
            {"id": str(count), "status": "2", "title": f"{count} vCPU", "cores": count,
             "description": f"Virtual CPUs: {count} (VMware)"} for count in (2, 4)
        ]
        before = copy.deepcopy(self.client.rows)
        result = await self.client.reconcile_category("42", category, [self.cpu_payload(8)])
        self.assertEqual(result[0]["status"], "ambiguous")
        self.assertEqual(self.client.writes, [])
        self.assertEqual(self.client.rows, before)

    async def test_ordinary_similarly_named_cpu_is_not_claimed_as_vmware(self):
        category = "C__CATG__CPU"
        foreign = {"id": "1", "status": "2", "title": "2 vCPU", "cores": 2, "description": "Operator inventory"}
        self.client.rows[category] = [copy.deepcopy(foreign)]
        result = await self.client.reconcile_category("42", category, [self.cpu_payload(4)])
        self.assertEqual(result[0]["status"], "created")
        self.assertEqual(self.client.rows[category][0], foreign)

    async def test_real_sync_coalesces_architecture_aliases_into_one_assignment(self):
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test", "idoit_api_key": "synthetic"})
        self.db.add(IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42"))
        self.db.commit()
        self.finding("software", "installed_software", [
            {"name": "Example Runtime (x86)", "version": "1.0", "publisher": "Example"},
            {"name": "Example Runtime (x64)", "version": "1.0", "publisher": "Example"},
            {"name": "Example Runtime (x64)", "version": "2.0", "publisher": "Example"},
        ])
        category = "C__CATG__APPLICATION"
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            for expected_writes in (1, 0):
                self.client.reads.clear()
                self.client.writes.clear()
                result = await sync_device_to_idoit(self.db, self.device)
                self.assertEqual(result["status"], "synced")
                self.assertEqual(len(self.client.rows[category]), 1)
                self.assertEqual(self.client.rows[category][0]["assigned_version"], "1.0")
                self.assertEqual(sum(call["category"] == category for call in self.client.writes), expected_writes)
                self.assertEqual(self.client.reads[category], 1)

    async def test_conflicting_alias_fields_still_refuse_all_writes(self):
        entries = _coalesce_application_assignments([
            {"application": 101, "assigned_version": "1.0", "description": "Publisher: Vendor A"},
            {"application": 101, "assigned_version": "1.0", "description": "Publisher: Vendor B"},
        ])
        result = await self.client.reconcile_category("42", "C__CATG__APPLICATION", entries)
        self.assertEqual([row["status"] for row in result], ["ambiguous", "ambiguous"])
        self.assertEqual(self.client.writes, [])
        operator_rows = [
            {"application": 101, "assigned_version": "1.0", "description": "Operator note A"},
            {"application": 101, "assigned_version": "1.0", "description": "Operator note B"},
        ]
        self.assertEqual(_coalesce_application_assignments(operator_rows), operator_rows)

    async def test_explicit_overwrite_updates_canonical_manual_assignment_without_creating_another(self):
        category = "C__CATG__APPLICATION"
        self.client.rows[category] = [
            {"id": "9", "status": "2", "application": 101, "assigned_version": "1.0", "description": "Operator note"},
            {"id": "3", "status": "2", "application": 101, "assigned_version": "0.9", "description": "Older operator note"},
        ]
        result = await self.client.reconcile_category("42", category, [{
            "application": 101, "assigned_version": "2.0", "description": "Publisher: Example",
        }], overwrite_existing=True)
        self.assertEqual(result[0]["status"], "updated")
        self.assertEqual(result[0]["entry_id"], "3")
        self.assertEqual(len(self.client.rows[category]), 2)
        self.assertEqual(self.client.rows[category][1]["assigned_version"], "2.0")

    async def test_container_sync_retries_missing_image_and_retains_tag_without_creating_catalog_objects(self):
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test",
                                "idoit_api_key": "synthetic", "idoit_create_policy": "create_missing"})
        self.db.add(IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42"))
        self.db.commit()
        self.finding("container", "docker_containers", '\n'.join([
            json.dumps({"ID": "a", "Image": "redis:7.4", "Names": "cache-a"}),
            json.dumps({"ID": "b", "Image": "redis:7.4", "Names": "cache-b"}),
        ]))
        category = "C__CATG__APPLICATION"
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            unresolved = await sync_device_to_idoit(self.db, self.device, skip_unchanged=True)
            self.assertEqual(unresolved["status"], "synced_with_warnings")
            self.assertIsNone(self.db.query(IdoitDeviceSync).filter_by(device_id=self.device.id).one().last_error)
            self.assertFalse(any(call["category"] == category for call in self.client.writes))
            # A later catalog entry is discovered on the next sync despite an
            # unchanged device payload. The fake rejects catalog creation calls.
            self.client = SnapshotClient(self.config)
            self.client.applications = [{"id": "202", "title": "redis", "type_const": "C__OBJTYPE__APPLICATION", "status": "2"}]
        with patch("backend.services.idoit.IdoitClient", return_value=self.client), patch("backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)):
            matched = await sync_device_to_idoit(self.db, self.device, skip_unchanged=True)
            self.assertEqual(matched["status"], "synced")
            self.assertEqual(self.client.reads[category], 1)
            self.assertEqual(len(self.client.rows[category]), 1)
            assignment = self.client.rows[category][0]
            self.assertEqual(assignment["application"], 202)
            self.assertEqual(assignment["assigned_version"], "7.4")
            self.assertIn("Container: cache-a", assignment["description"])
            self.assertIn("Container: cache-b", assignment["description"])
            self.assertIn("Image: redis:7.4", assignment["description"])

    def test_container_images_parse_json_tsv_and_kubernetes_without_raw_titles(self):
        entries = _container_entries([
            json.dumps({"ID": "abc123", "Image": "registry.example.test:5000/team/app:1.2", "Names": "api"}),
            "def456\tregistry.example.test:5000/team/app:1.2\tworker\tUp 2 hours",
            {"items": [{"metadata": {"name": "cache-pod", "namespace": "demo"},
                        "spec": {"containers": [{"image": "redis:7.4"}]}}]},
            {"Image": "example@sha256:" + "a" * 64, "Names": ["digest-container"]},
            {"Image": "pinned:1.0@sha256:" + "b" * 64, "Names": "pinned-container"},
            {"ID": "missing-image"},
            '{"Image":"broken',
            "Legacy Product",
        ])
        by_title = {row["title"]: row for row in entries}
        self.assertEqual(set(by_title), {"registry.example.test:5000/team/app", "redis", "example", "pinned", "Legacy Product"})
        self.assertEqual(by_title["registry.example.test:5000/team/app"]["assigned_version"], "1.2")
        self.assertIn("Container: api", by_title["registry.example.test:5000/team/app"]["description"])
        self.assertIn("Container: worker", by_title["registry.example.test:5000/team/app"]["description"])
        self.assertEqual(by_title["redis"]["assigned_version"], "7.4")
        self.assertIn("demo/cache-pod", by_title["redis"]["description"])
        self.assertEqual(by_title["example"]["assigned_version"], "sha256:" + "a" * 64)
        self.assertEqual(by_title["pinned"]["assigned_version"], "sha256:" + "b" * 64)
        self.assertIn("Image: pinned:1.0@sha256:", by_title["pinned"]["description"])

    def test_engine_metadata_does_not_become_application_inventory(self):
        self.finding("container", "docker_info", {"ServerVersion": "1.0", "Containers": 10})
        self.finding("container", "docker_containers", '{"ID":"a","Image":"redis:7.4","Names":"cache"}')
        categories, _ = _category_payloads(device_payload(self.device, self.config, self.db)["fields"])
        self.assertEqual([row["title"] for row in categories["C__CATG__APPLICATION"]], ["redis"])
        self.assertEqual(categories["C__CATG__APPLICATION"][0]["assigned_version"], "7.4")

    def test_selected_current_vmware_tags_reach_the_configured_idoit_category(self):
        connection = VsphereConnection(id=1, enabled=True, visible_fields_json=json.dumps(["tags"]))
        observation = VsphereInventoryObject(connection_id=1, kind="vm", external_id="vm-1",
            name="review-vm", device_id=self.device.id, match_status="existing", metadata_json=json.dumps({
                "tags": [{"category": "Role", "name": "Production"}, {"category": "Role", "name": "Web"}],
            }))
        self.db.add_all([connection, observation])
        self.db.commit()
        config = update_config(self.db, {"idoit_mapping_json": {
            "fields": {"vsphere_tags": "C__CATG__GLOBAL.description"},
        }})
        categories, _ = _category_payloads(device_payload(self.device, config, self.db)["fields"])
        self.assertEqual(categories["C__CATG__GLOBAL"]["description"], "Role: Production\nRole: Web")
        for enabled, fields, status in ((False, ["tags"], "existing"), (True, [], "existing"), (True, ["tags"], "stale")):
            with self.subTest(enabled=enabled, fields=fields, status=status):
                connection.enabled = enabled
                connection.visible_fields_json = json.dumps(fields)
                observation.match_status = status
                self.db.commit()
                payload = device_payload(self.device, config, self.db)
                self.assertNotIn("C__CATG__GLOBAL.description", payload["fields"])

    def test_compatible_software_and_container_evidence_is_retained(self):
        entries = _coalesce_application_assignments([
            {"application": 101, "assigned_version": "1.0", "description": "Publisher: Example"},
            {"application": 101, "assigned_version": "1.0", "description": "Image: example:1.0\nContainer: api"},
        ])
        self.assertEqual(len(entries), 1)
        self.assertEqual(set(entries[0]["description"].splitlines()), {"Publisher: Example", "Image: example:1.0", "Container: api"})

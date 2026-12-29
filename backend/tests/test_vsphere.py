import os
import json
import unittest
from xml.etree import ElementTree
from datetime import datetime, timedelta
from unittest.mock import patch, AsyncMock
from fastapi import HTTPException
from pydantic import ValidationError

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-vsphere-inventory-123456")
from backend.services.notification import PinnedHttpResponse
from backend.services.operating_system import vmware_os_title
from backend.routers.vsphere import _client, _set_feature_enabled
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from backend.database import Base
from backend.models import Device, DeviceChangeEvent, DeviceHostRelationship, VsphereConnection, VsphereInventoryObject, Setting
from backend.services.vsphere import VsphereClient, VsphereError, reconcile_inventory, validate_endpoint, disk_inventory, idoit_vsphere_values, sysid_annotation, writeback_idoit_sysid


class VsphereTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()
        self.db.add(VsphereConnection(id=1))
        self.db.flush()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_feature_enable_without_credentials(self):
        row = _set_feature_enabled(self.db, True)
        self.assertTrue(row.enabled)
        self.assertEqual(row.endpoint, "")
        with self.assertRaises(HTTPException):
            _client(row)
        row.endpoint = "https://vc.example.test"
        _set_feature_enabled(self.db, False)
        self.assertFalse(row.enabled)
        self.assertEqual(row.endpoint, "https://vc.example.test")

    def test_vmware_inventory_imports_custom_fields_and_sysid_without_overwriting(self):
        from backend.services.vsphere import device_vsphere_inventory
        from backend.models import IdoitDeviceSync
        import json
        connection = self.db.get(VsphereConnection, 1)
        connection.enabled = True
        connection.read_sysid = True
        connection.sysid_field_key = 7
        connection.attribute_mappings_json = json.dumps({"7": "Inventory reference", "8": "Cost center"})
        device = Device(mac_address="00:50:56:12:34:56", hostname="example")
        self.db.add(device)
        self.db.flush()
        item = {"kind": "vm", "external_id": "vm-1", "name": "example", "macs": [device.mac_address],
                "ips": [], "instance_uuid": "11111111-2222-3333-4444-555555555555",
                "cpu_count": 4, "memory_size_mib": 8192, "attributes": {"7": "SYS-123", "8": "Example"}}
        reconcile_inventory(self.db, 1, [item], datetime.utcnow())
        state = self.db.query(IdoitDeviceSync).filter_by(device_id=device.id).one()
        self.assertEqual(state.idoit_sysid, "SYS-123")
        inventory = device_vsphere_inventory(self.db, device.id)[0]
        self.assertEqual(inventory["fields"]["cpu_count"], 4)
        self.assertEqual(inventory["custom_fields"][1]["value"], "Example")
        item["attributes"]["7"] = "SYS-456"
        reconcile_inventory(self.db, 1, [item], datetime.utcnow())
        self.assertEqual(state.idoit_sysid, "SYS-123")

    async def test_read_vm_attributes_falls_back_to_documented_value_and_filters_keys(self):
        client = VsphereClient("https://vc.example.test", "test", "test")
        client._vi_request = AsyncMock(side_effect=[(None, None), ([
            {"key": 7, "value": "Example SYSID"},
            {"key": 8, "value": "Example department"},
            {"key": 9, "value": "Not selected"},
            {"key": 10, "value": "Conflicting A"},
            {"key": 10, "value": "Conflicting B"},
        ], None)])
        self.assertEqual(await client._read_vm_attributes("vm-1", {7, 8, 10}),
                         {"7": "Example SYSID", "8": "Example department"})
        self.assertEqual(client._vi_request.call_args_list[1].args[:2], ("GET", "/VirtualMachine/vm-1/value"))

    async def test_read_vm_attributes_via_soap_filters_values_by_selected_keys(self):
        client = VsphereClient("https://vc.example.test", "test", "test", custom_attribute_read_method="soap")
        client._soap_property = AsyncMock(return_value=[
            ElementTree.fromstring("<val><key>7</key><value>Example SYSID</value></val>"),
            ElementTree.fromstring("<val><key>8</key><value>Example department</value></val>"),
            ElementTree.fromstring("<val><key>9</key><value>Not selected</value></val>"),
            ElementTree.fromstring("<val><key>10</key><value>Conflicting A</value></val>"),
            ElementTree.fromstring("<val><key>10</key><value>Conflicting B</value></val>"),
        ])
        self.assertEqual(await client._read_vm_attributes("vm-1", {7, 8, 10}),
                         {"7": "Example SYSID", "8": "Example department"})
        client._soap_property.assert_awaited_once_with("VirtualMachine", "vm-1", "customValue")

    async def test_list_custom_fields_via_soap(self):
        client = VsphereClient("https://vc.example.test", "test", "test", custom_attribute_read_method="soap")
        client.soap_login = AsyncMock()
        client.soap_logout = AsyncMock()
        client._soap_custom_fields = AsyncMock(return_value=[{"key": 7, "name": "Inventory reference"}])
        self.assertEqual(await client.list_custom_fields(), [{"key": 7, "name": "Inventory reference"}])
        client.soap_login.assert_awaited_once()
        client.soap_logout.assert_awaited_once()

    async def test_soap_attribute_read_unwraps_property_collector_arrays(self):
        client = VsphereClient("https://vc.example.test", "test", "test", custom_attribute_read_method="soap")
        client._soap_property = AsyncMock(return_value=[ElementTree.fromstring(
            '<val><CustomFieldStringValue><key>7</key><value>Example SYSID</value></CustomFieldStringValue></val>'
        )])
        self.assertEqual(await client._read_vm_attributes("vm-1", {7}), {"7": "Example SYSID"})

    async def test_soap_custom_fields_unwrap_property_collector_arrays(self):
        client = VsphereClient("https://vc.example.test", "test", "test", custom_attribute_read_method="soap")
        client.soap_login = AsyncMock()
        client.soap_logout = AsyncMock()
        client._soap_property = AsyncMock(return_value=[ElementTree.fromstring(
            '<val><CustomFieldDef><key>7</key><name>Inventory reference</name><managedObjectType>VirtualMachine</managedObjectType></CustomFieldDef></val>'
        )])
        client.soap_custom_fields_manager = "customFieldsManager"
        self.assertEqual(await client.list_custom_fields(), [{"key": 7, "name": "Inventory reference"}])

    def test_mapped_attributes_and_timeline_are_idempotent(self):
        import json
        from backend.models import DeviceChangeEvent
        connection = self.db.get(VsphereConnection, 1)
        connection.enabled = True
        connection.device_field_mappings_json = json.dumps({
            "8": {"target": "location", "overwrite": False},
            "9": {"target": "responsible", "overwrite": False}})
        device = Device(mac_address="00:50:56:12:34:56", hostname="example", responsible="Manual owner")
        self.db.add(device)
        self.db.flush()
        item = {"kind": "vm", "external_id": "vm-1", "name": "example",
                "macs": [device.mac_address], "ips": [],
                "instance_uuid": "11111111-2222-3333-4444-555555555555",
                "cpu_count": 4, "attributes": {"8": "Example location", "9": "VM owner"}}
        reconcile_inventory(self.db, 1, [item], datetime.utcnow())
        self.assertEqual(device.location, "Example location")
        self.assertEqual(device.responsible, "Manual owner")
        count = self.db.query(DeviceChangeEvent).count()
        self.assertGreaterEqual(count, 2)
        reconcile_inventory(self.db, 1, [item], datetime.utcnow())
        self.assertEqual(self.db.query(DeviceChangeEvent).count(), count)
        item["cpu_count"] = 8
        item["attributes"]["8"] = "New location"
        connection.device_field_mappings_json = json.dumps({"8": {"target": "location", "overwrite": True}})
        reconcile_inventory(self.db, 1, [item], datetime.utcnow())
        self.assertEqual(device.location, "New location")
        self.assertTrue(self.db.query(DeviceChangeEvent).filter_by(source="vsphere", field_name="vsphere_cpu_count", new_value="8").first())
        self.assertTrue(self.db.query(DeviceChangeEvent).filter_by(source="vsphere", field_name="location", old_value="Example location", new_value="New location").first())

    def test_vmware_schedule_uses_last_attempt_and_respects_feature_toggle(self):
        from datetime import timedelta
        from backend.routers.vsphere import _next_scan_at, ConfigUpdate
        row = self.db.get(VsphereConnection, 1)
        now = datetime(2026, 1, 1, 12)
        row.enabled = True
        row.endpoint = "https://vc.example.test"
        row.username = "test"
        row.encrypted_secret = "placeholder"
        self.assertIsNone(_next_scan_at(row, now))
        row.auto_scan_enabled = True
        row.scan_interval_minutes = 30
        self.assertEqual(_next_scan_at(row, now), now)
        row.last_discovery_at = now - timedelta(hours=1)
        row.last_scan_attempt_at = now - timedelta(minutes=10)
        self.assertEqual(_next_scan_at(row, now), now + timedelta(minutes=20))
        row.scan_interval_minutes = 15
        self.assertEqual(_next_scan_at(row, now), now + timedelta(minutes=5))
        _set_feature_enabled(self.db, False)
        self.assertIsNone(_next_scan_at(row, now))
        with self.assertRaises(ValidationError):
            ConfigUpdate(scan_interval_minutes=4)
        with self.assertRaises(ValidationError):
            ConfigUpdate(scan_interval_minutes=10081)

    def test_vmware_weekly_schedule_uses_selected_weekday_and_time(self):
        from backend.routers.vsphere import _next_scan_at, ConfigUpdate
        row = self.db.get(VsphereConnection, 1)
        row.enabled = True
        row.endpoint = "https://vc.example.test"
        row.username = "test"
        row.encrypted_secret = "placeholder"
        row.auto_scan_enabled = True
        row.scan_schedule_mode = "weekly"
        row.scan_schedule_days = "0,2,4"
        row.scan_schedule_time = "09:30"
        now = datetime(2026, 1, 1, 12)  # Thursday
        row.scan_schedule_anchor_at = now
        self.assertEqual(_next_scan_at(row, now), datetime(2026, 1, 2, 9, 30))
        with self.assertRaises(ValidationError):
            ConfigUpdate(scan_schedule_mode="weekly", scan_schedule_days=[], scan_schedule_time="09:30")

    async def test_scheduled_discovery_skips_running_job(self):
        from backend.routers import vsphere
        with patch.object(vsphere, "_discovery_job", {"status": "running"}):
            with patch.object(vsphere, "SessionLocal") as session:
                self.assertFalse(await vsphere.scheduled_discovery_tick())
                session.assert_not_called()

    def test_endpoint(self):
        self.assertEqual(validate_endpoint("https://vc.example.test/"), "https://vc.example.test")
        for url in ("http://vc.example.test", "https://u:p@vc.example.test", "https://vc.example.test/path"):
            with self.assertRaises(VsphereError):
                validate_endpoint(url)

    def test_generic_guest_names_are_not_os_assignments(self):
        for name in (None, "", "Unknown", "Other Linux (64-bit)", "Other 5.x or later Linux (64-bit)",
                     "Windows Server", "Linux (64-bit)", "6.1.0-amd64", "RHEL_9_64", "windows9Server64Guest",
                     "Microsoft Windows Server 2016 or later (64-bit)", "N/A (64-bit)"):
            with self.subTest(name=name):
                self.assertIsNone(vmware_os_title(name))
        self.assertEqual(vmware_os_title("Microsoft Windows Server 2022 (64-bit)"), "Microsoft Windows Server 2022")

    async def test_collect_with_missing_tools(self):
        class Client(VsphereClient):
            powered_on = False

            async def _request(self, method, path, login=False, optional=False, payload=None):
                if path == "/api/session":
                    return "test-session" if login else None
                if path.startswith("/api/vcenter/host"):
                    return [{"host":"host-1","name":"esxi.example.test"}]
                if path.startswith("/api/vcenter/datacenter"):
                    return [{"datacenter":"datacenter-1","name":"DC"}]
                if path == "/api/vcenter/network":
                    return [{"network":"network-1","name":"Example network","type":"STANDARD_PORTGROUP"}]
                if path.startswith("/api/vcenter/cluster"):
                    return [{"cluster":"domain-c1","name":"Cluster"}]
                if path.startswith("/api/vcenter/vm?") or path == "/api/vcenter/vm":
                    # Notation of vCenter 7 and 8.
                    return [{"vm":"vm-1","name":"VM 1","power_state":"POWERED_ON" if self.powered_on else "POWERED_OFF","cpu_count":4,"memory_size_MiB":8192}]
                if path == "/api/cis/tagging/tag-association?action=list-attached-tags-on-objects":
                    return [{"object_id": {"type": "VirtualMachine", "id": "vm-1"}, "tag_ids": []}]
                if path.endswith("/guest/networking/interfaces"):
                    return None
                if path.endswith("/guest/identity"):
                    return {"full_name": {"default_message": "Rocky Linux 9 (64-bit)"}}
                if path == "/api/vcenter/vm/vm-1":
                    return {"identity":{"instance_uuid":"11111111-2222-3333-4444-555555555555"}, "guest_OS":"RHEL_9_64",
                            "cpu":{"count":4,"cores_per_socket":2}, "boot":{"type":"EFI"}, "hardware":{"version":"VMX_19"},
                            "nics":{"4000":{"label":"Network adapter 1","type":"VMXNET3","mac_address":"00:50:56:12:34:56",
                                            "backing":{"type":"STANDARD_PORTGROUP","network":"network-1"}}}}
                raise AssertionError(path)
            async def vi_login(self):
                return True

            async def _vi_request(self, method, path, payload=None):
                return {"hardware":{"device":[{"_typeName":"VirtualDisk","key":2000,"backing":{"uuid":"6000c290-1234-5678-9012-123456789abc","thinProvisioned":True}}]}}, None

            async def soap_login(self):
                self.soap_cookie = "example"

            async def soap_logout(self):
                self.soap_cookie = None

            async def _soap_objects(self, properties, page_size=100):
                if "VirtualMachine" in properties:
                    return {("VirtualMachine", "vm-1"): {"config.guestFullName": "Example Linux 9 (64-bit)", "guest.toolsVersion": "12352"}}
                if "config.storageDevice.scsiLun" in properties["HostSystem"]:
                    return {("HostSystem", "host-1"): {"config.storageDevice.scsiLun": {"canonicalName": "naa.5000", "localDisk": "true",
                            "model": "SSD", "capacity": {"block": "2097152", "blockSize": "512"}}}}
                return {("HostSystem", "host-1"): {"summary.hardware": {"vendor": "Example Inc.", "model": "Server 750", "memorySize": "549755813888",
                        "cpuModel": "Example CPU", "cpuMhz": "2000", "numCpuPkgs": "2", "numCpuCores": "64", "numCpuThreads": "128"},
                        "hardware.systemInfo": {"serialNumber": "SN-1"}, "config.product": {"name": "VMware ESXi", "version": "8.0.3"}}}

        client = Client("https://vc.example.test","test","test")
        data, warnings = await client.collect()
        self.assertEqual((data[1]["cpu_count"], data[1]["memory_size_mib"], data[1]["guest_os"]), (4, 8192, "Example Linux 9 (64-bit)"))
        self.assertEqual(data[1]["hardware"], {"cpu_sockets": 2, "cores_per_socket": 2, "firmware": "EFI", "hardware_version": "vmx-19", "tools_version": "12.2.0",
            "nics": [{"label": "Network adapter 1", "type": "VMXNET3", "mac": "00:50:56:12:34:56", "network": "Example network"}]})
        self.assertEqual(data[1]["disks"][0]["provisioning"], "thin")
        self.assertEqual((data[0]["cpu_count"], data[0]["memory_size_mib"], data[0]["disks"][0]["capacity_bytes"]), (64, 524288, 1073741824))
        self.assertEqual((data[0]["hardware"]["serial"], data[0]["hardware"]["os_version"]), ("SN-1", "VMware ESXi 8.0.3"))
        self.assertIsNone(client.session)
        self.assertEqual(data[1]["macs"], ["00:50:56:12:34:56"])
        self.assertEqual(data[1]["ips"], [])
        self.assertEqual(data[1]["host_id"], "host-1")
        self.assertEqual(warnings, [])
        self.assertTrue(any(item["kind"] == "network" and item["external_id"] == "network-1" for item in data))
        self.assertEqual(data[1]["power_state"], "POWERED_OFF")
        self.assertEqual(data[1]["cluster_id"], "domain-c1")
        self.assertEqual(data[1]["datacenter_id"], "datacenter-1")
        self.assertEqual(data[1]["disks"][0]["uuid"], "6000c290-1234-5678-9012-123456789abc")

        self.assertEqual(data[1]["guest_os_source"], "configured")
        client.powered_on = True
        data, _ = await client.collect()
        self.assertEqual((data[1]["guest_os"], data[1]["guest_os_source"]), ("Rocky Linux 9 (64-bit)", "guest"))

    def test_reconcile_creates_once_and_preserves_user_data(self):
        host = Device(mac_address="02:00:00:00:00:01", hostname="esxi.example.test")
        self.db.add(host)
        self.db.flush()
        items = [
            {"kind":"host","external_id":"host-1","name":"esxi.example.test"},
            {"kind":"vm","external_id":"vm-1","name":"Example VM","host_id":"host-1",
             "instance_uuid":"11111111-2222-3333-4444-555555555555","macs":["00:50:56:12:34:56"],"ips":["192.0.2.5"]},
        ]
        self.assertEqual(reconcile_inventory(self.db,1,items,datetime.utcnow())["created"],1)
        d = self.db.query(Device).filter_by(mac_address="00:50:56:12:34:56").one()
        d.label = "Operator label"
        self.assertFalse(d.is_online)
        self.assertEqual(self.db.query(DeviceHostRelationship).count(),1)
        reconcile_inventory(self.db,1,items,datetime.utcnow())
        self.assertEqual(self.db.query(Device).count(),2)
        self.assertEqual(d.label,"Operator label")
        self.assertEqual(self.db.query(DeviceHostRelationship).count(),1)
        self.assertEqual(self.db.query(VsphereInventoryObject).count(),2)

    def test_host_is_found_by_management_adapter_but_never_through_a_vm_address(self):
        self.db.add_all([Device(mac_address="02:00:00:00:00:10", hostname="server-a"), Device(mac_address="02:00:00:00:00:20", ip_address="192.0.2.20"),
                         Device(mac_address="02:00:00:00:00:30", hostname="nested")])
        self.db.commit()
        host = lambda number, **values: {"kind": "host", "external_id": f"host-{number}", "name": f"esx{number}.example.test", **values}
        objects = [host(1, macs=["02:00:00:00:00:10"], ips=[]), host(2, macs=["02:00:00:00:00:99"], ips=["192.0.2.20"]), host(3, macs=["02:00:00:00:00:30"]),
                   {"kind": "vm", "external_id": "vm-3", "name": "nested", "macs": ["02:00:00:00:00:30"], "ips": []}]
        reconcile_inventory(self.db, 1, objects, datetime(2026, 12, 18))
        rows = {row.external_id: row for row in self.db.query(VsphereInventoryObject)}
        self.assertEqual({key: (row.match_status, self.db.get(Device, row.device_id).mac_address if row.device_id else None) for key, row in rows.items()}, {
            "host-1": ("existing", "02:00:00:00:00:10"), "host-2": ("existing", "02:00:00:00:00:20"), "host-3": ("unmatched", None),
            "vm-3": ("existing", "02:00:00:00:00:30")})

    def test_values_read_for_the_first_time_are_not_reported_as_changes(self):
        vm = {"kind": "vm", "external_id": "vm-1", "name": "vm", "instance_uuid": "11111111-2222-3333-4444-555555555555", "macs": ["00:50:56:12:34:56"],
              "memory_size_mib": None, "disks": [{"disk_id": "2000", "capacity_bytes": 1}]}
        reconcile_inventory(self.db, 1, [vm], datetime(2026, 12, 18))
        before = self.db.query(DeviceChangeEvent).count()
        vm = {**vm, "memory_size_mib": 4096, "hardware": {"firmware": "BIOS"}, "disks": [{"disk_id": "2000", "capacity_bytes": 1, "provisioning": "thin"}]}
        reconcile_inventory(self.db, 1, [vm], datetime(2026, 12, 18, 1))
        self.assertEqual(self.db.query(DeviceChangeEvent).count(), before)
        reconcile_inventory(self.db, 1, [{**vm, "memory_size_mib": 8192, "hardware": {"firmware": "EFI"}}], datetime(2026, 12, 18, 2))
        fields = [event.field_name for event in self.db.query(DeviceChangeEvent).order_by(DeviceChangeEvent.id)][before:]
        self.assertEqual(fields, ["vsphere_memory_size_mib", "vsphere_firmware"])

    def test_reconcile_ip_only_device_is_enriched(self):
        d = Device(mac_address="ip:existing", ip_address="192.0.2.5", hostname="guest.example.test")
        self.db.add(d)
        self.db.flush()
        result = reconcile_inventory(self.db, 1, [{"kind":"vm", "external_id":"vm-1", "name":"Guest",
                    "macs":["00:50:56:12:34:56"], "ips":["192.0.2.5"]}], datetime.utcnow())
        self.assertEqual(result["existing"], 1)
        self.assertEqual(self.db.query(Device).count(), 1)
        self.assertEqual(d.mac_address, "00:50:56:12:34:56")

    def test_vmware_name_overrides_dns_name_for_linked_vm(self):
        connection = self.db.get(VsphereConnection, 1)
        connection.enabled = True
        device = Device(mac_address="00:50:56:12:34:56", hostname="multiple-a-records.example.test")
        self.db.add(device)
        self.db.flush()
        reconcile_inventory(self.db, 1, [{"kind": "vm", "external_id": "vm-1", "name": "authoritative-vm-name", "macs": [device.mac_address], "ips": []}], datetime.utcnow())
        self.assertEqual(device.hostname, "authoritative-vm-name")

    def test_reconcile_hostname_and_conflicts(self):
        d = Device(mac_address="ip:existing", hostname="guest.example.test", ip_address="192.0.2.5")
        self.db.add(d)
        self.db.flush()
        item = {"kind":"vm", "external_id":"vm-1", "name":"GUEST.EXAMPLE.TEST.",
                "macs":["00:50:56:12:34:56"], "ips":[]}
        self.assertEqual(reconcile_inventory(self.db,1,[item],datetime.utcnow())["existing"], 1)
        item["macs"] = ["00:50:56:12:34:57"]
        self.assertEqual(reconcile_inventory(self.db,1,[item],datetime.utcnow())["ambiguous"], 1)
        self.assertEqual(self.db.query(Device).count(), 1)

    def test_conflicting_ip_and_mac_do_not_merge(self):
        self.db.add_all([Device(mac_address="00:50:56:12:34:56", ip_address="192.0.2.5"),
                         Device(mac_address="00:50:56:12:34:57", ip_address="192.0.2.6")])
        self.db.flush()
        item = {"kind":"vm","external_id":"vm-1","name":"Guest","macs":["00:50:56:12:34:56"],"ips":["192.0.2.6"]}
        self.assertEqual(reconcile_inventory(self.db,1,[item],datetime.utcnow())["ambiguous"], 1)
        self.assertEqual(self.db.query(Device).count(), 2)

    def test_annotation_preserves_notes_and_is_idempotent(self):
        old = "Existing notes\nOwner: IT"
        new = sysid_annotation(old, "SYSID_123")
        self.assertEqual(new, old + "\nLanLens i-doit SYS-ID: SYSID_123")
        self.assertEqual(sysid_annotation(new, "SYSID_123"), new)
        self.assertEqual(sysid_annotation(new, "SYSID_456"), old + "\nLanLens i-doit SYS-ID: SYSID_456")
        with self.assertRaises(VsphereError):
            sysid_annotation(new, "invalid\nannotation")

    async def test_annotation_write_checks_uuid_and_task(self):
        uid = "11111111-2222-3333-4444-555555555555"
        client = VsphereClient("https://vc.example.test", "user", "pass")
        client.vi_login = AsyncMock(return_value=True)
        client.vi_logout = AsyncMock()
        client._vi_request = AsyncMock(side_effect=[
            ({"instanceUuid":uid, "changeVersion":"123", "annotation":"Existing notes"}, None),
            ({"type":"Task","value":"task-1"}, None),
            ({"state":"success"}, None),
        ])
        self.assertEqual(await client.write_sysid_annotation("vm-1", uid, "SYSID_123"), "updated")
        self.assertEqual(client._vi_request.call_args_list[1].args[2],
                         {"spec":{"changeVersion":"123","annotation":"Existing notes\nLanLens i-doit SYS-ID: SYSID_123"}})
        client._vi_request = AsyncMock(return_value=({"instanceUuid":"99999999-2222-3333-4444-555555555555"}, None))
        with self.assertRaises(VsphereError):
            await client.write_sysid_annotation("vm-1", uid, "SYSID_123")
        self.assertEqual(client._vi_request.await_count, 1)

    async def test_custom_attribute_writeback_verifies_vm_and_value(self):
        uid = "11111111-2222-3333-4444-555555555555"
        client = VsphereClient("https://vc.example.test", "user", "pass")
        client.vi_login = AsyncMock(return_value=True)
        client.vi_logout = AsyncMock()
        client.custom_fields_manager = "CustomFieldsManager"
        client._vi_request = AsyncMock(side_effect=[
            ({"instanceUuid": uid}, None),
            ([{"key": 7, "name": "CMDB", "managedObjectType": "VirtualMachine"}], None),
            ([], None), (None, None),
            ([{"key": 7, "value": "SYSID_123"}], None),
        ])
        self.assertEqual(await client.write_sysid_custom_field("vm-1", uid, "SYSID_123", 7), "updated")
        self.assertEqual(client._vi_request.call_args_list[3].args[2],
                         {"entity": {"type": "VirtualMachine", "value": "vm-1"}, "key": 7, "value": "SYSID_123"})

    async def test_writeback_is_disabled_by_default(self):
        row = self.db.get(VsphereConnection, 1)
        row.enabled = True
        self.assertFalse(row.writeback_sysid)
        self.assertIsNone(await writeback_idoit_sysid(self.db, 1, "SYSID_123"))

    def test_changed_nic_does_not_create_duplicate_on_repeated_scan(self):
        item = {"kind":"vm","external_id":"vm-1","name":"Example",
                "instance_uuid":"11111111-2222-3333-4444-555555555555",
                "macs":["00:50:56:12:34:56"],"ips":[]}
        reconcile_inventory(self.db,1,[item],datetime.utcnow())
        item["macs"] = ["00:50:56:12:34:57"]
        for _ in range(2):
            result = reconcile_inventory(self.db,1,[item],datetime.utcnow())
            self.assertEqual(result["ambiguous"],1)
        self.assertEqual(self.db.query(Device).count(),1)

    def test_ambiguous_and_macless_remain_inventory_only(self):
        items = [{"kind":"vm","external_id":"vm-"+str(i),"name":"Example","macs":["00:50:56:12:34:56"],"ips":[]}
                 for i in range(2)]
        items.append({"kind":"vm","external_id":"vm-3","name":"No NIC","macs":[],"ips":[]})
        result = reconcile_inventory(self.db,1,items,datetime.utcnow())
        self.assertEqual(result["ambiguous"],2)
        self.assertEqual(result["no_mac"],1)
        self.assertEqual(self.db.query(Device).count(),0)

    async def test_tls_opt_out_is_per_client(self):
        with patch("backend.services.vsphere.request_json_via_validated_url", new_callable=AsyncMock) as request:
            request.return_value = PinnedHttpResponse(200, '"session-token"')
            await VsphereClient("https://vc.example.test", "user", "pass").login()
            self.assertTrue(request.call_args.kwargs["verify_tls"])
            await VsphereClient("https://vc.example.test", "user", "pass", verify_tls=False).login()
            self.assertFalse(request.call_args.kwargs["verify_tls"])

    def test_disabled_integration_blocks_discovery(self):
        row = self.db.get(VsphereConnection, 1)
        self.assertFalse(row.enabled)
        self.assertTrue(row.verify_tls)
        with self.assertRaises(HTTPException):
            _client(row)

    def test_disk_uuid_is_not_a_unique_record_key(self):
        disks = disk_inventory({"2000":{"label":"Disk 1","capacity":100},
                                "2001":{"label":"Disk 2","capacity":200}}, {"hardware":{"device":[
            {"_typeName":"VirtualDisk","key":2000,"backing":{"uuid":"6000c290-1234-5678-9012-123456789abc"}},
            {"_typeName":"VirtualDisk","key":2001,"backing":{"uuid":"6000c290-1234-5678-9012-123456789abc"}}]}})
        self.assertEqual(len(disks), 2)
        self.assertEqual(disks[0]["uuid"], disks[1]["uuid"])
        self.assertIsNone(disk_inventory({"2000":{"capacity":10}}, None)[0]["uuid"])

    def test_mapping_ignores_disabled_and_stale_inventory(self):
        row = self.db.get(VsphereConnection, 1)
        item = {"kind":"vm","external_id":"vm-1","name":"Example","power_state":"POWERED_OFF",
                "instance_uuid":"11111111-2222-3333-4444-555555555555","macs":["00:50:56:12:34:56"],"ips":[]}
        reconcile_inventory(self.db,1,[item],datetime.utcnow())
        device = self.db.query(Device).one()
        self.assertEqual(idoit_vsphere_values(self.db, device), {})
        row.enabled = True
        self.db.flush()
        self.assertEqual(idoit_vsphere_values(self.db, device)["vsphere_power_state"], "POWERED_OFF")
        reconcile_inventory(self.db,1,[],datetime.utcnow())
        self.assertEqual(idoit_vsphere_values(self.db, device), {})

    def test_unconfigured_config_and_disabling_are_valid_http_responses(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from backend.database import get_db
        from backend.auth.dependencies import get_current_user
        from backend.routers import vsphere
        self.db.query(VsphereConnection).delete()
        self.db.add(Setting(key="advanced_view_enabled", value="true"))
        self.db.commit()
        app = FastAPI()
        app.include_router(vsphere.router)
        app.dependency_overrides[get_db] = lambda: self.db
        app.dependency_overrides[get_current_user] = lambda: object()
        with TestClient(app) as client:
            response = client.get("/api/vsphere/config")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["scan_schedule_days"], [])
            self.assertFalse(response.json()["enabled"])
            self.assertEqual(client.put("/api/vsphere/enabled", json={"enabled": False}).status_code, 200)

    def _weekly_connection(self):
        row = self.db.get(VsphereConnection, 1)
        row.enabled = row.auto_scan_enabled = True
        row.endpoint, row.username, row.encrypted_secret = "https://vc.example.test", "reader", "ciphertext"
        row.scan_schedule_mode, row.scan_schedule_days, row.scan_schedule_time = "weekly", "0", "09:30"
        row.scan_schedule_anchor_at = datetime(2026, 11, 30, 8)
        return row

    async def test_weekly_poll_executes_after_due_time_once_across_restart(self):
        from backend.routers import vsphere
        row = self._weekly_connection()
        self.db.add(Setting(key="advanced_view_enabled", value="true"))
        self.db.commit()
        class Clock(datetime):
            @classmethod
            def utcnow(cls):
                return cls(2026, 11, 30, 9, 30, 0, 1)
        with patch.object(vsphere.settings, "tz", "UTC"), patch.object(vsphere, "datetime", Clock), \
             patch.object(vsphere, "SessionLocal", sessionmaker(bind=self.engine)), \
             patch.object(vsphere, "_discovery_job", {"status": "idle"}), \
             patch.object(vsphere, "_run_discovery_job", new_callable=AsyncMock) as job:
            self.assertTrue(await vsphere.scheduled_discovery_tick())
            job.assert_awaited_once_with(mode="scheduled")
            row.last_scan_attempt_at = Clock.utcnow()
            self.db.commit()
            vsphere._discovery_job["status"] = "idle"  # process-local state reset
            self.assertFalse(await vsphere.scheduled_discovery_tick())
            self.assertEqual(job.await_count, 1)

    def test_weekly_restart_coalesces_missed_runs_and_respects_new_anchor(self):
        from backend.routers import vsphere
        row = self._weekly_connection()
        row.scan_schedule_anchor_at = datetime(2026, 11, 1)
        with patch.object(vsphere.settings, "tz", "UTC"):
            self.assertEqual(vsphere._next_scan_at(row, datetime(2026, 12, 1, 10)), datetime(2026, 11, 30, 9, 30))
            row.scan_schedule_anchor_at = datetime(2026, 12, 1, 10)
            self.assertEqual(vsphere._next_scan_at(row, datetime(2026, 12, 1, 10)), datetime(2026, 12, 7, 9, 30))

    def test_weekly_timezone_handles_dst_gap_and_runs_fall_back_only_once(self):
        from backend.routers import vsphere
        row = self._weekly_connection()
        row.scan_schedule_days, row.scan_schedule_time = "6", "02:30"
        with patch.object(vsphere.settings, "tz", "Europe/Berlin"):
            row.scan_schedule_anchor_at = datetime(2026, 3, 28)
            self.assertEqual(vsphere._next_scan_at(row, datetime(2026, 3, 29, 1, 31)), datetime(2026, 3, 29, 1, 30))
            row.scan_schedule_anchor_at = datetime(2026, 10, 24)
            self.assertEqual(vsphere._next_scan_at(row, datetime(2026, 10, 25, 0, 31)), datetime(2026, 10, 25, 0, 30))
            row.last_scan_attempt_at = datetime(2026, 10, 25, 0, 31)
            self.assertEqual(vsphere._next_scan_at(row, datetime(2026, 10, 25, 1, 31)), datetime(2026, 11, 1, 1, 30))

    def test_migration_to_unmatched_host_retires_only_vmware_relation(self):
        from backend.services.idoit import _relationships_summary
        host = Device(mac_address="02:00:00:00:00:01", hostname="esxi-a.example.test")
        manual_host = Device(mac_address="02:00:00:00:00:02", hostname="manual.example.test")
        self.db.add_all([host, manual_host])
        self.db.flush()
        vm = {"kind": "vm", "external_id": "vm-1", "name": "VM", "host_id": "host-1",
              "instance_uuid": "11111111-2222-3333-4444-555555555555", "macs": ["00:50:56:12:34:56"], "ips": []}
        objects = [{"kind": "host", "external_id": "host-1", "name": host.hostname},
                   {"kind": "host", "external_id": "host-2", "name": "esxi-b.example.test"}, vm]
        reconcile_inventory(self.db, 1, objects, datetime(2026, 11, 30, 8))
        device = self.db.query(Device).filter_by(hostname="VM").one()
        self.db.add(DeviceHostRelationship(child_device_id=device.id, host_device_id=manual_host.id,
            relationship_type="vm_on_host", match_source="manual"))
        self.db.flush()
        vm["host_id"] = "host-2"
        reconcile_inventory(self.db, 1, objects, datetime(2026, 11, 30, 9))
        self.assertEqual(self.db.query(DeviceHostRelationship).filter_by(match_source="vsphere").count(), 0)
        self.assertEqual(self.db.query(DeviceHostRelationship).filter_by(match_source="manual").count(), 1)
        self.assertNotIn(host.hostname, _relationships_summary(self.db, device))

    async def test_tag_category_ids_drive_read_only_collection_mapping_and_export(self):
        client = VsphereClient("https://vc.example.test", "reader", "test", attribute_keys=["tag:category-1"])
        async def request(method, path, **kwargs):
            if path.endswith("list-attached-tags-on-objects"):
                self.assertEqual(method, "POST")
                self.assertEqual(kwargs["payload"], {"object_ids": [{"type": "VirtualMachine", "id": "vm-1"}]})
                return [{"object_id": {"type": "VirtualMachine", "id": "vm-1"}, "tag_ids": ["tag-2", "tag-1"]}]
            self.assertEqual(method, "GET")
            if "/tag/" in path:
                return {"name": "Web" if path.endswith("tag-2") else "Production", "category_id": "category-1"}
            return {"name": "Role", "cardinality": "MULTIPLE"}
        client._request = AsyncMock(side_effect=request)
        tags, attrs = (await client._collect_tags(["vm-1"]))["vm-1"]
        self.assertEqual(attrs, {"tag:category-1": "Production; Web"})
        self.assertEqual([tag["name"] for tag in tags], ["Production", "Web"])
        row = self.db.get(VsphereConnection, 1)
        row.enabled = True
        row.attribute_mappings_json = json.dumps({"tag:category-1": "Role"})
        row.device_field_mappings_json = json.dumps({"tag:category-1": {"target": "purpose", "overwrite": False}})
        vm = {"kind": "vm", "external_id": "vm-1", "name": "Example", "tags": tags, "attributes": attrs,
              "instance_uuid": "11111111-2222-3333-4444-555555555555", "macs": ["00:50:56:12:34:56"], "ips": []}
        reconcile_inventory(self.db, 1, [vm], datetime(2026, 11, 30))
        device = self.db.query(Device).one()
        self.assertEqual(device.purpose, "Production; Web")
        self.assertEqual(idoit_vsphere_values(self.db, device)["vsphere_tags"], "Role: Production\nRole: Web")
        device.purpose = "Operator value"
        reconcile_inventory(self.db, 1, [vm], datetime(2026, 11, 30, 1))
        self.assertEqual(device.purpose, "Operator value")

    async def test_incomplete_tag_associations_fail_without_inventing_empty_snapshot(self):
        client = VsphereClient("https://vc.example.test", "reader", "test")
        client._request = AsyncMock(return_value=[])
        with self.assertRaisesRegex(VsphereError, "Incomplete"):
            await client._collect_tags(["vm-1"])

    async def test_standalone_esxi_collects_paginated_soap_inventory_without_rest_vm_calls(self):
        uid = "11111111-2222-3333-4444-555555555555"
        host_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        service = ('<returnval><rootFolder type="Folder">ha-folder-root</rootFolder>'
            '<propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>'
            '<viewManager type="ViewManager">ViewManager</viewManager><sessionManager type="SessionManager">ha-sessionmgr</sessionManager>'
            '<customFieldsManager type="CustomFieldsManager">ha-custom-fields</customFieldsManager>'
            '<about><apiType>HostAgent</apiType><apiVersion>7.0</apiVersion></about></returnval>')
        def prop(name, value, attributes=""):
            return f'<propSet><name>{name}</name><val {attributes}>{value}</val></propSet>'
        first = '<returnval><token>next-page</token><objects><obj type="HostSystem">ha-host</obj>' + \
            prop("name", "esxi.example.test") + prop("hardware.systemInfo.uuid", host_uuid) + \
            prop("summary.hardware", '<vendor>Example Inc.</vendor><model>Server 750</model><memorySize>549755813888</memorySize>'
                 '<cpuModel>Example CPU</cpuModel><numCpuPkgs>2</numCpuPkgs><numCpuCores>64</numCpuCores>', 'xsi:type="HostHardwareSummary"') + \
            prop("config.network.vnic", '<HostVirtualNic><device>vmk0</device><spec><ip><ipAddress>192.0.2.10</ipAddress></ip>'
                 '<mac>02:00:00:00:00:aa</mac></spec></HostVirtualNic>', 'xsi:type="ArrayOfHostVirtualNic"') + \
            prop("runtime.powerState", "poweredOn") + '</objects></returnval>'
        device_xml = ('<VirtualDevice xsi:type="VirtualVmxnet3"><key>4000</key><macAddress>00:50:56:12:34:56</macAddress></VirtualDevice>'
            '<VirtualDevice xsi:type="VirtualDisk"><key>2000</key><deviceInfo><label>Disk 1</label></deviceInfo>'
            '<capacityInKB>1048576</capacityInKB><backing><uuid>6000c290-1234-5678-9012-123456789abc</uuid>'
            '<fileName>[datastore1] example/example.vmdk</fileName></backing></VirtualDevice>')
        second = '<returnval><objects><obj type="VirtualMachine">1</obj>' + prop("name", "Example") + \
            prop("config.uuid", uid) + prop("config.hardware.numCPU", "2", 'xsi:type="xsd:int"') + \
            prop("config.hardware.memoryMB", "4096", 'xsi:type="xsd:int"') + \
            prop("runtime.host", "ha-host", 'xsi:type="ManagedObjectReference" type="HostSystem"') + \
            prop("runtime.powerState", "poweredOff") + prop("config.guestFullName", "Example guest OS") + \
            prop("guest.guestFullName", "Debian GNU/Linux 12 (64-bit)") + \
            prop("config.hardware.device", device_xml, 'xsi:type="ArrayOfVirtualDevice"') + \
            prop("customValue", '<CustomFieldStringValue><key>7</key><value>Example owner</value></CustomFieldStringValue>', 'xsi:type="ArrayOfCustomFieldValue"') + \
            '</objects></returnval>'
        operations = []
        async def soap_transport(url, **kwargs):
            self.assertEqual(url, "https://esxi.example.test/sdk")
            self.assertTrue(kwargs["verify_tls"])
            root = ElementTree.fromstring(kwargs["payload"])
            operation = list(next(node for node in root.iter() if node.tag.endswith("}Body")))[0].tag.split("}")[-1]
            operations.append(operation)
            if operation == "RetrieveServiceContent":
                body = service
            elif operation == "CreateContainerView":
                body = '<returnval type="ContainerView">session-view-1</returnval>'
            elif operation == "RetrievePropertiesEx":
                body = first
            elif operation == "ContinueRetrievePropertiesEx":
                self.assertIn("next-page", kwargs["payload"])
                body = second
            else:
                self.assertIn(operation, ("Login", "DestroyView", "Logout"))
                body = ""
            text = ('<Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">'
                    '<Body><Response>' + body + '</Response></Body></Envelope>')
            return PinnedHttpResponse(200, text, set_cookie='vmware_soap_session="example-session"; Path=/' if operation == "Login" else None)
        client = VsphereClient("https://esxi.example.test", "reader", "example", attribute_keys=["7"])
        with patch("backend.services.vsphere.request_json_via_validated_url", new_callable=AsyncMock) as rest, \
             patch("backend.services.vsphere.request_text_via_validated_url", side_effect=soap_transport):
            rest.return_value = PinnedHttpResponse(404, "")
            objects, warnings = await client.collect()
            self.assertEqual(rest.await_count, 1)
        vm = next(item for item in objects if item["kind"] == "vm")
        host = next(item for item in objects if item["kind"] == "host")
        self.assertEqual(host["power_state"], "POWERED_ON")
        self.assertEqual((host["cpu_count"], host["memory_size_mib"], host["macs"], host["ips"]), (64, 524288, ["02:00:00:00:00:AA"], ["192.0.2.10"]))
        self.assertEqual((host["hardware"]["model"], host["hardware"]["cpu_sockets"]), ("Server 750", 2))
        self.assertEqual(vm["hardware"]["nics"], [{"type": "VMXNET3", "mac": "00:50:56:12:34:56"}])
        self.assertEqual(vm["power_state"], "POWERED_OFF")
        self.assertEqual((vm["guest_os"], vm["guest_os_source"]), ("Debian GNU/Linux 12 (64-bit)", "guest"))
        self.assertEqual(vm["ips"], [])
        self.assertEqual(vm["cpu_count"], 2)
        self.assertEqual(vm["memory_size_mib"], 4096)
        self.assertEqual(vm["attributes"], {"7": "Example owner"})
        self.assertEqual(vm["endpoint_uuid"], host_uuid)
        self.assertEqual(vm["disks"][0]["capacity_bytes"], 1073741824)
        self.assertEqual(vm["disks"][0]["uuid"], "6000c290-1234-5678-9012-123456789abc")
        self.assertIn("ContinueRetrievePropertiesEx", operations)
        self.assertEqual(operations[-2:], ["DestroyView", "Logout"])
        self.assertIsNone(client.soap_cookie)
        self.assertEqual(warnings, [])
        reconcile_inventory(self.db, 1, objects, datetime(2026, 11, 30))
        reconcile_inventory(self.db, 1, objects, datetime(2026, 11, 30, 1))
        self.assertEqual(self.db.query(Device).count(), 1)
        self.assertEqual(self.db.query(VsphereInventoryObject).filter_by(kind="vm").one().instance_uuid, uid)
        self.assertIsNone(self.db.query(Device).one().os_info)
        vm["endpoint_uuid"] = "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee"
        result = reconcile_inventory(self.db, 1, objects, datetime(2026, 11, 30, 2))
        self.assertEqual(result["ambiguous"], 1)
        result = reconcile_inventory(self.db, 1, objects, datetime(2026, 11, 30, 3))
        self.assertEqual(result["ambiguous"], 1)
        self.assertEqual(self.db.query(Device).count(), 1)

    async def test_soap_pagination_rejects_repeated_token_and_cleans_up(self):
        client = VsphereClient("https://esxi.example.test", "reader", "example")
        client.soap_view_manager, client.soap_root_folder, client.soap_property_collector = "view", "root", "collector"
        created = ElementTree.fromstring('<response><returnval type="ContainerView">view-1</returnval></response>')
        page = ElementTree.fromstring('<response><returnval><token>repeat</token></returnval></response>')
        empty = ElementTree.fromstring('<response/>')
        client._soap_request = AsyncMock(side_effect=[created, page, page, empty, empty])
        with self.assertRaisesRegex(VsphereError, "pagination"):
            await client._soap_objects({"HostSystem": ("name",)})
        self.assertIn("CancelRetrievePropertiesEx", client._soap_request.call_args_list[-2].args[0])
        self.assertIn("DestroyView", client._soap_request.call_args_list[-1].args[0])

    async def test_rest_auth_failure_never_falls_back_to_another_protocol(self):
        from backend.services.vsphere import VsphereHttpError
        client = VsphereClient("https://vc.example.test", "reader", "example")
        client._request = AsyncMock(side_effect=VsphereHttpError(401))
        client._soap_service_content = AsyncMock()
        with self.assertRaises(VsphereHttpError):
            await client.login()
        client._soap_service_content.assert_not_awaited()

    async def test_soap_sysid_writeback_verifies_host_bios_identity_and_does_not_overwrite(self):
        uid, scope = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        client = VsphereClient("https://esxi.example.test", "reader", "example")
        client.vi_login = AsyncMock(return_value=False)
        client.vi_logout, client.soap_logout = AsyncMock(), AsyncMock()
        client.api_type, client.soap_custom_fields_manager = "HostAgent", "ha-custom-fields"
        client.soap_login = AsyncMock()
        client._soap_objects = AsyncMock(return_value={("HostSystem", "ha-host"): {"hardware.systemInfo.uuid": scope}})
        client._soap_custom_fields = AsyncMock(return_value=[{"key": 7, "name": "CMDB"}])
        empty = ElementTree.fromstring('<val/>')
        populated = ElementTree.fromstring('<val><CustomFieldStringValue><key>7</key><value>SYS-123</value></CustomFieldStringValue></val>')
        client._soap_property = AsyncMock(side_effect=[[ElementTree.fromstring('<val>' + uid + '</val>')], [empty], [populated]])
        client._soap_request = AsyncMock(return_value=ElementTree.fromstring('<response/>'))
        result = await client.write_sysid_custom_field("1", uid, "SYS-123", 7, identity_kind="bios", endpoint_uuid=scope)
        self.assertEqual(result, "updated")
        client.vi_login.assert_not_awaited()
        self.assertIn("SetField", client._soap_request.call_args.args[0])
        client._soap_request.reset_mock()
        client._soap_property = AsyncMock(side_effect=[[ElementTree.fromstring('<val>' + uid + '</val>')], [populated]])
        with self.assertRaisesRegex(VsphereError, "refusing overwrite"):
            await client.write_sysid_custom_field("1", uid, "SYS-456", 7, identity_kind="bios", endpoint_uuid=scope)
        client._soap_request.assert_not_awaited()

    async def test_soap_parser_rejects_entities_and_preserves_tls_choice(self):
        client = VsphereClient("https://esxi.example.test", "reader", "example", verify_tls=False)
        with patch("backend.services.vsphere.request_text_via_validated_url", new_callable=AsyncMock) as transport:
            transport.return_value = PinnedHttpResponse(200, '<!DOCTYPE x [<!ENTITY x "expanded">]><x>&x;</x>')
            with self.assertRaisesRegex(VsphereError, "invalid XML"):
                await client._soap_request("<test/>")
            self.assertFalse(transport.call_args.kwargs["verify_tls"])

    def test_bios_fallback_requires_standalone_host_scope_and_disappearing_scope_conflicts(self):
        from backend.services.vsphere import _vm_identity
        vm = {"kind": "vm", "external_id": "1", "name": "Example", "endpoint_type": "HostAgent",
              "bios_uuid": "11111111-2222-3333-4444-555555555555", "macs": ["00:50:56:12:34:56"], "ips": []}
        self.assertIsNone(_vm_identity(vm))
        vm["endpoint_uuid"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.assertEqual(_vm_identity(vm), vm["bios_uuid"])
        self.assertIsNone(_vm_identity({**vm, "endpoint_type": "VirtualCenter"}))
        reconcile_inventory(self.db, 1, [vm], datetime(2026, 11, 30))
        vm["endpoint_uuid"] = None
        result = reconcile_inventory(self.db, 1, [vm], datetime(2026, 11, 30, 1))
        self.assertEqual(result["ambiguous"], 1)
        result = reconcile_inventory(self.db, 1, [vm], datetime(2026, 11, 30, 2))
        self.assertEqual(result["ambiguous"], 1)
        self.assertEqual(self.db.query(Device).count(), 1)
        vm["endpoint_uuid"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        result = reconcile_inventory(self.db, 1, [vm], datetime(2026, 11, 30, 3))
        self.assertEqual(result["existing"], 1)

    async def test_bios_writeback_without_host_scope_refuses_before_contact(self):
        client = VsphereClient("https://esxi.example.test", "reader", "example")
        client.vi_login = AsyncMock()
        with self.assertRaisesRegex(VsphereError, "host identity"):
            await client.write_sysid_custom_field("1", "11111111-2222-3333-4444-555555555555", "SYS-123", 7, identity_kind="bios")
        client.vi_login.assert_not_awaited()

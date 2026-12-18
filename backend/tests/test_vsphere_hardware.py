"""Hardware facts from VMware responses in the notations vCenter and ESXi use."""
import unittest

from backend.services.vsphere_hardware import (
    hardware_changes, host_disks, host_hardware, lower_keys, same_disks, tools_version, vm_hardware,
)

# SOAP: nested numbers are text, one-element arrays arrive without a list.
HOST = {
    "summary.hardware": {"vendor": "Example Inc.", "model": "Server 750", "memorySize": "549755813888", "cpuModel": "Example CPU 6338 @ 2.00GHz",
                         "cpuMhz": "1995", "numCpuPkgs": "2", "numCpuCores": "64", "numCpuThreads": "128"},
    "hardware.systemInfo": {"vendor": "Example Inc.", "model": "Server 750", "otherIdentifyingInfo": [
        {"identifierValue": " unknown", "identifierType": {"key": "AssetTag"}},
        {"identifierValue": "ABC1234", "identifierType": {"key": "ServiceTag"}}]},
    "hardware.biosInfo": {"biosVersion": "1.9.2", "releaseDate": "2026-03-01T00:00:00Z"},
    "config.product": {"name": "VMware ESXi", "version": "8.0.3", "build": "24022510"},
    "config.network.pnic": [{"device": "vmnic0", "mac": "02:00:00:00:00:aa", "driver": "bnxtnet", "linkSpeed": {"speedMb": "25000"}},
                            {"device": "vmnic1", "mac": "02:00:00:00:00:11", "driver": "bnxtnet"}],
    "config.network.vnic": {"device": "vmk0", "spec": {"mac": "02-00-00-00-00-aa", "ip": {"ipAddress": "192.0.2.10"}}},
}


class HostHardwareTests(unittest.TestCase):
    def test_reads_system_processor_memory_and_adapters(self):
        result = host_hardware(HOST)
        self.assertEqual((result["cpu_count"], result["memory_size_mib"]), (64, 524288))
        self.assertEqual((result["macs"], result["ips"]), (["02:00:00:00:00:AA"], ["192.0.2.10"]))
        hardware = result["hardware"]
        self.assertEqual((hardware["vendor"], hardware["model"], hardware["serial"]), ("Example Inc.", "Server 750", "ABC1234"))
        self.assertEqual((hardware["cpu_sockets"], hardware["cpu_threads"], hardware["cpu_mhz"]), (2, 128, 1995))
        self.assertEqual((hardware["bios_version"], hardware["bios_date"]), ("1.9.2", "2026-03-01"))
        self.assertEqual((hardware["os_version"], hardware["os_build"]), ("VMware ESXi 8.0.3", "24022510"))
        self.assertEqual(hardware["nics"][0], {"label": "vmnic0", "mac": "02:00:00:00:00:AA", "driver": "bnxtnet", "speed_mbit": 25000})
        self.assertNotIn("speed_mbit", hardware["nics"][1])
        self.assertNotIn("asset_tag", hardware)

    def test_serial_number_field_wins_and_placeholders_are_dropped(self):
        for value, expected in (("SN-1", "SN-1"), ("None", "ABC1234"), ("0000000", "ABC1234"), ("To be filled by O.E.M.", "ABC1234")):
            with self.subTest(value=value):
                values = {**HOST, "hardware.systemInfo": {**HOST["hardware.systemInfo"], "serialNumber": value}}
                self.assertEqual(host_hardware(values)["hardware"]["serial"], expected)

    def test_missing_permissions_leave_values_out(self):
        self.assertEqual(host_hardware({}), {})

    def test_only_local_disks(self):
        local = {"canonicalName": "naa.5000", "localDisk": "true", "ssd": "true", "vendor": "ATA     ", "model": "SSD 960",
                 "serialNumber": "unavailable", "capacity": {"block": "1875385008", "blockSize": "512"}}
        shared = {**local, "canonicalName": "naa.6000", "localDisk": "false"}
        self.assertEqual(host_disks([local, shared, dict(local), {"canonicalName": "cdrom"}]),
                         [{"disk_id": "naa.5000", "label": "SSD 960", "capacity_bytes": 960197124096, "media": "SSD"}])


class VmHardwareTests(unittest.TestCase):
    def test_documented_names_of_vcenter_8_are_found(self):
        summary = lower_keys({"memory_size_MiB": 4096, "cpu_count": 2})
        detail = lower_keys({"guest_OS": "RHEL_9_64", "memory": {"size_MiB": 4096}})
        self.assertEqual((summary["memory_size_mib"], detail["guest_os"], detail["memory"]["size_mib"]), (4096, "RHEL_9_64", 4096))

    def test_rest_details(self):
        detail = {"cpu": {"count": 8, "cores_per_socket": 4}, "boot": {"type": "EFI"}, "hardware": {"version": "VMX_19"},
                  "nics": {"4000": {"label": "Network adapter 1", "type": "VMXNET3", "mac_address": "00:50:56:00:00:01",
                                    "backing": {"type": "DISTRIBUTED_PORTGROUP", "network": "dvportgroup-7"}}},
                  "scsi_adapters": {"1000": {"label": "SCSI controller 0", "type": "PVSCSI"}}, "sata_adapters": {"15000": {"label": "SATA controller 0"}}}
        devices = [{"_typeName": "VirtualTPM"}, {"_typeName": "VirtualPCIPassthrough", "deviceInfo": {"label": "PCI device 0"}, "backing": {"vgpu": "grid_t4-8q"}}]
        self.assertEqual(vm_hardware(detail, devices, {"guest.toolsVersion": "11365", "config.bootOptions.efiSecureBootEnabled": True}, {"dvportgroup-7": "VLAN 31"}), {
            "cpu_sockets": 2, "cores_per_socket": 4, "firmware": "EFI", "secure_boot": True, "tpm": True, "hardware_version": "vmx-19", "tools_version": "11.3.5",
            "nics": [{"label": "Network adapter 1", "type": "VMXNET3", "mac": "00:50:56:00:00:01", "network": "VLAN 31"}],
            "controllers": ["SCSI controller 0 (VMware Paravirtual)", "SATA controller 0 (AHCI)"], "passthrough": ["PCI device 0: grid_t4-8q"]})

    def test_device_list_replaces_missing_rest_details(self):
        devices = [{"_typeName": "VirtualVmxnet3", "macAddress": "00:50:56:00:00:01", "deviceInfo": {"label": "Network adapter 1"}, "backing": {"deviceName": "VM Network"}},
                   {"_typeName": "ParaVirtualSCSIController", "deviceInfo": {"label": "SCSI controller 0"}}, {"_typeName": "VirtualIDEController"}]
        values = {"config.hardware.numCPU": 6, "config.hardware.numCoresPerSocket": 6, "config.version": "vmx-21", "config.firmware": "bios"}
        self.assertEqual(vm_hardware({}, devices, values, {}), {
            "cpu_sockets": 1, "cores_per_socket": 6, "firmware": "BIOS", "hardware_version": "vmx-21",
            "nics": [{"label": "Network adapter 1", "type": "VMXNET3", "mac": "00:50:56:00:00:01", "network": "VM Network"}],
            "controllers": ["SCSI controller 0 (VMware Paravirtual)"]})

    def test_contradictory_topology_and_unknown_tools_stay_empty(self):
        self.assertEqual(vm_hardware({"cpu": {"count": 6, "cores_per_socket": 4}}, None, {"guest.toolsVersion": "2147483647"}, {}), {})
        self.assertEqual([tools_version(value) for value in ("10346", 0, None, "0")], ["10.3.10", None, None, None])


class ChangeTests(unittest.TestCase):
    def test_first_reading_is_not_a_change(self):
        self.assertEqual(hardware_changes(None, {"serial": "A"}), [])
        self.assertEqual(hardware_changes({"serial": "A"}, {"serial": "A", "firmware": "EFI"}), [])
        self.assertEqual(hardware_changes({"serial": "A", "nics": [{"label": "vmnic0"}]}, {"serial": "B", "nics": []}),
                         [("serial", "A", "B"), ("nics", "vmnic0", "")])

    def test_additional_disk_facts_are_not_a_change(self):
        old = [{"disk_id": "2000", "capacity_bytes": 5}]
        self.assertTrue(same_disks(old, [{"disk_id": "2000", "capacity_bytes": 5, "provisioning": "thin"}]))
        self.assertFalse(same_disks(old, [{"disk_id": "2000", "capacity_bytes": 6}]))
        self.assertFalse(same_disks(old, old + old))


if __name__ == "__main__":
    unittest.main()

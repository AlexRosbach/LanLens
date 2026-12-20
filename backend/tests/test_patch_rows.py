import unittest
from datetime import datetime

from backend.services.patch_history import APT_MARKER, REBOOT_MARKER, RPM_MARKER, normalize_patch_history
from backend.services.patch_rows import group_patches, patch_id

NOW = datetime(2026, 12, 17, 12)
APT = f"""{APT_MARKER}
Start-Date: 2026-12-10  06:00:00
Commandline: apt-get upgrade
Upgrade: openssl:amd64 (3.0.1, 3.0.2), curl:amd64 (8.1, 8.2)
Install: newtool:amd64 (1.0)
End-Date: 2026-12-10  06:01:00

Start-Date: 2026-01-05  06:00:00
Upgrade: openssl:amd64 (3.0.0, 3.0.1)
End-Date: 2026-01-05  06:01:00

Start-Date: 2026-12-11  06:00:00
Install: onlyinstalled:amd64 (2.0)
End-Date: 2026-12-11  06:01:00
{REBOOT_MARKER}
"""
WINDOWS = [
    {"Id": "KB5031364", "Title": "2026-12 Kumulatives Update f\x81r Windows Server 2022 (KB5031364)",
     "InstalledOn": "2026-12-12T03:00:00Z", "Operation": 1, "Result": 2, "Source": "windows_update"},
    {"Id": "KB5031364", "Title": "2026-12 Kumulatives Update f\x81r Windows Server 2022 (KB5031364)",
     "InstalledOn": "2026-12-11T03:00:00Z", "Operation": 1, "Result": 4, "Source": "windows_update"},
    {"Id": "KB5000001", "Title": "Update", "InstalledOn": "2026-11-01", "Operation": 1, "Result": 2, "Source": "hotfix"},
]


def observation(device_id, name, raw, source="agent"):
    return {"device_id": device_id, "device_name": name, "hostname": name, "ip_address": f"192.0.2.{device_id}",
            "device_class": "Server", "source": source, "value": normalize_patch_history(raw)}


class PatchRowsTests(unittest.TestCase):
    def setUp(self):
        rpm = f"{RPM_MARKER}\n1765440000\tkernel\t6.1-1\tx86_64\n"
        self.items = [observation(1, "web-01", APT, "lanlens_linux_agent"), observation(2, "dc-01", WINDOWS),
                      observation(3, "dc-02", WINDOWS[2:]), observation(4, "rpm-01", rpm)]

    def list(self, **filters):
        return group_patches(self.items, now=NOW, **filters)

    def test_patches_are_grouped_by_product_and_kb(self):
        result = self.list(limit=100)
        by_name = {row["name"]: row for row in result["patches"]}
        self.assertEqual(set(by_name), {"openssl", "curl", "kernel", "KB5000001 – Update",
                                        "2026-12 Kumulatives Update für Windows Server 2022"})
        self.assertEqual(by_name["openssl"]["versions"], ["3.0.1", "3.0.2"])
        self.assertEqual((by_name["openssl"]["device_count"], by_name["openssl"]["installation_count"]), (1, 2))
        windows = by_name["2026-12 Kumulatives Update für Windows Server 2022"]
        self.assertEqual((windows["kb"], windows["category"], windows["failed_count"]), ("KB5031364", "cumulative_update", 1))
        self.assertEqual(by_name["KB5000001 – Update"]["device_count"], 2)
        self.assertEqual(result["patches"][0]["kb"], "KB5031364")
        self.assertEqual((result["patch_count"], result["device_count"], result["total"]), (5, 4, 5))
        # Newly installed software is an application, not a patch.
        self.assertNotIn("newtool", str(result))

    def test_device_view_and_drilldown(self):
        devices = {row["name"]: row for row in self.list(group_by="device")["devices"]}
        self.assertEqual((devices["web-01"]["patch_count"], devices["web-01"]["installation_count"]), (2, 3))
        self.assertTrue(devices["web-01"]["reboot_required"])
        self.assertIsNone(devices["dc-01"]["reboot_required"])
        detail = self.list(selected_patch_id=patch_id("linux", "openssl"))
        self.assertEqual([(row["previous_version"], row["version"]) for row in detail["installations"]],
                         [("3.0.1", "3.0.2"), ("3.0.0", "3.0.1")])
        history = group_patches(self.items[1:2], selected_device_id=2, now=NOW)["installations"]
        self.assertEqual([row["result"] for row in history], ["succeeded", "failed", "succeeded"])

    def test_fleet_figures_ignore_filters_and_resolved_failures(self):
        broken = observation(9, "broken", [{"Id": "KB5099999", "Title": "Update (KB5099999)", "Operation": 1, "Result": 4,
                                            "InstalledOn": "2026-12-12T03:00:00Z", "Source": "windows_update"}])
        result = group_patches([*self.items, broken], now=NOW, days=30, group_by="device", search="broken")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["devices"][0]["unresolved_count"], 1)
        # The failed KB5031364 was installed by a later attempt and needs no attention.
        self.assertEqual((result["summary"]["devices"], result["summary"]["failed"]), (len(self.items) + 1, 1))
        self.assertEqual(result["summary"]["reboot_required"], 1)
        by_device = group_patches([*self.items, broken], now=NOW, group_by="device")["devices"]
        self.assertEqual(by_device[0]["name"], "broken")
        patches = {row["kb"]: row for row in group_patches([*self.items, broken], now=NOW)["patches"] if row["kb"]}
        self.assertEqual(patches["KB5031364"]["succeeded_device_count"], patches["KB5031364"]["device_count"])
        self.assertEqual(patches["KB5099999"]["succeeded_device_count"], 0)
        attempts = group_patches(self.items, now=NOW, selected_patch_id=patch_id("windows", "KB5031364"))["installations"]
        self.assertEqual([row["result"] for row in attempts][:2], ["failed", "succeeded"])

    def test_filters_match_the_same_installation(self):
        self.assertEqual({row["name"] for row in self.list(days=30)["patches"]} & {"openssl"}, {"openssl"})
        self.assertEqual(self.list(days=30, patch="openssl")["installation_count"], 1)
        self.assertEqual([row["kb"] for row in self.list(result="failed")["patches"]], ["KB5031364"])
        self.assertEqual(self.list(platform="linux")["patch_count"], 3)
        self.assertEqual(self.list(search="für windows")["patch_count"], 1)
        self.assertEqual(self.list(search="dc-02")["patch_count"], 1)
        self.assertEqual(self.list(search="192.0.2.1", version="8.2")["patches"][0]["name"], "curl")
        self.assertEqual(self.list(device="web", patch="KB5000001")["total"], 0)
        self.assertEqual(self.list(category="cumulative_update")["device_count"], 1)
        self.assertEqual(len(self.list(limit=2, offset=4)["patches"]), 1)

    def test_packages_missing_from_large_runs_are_reported(self):
        packages = ", ".join(f"pkg{index}:amd64 (1, 2)" for index in range(130))
        raw = f"{APT_MARKER}\nStart-Date: 2026-12-10  06:00:00\nUpgrade: {packages}\nEnd-Date: x\n"
        result = group_patches([observation(1, "big", raw)], now=NOW)
        self.assertEqual((result["patch_count"], result["omitted_packages"]), (100, 30))

    def test_lists_are_sorted_before_they_are_paged(self):
        everything = [row["name"] for row in self.list(sort="name")["patches"]]
        self.assertEqual(everything, sorted(everything, key=str.casefold))
        self.assertEqual([self.list(sort="name", direction="desc", limit=1, offset=index)["patches"][0]["name"]
                          for index in range(len(everything))], everything[::-1])
        counts = [row["patch_count"] for row in self.list(group_by="device", sort="patch_count", direction="desc")["devices"]]
        self.assertEqual(counts, sorted(counts, reverse=True))


if __name__ == "__main__":
    unittest.main()

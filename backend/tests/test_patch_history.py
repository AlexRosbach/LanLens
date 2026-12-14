"""Patch history: collectors, normalization, timeline and i-doit transfer (#188)."""
import gzip
import importlib.util
import json
import os
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-patch-history-tests-12345")

from backend.database import Base
from backend.models import DeepScanFinding, DeepScanRun, Device, DeviceChangeEvent, IdoitDeviceSync, IdoitSyncLog
from backend.services import deep_scanner
from backend.services.idoit import (
    DEFAULT_MAPPING, IdoitConnectionError, _category_identity_key, _write_patch_logbook,
    device_payload, get_config, payload_hash, sync_device_to_idoit, update_config,
)
from backend.services.inventory_timeline import record_inventory_changes
from backend.services.patch_history import (
    APT_MARKER, REBOOT_MARKER, RPM_MARKER, WINDOWS_PATCH_COMMAND, last_patch_date, normalize_patch_history,
    patch_summary_text, pending_logbook_entries, summarize_patch_history,
)

ASSETS = Path(__file__).resolve().parents[1] / "assets"
# One fixed clock per test run: entry ids contain the installation time.
NOW = datetime.utcnow().replace(microsecond=0)

APT_LOG = APT_MARKER + """
Upgrade: cut-off:amd64 (1, 2)
End-Date: 2026-11-01  09:00:01

Start-Date: 2026-12-01  06:25:13
Commandline: /usr/bin/unattended-upgrade
Upgrade: libssl3:amd64 (3.0.13-0ubuntu3.4, 3.0.13-0ubuntu3.5), openssl:amd64 (3.0.13-0ubuntu3.4, 3.0.13-0ubuntu3.5)
End-Date: 2026-12-01  06:25:20

Start-Date: 2026-12-10  09:00:00
Commandline: apt install htop
Install: htop:amd64 (3.3.0-4), libnl-3-200:amd64 (3.7.0-0.3, automatic)
End-Date: 2026-12-10  09:00:05

Start-Date: 2026-12-11  09:00:00
Commandline: apt full-upgrade
Upgrade: linux-generic:amd64 (6.8.0.50.50, 6.8.0.51.51)
Remove: oldpkg:amd64 (1.2)
Error: Sub-process /usr/bin/dpkg returned an error code (1)
End-Date: 2026-12-11  09:01:00

Start-Date: 2026-12-12  09:00:00
Commandline: apt update
End-Date: 2026-12-12  09:00:01
""" + REBOOT_MARKER

WINDOWS_ITEMS = [
    {"Id": "KB5048667", "Title": "2024-12 Cumulative Update for Windows 11 (KB5048667)",
     "InstalledOn": "2024-12-11T03:14:00Z", "Operation": 1, "Result": 2, "Source": "windows_update"},
    {"Id": "", "Title": "Microsoft Edge Update", "InstalledOn": "2024-12-12T03:14:00Z",
     "Operation": 1, "Result": 4, "Source": "windows_update"},
    {"Id": "KB5048667", "Title": "Security Update", "InstalledOn": "2024-12-11", "Source": "hotfix"},
    {"Id": "KB5012170", "Title": "Security Update", "InstalledOn": "2022-08-10", "Source": "hotfix"},
]


def patch_value(*days_ago, now=None):
    """Windows-shaped history with one succeeded update per given age."""
    now = now or NOW
    return normalize_patch_history([
        {"Id": f"KB50000{index:02d}", "Title": f"Security Update (KB50000{index:02d})",
         "InstalledOn": (now - timedelta(days=age)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "Operation": 1, "Result": 2, "Source": "windows_update"}
        for index, age in enumerate(days_ago)
    ])


class PatchHistoryParserTests(unittest.TestCase):
    def test_apt_history_groups_transactions_and_ignores_partial_first_block(self):
        value = normalize_patch_history(APT_LOG)
        self.assertEqual(value["format"], "apt")
        self.assertTrue(value["reboot_required"])
        self.assertEqual([entry["installed_at"] for entry in value["entries"]],
                         ["2026-12-11T09:00:00", "2026-12-10T09:00:00", "2026-12-01T06:25:13"])
        failed, install, upgrade = value["entries"]
        self.assertEqual(failed["result"], "failed")
        self.assertEqual(failed["counts"], {"upgraded": 1, "removed": 1})
        self.assertEqual(install["category"], "install")
        self.assertEqual(install["packages"], ["htop 3.3.0-4", "libnl-3-200 3.7.0-0.3"])
        self.assertEqual(upgrade["category"], "upgrade")
        self.assertIn("openssl 3.0.13-0ubuntu3.4 → 3.0.13-0ubuntu3.5", upgrade["packages"])
        self.assertEqual(upgrade["command"], "/usr/bin/unattended-upgrade")

    def test_apt_without_reboot_marker_reports_no_reboot(self):
        self.assertIs(normalize_patch_history(APT_LOG.replace(REBOOT_MARKER, ""))["reboot_required"], False)

    def test_rpm_install_times_become_transactions(self):
        raw = RPM_MARKER + "\n" + "\n".join([
            "1700000000\tgpg-pubkey\tabc-def\t(none)",
            "1700000000\tbash\t5.1-1\tx86_64",
            "1700000300\tcoreutils\t9-1\tx86_64",
            "1765000000\topenssl\t3.2-2\tx86_64",
        ])
        value = normalize_patch_history(raw)
        self.assertEqual(value["format"], "rpm")
        self.assertIsNone(value["reboot_required"])
        self.assertEqual([entry["package_count"] for entry in value["entries"]], [1, 2])
        self.assertEqual(value["entries"][1]["packages"], ["bash 5.1-1", "coreutils 9-1"])
        self.assertTrue(value["entries"][0]["installed_at"].endswith("Z"))

    def test_windows_history_prefers_update_history_over_hotfix_duplicates(self):
        value = normalize_patch_history(json.dumps(WINDOWS_ITEMS))
        self.assertEqual(value["format"], "windows")
        self.assertEqual([entry["kb"] for entry in value["entries"]], ["", "KB5048667", "KB5012170"])
        edge, cumulative, hotfix = value["entries"]
        self.assertEqual(edge["result"], "failed")
        self.assertEqual(cumulative["category"], "cumulative_update")
        self.assertEqual(hotfix["source"], "hotfix")
        self.assertEqual(hotfix["category"], "security_update")
        self.assertEqual(hotfix["title"], "KB5012170 – Security Update")

    def test_normalization_is_idempotent_and_unusable_output_is_none(self):
        value = normalize_patch_history(WINDOWS_ITEMS)
        self.assertEqual(normalize_patch_history(value), value)
        self.assertEqual(normalize_patch_history(json.dumps(json.dumps(value))), value)
        self.assertIsNone(normalize_patch_history(""))
        self.assertIsNone(normalize_patch_history(REBOOT_MARKER))
        self.assertIsNone(normalize_patch_history("apk: not supported"))

    def test_summary_counts_only_successful_patches(self):
        now = datetime(2026, 12, 14)
        summary = summarize_patch_history(APT_LOG, now=now)
        # The failed full-upgrade and the htop installation are not patches.
        self.assertEqual(summary["last_patch_at"], "2026-12-01T06:25:13")
        self.assertEqual((summary["patches_30d"], summary["patches_90d"], summary["failed"]), (1, 1, 1))
        text = patch_summary_text(APT_LOG, now=now)
        self.assertIn("Last patch: 2026-12-01 06:25", text)
        self.assertIn("Reboot required: yes", text)
        self.assertEqual(last_patch_date(WINDOWS_ITEMS), "2024-12-11")

    def test_logbook_backfill_cursor_and_limit(self):
        value = patch_value(*range(40, 0, -1))
        initial = pending_logbook_entries(value, None)
        self.assertEqual(len(initial), 25)
        self.assertLess(initial[0]["installed_at"], initial[-1]["installed_at"])
        cursor = [initial[-1]["installed_at"], initial[-1]["id"]]
        self.assertEqual(pending_logbook_entries(value, cursor), [])
        middle = [initial[9]["installed_at"], initial[9]["id"]]
        self.assertEqual([entry["id"] for entry in pending_logbook_entries(value, middle)],
                         [entry["id"] for entry in initial[10:]])
        self.assertEqual(len(pending_logbook_entries(value, ["0", "0"], limit=7)), 7)
        self.assertTrue(initial[0]["message"].startswith("LanLens: Patch: Security Update"))


class PatchCollectorTests(unittest.TestCase):
    def test_every_inventory_profile_collects_patch_history(self):
        for profile, commands in deep_scanner.LINUX_PROFILE_COMMANDS.items():
            if commands:
                self.assertIn(("patch", "patch_history"), [(kind, key) for kind, key, _ in commands], profile)
        for profile, commands in deep_scanner.WIN_PROFILE_COMMANDS.items():
            if commands:
                self.assertIn(("patch", "patch_history"), [(kind, key) for kind, key, _ in commands], profile)

    def test_linux_command_is_read_only_and_bounded(self):
        command = deep_scanner._LINUX_PATCHES[0][2]
        self.assertIn("/var/log/apt/history.log", command)
        self.assertIn("tail -c 150000", command)
        self.assertIn("rpm -qa", command)
        self.assertIn("tail -n 2500", command)
        # Only redirections to /dev/null; nothing is written or changed.
        harmless = command.replace("2>/dev/null", "").replace(">/dev/null", "").replace("2>&1", "")
        for unsafe in ("apt-get", "dnf ", "yum ", "rm ", ">"):
            self.assertNotIn(unsafe, harmless)

    def test_windows_agent_uses_the_same_patch_command_as_winrm(self):
        self.assertNotIn('"', WINDOWS_PATCH_COMMAND)
        source = (ASSETS / "windows_agent/LanLensAgent.cs").read_text()
        literal = '"' + WINDOWS_PATCH_COMMAND.replace("\\", "\\\\") + '"'
        self.assertIn("public const string PatchHistoryCommand = " + literal + ";", source)
        self.assertIn('new [] { "patch", "patch_history", PatchHistoryCommand }', source)

    def test_linux_agent_reads_rotated_apt_history_newest_last(self):
        import tempfile
        spec = importlib.util.spec_from_file_location("lanlens_agent_patch_fixture", ASSETS / "linux_agent/lanlens-agent.py")
        agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent)
        with tempfile.TemporaryDirectory() as directory:
            current = os.path.join(directory, "history.log")
            with gzip.open(current + ".1.gz", "wb") as handle:
                handle.write(b"Start-Date: 2026-11-01  10:00:00\nUpgrade: a:amd64 (1, 2)\nEnd-Date: 2026-11-01  10:00:01\n\n")
            os.utime(current + ".1.gz", (1, 1))
            with open(current, "w") as handle:
                handle.write("Start-Date: 2026-12-13  10:00:00\nUpgrade: b:amd64 (1, 2)\nEnd-Date: 2026-12-13  10:00:01\n\n")
            agent.APT_HISTORY = current
            raw = agent.patch_history()
        value = normalize_patch_history(raw)
        self.assertEqual(value["format"], "apt")
        self.assertEqual([entry["packages"] for entry in value["entries"]], [["b 1 → 2"], ["a 1 → 2"]])


class PatchDatabaseTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        self.device = Device(mac_address="00:11:22:33:44:99", hostname="patched-host", is_registered=True)
        self.db.add(self.device)
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def observe(self, value, profile="windows_agent", source="lanlens_windows_agent", minutes_ago=0):
        run = DeepScanRun(device_id=self.device.id, profile=profile, status="done", triggered_by="agent")
        self.db.add(run)
        self.db.flush()
        self.db.add(DeepScanFinding(device_id=self.device.id, run_id=run.id, finding_type="patch", key="patch_history",
                                    value_json=json.dumps(value), source=source,
                                    observed_at=datetime.utcnow() - timedelta(minutes=minutes_ago)))
        self.db.commit()
        return run

    def test_timeline_names_new_patches_and_ignores_unchanged_window(self):
        first = self.observe(patch_value(5), minutes_ago=10)
        record_inventory_changes(self.db, first, "windows_agent", "lanlens_windows_agent")
        second = self.observe(patch_value(5, 1), minutes_ago=5)
        self.assertEqual(record_inventory_changes(self.db, second, "windows_agent", "lanlens_windows_agent"), ["patch/patch_history"])
        event = self.db.query(DeviceChangeEvent).order_by(DeviceChangeEvent.id.desc()).first()
        self.assertIn("new: ", event.message)
        self.assertIn("KB5000001", event.message)
        self.assertNotIn("KB5000000", event.message.split("new: ", 1)[1])
        self.assertIn("2 entries", event.new_value)
        third = self.observe(patch_value(5, 1))
        self.assertEqual(record_inventory_changes(self.db, third, "windows_agent", "lanlens_windows_agent"), [])

    def test_payload_maps_patch_fields_and_lists_pending_logbook_entries(self):
        self.observe(patch_value(3, 2, 1))
        config = get_config(self.db)
        config.mapping = {**DEFAULT_MAPPING, "fields": {
            **DEFAULT_MAPPING["fields"],
            "patch_summary": "C__CATG__CUSTOM_FIELDS_PATCH.f_textarea_c_1",
            "last_patch_at": "C__CATG__CUSTOM_FIELDS_PATCH.f_date_c_2",
        }}
        payload = device_payload(self.device, config, self.db)
        self.assertIn("LanLens patch history", payload["fields"]["C__CATG__CUSTOM_FIELDS_PATCH.f_textarea_c_1"])
        self.assertEqual(payload["fields"]["C__CATG__CUSTOM_FIELDS_PATCH.f_date_c_2"],
                         (NOW - timedelta(days=1)).strftime("%Y-%m-%d"))
        self.assertNotIn("patchLogbook", payload)
        config.patch_logbook_enabled = True
        self.assertEqual(len(device_payload(self.device, config, self.db)["patchLogbook"]), 3)

    def test_default_mapping_leaves_patch_fields_unmapped(self):
        self.observe(patch_value(1))
        payload = device_payload(self.device, get_config(self.db), self.db)
        self.assertFalse(any("patch" in target.lower() for target in payload["fields"]))
        self.assertEqual(DEFAULT_MAPPING["fields"]["patch_summary"], "")
        self.assertEqual(DEFAULT_MAPPING["fields"]["last_patch_at"], "")

    def test_custom_category_without_title_is_one_lanlens_row(self):
        self.assertEqual(_category_identity_key("C__CATG__CUSTOM_FIELDS_PATCH", {"f_text_c_1": "x"}), ("singleton",))
        self.assertEqual(_category_identity_key("C__CATG__CUSTOM_FIELDS_PATCH", {"title": "Row"}), ("title", "row"))

    async def test_logbook_writes_each_patch_once_and_resumes_after_failure(self):
        self.observe(patch_value(4, 3, 2, 1))
        state = IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42")
        self.db.add(state)
        self.db.commit()
        written = []

        class Client:
            fail_after = 2

            async def create_logbook_entry(self, object_id, message, description):
                if len(written) == self.fail_after:
                    raise IdoitConnectionError("logbook write denied", stage="jsonrpc")
                written.append((object_id, message, description))

        client = Client()
        first = await _write_patch_logbook(client, self.db, self.device, state, "42")
        self.assertEqual((first["pending"], first["written"], first["failed"]), (4, 2, "logbook write denied"))
        self.assertEqual(len(first["remaining"]), 2)
        client.fail_after = 99
        second = await _write_patch_logbook(client, self.db, self.device, state, "42")
        self.assertEqual((second["pending"], second["written"], second["remaining"]), (2, 2, []))
        self.assertEqual(len({message for _, message, _ in written}), 4)
        self.assertTrue(all(object_id == "42" for object_id, _, _ in written))
        third = await _write_patch_logbook(client, self.db, self.device, state, "42")
        self.assertEqual(third["written"], 0)
        # Another object gets its own (bounded) history.
        relinked = await _write_patch_logbook(client, self.db, self.device, state, "77")
        self.assertEqual(relinked["written"], 4)

    async def test_sync_writes_logbook_and_unchanged_payload_is_skipped_afterwards(self):
        update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test",
                                "idoit_api_key": "secret", "idoit_patch_logbook_enabled": True})
        self.assertTrue(get_config(self.db).patch_logbook_enabled)
        self.observe(patch_value(2, 1))
        logbook = []

        class FakeClient:
            def __init__(self, config): pass
            async def login(self): return {"session-id": "test"}
            async def find_existing_object(self, payload): return {"object_id": "42", "confidence": 100, "matched_by": "mac_address"}
            async def read_object(self, object_id): return {"id": object_id, "type_title": "Client", "sysid": "SYS-42"}
            async def object_type_title(self, object_id): return "Client"
            async def update_object_title(self, object_id, title): return {"id": object_id}
            async def resolve_application(self, title, create_missing=False): return {"object_id": None, "action": "match_required"}
            async def save_category_best_effort(self, object_id, category, data): return {"status": "saved"}
            async def cleanup_lanlens_global_description(self, object_id): return None
            async def object_sysid(self, object_id): return "SYS-42"
            async def create_logbook_entry(self, object_id, message, description):
                logbook.append(message)

        from unittest.mock import patch
        with patch("backend.services.idoit.IdoitClient", FakeClient):
            result = await sync_device_to_idoit(self.db, self.device, mode="manual")
            self.assertEqual(result["status"], "synced")
            self.assertEqual(len(logbook), 2)
            details = json.loads(self.db.query(IdoitSyncLog).order_by(IdoitSyncLog.id.desc()).first().details_json)
            self.assertEqual(details["patch_logbook"]["written"], 2)
            again = await sync_device_to_idoit(self.db, self.device, mode="manual")
            self.assertEqual(len(logbook), 2)
            self.assertEqual(again["status"], "synced")
            # The stored hash describes the next payload (nothing pending), so
            # the scheduler's unchanged-payload shortcut keeps working.
            state = self.db.query(IdoitDeviceSync).filter_by(device_id=self.device.id).one()
            self.assertEqual(state.payload_hash, payload_hash(device_payload(self.device, get_config(self.db), self.db)))


if __name__ == "__main__":
    unittest.main()

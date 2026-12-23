import asyncio
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-new-issue-fixes-12345")

from backend.auth.dependencies import get_current_user
from backend.config import Settings, settings
from backend.database import Base
from backend.models import Device, Notification, ScanRun, Setting, User
from backend.routers.devices import _get_dhcp_ranges, _is_dhcp
from backend.routers.scan import get_scan_status
from backend.routers.settings import get_settings, update_dhcp
from backend.schemas import DhcpSettings
from backend.services.scanner import (
    DiscoveryResult,
    _detect_host_network,
    _detect_local_host_result,
    _main_table_default_interfaces,
    _other_interface_addresses,
    monitor_known_device_pings,
    run_scan,
)


class NewIssueFixTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)

    def test_persistent_api_token_allows_reads_and_blocks_writes_by_default(self):
        db = self.Session()
        original_token = settings.api_token
        original_read_only = settings.api_token_read_only
        try:
            db.add(User(username="admin", password_hash="x", force_password_change=False))
            db.commit()
            settings.api_token = "persistent-test-token-that-is-long-enough"
            settings.api_token_read_only = True
            credentials = HTTPAuthorizationCredentials(
                scheme="Bearer",
                credentials=settings.api_token,
            )

            user = get_current_user(
                Request({"type": "http", "method": "GET", "headers": []}),
                credentials,
                db,
            )
            self.assertEqual(user.username, "admin")

            with self.assertRaises(HTTPException) as ctx:
                get_current_user(
                    Request({"type": "http", "method": "POST", "headers": []}),
                    credentials,
                    db,
                )
            self.assertEqual(ctx.exception.status_code, 403)
        finally:
            settings.api_token = original_token
            settings.api_token_read_only = original_read_only
            db.close()

    def test_lanlens_prefixed_api_token_environment_names_are_loaded(self):
        with patch.dict(
            os.environ,
            {
                "LANLENS_API_TOKEN": "environment-token-that-is-long-enough",
                "LANLENS_API_TOKEN_READ_ONLY": "false",
            },
            clear=False,
        ):
            configured = Settings(_env_file=None)

        self.assertEqual(configured.api_token, "environment-token-that-is-long-enough")
        self.assertFalse(configured.api_token_read_only)

    def test_scan_status_includes_live_inventory_and_notification_counts(self):
        db = self.Session()
        try:
            db.add_all([
                User(username="admin", password_hash="x", force_password_change=False),
                Device(mac_address="00:11:22:33:44:01", is_online=True, is_archived=False),
                Device(mac_address="00:11:22:33:44:02", is_online=False, is_archived=False),
                Device(mac_address="00:11:22:33:44:03", is_online=False, is_archived=True),
                Notification(event_type="test", message="Unread", is_read=False),
                Notification(event_type="test", message="Read", is_read=True),
                ScanRun(scan_type="manual", devices_found=1, status="done"),
            ])
            db.commit()

            status = get_scan_status(db=db, _=None)

            self.assertEqual(status.last_scan.devices_found, 1)
            self.assertEqual(status.current_stats.total, 2)
            self.assertEqual(status.current_stats.online, 1)
            self.assertEqual(status.current_stats.offline, 1)
            self.assertEqual(status.current_stats.new, 2)
            self.assertEqual(status.current_stats.archived, 1)
            self.assertEqual(status.current_stats.unread_notifications, 1)
        finally:
            db.close()

    def test_multiple_dhcp_ranges_are_saved_and_used_for_device_tagging(self):
        db = self.Session()
        try:
            update_dhcp(
                DhcpSettings(dhcp_ranges=[
                    {"start": "192.168.1.100", "end": "192.168.1.150"},
                    {"start": "10.20.30.10", "end": "10.20.30.25"},
                ]),
                db=db,
                _=None,
            )

            ranges = _get_dhcp_ranges(db)
            self.assertTrue(_is_dhcp("192.168.1.120", ranges))
            self.assertTrue(_is_dhcp("10.20.30.20", ranges))
            self.assertFalse(_is_dhcp("10.20.30.30", ranges))

            result = get_settings(db=db, _=None)
            self.assertEqual(len(result.dhcp_ranges), 2)
            self.assertEqual(result.dhcp_start, "192.168.1.100")
            self.assertEqual(result.dhcp_end, "192.168.1.150")
        finally:
            db.close()

    def test_legacy_dhcp_range_remains_supported(self):
        db = self.Session()
        try:
            db.add_all([
                Setting(key="dhcp_start", value="172.16.5.20"),
                Setting(key="dhcp_end", value="172.16.5.80"),
            ])
            db.commit()

            ranges = _get_dhcp_ranges(db)
            self.assertTrue(_is_dhcp("172.16.5.50", ranges))
            self.assertEqual(get_settings(db=db, _=None).dhcp_ranges[0].start, "172.16.5.20")
        finally:
            db.close()

    def test_scan_status_serializes_dates_in_configured_timezone(self):
        db = self.Session()
        original_tz = settings.tz
        try:
            settings.tz = "Europe/London"
            db.add_all([
                User(username="admin", password_hash="x", force_password_change=False),
                ScanRun(
                    scan_type="manual",
                    started_at=datetime(2026, 7, 29, 8, 0, 0),
                    finished_at=datetime(2026, 7, 29, 8, 1, 0),
                    status="done",
                ),
            ])
            db.commit()

            status = get_scan_status(db=db, _=None)

            self.assertEqual(status.last_scan.started_at.isoformat(), "2026-07-29T09:00:00+01:00")
            self.assertEqual(status.last_scan.finished_at.isoformat(), "2026-07-29T09:01:00+01:00")
        finally:
            settings.tz = original_tz
            db.close()
    def test_local_host_identity_is_added_from_primary_interface(self):
        fake_netifaces = types.SimpleNamespace(
            AF_INET=2,
            AF_LINK=17,
            gateways=lambda: {"default": {2: ("192.168.50.1", "eth0")}},
            interfaces=lambda: ["lo", "eth0"],
            ifaddresses=lambda iface: {
                2: [{"addr": "192.168.50.20", "netmask": "255.255.255.0"}],
                17: [{"addr": "00:11:22:33:44:55"}],
            } if iface == "eth0" else {},
        )
        with patch.dict(sys.modules, {"netifaces": fake_netifaces}):
            result = _detect_local_host_result("192.168.50.1", "192.168.50.254")

        self.assertIsNotNone(result)
        self.assertEqual(result.ip, "192.168.50.20")
        self.assertEqual(result.mac, "00:11:22:33:44:55")

    def test_local_host_identity_accepts_qnap_br0_when_it_is_default_route(self):
        fake_netifaces = types.SimpleNamespace(
            AF_INET=2,
            AF_LINK=17,
            gateways=lambda: {"default": {2: ("192.168.178.1", "br0")}},
            interfaces=lambda: ["lxcbr0", "br0"],
            ifaddresses=lambda iface: {
                "br0": {
                    2: [{"addr": "192.168.178.4", "netmask": "255.255.255.0"}],
                    17: [{"addr": "24:5e:be:90:de:99"}],
                },
                "lxcbr0": {
                    2: [{"addr": "10.0.3.1", "netmask": "255.255.255.0"}],
                    17: [{"addr": "be:f7:54:e8:f1:34"}],
                },
            }.get(iface, {}),
        )
        with patch.dict(sys.modules, {"netifaces": fake_netifaces}):
            result = _detect_local_host_result("192.168.178.1", "192.168.178.254")

        self.assertIsNotNone(result)
        self.assertEqual((result.ip, result.mac), ("192.168.178.4", "24:5E:BE:90:DE:99"))

    def test_local_host_identity_is_skipped_outside_configured_range(self):
        fake_netifaces = types.SimpleNamespace(
            AF_INET=2,
            AF_LINK=17,
            gateways=lambda: {"default": {2: ("192.168.50.1", "eth0")}},
            interfaces=lambda: ["eth0"],
            ifaddresses=lambda _iface: {
                2: [{"addr": "192.168.50.20", "netmask": "255.255.255.0"}],
                17: [{"addr": "00:11:22:33:44:55"}],
            },
        )
        with patch.dict(sys.modules, {"netifaces": fake_netifaces}):
            result = _detect_local_host_result("10.0.0.1", "10.0.0.254")

        self.assertIsNone(result)

    # Layout of issue #132: container networks add default routes to other
    # routing tables, so netifaces 0.11 reports no default gateway at all.
    QNAP_INTERFACES = {
        "macvlan-shim": ("192.168.178.23", "255.255.255.255", "ba:32:7a:7f:45:61"),
        "lxcbr0": ("10.0.3.1", "255.255.255.0", "be:f7:54:e8:f1:34"),
        "br0": ("192.168.178.4", "255.255.252.0", "24:5e:be:90:de:99"),
    }
    ROUTE_HEADER = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
    QNAP_ROUTES = (
        "lxcbr0\t0003000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
        "br0\t00000000\t01B2A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    )

    def _fake_host(self, interfaces, routes, default=None):
        """Patch netifaces and the main routing table for one test."""
        handle = tempfile.NamedTemporaryFile("w", suffix=".route", delete=False)
        self.addCleanup(os.unlink, handle.name)
        with handle:
            handle.write(self.ROUTE_HEADER + routes)
        fake_netifaces = types.SimpleNamespace(
            AF_INET=2,
            AF_LINK=17,
            gateways=lambda: {"default": default or {}, 2: [("192.168.178.1", "br0", False)]},
            interfaces=lambda: list(interfaces),
            ifaddresses=lambda iface: {
                2: [{"addr": interfaces[iface][0], "netmask": interfaces[iface][1]}],
                17: [{"addr": interfaces[iface][2]}],
            } if iface in interfaces else {},
        )
        for patcher in (
            patch.dict(sys.modules, {"netifaces": fake_netifaces}),
            patch("backend.services.scanner.PROC_NET_ROUTE", handle.name),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_qnap_br0_is_found_when_netifaces_reports_no_default_gateway(self):
        self._fake_host(self.QNAP_INTERFACES, self.QNAP_ROUTES)
        result = _detect_local_host_result("192.168.178.1", "192.168.178.254")
        self.assertIsNotNone(result)
        self.assertEqual((result.ip, result.mac), ("192.168.178.4", "24:5E:BE:90:DE:99"))
        self.assertEqual(str(_detect_host_network()), "192.168.176.0/22")

    def _qnap_inventory(self, last_seen, **shim):
        db = self.Session()
        db.add_all([
            Setting(key="scan_start", value="192.168.178.1"),
            Setting(key="scan_end", value="192.168.178.254"),
            Setting(key="notify_on_new_device", value="false"),
            Device(mac_address="24:5E:BE:90:DE:99", ip_address="192.168.178.4", is_online=True, last_seen=last_seen),
            Device(mac_address="BA:32:7A:7F:45:61", ip_address="192.168.178.23", is_online=True, last_seen=last_seen, **shim),
            # QNAP gives lxcbr0 a new MAC address after a restart.
            Device(mac_address="EE:CE:77:F7:74:92", ip_address="10.0.3.1", is_online=True, last_seen=last_seen),
            Device(mac_address="00:11:22:33:44:55", ip_address="192.168.178.50", is_online=True, last_seen=last_seen),
        ])
        db.commit()
        db.close()

    def _monitor(self):
        """Run the ping monitor with every address answering; return the pinged ones."""
        with patch("backend.services.scanner.SessionLocal", self.Session), patch(
            "backend.services.scanner._ping_host", return_value=0.1,
        ) as ping:
            asyncio.run(monitor_known_device_pings("test"))
        return {call.args[0] for call in ping.call_args_list}

    def test_leftover_addresses_of_the_host_go_offline(self):
        self._fake_host(self.QNAP_INTERFACES, self.QNAP_ROUTES)
        # Opening the device page registers a device and gives it a CMDB ID.
        self._qnap_inventory(datetime.utcnow() - timedelta(hours=3), is_registered=True, cmdb_id="DEV-0001")

        self.assertEqual(self._monitor(), {"192.168.178.4", "192.168.178.50"})
        with patch("backend.services.scanner.SessionLocal", self.Session), patch(
            "backend.services.scanner._arp_scan",
            return_value=[DiscoveryResult(ip="192.168.178.50", mac="00:11:22:33:44:55")],
        ), patch(
            "backend.services.scanner._measure_scan_latencies", new=AsyncMock(return_value={}),
        ), patch(
            "backend.services.scanner._get_hostname", return_value=None,
        ), patch(
            "backend.services.scanner._send_notification_deliveries", new=AsyncMock(),
        ):
            self.assertEqual(asyncio.run(run_scan("test")).status, "done")
        self._monitor()

        db = self.Session()
        try:
            self.assertEqual(
                {row.ip_address: row.is_online for row in db.query(Device).all()},
                {"192.168.178.4": True, "192.168.178.23": False, "10.0.3.1": False, "192.168.178.50": True},
            )
        finally:
            db.close()

    def test_documented_host_address_is_still_pinged(self):
        self._fake_host(self.QNAP_INTERFACES, self.QNAP_ROUTES)
        self._qnap_inventory(datetime.utcnow(), is_registered=True, purpose="Macvlan shim")
        self.assertEqual(self._monitor(), {"192.168.178.4", "192.168.178.23", "192.168.178.50"})

    def test_all_devices_are_pinged_without_a_local_host_identity(self):
        self._fake_host({"eth0": ("172.17.0.2", "255.255.0.0", "02:42:ac:11:00:02")}, "")
        self._qnap_inventory(datetime.utcnow())
        self.assertEqual(self._monitor(), {"192.168.178.4", "192.168.178.23", "10.0.3.1", "192.168.178.50"})

    def test_floating_address_on_the_primary_interface_is_not_an_other_interface(self):
        rows = {
            "eth0": [{"addr": "192.0.2.5"}, {"addr": "192.0.2.100", "netmask": "255.255.255.255"}],
            "lxcbr0": [{"addr": "10.0.3.1"}],
            "lo": [{"addr": "127.0.0.1"}],
        }
        fake_netifaces = types.SimpleNamespace(
            AF_INET=2, interfaces=lambda: list(rows), ifaddresses=lambda iface: {2: rows[iface]},
        )
        with patch.dict(sys.modules, {"netifaces": fake_netifaces}):
            self.assertEqual(_other_interface_addresses("192.0.2.5"), {"10.0.3.1"})
            self.assertEqual(_other_interface_addresses("198.51.100.1"), set())

    def test_default_route_bridge_outside_the_scan_range_is_rejected(self):
        interfaces = {"br0": self.QNAP_INTERFACES["br0"]}
        self._fake_host(interfaces, self.QNAP_ROUTES)
        self.assertIsNone(_detect_local_host_result("10.9.0.1", "10.9.0.254"))

    def test_internal_bridge_without_default_route_stays_ignored(self):
        self._fake_host({"br0": self.QNAP_INTERFACES["br0"]}, "")
        self.assertIsNone(_detect_local_host_result("192.168.178.1", "192.168.178.254"))
        self.assertIsNone(_detect_host_network())

    def test_macvlan_shim_is_only_the_last_resort(self):
        interfaces = {
            "macvlan-shim": self.QNAP_INTERFACES["macvlan-shim"],
            "eth0": ("192.168.178.5", "255.255.255.0", "00:11:22:33:44:55"),
        }
        self._fake_host(interfaces, "")
        self.assertEqual(_detect_local_host_result("192.168.178.1", "192.168.178.254").ip, "192.168.178.5")
        del interfaces["eth0"]
        self.assertEqual(_detect_local_host_result("192.168.178.1", "192.168.178.254").ip, "192.168.178.23")

    def test_main_table_default_routes_are_filtered_and_ordered(self):
        self._fake_host({}, (
            "eth1\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n"
            "br0\t00000000\t01B2A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
            "down0\t00000000\t0101A8C0\t0002\t0\t0\t0\t00000000\t0\t0\t0\n"
            "reject0\t00000000\t00000000\t0201\t0\t0\t0\t00000000\t0\t0\t0\n"
            "half0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000080\t0\t0\t0\n"
            "broken\n"
        ))
        self.assertEqual(_main_table_default_interfaces(), ["br0", "eth1"])
        with patch("backend.services.scanner.PROC_NET_ROUTE", "/nonexistent/route"):
            self.assertEqual(_main_table_default_interfaces(), [])


if __name__ == "__main__":
    unittest.main()

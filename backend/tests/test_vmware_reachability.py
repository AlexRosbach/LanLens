import asyncio
import json
import os
import unittest
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ.setdefault("SECRET_KEY", "vmware-reachability-tests-only-not-a-production-secret")

from backend.database import Base
from backend.models import (
    Device,
    DeviceChangeEvent,
    DevicePingSample,
    Setting,
    VsphereConnection,
    VsphereInventoryObject,
    WindowsAgent,
)
from backend.services.reachability import device_reachability_sources, vmware_powered_on_device_ids
from backend.services.scanner import monitor_known_device_pings, run_scan
from backend.services.vsphere import reconcile_inventory

DISCREPANCY = "network_reachability_discrepancy"


class VmwareReachabilityTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        self.db.add(VsphereConnection(id=1, enabled=True))
        self.db.commit()

    def tearDown(self):
        self.db.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _vm_device(self, power_state="POWERED_ON", external_id="vm-1", mac="00:50:56:00:00:01",
                   ip="192.0.2.10", is_online=True, last_seen=None):
        device = Device(mac_address=mac, ip_address=ip, hostname=external_id, device_class="VM",
                        is_online=is_online, last_seen=last_seen or datetime.utcnow())
        self.db.add(device)
        self.db.flush()
        self._link(device, external_id, power_state)
        self.db.commit()
        return device

    def _link(self, device, external_id, power_state, status="existing"):
        self.db.add(VsphereInventoryObject(
            connection_id=1, kind="vm", external_id=external_id, name=external_id, device_id=device.id,
            metadata_json=json.dumps({"power_state": power_state}), match_status=status,
        ))

    def _events(self, device_id, event_type):
        return (self.db.query(DeviceChangeEvent)
                .filter_by(device_id=device_id, event_type=event_type)
                .order_by(DeviceChangeEvent.id).all())

    def _ping(self, latency):
        with patch("backend.services.scanner.SessionLocal", self.Session), patch(
            "backend.services.scanner._ping_host", return_value=latency,
        ), patch("backend.services.scanner.add_network_change_notification") as notify:
            asyncio.run(monitor_known_device_pings("test"))
        self.db.expire_all()
        return notify

    def test_powered_on_vm_stays_online_without_offline_flapping(self):
        device = self._vm_device()

        notify = self._ping(None)
        self._ping(None)

        self.db.refresh(device)
        self.assertTrue(device.is_online)
        # No bogus online->offline transitions or offline notifications.
        self.assertEqual(self._events(device.id, "online_state_changed"), [])
        notify.assert_not_called()
        events = self._events(device.id, DISCREPANCY)
        self.assertEqual([event.new_value for event in events], ["unreachable"])
        # Network evidence is still recorded.
        samples = self.db.query(DevicePingSample).filter_by(device_id=device.id).all()
        self.assertEqual([sample.success for sample in samples], [False, False])

        self._ping(2.0)
        self._ping(2.0)
        events = self._events(device.id, DISCREPANCY)
        self.assertEqual([event.new_value for event in events], ["unreachable", "reachable"])

    def test_healthy_powered_on_vm_creates_no_discrepancy_noise(self):
        device = self._vm_device()
        self._ping(1.5)
        self.assertEqual(self._events(device.id, DISCREPANCY), [])

    def test_ambiguous_vmware_link_is_not_authoritative(self):
        device = self._vm_device()
        self._link(device, "vm-2", "POWERED_ON")
        self.db.commit()
        self.assertEqual(vmware_powered_on_device_ids(self.db, [device.id]), set())

        self._ping(None)
        self.db.refresh(device)
        self.assertFalse(device.is_online)
        self.assertEqual(self._events(device.id, DISCREPANCY), [])

    def test_disabled_connection_and_powered_off_vm_are_ignored(self):
        powered_off = self._vm_device(power_state="POWERED_OFF", external_id="vm-off", mac="00:50:56:00:00:02", ip="192.0.2.11")
        powered_on = self._vm_device(external_id="vm-on", mac="00:50:56:00:00:03", ip="192.0.2.12")
        self.assertEqual(vmware_powered_on_device_ids(self.db, [powered_off.id, powered_on.id]), {powered_on.id})
        self.db.get(VsphereConnection, 1).enabled = False
        self.db.commit()
        self.assertEqual(vmware_powered_on_device_ids(self.db, [powered_off.id, powered_on.id]), set())

    def test_scan_keeps_unseen_powered_on_vm_online_and_records_once(self):
        stale = datetime.utcnow() - timedelta(hours=3)
        vm = self._vm_device(last_seen=stale)
        plain = Device(mac_address="00:11:22:33:44:55", ip_address="192.0.2.20", is_online=True, last_seen=stale)
        self.db.add_all([
            plain,
            Setting(key="scan_start", value="192.0.2.1"),
            Setting(key="scan_end", value="192.0.2.254"),
            Setting(key="notify_on_new_device", value="false"),
        ])
        self.db.commit()

        for _ in range(2):
            with patch("backend.services.scanner.SessionLocal", self.Session), patch(
                "backend.services.scanner._arp_scan", return_value=[],
            ), patch(
                "backend.services.scanner._detect_local_host_result", return_value=None,
            ), patch(
                "backend.services.scanner._measure_scan_latencies", new=AsyncMock(return_value={}),
            ), patch(
                "backend.services.scanner._send_notification_deliveries", new=AsyncMock(),
            ):
                asyncio.run(run_scan("test"))

        self.db.expire_all()
        self.assertTrue(self.db.get(Device, vm.id).is_online)
        self.assertFalse(self.db.get(Device, plain.id).is_online)
        self.assertEqual([event.new_value for event in self._events(vm.id, DISCREPANCY)], ["unreachable"])

    def test_vmware_sync_sets_online_without_faking_network_last_seen(self):
        last_seen = datetime.utcnow() - timedelta(days=2)
        device = Device(mac_address="00:50:56:aa:bb:cc", hostname="app01", device_class="VM",
                        is_online=False, last_seen=last_seen)
        self.db.add(device)
        self.db.commit()
        item = {"kind": "vm", "external_id": "vm-9", "name": "app01", "macs": [device.mac_address], "ips": [],
                "instance_uuid": "11111111-2222-3333-4444-555555555555", "power_state": "POWERED_ON"}

        reconcile_inventory(self.db, 1, [item], datetime.utcnow())

        self.db.refresh(device)
        self.assertTrue(device.is_online)
        self.assertEqual(device.last_seen, last_seen)

    def test_reachability_sources_distinguish_vmware_agent_and_network(self):
        now = datetime.utcnow()
        device = self._vm_device()
        device.is_registered = True  # documented by a user, not an agent
        self.db.add(DevicePingSample(device_id=device.id, checked_at=now, success=True, source="test"))
        self.db.commit()
        self.assertEqual(device_reachability_sources(self.db, device, now), ["vmware", "network"])

        agent = WindowsAgent(agent_id="agent-1", device_id=device.id, secret_hash="0" * 64,
                             desired_report_interval_minutes=60, last_seen_at=now - timedelta(minutes=30))
        self.db.add(agent)
        self.db.commit()
        self.db.refresh(device)
        self.assertEqual(device_reachability_sources(self.db, device, now), ["vmware", "agent", "network"])

        agent.last_seen_at = now - timedelta(hours=5)
        self.db.commit()
        self.assertNotIn("agent", device_reachability_sources(self.db, device, now))

        agent.last_seen_at = now
        agent.revoked_at = now
        self.db.commit()
        self.assertNotIn("agent", device_reachability_sources(self.db, device, now))

        self.db.add(DevicePingSample(device_id=device.id, checked_at=now + timedelta(seconds=1), success=False, source="test"))
        self.db.commit()
        self.assertEqual(device_reachability_sources(self.db, device, now), ["vmware"])


if __name__ == "__main__":
    unittest.main()

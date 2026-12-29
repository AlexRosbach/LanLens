"""Selection and persistence of bulk i-doit sync conditions."""
import os
import unittest
from datetime import datetime
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "idoit-conditions-tests-secret-key-1234567890")

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.database import Base
from backend.models import Device, IdoitDeviceSync, Setting, WindowsAgent
from backend.routers.idoit import IdoitConfigPayload, read_config, save_config
from backend.services.idoit import sync_all_registered_devices_to_idoit, update_config


class IdoitSyncConditionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        engine = create_engine("sqlite:///:memory:")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.db = Session(engine)
        self.addCleanup(self.db.close)
        self.db.add_all([
            Setting(key="advanced_view_enabled", value="true"),
            Setting(key="show_cmdb_integrations", value="true"),
        ])
        for i in range(1, 8):
            device = Device(id=i, mac_address=f"02:00:00:00:00:{i:02x}",
                            is_registered=i != 5, idoit_sync_enabled=i in (3, 4, 5, 7))
            if i in (1, 2, 5, 6, 7):
                device.idoit_sync = IdoitDeviceSync(idoit_sysid=" \t\n " if i == 6 else f" SYS-{i} ")
            if i != 4:
                device.inventory_agent = WindowsAgent(
                    agent_id=f"agent-{i}", secret_hash="0" * 64, platform="linux" if i == 3 else "windows",
                    revoked_at=datetime(2026, 1, 1) if i == 2 else None,
                )
            self.db.add(device)
        self.db.commit()

    async def assert_selected(self, expected, mode="manual"):
        sync = AsyncMock(return_value={"status": "synced", "upstream_write_performed": True})
        with patch("backend.services.idoit.sync_device_to_idoit", sync):
            result = await sync_all_registered_devices_to_idoit(self.db, mode=mode)
        self.assertEqual(result["total"], len(expected))
        self.assertCountEqual([call.args[1].id for call in sync.await_args_list], expected)

    async def test_config_round_trip_and_partial_updates(self):
        values = {
            "idoit_sync_scope": "custom",
            "idoit_sync_match": "all",
            "idoit_sync_conditions": ["known_sysid", "agent_installed"],
        }
        await save_config(IdoitConfigPayload(**values), db=self.db)
        saved = read_config(db=self.db)
        self.assertEqual({key: saved[key] for key in values}, values)
        await self.assert_selected([1, 7])
        await self.assert_selected([1, 7], mode="auto")
        await save_config(IdoitConfigPayload(idoit_sync_match="any"), db=self.db)
        # Includes an agent without a sync record and a known SYSID with a revoked agent.
        await self.assert_selected([1, 2, 3, 6, 7])
        await save_config(IdoitConfigPayload(idoit_sync_match="all",
                                           idoit_sync_conditions=["known_sysid", "agent_installed", "manual"]),
                          db=self.db)
        await self.assert_selected([7])

    async def test_automatic_sync_still_requires_per_device_opt_in(self):
        update_config(self.db, {
            "idoit_enabled": True, "idoit_sync_scope": "custom",
            "idoit_sync_conditions": ["known_sysid", "agent_installed"],
        })
        self.db.get(Device, 7).idoit_sync_enabled = False
        self.db.commit()
        with patch("backend.services.idoit.IdoitClient") as client:
            result = await sync_all_registered_devices_to_idoit(self.db, mode="auto", skip_unchanged=True)
        client.assert_not_called()
        self.assertEqual(result["total"], 2)
        self.assertEqual([item["skip_reason"] for item in result["results"]], ["device_disabled"] * 2)

    async def test_legacy_presets_and_new_agent_filter(self):
        await self.assert_selected([1, 2, 3, 4, 6, 7])
        update_config(self.db, {"idoit_sync_scope": "manual"})
        await self.assert_selected([3, 4, 7])
        update_config(self.db, {"idoit_sync_scope": "known_sysid"})
        await self.assert_selected([1, 2, 7])
        update_config(self.db, {"idoit_sync_scope": "custom", "idoit_sync_conditions": ["agent_installed"]})
        await self.assert_selected([1, 3, 6, 7])

    async def test_invalid_config_cannot_widen_selection(self):
        for data in ({"idoit_sync_scope": "typo"}, {"idoit_sync_match": "unknown"},
                     {"idoit_sync_conditions": ["known_sysid", "typo"]}):
            with self.subTest(data=data), self.assertRaises(ValidationError):
                IdoitConfigPayload(**data)
        with self.assertRaises(HTTPException) as error:
            await save_config(IdoitConfigPayload(idoit_sync_scope="custom"), db=self.db)
        self.assertEqual(error.exception.status_code, 422)
        update_config(self.db, {"idoit_sync_scope": "custom", "idoit_sync_conditions": ["manual"]})
        for conditions in ([], ["manual", "manual"]):
            with self.subTest(conditions=conditions), self.assertRaises(HTTPException) as error:
                await save_config(IdoitConfigPayload(idoit_sync_conditions=conditions), db=self.db)
            self.assertEqual(error.exception.status_code, 422)
        await self.assert_selected([3, 4, 7])
        # Malformed persisted values must also fail closed when no API request is involved.
        setting = self.db.query(Setting).filter_by(key="idoit_sync_conditions").one()
        for raw in ("[]", "broken", '["manual", "manual"]', '["known_sysid", "typo"]'):
            setting.value = raw
            self.db.commit()
            await self.assert_selected([])
        update_config(self.db, {"idoit_sync_conditions": ["known_sysid"], "idoit_sync_match": "broken"})
        await self.assert_selected([])
        update_config(self.db, {"idoit_sync_scope": "typo", "idoit_sync_match": "all"})
        await self.assert_selected([])

"""Per-application evidence, catalog-only refresh and inventory filtering."""
import asyncio
import json
import os
import unittest
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "application-evidence-tests-123456789012345")

import httpx
from fastapi import FastAPI
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import (DeepScanFinding, DeepScanRun, Device, IdoitApplicationAssignment,
                            IdoitApplicationCatalog, IdoitDeviceSync, Setting, User)
from backend.routers import inventory
from backend.services.idoit import IdoitClient, get_config, sync_device_to_idoit, update_config
from backend.services import idoit_application_status
from backend.services.idoit_application_status import (
    refresh_application_catalog, source_fingerprint,
)
from backend.services.software_inventory import application_catalog_rows, list_software_inventory
from backend.tests.test_idoit_reconciliation_regressions import SnapshotClient


class CatalogClient:
    def __init__(self, fail=False, incomplete=False):
        self.fail = fail
        self.incomplete = incomplete
        self.names = []

    async def login(self):
        if self.fail:
            raise RuntimeError("synthetic unavailable server")

    async def _load_application_catalog(self):
        pass

    async def resolve_application(self, title, create_missing=False):
        if create_missing:
            raise AssertionError("Catalog refresh must never create anything")
        self.names.append(title)
        if self.incomplete:
            return {"action": "lookup_incomplete"}
        if title == "Example Runtime":
            return {"action": "matched", "object_id": "101"}
        if title == "Ambiguous":
            return {"action": "ambiguous_match"}
        return {"action": "match_required"}

    async def logout_best_effort(self):
        pass


class UppercaseSevenZipCatalogClient(IdoitClient):
    """Real resolver against a typed catalog that spells the product ``7-ZIP``."""

    def __init__(self, config):
        super().__init__(config)
        self.created = []

    async def login(self):
        pass

    async def logout_best_effort(self):
        pass

    async def read_objects(self, params):
        if params["filter"].get("title") is not None:
            return []
        return [{"id": "702", "title": "7-ZIP", "type_const": "C__OBJTYPE__APPLICATION"}]

    async def create_object(self, title, object_type):
        self.created.append(title)
        raise AssertionError("an existing 7-ZIP object must never be duplicated")


class ApplicationIdoitStatusTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        self.db.add_all([Setting(key=key, value="true") for key in
                         ("advanced_view_enabled", "show_applications_nav", "show_cmdb_integrations")])
        self.device = Device(mac_address="02:00:00:00:00:01", hostname="application-host", is_registered=True)
        self.db.add(self.device)
        self.db.flush()
        self.db.add(IdoitDeviceSync(device_id=self.device.id, idoit_object_id="42", status="synced"))
        self.db.commit()
        self.config = update_config(self.db, {"idoit_enabled": True, "idoit_base_url": "https://idoit.example.test",
                                             "idoit_api_key": "synthetic-key", "idoit_create_policy": "create_missing"})
        self.patches = [patch.object(inventory, "SessionLocal", self.Session),
                        patch.object(inventory, "_catalog_refresh_jobs", {}),
                        patch.object(inventory, "_catalog_refresh_tasks", set()),
                        patch("backend.services.idoit.idoit_sync_lock", asyncio.Lock())]
        for item in self.patches:
            item.start()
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
        if inventory._catalog_refresh_tasks:
            await asyncio.gather(*inventory._catalog_refresh_tasks)
        for item in reversed(self.patches):
            item.stop()
        self.db.close()
        self.engine.dispose()

    async def refresh_http(self):
        response = await self.http.post("/api/inventory/applications/refresh-catalog")
        self.assertEqual(response.status_code, 202, response.text)
        for _ in range(50):
            await asyncio.sleep(0)
            response = await self.http.get("/api/inventory/applications/catalog-refresh/" + response.json()["job_id"])
            self.assertEqual(response.status_code, 200, response.text)
            if response.json()["status"] not in {"queued", "running"}:
                return response
        self.fail("Catalog refresh did not finish")

    def observation(self, products, hours=0, status="done", device=None):
        device = device or self.device
        run = DeepScanRun(device_id=device.id, profile="linux_agent", status=status)
        self.db.add(run)
        self.db.flush()
        self.db.add(DeepScanFinding(device_id=device.id, run_id=run.id, finding_type="software",
                                   key="installed_software", value_json=json.dumps(products),
                                   source="lanlens_linux_agent", observed_at=datetime.utcnow()-timedelta(hours=hours)))
        self.db.commit()

    async def test_old_device_green_never_marks_unobserved_applications_as_synced(self):
        self.observation([{"name": "Example Runtime", "version": "1"}])
        product = list_software_inventory(self.db)["products"][0]
        self.assertEqual(product["catalog_status"], "unknown")
        self.assertEqual(product["sync_status"], "unknown")

    async def test_slow_catalog_job_returns_immediately_and_is_not_duplicated(self):
        self.observation([{"name": "Example Runtime"}])
        release = asyncio.Event()
        client = CatalogClient()
        client.login = AsyncMock(side_effect=release.wait)
        with patch("backend.services.idoit.IdoitClient", return_value=client):
            try:
                first = await self.http.post("/api/inventory/applications/refresh-catalog")
                self.assertEqual(first.status_code, 202)
                await asyncio.sleep(0)
                second = await self.http.post("/api/inventory/applications/refresh-catalog")
                self.assertEqual(second.json()["job_id"], first.json()["job_id"])
                self.assertEqual(second.json()["status"], "running")
            finally:
                release.set()
                if inventory._catalog_refresh_tasks:
                    await asyncio.gather(*inventory._catalog_refresh_tasks)
        status = await self.http.get("/api/inventory/applications/catalog-refresh/" + first.json()["job_id"])
        self.assertEqual(status.json()["status"], "completed")
        client.login.assert_awaited_once()
        missing = await self.http.get("/api/inventory/applications/catalog-refresh/not-a-job")
        self.assertEqual(missing.status_code, 404)

    async def test_refresh_is_read_only_and_distinguishes_missing_ambiguous_and_unknown(self):
        self.observation([{"name": name} for name in ("Example Runtime", "Missing", "Ambiguous")])
        client = CatalogClient()
        with patch("backend.services.idoit.IdoitClient", return_value=client):
            response = await self.refresh_http()
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["counts"], {"present": 1, "missing": 1, "ambiguous": 1, "unknown": 0})
        self.assertEqual(set(client.names), {"Example Runtime", "Missing", "Ambiguous"})
        self.assertEqual(self.db.query(IdoitApplicationAssignment).count(), 0)
        self.db.expire_all()
        products = {row["name"]: row for row in list_software_inventory(self.db)["products"]}
        self.assertEqual(products["Example Runtime"]["catalog_object_id"], "101")
        self.assertEqual(products["Example Runtime"]["sync_status"], "unknown")
        self.assertEqual(products["Missing"]["sync_status"], "not_synced")
        self.assertEqual(products["Ambiguous"]["catalog_status"], "ambiguous")
        with patch("backend.services.idoit.IdoitClient", return_value=CatalogClient(fail=True)):
            result = await refresh_application_catalog(self.db)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["counts"]["unknown"], 3)
        self.assertEqual({row["catalog_status"] for row in list_software_inventory(self.db)["products"]}, {"unknown"})

    async def test_matching_revision_invalidates_stale_catalog_evidence(self):
        """An improved resolver must not leave older missing results visible."""
        self.observation([{"name": "7-Zip 21.07 (x64)"}])
        with patch("backend.services.idoit.IdoitClient", return_value=CatalogClient()):
            await refresh_application_catalog(self.db)
        self.assertEqual(list_software_inventory(self.db)["products"][0]["catalog_status"], "missing")
        old_revision = idoit_application_status.APPLICATION_MATCHING_REVISION
        try:
            idoit_application_status.APPLICATION_MATCHING_REVISION = old_revision + 1
            self.assertEqual(list_software_inventory(self.db)["products"][0]["catalog_status"], "unknown")
            # A refresh with the real resolver must now find the existing
            # upper-case catalog object instead of reporting it missing.
            client = UppercaseSevenZipCatalogClient(get_config(self.db))
            with patch("backend.services.idoit.IdoitClient", return_value=client):
                result = await refresh_application_catalog(self.db)
            self.assertEqual(result["counts"]["present"], 1, result)
            product = list_software_inventory(self.db)["products"][0]
            self.assertEqual(product["catalog_status"], "present")
            self.assertEqual(product["catalog_object_id"], "702")
        finally:
            idoit_application_status.APPLICATION_MATCHING_REVISION = old_revision

    async def test_installed_seven_zip_title_resolves_to_existing_uppercase_object(self):
        client = UppercaseSevenZipCatalogClient(get_config(self.db))
        await client._load_application_catalog()
        for title in ("7-Zip 21.07 (x64)", "7-Zip 21.07 x64", "7-Zip 21.07", "7-zip"):
            result = await client.resolve_application(title, create_missing=True)
            self.assertEqual(result["object_id"], "702", (title, result))
            self.assertNotEqual(result["action"], "created", title)
        self.assertEqual(client.created, [])
        diagnosis = await client.diagnose_application("7-Zip 21.07 (x64)")
        self.assertEqual(diagnosis["matching_revision"], idoit_application_status.APPLICATION_MATCHING_REVISION)

    async def test_incomplete_catalog_cannot_claim_missing_and_target_change_invalidates(self):
        self.observation([{"name": "Example Runtime"}])
        with patch("backend.services.idoit.IdoitClient", return_value=CatalogClient(incomplete=True)):
            result = await refresh_application_catalog(self.db)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["counts"]["missing"], 0)
        with patch("backend.services.idoit.IdoitClient", return_value=CatalogClient()):
            await refresh_application_catalog(self.db)
        update_config(self.db, {"idoit_api_key": "different-visibility"})
        self.assertEqual(list_software_inventory(self.db)["products"][0]["catalog_status"], "unknown")
        update_config(self.db, {"idoit_enabled": False})
        result = list_software_inventory(self.db)
        self.assertFalse(result["idoit_configured"])
        self.assertEqual(result["products"][0]["catalog_status"], "unknown")

    async def test_actual_assignment_evidence_is_per_version_and_link(self):
        self.observation([{"name": "Example Runtime", "version": "1", "publisher": "Example"}])
        client = SnapshotClient(self.config)
        with patch("backend.services.idoit.IdoitClient", return_value=client), patch(
            "backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)
        ):
            result = await sync_device_to_idoit(self.db, self.device)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(list_software_inventory(self.db)["products"][0]["sync_status"], "synced")
        self.observation([{"name": "Example Runtime", "version": version, "publisher": "Example"}
                          for version in ("1", "2")])
        product = list_software_inventory(self.db)["products"][0]
        self.assertEqual(product["sync_status"], "partial")
        details = list_software_inventory(self.db, application_id=product["id"])["installations"]
        self.assertEqual({row["version"]: row["sync_status"] for row in details}, {"1": "synced", "2": "unknown"})
        self.assertEqual(list_software_inventory(self.db, sync_status="partial")["installation_count"], 2)
        self.db.get(IdoitDeviceSync, self.device.id).idoit_object_id = "43"
        self.db.commit()
        self.assertEqual(list_software_inventory(self.db)["products"][0]["sync_status"], "unknown")

    async def test_unchanged_sync_backfills_missing_application_evidence(self):
        self.observation([{"name": "Example Runtime", "version": "1", "publisher": "Example"}])
        with patch("backend.services.idoit.IdoitClient", return_value=SnapshotClient(self.config)), patch(
            "backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)
        ):
            first = await sync_device_to_idoit(self.db, self.device)
        self.assertEqual(first["status"], "synced")
        self.db.query(IdoitApplicationAssignment).delete()
        self.db.query(IdoitApplicationCatalog).delete()
        self.db.commit()
        # A legacy, otherwise unchanged device must get one real application
        # reconciliation. Skipping here would preserve only an ambiguous old
        # device-level success badge and leave every product Unknown.
        with patch("backend.services.idoit.IdoitClient", return_value=SnapshotClient(self.config)), patch(
            "backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)
        ):
            result = await sync_device_to_idoit(self.db, self.device, skip_unchanged=True)
        self.assertFalse(result.get("skipped"))
        product = list_software_inventory(self.db)["products"][0]
        self.assertEqual(product["catalog_status"], "present")
        self.assertEqual(product["sync_status"], "synced")

    async def test_filters_share_one_installation_before_counts_and_pagination(self):
        self.observation([{"name": "Example Runtime", "version": "1"}, {"name": "Missing", "version": "2"}])
        with patch("backend.services.idoit.IdoitClient", return_value=CatalogClient()):
            await refresh_application_catalog(self.db)
        response = await self.http.get("/api/inventory/applications", params={"application": "Example", "catalog_status": "missing"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["installation_count"], 0)
        response = await self.http.get("/api/inventory/applications", params={"version": "2", "catalog_status": "missing", "group_by": "device"})
        self.assertEqual(response.json()["devices"][0]["catalog_counts"]["missing"], 1)
        self.assertEqual(response.json()["installation_count"], 1)
        invalid = await self.http.get("/api/inventory/applications", params={"catalog_status": "invented"})
        self.assertEqual(invalid.status_code, 422)
        rows = application_catalog_rows(self.db, [self.device.id])[self.device.id]
        self.assertEqual({row["name"]: row["catalog_status"] for row in rows}, {"Example Runtime": "present", "Missing": "missing"})

    async def test_partial_filter_uses_displayed_group_and_preserves_device_drilldowns(self):
        self.observation([{"name": "Example Runtime", "version": "1"}])
        with patch("backend.services.idoit.IdoitClient", return_value=SnapshotClient(self.config)), patch(
            "backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)
        ):
            await sync_device_to_idoit(self.db, self.device)
        self.observation([{"name": "Example Runtime", "version": "1"}, {"name": "Missing", "version": "2"}])
        other = Device(mac_address="02:00:00:00:00:02", hostname="unknown-host", is_registered=True)
        self.db.add(other)
        self.db.commit()
        self.observation([{"name": "Example Runtime", "version": "1"}], device=other)
        with patch("backend.services.idoit.IdoitClient", return_value=CatalogClient()):
            await refresh_application_catalog(self.db)

        response = await self.http.get("/api/inventory/applications", params={"group_by": "device", "sync_status": "partial"})
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual([row["id"] for row in result["devices"]], [self.device.id])
        self.assertEqual(result["devices"][0]["sync_status"], "partial")
        self.assertEqual((result["product_count"], result["installation_count"]), (2, 2))
        # The same product is partial across devices, but each device's single
        # matching installation is wholly synced or unknown, never partial.
        self.assertEqual(list_software_inventory(self.db, application="Example", group_by="device", sync_status="partial")["total"], 0)
        product_view = list_software_inventory(self.db, sync_status="partial")
        self.assertEqual(product_view["total"], 1)
        self.assertEqual(product_view["installation_count"], 2)

        details = list_software_inventory(self.db, selected_device_id=self.device.id, sync_status="partial")
        self.assertEqual({row["name"] for row in details["products"]}, {"Example Runtime", "Missing"})
        application_id = next(row["id"] for row in details["products"] if row["name"] == "Example Runtime")
        installs = list_software_inventory(self.db, group_by="device", selected_device_id=self.device.id,
                                          application_id=application_id, sync_status="partial")
        self.assertEqual(installs["total"], 1)
        self.assertEqual(installs["installations"][0]["sync_status"], "synced")
        self.assertEqual(list_software_inventory(self.db, group_by="device", sync_status="partial", catalog_status="present")["total"], 0)

    async def test_failed_assignment_stays_error_even_when_device_sync_completes(self):
        self.observation([{"name": "Example Runtime", "version": "1"}])
        client = SnapshotClient(self.config)
        reconcile = client.reconcile_category

        async def reject_application(object_id, category, desired, **kwargs):
            if category == "C__CATG__APPLICATION":
                return [{"status": "failed", "reason": "save_rejected"} for _ in desired]
            return await reconcile(object_id, category, desired, **kwargs)

        client.reconcile_category = reject_application
        with patch("backend.services.idoit.IdoitClient", return_value=client), patch(
            "backend.services.idoit.writeback_idoit_sysid", new=AsyncMock(return_value=None)
        ):
            result = await sync_device_to_idoit(self.db, self.device)
        self.assertEqual(result["status"], "synced_with_warnings")
        product = list_software_inventory(self.db)["products"][0]
        self.assertEqual(product["catalog_status"], "present")
        self.assertEqual(product["sync_status"], "error")

    async def test_latest_successful_observation_and_empty_selection(self):
        self.observation([{"name": "Old"}], hours=2)
        self.observation([{"name": "Example Runtime"}], hours=1)
        self.observation([{"name": "Failed"}], status="error")
        client = CatalogClient()
        with patch("backend.services.idoit.IdoitClient", return_value=client):
            await refresh_application_catalog(self.db)
        self.assertEqual(client.names, ["Example Runtime"])
        self.assertEqual(application_catalog_rows(self.db, []), {})

    async def test_new_evidence_tables_upgrade_idempotently_without_backfill(self):
        from backend.cli import migrate_db
        IdoitApplicationAssignment.__table__.drop(self.engine)
        IdoitApplicationCatalog.__table__.drop(self.engine)
        with patch.object(migrate_db, "engine", self.engine), patch.object(migrate_db, "IS_SQLITE", True):
            migrate_db.migrate()
            migrate_db.migrate()
        self.assertTrue(inspect(self.engine).has_table("idoit_application_catalog"))
        self.assertEqual(self.db.query(IdoitApplicationAssignment).count(), 0)
        self.assertEqual(self.db.query(IdoitApplicationCatalog).count(), 0)

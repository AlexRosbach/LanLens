"""HTTP-level regression coverage for asynchronous i-doit job outcomes."""
import asyncio
import os
import unittest
from unittest.mock import AsyncMock, patch

os.environ.setdefault("SECRET_KEY", "idoit-job-tests-secret-key-123456789012345")

import httpx
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import Device, Setting, User
from backend.routers import idoit


class IdoitSyncJobHttpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        with self.Session() as db:
            db.add_all([
                Setting(key="advanced_view_enabled", value="true"),
                Setting(key="show_cmdb_integrations", value="true"),
                Device(id=1, mac_address="00:11:22:33:44:55", hostname="job-test", is_registered=True),
            ])
            db.commit()
        app = FastAPI()
        app.include_router(idoit.router)

        def db_dependency():
            with self.Session() as db:
                yield db

        app.dependency_overrides[get_db] = db_dependency
        app.dependency_overrides[get_current_user] = lambda: User(username="tester", password_hash="unused")
        self.patches = [
            patch.object(idoit, "SessionLocal", self.Session),
            patch.object(idoit, "idoit_sync_lock", asyncio.Lock()),
            patch.object(idoit, "_sync_jobs", {}),
            patch.object(idoit, "_sync_tasks", set()),
        ]
        for item in self.patches:
            item.start()
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")

    async def asyncTearDown(self):
        await self.http.aclose()
        if idoit._sync_tasks:
            await asyncio.gather(*idoit._sync_tasks)
        for item in reversed(self.patches):
            item.stop()
        self.engine.dispose()

    async def run_job(self, result, bulk=False):
        function = "sync_all_registered_devices_to_idoit" if bulk else "sync_device_to_idoit"
        with patch.object(idoit, function, new=AsyncMock(return_value=result)):
            response = await self.http.post("/api/idoit/sync-all" if bulk else "/api/idoit/devices/1/sync")
            self.assertEqual(response.status_code, 202, response.text)
            job_id = response.json()["job_id"]
            for _ in range(20):
                await asyncio.sleep(0)
                response = await self.http.get("/api/idoit/sync-jobs/" + job_id)
                self.assertEqual(response.status_code, 200, response.text)
                job = response.json()
                if job["status"] not in {"queued", "running"}:
                    return job
            self.fail("Background job did not finish")

    async def test_config_and_connection_api_reject_retired_transport_bypasses(self):
        for path, method in (("/api/idoit/config", self.http.put),
                             ("/api/idoit/test-connection", self.http.post)):
            for flag in ("idoit_allow_insecure_http", "idoit_skip_tls_verification"):
                with self.subTest(path=path, flag=flag):
                    response = await method(path, json={flag: True, "idoit_base_url": "https://example.test"})
                    self.assertEqual(response.status_code, 422, response.text)
                    self.assertIn(flag, response.text)

    async def test_http_config_and_connection_test_never_reach_the_transport(self):
        from backend.services.idoit import update_config
        with self.Session() as db:
            db.add_all([
                Setting(key="idoit_allow_insecure_http", value="true"),
                Setting(key="idoit_skip_tls_verification", value="true"),
            ])
            update_config(db, {"idoit_base_url": "http://example.test", "idoit_api_key": "synthetic-key"})
        with patch("backend.services.idoit.request_json_via_validated_url", new_callable=AsyncMock) as transport:
            save = await self.http.put("/api/idoit/config", json={"idoit_base_url": "http://example.test"})
            self.assertEqual(save.status_code, 400, save.text)
            self.assertIn("HTTPS", save.json()["detail"])
            test = await self.http.post("/api/idoit/test-connection")
            self.assertEqual(test.status_code, 400, test.text)
            self.assertIn("HTTPS", test.json()["detail"])
            transport.assert_not_awaited()
        config = await self.http.get("/api/idoit/config")
        self.assertEqual(config.status_code, 200, config.text)
        self.assertNotIn("idoit_allow_insecure_http", config.json())
        self.assertNotIn("idoit_skip_tls_verification", config.json())

    async def test_https_config_accepts_connection_without_exposing_credentials(self):
        from backend.services.notification import PinnedHttpResponse
        with patch.object(idoit, "validate_webhook_url", new=AsyncMock(return_value=(True, ""))):
            saved = await self.http.put("/api/idoit/config", json={
                "idoit_base_url": "https://example.test", "idoit_api_key": "synthetic-key",
                "idoit_basic_username": "example-user", "idoit_basic_password": "synthetic-password",
            })
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertNotIn("synthetic-key", saved.text)
            self.assertNotIn("synthetic-password", saved.text)
            with patch("backend.services.idoit.request_json_via_validated_url", new_callable=AsyncMock) as transport:
                transport.return_value = PinnedHttpResponse(200, '{"result": {"version": "test"}}')
                response = await self.http.post("/api/idoit/test-connection")
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue(transport.await_count)
                self.assertTrue(all(call.kwargs["verify_tls"] for call in transport.await_args_list))

    async def test_complete_bulk_failure_is_failed_with_counts_and_error(self):
        result = {"total": 2, "success": 0, "failure": 2, "skipped": 0,
                  "results": [{"status": "error", "error": {"message": "Synthetic connection failure", "stage": "network"}}] * 2}
        job = await self.run_job(result, bulk=True)
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["result"], result)
        self.assertEqual(job["error"]["stage"], "network")
        self.assertIn("2 failed", job["error"]["message"])
        self.assertIn("Synthetic connection failure", job["error"]["message"])

    async def test_bulk_partial_and_category_warnings_are_not_success(self):
        for counts, results in (
            ({"success": 1, "failure": 1, "skipped": 0}, [{"status": "synced"}, {"status": "error"}]),
            ({"success": 2, "failure": 0, "skipped": 0}, [{"status": "synced"}, {"status": "synced_with_warnings"}]),
            ({"success": 0, "failure": 0, "skipped": 2}, [{"status": "match_required"}] * 2),
        ):
            with self.subTest(counts=counts):
                job = await self.run_job({"total": 2, **counts, "results": results}, bulk=True)
                self.assertEqual(job["status"], "partial")
                self.assertIsNone(job["error"])

    async def test_single_mapping_error_and_missing_match_have_distinct_outcomes(self):
        mapping = await self.run_job({"status": "mapping_error", "errors": ["Invalid target field"], "upstream_write_performed": False})
        self.assertEqual(mapping["status"], "failed")
        self.assertEqual(mapping["error"]["message"], "Invalid target field")
        missing = await self.run_job({"status": "match_required", "skipped": True, "skip_reason": "match_required", "upstream_write_performed": False})
        self.assertEqual(missing["status"], "partial")
        self.assertEqual(missing["result"]["skip_reason"], "match_required")
        warning = await self.run_job({"status": "synced_with_warnings", "upstream_write_performed": True, "warnings": []})
        self.assertEqual(warning["status"], "partial")

    async def test_success_and_empty_selection_finish_without_a_false_failure(self):
        single = await self.run_job({"status": "synced", "upstream_write_performed": True})
        self.assertEqual(single["status"], "completed")
        for total in (0, 2):
            job = await self.run_job({"total": total, "success": total, "failure": 0, "skipped": 0,
                                      "results": [{"status": "synced"}] * total}, bulk=True)
            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["result"]["total"], total)

    async def test_unrecognized_single_outcome_cannot_turn_green(self):
        job = await self.run_job({"status": "unexpected", "upstream_write_performed": False})
        self.assertEqual(job["status"], "failed")

    async def test_http_missing_device_does_not_create_job(self):
        response = await self.http.post("/api/idoit/devices/999/sync")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(idoit._sync_jobs, {})

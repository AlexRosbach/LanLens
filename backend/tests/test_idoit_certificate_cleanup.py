"""Search for and archive superfluous certificate copies through the API."""
import asyncio
import copy
import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "idoit-job-tests-secret-key-123456789012345")

import httpx
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth.dependencies import get_current_user
from backend.database import Base, get_db
from backend.models import Device, IdoitDeviceSync, IdoitSyncLog, Setting, User
from backend.routers import idoit
from backend.services import idoit_certificate_cleanup as cleanup
from backend.services.idoit import IdoitConnectionError
from backend.services.idoit_certificate_cleanup import CATEGORY

MARK = "Subject: CN=srv.example.test\nDiscovered by LanLens"


def certificate(entry_id, expire="01.07.2026", description=MARK):
    return {"id": str(entry_id), "status": "2", "common_name": "srv.example.test", "expire_date": expire, "description": description}


class FakeIdoit:
    """Archives as i-doit does: a second delete of the same entry would mark it as deleted."""
    objects: dict = {}
    calls: list = []
    unreachable = False

    def __init__(self, config):
        self.config = config

    async def login(self):
        return {}

    async def logout_best_effort(self):
        return None

    async def read_category(self, object_id, category):
        assert category == CATEGORY
        FakeIdoit.calls.append(("read", int(object_id)))
        if FakeIdoit.unreachable:
            raise IdoitConnectionError("timed out", stage="network")
        rows = FakeIdoit.objects[int(object_id)]
        if isinstance(rows, Exception):
            raise rows
        return copy.deepcopy([row for row in rows if row["status"] == "2"])

    async def archive_category_entry(self, object_id, category, entry_id):
        FakeIdoit.calls.append(("archive", int(object_id), int(entry_id)))
        row = next(row for row in FakeIdoit.objects[int(object_id)] if row["id"] == entry_id)
        assert row["status"] == "2"
        row["status"] = "3"


class CertificateCleanupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        with self.Session() as db:
            for key in ("advanced_view_enabled", "show_cmdb_integrations", "idoit_enabled"):
                db.add(Setting(key=key, value="true"))
            for number in range(1, 7):
                db.add(Device(id=number, mac_address=f"00:11:22:33:44:6{number}", hostname=f"srv-{number}", is_registered=True))
            # Devices 1 and 2 share one object; device 6 is not linked.
            for device_id, object_id in ((1, "41"), (2, "41"), (3, "43"), (4, "44"), (5, "45")):
                db.add(IdoitDeviceSync(device_id=device_id, status="synced", idoit_object_id=object_id))
            db.commit()
        FakeIdoit.calls = []
        FakeIdoit.unreachable = False
        FakeIdoit.objects = {
            41: [certificate(1), certificate(2), certificate(3), certificate(4, "01.10.2026")],
            43: [certificate(5), certificate(6, description="Kept by hand")],
            44: [certificate(7, ""), certificate(8, "")],
            45: IdoitConnectionError("no access", stage="jsonrpc_error"),
        }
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
            patch.object(cleanup, "IdoitClient", FakeIdoit),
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

    async def job(self, path, body=None):
        response = await self.http.post("/api/idoit/certificate-copies/" + path, json=body)
        self.assertEqual(response.status_code, 202, response.text)
        for _ in range(200):
            await asyncio.sleep(0)
            job = (await self.http.get("/api/idoit/sync-jobs/" + response.json()["job_id"])).json()
            if job["status"] not in {"queued", "running"}:
                return job
        self.fail("Job did not finish")

    async def test_search_only_reads(self):
        job = await self.job("search")
        result = job["result"]
        self.assertEqual(job["status"], "partial")
        self.assertEqual([(item["object_id"], item["device_id"], item["keep_entry_id"], item["copy_entry_ids"])
                          for item in result["results"]], [(41, 1, 1, [2, 3])])
        self.assertEqual((result["total"], result["copies"], result["unclear"], result["failure"]), (4, 2, 2, 1))
        self.assertEqual(result["errors"][0]["object_id"], 45)
        self.assertEqual({call[0] for call in FakeIdoit.calls}, {"read"})
        self.assertEqual(sum(call == ("read", 41) for call in FakeIdoit.calls), 1)

    async def test_archives_only_selected_entries_that_are_still_copies(self):
        body = {"objects": [{"object_id": 41, "entry_ids": [1, 2, 4]}, {"object_id": 43, "entry_ids": [6]},
                            {"object_id": 999, "entry_ids": [1]}]}
        job = await self.job("archive", body)
        self.assertEqual([call for call in FakeIdoit.calls if call[0] == "archive"], [("archive", 41, 2)])
        self.assertEqual((job["status"], job["result"]["archived"], job["result"]["changed"]), ("completed", 1, 4))
        # Running it again never touches an archived entry a second time.
        again = await self.job("archive", {"objects": [{"object_id": 41, "entry_ids": [2]}]})
        self.assertEqual((again["result"]["archived"], again["result"]["changed"]), (0, 1))
        with self.Session() as db:
            entry = db.query(IdoitSyncLog).one()
            self.assertEqual((entry.device_id, entry.idoit_object_id, entry.result), (1, "41", "success"))
            self.assertEqual(json.loads(entry.details_json)["archived_entry_ids"], [2])

    async def test_stops_when_idoit_is_unreachable(self):
        FakeIdoit.unreachable = True
        with patch.object(cleanup, "MAX_CONNECTION_FAILURES", 2):
            job = await self.job("search")
        self.assertEqual((job["status"], job["result"]["failure"], job["result"]["skipped"]), ("partial", 2, 2))

    async def test_rejects_empty_or_invalid_selection(self):
        for body in ({}, {"objects": []}, {"objects": [{"object_id": 41, "entry_ids": []}]},
                     {"objects": [{"object_id": 41, "entry_ids": [0]}]}):
            with self.subTest(body=body):
                response = await self.http.post("/api/idoit/certificate-copies/archive", json=body)
                self.assertEqual(response.status_code, 422)
        self.assertEqual(idoit._sync_jobs, {})


if __name__ == "__main__":
    unittest.main()

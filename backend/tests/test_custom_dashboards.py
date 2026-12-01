import os
import json
import unittest
from datetime import datetime
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-custom-dashboards-123456")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.database import Base, get_db
from backend.auth.dependencies import get_current_user
from backend.models import CustomDashboard, DeepScanFinding, DeepScanRun, Device, IdoitDeviceSync, SavedDeviceQuery, Setting, User
from backend.routers.dashboards import _preview, router
from backend.schemas import DeviceFilterRule


class CustomDashboardTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()
        self.db.add_all([
            Device(mac_address="00:00:00:00:00:01", label="Production API", device_class="Server", is_online=True, is_registered=True, location="Berlin"),
            Device(mac_address="00:00:00:00:00:02", label="Lab camera", device_class="IoT", is_online=False, is_registered=False, location="Lab"),
        ])
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_preview_combines_safe_dashboard_filters(self):
        result = _preview(self.db, [
            DeviceFilterRule(field="device_class", operator="is", value="Server"),
            DeviceFilterRule(field="is_online", operator="is", value=True),
        ])
        self.assertEqual(result.total, 1)
        self.assertEqual(result.online, 1)
        self.assertEqual(result.devices[0].name, "Production API")

    def test_preview_rejects_unknown_persisted_field(self):
        with self.assertRaises(Exception):
            _preview(self.db, [DeviceFilterRule(field="arbitrary_sql", operator="is", value="1")])


class CustomDashboardHttpTests(unittest.TestCase):
    """Exercise persisted filters through FastAPI, including response validation."""

    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine)()
        self.db.add_all([Setting(key="advanced_view_enabled", value="true"), Setting(key="show_custom_dashboards", value="true")])
        for index, (label, software) in enumerate([
            ("Production_API", ["Example Runtime"]),
            ("Production API", ["Example Runtime Agent"]),
            ("Lab", []),
        ], 1):
            device = Device(mac_address=f"02:00:00:00:01:{index:02x}", label=label,
                            first_seen=datetime(2026, 11, 30, 8, 30),
                            vendor="Detected vendor", vendor_override="Documented vendor" if index == 1 else None)
            self.db.add(device)
            self.db.flush()
            run = DeepScanRun(device_id=device.id, profile="full", status="done")
            self.db.add(run)
            self.db.flush()
            self.db.add(DeepScanFinding(device_id=device.id, run_id=run.id, key="installed_software", finding_type="software",
                                        value_json=json.dumps([{"Name": name} for name in software])))
        self.db.add(IdoitDeviceSync(device_id=1, idoit_sysid="SYS-1"))
        self.db.commit()
        app = FastAPI()
        app.include_router(router)
        app.dependency_overrides[get_db] = lambda: self.db
        app.dependency_overrides[get_current_user] = lambda: User(username="review-test")
        self.client = TestClient(app, raise_server_exceptions=False)

    def tearDown(self):
        self.client.close()
        self.db.close()
        self.engine.dispose()

    def preview(self, field, operator, value=None):
        return self.client.post("/api/dashboards/preview", json=[{"field": field, "operator": operator, "value": value}])

    def ids(self, response):
        self.assertEqual(response.status_code, 200, response.text)
        return {device["id"] for device in response.json()["devices"]}

    def test_numeric_lists_are_parsed_element_by_element(self):
        for value in ("1, 2", [1, 2], ["1", "2"]):
            with self.subTest(value=value):
                self.assertEqual(self.ids(self.preview("id", "in", value)), {1, 2})

    def test_application_name_and_catalog_status_match_the_same_installation(self):
        observations = {
            1: [{"name": "Example Runtime", "catalog_status": "present"},
                {"name": "Other Application", "catalog_status": "missing"}],
            2: [{"name": "Example Runtime Agent", "catalog_status": "missing"}],
        }
        with patch("backend.routers.dashboards.application_catalog_rows", return_value=observations):
            rules = [
                {"field": "application", "operator": "is", "value": "Example Runtime"},
                {"field": "application_idoit_catalog", "operator": "is", "value": "missing"},
            ]
            self.assertEqual(self.ids(self.client.post("/api/dashboards/preview", json=rules)), set())
            rules[0]["operator"] = "contains"
            self.assertEqual(self.ids(self.client.post("/api/dashboards/preview", json=rules)), {2})

    def test_catalog_negative_filter_excludes_mixed_devices_and_empty_inventory(self):
        observations = {
            1: [{"name": "Example Runtime", "catalog_status": "present"},
                {"name": "Other Application", "catalog_status": "missing"}],
            2: [{"name": "Example Runtime Agent", "catalog_status": "present"}],
        }
        with patch("backend.routers.dashboards.application_catalog_rows", return_value=observations):
            self.assertEqual(self.ids(self.preview("application_idoit_catalog", "is_not", "missing")), {2})
            self.assertEqual(self.ids(self.preview("application_idoit_catalog", "is", "unknown")), set())

    def test_catalog_column_preserves_unknown_and_counts_unique_installations(self):
        observation = {"name": "Example Runtime", "publisher": "Example", "version": "1.0",
                       "architecture": "amd64", "catalog_status": "present"}
        observations = {1: [observation, dict(observation),
                            {**observation, "version": "2.0", "catalog_status": "unknown"}]}
        with patch("backend.routers.dashboards.application_catalog_rows", return_value=observations):
            response = self.client.post("/api/dashboards/preview?columns=application_idoit_catalog", json=[])
            self.assertEqual(response.status_code, 200, response.text)
            devices = {row["id"]: row for row in response.json()["devices"]}
            self.assertEqual(devices[1]["values"]["application_idoit_catalog"],
                             {"present": 1, "missing": 0, "ambiguous": 0, "unknown": 1})
            self.assertEqual(devices[3]["values"]["application_idoit_catalog"],
                             {"present": 0, "missing": 0, "ambiguous": 0, "unknown": 0})

    def test_catalog_filter_validates_enums_and_is_available_to_saved_dashboards(self):
        self.assertEqual(self.preview("application_idoit_catalog", "contains", "present").status_code, 422)
        self.assertEqual(self.preview("application_idoit_catalog", "is", "synced").status_code, 422)
        self.assertEqual(self.preview("application_idoit_catalog", "in", ["missing", "invalid"]).status_code, 422)
        response = self.client.post("/api/dashboards", json={
            "name": "Applications missing from i-doit",
            "filters": [{"field": "application_idoit_catalog", "operator": "in", "value": ["missing", "ambiguous"]}],
            "columns": ["application_idoit_catalog"],
        })
        self.assertEqual(response.status_code, 201, response.text)
        saved = self.client.get(f"/api/dashboards/{response.json()['id']}")
        self.assertEqual(saved.json()["filters"], response.json()["filters"])
        fields = self.client.get("/api/dashboards/fields").json()["fields"]
        catalog = next(row for row in fields if row["key"] == "application_idoit_catalog")
        self.assertEqual(catalog["type"], "enum")
        self.assertEqual(catalog["values"], ["present", "missing", "ambiguous", "unknown"])

    def test_invalid_operators_and_values_are_rejected_before_save(self):
        rules = [
            {"field": "id", "operator": "contains", "value": "1"},
            {"field": "first_seen", "operator": "contains", "value": "2026-11-30T08:30"},
            {"field": "application", "operator": "unknown", "value": "Example"},
            {"field": "is_online", "operator": "is", "value": "not-a-boolean"},
            {"field": "id", "operator": "is", "value": 1.5},
            {"field": "id", "operator": "is", "value": 2 ** 80},
            {"field": "label", "operator": "contains", "value": {"unexpected": "object"}},
        ]
        for rule in rules:
            with self.subTest(rule=rule):
                response = self.client.post("/api/dashboards/preview", json=[rule])
                self.assertEqual(response.status_code, 422, response.text)
                for path in ("/api/dashboards", "/api/dashboards/queries"):
                    response = self.client.post(path, json={"name": "Invalid", "filters": [rule]})
                    self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(self.db.query(CustomDashboard).count(), 0)
        self.assertEqual(self.db.query(SavedDeviceQuery).count(), 0)

    def test_application_exact_list_and_negation_have_distinct_semantics(self):
        self.assertEqual(self.ids(self.preview("application", "is", "Example Runtime")), {1})
        self.assertEqual(self.ids(self.preview("application", "in", ["Example Runtime"])), {1})
        self.assertEqual(self.ids(self.preview("application", "is_not", "Example Runtime")), {2, 3})
        self.assertEqual(self.ids(self.preview("application", "contains", "Example Runtime")), {1, 2})
        self.assertEqual(self.ids(self.preview("application", "not_contains", "Example Runtime")), {3})
        self.assertEqual(self.ids(self.preview("application", "is_empty")), {3})
        self.assertEqual(self.ids(self.preview("application", "is_not_empty")), {1, 2})

    def test_like_metacharacters_are_literal_and_negation_includes_missing(self):
        self.assertEqual(self.ids(self.preview("label", "contains", "_")), {1})
        self.assertEqual(self.ids(self.preview("label", "contains", "%")), set())
        self.assertEqual(self.ids(self.preview("location", "not_contains", "Lab")), {1, 2, 3})
        self.assertEqual(self.ids(self.preview("idoit_sysid", "is_not", "SYS-1")), {2, 3})
        self.assertEqual(self.ids(self.preview("idoit_sysid", "not_contains", "SYS")), {2, 3})

    def test_dates_are_compared_in_utc_and_empty_numbers_use_null(self):
        self.assertEqual(self.ids(self.preview("first_seen", "is", "2026-11-30T09:30:00+01:00")), {1, 2, 3})
        self.assertEqual(self.ids(self.preview("first_seen", "gt", "2026-11-30T08:30:00Z")), set())
        self.assertEqual(self.ids(self.preview("segment_id", "is_empty")), {1, 2, 3})

    def test_validated_dashboard_survives_reload_and_updates(self):
        response = self.client.post("/api/dashboards", json={"name": " Production ", "filters": [{"field": "id", "operator": "in", "value": [1, 2]}], "columns": ["vendor"]})
        self.assertEqual(response.status_code, 201, response.text)
        saved = response.json()
        self.assertEqual(saved["name"], "Production")
        result = self.client.get(f"/api/dashboards/{saved['id']}/preview")
        self.assertEqual(self.ids(result), {1, 2})
        self.assertEqual(self.ids(self.preview("vendor", "is", "Documented vendor")), {1})
        response = self.client.put(f"/api/dashboards/{saved['id']}", json={"filters": [{"field": "id", "operator": "is", "value": 3}], "description": None})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.ids(self.client.get(f"/api/dashboards/{saved['id']}/preview")), {3})

    def test_request_limits_and_blank_names_fail_with_validation_error(self):
        rule = {"field": "id", "operator": "is", "value": 1}
        self.assertEqual(self.client.post("/api/dashboards/preview", json=[rule] * 31).status_code, 422)
        self.assertEqual(self.preview("id", "in", list(range(101))).status_code, 422)
        self.assertEqual(self.client.post("/api/dashboards", json={"name": "   ", "filters": []}).status_code, 422)
        self.assertEqual(self.client.post("/api/dashboards", json={"name": "Bad column", "columns": ["unknown_column"]}).status_code, 422)

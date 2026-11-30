import os
import unittest

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-custom-dashboards-123456")

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.database import Base
from backend.models import Device
from backend.routers.dashboards import _preview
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

"""The i-doit certificate category must include the complete device inventory."""
from datetime import datetime, timedelta

from backend.models import Service
from backend.services import certificate_inventory, idoit
from backend.tests.insight_api import add_device, add_finding, insights  # noqa: F401


def test_certificate_export_keeps_earliest_expiry_and_legacy_services(insights):
    _, sessions = insights
    with sessions() as db:
        device = add_device(db, 1, "srv")
        certificate_inventory.set_value(db, "certificate_idoit_sync_enabled", "true")
        # Older service checks have no parsed certificate in tls_details_json.
        services = [f"web-{i}.example.test" for i in range(81)]
        db.add_all(Service(device_id=device.id, name=name, tls_subject=f"CN={name}",
                           tls_expires_at=datetime(2030, 1, 1)) for name in services)
        local = [
            {"common_name": f"local-{i}.example.test", "thumbprint": f"{i:040X}", "sha256": f"{i:064x}",
             "not_after": (datetime(2030, 1, 1) + timedelta(days=i)).isoformat() + "Z"}
            for i in range(201)
        ]
        add_finding(db, device, "certificate", "local_certificates", {"certificates": local})
        db.refresh(device)
        payload = idoit.device_payload(device, idoit.get_config(db), db)
        categories, _ = idoit._category_payloads(payload["fields"])
        names = [entry["common_name"] for entry in categories["C__CATG__CERTIFICATE"]]
        assert sorted(names) == sorted(services + [row["common_name"] for row in local])

"""Large inventories must not lose TLS targets after the first page."""
from datetime import datetime

from sqlalchemy import event

from backend.models import Device, PortScan, TlsEndpoint
from backend.services import certificate_inventory, tls_probe
from backend.tests.insight_api import insights  # noqa: F401


def test_all_tls_targets_are_checked_in_bounded_batches(insights, monkeypatch):
    _, sessions = insights

    def fake_probe(address, port, server_hostname=None):
        if address == "10.0.3.233" and port == 8443:
            raise OSError("offline")
        return {"certificate": {"common_name": address}, "protocol": "TLSv1.3", "cipher": "test"}

    monkeypatch.setattr(tls_probe, "probe", fake_probe)
    with sessions() as db:
        # 1,001 devices exceed the classic SQLite bind limit and yield 2,002 targets.
        ids = range(1, 1002)
        db.execute(Device.__table__.insert(), [
            {"id": i, "mac_address": f"02:00:00:00:{i // 256:02x}:{i % 256:02x}", "ip_address": f"10.0.{i // 256}.{i % 256}"}
            for i in ids
        ])
        now = datetime.utcnow()
        db.add(PortScan(device_id=1001, scanned_at=now, open_ports='[{"port": 993}]'))
        db.flush()
        db.execute(PortScan.__table__.insert(), [
            {"device_id": i, "scanned_at": now, "open_ports": '[{"port": 443}, {"port": 8443}]'} for i in ids
        ])
        db.commit()

        @event.listens_for(db.get_bind(), "before_cursor_execute")
        def check_query_size(conn, cursor, statement, parameters, context, executemany):
            if statement.startswith("SELECT"):
                assert len(parameters) <= 999

        assert certificate_inventory.run_endpoint_scan(db) == {"checked": 2002, "found": 2001, "unavailable": 1}
        assert db.query(TlsEndpoint).count() == 2002
        last = db.query(TlsEndpoint).filter_by(device_id=1001).all()
        assert {row.port: row.status for row in last} == {443: "ok", 8443: "unavailable"}
        assert certificate_inventory.run_endpoint_scan(db, 1001) == {"checked": 2, "found": 1, "unavailable": 1}
        assert db.query(TlsEndpoint).count() == 2002

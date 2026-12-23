"""Collected flows: storage, several exporters, map, cleanup and the UDP socket (#85)."""
import socket
import time
from datetime import datetime, timedelta

from backend.models import FlowBucket, FlowExporter, FlowRelation, Notification
from backend.services import traffic
from backend.services.certificate_inventory import set_value
from backend.services.flow_collector import Collector, cleanup, service, store
from backend.tests.insight_api import add_device, insights  # noqa: F401
from backend.tests.test_flow_decoder import netflow5

APP, DB, PC, OUTSIDE = "192.168.10.11", "192.168.10.12", "192.168.10.50", "9.9.9.9"


def setup_network(sessions):
    with sessions() as db:
        for number, name in ((11, "srv-app01"), (12, "srv-db01"), (50, "pc-anna")):
            add_device(db, number, name)
        rows = [FlowExporter(address="192.168.10.1", name="fw"), FlowExporter(address="192.168.10.2", name="sw")]
        db.add_all(rows)
        db.commit()
        return [row.id for row in rows]


def collect(sessions, ids, sends, now):
    collector = Collector({"192.168.10.1": (ids[0], None), "192.168.10.2": (ids[1], None)})
    for sender, records in sends:
        collector.receive(netflow5(records), sender, now)
    with sessions() as db:
        created = store(db, *collector.take(), now)
    return collector, created


REQUEST = [(APP, DB, 6, 50000, 5432, 1000, 10), (DB, APP, 6, 5432, 50000, 9000, 20), (PC, OUTSIDE, 6, 51000, 443, 500, 5)]


def test_both_directions_become_one_relation_and_exporters_are_not_added_up(insights):
    client, sessions = insights
    ids, now = setup_network(sessions), datetime.utcnow()
    collector, created = collect(sessions, ids, [("192.168.10.1", REQUEST), ("::ffff:192.168.10.2", REQUEST[:2]), ("192.168.10.99", REQUEST)], now)
    assert created == 2 and collector.rejected == {"192.168.10.99": 1}
    data = client.get("/api/traffic/relations").json()
    top = data["items"][0]
    assert (top["client"]["name"], top["server"]["name"], top["service"], top["port"], top["bytes"]) == ("srv-app01", "srv-db01", "PostgreSQL", 5432, 10000)
    assert data["summary"] == {"relations": 2, "hosts": 4, "bytes": 10500, "new": 2}
    # Outside addresses are not stored unless that is turned on.
    assert data["items"][1]["server"]["internet"] is True and data["items"][1]["server"]["address"] is None
    with sessions() as db:
        assert OUTSIDE not in {row.server_ip for row in db.query(FlowRelation)} | {row.client_ip for row in db.query(FlowRelation)}
        assert {row.name: (row.packets, row.flows, row.protocol) for row in db.query(FlowExporter)} == {"fw": (1, 3, "netflow5"), "sw": (1, 2, "netflow5")}

    def count(**params):
        return client.get("/api/traffic/relations", params=params).json()["total"]
    assert (count(scope="internal"), count(scope="internet"), count(search="postgres"), count(port=443), count(hours=1, only_new=True)) == (1, 1, 1, 1, 2)
    graph = client.get("/api/traffic/map").json()
    assert len(graph["nodes"]) == 4 and graph["edges"][0]["services"] == ["PostgreSQL"]
    points = client.get("/api/traffic/timeline").json()["points"]
    assert len(points) == 24 and points[-1]["bytes"] == 10500
    week = client.get("/api/traffic/timeline", params={"hours": 168, "search": "pc-anna"}).json()["points"]
    assert len(week) in (7, 8) and sum(point["bytes"] for point in week) == 500


def test_repeated_storage_updates_rows_and_old_data_is_removed(insights):
    _, sessions = insights
    ids, now = setup_network(sessions), datetime(2026, 12, 20, 12, 30)
    collect(sessions, ids, [("192.168.10.1", REQUEST)], now - timedelta(days=40))
    assert collect(sessions, ids, [("192.168.10.1", REQUEST[:2])], now)[1] == 0
    collect(sessions, ids, [("192.168.10.1", REQUEST[:2])], now)
    with sessions() as db:
        assert db.query(FlowBucket).filter(FlowBucket.bucket_start == datetime(2026, 12, 20, 12)).one().bytes == 20000
        assert cleanup(db, now) == {"buckets": 2, "relations": 1}
        assert [row["bytes"] for row in traffic.collect(db, 24, now=now)] == [20000]
        assert traffic.collect(db, 24, only_new=True, now=now) == []


def test_new_relations_are_reported_after_the_learning_phase(insights):
    _, sessions = insights
    ids, now = setup_network(sessions), datetime(2026, 12, 20, 12)
    with sessions() as db:
        set_value(db, "traffic_notify_new_relations", "true")
        db.commit()
    collect(sessions, ids, [("192.168.10.1", REQUEST)], now)
    collect(sessions, ids, [("192.168.10.1", [(PC, DB, 6, 50001, 5432, 1, 1)])], now + timedelta(hours=2))
    with sessions() as db:
        assert db.query(Notification).count() == 0
    collect(sessions, ids, [("192.168.10.1", [(PC, APP, 6, 50001, 22, 1, 1), (APP, OUTSIDE, 6, 50001, 80, 1, 1)])], now + timedelta(days=2))
    with sessions() as db:
        assert "192.168.10.50 → 192.168.10.11:22" in db.query(Notification).one().message


def test_collector_listens_only_when_enabled_and_stores_on_stop(insights):
    client, sessions = insights
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    try:
        assert client.post("/api/traffic/exporters", json={"address": "127.0.0.1", "name": "local"}).status_code == 201
        assert client.post("/api/traffic/exporters", json={"address": "127.0.0.1"}).status_code == 409
        assert client.post("/api/traffic/exporters", json={"address": "switch"}).status_code == 422
        assert client.get("/api/traffic/status").json()["running"] is False
        config = {"enabled": True, "netflow_port": port, "sflow_port": port, "retention_days": 30}
        assert client.put("/api/traffic/config", json=config).json()["error"] is None
        status = client.get("/api/traffic/status").json()
        assert status["running"] is True and status["ports"] == [port]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(netflow5(REQUEST), ("127.0.0.1", port))
            sender.sendto(b"\x00\x09broken", ("127.0.0.1", port))
        deadline = time.monotonic() + 10
        while client.get("/api/traffic/status").json()["waiting_relations"] < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert client.put("/api/traffic/config", json={**config, "enabled": False}).status_code == 200
        exporter = client.get("/api/traffic/status").json()["exporters"][0]
        assert (exporter["packets"], exporter["flows"], exporter["errors"]) == (2, 3, 1)
        assert client.get("/api/traffic/relations").json()["total"] == 2
        assert client.delete(f"/api/traffic/exporters/{exporter['id']}").status_code == 200
        assert client.get("/api/traffic/relations").json()["total"] == 0
    finally:
        service.stop()


def test_stored_connections_expire_even_if_the_feature_is_off_and_other_steps_fail(insights, monkeypatch):
    from backend.services import certificate_inventory, scheduler
    _, sessions = insights
    collect(sessions, setup_network(sessions), [("192.168.10.1", REQUEST)], datetime.utcnow() - timedelta(days=40))
    with sessions() as db:
        set_value(db, "show_traffic_nav", "false")
        db.commit()

    def broken(_):
        raise RuntimeError("broken")
    monkeypatch.setattr(certificate_inventory, "maintenance", broken)
    monkeypatch.setattr(scheduler, "SessionLocal", sessions)
    result = scheduler._hourly_maintenance()
    assert result["traffic"] == {"buckets": 2, "relations": 2} and "device_types" in result and "certificates" not in result

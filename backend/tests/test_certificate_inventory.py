"""Stored certificates, TLS ports, reminders, the crypto inventory and the transfer to i-doit (#191, #192, #195)."""
import json
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta

import pytest

from backend.models import DeepScanRun, DeviceChangeEvent, Notification, Service, TlsEndpoint
from backend.services import certificate_inventory, idoit
from backend.services.certificates import normalize_certificates
from backend.services.inventory_timeline import record_inventory_changes
from backend.tests.certificate_fixtures import key_pem, make_certificate, pem, windows_payload
from backend.tests.insight_api import add_device, add_finding, insights  # noqa: F401


def observe(db, device, *items, when=None):
    return add_finding(db, device, "certificate", "local_certificates", normalize_certificates(windows_payload(*items)), when)


def test_only_the_latest_report_counts_and_renewals_are_named(insights):
    client, sessions = insights
    old, _ = make_certificate("intranet.example.test", days=5)
    new, _ = make_certificate("intranet.example.test", days=300)
    with sessions() as db:
        device = add_device(db, 1, "srv-web01")
        now = datetime.utcnow()
        for items, age in (((old,), 3), ((old,), 2), ((new,), 1)):
            run = observe(db, device, *items, when=now - timedelta(hours=age))
            record_inventory_changes(db, run, "windows_agent", "lanlens_windows_agent")
            db.commit()
        events = [row.message for row in db.query(DeviceChangeEvent).filter_by(event_type="inventory_finding_changed").order_by(DeviceChangeEvent.id)]
        # The repeated report is no change.
        assert len(events) == 2 and "renewed" not in events[0] and "renewed" in events[1]
    data = client.get("/api/certificates").json()
    assert (data["total"], data["summary"]["valid"], data["devices"]) == (1, 1, 1)
    assert data["items"][0]["common_name"] == "intranet.example.test" and data["items"][0]["has_private_key"] is True
    assert "PRIVATE KEY" not in json.dumps(data)


def test_partial_ssh_report_keeps_only_unreadable_paths_and_their_original_dates(insights):
    from backend.services.deep_scanner import _save_finding

    _, sessions = insights
    old, _ = make_certificate("retained.example.test", days=5)
    new, _ = make_certificate("new.example.test")
    with sessions() as db:
        device = add_device(db, 1, "srv")
        first = datetime.utcnow() - timedelta(days=1)
        full = normalize_certificates(f"#lanlens-certificates\n#file:/etc/nginx/site.pem\n{pem(old)}")
        add_finding(db, device, "certificate", "local_certificates", full, first, source="ssh")
        for extra in ("", f"\n#file:/etc/other.pem\n{pem(new)}"):
            run = DeepScanRun(device_id=device.id, profile="full", status="done")
            db.add(run)
            db.flush()
            partial = normalize_certificates(f"#lanlens-certificates\n#unreadable:/etc/nginx{extra}")
            _save_finding(db, device.id, run.id, "certificate", "local_certificates", partial, source="ssh")
            db.commit()
            rows = {r["common_name"]: r for r in certificate_inventory.collect_certificates(db)}
            assert rows["retained.example.test"]["observed_at"] == first
            assert ("new.example.test" in rows) == bool(extra)
        assert certificate_inventory.notify_expiring(db) == 1
        assert certificate_inventory.notify_expiring(db) == 0
        # A complete empty scan is authoritative.
        add_finding(db, device, "certificate", "local_certificates", normalize_certificates("#lanlens-certificates"), source="ssh")
        assert certificate_inventory.collect_certificates(db) == []


def test_unreadable_copy_survives_when_another_copy_is_later_removed(insights):
    _, sessions = insights
    cert, _ = make_certificate()
    with sessions() as db:
        device = add_device(db, 1, "srv")
        first = datetime.utcnow() - timedelta(days=2)
        original = normalize_certificates(f"#lanlens-certificates\n#file:/one/cert.pem\n{pem(cert)}\n#file:/two/cert.pem\n{pem(cert)}")
        add_finding(db, device, "certificate", "local_certificates", original, first, source="ssh")
        for day, extra in enumerate((f"\n#file:/two/cert.pem\n{pem(cert)}", ""), 1):
            partial = normalize_certificates("#lanlens-certificates\n#unreadable:/one" + extra)
            certificate_inventory.retain_unreadable(db, device.id, partial)
            when = first + timedelta(days=day)
            add_finding(db, device, "certificate", "local_certificates", partial, when, source="ssh")
            row, = certificate_inventory.collect_certificates(db)
            assert row["stores"] == (["/one/cert.pem", "/two/cert.pem"] if extra else ["/one/cert.pem"])
            assert row["observed_at"] == (when if extra else first)


def serve(certificate, key, tmp_path):
    """A TLS server for a few handshakes on the loopback address."""
    path = tmp_path / "server.pem"
    path.write_text(pem(certificate) + key_pem(key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    listener = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            try:
                connection, _ = listener.accept()
                with context.wrap_socket(connection, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, ConnectionError):
                continue
            except OSError:
                return
    threading.Thread(target=run, daemon=True).start()
    return listener


def test_tls_ports_are_checked_and_merged_with_the_device_report(insights, tmp_path, monkeypatch):
    client, sessions = insights
    certificate, key = make_certificate("mail.example.test", days=6)
    listener = serve(certificate, key, tmp_path)
    port = listener.getsockname()[1]
    monkeypatch.setattr("backend.services.tls_probe.TLS_PORTS", frozenset({port}))
    with sessions() as db:
        device = add_device(db, 1, "srv-mail", ports=(port, 25))
        device.ip_address = "127.0.0.1"
        db.commit()
        observe(db, device, certificate)
    try:
        assert client.post("/api/certificates/scan-endpoints").status_code == 202
        deadline = time.monotonic() + 20
        while (status := client.get("/api/certificates/scan-endpoints/status").json())["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
        assert status["result"] == {"checked": 1, "found": 1, "unavailable": 0}
    finally:
        # close() alone leaves a waiting accept() able to take one more client.
        listener.shutdown(socket.SHUT_RDWR)
        listener.close()
    row = client.get("/api/certificates", params={"status": "attention"}).json()["items"]
    assert len(row) == 1 and row[0]["status"] == "critical"
    assert (sorted(row[0]["sources"]), row[0]["endpoints"], row[0]["stores"]) == (["device", "endpoint"], [f"127.0.0.1:{port}"], ["My"])
    # A port that no longer answers keeps the last certificate.
    with sessions() as db:
        endpoint = db.query(TlsEndpoint).one()
        first_success = endpoint.checked_at
        assert endpoint.last_success_at == first_success
        certificate_inventory.run_endpoint_scan(db)
        db.refresh(endpoint)
        assert endpoint.status == "unavailable" and endpoint.error and json.loads(endpoint.details_json)["common_name"] == "mail.example.test"
        assert endpoint.checked_at > first_success == endpoint.last_success_at
        observation, = certificate_inventory.endpoint_observations(db)
        assert observation["observed_at"] == first_success and observation["unavailable"]
        row, = certificate_inventory.collect_certificates(db)
        assert row["unavailable_endpoints"] == [f"127.0.0.1:{port}"]
        assert row["observed_at"] == first_success
        # A later success refreshes the observation and clears the stale flag.
        restored = {"protocol": endpoint.protocol, "cipher": endpoint.cipher, "certificate": json.loads(endpoint.details_json)}
        monkeypatch.setattr("backend.services.tls_probe.probe", lambda *_: restored)
        certificate_inventory.run_endpoint_scan(db)
        row, = certificate_inventory.collect_certificates(db)
        assert row["observed_at"] > first_success and row["unavailable_endpoints"] == []
    crypto = client.get("/api/certificates/cbom").json()
    assert {"key", "protocol", "cipher"} <= {item["kind"] for item in crypto["items"]}
    exported = client.get("/api/certificates/cbom/export")
    assert exported.headers["content-disposition"].endswith(".cdx.json")
    assert (exported.json()["bomFormat"], exported.json()["specVersion"]) == ("CycloneDX", "1.6")


def test_coverage_names_devices_without_data(insights):
    client, sessions = insights
    certificate, _ = make_certificate()
    with sessions() as db:
        observe(db, add_device(db, 1, "covered"), certificate)
        add_device(db, 2, "silent")
    rows = {row["name"]: row["missing"] for row in client.get("/api/certificates/cbom/coverage").json()["items"]}
    assert "certificates" not in rows["covered"] and set(rows["silent"]) >= {"certificates", "software"}


def test_reminders_are_sent_once_per_stage(insights):
    _, sessions = insights
    soon, _ = make_certificate("soon.example.test", days=20)
    with sessions() as db:
        device = add_device(db, 1, "srv")
        observe(db, device, soon)
        now = datetime.utcnow()
        assert [certificate_inventory.notify_expiring(db, now + timedelta(days=days)) for days in (0, 1, 14, 15, 21, 22)] == [1, 0, 1, 0, 1, 0]
        assert [row.device_id for row in db.query(Notification)] == [device.id] * 3
        # Nothing runs on its own until it is turned on.
        assert certificate_inventory.maintenance(db) == {}


def test_filters_settings_and_the_feature_switch(insights):
    client, sessions = insights
    first, _ = make_certificate("a.example.test", days=-3)
    second, _ = make_certificate("b.example.test", days=100)
    with sessions() as db:
        observe(db, add_device(db, 1, "srv"), first, second)

    def names(**params):
        return [row["common_name"] for row in client.get("/api/certificates", params=params).json()["items"]]
    assert names() == ["a.example.test", "b.example.test"]
    assert names(sort="common_name", direction="desc") == ["b.example.test", "a.example.test"]
    assert names(status="expired") == ["a.example.test"] and names(search="B.EXAMPLE") == ["b.example.test"]
    assert names(source="endpoint") == []
    assert client.get("/api/certificates", params={"sort": "sha256"}).status_code == 422
    assert client.put("/api/certificates/config", json={"endpoint_scan_enabled": True}).json()["endpoint_scan_enabled"] is True
    assert client.get("/api/certificates/config").json()["idoit_sync_enabled"] is False
    with sessions() as db:
        certificate_inventory.set_value(db, "show_certificates_nav", "false")
        db.commit()
    assert {client.get(f"/api/certificates{path}").status_code for path in ("", "/cbom", "/cbom/export", "/config")} == {403}


def test_idoit_receives_every_certificate_once_and_only_when_enabled(insights):
    _, sessions = insights
    shared, _ = make_certificate("web.example.test", days=100)
    local, _ = make_certificate("rdp.example.test", days=200)
    with sessions() as db:
        device = add_device(db, 1, "srv")
        observe(db, device, shared, local)
        facts = normalize_certificates(windows_payload(shared))["certificates"][0]
        db.add(Service(device_id=device.id, name="Web", url="https://srv", tls_subject="CN=web.example.test", tls_status="valid",
                       tls_expires_at=datetime.fromisoformat(facts["not_after"].rstrip("Z")),
                       tls_details_json=json.dumps({"certificate": facts, "protocol": "TLSv1.3"})))
        db.commit()
        db.refresh(device)
        assert [entry["common_name"] for entry in idoit._certificate_entries(device, db)] == ["web.example.test"]
        certificate_inventory.set_value(db, "certificate_idoit_sync_enabled", "true")
        db.commit()
        found = idoit._certificate_entries(device, db)
        assert sorted(entry["common_name"] for entry in found) == ["rdp.example.test", "web.example.test"]
        web = next(entry for entry in found if entry["common_name"].startswith("web"))
        assert web["description"].count("Thumbprint:") == 1 and "Endpoint: https://srv" in web["description"]
        assert idoit._certificate_entries(device, db) == found


@pytest.mark.parametrize("ports,expected", [
    ([{"port": 443}, {"port": 22}, {"port": "8443", "service": "x"}], [443, 8443]),
    ([{"port": 12345, "service": "ssl/http"}, {"port": 443, "protocol": "udp"}, {"port": 443, "state": "closed"}], [12345]),
    ("no json", []), (None, []), ([443], []),
])
def test_ports_worth_a_handshake(ports, expected):
    from backend.services.tls_probe import tls_ports
    assert tls_ports(ports if isinstance(ports, str) else json.dumps(ports)) == expected

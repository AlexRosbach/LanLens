"""Certificate collectors and parsing, without a database (#191, #195)."""
import importlib.util
import json
import os
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from backend.services import certificates as certs
from backend.services.cbom import build_inventory, crypto_library, cyclonedx, key_algorithm
from backend.tests.certificate_fixtures import key_pem, make_certificate, pem, windows_payload

ASSETS = Path(__file__).resolve().parents[1] / "assets"


def test_windows_result_is_parsed_and_private_keys_are_only_a_flag():
    certificate, _ = make_certificate("mail.example.test", rsa_bits=2048)
    for payload in (windows_payload(certificate), json.dumps(windows_payload(certificate))):
        result = certs.normalize_certificates(payload)
        entry = result["certificates"][0]
        assert (entry["common_name"], entry["key_algorithm"], entry["key_size"]) == ("mail.example.test", "RSA", 2048)
        assert entry["stores"] == ["My"] and entry["has_private_key"] is True and entry["friendly_name"] == "Büro"
        assert entry["purposes"] == ["server_auth"] and entry["signature_algorithm"] == "SHA256-RSA"
        assert "Der" not in json.dumps(result)


def test_powershell_5_array_shapes_and_unusable_input():
    certificate, _ = make_certificate()
    payload = windows_payload(certificate)
    single = {**payload, "Certificates": payload["Certificates"][0]}
    wrapped = {**payload, "Certificates": {"value": payload["Certificates"], "Count": 1}}
    for value in (single, wrapped):
        assert len(certs.normalize_certificates(value)["certificates"]) == 1
    assert certs.normalize_certificates({**payload, "Certificates": []})["certificates"] == []
    broken = {**payload, "Certificates": [{"Store": "My", "Der": "AAAA"}, {"Store": "My", "Der": "%%"}, *payload["Certificates"]]}
    assert certs.normalize_certificates(broken)["invalid"] == 2
    for value in (None, "", "permission denied", {"unexpected": 1}, "{broken"):
        assert certs.normalize_certificates(value) is None


def test_incomplete_collectors_report_errors_instead_of_an_empty_success():
    assert certs.normalize_certificates({"Format": "lanlens-certificates"}) is None
    assert certs.normalize_certificates({**windows_payload(), "Certificates": [None]}) is None
    assert certs.normalize_certificates({**windows_payload(), "Certificates": {"Der": ""}})["invalid"] == 1
    windows = certs.normalize_certificates({**windows_payload(), "Unreadable": ["My"]})
    assert windows["unreadable"] == ["My"]
    partial = certs.normalize_certificates("#lanlens-certificates\n#file:/srv/certs/web.pem\n-----BEGIN CERTIFICATE-----\n#limited")
    assert partial["unreadable"] == ["/srv/certs/web.pem"] and partial["omitted"] == 1


def linux_tree(tmp_path):
    folder = tmp_path / "etc" / "nginx" / "ssl"
    bundle = tmp_path / "etc" / "ssl" / "certs"
    folder.mkdir(parents=True), bundle.mkdir(parents=True)
    leaf, key = make_certificate("web.example.test")
    other, _ = make_certificate("other.example.test")
    (folder / "combined.pem").write_text(key_pem(key) + pem(leaf) + pem(other))
    (folder / "web copy.crt").write_text(pem(leaf))
    (folder / "bundle.pem").write_text(pem(other) * 9)
    (folder / "notes.txt").write_text(pem(other))
    (bundle / "authority.pem").write_text(pem(other))
    return [str(tmp_path / "etc" / "nginx"), str(tmp_path / "etc" / "ssl")], str(bundle)


def check_linux_result(text):
    assert "PRIVATE KEY" not in text
    result = certs.normalize_certificates(text)
    assert [(item["common_name"], len(item["stores"])) for item in result["certificates"]] == [("web.example.test", 2)]


def test_linux_agent_sends_only_the_first_public_block(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("lanlens_agent_certificates", ASSETS / "linux_agent/lanlens-agent.py")
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    assert agent.CERTIFICATE_PATHS == certs.LINUX_CERTIFICATE_PATHS
    paths, bundle = linux_tree(tmp_path)
    monkeypatch.setattr(agent, "CERTIFICATE_PATHS", tuple(paths))
    # The authority bundle has a fixed path; move it out of the way here.
    (Path(bundle) / "authority.pem").unlink()
    check_linux_result(agent.certificates())
    monkeypatch.setattr(agent, "CERTIFICATE_PATHS", (str(tmp_path / "missing"),))
    assert certs.normalize_certificates(agent.certificates())["certificates"] == []
    real_stat = agent.os.stat

    def inaccessible(path, *args, **kwargs):
        if path == agent.CERTIFICATE_PATHS[0]:
            raise PermissionError
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(agent.os, "stat", inaccessible)
    assert certs.normalize_certificates(agent.certificates())["unreadable"] == [str(tmp_path / "missing")]


def test_ssh_command_matches_the_agent(tmp_path):
    paths, bundle = linux_tree(tmp_path)
    command = certs.LINUX_CERTIFICATE_COMMAND.replace(" ".join(certs.LINUX_CERTIFICATE_PATHS), " ".join(paths))
    command = command.replace("\\/etc\\/ssl\\/certs\\/", (bundle + "/").replace("/", "\\/"))
    result = subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=30, check=True)
    assert result.stderr == ""
    check_linux_result(result.stdout.strip())


def test_windows_agent_uses_the_winrm_command():
    command = certs.WINDOWS_CERTIFICATE_COMMAND
    assert '"' not in command and "PrivateKey=[bool]$c.HasPrivateKey" in command and "Export" not in command
    source = (ASSETS / "windows_agent/LanLensAgent.cs").read_text()
    literal = '"' + command.replace("\\", "\\\\") + '"'
    assert "public const string CertificateCommand = " + literal + ";" in source
    assert 'new [] { "certificate", "local_certificates", CertificateCommand }' in source


def test_status_and_renewal_text():
    now = datetime(2026, 12, 20)
    for days, expected in ((-1, "expired"), (3, "critical"), (20, "expiring"), (60, "valid")):
        assert certs.certificate_status({"not_after": (now + timedelta(days=days)).isoformat() + "Z"}, now) == expected
    assert certs.certificate_status({"not_before": "2027-01-01T00:00:00Z", "not_after": "2028-01-01T00:00:00Z"}, now) == "not_yet_valid"
    old, renewed, extra = (certs.normalize_certificates(windows_payload(make_certificate(name, days)[0]))
                           for name, days in (("a.example.test", 5), ("a.example.test", 400), ("b.example.test", 90)))
    both = {"certificates": renewed["certificates"] + extra["certificates"]}
    text = certs.describe_changes(old, both)
    assert "renewed: a.example.test" in text and "new: b.example.test" in text and "no longer present: a.example.test" in text
    assert certs.describe_changes(old, old) is None


def test_crypto_inventory_and_cyclonedx():
    weak, _ = make_certificate("old.example.test", rsa_bits=1024)
    strong, _ = make_certificate("new.example.test")
    rows = [{**certs.parse_certificate(item.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER)),
             "device_id": index, "stores": ["My"], "endpoints": []} for index, item in enumerate((weak, strong), 1)]
    endpoints = [{"device_id": 1, "location": "192.0.2.1:443", "protocol": "TLSv1", "cipher": "DES-CBC3-SHA"},
                 {"device_id": 2, "location": "192.0.2.2:443", "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}]
    software = [(1, "openssl", "Debian", "3.0.2"), (2, "nginx", "", "1.0"), (2, "libssl3t64:amd64", "", "3.5")]
    devices = [{"id": index, "name": f"srv-{index}", "ip_address": None, "device_class": "Server"} for index in (1, 2, 3)]
    inventory = build_inventory(rows, endpoints, software, devices, {"certificates": {1, 2}, "endpoints": {1}, "software": {1, 2}})
    issues = {row["name"]: row["issues"] for row in inventory["assets"] if row["issues"]}
    assert issues == {"RSA-1024": ["weak_key"], "TLSv1": ["old_protocol"], "DES-CBC3-SHA": ["weak_cipher"]}
    assert (inventory["summary"]["complete"], inventory["summary"]["not_scanned"], inventory["summary"]["weak_devices"]) == (1, 1, 1)
    assert inventory["coverage"][1]["missing"] == ["endpoints"]
    document = cyclonedx(inventory, rows, endpoints, "1.8.1")
    json.dumps(document)
    assert (document["bomFormat"], document["specVersion"]) == ("CycloneDX", "1.6")
    references = [component["bom-ref"] for component in document["components"]]
    assert len(references) == len(set(references))
    known = {*references, document["metadata"]["component"]["bom-ref"]}
    for dependency in document["dependencies"]:
        assert dependency["ref"] in known and set(dependency["dependsOn"]) <= known
    kinds = {component.get("cryptoProperties", {}).get("assetType") for component in document["components"]}
    assert kinds == {"algorithm", "certificate", "protocol", None}


def test_crypto_names():
    assert crypto_library("OpenSSL 3.0.2 Light (64-bit)") == "OpenSSL" and crypto_library("libgcrypt20") == "Libgcrypt"
    assert crypto_library("openssl-client-helper-tool") in (None, "OpenSSL") and crypto_library("firefox") is None
    assert key_algorithm({"key_algorithm": "ML-DSA-65"})["quantum_safe"] is True
    assert key_algorithm({"key_algorithm": "EC", "key_size": 384, "curve": "secp384r1"})["classical"] == 192

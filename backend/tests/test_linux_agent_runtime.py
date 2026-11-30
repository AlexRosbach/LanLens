"""Linux runtime regressions use real parsing/network handlers and fake hosts."""
import importlib.util
import io
import json
import logging
from email.message import Message
from pathlib import Path
from unittest.mock import patch
import urllib.error
import urllib.request
import urllib.response

import pytest

spec = importlib.util.spec_from_file_location("linux_agent_runtime", Path(__file__).resolve().parents[1] / "assets/linux_agent/lanlens-agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


def config():
    return {"server_url": "https://fixture.example.test", "agent_id": "fixture-agent",
            "agent_secret": "never-log-this-secret", "primary_mac": "02:00:00:00:00:01",
            "interval_minutes": 60, "sequence": 0, "platform": "linux"}


def test_enrolled_mac_survives_interface_order_and_active_adapter_changes():
    files = {"/sys/class/net/ens18/address": "02:00:00:00:00:01",
             "/sys/class/net/ens18/operstate": "down",
             "/sys/class/net/docker0/address": "02:00:00:00:00:02",
             "/sys/class/net/docker0/operstate": "up"}
    with patch("builtins.open", side_effect=lambda path: io.StringIO(files[path])), \
         patch.object(agent.os, "listdir", return_value=["lo", "docker0", "ens18"]), \
         patch.object(agent, "run", return_value=""):
        assert agent.primary_network("02:00:00:00:00:01") == ("02:00:00:00:00:01", [])
    with patch.object(agent.os, "listdir", return_value=["lo"]):
        assert agent.primary_network("02:00:00:00:00:01") == ("02:00:00:00:00:01", [])


def test_legacy_identity_is_migrated_only_from_authenticated_server():
    saved = config()
    saved.pop("primary_mac")
    identity = {"status": "active", "platform": "linux", "agent_id": saved["agent_id"],
                "primary_mac": "02:00:00:00:00:01", "last_sequence": 9}
    with patch.object(agent, "request_json", return_value=identity) as request, patch.object(agent, "save_config") as save:
        assert agent.ensure_identity(saved) == identity["primary_mac"]
        assert saved["sequence"] == 9
        save.assert_called_once_with(saved)
        assert request.call_args.kwargs["credential"] == saved["agent_id"] + "." + saved["agent_secret"]
    saved = config()
    saved.pop("primary_mac")
    with patch.object(agent, "request_json", side_effect=urllib.error.HTTPError("https://fixture.example.test", 401, "revoked", {}, None)), \
         patch.object(agent, "primary_network") as network, patch.object(agent, "save_config") as save:
        with pytest.raises(urllib.error.HTTPError):
            agent.ensure_identity(saved)
        network.assert_not_called()
        save.assert_not_called()
        assert "primary_mac" not in saved


@pytest.mark.parametrize("redirect", ["https://other.example.test/collector", "http://other.example.test/collector"])
def test_transport_rejects_redirect_before_forwarding_bearer(redirect):
    captured = []

    class Fixture(urllib.request.BaseHandler):
        handler_order = 50

        def https_open(self, request):
            captured.append(request)
            headers = Message()
            headers["Location"] = redirect
            response = urllib.response.addinfourl(io.BytesIO(b""), headers, request.full_url, 302)
            response.msg = "Found"
            return response

        def http_open(self, request):
            raise AssertionError("HTTP redirect was followed")

    original = urllib.request.build_opener
    with patch.object(agent.urllib.request, "build_opener", side_effect=lambda *handlers: original(urllib.request.ProxyHandler({}), Fixture(), *handlers)):
        with pytest.raises(urllib.error.HTTPError) as error:
            agent.request_json("https://fixture.example.test/api/agents/report", credential="fixture.secret", payload={})
        assert error.value.code == 302
        error.value.close()
    assert len(captured) == 1
    assert captured[0].full_url == "https://fixture.example.test/api/agents/report"


@pytest.mark.parametrize("url", ["http://fixture.example.test/api", "https://user:secret@fixture.example.test/api", "https://fixture.example.test/api?token=secret"])
def test_transport_requires_clean_https_endpoint(url):
    with patch.object(agent.urllib.request, "build_opener") as opener:
        with pytest.raises(ValueError):
            agent.request_json(url, credential="fixture.secret", payload={})
        opener.assert_not_called()


def test_report_logs_actionable_error_without_credentials_or_response_body(caplog):
    saved = config()
    error = urllib.error.HTTPError("https://fixture.example.test/api", 409, "never-log-this-secret", {}, None)
    with patch.object(agent, "primary_network", return_value=(saved["primary_mac"], [])), \
         patch.object(agent, "save_config"), patch.object(agent, "run", return_value="fixture"), \
         patch.object(agent, "software", return_value=[]), patch.object(agent, "findings", return_value=[]), \
         patch.object(agent, "request_json", side_effect=error), caplog.at_level(logging.ERROR):
        assert agent.report(saved) is False
    assert "HTTP 409" in caplog.text
    assert "identity or sequence conflict" in caplog.text
    assert "never-log-this-secret" not in caplog.text


def test_proxmox_configs_preserve_identity_without_secrets_or_snapshot_data(tmp_path):
    path = tmp_path / "101.conf"
    path.write_text("name: fixture-vm\ncores: 4\nmemory: 8192\ncipassword: never-upload\nargs: secret-command\nnet0: virtio=02:00:00:00:00:02,bridge=vmbr0\n[snapshot]\nname: old-name\n", encoding="utf-8")
    with patch.object(agent.glob, "glob", return_value=[str(path)]):
        result = agent.proxmox_configs("qemu")
    assert "VMID:101" in result and "name: fixture-vm" in result
    assert "net0: virtio=02:00:00:00:00:02" in result
    assert "memory: 8192" in result
    assert "never-upload" not in result and "secret-command" not in result and "old-name" not in result


def test_kubernetes_inventory_requests_only_nonsecret_columns():
    with patch.object(agent.shutil, "which", return_value="/usr/bin/k3s"), \
         patch.object(agent, "run", return_value="default fixture node-a Running 192.0.2.10 example/app:1.0,example/sidecar:2.0") as run:
        result = agent.kubernetes_pods()
    assert result["items"][0]["spec"]["containers"] == [{"image": "example/app:1.0"}, {"image": "example/sidecar:2.0"}]
    assert "custom-columns=" in run.call_args.args[0][-1]
    assert "env" not in run.call_args.args[0][-1]


def test_linux_status_output_uses_safe_fields_only():
    installer = (Path(__file__).resolve().parents[1] / "assets/linux_agent/install.sh").read_text()
    block = installer.split("python3 - <<'PY'", 1)[1].split("\nPY", 1)[0]
    source = io.StringIO(json.dumps(config()))
    output = io.StringIO()
    with patch("builtins.open", return_value=source), patch("sys.stdout", output):
        exec(block, {})
    assert "server_url" in output.getvalue()
    assert "agent_secret" not in output.getvalue()
    assert "never-log-this-secret" not in output.getvalue()


@pytest.mark.parametrize("count", [2000, 2001])
def test_software_inventory_never_turns_a_package_limit_into_uninstalls(count, caplog):
    output = "\n".join(f"package-{index}\t1.0\tamd64" for index in range(count))
    with patch.object(agent.shutil, "which", return_value="/usr/bin/dpkg-query"), \
         patch.object(agent, "run", return_value=output), caplog.at_level(logging.WARNING):
        packages = agent.software()
    if count == 2000:
        assert len(packages) == 2000
    else:
        assert packages is None
        assert "previous software observation is retained" in caplog.text


def test_bounded_package_process_does_not_publish_a_truncated_snapshot(caplog):
    import subprocess
    import sys
    original = subprocess.Popen
    def collector(_command, **kwargs):
        return original([sys.executable, "-c", "print('package\\t1.0\\tamd64\\n' * 100)"], **kwargs)
    with patch.object(agent.shutil, "which", return_value="/usr/bin/dpkg-query"), \
         patch.object(agent, "MAX_OUTPUT", 128), \
         patch.object(agent.subprocess, "Popen", side_effect=collector), caplog.at_level(logging.WARNING):
        assert agent.software() is None
    assert "Collector output limit exceeded" in caplog.text
    assert "previous software observation is retained" in caplog.text

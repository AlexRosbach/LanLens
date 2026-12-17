"""Exercise the Linux CLI against its real local socket and durable files."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import pty
import select
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
import urllib.error

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "assets/linux_agent/lanlens-agent.py"


def load_agent():
    spec = importlib.util.spec_from_file_location("linux_control_fixture", SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def saved_config():
    return {"server_url": "https://old.example.test", "agent_id": "old-agent", "agent_secret": "old-secret-never-print-12345",
            "primary_mac": "02:00:00:00:00:01", "platform": "linux", "sequence": 7,
            "interval_minutes": 60, "schedule_mode": "interval", "schedule_days": [], "schedule_time": None,
            "schedule_owner": "server", "revision": 0, "next_report_at": time.time() + 3600}


@pytest.fixture
def control_agent(monkeypatch):
    # Short paths avoid AF_UNIX's 108-byte pathname limit.
    with tempfile.TemporaryDirectory(prefix="ll-cli-") as temporary:
        root = Path(temporary)
        for folder in ("config", "runtime", "logs", "bin"):
            (root / folder).mkdir(mode=0o700)
        agent = load_agent()
        for name, value in {
            "CONFIG": root / "config/agent.json", "RELEASE_FILE": root / "config/release.json",
            "UPDATE_STATE_FILE": root / "config/update.json", "UPDATE_LOCK": root / "config/update.lock",
            "RUNTIME_DIR": root / "runtime", "CONTROL_SOCKET": root / "runtime/control.sock",
            "DAEMON_LOCK": root / "runtime/daemon.lock", "STATUS_FILE": root / "runtime/status.json",
            "LOG_DIR": root / "logs", "AGENT_SCRIPT": root / "bin/lanlens-agent.py",
        }.items():
            monkeypatch.setattr(agent, name, str(value))
        monkeypatch.setattr(agent, "require_root", lambda: None)
        monkeypatch.setattr(agent, "peer_uid", lambda _connection: 0)
        monkeypatch.setattr(agent, "primary_network", lambda mac=None: (mac or "02:00:00:00:00:01", []))
        monkeypatch.setattr(agent, "software", lambda: [])
        monkeypatch.setattr(agent, "findings", lambda: [])
        monkeypatch.setattr(agent, "run", lambda *_args, **_kwargs: "fixture")
        monkeypatch.setattr(agent, "os_pretty_name", lambda: "Fixture Linux")
        agent.save_config(saved_config())
        calls = []
        central = {"report_interval_minutes": 60, "schedule_mode": "interval", "schedule_days": [], "schedule_time": None, "update": None}
        def network(url, **kwargs):
            calls.append({"url": url, **copy.deepcopy(kwargs)})
            if url.endswith("/connection"):
                return {"service": "LanLens", "agent_api": 1}
            if url.endswith("/enroll"):
                return {"agent_id": "new-agent", "agent_secret": "new-secret-never-print-12345", "device_id": 1}
            if url.endswith("/identity"):
                return {"status": "active", "agent_id": "new-agent" if url.startswith("https://new.") else "old-agent",
                        "primary_mac": "02:00:00:00:00:01", "platform": "linux", "last_sequence": 0}
            if url.endswith("/settings"):
                return copy.deepcopy(central)
            if url.endswith("/report"):
                return {"status": "accepted", **copy.deepcopy(central)}
            if url.endswith("/report-slot"):
                return {"decision": "go", "lease_id": None, "lease_seconds": None}
            if url.endswith("/unenroll"):
                return {"status": "revoked"}
            if url.endswith("/update-status"):
                return {"status": "recorded"}
            raise AssertionError("Unexpected fixture request")
        monkeypatch.setattr(agent, "request_json", network)
        running = []
        def start():
            runtime = agent.AgentRuntime()
            runtime.start()
            running.append(runtime)
            return runtime
        yield agent, start, calls, central, root
        for runtime in running:
            runtime.stop()


def wait_job(agent, identifier):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        job = agent.control_request("job", job_id=identifier)
        if job["state"] not in ("queued", "running"):
            return job
        time.sleep(0.01)
    raise AssertionError("Fixture job did not finish")


def configure(agent, **changes):
    original = agent.control_request("config")
    draft = {**original, **changes}
    draft.pop("revision")
    return agent.control_request("configure", settings=draft, revision=original["revision"], enrollment_token="fresh-enrollment-token-12345")


def test_real_socket_status_is_redacted_and_unprivileged_control_is_rejected(control_agent, monkeypatch, capsys):
    agent, start, _, _, _ = control_agent
    start()
    assert stat.S_IMODE(os.stat(agent.CONTROL_SOCKET).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(agent.STATUS_FILE).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(agent.CONFIG).st_mode) == 0o600
    with patch.object(agent.os, "geteuid", return_value=1000):
        assert agent.show_status(as_json=True) == 0
    text = capsys.readouterr().out
    assert "old.example.test" in text and "next_sync_at" in text
    assert "agent_secret" not in text and "old-secret" not in text and "old-agent" not in text
    monkeypatch.setattr(agent, "peer_uid", lambda _connection: 1000)
    with pytest.raises(agent.ControlError, match="Root"):
        agent.control_request("sync")


def test_current_sync_is_joined_and_sequence_and_next_run_survive_restart(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    runtime = start()
    entered, finish = threading.Event(), threading.Event()
    original = agent.request_json
    def blocked(url, **kwargs):
        if url.endswith("/report"):
            entered.set()
            assert finish.wait(3)
        return original(url, **kwargs)
    monkeypatch.setattr(agent, "request_json", blocked)
    first = agent.control_request("sync")
    assert entered.wait(2)
    second = agent.control_request("sync")
    assert first["job_id"] == second["job_id"]
    assert second["state"] == "running"
    finish.set()
    assert wait_job(agent, first["job_id"])["state"] == "succeeded"
    reports = [call for call in calls if call["url"].endswith("/report")]
    assert len(reports) == 1 and reports[0]["payload"]["sequence"] == 8
    persisted = agent.load_config()
    assert persisted["last_success_at"] and persisted["next_report_at"] > persisted["last_attempt_at"] + 3590
    runtime.stop()
    restarted = start()
    assert restarted.config["next_report_at"] == persisted["next_report_at"]
    assert restarted.config["sequence"] == 8
    assert restarted.status()["last_result"] == "succeeded"


def test_manual_sync_respects_rate_limit_and_wait_returns_actual_failure(control_agent, monkeypatch, capsys):
    agent, start, calls, _, _ = control_agent
    config = agent.load_config()
    config["last_attempt_at"] = time.time()
    agent.save_config(config)
    runtime = start()
    queued = agent.control_request("sync")
    time.sleep(0.05)
    assert agent.control_request("job", job_id=queued["job_id"])["state"] == "queued"
    assert not [call for call in calls if call["url"].endswith("/report")]
    original = agent.request_json
    def rejected(url, **kwargs):
        if url.endswith("/report"):
            raise urllib.error.HTTPError(url, 429, "old-secret-never-print-12345", {}, None)
        return original(url, **kwargs)
    monkeypatch.setattr(agent, "request_json", rejected)
    # Keep the existing job queued until sync --wait has joined it.
    timer = threading.Timer(0.05, lambda: release_gap(runtime))
    timer.start()
    assert agent.sync_cli(wait=True, timeout=3) == 1
    timer.join()
    output = capsys.readouterr().out
    assert "HTTP 429" in output and "succeeded" not in output and "old-secret" not in output


def release_gap(runtime):
    with runtime.condition:
        runtime.config["last_attempt_at"] = time.time() - 32
        runtime.condition.notify_all()


def test_cancelled_wizard_changes_nothing_and_local_policy_survives_central_ack(control_agent, monkeypatch, capsys):
    agent, start, calls, central, _ = control_agent
    runtime = start()
    before = Path(agent.CONFIG).read_bytes()
    replies = iter(["", "local", "interval", "15", "n"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(replies))
    assert agent.main(["--cli", "settings"]) == 0
    assert Path(agent.CONFIG).read_bytes() == before and calls == []
    assert "Nothing was saved" in capsys.readouterr().out
    replies = iter(["", "local", "weekly", "Mo,Mi,Fr", "09:30", "y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(replies))
    assert agent.main(["--cli", "settings"]) == 0
    saved = agent.load_config()
    assert saved["schedule_owner"] == "local" and saved["schedule_days"] == [0, 2, 4] and saved["schedule_time"] == "09:30"
    central["report_interval_minutes"] = 15
    due = runtime.config["next_report_at"]
    runtime.refresh_settings()
    assert runtime.config["schedule_mode"] == "weekly" and runtime.config["next_report_at"] == due
    assert runtime.config["server_schedule"]["interval_minutes"] == 15
    configure(agent, schedule_owner="server")
    assert runtime.config["schedule_mode"] == "interval" and runtime.config["interval_minutes"] == 15
    assert 895 < runtime.config["next_report_at"] - time.time() <= 900


def test_real_terminal_hides_enrollment_token_and_cancel_never_enrolls(control_agent):
    agent, start, calls, _, _ = control_agent
    start()
    script = ("import importlib.util; s=importlib.util.spec_from_file_location('fixture'," + repr(str(SOURCE)) + "); "
              "a=importlib.util.module_from_spec(s); s.loader.exec_module(a); a.CONTROL_SOCKET=" + repr(agent.CONTROL_SOCKET) + "; "
              "a.require_root=lambda: None; raise SystemExit(a.main(['--cli','settings']))")
    master, slave = pty.openpty()
    process = subprocess.Popen([sys.executable, "-c", script], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    os.close(slave)
    output = bytearray()
    def until(fragment):
        deadline = time.monotonic() + 4
        while fragment.encode() not in output and time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                output.extend(os.read(master, 8192))
        assert fragment.encode() in output, output.decode(errors="replace")
    try:
        until("Target HTTPS server")
        os.write(master, b"https://new.example.test\n")
        until("(hidden)")
        os.write(master, b"hidden-enrollment-token-987654\n")
        until("Explicitly trust")
        os.write(master, b"no\n")
        until("Manage schedule")
        os.write(master, b"cancel\n")
        until("Changes discarded")
        assert process.wait(timeout=3) == 0
        assert b"hidden-enrollment-token-987654" not in output
        assert calls == []
    finally:
        os.close(master)
        if process.poll() is None:
            process.kill(); process.wait()


def test_explicit_untrusted_certificate_policy_is_persisted_and_used_per_request(control_agent):
    agent, start, calls, _, _ = control_agent
    runtime = start()
    configure(agent, server_url="https://new.example.test", trust_untrusted_certificate=True)
    saved = agent.load_config()
    assert saved["trust_untrusted_certificate"] is True
    target_calls = [call for call in calls if call["url"].startswith("https://new.example.test")]
    assert target_calls and all(call.get("trust_untrusted_certificate") is True for call in target_calls)
    runtime.refresh_settings()
    assert calls[-1]["url"].endswith("/settings") and calls[-1]["trust_untrusted_certificate"] is True


@pytest.mark.parametrize("failure", ["connection", "enroll", "identity", "save"])
def test_failed_server_switch_keeps_old_config_and_never_forwards_old_credential(control_agent, monkeypatch, failure):
    agent, start, calls, _, _ = control_agent
    start()
    before = Path(agent.CONFIG).read_bytes()
    original_request, original_save = agent.request_json, agent.save_config
    def network(url, **kwargs):
        if url.startswith("https://new."):
            assert kwargs.get("credential") != "old-agent.old-secret-never-print-12345"
        if url.endswith("/" + failure):
            if failure == "connection":
                return {"service": "Different service", "agent_api": 1}
            if failure == "enroll":
                raise urllib.error.HTTPError(url, 401, "secret-response", {}, None)
            if failure == "identity":
                return {"status": "active", "agent_id": "new-agent", "platform": "windows", "primary_mac": "02:00:00:00:00:01"}
        return original_request(url, **kwargs)
    def save(config):
        if failure == "save" and config["server_url"].startswith("https://new."):
            raise OSError("private failure")
        original_save(config)
    monkeypatch.setattr(agent, "request_json", network)
    monkeypatch.setattr(agent, "save_config", save)
    with pytest.raises(agent.ControlError):
        configure(agent, server_url="https://new.example.test")
    assert Path(agent.CONFIG).read_bytes() == before
    assert not [call for call in calls if call["url"] == "https://old.example.test/api/agents/unenroll"]
    if failure in ("identity", "save"):
        assert [call for call in calls if call["url"] == "https://new.example.test/api/agents/unenroll"]


def test_server_switch_commits_before_old_unenroll_and_retires_old_update_ids(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    runtime = start()
    old_update = {"status": "failed", "posted": False, "server_url": "https://old.example.test", "agent_id": "old-agent",
                  "request": {"request_id": "a" * 32}}
    agent.atomic_json(agent.UPDATE_STATE_FILE, old_update)
    original = agent.request_json
    def network(url, **kwargs):
        if url == "https://old.example.test/api/agents/unenroll":
            assert agent.load_config()["server_url"] == "https://new.example.test"
            assert agent.load_config()["agent_id"] == "new-agent"
        if url.startswith("https://new."):
            assert "old-secret" not in kwargs.get("credential", "")
        return original(url, **kwargs)
    monkeypatch.setattr(agent, "request_json", network)
    configure(agent, server_url="https://new.example.test", schedule_owner="local", interval_minutes=17)
    assert runtime.config["server_url"] == "https://new.example.test" and runtime.config["interval_minutes"] == 17
    assert agent.private_json(agent.UPDATE_STATE_FILE)["status"] == "retired"
    agent.retry_update_status(runtime.config)
    assert not [call for call in calls if call["url"].endswith("/update-status")]


def test_durable_replace_failure_restores_old_configuration(control_agent, monkeypatch):
    agent, _, _, _, _ = control_agent
    before = Path(agent.CONFIG).read_bytes()
    original = agent.os.fsync
    calls = 0
    def fail_directory_once(descriptor):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("directory sync failed")
        return original(descriptor)
    monkeypatch.setattr(agent.os, "fsync", fail_directory_once)
    changed = agent.load_config(); changed["interval_minutes"] = 23
    with pytest.raises(OSError):
        agent.save_config(changed)
    assert Path(agent.CONFIG).read_bytes() == before


def test_update_existing_install_preserves_identity_sequence_and_local_schedule(control_agent):
    agent, _, calls, _, _ = control_agent
    saved = agent.load_config()
    saved.update({"schedule_owner": "local", "interval_minutes": 13, "sequence": 97})
    agent.save_config(saved)
    result = agent.prepare_installation(saved["server_url"], None, {"interval_minutes": 60}, update_existing=True)
    assert result == "existing"
    after = agent.load_config()
    assert after["agent_id"] == saved["agent_id"] and after["agent_secret"] == saved["agent_secret"]
    assert after["sequence"] == 97 and after["schedule_owner"] == "local" and after["interval_minutes"] == 13
    assert not [call for call in calls if call["url"].endswith("/enroll")]


def test_root_mutations_refuse_before_socket_access(monkeypatch):
    agent = load_agent()
    monkeypatch.setattr(agent.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(agent, "control_request", lambda *_args, **_kwargs: pytest.fail("Non-root mutation reached IPC"))
    for args in (["--cli", "settings"], ["--cli", "sync"], ["--cli", "restart"], ["--cli", "logs"]):
        assert agent.main(args) == 1


def test_logs_filter_recent_entries_and_installer_uses_fixed_privileged_units(control_agent, capsys):
    agent, _, _, _, _ = control_agent
    Path(agent.LOG_DIR, "agent.log").write_text("2026-01-01 [INFO] accepted\n2026-01-01 [WARNING] retry\n2026-01-01 [ERROR] refused\n")
    assert agent.main(["--cli", "logs", "--lines", "1", "--level", "warning"]) == 0
    assert capsys.readouterr().out.strip() == "2026-01-01 [ERROR] refused"
    installer = SOURCE.with_name("install.sh").read_text()
    service = installer.split("cat >/etc/systemd/system/lanlens-agent.service <<'UNIT'", 1)[1].split("\nUNIT", 1)[0]
    updater = installer.split("cat >/etc/systemd/system/lanlens-agent-update.service <<'UNIT'", 1)[1].split("\nUNIT", 1)[0]
    assert "--daemon" in service and "RuntimeDirectoryMode=0755" in service and "/run/lanlens-agent" in service
    assert "ReadWritePaths=/etc/lanlens-agent /var/log/lanlens-agent /run/lanlens-agent" in service
    assert "--apply-update" in updater and "ProtectSystem=strict" in updater
    for path in ("/opt/lanlens-agent", "/etc/lanlens-agent", "/etc/systemd/system", "/usr/local/bin"):
        assert path in updater.split("ReadWritePaths=", 1)[1].splitlines()[0]
    assert 'exec /usr/bin/python3 /opt/lanlens-agent/lanlens-agent.py --cli "$@"' in installer


def test_slow_collection_still_delays_the_next_manual_report_after_acceptance(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    wall = [time.time()]
    monkeypatch.setattr(agent.time, "time", lambda: wall[0])
    def collect():
        wall[0] += 90  # collection took longer than the server's 30-second limit
        return []
    monkeypatch.setattr(agent, "software", collect)
    runtime = start()
    first = agent.control_request("sync")
    assert wait_job(agent, first["job_id"])["state"] == "succeeded"
    second = agent.control_request("sync")
    time.sleep(0.05)
    assert second["job_id"] != first["job_id"]
    assert agent.control_request("job", job_id=second["job_id"])["state"] == "queued"
    assert runtime.config["last_sent_at"] == wall[0] and runtime.config["last_success_at"] == wall[0]
    assert agent.report_not_before(runtime.config) == wall[0] + 31
    assert len([call for call in calls if call["url"].endswith("/report")]) == 1


@pytest.mark.parametrize("target", ["https://HOST.example.test:443/lanlens/", "https://HOST.example.test/lanlens%20tools/"])
def test_existing_reverse_proxy_prefix_survives_config_load_and_upgrade(control_agent, target):
    agent, _, calls, _, _ = control_agent
    saved = agent.load_config()
    saved["server_url"] = target
    saved["agent_id"] = "old-agent"
    agent.save_config(saved)
    assert agent.prepare_installation(target, None, {"interval_minutes": 60}, update_existing=True) == "existing"
    canonical = target.replace("HOST", "host").replace(":443", "").rstrip("/")
    assert agent.load_config()["server_url"] == canonical
    assert calls[-1]["url"] == canonical + "/api/agents/identity"


@pytest.mark.parametrize("target", ["https://@example.test", "https://example.test/lanlens?", "https://example.test/lanlens#", "https://example.test/%2e%2e", "https://example.test/%0a", "http://example.test/prefix"])
def test_prefix_support_does_not_allow_credential_or_path_injection(control_agent, target):
    agent, _, _, _, _ = control_agent
    with pytest.raises(ValueError):
        agent.server_origin(target)


@pytest.mark.parametrize("failure", ["connection", "enroll", "identity", "save", None])
def test_settings_transaction_without_transport_preserves_failure_atomicity(control_agent, monkeypatch, failure):
    """Also run the transaction locally where this workspace denies AF_UNIX.

    The separate real-socket cases above remain mandatory in Linux CI.
    """
    agent, _, calls, _, _ = control_agent
    runtime = agent.AgentRuntime()
    before = Path(agent.CONFIG).read_bytes()
    draft = agent.redacted_config(runtime.config)
    draft.update({"server_url": "https://new.example.test/lanlens", "schedule_owner": "local", "interval_minutes": 17})
    draft.pop("revision")
    original_request, original_save = agent.request_json, agent.save_config
    def request(url, **kwargs):
        if url.startswith("https://new."):
            assert "old-secret" not in kwargs.get("credential", "")
        if url.endswith("/" + str(failure)):
            if failure == "connection":
                return {"service": "Wrong", "agent_api": 1}
            if failure == "enroll":
                raise urllib.error.HTTPError(url, 401, "secret", {}, None)
            if failure == "identity":
                return {"status": "active", "platform": "windows"}
        if url == "https://old.example.test/api/agents/unenroll":
            assert agent.load_config()["server_url"] == draft["server_url"]
        return original_request(url, **kwargs)
    def save(config):
        if failure == "save" and config["server_url"] == draft["server_url"]:
            raise OSError("private failure")
        original_save(config)
    monkeypatch.setattr(agent, "request_json", request)
    monkeypatch.setattr(agent, "save_config", save)
    if failure:
        with pytest.raises(Exception):
            runtime.configure(draft, 0, "fresh-enrollment-token-12345")
        assert Path(agent.CONFIG).read_bytes() == before
        assert not [call for call in calls if call["url"] == "https://old.example.test/api/agents/unenroll"]
    else:
        assert runtime.configure(draft, 0, "fresh-enrollment-token-12345")["saved"]
        assert agent.load_config()["server_url"] == draft["server_url"]
        assert runtime.config["interval_minutes"] == 17


def test_periodic_settings_refresh_preserves_local_owner_and_never_collects_inventory(control_agent, monkeypatch):
    agent, _, calls, central, _ = control_agent
    config = agent.load_config()
    config.update({"schedule_owner": "local", "interval_minutes": 13})
    agent.save_config(config)
    runtime = agent.AgentRuntime()
    central["report_interval_minutes"] = 7
    monkeypatch.setattr(agent, "report", lambda *_args: pytest.fail("Settings poll triggered inventory"))
    runtime.refresh_settings()
    assert runtime.config["interval_minutes"] == 13
    assert runtime.config["server_schedule"]["interval_minutes"] == 7
    assert runtime.config["next_report_at"] == config["next_report_at"]
    draft = agent.redacted_config(runtime.config); draft.pop("revision"); draft["schedule_owner"] = "server"
    runtime.configure(draft, 0, None)
    assert runtime.config["interval_minutes"] == 7 and 415 < runtime.config["next_report_at"] - time.time() <= 420
    assert all(call["url"].endswith("/settings") for call in calls)


def test_interrupt_after_submitting_settings_does_not_claim_rollback(control_agent, monkeypatch, capsys):
    agent, _, calls, _, _ = control_agent
    runtime = agent.AgentRuntime()
    def control(command, **kwargs):
        if command == "config":
            return agent.redacted_config(runtime.config)
        assert command == "configure"
        runtime.configure(kwargs["settings"], kwargs["revision"], kwargs["enrollment_token"])
        raise KeyboardInterrupt()  # daemon committed, but the client lost its response
    monkeypatch.setattr(agent, "control_request", control)
    monkeypatch.setattr(agent.getpass, "getpass", lambda _prompt: "fresh-enrollment-token-12345")
    replies = iter(["https://new.example.test", "no", "local", "interval", "15", "y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(replies))
    assert agent.settings_wizard() == 2
    output = capsys.readouterr().out
    assert "was submitted" in output and "may still complete" in output
    assert "Nothing was saved" not in output and "Changes discarded" not in output
    assert agent.load_config()["server_url"] == "https://new.example.test"
    assert [call for call in calls if call["url"] == "https://old.example.test/api/agents/unenroll"]


def test_release_handover_is_bound_to_running_code_and_reported_once(control_agent):
    agent, _, _, _, _ = control_agent
    runtime = agent.AgentRuntime()
    agent.atomic_json(agent.RELEASE_FILE, {"version": "1.6.0", "build": "old", "release_id": "a" * 64, "script_sha256": "0" * 64})
    assert "agent_release_id" not in runtime.status()
    agent.atomic_json(agent.RELEASE_FILE, {"version": "1.7.0", "build": "new", "release_id": "b" * 64, "script_sha256": runtime.script_sha256})
    runtime.refresh_settings()
    due = runtime.config["next_report_at"]
    assert due <= time.time() + 1 and runtime.status()["agent_release_id"] == "b" * 64
    runtime.config["next_report_at"] = time.time() + 3600
    runtime.refresh_settings()
    assert runtime.config["next_report_at"] > time.time() + 3590


def test_docker_container_images_are_included_as_applications(monkeypatch):
    agent = load_agent()
    monkeypatch.setattr(agent.shutil, "which", lambda command: "/usr/bin/" + command if command in {"dpkg-query", "docker"} else None)

    def collected(command, **_kwargs):
        if command[0] == "dpkg-query":
            return "curl\t8.5.0\tamd64\n"
        assert command == ["docker", "ps", "--all", "--format", "{{.Image}}"]
        return "nginx:1.27\nregistry.example.test:5000/team/api:2.4\nredis@sha256:abc123\nnginx:1.27\n<none>\n"

    monkeypatch.setattr(agent, "run", collected)
    assert agent.software() == [
        {"name": "curl", "version": "8.5.0", "architecture": "amd64"},
        {"name": "nginx", "publisher": "Docker image", "architecture": "container", "version": "1.27"},
        {"name": "registry.example.test:5000/team/api", "publisher": "Docker image", "architecture": "container", "version": "2.4"},
        {"name": "redis", "publisher": "Docker image", "architecture": "container", "version": "sha256:abc123"},
    ]


def test_docker_only_host_reports_container_applications_without_package_manager(monkeypatch):
    agent = load_agent()
    monkeypatch.setattr(agent.shutil, "which", lambda command: "/usr/bin/docker" if command == "docker" else None)
    monkeypatch.setattr(agent, "run", lambda command, **_kwargs: "grafana/grafana:11.2.0\n" if command[0] == "docker" else "")
    assert agent.software() == [
        {"name": "grafana/grafana", "publisher": "Docker image", "architecture": "container", "version": "11.2.0"},
    ]

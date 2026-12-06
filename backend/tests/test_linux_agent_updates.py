"""Verified update bundles, real staged subprocesses and file rollback; no host systemd changes."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

import pytest

from backend.tests.test_linux_agent_control import control_agent  # shared private filesystem fixture


def manifest_for(contents):
    files = [{"name": name, "path": "/api/agents/linux/" + name, "size": len(contents[name]),
              "sha256": hashlib.sha256(contents[name]).hexdigest()} for name in ("install.sh", "lanlens-agent.py")]
    identity = json.dumps({"version": "1.7.0", "files": files}, sort_keys=True, separators=(",", ":"))
    return {"protocol": 1, "platform": "linux", "version": "1.7.0", "build": "20261130.0017",
            "release_id": hashlib.sha256(identity.encode()).hexdigest(), "files": files}


def descriptor_for(manifest, request_id="a" * 32):
    return {key: manifest[key] for key in ("release_id", "version", "build")} | {
        "request_id": request_id, "manifest_path": "/api/agents/linux/manifest"}


def install_fixture(agent, root, monkeypatch, *, installer_fails=False, restart_fails=False):
    paths = [Path(agent.AGENT_SCRIPT), root / "bin/cli", root / "config/service", root / "config/updater", Path(agent.RELEASE_FILE)]
    for path in paths[:-1]:
        path.write_text("# previous bundle\n", encoding="utf-8")
        path.chmod(0o644)
    previous_release = {"version": "1.6.0", "build": "previous", "release_id": "f" * 64}
    agent.atomic_json(agent.RELEASE_FILE, previous_release)
    monkeypatch.setattr(agent, "UPDATE_BUNDLE_PATHS", tuple(str(path) for path in paths))
    # This verified fixture really runs as a subprocess and partially overwrites
    # the installed bundle before failing. The helper must restore actual files.
    script = ("#!/usr/bin/env bash\nset -euo pipefail\n"
              "cp -- \"$(dirname \"$0\")/lanlens-agent.py\" " + shlex.quote(agent.AGENT_SCRIPT) + "\n"
              "printf 'updated wrapper\\n' > " + shlex.quote(str(paths[1])) + "\n")
    if installer_fails:
        script += "exit 7\n"
    else:
        script += ("python3 - \"$(dirname \"$0\")/manifest.json\" " + shlex.quote(agent.RELEASE_FILE) + " <<'PY'\n"
                   "import json,sys\n"
                   "m=json.load(open(sys.argv[1])); json.dump({k:m[k] for k in ('version','build','release_id')},open(sys.argv[2],'w'))\nPY\n")
    contents = {"install.sh": script.encode(), "lanlens-agent.py": b"# updated bundle\nprint('fixture')\n"}
    manifest = manifest_for(contents)
    descriptor = descriptor_for(manifest)
    config = agent.load_config()
    config["pending_update"] = descriptor
    agent.save_config(config)
    agent.atomic_json(agent.UPDATE_STATE_FILE, {"request": descriptor, "status": "queued", "updated_at": time.time(),
        "server_url": config["server_url"], "agent_id": config["agent_id"]})
    calls = []
    def network(url, **kwargs):
        calls.append({"url": url, **copy.deepcopy(kwargs)})
        if url.endswith("/manifest"):
            return manifest
        if url.endswith("/update-status"):
            return {"status": "recorded"}
        raise AssertionError("Unexpected updater request")
    monkeypatch.setattr(agent, "request_json", network)
    class Opener:
        def open(self, request, timeout):
            assert request.get_header("Authorization") is None
            assert request.full_url.startswith(config["server_url"] + "/api/agents/linux/")
            return io.BytesIO(contents[request.full_url.rsplit("/", 1)[1]])
    monkeypatch.setattr(agent.urllib.request, "build_opener", lambda *_handlers: Opener())
    units = []
    monkeypatch.setattr(agent, "systemctl", lambda *args, **kwargs: units.append(args))
    old_hash = agent.file_sha256(agent.AGENT_SCRIPT)
    # The readiness contract checks the running source hash, rather than a
    # systemctl success code or a version file written before startup.
    def ready(expected, timeout=45):
        return agent.file_sha256(agent.AGENT_SCRIPT) == expected and (not restart_fails or expected == old_hash)
    monkeypatch.setattr(agent, "wait_for_running", ready)
    return manifest, descriptor, paths, previous_release, calls, units


@pytest.mark.parametrize("installer_fails,restart_fails,expected_error", [(True, False, "install_failed"), (False, True, "restart_failed")])
def test_real_staged_process_failure_rolls_back_bundle_without_rewinding_sequence(control_agent, monkeypatch, installer_fails, restart_fails, expected_error):
    agent, _, _, _, root = control_agent
    _, descriptor, paths, old_release, calls, units = install_fixture(agent, root, monkeypatch,
        installer_fails=installer_fails, restart_fails=restart_fails)
    original_config = agent.load_config()
    original_config.update({"sequence": 93, "schedule_owner": "local", "interval_minutes": 17})
    agent.save_config(original_config)
    assert agent.apply_update() == 1
    assert all(path.read_text() == "# previous bundle\n" for path in paths[:-1])
    assert agent.private_json(agent.RELEASE_FILE) == old_release
    after = agent.load_config()
    assert after["sequence"] == 93 and after["schedule_owner"] == "local" and after["interval_minutes"] == 17
    assert after["agent_secret"] == original_config["agent_secret"]
    state = agent.private_json(agent.UPDATE_STATE_FILE)
    assert state["status"] == "rolled_back" and state["error_code"] == expected_error and state["posted"]
    assert ("stop", agent.SERVICE_NAME) in units and ("start", agent.SERVICE_NAME) in units
    statuses = [call["payload"]["status"] for call in calls if call["url"].endswith("/update-status")]
    assert statuses == ["downloading", "installing", "rolled_back"]
    with monkeypatch.context() as context:
        context.setattr(agent.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("Failed request retried automatically"))
        agent.trigger_pending_update(after)
    assert agent.private_json(agent.UPDATE_STATE_FILE)["request"]["request_id"] == descriptor["request_id"]


def test_verified_update_succeeds_only_with_installed_release_identity(control_agent, monkeypatch):
    agent, _, _, _, root = control_agent
    manifest, _, paths, _, calls, units = install_fixture(agent, root, monkeypatch)
    assert agent.apply_update() == 0
    assert paths[0].read_text().startswith("# updated bundle")
    state = agent.private_json(agent.UPDATE_STATE_FILE)
    assert state["status"] == "succeeded" and state["agent_release_id"] == manifest["release_id"]
    assert calls[-1]["payload"]["agent_release_id"] == manifest["release_id"]
    assert units == []  # the verified fixture stands in for the installer's unit operations


@pytest.mark.parametrize("fault", ["checksum", "size", "platform", "path", "symlink"])
def test_unverified_update_is_never_executed(control_agent, monkeypatch, fault):
    agent, _, _, _, root = control_agent
    manifest, _, paths, old_release, _, units = install_fixture(agent, root, monkeypatch)
    original_download = agent.download_release
    def changed_download(server, directory, expected_release):
        value = original_download(server, directory, expected_release)
        path = Path(directory, "lanlens-agent.py")
        if fault in ("checksum", "size"):
            path.write_bytes(b"!" * (path.stat().st_size if fault == "checksum" else path.stat().st_size + 1))
        elif fault == "symlink":
            path.unlink(); path.symlink_to(paths[0])
        else:
            value = copy.deepcopy(value)
            if fault == "platform":
                value["platform"] = "windows"
            else:
                value["files"][0]["path"] = "/different/installer"
            agent.atomic_json(str(Path(directory, "manifest.json")), value)
        return value
    monkeypatch.setattr(agent, "download_release", changed_download)
    monkeypatch.setattr(agent, "run_staged_installer", lambda *_args: pytest.fail("Unverified code was executed"))
    assert agent.apply_update() == 1
    assert paths[0].read_text() == "# previous bundle\n" and agent.private_json(agent.RELEASE_FILE) == old_release
    assert units == []
    assert agent.private_json(agent.UPDATE_STATE_FILE)["status"] == "failed"


def test_pending_terminal_status_retries_without_reinstall_or_secret_leak(control_agent, monkeypatch, caplog):
    agent, _, _, _, root = control_agent
    manifest, descriptor, _, _, _, _ = install_fixture(agent, root, monkeypatch)
    config = agent.load_config()
    monkeypatch.setattr(agent, "request_json", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("old-secret-never-print-12345")))
    agent.record_update_status(config, descriptor, "failed", "download_failed")
    state = agent.private_json(agent.UPDATE_STATE_FILE)
    assert not state["posted"] and state["error_code"] == "download_failed"
    assert "old-secret-never-print-12345" not in caplog.text
    sent = []
    monkeypatch.setattr(agent, "request_json", lambda url, **kwargs: sent.append((url, kwargs)) or {"status": "recorded"})
    agent.retry_update_status(config)
    assert agent.private_json(agent.UPDATE_STATE_FILE)["posted"] and len(sent) == 1
    agent.retry_update_status(config)
    assert len(sent) == 1
    monkeypatch.setattr(agent.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("Terminal request retried"))
    agent.trigger_pending_update(config)


def test_update_state_is_bound_to_origin_and_enrollment(control_agent, monkeypatch):
    agent, _, _, _, root = control_agent
    _, _, _, _, _, _ = install_fixture(agent, root, monkeypatch)
    state = agent.private_json(agent.UPDATE_STATE_FILE)
    state.update({"status": "failed", "posted": False})
    agent.atomic_json(agent.UPDATE_STATE_FILE, state)
    config = agent.load_config()
    config.update({"server_url": "https://new.example.test/lanlens", "agent_id": "new-agent", "pending_update": None})
    monkeypatch.setattr(agent, "request_json", lambda *_args, **_kwargs: pytest.fail("Previous server's update was replayed"))
    monkeypatch.setattr(agent.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("Previous server's update was launched"))
    agent.retry_update_status(config)
    agent.trigger_pending_update(config)
    assert not agent.update_in_progress(config)


def test_prefixed_https_downloads_preserve_base_path_and_send_no_credentials(control_agent, monkeypatch):
    agent, _, _, _, root = control_agent
    contents = {"install.sh": b"#!/usr/bin/env bash\nexit 0\n", "lanlens-agent.py": b"pass\n"}
    manifest = manifest_for(contents)
    urls = []
    def manifest_request(url, **kwargs):
        urls.append(url)
        assert not kwargs.get("credential")
        return manifest
    class Opener:
        def open(self, request, timeout):
            urls.append(request.full_url)
            assert request.get_header("Authorization") is None
            return io.BytesIO(contents[request.full_url.rsplit("/", 1)[1]])
    monkeypatch.setattr(agent, "request_json", manifest_request)
    monkeypatch.setattr(agent.urllib.request, "build_opener", lambda *_args: Opener())
    stage = root / "stage"; stage.mkdir(mode=0o700)
    agent.download_release("https://example.test/lanlens%20tools/", str(stage), manifest["release_id"])
    assert len(urls) == 3 and all(url.startswith("https://example.test/lanlens%20tools/api/agents/linux/") for url in urls)


def test_installer_bootstrap_refuses_tampered_stage_before_code_import(control_agent):
    agent, _, _, _, root = control_agent
    installer = Path(__file__).resolve().parents[1] / "assets/linux_agent/install.sh"
    # Run only the unchanged stage-verification program extracted from the
    # installer. Its input is a real directory, and imported agent code would
    # create a sentinel if a hash/permission check were incorrectly bypassed.
    source = installer.read_text().split('python3 - "$ASSET_DIRECTORY" "$EXPECTED_RELEASE_ID" <<\'PY\'\n', 1)[1].split("\nPY", 1)[0]
    stage = root / "stage"; stage.mkdir(mode=0o700)
    contents = {"install.sh": b"#!/bin/sh\nexit 0\n", "lanlens-agent.py": b"raise RuntimeError('must not execute')\n"}
    manifest = manifest_for(contents)
    for name, value in contents.items():
        (stage / name).write_bytes(value); (stage / name).chmod(0o600)
    agent.atomic_json(str(stage / "manifest.json"), manifest)
    (stage / "lanlens-agent.py").write_bytes(b"tampered\n")
    result = subprocess.run([sys_executable(), "-", str(stage), manifest["release_id"]], input=source, text=True, capture_output=True)
    assert result.returncode != 0 and "unsafe or unverified" in result.stderr


def test_failed_helper_rollback_keeps_last_good_bundle_for_recovery(control_agent, monkeypatch):
    agent, _, _, _, root = control_agent
    _, descriptor, _, _, _, _ = install_fixture(agent, root, monkeypatch, installer_fails=True)
    def unit_failure(*_args, **_kwargs):
        raise OSError("fixture systemd failure")
    monkeypatch.setattr(agent, "systemctl", unit_failure)
    assert agent.apply_update() == 1
    recovery = Path(agent.AGENT_SCRIPT).parent / (".recovery-" + descriptor["request_id"])
    entries = json.loads((recovery / "recovery.json").read_text())
    assert recovery.is_dir() and recovery.stat().st_mode & 0o077 == 0
    assert Path(entries[0]["backup"]).read_text() == "# previous bundle\n"
    assert agent.private_json(agent.UPDATE_STATE_FILE)["error_code"] == "rollback_failed"


def test_manual_installer_exit_trap_preserves_backup_when_restore_or_restart_fails(control_agent):
    _, _, _, _, root = control_agent
    installer = (Path(__file__).resolve().parents[1] / "assets/linux_agent/install.sh").read_text()
    function = "finish_install() {" + installer.split("finish_install() {", 1)[1].split("\ntrap finish_install EXIT", 1)[0]
    backup = root / "previous"; backup.mkdir(mode=0o700)
    (backup / "last-good-agent").write_text("previous bundle")
    script = ("set -euo pipefail\nBACKUP_DIRECTORY=" + shlex.quote(str(backup)) + "\n"
              "ASSET_DIRECTORY=" + shlex.quote(str(root)) + "\nAGENT_WAS_RUNNING=true\nFILES_CHANGED=true\n"
              "python3() { return 1; }\nsystemctl() { return 1; }\n" + function + "\ntrap finish_install EXIT\nexit 7\n")
    result = subprocess.run(["bash", "-c", script], text=True, capture_output=True)
    assert result.returncode == 7 and (backup / "last-good-agent").exists()
    assert "Recovery was incomplete" in result.stderr and str(backup) in result.stderr


def sys_executable():
    import sys
    return sys.executable

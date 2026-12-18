"""Staggered reporting (#196) in the real Linux agent worker."""
import time
import urllib.error

import pytest

from backend.tests.test_linux_agent_control import control_agent, wait_job  # noqa: F401 - shared real-socket fixture


def wait_until(condition, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.01)
    raise AssertionError("Condition was not reached")


def due_now(agent, **changes):
    config = agent.load_config()
    config.update({"next_report_at": time.time() - 1, "last_success_at": time.time() - 3600, **changes})
    agent.save_config(config)


def scripted(agent, monkeypatch, answers):
    """Answer slot requests from a list; every other route uses the fixture."""
    original = agent.request_json
    asked = []

    def network(url, **kwargs):
        if url.endswith("/report-slot"):
            asked.append(kwargs["payload"])
            answer = answers[min(len(asked), len(answers)) - 1]
            if isinstance(answer, Exception):
                raise answer
            return answer
        if url.endswith("/report-slot/release"):
            asked.append({"released": kwargs["payload"]})
            return {"released": True}
        return original(url, **kwargs)
    monkeypatch.setattr(agent, "request_json", network)
    return asked


def reports(calls):
    return [call for call in calls if call["url"].endswith("/report")]


GO = {"decision": "go", "lease_id": "a" * 32, "lease_seconds": 900}


def test_waiting_agent_collects_nothing_stays_idle_and_reports_when_allowed(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    asked = scripted(agent, monkeypatch, [{"decision": "wait", "retry_after_seconds": 5, "position": 7}, GO])
    collected = []
    monkeypatch.setattr(agent, "software", lambda: collected.append(1) or [])
    due_now(agent)
    runtime = start()
    wait_until(lambda: runtime.status()["queue_position"] == 7)
    status = runtime.status()
    # An older updater only accepts idle/syncing/configuring and would roll back.
    assert status["service_state"] == "idle"
    assert agent.wait_for_running(runtime.script_sha256, timeout=1)
    assert not collected and not reports(calls)
    with runtime.condition:
        assert runtime.slot_retry_at > time.time() + 3
        runtime.slot_retry_at = 0
        runtime.condition.notify_all()
    wait_until(lambda: runtime.status()["last_result"] == "succeeded")
    assert len(reports(calls)) == 1 and collected == [1]
    assert [item["reason"] for item in asked] == ["scheduled", "scheduled"]
    assert runtime.status()["queue_position"] is None


def test_random_start_delay_is_drawn_once_and_manual_sync_skips_it(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    asked = scripted(agent, monkeypatch, [GO])
    due_now(agent, reporting={"start_delay_seconds": 600, "max_retry_seconds": 1800})
    monkeypatch.setattr(agent.random, "uniform", lambda low, high: high)
    runtime = start()
    wait_until(lambda: runtime.slot_retry_at > time.time() + 500)
    first = runtime.slot_retry_at
    time.sleep(1.1)
    assert runtime.slot_retry_at == first and not asked
    job = agent.control_request("sync")
    assert wait_job(agent, job["job_id"])["state"] == "succeeded"
    assert [item["reason"] for item in asked] == ["manual"]
    assert len(reports(calls)) == 1


@pytest.mark.parametrize("code", [404, 405])
def test_server_without_queue_is_reported_to_directly(control_agent, monkeypatch, code):
    agent, start, calls, _, _ = control_agent
    scripted(agent, monkeypatch, [urllib.error.HTTPError("https://old.example.test", code, "missing", {}, None)])
    due_now(agent)
    runtime = start()
    wait_until(lambda: runtime.status()["last_result"] == "succeeded")
    assert len(reports(calls)) == 1


def test_unreachable_server_is_retried_with_increasing_delay_without_collecting(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    scripted(agent, monkeypatch, [urllib.error.URLError("down")])
    monkeypatch.setattr(agent.random, "uniform", lambda low, high: 1.0)
    due_now(agent, schedule_mode="weekly", schedule_days=[0, 1, 2, 3, 4, 5, 6], schedule_time="05:00")
    runtime = start()
    delays = []
    for failures in (1, 2, 3):
        wait_until(lambda: runtime.config.get("report_failures") == failures)
        delays.append(round(runtime.slot_retry_at - time.time()))
        with runtime.condition:
            runtime.slot_retry_at = 0
            runtime.condition.notify_all()
    assert delays[0] in (59, 60) and delays[1] in (119, 120) and delays[2] in (239, 240)
    assert not reports(calls)
    assert runtime.status()["last_result"] == "failed"


def test_failed_weekly_report_retries_the_same_day_and_returns_its_slot(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    asked = scripted(agent, monkeypatch, [GO])
    inner = agent.request_json

    def failing(url, **kwargs):
        if url.endswith("/report"):
            raise urllib.error.HTTPError(url, 503, "busy", {}, None)
        return inner(url, **kwargs)
    monkeypatch.setattr(agent, "request_json", failing)
    tomorrow = (time.localtime(time.time() + 86400).tm_wday)
    due_now(agent, schedule_mode="weekly", schedule_days=[tomorrow], schedule_time="05:00")
    runtime = start()
    wait_until(lambda: {"released": {"lease_id": "a" * 32, "result": "failed"}} in asked)
    assert runtime.config["next_report_at"] < time.time() + 90
    assert agent.load_config()["report_failures"] == 1


def test_permanent_refusal_keeps_the_normal_schedule(control_agent, monkeypatch):
    agent, start, _, _, _ = control_agent
    scripted(agent, monkeypatch, [GO])
    inner = agent.request_json

    def refused(url, **kwargs):
        if url.endswith("/report"):
            raise urllib.error.HTTPError(url, 401, "revoked", {}, None)
        return inner(url, **kwargs)
    monkeypatch.setattr(agent, "request_json", refused)
    due_now(agent)
    runtime = start()
    wait_until(lambda: runtime.status()["last_result"] == "failed")
    assert runtime.config["next_report_at"] > time.time() + 3000


def test_delayed_report_does_not_move_a_fixed_schedule(control_agent, monkeypatch):
    agent, start, calls, _, _ = control_agent
    scripted(agent, monkeypatch, [GO])
    due_now(agent, schedule_mode="weekly", schedule_days=[0, 1, 2, 3, 4, 5, 6], schedule_time="05:00",
            schedule_owner="local", next_report_at=time.time() - 2400)
    runtime = start()
    wait_until(lambda: runtime.status()["last_result"] == "succeeded")
    following = time.localtime(runtime.config["next_report_at"] + 1)
    assert (following.tm_hour, following.tm_min) == (5, 0)


def test_reporting_limits_are_bounded_and_removed_by_an_older_server(control_agent):
    agent, start, _, central, _ = control_agent
    runtime = start()
    central["reporting"] = {"start_delay_seconds": 99999, "max_retry_seconds": "600"}
    runtime.refresh_settings()
    assert agent.load_config()["reporting"] == {"start_delay_seconds": 600}
    del central["reporting"]
    runtime.refresh_settings()
    assert "reporting" not in agent.load_config()

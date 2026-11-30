import importlib.util
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "linux_agent", Path(__file__).resolve().parents[1] / "assets/linux_agent/lanlens-agent.py"
)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


def test_agent_executes_argument_vectors_without_shell():
    with patch.object(agent.subprocess, "run") as subprocess_run:
        subprocess_run.return_value.stdout = "result\n"
        assert agent.run(["ip", "addr", "show", "dev", "eth0;unexpected"]) == "result"
        assert subprocess_run.call_args.args[0] == ["ip", "addr", "show", "dev", "eth0;unexpected"]
        assert not subprocess_run.call_args.kwargs.get("shell", False)


def test_agent_software_inventory_preserves_package_fields():
    with patch.object(agent.shutil, "which", return_value="/usr/bin/dpkg-query"), patch.object(
        agent, "run", return_value="package\t1.2\tamd64\n"
    ) as run:
        assert agent.software() == [{"name": "package", "version": "1.2", "architecture": "amd64"}]
        assert run.call_args.args[0][:2] == ["dpkg-query", "-W"]


def test_agent_calculates_next_weekday_schedule_and_falls_back_safely():
    monday_before = datetime(2026, 12, 7, 8, 30)
    assert agent.seconds_until_next_weekly_run([0, 2], "09:00", monday_before) == 30 * 60
    monday_after = datetime(2026, 12, 7, 10, 0)
    assert agent.seconds_until_next_weekly_run([0, 2], "09:00", monday_after) == (2 * 24 - 1) * 60 * 60
    assert agent.normalise_schedule({"schedule_mode": "weekly", "schedule_days": [], "schedule_time": "09:00"})[0] == "interval"


def test_agent_uses_weekly_schedule_after_initial_report():
    config = {"schedule_mode": "weekly", "schedule_days": [0], "schedule_time": "09:00", "interval_minutes": 60}
    assert agent.seconds_until_next_run(config, datetime(2026, 12, 7, 8, 0)) == 60 * 60

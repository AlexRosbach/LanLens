import importlib.util
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

spec = importlib.util.spec_from_file_location(
    "linux_agent", Path(__file__).resolve().parents[1] / "assets/linux_agent/lanlens-agent.py"
)
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


def test_agent_executes_argument_vectors_without_shell():
    assert agent.run([sys.executable, "-c", "import sys; print(sys.argv[1])", "eth0;unexpected"]) == "eth0;unexpected"


def test_agent_bounds_collector_output_and_execution():
    assert agent.run([sys.executable, "-c", "print('x' * 120001)"]) == ""
    assert agent.run([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.05) == ""


def test_agent_software_inventory_preserves_package_fields():
    with patch.object(agent.shutil, "which", side_effect=lambda command: "/usr/bin/dpkg-query" if command == "dpkg-query" else None), patch.object(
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


@pytest.mark.parametrize("now, clock, expected", [
    (datetime(2026, 3, 28, 9), "09:00", 23 * 3600),
    (datetime(2026, 10, 24, 9), "09:00", 25 * 3600),
    (datetime(2026, 3, 29, 1, 55), "02:30", 35 * 60),
    (datetime(2026, 10, 25, 1, 55), "02:30", 35 * 60),
    (datetime(2026, 10, 25, 2, 15, fold=1), "02:30", 7 * 24 * 3600 + 15 * 60),
    (datetime(2026, 10, 25, 1, 15, tzinfo=timezone.utc), "02:30", 7 * 24 * 3600 + 15 * 60),
])
def test_agent_weekly_schedule_handles_dst_without_an_hour_shift_or_duplicate(now, clock, expected):
    try:
        with patch.dict(os.environ, {"TZ": "Europe/Berlin"}):
            time.tzset()
            assert agent.seconds_until_next_weekly_run([6], clock, now) == expected
    finally:
        time.tzset()

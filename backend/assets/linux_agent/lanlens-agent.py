#!/usr/bin/env python3
"""Outbound Linux inventory agent for LanLens."""
import json
import os
import socket
import subprocess
import time
import tempfile
import shlex
import shutil
import urllib.request
from datetime import datetime, timedelta

CONFIG = "/etc/lanlens-agent/agent.json"
MAX_OUTPUT = 128000


def run(command):
    try:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=30, check=False)
        return result.stdout[:MAX_OUTPUT].strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def primary_network():
    for name in os.listdir("/sys/class/net"):
        if name == "lo":
            continue
        try:
            mac = open(f"/sys/class/net/{name}/address").read().strip()
            state = open(f"/sys/class/net/{name}/operstate").read().strip()
            if mac != "00:00:00:00:00:00" and state in ("up", "unknown"):
                ips = []
                for line in run(["ip", "-o", "-4", "addr", "show", "dev", name]).splitlines():
                    fields = line.split()
                    if len(fields) >= 4 and fields[2] == "inet":
                        ips.append(fields[3].split("/", 1)[0])
                return mac, ips
        except OSError:
            continue
    return "", []


def software():
    if shutil.which("dpkg-query"):
        command = ["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Architecture}\n"]
    elif shutil.which("rpm"):
        command = ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"]
    elif shutil.which("apk"):
        command = ["apk", "info", "-v"]
    else:
        return []
    result = []
    for line in run(command).splitlines()[:2000]:
        values = line.split("\t")
        if not values or not values[0]:
            continue
        item = {"name": values[0]}
        if len(values) > 1:
            item["version"] = values[1]
        if len(values) > 2:
            item["architecture"] = values[2]
        result.append(item)
    return result


def findings():
    commands = [
        ("hardware", "vendor", ["cat", "/sys/class/dmi/id/sys_vendor"]),
        ("hardware", "model", ["cat", "/sys/class/dmi/id/product_name"]),
        ("hardware", "serial", ["cat", "/sys/class/dmi/id/product_serial"]),
        ("hardware", "cpu", ["lscpu"]),
        ("hardware", "memory", ["free", "-h"]),
        ("hardware", "physical_memory", ["dmidecode", "-t", "17"]),
        ("hardware", "disks", ["lsblk", "-d", "-o", "NAME,SIZE,TYPE,MODEL"]),
        ("os", "release", ["cat", "/etc/os-release"]),
        ("os", "kernel", ["uname", "-r"]),
        ("os", "hostname", ["hostname", "-f"]),
        ("os", "uptime", ["uptime"]),
        ("service", "systemd_units", ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"]),
        ("container", "docker_containers", ["docker", "ps", "--format", "{{.ID}}\t{{.Image}}\t{{.Names}}\t{{.Status}}"]),
        ("container", "podman_containers", ["podman", "ps", "--format", "{{.ID}}\t{{.Image}}\t{{.Names}}\t{{.Status}}"]),
        ("hypervisor", "kvm_vms", ["virsh", "list", "--all"]),
        ("hypervisor", "proxmox_qemu", ["qm", "list"]),
    ]
    result = []
    for finding_type, key, command in commands:
        value = run(command)
        if key == "hostname" and not value:
            value = socket.gethostname()
        if value:
            result.append({"finding_type": finding_type, "key": key, "value": value, "source": "lanlens_linux_agent"})
    return result


def os_pretty_name():
    # Parse the release file as data rather than sourcing shell code.
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path, encoding="utf-8") as source:
                for line in source:
                    if line.startswith("PRETTY_NAME="):
                        values = shlex.split(line.split("=", 1)[1], comments=False)
                        return " ".join(values) or "Linux"
            return "Linux"
        except (OSError, ValueError):
            continue
    return "Linux"


def save_config(config):
    """Atomically persist locally applied server settings."""
    fd, path = tempfile.mkstemp(dir=os.path.dirname(CONFIG))
    try:
        with os.fdopen(fd, "w") as target:
            json.dump(config, target)
            target.flush()
            os.fsync(target.fileno())
        os.replace(path, CONFIG)
    finally:
        if os.path.exists(path):
            os.unlink(path)


def normalise_schedule(config):
    mode = config.get("schedule_mode", "interval")
    if mode != "weekly":
        return "interval", [], "09:00"
    days = sorted({day for day in config.get("schedule_days", []) if isinstance(day, int) and 0 <= day <= 6})
    schedule_time = config.get("schedule_time", "09:00")
    try:
        datetime.strptime(schedule_time, "%H:%M")
    except (TypeError, ValueError):
        schedule_time = "09:00"
    return ("weekly", days, schedule_time) if days else ("interval", [], "09:00")


def seconds_until_next_weekly_run(days, schedule_time, now=None):
    """Return seconds until the next configured local weekday/time."""
    now = now or datetime.now()
    hour, minute = (int(part) for part in schedule_time.split(":", 1))
    for offset in range(8):
        candidate_day = now.date() + timedelta(days=offset)
        candidate = datetime.combine(candidate_day, datetime.min.time()).replace(hour=hour, minute=minute)
        if candidate.weekday() in days and candidate > now:
            return max(1, int((candidate - now).total_seconds()))
    # Defensive fallback: a valid schedule should always match within a week.
    return 24 * 60 * 60


def seconds_until_next_run(config, now=None):
    mode, days, schedule_time = normalise_schedule(config)
    if mode == "weekly":
        return seconds_until_next_weekly_run(days, schedule_time, now)
    return max(5, min(int(config.get("interval_minutes", 60)), 1440)) * 60


def report(config):
    mac, ips = primary_network()
    if not mac:
        return
    config["sequence"] = int(config.get("sequence", 0)) + 1
    # Persist before sending so a lost acknowledgement cannot replay on restart.
    save_config(config)
    os_info = os_pretty_name()
    payload = {"sequence": config["sequence"], "hostname": socket.gethostname(), "primary_mac": mac,
               "os_info": os_info, "kernel_version": run(["uname", "-r"]), "ip_addresses": ips,
               "software": software(), "findings": findings(), "platform": "linux"}
    request = urllib.request.Request(config["server_url"].rstrip("/") + "/api/agents/report",
        data=json.dumps(payload).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + config["agent_id"] + "." + config["agent_secret"]}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if not 200 <= response.status < 300:
                return
            acknowledgement = json.load(response)
            changed = False
            requested = acknowledgement.get("report_interval_minutes")
            if isinstance(requested, int) and 5 <= requested <= 1440 and requested != config.get("interval_minutes"):
                config["interval_minutes"] = requested
                changed = True
            requested_mode = acknowledgement.get("schedule_mode")
            requested_days = acknowledgement.get("schedule_days")
            requested_time = acknowledgement.get("schedule_time")
            if requested_mode in ("interval", "weekly"):
                candidate = {"schedule_mode": requested_mode, "schedule_days": requested_days, "schedule_time": requested_time}
                mode, days, schedule_time = normalise_schedule(candidate)
                if (mode, days, schedule_time) != normalise_schedule(config):
                    config.update({"schedule_mode": mode, "schedule_days": days, "schedule_time": schedule_time})
                    changed = True
            if changed:
                save_config(config)
    except OSError:
        return


def main():
    with open(CONFIG) as source:
        config = json.load(source)
    while True:
        report(config)
        # The first report happens immediately after installation/startup. Every
        # subsequent report follows either the server-controlled interval or the
        # selected local weekday/time schedule.
        time.sleep(seconds_until_next_run(config))


if __name__ == "__main__":
    main()

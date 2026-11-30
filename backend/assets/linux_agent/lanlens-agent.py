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
import glob
import ipaddress
import logging
from logging.handlers import TimedRotatingFileHandler
import re
import selectors
import signal
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

CONFIG = "/etc/lanlens-agent/agent.json"
LOG_DIR = "/var/log/lanlens-agent"
MAX_OUTPUT = 120000
LOGGER = logging.getLogger("lanlens-agent")


def configure_logging():
    os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
    formatter = logging.Formatter("%(asctime)sZ [%(levelname)s] %(message)s", "%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    handlers = [TimedRotatingFileHandler(os.path.join(LOG_DIR, "agent.log"), when="midnight",
                backupCount=29, utc=True, encoding="utf-8"), logging.StreamHandler()]
    for handler in handlers:
        handler.setFormatter(formatter)
        LOGGER.addHandler(handler)
    LOGGER.setLevel(logging.INFO)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward an enrollment or reporting credential to another origin,
        # or follow an HTTPS-to-HTTP redirect from a reverse proxy.
        raise urllib.error.HTTPError(req.full_url, code, "Redirect refused", headers, fp)


def request_json(url, *, credential=None, payload=None):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("An HTTPS endpoint without credentials, query or fragment is required")
    headers = {"Content-Type": "application/json"}
    if credential:
        headers["Authorization"] = "Bearer " + credential
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(url, data=body, headers=headers,
                                     method="POST" if payload is not None else "GET")
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(request, timeout=30) as response:
        data = response.read(16385)
        if len(data) > 16384:
            raise ValueError("Server response exceeds maximum size")
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError("Invalid server response")
        return result


def run(command, timeout=30):
    """Bound execution time and bytes before buffering collector output."""
    process = None
    completed = False
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        chunks, size = [], 0
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    LOGGER.warning("Collector timed out: %s", os.path.basename(command[0]))
                    return ""
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fileobj.fileno(), min(8192, MAX_OUTPUT - size + 1))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    size += len(chunk)
                    if size > MAX_OUTPUT:
                        LOGGER.warning("Collector output limit exceeded: %s", os.path.basename(command[0]))
                        return ""
                    chunks.append(chunk)
        process.wait(timeout=max(0.01, deadline - time.monotonic()))
        completed = True
        return b"".join(chunks).decode("utf-8", errors="replace").strip() if process.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""
    finally:
        if process is not None:
            if not completed:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
            if process.stdout:
                process.stdout.close()


def normalise_mac(value):
    if not isinstance(value, str):
        return ""
    compact = re.sub(r"[:-]", "", value).upper()
    if not re.fullmatch(r"[0-9A-F]{12}", compact) or compact == "0" * 12 or int(compact[:2], 16) & 1:
        return ""
    return ":".join(compact[pos:pos + 2] for pos in range(0, 12, 2))


def primary_network(enrolled_mac=None):
    enrolled_mac = normalise_mac(enrolled_mac)
    names = sorted(os.listdir("/sys/class/net"))
    # For new enrollment, prefer the default route over Docker/veth interfaces.
    preferred = []
    if not enrolled_mac:
        for family in ("-4", "-6"):
            try:
                routes = json.loads(run(["ip", "-j", family, "route", "show", "default"]) or "[]")
                preferred.extend(route["dev"] for route in sorted(routes, key=lambda route: route.get("metric", 0))
                                 if isinstance(route, dict) and isinstance(route.get("dev"), str))
            except (ValueError, TypeError, KeyError):
                pass
        names = list(dict.fromkeys(preferred + names))
    for name in names:
        if name == "lo":
            continue
        try:
            with open(f"/sys/class/net/{name}/address") as source:
                mac = normalise_mac(source.read().strip())
            with open(f"/sys/class/net/{name}/operstate") as source:
                state = source.read().strip()
            if mac and (mac == enrolled_mac if enrolled_mac else state in ("up", "unknown")):
                ips = []
                for line in run(["ip", "-o", "-4", "addr", "show", "dev", name]).splitlines():
                    fields = line.split()
                    if len(fields) >= 4 and fields[2] == "inet":
                        try:
                            ips.append(str(ipaddress.ip_interface(fields[3]).ip))
                        except ValueError:
                            pass
                return mac, ips
        except OSError:
            continue
    # The enrolled MAC is an identity, not whichever NIC currently carries the
    # HTTPS connection. A temporarily absent adapter must never change identity.
    return enrolled_mac or "", []


def ensure_identity(config):
    existing = normalise_mac(config.get("primary_mac"))
    if existing:
        return existing
    if config.get("primary_mac"):
        raise ValueError("Invalid saved primary MAC")
    identity = request_json(config["server_url"].rstrip("/") + "/api/agents/identity",
                            credential=config["agent_id"] + "." + config["agent_secret"])
    mac = normalise_mac(identity.get("primary_mac"))
    if (identity.get("status") != "active" or identity.get("agent_id") != config["agent_id"]
            or identity.get("platform") != "linux" or not mac):
        raise ValueError("Server did not confirm the saved Linux identity")
    config["primary_mac"] = mac
    config["sequence"] = max(int(config.get("sequence", 0)), int(identity.get("last_sequence", 0)))
    save_config(config)
    LOGGER.info("Migrated the existing enrollment to its server-confirmed network identity")
    return mac


def software():
    if shutil.which("dpkg-query"):
        command = ["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Architecture}\n"]
    elif shutil.which("rpm"):
        command = ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"]
    elif shutil.which("apk"):
        command = ["apk", "info", "-v"]
    else:
        return None
    output = run(command)
    if not output:
        LOGGER.warning("Software collector returned no data; the previous software observation is retained")
        return None
    lines = output.splitlines()
    if len(lines) > 2000:
        LOGGER.warning("Software inventory exceeds 2000 packages; the previous software observation is retained")
        return None
    result = []
    for line in lines:
        values = line.split("\t")
        if not values or not values[0]:
            continue
        item = {"name": values[0]}
        if len(values) == 1:
            match = re.fullmatch(r"(.+?)-(\d[^ ]*-r\d+)", values[0])
            if match:
                item = {"name": match[1], "version": match[2]}
        if len(values) > 1:
            item["version"] = values[1]
        if len(values) > 2:
            item["architecture"] = values[2]
        result.append(item)
    return result


def proxmox_configs(kind):
    """Preserve useful inventory without uploading credentials or raw configs."""
    folder, marker, name_field = ("qemu-server", "VMID", "name") if kind == "qemu" else ("lxc", "CTID", "hostname")
    blocks, size = [], 0
    for path in sorted(glob.glob(f"/etc/pve/{folder}/*.conf"))[:512]:
        identifier = os.path.splitext(os.path.basename(path))[0]
        if not identifier.isdigit():
            continue
        try:
            with open(path, encoding="utf-8") as source:
                raw = source.read(65537)
            if len(raw.encode("utf-8")) > 65536:
                continue
            fields = [f"{marker}:{identifier}"]
            for line in raw.splitlines():
                if line.strip().startswith("["):
                    break
                key, separator, value = line.partition(":")
                if not separator:
                    continue
                if key == name_field:
                    fields.append(f"{key}: {value.strip()[:255]}")
                elif key in {"cores", "sockets", "memory", "swap"} and value.strip().isdigit():
                    fields.append(f"{key}: {value.strip()}")
                elif re.fullmatch(r"net\d+", key):
                    network = []
                    for part in value.split(","):
                        field, _, content = part.strip().partition("=")
                        if field in {"virtio", "e1000", "e1000e", "vmxnet3", "rtl8139", "hwaddr"}:
                            mac = normalise_mac(content)
                            if mac:
                                network.append(field + "=" + mac)
                        elif kind == "lxc" and field == "name" and re.fullmatch(r"[\w.-]{1,32}", content):
                            network.append("name=" + content)
                    if network:
                        fields.append(key + ": " + ",".join(network))
            block = "\n".join(fields) + "\n---"
            size += len(block.encode("utf-8"))
            if size > MAX_OUTPUT:
                LOGGER.warning("Proxmox inventory output limit reached")
                break
            blocks.append(block)
        except (OSError, UnicodeError):
            continue
    return "\n".join(blocks)


def libvirt_guests(deadline):
    guests = []
    names = run(["virsh", "list", "--all", "--name"], timeout=min(10, max(0.1, deadline - time.monotonic())))
    for name in names.splitlines()[:256]:
        if time.monotonic() >= deadline:
            LOGGER.warning("Libvirt inventory collection deadline reached")
            break
        if not name.strip() or name.startswith("-") or len(name) > 255:
            continue
        output = run(["virsh", "domiflist", name], timeout=min(10, max(0.1, deadline - time.monotonic())))
        for line in output.splitlines()[2:]:
            parts = line.split()
            mac = normalise_mac(parts[-1]) if len(parts) >= 5 else ""
            if mac:
                guests.append({"name": name, "mac": mac, "source": "virsh"})
                if len(guests) >= 512:
                    return guests
    return guests


def kubernetes_pods():
    if shutil.which("k3s"):
        command = ["k3s", "kubectl"]
    elif shutil.which("kubectl"):
        command = ["kubectl"]
    else:
        return None
    columns = "NAMESPACE:.metadata.namespace,NAME:.metadata.name,NODE:.spec.nodeName,PHASE:.status.phase,IP:.status.podIP,IMAGES:.spec.containers[*].image"
    raw = run(command + ["get", "pods", "-A", "--no-headers", "-o", "custom-columns=" + columns])
    items = []
    for line in raw.splitlines()[:512]:
        values = line.split()
        if len(values) != 6:
            continue
        namespace, name, node, phase, ip, images = ["" if value == "<none>" else value for value in values]
        items.append({"metadata": {"name": name, "namespace": namespace},
                      "spec": {"nodeName": node, "containers": [{"image": image} for image in images.split(",") if image]},
                      "status": {"phase": phase, "podIP": ip}})
    return {"items": items} if items else None


def findings():
    deadline = time.monotonic() + 180
    container_format = '{"ID":{{json .ID}},"Image":{{json .Image}},"Names":{{json .Names}},"Status":{{json .Status}},"Ports":{{json .Ports}}}'
    docker_info_format = '{"ServerVersion":{{json .ServerVersion}},"OperatingSystem":{{json .OperatingSystem}},"OSType":{{json .OSType}},"Architecture":{{json .Architecture}},"NCPU":{{json .NCPU}},"MemTotal":{{json .MemTotal}},"Containers":{{json .Containers}},"Images":{{json .Images}},"Driver":{{json .Driver}}}'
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
        ("container", "docker_containers", ["docker", "ps", "--format", container_format]),
        ("container", "docker_info", ["docker", "info", "--format", docker_info_format]),
        ("container", "podman_containers", ["podman", "ps", "--format", container_format]),
        ("hypervisor", "kvm_vms", ["virsh", "list", "--all"]),
        ("hypervisor", "proxmox_qemu", ["qm", "list"]),
        ("hypervisor", "proxmox_ct", ["pct", "list"]),
        ("hypervisor", "libvirt_nets", ["virsh", "net-list", "--all"]),
    ]
    result = []
    for finding_type, key, command in commands:
        if time.monotonic() >= deadline:
            LOGGER.warning("Inventory collection deadline reached")
            break
        value = run(command, timeout=min(30, max(0.1, deadline - time.monotonic())))
        if key == "hostname" and not value:
            value = socket.gethostname()
        if value:
            result.append({"finding_type": finding_type, "key": key, "value": value, "source": "lanlens_linux_agent"})
    for key, value in (("proxmox_qemu_configs", proxmox_configs("qemu")),
                       ("proxmox_ct_configs", proxmox_configs("lxc")),
                       ("libvirt_guests", libvirt_guests(deadline))):
        if value:
            result.append({"finding_type": "hypervisor", "key": key, "value": value})
    if time.monotonic() < deadline:
        pods = kubernetes_pods()
        if pods:
            result.append({"finding_type": "container", "key": "k3s_pods", "value": pods})
    bounded = []
    total = 0
    for finding in result:
        size = len(json.dumps(finding["value"], ensure_ascii=False).encode("utf-8"))
        if size > 160000 or total + size > 650000:
            LOGGER.warning("Inventory finding omitted because of output limits: %s", finding["key"])
            continue
        bounded.append(finding)
        total += size
    return bounded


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
    # Convert local wall times through the OS timezone rules before subtracting.
    # Wall-clock subtraction is an hour wrong across a DST transition. fold=0
    # selects the first autumn occurrence and advances a spring gap forward.
    current_timestamp = now.timestamp()
    if now.tzinfo is not None:
        now = now.astimezone()
    hour, minute = (int(part) for part in schedule_time.split(":", 1))
    for offset in range(8):
        candidate_day = now.date() + timedelta(days=offset)
        candidate = datetime.combine(candidate_day, datetime.min.time()).replace(hour=hour, minute=minute)
        delay = candidate.timestamp() - current_timestamp
        if candidate.weekday() in days and delay > 0:
            return max(1, int(delay))
    # Defensive fallback: a valid schedule should always match within a week.
    return 24 * 60 * 60


def seconds_until_next_run(config, now=None):
    mode, days, schedule_time = normalise_schedule(config)
    if mode == "weekly":
        return seconds_until_next_weekly_run(days, schedule_time, now)
    return max(5, min(int(config.get("interval_minutes", 60)), 1440)) * 60


def report(config):
    try:
        mac, ips = primary_network(ensure_identity(config))
        config["sequence"] = int(config.get("sequence", 0)) + 1
        # Persist before sending so a lost acknowledgement cannot replay on restart.
        save_config(config)
        packages = software()
        payload = {"sequence": config["sequence"], "hostname": socket.gethostname(), "primary_mac": mac,
                   "os_info": os_pretty_name(), "kernel_version": run(["uname", "-r"]), "ip_addresses": ips,
                   "software": packages or [], "software_collected": packages is not None,
                   "findings": findings(), "platform": "linux"}
        if len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > 900000:
            LOGGER.error("Inventory exceeds the report size limit; report was not sent")
            return False
        acknowledgement = request_json(config["server_url"].rstrip("/") + "/api/agents/report",
            credential=config["agent_id"] + "." + config["agent_secret"], payload=payload)
        if acknowledgement.get("status") != "accepted":
            raise ValueError("Invalid inventory acknowledgement")
        LOGGER.info("Inventory report accepted; sequence=%s", config["sequence"])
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
        return True
    except urllib.error.HTTPError as error:
        reasons = {401: "registration invalid or revoked; create a new installation command",
                   409: "identity or sequence conflict; inspect the saved enrollment",
                   413: "inventory exceeds the server limit", 422: "inventory validation failed",
                   429: "report rate limited"}
        reason = "redirect refused; check the HTTPS endpoint" if 300 <= error.code < 400 else reasons.get(error.code, "server rejected the request")
        LOGGER.error("HTTP %s: %s", error.code, reason)
        error.close()
    except (OSError, ValueError, KeyError, TypeError) as error:
        # Do not log request objects, raw exceptions, credentials or payloads.
        LOGGER.error("Inventory report failed (%s); check connectivity, trusted CA, configuration and local disk", type(error).__name__)
    return False


def main():
    configure_logging()
    LOGGER.info("Linux inventory agent started")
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

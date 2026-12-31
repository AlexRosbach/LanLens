#!/usr/bin/env python3
"""Outbound Linux inventory agent for LanLens."""
import json
import argparse
import ast
import copy
import fcntl
import getpass
import hashlib
import os
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import tempfile
import uuid
import warnings
from collections import deque
from contextlib import contextmanager
import shlex
import shutil
import glob
import gzip
import ipaddress
import logging
from logging.handlers import TimedRotatingFileHandler
import re
import random
import selectors
import signal
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

CONFIG = "/etc/lanlens-agent/agent.json"
LOG_DIR = "/var/log/lanlens-agent"
RUNTIME_DIR = "/run/lanlens-agent"
CONTROL_SOCKET = RUNTIME_DIR + "/control.sock"
STATUS_FILE = RUNTIME_DIR + "/status.json"
DAEMON_LOCK = RUNTIME_DIR + "/daemon.lock"
SERVICE_NAME = "lanlens-agent.service"
UPDATE_SERVICE_NAME = "lanlens-agent-update.service"
AGENT_SCRIPT = "/opt/lanlens-agent/lanlens-agent.py"
RELEASE_FILE = "/etc/lanlens-agent/release.json"
UPDATE_STATE_FILE = "/etc/lanlens-agent/update.json"
UPDATE_LOCK = "/etc/lanlens-agent/update.lock"
UPDATE_BUNDLE_PATHS = (AGENT_SCRIPT, "/usr/local/bin/lanlens-agent", "/etc/systemd/system/lanlens-agent.service",
                       "/etc/systemd/system/lanlens-agent-update.service", RELEASE_FILE)
AGENT_VERSION = "1.8.1"
AGENT_BUILD = "20261220.0003"
MIN_REPORT_GAP = 31
SETTINGS_POLL_SECONDS = 60
RETRY_BASE_SECONDS = 60
MAX_RETRY_SECONDS = 1800
MAX_CONTROL_BYTES = 16384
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


def server_origin(value):
    """Canonical HTTPS base URL, including an optional reverse-proxy prefix."""
    if not isinstance(value, str) or not value or len(value) > 512 or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("Use an HTTPS server URL without spaces")
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None
            or "?" in value or "#" in value):
        raise ValueError("Use an HTTPS server URL without credentials, query or fragment")
    port = parsed.port  # also rejects malformed or out-of-range ports
    hostname = parsed.hostname.lower()
    if "\\" in hostname or "%" in hostname:
        raise ValueError("Invalid server hostname")
    path = parsed.path
    decoded_path = urllib.parse.unquote(path)
    if ("\\" in decoded_path or re.search(r"%(?![0-9A-Fa-f]{2})", path)
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded_path)
            or any(segment in (".", "..") for segment in decoded_path.split("/"))):
        raise ValueError("Invalid server base path")
    path = urllib.parse.quote(path, safe="/%:@!$&'()*+,;=-._~").rstrip("/")
    hostname = "[" + hostname + "]" if ":" in hostname else hostname.encode("idna").decode("ascii")
    return "https://" + hostname + (":" + str(port) if port and port != 443 else "") + path


def require_root():
    if os.geteuid() != 0:
        raise PermissionError("Run this command with sudo")


def safe_error(error):
    if isinstance(error, urllib.error.HTTPError):
        reason = {401: "registration invalid or revoked", 409: "identity or sequence conflict",
                  413: "inventory too large", 422: "request rejected", 429: "rate limited"}.get(error.code, "request rejected")
        if 300 <= error.code < 400:
            reason = "redirect refused"
        return "HTTP %s: %s" % (error.code, reason)
    if isinstance(error, PermissionError):
        return "permission denied; use sudo and check root-owned files"
    return "%s; check the HTTPS endpoint, trusted CA, configuration and local disk" % type(error).__name__


def credential(config):
    return config["agent_id"] + "." + config["agent_secret"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward an enrollment or reporting credential to another origin,
        # or follow an HTTPS-to-HTTP redirect from a reverse proxy.
        raise urllib.error.HTTPError(req.full_url, code, "Redirect refused", headers, fp)


def tls_context(trust_untrusted_certificate=False):
    """Return the narrowly scoped TLS policy selected for this agent origin."""
    if type(trust_untrusted_certificate) is not bool:
        raise ValueError("Invalid certificate trust setting")
    # This is deliberately request-local: HTTPS, a presented certificate and
    # the configured origin are still mandatory, while redirects stay disabled.
    # nosemgrep: python.lang.security.unverified-ssl-context.unverified-ssl-context -- Explicit per-installation exception for a self-signed certificate.
    return ssl._create_unverified_context() if trust_untrusted_certificate else ssl.create_default_context()


def certificate_trust(config):
    value = config.get("trust_untrusted_certificate", False)
    if type(value) is not bool:
        raise ValueError("Invalid certificate trust setting")
    return value


def request_json(url, *, credential=None, payload=None, trust_untrusted_certificate=False):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or "?" in url or "#" in url:
        raise ValueError("An HTTPS endpoint without credentials, query or fragment is required")
    headers = {"Content-Type": "application/json"}
    if credential:
        headers["Authorization"] = "Bearer " + credential
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(url, data=body, headers=headers,
                                     method="POST" if payload is not None else "GET")
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(
        context=tls_context(trust_untrusted_certificate)))
    with opener.open(request, timeout=30) as response:
        data = response.read(16385)
        if len(data) > 16384:
            raise ValueError("Server response exceeds maximum size")
        result = json.loads(data)
        if not isinstance(result, dict):
            raise ValueError("Invalid server response")
        return result


def run(command, timeout=30, limit=None):
    """Bound execution time and bytes before buffering collector output."""
    limit = MAX_OUTPUT if limit is None else limit
    process = None
    completed = False
    try:
        # The server reads English field names ("Model name", "CPU max MHz").
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   start_new_session=True, env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"})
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
                    chunk = os.read(key.fileobj.fileno(), min(8192, limit - size + 1))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        break
                    size += len(chunk)
                    if size > limit:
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
                            credential=config["agent_id"] + "." + config["agent_secret"],
                            trust_untrusted_certificate=certificate_trust(config))
    mac = normalise_mac(identity.get("primary_mac"))
    if (identity.get("status") != "active" or identity.get("agent_id") != config["agent_id"]
            or identity.get("platform") != "linux" or not mac):
        raise ValueError("Server did not confirm the saved Linux identity")
    config["primary_mac"] = mac
    config["sequence"] = max(int(config.get("sequence", 0)), int(identity.get("last_sequence", 0)))
    save_config(config)
    LOGGER.info("Migrated the existing enrollment to its server-confirmed network identity")
    return mac


def package_software():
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


def docker_software():
    """Represent locally configured Docker container images as applications."""
    if not shutil.which("docker"):
        return []
    output = run(["docker", "ps", "--all", "--format", "{{.Image}}"])
    if not output:
        # Docker is optional; a stopped daemon or denied socket must not affect
        # package inventory or make an otherwise valid agent report fail.
        return []
    result, known = [], set()
    for raw_image in output.splitlines():
        image = raw_image.strip()
        if not image or image == "<none>" or re.fullmatch(r"(?:sha256:)?[0-9a-f]{12,64}", image, re.IGNORECASE):
            continue
        name, separator, version = image.partition("@")
        image_tail = name.rsplit("/", 1)[-1]
        if not separator and ":" in image_tail:
            name, version = name.rsplit(":", 1)
        if not name:
            continue
        key = (name.casefold(), version.casefold())
        if key in known:
            continue
        known.add(key)
        item = {"name": name, "publisher": "Docker image", "architecture": "container"}
        if version:
            item["version"] = version
        result.append(item)
        if len(result) >= 512:
            LOGGER.warning("Docker inventory exceeds 512 distinct images; remaining images are omitted")
            break
    return result


def software():
    packages = package_software()
    containers = docker_software()
    if packages is None:
        return containers or None
    result = packages + containers
    if len(result) > 2000:
        LOGGER.warning("Software inventory exceeds 2000 entries; the previous software observation is retained")
        return None
    return result


APT_HISTORY = "/var/log/apt/history.log"
PATCH_HISTORY_BYTES = 140000
PATCH_RPM_RECORDS = 2500


def patch_history():
    """Raw apt history or rpm install times for the server-side patch history.

    The newest data is kept within the finding size limit. ``None`` means no
    supported source, so the server keeps the previous observation.
    """
    reboot = "\n#lanlens-reboot-required:yes" if os.path.exists("/var/run/reboot-required") else ""
    if os.access(APT_HISTORY, os.R_OK):
        chunks, size = [], 0
        paths = sorted(glob.glob(APT_HISTORY + "*"), key=lambda path: os.stat(path).st_mtime, reverse=True)
        for path in paths:
            try:
                if path.endswith(".gz"):
                    with gzip.open(path, "rb") as handle:
                        data = handle.read(4 * PATCH_HISTORY_BYTES)
                else:
                    with open(path, "rb") as handle:
                        handle.seek(max(0, os.fstat(handle.fileno()).st_size - 4 * PATCH_HISTORY_BYTES))
                        data = handle.read()
            except (OSError, EOFError, ValueError):
                continue
            chunks.append(data)
            size += len(data)
            if size >= PATCH_HISTORY_BYTES:
                break
        text = b"".join(reversed(chunks))[-PATCH_HISTORY_BYTES:].decode("utf-8", errors="replace")
        return "#lanlens-patch-format:apt-history\n" + text + reboot
    if shutil.which("rpm"):
        output = run(["rpm", "-qa", "--qf", "%{INSTALLTIME}\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"],
                     limit=4 * MAX_OUTPUT)
        if not output:
            return None
        lines = [line for line in output.splitlines() if line.split("\t", 1)[0].isdigit()]
        lines.sort(key=lambda line: int(line.split("\t", 1)[0]))
        text = "\n".join(lines[-PATCH_RPM_RECORDS:])
        if len(text) > PATCH_HISTORY_BYTES:
            # Drop the partial first record rather than send a corrupt time.
            text = text[-PATCH_HISTORY_BYTES:].split("\n", 1)[-1]
        return "#lanlens-patch-format:rpm-installtime\n" + text + reboot
    return None


CERTIFICATE_PATHS = (
    "/etc/letsencrypt/live", "/etc/ssl", "/etc/pki/tls/certs", "/etc/pki/nginx", "/etc/nginx", "/etc/apache2",
    "/etc/httpd", "/etc/haproxy", "/etc/caddy", "/etc/traefik", "/etc/postfix", "/etc/dovecot",
    "/etc/ldap", "/etc/openldap", "/etc/mysql", "/etc/postgresql", "/etc/cockpit/ws-certs.d", "/etc/pve/local",
    "/etc/openvpn", "/etc/docker/certs.d", "/etc/kubernetes/pki", "/opt/certs", "/srv/certs",
)
CERTIFICATE_BYTES = 140000
CERTIFICATE_PATTERN = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


def certificates():
    """Public certificates in the usual server directories.

    Only the first certificate block of a file leaves the host, never a
    private key in the same file. Bundles of trusted authorities are skipped.
    """
    lines, size, files = ["#lanlens-certificates"], 0, 0

    def unreadable(error):
        if error.filename and "\n" not in error.filename:
            lines.append("#unreadable:" + error.filename)

    for root in CERTIFICATE_PATHS:
        try:
            if not stat.S_ISDIR(os.stat(root).st_mode):
                continue
        except FileNotFoundError:
            continue
        except OSError:
            lines.append("#unreadable:" + root)
            continue
        if not os.access(root, os.R_OK | os.X_OK):
            lines.append("#unreadable:" + root)
            continue
        for folder, names, entries in os.walk(root, followlinks=True, onerror=unreadable):
            if folder[len(root):].count(os.sep) >= 3:
                names[:] = []
            names[:] = sorted(name for name in names if os.path.join(folder, name) != "/etc/ssl/certs")
            for entry in sorted(entries):
                path = os.path.join(folder, entry)
                if not entry.lower().endswith((".pem", ".crt", ".cer", ".cert")) or "\n" in path:
                    continue
                files += 1
                if files > 400:
                    LOGGER.warning("Certificate collection limit reached")
                    lines.append("#limited")
                    return "\n".join(lines)
                try:
                    info = os.stat(path)
                    if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
                        continue
                    with open(path, encoding="ascii", errors="ignore") as source:
                        blocks = CERTIFICATE_PATTERN.findall(source.read())
                except OSError:
                    lines.append("#unreadable:" + path)
                    continue
                if not 1 <= len(blocks) <= 8:
                    continue
                size += len(blocks[0]) + len(path) + 8
                if size > CERTIFICATE_BYTES:
                    LOGGER.warning("Certificate collection limit reached")
                    lines.append("#limited")
                    return "\n".join(lines)
                lines.extend(("#file:" + path, blocks[0]))
    return "\n".join(lines)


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
    # Last, so the other findings take precedence over the output limits.
    if time.monotonic() < deadline:
        result.append({"finding_type": "certificate", "key": "local_certificates", "value": certificates(),
                       "source": "lanlens_linux_agent"})
        patches = patch_history()
        if patches:
            result.append({"finding_type": "patch", "key": "patch_history", "value": patches,
                           "source": "lanlens_linux_agent"})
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


def atomic_json(path, value, mode=0o600, preserve_previous=False):
    """Durable replace; preserve the prior inode until the directory is synced."""
    directory = os.path.dirname(path)
    fd, temporary = tempfile.mkstemp(prefix=".lanlens-", dir=directory)
    backup = None
    replaced = False
    durable = False
    try:
        with os.fdopen(fd, "w") as target:
            os.fchmod(target.fileno(), mode)
            json.dump(value, target, ensure_ascii=False)
            target.flush()
            os.fsync(target.fileno())
        if preserve_previous and os.path.exists(path):
            backup = temporary + ".previous"
            os.link(path, backup, follow_symlinks=False)
        os.replace(temporary, path)
        replaced = True
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        durable = True
    except Exception:
        if replaced and preserve_previous:
            if backup:
                os.replace(backup, path)
                backup = None
            else:
                os.unlink(path)
        raise
    finally:
        for leftover in (temporary, backup):
            if leftover and os.path.exists(leftover):
                try:
                    os.unlink(leftover)
                except OSError:
                    if not durable:
                        raise
                    LOGGER.warning("A private temporary file could not be removed after a durable save")


def save_config(config):
    atomic_json(CONFIG, config, preserve_previous=True)


def load_config():
    descriptor = os.open(CONFIG, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, encoding="utf-8") as source:
        if os.fstat(source.fileno()).st_size > 65536:
            raise ValueError("Agent configuration is too large")
        config = json.load(source)
    if not isinstance(config, dict):
        raise ValueError("Invalid agent configuration")
    config["server_url"] = server_origin(config.get("server_url"))
    if not isinstance(config.get("agent_id"), str) or not isinstance(config.get("agent_secret"), str):
        raise ValueError("Agent enrollment is missing")
    config.setdefault("schedule_owner", "server")
    config.setdefault("revision", 0)
    config.setdefault("trust_untrusted_certificate", False)
    certificate_trust(config)
    return config


@contextmanager
def config_lock():
    descriptor = os.open(CONFIG + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def normalise_schedule(config):
    mode = config.get("schedule_mode", "interval")
    if mode != "weekly":
        return "interval", [], "09:00"
    raw_days = config.get("schedule_days", [])
    days = sorted({day for day in raw_days if type(day) is int and 0 <= day <= 6}) if isinstance(raw_days, list) else []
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


def checked_schedule(values, from_server=False):
    interval = values.get("report_interval_minutes" if from_server else "interval_minutes", 60)
    mode, days, clock = values.get("schedule_mode", "interval"), values.get("schedule_days", []), values.get("schedule_time")
    if type(interval) is not int or not 5 <= interval <= 1440 or mode not in ("interval", "weekly"):
        raise ValueError("Use an interval of 5–1440 minutes or a weekly schedule")
    if not isinstance(days, list) or len(days) > 7 or any(type(day) is not int or not 0 <= day <= 6 for day in days) or len(set(days)) != len(days):
        raise ValueError("Choose unique weekdays from Monday to Sunday")
    if mode == "weekly" and (not days or not isinstance(clock, str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", clock)):
        raise ValueError("A weekly schedule needs weekdays and a local HH:MM time")
    return {"interval_minutes": interval, "schedule_mode": mode,
            "schedule_days": sorted(days) if mode == "weekly" else [], "schedule_time": clock if mode == "weekly" else None}


def apply_server_schedule(config, response, strict=False):
    required = {"report_interval_minutes", "schedule_mode", "schedule_days", "schedule_time"}
    if not required.issubset(response):
        if strict:
            raise ValueError("Server did not return a complete schedule")
        return False
    schedule = checked_schedule(response, from_server=True)
    before = checked_schedule(config)
    config["server_schedule"] = schedule
    if config.get("schedule_owner", "server") == "server":
        config.update(schedule)
    return checked_schedule(config) != before


def local_timezone():
    configured = os.environ.get("TZ", "").lstrip(":")
    if configured and len(configured) <= 128 and all(ord(char) >= 32 and ord(char) != 127 for char in configured):
        return configured
    try:
        zone = os.path.realpath("/etc/localtime").split("/zoneinfo/", 1)[1]
        if zone and len(zone) <= 128:
            return zone
    except (OSError, IndexError):
        pass
    return datetime.now().astimezone().tzname() or "local"


def utc_text(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") if timestamp else None


def confirmed_identity(config, expected_mac=None):
    identity = request_json(server_origin(config["server_url"]) + "/api/agents/identity",
                            credential=credential(config), trust_untrusted_certificate=certificate_trust(config))
    mac = normalise_mac(identity.get("primary_mac"))
    if (identity.get("status") != "active" or identity.get("agent_id") != config["agent_id"]
            or identity.get("platform") != "linux" or not mac or expected_mac and mac != expected_mac):
        raise ValueError("Server did not confirm the expected Linux identity")
    sequence = identity.get("last_sequence", 0)
    if type(sequence) is not int or sequence < 0:
        raise ValueError("Server returned an invalid sequence")
    return mac, sequence


def prepare_installation(server, token, schedule, update_existing=False, trust_untrusted_certificate=False):
    """Installer entry point; active upgrades retain enrollment and local policy."""
    server = server_origin(server)
    requested = checked_schedule(schedule)
    if type(trust_untrusted_certificate) is not bool:
        raise ValueError("Invalid certificate trust setting")
    with config_lock():
        previous = load_config() if os.path.exists(CONFIG) else None
        if previous:
            trust_untrusted_certificate = trust_untrusted_certificate or certificate_trust(previous)
            if previous["server_url"] != server:
                raise ValueError("Use the running agent settings wizard to change servers")
            try:
                mac, sequence = confirmed_identity(previous, normalise_mac(previous.get("primary_mac")) or None)
            except urllib.error.HTTPError as error:
                if error.code != 401 or update_existing:
                    raise
                error.close()
                if not normalise_mac(previous.get("primary_mac")):
                    raise ValueError("Restore the enrolled primary_mac before recovering this legacy registration")
            else:
                previous["primary_mac"] = mac
                previous["sequence"] = max(int(previous.get("sequence", 0)), sequence)
                save_config(previous)
                return "existing"
        if update_existing:
            raise ValueError("An update requires an existing active enrollment")
        if not isinstance(token, str) or not 20 <= len(token) <= 512:
            raise ValueError("A fresh enrollment token is required")
        marker = request_json(server + "/api/agents/connection", trust_untrusted_certificate=trust_untrusted_certificate)
        if marker.get("service") != "LanLens" or type(marker.get("agent_api")) is not int or marker["agent_api"] != 1:
            raise ValueError("Server did not confirm the LanLens agent API")
        mac, ips = primary_network(previous.get("primary_mac") if previous else None)
        if not mac:
            raise ValueError("No valid network identity found")
        candidate = copy.deepcopy(previous) if previous else {"server_url": server, "platform": "linux", "schedule_owner": "server", **requested}
        candidate["trust_untrusted_certificate"] = trust_untrusted_certificate
        schedule = checked_schedule(candidate)
        enrolled = request_json(server + "/api/agents/enroll", trust_untrusted_certificate=trust_untrusted_certificate, payload={"token": token, "hostname": socket.gethostname(),
            "primary_mac": mac, "ip_addresses": ips, "os_info": os_pretty_name(), "kernel_version": run(["uname", "-r"]),
            "platform": "linux", "report_interval_minutes": schedule["interval_minutes"], "schedule_mode": schedule["schedule_mode"],
            "schedule_days": schedule["schedule_days"], "schedule_time": schedule["schedule_time"]})
        if (not isinstance(enrolled.get("agent_id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", enrolled["agent_id"])
                or not isinstance(enrolled.get("agent_secret"), str) or not re.fullmatch(r"[A-Za-z0-9_.~-]{20,512}", enrolled["agent_secret"])):
            raise ValueError("Server returned invalid enrollment credentials")
        candidate.update({"agent_id": enrolled["agent_id"], "agent_secret": enrolled["agent_secret"], "primary_mac": mac, "sequence": 0})
        try:
            _, candidate["sequence"] = confirmed_identity(candidate, mac)
            for key in ("last_attempt_at", "last_success_at", "last_sent_at", "last_result", "last_error", "next_report_at", "pending_update"):
                candidate.pop(key, None)
            save_config(candidate)
        except Exception:
            try:
                request_json(server + "/api/agents/unenroll", credential=credential(candidate), payload={},
                             trust_untrusted_certificate=certificate_trust(candidate))
            except Exception:
                LOGGER.warning("Unused enrollment could not be revoked; inspect the server registration")
            raise
        return "enrolled"


def report(config, source_hash=None):
    config["report_retryable"] = True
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
        schedule = checked_schedule(config)
        payload.update({"schedule_owner": config.get("schedule_owner", "server"),
                        "effective_report_interval_minutes": schedule["interval_minutes"],
                        "effective_schedule_mode": schedule["schedule_mode"], "effective_schedule_days": schedule["schedule_days"],
                        "effective_schedule_time": schedule["schedule_time"], "schedule_timezone": local_timezone(),
                        **release_info(source_hash), "update_capable": True})
        if len(json.dumps(payload, ensure_ascii=False).encode("utf-8")) > 900000:
            LOGGER.error("Inventory exceeds the report size limit; report was not sent")
            config["last_error"] = "Inventory exceeds the report size limit"
            config["report_retryable"] = False
            return False
        config["last_sent_at"] = time.time()
        save_config(config)
        acknowledgement = request_json(config["server_url"].rstrip("/") + "/api/agents/report",
            credential=config["agent_id"] + "." + config["agent_secret"], payload=payload,
            trust_untrusted_certificate=certificate_trust(config))
        if acknowledgement.get("status") != "accepted":
            raise ValueError("Invalid inventory acknowledgement")
        LOGGER.info("Inventory report accepted; sequence=%s", config["sequence"])
        config["last_report_release_id"] = payload.get("agent_release_id")
        apply_server_schedule(config, acknowledgement)
        remember_update(config, acknowledgement)
        config["last_error"] = None
        save_config(config)
        return True
    except urllib.error.HTTPError as error:
        reasons = {401: "registration invalid or revoked; create a new installation command",
                   409: "identity or sequence conflict; inspect the saved enrollment",
                   413: "inventory exceeds the server limit", 422: "inventory validation failed",
                   429: "report rate limited"}
        reason = "redirect refused; check the HTTPS endpoint" if 300 <= error.code < 400 else reasons.get(error.code, "server rejected the request")
        LOGGER.error("HTTP %s: %s", error.code, reason)
        config["report_retryable"] = retryable_status(error.code)
        config["last_error"] = "HTTP %s: %s" % (error.code, reason)
        error.close()
    except (OSError, ValueError, KeyError, TypeError) as error:
        # Do not log request objects, raw exceptions, credentials or payloads.
        LOGGER.error("Inventory report failed (%s); check connectivity, trusted CA, configuration and local disk", type(error).__name__)
        config["last_error"] = safe_error(error)
    return False


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def private_json(path, default=None):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return default
    with os.fdopen(descriptor, encoding="utf-8") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError("Invalid local metadata")
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError("Invalid local metadata")
    return value


def release_info(source_hash=None):
    result = {"agent_version": AGENT_VERSION, "agent_build": AGENT_BUILD}
    try:
        release = private_json(RELEASE_FILE, {})
    except (OSError, ValueError):
        LOGGER.warning("Release metadata unavailable; the installed release identity is unknown")
        return result
    if source_hash is not None and release.get("script_sha256") != source_hash:
        # A previous installation's metadata must not label a newly started
        # process before its verified installer has completed the handover.
        return result
    for source, target in (("version", "agent_version"), ("build", "agent_build")):
        value = release.get(source)
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", value):
            result[target] = value
    if isinstance(release.get("release_id"), str) and re.fullmatch(r"[a-f0-9]{64}", release["release_id"]):
        result["agent_release_id"] = release["release_id"]
    return result


def checked_update(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid update request")
    if (not re.fullmatch(r"[a-f0-9]{32}", str(value.get("request_id", "")))
            or not re.fullmatch(r"[a-f0-9]{64}", str(value.get("release_id", "")))
            or value.get("manifest_path") != "/api/agents/linux/manifest"
            or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", value[key]) for key in ("version", "build"))):
        raise ValueError("Unsupported update request")
    return {key: value[key] for key in ("request_id", "release_id", "manifest_path", "version", "build")}


def remember_update(config, response):
    if "update" not in response:
        return
    config["pending_update"] = checked_update(response["update"]) if response["update"] is not None else None


def remember_reporting(config, response):
    """Store the server's timing limits. Older servers do not send any."""
    policy = response.get("reporting")
    if not isinstance(policy, dict):
        config.pop("reporting", None)
        return
    limits = {"start_delay_seconds": 600, "max_retry_seconds": 14400}
    config["reporting"] = {key: min(limit, max(0, policy[key])) for key, limit in limits.items() if type(policy.get(key)) is int}


def report_retry_delay(config):
    """Increasing, slightly random delay, so a fleet does not retry in step."""
    failures = min(10, max(1, int(config.get("report_failures", 1))))
    longest = (config.get("reporting") or {}).get("max_retry_seconds") or MAX_RETRY_SECONDS
    return max(MIN_REPORT_GAP, min(longest, RETRY_BASE_SECONDS * 2 ** (failures - 1)) * random.uniform(0.8, 1.2))


def retryable_status(code):
    return code in (408, 429) or code >= 500


@contextmanager
def update_state_lock():
    descriptor = os.open(UPDATE_STATE_FILE + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def update_in_progress(config=None):
    state = private_json(UPDATE_STATE_FILE, {})
    if config and (state.get("server_url") != config["server_url"] or state.get("agent_id") != config["agent_id"]):
        return False
    return state.get("status") in ("queued", "downloading", "installing")


def record_update_status(config, descriptor, status, error_code=None):
    state = {"request": descriptor, "server_url": config["server_url"], "agent_id": config["agent_id"],
             "status": status, "error_code": error_code, "posted": False, "updated_at": time.time(),
             "updater_pid": os.getpid(), "process_stamp": process_stamp(os.getpid()), **release_info()}
    with update_state_lock():
        atomic_json(UPDATE_STATE_FILE, state, preserve_previous=True)
    retry_update_status(config)


def retry_update_status(config):
    state = private_json(UPDATE_STATE_FILE, {})
    if (state.get("posted") or state.get("status") not in ("downloading", "installing", "succeeded", "failed", "rolled_back")
            or state.get("server_url") != config["server_url"] or state.get("agent_id") != config["agent_id"]):
        return
    payload = {"request_id": state["request"]["request_id"], "status": state["status"]}
    for key in ("error_code", "agent_version", "agent_build", "agent_release_id"):
        if state.get(key) is not None:
            payload[key] = state[key]
    try:
        response = request_json(config["server_url"] + "/api/agents/update-status", credential=credential(config), payload=payload,
                                trust_untrusted_certificate=certificate_trust(config))
        if response.get("status") != "recorded":
            raise ValueError("Invalid update status acknowledgement")
        with update_state_lock():
            current = private_json(UPDATE_STATE_FILE, {})
            if (current.get("request") == state.get("request") and current.get("status") == state["status"]
                    and current.get("updated_at") == state["updated_at"]):
                current["posted"] = True
                atomic_json(UPDATE_STATE_FILE, current, preserve_previous=True)
    except Exception as error:
        LOGGER.warning("Update status is saved locally and will be retried: %s", safe_error(error))


def trigger_pending_update(config):
    state = private_json(UPDATE_STATE_FILE, {})
    if state.get("server_url") != config["server_url"] or state.get("agent_id") != config["agent_id"]:
        state = {}
    if state.get("status") in ("queued", "downloading", "installing"):
        alive = state.get("process_stamp") and process_stamp(state.get("updater_pid")) == state["process_stamp"]
        if not alive and time.time() - state.get("updated_at", 0) > 120:
            record_update_status(config, checked_update(state["request"]), "failed", "interrupted")
        else:
            return
    pending = config.get("pending_update")
    if not pending:
        return
    descriptor = checked_update(pending)
    state = private_json(UPDATE_STATE_FILE, {})
    if (state.get("server_url") == config["server_url"] and state.get("agent_id") == config["agent_id"]
            and state.get("request", {}).get("request_id") == descriptor["request_id"]):
        return  # Failed/interrupted requests need a new explicit server request.
    if release_info().get("agent_release_id") == descriptor["release_id"]:
        record_update_status(config, descriptor, "succeeded")
        return
    queued = {"request": descriptor, "server_url": config["server_url"], "agent_id": config["agent_id"],
              "status": "queued", "updated_at": time.time(), "posted": False}
    with update_state_lock():
        atomic_json(UPDATE_STATE_FILE, queued, preserve_previous=True)
    try:
        subprocess.run(["systemctl", "start", "--no-block", UPDATE_SERVICE_NAME], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        LOGGER.info("Central update queued for the dedicated systemd update service")
    except (OSError, subprocess.SubprocessError):
        record_update_status(config, descriptor, "failed", "unsupported")


def checked_manifest(value, expected_release=None):
    if (not isinstance(value, dict) or type(value.get("protocol")) is not int or value["protocol"] != 1
            or value.get("platform") != "linux" or not isinstance(value.get("files"), list)
            or len(value["files"]) != 2 or any(not isinstance(value.get(key), str) or not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", value[key]) for key in ("version", "build"))):
        raise ValueError("Unsupported Linux release manifest")
    names = set()
    for item in value["files"]:
        if (not isinstance(item, dict) or item.get("name") not in ("install.sh", "lanlens-agent.py") or item["name"] in names
                or set(item) != {"name", "path", "sha256", "size"}
                or item["path"] != "/api/agents/linux/" + item["name"]
                or not isinstance(item["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
                or type(item["size"]) is not int or not 1 <= item["size"] <= 8 * 1024 * 1024):
            raise ValueError("Release manifest contains an invalid asset")
        names.add(item["name"])
    identity = json.dumps({"version": value["version"], "files": value["files"]}, sort_keys=True, separators=(",", ":"))
    calculated = hashlib.sha256(identity.encode()).hexdigest()
    if value.get("release_id") != calculated or expected_release and calculated != expected_release:
        raise ValueError("Release identity does not match the requested bundle")
    return value


def verify_release_directory(directory, expected_release=None):
    info = os.lstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Release staging must be a private root-owned directory")
    manifest = checked_manifest(private_json(os.path.join(directory, "manifest.json")), expected_release)
    for item in manifest["files"]:
        path = os.path.join(directory, item["name"])
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size != item["size"]:
                raise ValueError("Unsafe or incomplete staged asset")
            if hashlib.sha256(source.read(item["size"] + 1)).hexdigest() != item["sha256"]:
                raise ValueError("Staged asset checksum mismatch")
    with open(os.path.join(directory, "lanlens-agent.py"), encoding="utf-8") as source:
        ast.parse(source.read())
    subprocess.run(["bash", "-n", os.path.join(directory, "install.sh")], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    return manifest


def download_release(server, directory, expected_release=None, trust_untrusted_certificate=False):
    server = server_origin(server)
    manifest = checked_manifest(request_json(server + "/api/agents/linux/manifest",
                                              trust_untrusted_certificate=trust_untrusted_certificate), expected_release)
    for item in manifest["files"]:
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(
            context=tls_context(trust_untrusted_certificate)))
        request = urllib.request.Request(server + item["path"], method="GET")
        descriptor = os.open(os.path.join(directory, item["name"]), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as target, opener.open(request, timeout=30) as response:
            total = 0
            while True:
                block = response.read(min(65536, item["size"] + 1 - total))
                if not block:
                    break
                total += len(block)
                if total > item["size"]:
                    raise ValueError("Release asset exceeds its advertised size")
                target.write(block)
            if total != item["size"]:
                raise ValueError("Release asset is incomplete")
            target.flush()
            os.fsync(target.fileno())
    atomic_json(os.path.join(directory, "manifest.json"), manifest)
    return verify_release_directory(directory, expected_release)


def backup_bundle(directory):
    backups = []
    for index, path in enumerate(UPDATE_BUNDLE_PATHS):
        entry = {"path": path, "backup": None, "mode": None}
        if os.path.lexists(path):
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(descriptor, "rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_size > 8 * 1024 * 1024:
                    raise PermissionError("Installed agent files must be owned and writable only by root")
                entry.update({"backup": os.path.join(directory, "backup-%s" % index), "mode": stat.S_IMODE(info.st_mode)})
                with open(entry["backup"], "xb") as target:
                    os.chmod(entry["backup"], 0o600)
                    shutil.copyfileobj(source, target)
                    target.flush()
                    os.fsync(target.fileno())
        backups.append(entry)
    return backups


def restore_bundle(backups):
    for entry in backups:
        path = entry["path"]
        if entry["backup"] is None:
            if os.path.lexists(path):
                os.unlink(path)
            continue
        descriptor, temporary = tempfile.mkstemp(prefix=".rollback-", dir=os.path.dirname(path))
        try:
            with os.fdopen(descriptor, "wb") as target, open(entry["backup"], "rb") as source:
                shutil.copyfileobj(source, target)
                os.fchmod(target.fileno(), entry["mode"])
                target.flush()
                os.fsync(target.fileno())
            os.replace(temporary, path)
            directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


def systemctl(*arguments, timeout=360):
    subprocess.run(["systemctl", *arguments], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)


def wait_for_running(script_hash, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status = control_request("status")
            if status.get("service_state") in ("idle", "syncing", "configuring") and status.get("script_sha256") == script_hash:
                return True
        except (OSError, ControlError, ValueError):
            pass
        time.sleep(0.5)
    return False


def run_staged_installer(directory, config, manifest):
    command = ["bash", os.path.join(directory, "install.sh"), "--server-url", config["server_url"],
               "--update-existing", "--asset-directory", directory, "--expected-release-id", manifest["release_id"]]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        code = process.wait(timeout=420)
        if code:
            raise subprocess.CalledProcessError(code, command)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        raise


def apply_update():
    require_root()
    descriptor_fd = os.open(UPDATE_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    directory = None
    retain_directory = False
    try:
        try:
            fcntl.flock(descriptor_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        with config_lock():
            config = load_config()
        state = private_json(UPDATE_STATE_FILE, {})
        if state.get("status") != "queued":
            return 0
        descriptor = checked_update(state["request"])
        if state.get("server_url") != config["server_url"] or state.get("agent_id") != config["agent_id"]:
            state.update({"status": "failed", "error_code": "configuration_failed", "posted": False})
            with update_state_lock():
                atomic_json(UPDATE_STATE_FILE, state, preserve_previous=True)
            return 1
        record_update_status(config, descriptor, "downloading")
        directory = tempfile.mkdtemp(prefix=".update-", dir=os.path.dirname(AGENT_SCRIPT))
        try:
            os.chmod(directory, 0o700)
            try:
                manifest = download_release(config["server_url"], directory, descriptor["release_id"],
                                            certificate_trust(config))
                # Revalidate immediately before execution, including root
                # ownership, symlinks, fixed names, hashes, sizes and platform.
                verify_release_directory(directory, descriptor["release_id"])
                backups = backup_bundle(directory)
                previous_hash = file_sha256(AGENT_SCRIPT)
            except Exception as error:
                code = "verification_failed" if isinstance(error, (ValueError, SyntaxError, PermissionError, subprocess.SubprocessError)) else "download_failed"
                record_update_status(config, descriptor, "failed", code)
                LOGGER.error("Agent update refused before installation: %s", code)
                return 1
            record_update_status(config, descriptor, "installing")
            expected_hash = next(item["sha256"] for item in manifest["files"] if item["name"] == "lanlens-agent.py")
            failure = "install_failed"
            try:
                run_staged_installer(directory, config, manifest)
                failure = "restart_failed"
                if not wait_for_running(expected_hash):
                    raise RuntimeError("Updated daemon did not become ready")
                failure = "configuration_failed"
                if release_info().get("agent_release_id") != manifest["release_id"]:
                    raise RuntimeError("Release metadata was not committed")
            except Exception:
                try:
                    systemctl("stop", SERVICE_NAME)
                    restore_bundle(backups)
                    systemctl("daemon-reload", timeout=30)
                    systemctl("start", SERVICE_NAME, timeout=60)
                    if not wait_for_running(previous_hash):
                        raise RuntimeError("Previous daemon did not become ready")
                except Exception:
                    retain_directory = True
                    recovery = os.path.join(os.path.dirname(AGENT_SCRIPT), ".recovery-" + descriptor["request_id"])
                    try:
                        previous_directory = directory
                        os.rename(directory, recovery)
                        directory = recovery
                        for entry in backups:
                            if entry["backup"]:
                                entry["backup"] = os.path.join(directory, os.path.relpath(entry["backup"], previous_directory))
                    except OSError:
                        pass  # retain the original private directory if it cannot be renamed
                    atomic_json(os.path.join(directory, "recovery.json"), backups)
                    record_update_status(config, descriptor, "failed", "rollback_failed")
                    LOGGER.error("Agent update and rollback failed; recovery files retained at %s", directory)
                    return 1
                record_update_status(config, descriptor, "rolled_back", failure)
                LOGGER.error("Agent update failed; the previous bundle was restored and restarted")
                return 1
            record_update_status(config, descriptor, "succeeded")
            LOGGER.info("Central agent update installed and daemon readiness verified")
            return 0
        finally:
            if directory and not retain_directory:
                try:
                    shutil.rmtree(directory)
                except OSError:
                    LOGGER.warning("Unused private update staging files could not be removed")
    finally:
        os.close(descriptor_fd)


def redacted_config(config):
    return {"server_url": config["server_url"], "schedule_owner": config.get("schedule_owner", "server"),
            "revision": config.get("revision", 0), **checked_schedule(config)}


def next_scheduled_at(config, now=None):
    now = time.time() if now is None else now
    return now + seconds_until_next_run(config, datetime.fromtimestamp(now))


def report_not_before(config):
    # Collection may take several minutes. Rate limits start at transmission /
    # acceptance, not at the earlier start of that collection.
    return max(config.get(key, 0) or 0 for key in ("last_attempt_at", "last_sent_at", "last_success_at")) + MIN_REPORT_GAP


def process_stamp(pid):
    try:
        with open("/proc/%s/stat" % pid, encoding="ascii") as source:
            # comm can contain spaces and parentheses; the fields after its
            # final ')' start at field 3. starttime is field 22.
            return source.read(4096).rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def peer_uid(connection):
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]


def read_message(connection):
    data = bytearray()
    while b"\n" not in data:
        part = connection.recv(min(4096, MAX_CONTROL_BYTES + 1 - len(data)))
        if not part:
            raise ValueError("Incomplete control message")
        data.extend(part)
        if len(data) > MAX_CONTROL_BYTES:
            raise ValueError("Control message exceeds the limit")
    value = json.loads(data.split(b"\n", 1)[0])
    if not isinstance(value, dict):
        raise ValueError("Invalid control message")
    return value


class ControlError(Exception):
    pass


def control_request(command, **values):
    message = json.dumps({"command": command, **values}, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(message) > MAX_CONTROL_BYTES:
        raise ControlError("Settings exceed the control message limit")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(600 if command == "configure" else 10)
        connection.connect(CONTROL_SOCKET)
        connection.sendall(message)
        response = read_message(connection)
    if not response.get("ok"):
        raise ControlError(response.get("error", "Agent rejected the command"))
    return response["result"]


class AgentRuntime:
    """One report worker and a root-only control socket; no service restarts for sync/settings."""

    def __init__(self):
        self.config = load_config()
        self.condition = threading.Condition()
        self.operation_lock = threading.Lock()
        self.stopping = threading.Event()
        self.state = "idle"
        self.jobs = {}
        self.pending_job = None
        self.active_job = None
        self.handlers = []
        self.client_slots = threading.BoundedSemaphore(8)
        self.listener = None
        self.socket_bound = False
        self.daemon_lock = None
        self.worker = None
        self.server = None
        self.started_at = time.time()
        self.script_sha256 = file_sha256(__file__)
        # Waiting for a report slot is deliberately not a service state: an
        # older updater only accepts the states it knows and would roll back.
        self.slot_key = None
        self.slot_retry_at = 0
        self.slot_position = None
        self.lease = None

    def status(self):
        with self.condition:
            config = copy.deepcopy(self.config)
            active = self.active_job
            pending = self.pending_job
            state = self.state
            position = self.slot_position
            slot_retry_at = self.slot_retry_at
        due = config.get("next_report_at")
        if pending:
            due = min(due or time.time(), time.time())
        if due is not None:
            if due <= time.time():
                due = max(due, slot_retry_at)
            due = max(due, report_not_before(config))
        return {**redacted_config(config), **release_info(self.script_sha256), "pid": os.getpid(), "process_stamp": process_stamp(os.getpid()),
                "service_state": state, "started_at": utc_text(self.started_at), "updated_at": utc_text(time.time()),
                "hostname": socket.gethostname(), "timezone": local_timezone(), "script_sha256": self.script_sha256,
                "last_attempt_at": utc_text(config.get("last_attempt_at")), "last_success_at": utc_text(config.get("last_success_at")),
                "last_result": config.get("last_result"), "last_error": config.get("last_error"),
                "next_sync_at": None if active else utc_text(due), "active_job": active, "queued_job": pending,
                "queue_position": None if active else position}

    def publish(self, strict=False):
        value = self.status()
        try:
            atomic_json(STATUS_FILE, value, mode=0o644)
        except OSError:
            if strict:
                raise
            LOGGER.error("Could not publish local status; check the runtime directory")
        return value

    def start(self):
        require_root()
        os.makedirs(RUNTIME_DIR, mode=0o755, exist_ok=True)
        directory = os.lstat(RUNTIME_DIR)
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid():
            raise PermissionError("Runtime directory must be owned by root")
        os.chmod(RUNTIME_DIR, 0o755)
        self.daemon_lock = os.open(DAEMON_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.daemon_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.daemon_lock)
            self.daemon_lock = None
            raise ControlError("The agent daemon is already running") from None
        try:
            with config_lock():
                self.config = load_config()
                self.config.update(checked_schedule(self.config))
                if self.config.get("schedule_owner") not in ("server", "local"):
                    raise ValueError("Invalid schedule owner")
                if not isinstance(self.config.get("next_report_at"), (int, float)):
                    self.config["next_report_at"] = time.time()
                if self.config.get("last_result") == "running":
                    self.config["last_result"] = "interrupted"
                    self.config["last_error"] = "The previous synchronization was interrupted; the next attempt remains scheduled"
                save_config(self.config)
            if os.path.lexists(CONTROL_SOCKET):
                info = os.lstat(CONTROL_SOCKET)
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
                    raise PermissionError("Refusing an unsafe control socket")
                os.unlink(CONTROL_SOCKET)
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.bind(CONTROL_SOCKET)
            self.socket_bound = True
            os.chmod(CONTROL_SOCKET, 0o600)
            self.listener.listen(8)
            self.listener.settimeout(0.5)
            self.publish(strict=True)
            self.worker = threading.Thread(target=self._work_loop, name="lanlens-report", daemon=True)
            self.server = threading.Thread(target=self._serve, name="lanlens-control", daemon=True)
            self.worker.start()
            self.server.start()
            LOGGER.info("Linux inventory agent started; control socket ready")
        except Exception:
            self.stop()
            raise

    def request_stop(self):
        self.stopping.set()
        with self.condition:
            self.condition.notify_all()

    def stop(self):
        self.request_stop()
        if self.listener:
            self.listener.close()
        if self.server and self.server is not threading.current_thread():
            self.server.join()
        # Snapshot handlers only after accept has stopped; a last accepted
        # settings transaction must finish before releasing the process lock.
        for thread in (self.worker, *self.handlers):
            if thread and thread is not threading.current_thread():
                thread.join()
        if self.daemon_lock is not None:
            self.state = "stopped"
            try:
                self.publish()
            except OSError:
                LOGGER.error("Could not publish final agent status")
            if self.socket_bound and os.path.exists(CONTROL_SOCKET):
                os.unlink(CONTROL_SOCKET)
                self.socket_bound = False
            os.close(self.daemon_lock)
            self.daemon_lock = None

    def _serve(self):
        while not self.stopping.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.client_slots.acquire(blocking=False):
                connection.close()
                continue
            thread = threading.Thread(target=self._handle, args=(connection,), daemon=True)
            self.handlers = [item for item in self.handlers if item.is_alive()]
            self.handlers.append(thread)
            thread.start()

    def _handle(self, connection):
        try:
            with connection:
                connection.settimeout(10)
                try:
                    if peer_uid(connection) != 0:
                        raise ControlError("Root privileges are required")
                    request = read_message(connection)
                    command = request.get("command")
                    if command == "status":
                        result = self.publish()
                    elif command == "config":
                        with self.condition:
                            result = redacted_config(self.config)
                    elif command == "sync":
                        result = self.queue_sync()
                    elif command == "job":
                        with self.condition:
                            result = copy.deepcopy(self.jobs.get(request.get("job_id")))
                        if result is None:
                            raise ControlError("Sync job is unknown; inspect status and logs")
                    elif command == "configure":
                        result = self.configure(request.get("settings"), request.get("revision"), request.get("enrollment_token"))
                    else:
                        raise ControlError("Unknown control command")
                    response = {"ok": True, "result": result}
                except ControlError as error:
                    response = {"ok": False, "error": str(error)}
                except Exception as error:
                    LOGGER.warning("Control command failed: %s", safe_error(error))
                    response = {"ok": False, "error": safe_error(error)}
                connection.sendall(json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n")
        except OSError:
            pass
        finally:
            self.client_slots.release()

    def queue_sync(self):
        with self.condition:
            job_id = self.active_job or self.pending_job
            if job_id:
                return copy.deepcopy(self.jobs[job_id])
            if self.stopping.is_set():
                raise ControlError("Agent is stopping")
            job_id = uuid.uuid4().hex
            self.jobs[job_id] = {"job_id": job_id, "state": "queued", "reason": "manual",
                                 "not_before": utc_text(max(time.time(), report_not_before(self.config)))}
            self.pending_job = job_id
            self.condition.notify_all()
        self.publish()
        return copy.deepcopy(self.jobs[job_id])

    def _slot_gate(self, now):
        """Earliest time to ask for a slot; each due time gets one random delay."""
        key = self.pending_job or self.config.get("next_report_at")
        if key != self.slot_key:
            delay = 0 if self.pending_job else (self.config.get("reporting") or {}).get("start_delay_seconds", 0)
            self.slot_key, self.slot_position = key, None
            self.slot_retry_at = now + random.uniform(0, delay) if delay else 0
        return self.slot_retry_at

    def _request_slot(self):
        """Ask LanLens before collecting. True means start now."""
        with self.condition:
            config = copy.deepcopy(self.config)
            manual = bool(self.pending_job)
        if manual:
            reason = "manual"
        elif config.get("report_failures"):
            reason = "retry"
        elif not config.get("last_success_at"):
            reason = "initial"
        else:
            reason = "scheduled"
        self.lease = None
        try:
            addresses = primary_network(normalise_mac(config.get("primary_mac")))[1]
        except Exception:
            addresses = []
        try:
            answer = request_json(config["server_url"] + "/api/agents/report-slot", credential=credential(config),
                                  payload={"reason": reason, "ip_addresses": addresses},
                                  trust_untrusted_certificate=certificate_trust(config))
            decision = answer.get("decision")
            if decision not in ("go", "wait"):
                raise ValueError("Invalid report slot answer")
        except Exception as error:
            code = error.code if isinstance(error, urllib.error.HTTPError) else None
            if code is not None:
                error.close()
                if not retryable_status(code):
                    # 404/405: the server does not stagger reports yet. Other
                    # refusals are explained precisely by the report itself.
                    return True
            if manual:
                return True  # give the waiting person the real result now
            with self.condition:
                self.config["report_failures"] = int(self.config.get("report_failures", 0)) + 1
                self.config["last_error"] = safe_error(error)
                self.config["last_result"] = "failed"
                delay = report_retry_delay(self.config)
                self.slot_retry_at, self.slot_position = time.time() + delay, None
            LOGGER.warning("LanLens did not answer the report request (%s); next attempt in %d seconds", safe_error(error), delay)
            self.publish()
            return False
        if decision == "go":
            lease_id = answer.get("lease_id")
            if isinstance(lease_id, str) and re.fullmatch(r"[0-9a-f]{32}", lease_id):
                self.lease = (lease_id, config)
            return True
        retry = answer.get("retry_after_seconds")
        position = answer.get("position")
        retry = min(3600, max(5, retry)) if type(retry) is int else 300
        with self.condition:
            self.slot_retry_at = time.time() + retry
            self.slot_position = position if type(position) is int and position > 0 else None
        LOGGER.info("Report queued by LanLens; position %s, asking again in %s seconds", position, retry)
        self.publish()
        return False

    def _release_slot(self, result):
        lease, self.lease = self.lease, None
        if lease is None:
            return
        lease_id, config = lease
        try:
            request_json(config["server_url"] + "/api/agents/report-slot/release", credential=credential(config),
                         payload={"lease_id": lease_id, "result": result}, trust_untrusted_certificate=certificate_trust(config))
        except Exception as error:
            LOGGER.warning("Report slot could not be returned; it expires automatically: %s", safe_error(error))

    def _work_loop(self):
        refresh_at = time.monotonic() + SETTINGS_POLL_SECONDS
        while not self.stopping.is_set():
            job_id = None
            with self.condition:
                now = time.time()
                due = self.pending_job or now >= self.config.get("next_report_at", now)
                ready = bool(due) and now >= max(report_not_before(self.config), self._slot_gate(now))
                if not ready and time.monotonic() < refresh_at:
                    self.condition.wait(timeout=min(1, max(0.05, refresh_at - time.monotonic())))
                    continue
            if ready and self._request_slot():
                with self.condition:
                    job_id = self.pending_job or uuid.uuid4().hex
                    self.jobs.setdefault(job_id, {"job_id": job_id, "state": "queued", "reason": "scheduled"})
                    self.pending_job = None
                    self.active_job = job_id  # reserve it before releasing the condition; concurrent callers join it
                    self.slot_key = self.slot_position = None
            if job_id:
                try:
                    self._run_job(job_id)
                except Exception as error:
                    with self.condition:
                        self.jobs[job_id].update({"state": "failed", "error": safe_error(error)})
                        self.active_job = None
                        self.state = "idle"
                        self.config["next_report_at"] = next_scheduled_at(self.config)
                    LOGGER.error("Sync worker failed safely: %s", safe_error(error))
                    self.publish()
                state = self.jobs[job_id]["state"]
                if state == "succeeded":
                    self.lease = None  # the accepted report already freed it
                else:
                    self._release_slot("cancelled" if state == "cancelled" else "failed")
            elif time.monotonic() >= refresh_at:
                self.refresh_settings()
                refresh_at = time.monotonic() + SETTINGS_POLL_SECONDS
            try:
                self.trigger_update()
            except Exception as error:
                LOGGER.warning("Could not process central update: %s", safe_error(error))

    def _run_job(self, job_id):
        with self.operation_lock, config_lock():
            with self.condition:
                working = copy.deepcopy(self.config)
                if self.jobs[job_id]["reason"] == "scheduled" and working.get("next_report_at", 0) > time.time():
                    self.jobs[job_id]["state"] = "cancelled"
                    self.active_job = None
                    return  # a settings change superseded the due time while this worker waited
                self.active_job = job_id
                self.jobs[job_id]["state"] = "running"
                self.state = "syncing"
            self.publish()
            working["last_attempt_at"] = time.time()
            working["last_result"] = "running"
            accepted = False
            try:
                save_config(working)
                LOGGER.info("%s synchronization started", self.jobs[job_id]["reason"].capitalize())
                accepted = report(working, source_hash=self.script_sha256)
            except Exception as error:
                working["last_error"] = safe_error(error)
                LOGGER.error("Synchronization failed: %s", working["last_error"])
            finished = time.time()
            if accepted:
                working["last_success_at"] = finished
            working["last_result"] = "succeeded" if accepted else "failed"
            working["next_report_at"] = next_scheduled_at(working, finished)
            if accepted:
                working.pop("report_failures", None)
            else:
                working["report_failures"] = int(working.get("report_failures", 0)) + 1
                if working.get("report_retryable", True):
                    # Do not lose a whole day because of one busy minute.
                    working["next_report_at"] = min(working["next_report_at"], finished + report_retry_delay(working))
            working.pop("report_retryable", None)
            try:
                save_config(working)
            except OSError:
                accepted = False
                working["last_result"] = "failed"
                working["last_error"] = "Could not persist synchronization state; check disk permissions and space"
                LOGGER.error(working["last_error"])
            with self.condition:
                self.config = working
                self.jobs[job_id].update({"state": "succeeded" if accepted else "failed", "finished_at": utc_text(finished),
                                           "error": working.get("last_error") if not accepted else None})
                self.active_job = None
                self.state = "idle"
                for old_id in list(self.jobs)[:-32]:
                    if old_id != self.pending_job:
                        self.jobs.pop(old_id, None)
                self.condition.notify_all()
            self.publish()

    def refresh_settings(self):
        try:
            with self.operation_lock, config_lock():
                with self.condition:
                    working = copy.deepcopy(self.config)
                response = request_json(working["server_url"] + "/api/agents/settings", credential=credential(working),
                                        trust_untrusted_certificate=certificate_trust(working))
                if apply_server_schedule(working, response, strict=True):
                    working["next_report_at"] = next_scheduled_at(working)
                remember_reporting(working, response)
                release_id = release_info(self.script_sha256).get("agent_release_id")
                if (release_id and release_id != working.get("last_report_release_id")
                        and release_id != working.get("metadata_report_for_release")):
                    # The initial report can finish before the installer writes
                    # release.json. Publish that handover once, without waiting
                    # for a weekly inventory and without polling full inventory.
                    working["next_report_at"] = min(working["next_report_at"], max(time.time(), report_not_before(working)))
                    working["metadata_report_for_release"] = release_id
                remember_update(working, response)
                if working != self.config:
                    save_config(working)
                    with self.condition:
                        self.config = working
                        self.condition.notify_all()
                    self.publish()
            retry_update_status(working)
        except Exception as error:
            LOGGER.warning("Could not refresh central settings: %s", safe_error(error))

    def configure(self, settings, revision, token):
        if not isinstance(settings, dict) or set(settings) - {"server_url", "schedule_owner", "interval_minutes", "schedule_mode", "schedule_days", "schedule_time", "trust_untrusted_certificate"}:
            raise ControlError("Unsupported settings")
        target = server_origin(settings.get("server_url"))
        owner = settings.get("schedule_owner")
        if owner not in ("server", "local"):
            raise ControlError("Choose local or server schedule management")
        requested = checked_schedule(settings)
        with self.operation_lock, config_lock():
            with self.condition:
                previous = copy.deepcopy(self.config)
                if type(revision) is not int or revision != previous.get("revision", 0):
                    raise ControlError("Settings changed while the wizard was open; start settings again")
                if update_in_progress(previous):
                    raise ControlError("An agent update is in progress; wait before changing settings")
                self.state = "configuring"
            self.publish()
            candidate = copy.deepcopy(previous)
            changed_server = target != previous["server_url"]
            trust_untrusted_certificate = settings.get("trust_untrusted_certificate", certificate_trust(previous))
            if type(trust_untrusted_certificate) is not bool:
                raise ControlError("Invalid certificate trust setting")
            enrolled = None
            new_credentials = None
            committed = False
            try:
                candidate.update(requested)
                candidate.update({"server_url": target, "schedule_owner": owner, "revision": revision + 1,
                                  "trust_untrusted_certificate": trust_untrusted_certificate})
                if changed_server:
                    if not isinstance(token, str) or not 20 <= len(token) <= 512 or any(ord(char) < 33 or ord(char) > 126 for char in token):
                        raise ControlError("A fresh enrollment token of 20–512 characters is required for the new server")
                    marker = request_json(target + "/api/agents/connection", trust_untrusted_certificate=trust_untrusted_certificate)
                    if marker.get("service") != "LanLens" or type(marker.get("agent_api")) is not int or marker["agent_api"] != 1:
                        raise ControlError("The target did not confirm the LanLens agent API")
                    mac = normalise_mac(previous.get("primary_mac"))
                    if not mac:
                        mac, _ = confirmed_identity(previous)
                    _, ips = primary_network(mac)
                    enrolled = request_json(target + "/api/agents/enroll", trust_untrusted_certificate=trust_untrusted_certificate, payload={
                        "token": token, "hostname": socket.gethostname(), "primary_mac": mac, "ip_addresses": ips,
                        "platform": "linux", "os_info": os_pretty_name(), "kernel_version": run(["uname", "-r"]),
                        "report_interval_minutes": requested["interval_minutes"], "schedule_mode": requested["schedule_mode"],
                        "schedule_days": requested["schedule_days"], "schedule_time": requested["schedule_time"]})
                    if (not isinstance(enrolled.get("agent_id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", enrolled["agent_id"])
                            or not isinstance(enrolled.get("agent_secret"), str) or not re.fullmatch(r"[A-Za-z0-9_.~-]{20,512}", enrolled["agent_secret"])):
                        raise ValueError("New server returned invalid enrollment credentials")
                    candidate.update({"agent_id": enrolled["agent_id"], "agent_secret": enrolled["agent_secret"], "primary_mac": mac})
                    new_credentials = {"agent_id": candidate["agent_id"], "agent_secret": candidate["agent_secret"]}
                    _, candidate["sequence"] = confirmed_identity(candidate, mac)
                    for key in ("last_attempt_at", "last_success_at", "last_sent_at", "last_result", "last_error", "server_schedule", "pending_update",
                                "reporting", "report_failures"):
                        candidate.pop(key, None)
                if owner == "server" or changed_server:
                    central = request_json(target + "/api/agents/settings", credential=credential(candidate),
                                           trust_untrusted_certificate=certificate_trust(candidate))
                    apply_server_schedule(candidate, central, strict=True)
                    remember_reporting(candidate, central)
                    remember_update(candidate, central)
                candidate["next_report_at"] = time.time() if changed_server else next_scheduled_at(candidate)
                save_config(candidate)
                committed = True
                with self.condition:
                    self.config = candidate
                    self.condition.notify_all()
                if changed_server:
                    # This only follows the durable enrollment switch. Old
                    # update IDs/results remain bound to their previous origin
                    # and can never be replayed against the new server.
                    with update_state_lock():
                        state = private_json(UPDATE_STATE_FILE, {})
                        if state and (state.get("server_url") != target or state.get("agent_id") != candidate["agent_id"]):
                            state.update({"status": "retired", "posted": True})
                            try:
                                atomic_json(UPDATE_STATE_FILE, state, preserve_previous=True)
                            except OSError:
                                LOGGER.warning("Previous update state could not be retired; origin binding still prevents reuse")
                LOGGER.info("Agent settings committed; schedule owner=%s", owner)
                result = {"saved": True, "warning": None}
                if changed_server:
                    try:
                        request_json(previous["server_url"] + "/api/agents/unenroll", credential=credential(previous), payload={},
                                     trust_untrusted_certificate=certificate_trust(previous))
                    except Exception:
                        result["warning"] = "New server is active; old registration could not be revoked. Revoke it on the previous server."
                        LOGGER.warning(result["warning"])
                return result
            except Exception:
                if changed_server and new_credentials and not committed:
                    try:
                        request_json(target + "/api/agents/unenroll", credential=credential(new_credentials), payload={},
                                     trust_untrusted_certificate=certificate_trust(candidate))
                    except Exception:
                        LOGGER.warning("New registration cleanup failed; revoke the unused registration on the target server")
                raise
            finally:
                with self.condition:
                    self.state = "idle"
                    self.condition.notify_all()
                self.publish()

    def trigger_update(self):
        with self.operation_lock, config_lock():
            trigger_pending_update(self.config)


def read_public_status():
    descriptor = os.open(STATUS_FILE, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, encoding="utf-8") as source:
        if os.fstat(source.fileno()).st_size > MAX_CONTROL_BYTES:
            raise ValueError("Invalid status file")
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError("Invalid status file")
    # A previous process's file must never claim a crashed/reused PID is alive.
    if value.get("service_state") != "stopped" and (not value.get("process_stamp") or process_stamp(value.get("pid")) != value["process_stamp"]):
        value["service_state"] = "stopped"
        value["next_sync_at"] = None
    return value


def human_time(value):
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    except (TypeError, ValueError):
        return "—"


def schedule_label(config):
    days = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    if config["schedule_mode"] == "weekly":
        return ", ".join(days[day] for day in config["schedule_days"]) + " at " + config["schedule_time"]
    return "every %s minutes" % config["interval_minutes"]


def show_status(as_json=False):
    try:
        value = control_request("status") if os.geteuid() == 0 else read_public_status()
    except (OSError, ControlError):
        try:
            value = read_public_status()
        except OSError:
            print("LanLens Agent — not running; no local status is available")
            return 1
    if as_json:
        print(json.dumps(value, ensure_ascii=False, indent=2))
    else:
        print("LanLens Agent — %s" % value["service_state"])
        for label, content in (("Target server", value["server_url"]), ("Device", value["hostname"]),
                ("Last attempt", human_time(value.get("last_attempt_at"))), ("Last successful sync", human_time(value.get("last_success_at"))),
                ("Last result", value.get("last_result") or "none"), ("Schedule", schedule_label(value) + " · " + value["schedule_owner"]),
                ("Next sync", human_time(value.get("next_sync_at")) + (
                    " (waiting in the LanLens queue, position %s)" % value["queue_position"] if value.get("queue_position") else "")),
                ("Timezone", value["timezone"]),
                ("Version", value.get("agent_version", AGENT_VERSION) + " / " + value.get("agent_build", AGENT_BUILD))):
            print("%-22s %s" % (label, content))
        if value.get("last_error"):
            print("Last error             " + value["last_error"])
    return 0 if value.get("service_state") != "stopped" else 1


class WizardCancelled(Exception):
    pass


def wizard_answer(prompt, default="", secret=False):
    if secret:
        # getpass's non-terminal fallback can echo input. Refuse that fallback
        # instead of accidentally exposing an enrollment token.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass(prompt)
    else:
        value = input(prompt)
    value = value.strip()
    if value.casefold() in ("cancel", "abbrechen", "quit"):
        raise WizardCancelled()
    return value or default


def ask_valid(prompt, default, parse, secret=False):
    while True:
        value = wizard_answer(prompt + (" [%s]" % default if default and not secret else "") + ": ", default, secret)
        try:
            return parse(value)
        except (ValueError, KeyError):
            print("Invalid value; please try again or type cancel.")


def wizard_days(value):
    names = {name.casefold(): index for index, aliases in enumerate((
        ("Mon", "Monday", "Mo"), ("Tue", "Tuesday", "Di"), ("Wed", "Wednesday", "Mi"),
        ("Thu", "Thursday", "Do"), ("Fri", "Friday", "Fr"), ("Sat", "Saturday", "Sa"), ("Sun", "Sunday", "So"))) for name in aliases}
    days = [int(item.strip()) if item.strip().isdigit() else names[item.strip().casefold()] for item in value.split(",")]
    if not days or len(set(days)) != len(days) or any(not 0 <= day <= 6 for day in days):
        raise ValueError("Invalid weekdays")
    return sorted(days)


def settings_wizard():
    require_root()
    original = control_request("config")
    draft = dict(original)
    token = None
    submitted = False
    print("Agent settings. Before confirming, type cancel or press Ctrl+C to discard changes.")
    try:
        draft["server_url"] = ask_valid("Target HTTPS server", original["server_url"], server_origin)
        if draft["server_url"] != original["server_url"]:
            def token_value(value):
                if not 20 <= len(value) <= 512 or any(ord(char) < 33 or ord(char) > 126 for char in value):
                    raise ValueError("Invalid enrollment token")
                return value
            token = ask_valid("Fresh enrollment token for the new server (hidden)", "", token_value, secret=True)
            answers = {"yes": True, "y": True, "ja": True, "j": True, "no": False, "n": False, "nein": False}
            draft["trust_untrusted_certificate"] = ask_valid(
                "Explicitly trust an untrusted certificate for this new server (yes/no)", "no",
                lambda value: answers[value.casefold()])
        owners = {"local": "local", "lokal": "local", "server": "server", "central": "server", "zentral": "server"}
        draft["schedule_owner"] = ask_valid("Manage schedule locally or on server (local/server)", original["schedule_owner"], lambda value: owners[value.casefold()])
        if draft["schedule_owner"] == "local":
            modes = {"interval": "interval", "intervall": "interval", "weekly": "weekly", "woche": "weekly"}
            draft["schedule_mode"] = ask_valid("Schedule (interval/weekly)", original["schedule_mode"], lambda value: modes[value.casefold()])
            if draft["schedule_mode"] == "interval":
                def minutes(value):
                    if not re.fullmatch(r"\d{1,4}", value) or not 5 <= int(value) <= 1440:
                        raise ValueError("Invalid interval")
                    return int(value)
                draft["interval_minutes"] = ask_valid("Interval in minutes (5–1440)", str(original["interval_minutes"]), minutes)
                draft.update({"schedule_days": [], "schedule_time": None})
            else:
                default_days = ",".join(str(day) for day in original["schedule_days"]) or "Mon,Wed,Fri"
                draft["schedule_days"] = ask_valid("Weekdays (Mon–Sun or 0–6, comma-separated)", default_days, wizard_days)
                def clock(value):
                    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value):
                        raise ValueError("Invalid time")
                    return value
                draft["schedule_time"] = ask_valid("Local time HH:MM (" + local_timezone() + ")", original.get("schedule_time") or "09:00", clock)
        summary = "central schedule (retrieved immediately)" if draft["schedule_owner"] == "server" else schedule_label(draft) + " · local"
        answer = wizard_answer("Apply %s · %s? [y/N]: " % (draft["server_url"], summary))
        if answer.casefold() not in ("y", "yes", "j", "ja"):
            raise WizardCancelled()
        draft.pop("revision", None)
        print("Validating and saving settings; waiting for any current synchronization …")
        submitted = True
        result = control_request("configure", settings=draft, revision=original["revision"], enrollment_token=token)
        print("Settings saved. The running service has applied the schedule.")
        if result.get("warning"):
            print(result["warning"])
        return 0
    except (WizardCancelled, EOFError, KeyboardInterrupt):
        if submitted:
            print("\nThe settings request was submitted. It may still complete; check lanlens-agent status before trying again.")
            return 2
        print("\nChanges discarded. Nothing was saved or enrolled.")
        return 0
    finally:
        token = None


def sync_cli(wait=False, timeout=600):
    require_root()
    job = control_request("sync")
    print("Synchronization %s (job %s)." % (job["state"], job["job_id"]))
    if job.get("not_before"):
        print("Earliest start: " + human_time(job["not_before"]) + "; recent reports respect the server's rate limit.")
    if not wait:
        print("Use status/logs to check the result, or sync --wait to wait for completion.")
        return 0
    deadline = time.monotonic() + timeout
    while job["state"] in ("queued", "running"):
        if time.monotonic() >= deadline:
            print("Still pending; the job continues in the daemon. Check status and logs.")
            return 2
        time.sleep(0.2)
        job = control_request("job", job_id=job["job_id"])
    if job["state"] == "succeeded":
        print("Synchronization succeeded. The server acknowledged the inventory report.")
        return 0
    print("Synchronization failed: " + (job.get("error") or "inspect logs"))
    return 1


def show_logs(lines=100, follow=False, level="info"):
    require_root()
    priorities = {"debug": 10, "info": 20, "warning": 30, "error": 40}
    threshold = priorities[level]
    path = os.path.join(LOG_DIR, "agent.log")
    def permitted(line):
        match = re.search(r"\[(DEBUG|INFO|WARNING|ERROR|CRITICAL)\]", line)
        return match is not None and {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40, "CRITICAL": 50}[match[1]] >= threshold
    try:
        with open(path, encoding="utf-8", errors="replace") as source:
            # A bounded tail also works if a collector produces unusually many
            # warnings before daily rotation. Never buffer the whole log.
            size = os.fstat(source.fileno()).st_size
            if size > 2 * 1024 * 1024:
                source.seek(size - 2 * 1024 * 1024)
                source.readline()
            for line in deque((line for line in source if permitted(line)), maxlen=lines):
                print(line.rstrip())
            position, inode = source.tell(), os.fstat(source.fileno()).st_ino
        while follow:
            time.sleep(0.5)
            try:
                with open(path, encoding="utf-8", errors="replace") as source:
                    current = os.fstat(source.fileno())
                    if current.st_ino != inode or current.st_size < position:
                        position, inode = 0, current.st_ino
                    source.seek(position)
                    for line in source:
                        if permitted(line):
                            print(line.rstrip(), flush=True)
                    position = source.tell()
            except FileNotFoundError:
                continue
    except KeyboardInterrupt:
        return 0
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="LanLens Linux inventory agent")
    parser.add_argument("--cli", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--daemon", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--apply-update", action="store_true", help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command")
    status_parser = commands.add_parser("status", help="Show service, last/next sync and effective schedule without secrets")
    status_parser.add_argument("--json", action="store_true")
    commands.add_parser("settings", help="Interactively configure the running service (root)")
    sync_parser = commands.add_parser("sync", help="Queue a synchronization without restarting the service (root)")
    sync_parser.add_argument("--wait", action="store_true", help="Wait for the server acknowledgement and return the actual result")
    logs_parser = commands.add_parser("logs", help="Read recent agent logs (root)")
    logs_parser.add_argument("count", nargs="?", type=int, default=None, help=argparse.SUPPRESS)
    logs_parser.add_argument("-n", "--lines", type=int, default=100)
    logs_parser.add_argument("-f", "--follow", action="store_true")
    logs_parser.add_argument("--level", choices=("debug", "info", "warning", "error"), default="info")
    commands.add_parser("restart", help="Restart the systemd service (root)")
    args = parser.parse_args(argv)
    try:
        if args.apply_update:
            require_root()
            configure_logging()
            return apply_update()
        command = args.command or ("status" if args.cli else None)
        if command == "status":
            return show_status(getattr(args, "json", False))
        if command == "settings":
            return settings_wizard()
        if command == "sync":
            return sync_cli(args.wait)
        if command == "logs":
            count = args.count if args.count is not None else args.lines
            if not 1 <= count <= 2000:
                parser.error("logs needs 1–2000 lines")
            return show_logs(count, args.follow, args.level)
        if command == "restart":
            require_root()
            return subprocess.call(["systemctl", "restart", SERVICE_NAME])
        require_root()
        configure_logging()
        runtime = AgentRuntime()
        for signum in (signal.SIGTERM, signal.SIGINT):
            signal.signal(signum, lambda *_: runtime.request_stop())
        runtime.start()
        try:
            runtime.stopping.wait()
        finally:
            runtime.stop()
        return 0
    except ControlError as error:
        print(str(error), file=sys.stderr)
    except getpass.GetPassWarning:
        print("A terminal with hidden input is required for an enrollment token; nothing was saved.", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(safe_error(error), file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

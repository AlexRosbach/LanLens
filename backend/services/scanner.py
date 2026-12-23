"""
Network scanner: ARP broadcast scan using scapy.
Discovers all devices on the local network and updates the database.
Requires NET_RAW capability (Docker: cap_add: [NET_RAW, NET_ADMIN]).
"""
import asyncio
import hashlib
import ipaddress
import logging
import re
import socket
import subprocess
from defusedxml import ElementTree as ET
from datetime import datetime, timedelta
from dataclasses import dataclass
from typing import Dict, List, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload

from ..database import SessionLocal
from ..models import Device, DeviceChangeEvent, DeviceIgnoreRule, DeviceIpHistory, DevicePingSample, Notification, ScanRun, Segment, Setting
from .device_classifier import classify_device
from .mac_vendor import lookup_vendor, normalize_mac
from .reachability import vmware_powered_on_device_ids
from .notification import send_smtp_for_notification, send_telegram_for_notification, send_webhook_for_notification
from .scan_targets import parse_additional_scan_targets, routed_target_address_count
from .settings_helpers import get_scan_interval_minutes
from .dns_names import record_dns_name
from .hostname_authority import apply_hostname

logger = logging.getLogger(__name__)

_scan_running = False
_scan_lock = asyncio.Lock()

# DNS lookup timeout in seconds (prevents hanging on slow reverse DNS)
_DNS_TIMEOUT = 2


def is_scan_running() -> bool:
    return _scan_running


PROC_NET_ROUTE = "/proc/net/route"
RTF_UP = 0x0001
RTF_REJECT = 0x0200

# Fields that only a user fills in. is_registered and cmdb_id do not belong here:
# opening the page of a device already sets both.
USER_DOCUMENTATION_FIELDS = (
    "label", "preferred_name", "purpose", "description", "location", "responsible",
    "password_location", "asset_tag", "notes", "vendor_override",
)

DEFAULT_SCAN_START = "192.168.1.1"
DEFAULT_SCAN_END = "192.168.1.254"
MIN_OFFLINE_GRACE_MINUTES = 15
MISSED_SCAN_MULTIPLIER = 3
NOTIFICATION_RETRY_BACKOFF_MINUTES = 5
NOTIFICATION_RETRY_SETTING = "notification_delivery_last_failure_at"
PING_SAMPLE_RETENTION_PER_DEVICE = 500
PING_LATENCY_SAMPLE_LIMIT = 256
PING_MONITOR_SAMPLE_LIMIT = 512
NETWORK_CHANGE_NOTIFICATIONS_CACHE_KEY = "lanlens_notify_on_network_changes"
NETWORK_CHANGE_TYPE_NOTIFICATIONS_CACHE_KEY = "lanlens_notify_on_network_change_types"
NETWORK_CHANGE_TYPE_SETTING_DEFAULTS = {
    "notify_on_ip_address_change": True,
    "notify_on_hostname_change": True,
    "notify_on_device_online": True,
    "notify_on_device_offline": True,
    "notify_on_device_archive_change": True,
    "notify_on_mac_drift": True,
    "notify_on_unknown_dhcp_server": True,
}
NETWORK_CHANGE_TYPE_CHANNEL_RULES = {
    "ip_changed": ("notify_on_ip_address_change", "notify_ip_address_change"),
    "hostname_changed": ("notify_on_hostname_change", "notify_hostname_change"),
    "device_online": ("notify_on_device_online", "notify_device_online"),
    "device_offline": ("notify_on_device_offline", "notify_device_offline"),
    "device_archive_change": ("notify_on_device_archive_change", "notify_device_archive_change"),
    "mac_drift_detected": ("notify_on_mac_drift", "notify_mac_drift"),
    "unknown_dhcp_server": ("notify_on_unknown_dhcp_server", "notify_unknown_dhcp_server"),
}


VMWARE_NETWORK_DISCREPANCY_EVENT = "network_reachability_discrepancy"


def _record_vmware_network_discrepancy(db: Session, device_id: int, reachable: bool, observed_at: datetime) -> None:
    """Record network reachability transitions of a VMware-powered-on VM once.

    Only an actual discrepancy (unreachable) opens a timeline entry; a
    "reachable" entry is written solely to close a previously open one, so
    healthy VMs never add timeline noise.
    """
    value = "reachable" if reachable else "unreachable"
    previous = (db.query(DeviceChangeEvent.new_value)
                .filter(DeviceChangeEvent.device_id == device_id,
                        DeviceChangeEvent.event_type == VMWARE_NETWORK_DISCREPANCY_EVENT)
                .order_by(DeviceChangeEvent.created_at.desc(), DeviceChangeEvent.id.desc()).first())
    previous_value = previous.new_value if previous else None
    if previous_value == value or (previous_value is None and reachable):
        return
    db.add(DeviceChangeEvent(
        device_id=device_id, event_type=VMWARE_NETWORK_DISCREPANCY_EVENT,
        field_name="network_reachability", old_value=previous_value,
        new_value=value, source="scan", created_at=observed_at,
        message=("VMware reports this VM powered on, but it is not reachable through the network scan."
                 if not reachable else "Network reachability was restored while VMware reports this VM powered on."),
    ))


def _get_setting_row(db: Session, key: str) -> Optional[Setting]:
    return db.query(Setting).filter(Setting.key == key).first()


@dataclass(frozen=True)
class DiscoveryResult:
    ip: str
    mac: Optional[str] = None
    source: str = "direct"


def _pseudo_mac_for_ip(ip: str) -> str:
    """Return a stable pseudo identifier for IP-only routed-scan results.

    The current device model requires a unique non-empty MAC-like identifier.
    Routed subnets often do not expose MAC addresses, so we keep those hosts
    trackable with a deterministic, clearly non-MAC `ip:` identifier.
    """
    return f"ip:{hashlib.sha1(ip.encode('utf-8'), usedforsecurity=False).hexdigest()[:14]}"


def _is_ip_only_identifier(value: Optional[str]) -> bool:
    return bool(value and value.lower().startswith("ip:"))


def _arp_scan(targets: List[str]) -> List[DiscoveryResult]:
    """Perform ARP scan over one or more directly reachable target CIDRs/ranges."""
    try:
        from scapy.layers.l2 import ARP, Ether
        from scapy.sendrecv import srp

        results: list[DiscoveryResult] = []
        seen: set[tuple[str, str]] = set()

        for target in targets:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
            answered, _ = srp(packet, timeout=3, verbose=False)
            for _, rcv in answered:
                mac = normalize_mac(rcv.hwsrc)
                item = (rcv.psrc, mac)
                if item not in seen:
                    seen.add(item)
                    results.append(DiscoveryResult(ip=rcv.psrc, mac=mac))

        return results
    except Exception as e:
        logger.error(f"ARP scan failed: {e}")
        return []


def _nmap_ping_scan(targets: List[str]) -> List[DiscoveryResult]:
    """Discover hosts in routed networks using nmap ping scan.

    nmap may return MAC addresses for local L2 targets, but routed subnets
    usually only provide IP/hostname reachability.
    """
    results: list[DiscoveryResult] = []
    seen_ips: set[str] = set()
    if not targets:
        return results

    total_addresses = sum(routed_target_address_count(target) for target in targets)
    timeout_seconds = min(300, max(60, 30 + int(total_addresses * 0.05)))

    try:
        completed = subprocess.run(
            [
                "nmap",
                "-sn",
                "-n",
                # Routed targets may still look locally attached to the host
                # (for example when a gateway uses proxy ARP). Nmap's default
                # ARP discovery would then accept the proxy reply for every IP.
                "--disable-arp-ping",
                # Some firewalls synthesize a TCP RST for every unused address.
                # A spoofed RST is not sufficient evidence that a host exists.
                "--discovery-ignore-rst",
                "-oX",
                "-",
                *targets,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except FileNotFoundError:
        logger.error("nmap ping scan failed: nmap binary is not installed")
        return results
    except subprocess.TimeoutExpired:
        logger.warning(f"nmap ping scan timed out after {timeout_seconds}s for {len(targets)} targets")
        return results
    except Exception as e:
        logger.error(f"nmap ping scan failed for routed targets: {e}")
        return results

    if completed.returncode not in (0, 1):
        logger.warning(f"nmap ping scan returned {completed.returncode}: {completed.stderr.strip()}")

    try:
        root = ET.fromstring(completed.stdout)
    except ET.ParseError as e:
        logger.warning(f"Could not parse nmap XML for routed targets: {e}")
        return results

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue

        ip = None
        for address in host.findall("address"):
            addr_type = address.attrib.get("addrtype")
            if addr_type == "ipv4":
                ip = address.attrib.get("addr")

        if ip and ip not in seen_ips and _is_usable_routed_host(ip, targets):
            seen_ips.add(ip)
            # A MAC reported by a routed ping scan is not a safe device
            # identity. In particular, Docker ipvlan endpoints can expose the
            # same parent-interface MAC for many independent IP addresses.
            # Track routed discoveries by stable IP-derived identifiers. Their
            # routed source marker also prevents overlapping proxy-ARP replies
            # from replacing that identity during deduplication.
            results.append(DiscoveryResult(ip=ip, source="routed"))

    return results


def _is_usable_routed_host(ip: str, targets: List[str]) -> bool:
    """Reject IPv4 network/broadcast addresses from routed CIDR results."""
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False

    for target in targets:
        if "/" not in target:
            if address == ipaddress.IPv4Address(target):
                return True
            continue
        network = ipaddress.IPv4Network(target, strict=False)
        if address not in network:
            continue
        if network.prefixlen <= 30 and address in {network.network_address, network.broadcast_address}:
            # The same address can be a network or broadcast boundary for a
            # narrower target while remaining a usable host in another,
            # overlapping target. Keep checking before rejecting it.
            continue
        return True
    return False


def _dedupe_discovery_results(results: List[DiscoveryResult]) -> List[DiscoveryResult]:
    """Deduplicate discoveries by IP while preserving routed identity semantics.

    An explicit routed target must stay IP-based even when an overlapping ARP
    scan receives a proxy-ARP response for the same address. Otherwise the
    proxy MAC wins here and routed hosts collapse back into one device.
    """
    by_ip: dict[str, DiscoveryResult] = {}
    for result in results:
        existing = by_ip.get(result.ip)
        if (
            existing is None
            or (result.source == "routed" and existing.source != "routed")
            or (
                result.source == existing.source
                and not existing.mac
                and result.mac
            )
        ):
            by_ip[result.ip] = result
    # Process direct identities first. Replacing an earlier proxy-ARP value in
    # a dict does not change its insertion position, so without this ordering a
    # routed result could migrate a collapsed row before the real MAC owner had
    # claimed it.
    return sorted(by_ip.values(), key=lambda result: result.source == "routed")


def _get_hostname(ip: str) -> Optional[str]:
    """Reverse DNS lookup with timeout to prevent hanging."""
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(_DNS_TIMEOUT)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)


def _ping_host(ip: str, timeout_seconds: int = 1) -> Optional[float]:
    """Return ICMP latency in ms, or None when the host does not answer."""
    try:
        completed = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout_seconds), ip],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 1,
        )
    except Exception:
        return None
    if completed.returncode != 0:
        return None
    match = re.search(r"time[=<]([0-9.]+)\s*ms", completed.stdout)
    if not match:
        return None
    try:
        return round(float(match.group(1)), 2)
    except ValueError:
        return None


def record_ping_sample(
    db: Session,
    device_id: int,
    success: bool,
    latency_ms: Optional[float],
    source: str = "scan",
    checked_at: Optional[datetime] = None,
) -> None:
    db.add(DevicePingSample(
        device_id=device_id,
        checked_at=checked_at or datetime.utcnow(),
        success=success,
        latency_ms=latency_ms,
        source=source,
    ))
    db.flush()

    old_ids = [
        row.id for row in (
            db.query(DevicePingSample.id)
            .filter(DevicePingSample.device_id == device_id)
            .order_by(DevicePingSample.checked_at.desc(), DevicePingSample.id.desc())
            .offset(PING_SAMPLE_RETENTION_PER_DEVICE)
            .all()
        )
    ]
    if old_ids:
        db.query(DevicePingSample).filter(DevicePingSample.id.in_(old_ids)).delete(synchronize_session=False)


async def _measure_scan_latencies(results: List[DiscoveryResult]) -> Dict[str, Optional[float]]:
    """Measure ICMP latency for discovered hosts without blocking once per device."""
    unique_ips = sorted({result.ip for result in results if result.ip})[:PING_LATENCY_SAMPLE_LIMIT]
    loop = asyncio.get_running_loop()
    tasks = [loop.run_in_executor(None, _ping_host, ip, 1) for ip in unique_ips]
    values = await asyncio.gather(*tasks, return_exceptions=True)
    latencies: Dict[str, Optional[float]] = {}
    for ip, value in zip(unique_ips, values):
        latencies[ip] = value if isinstance(value, (int, float)) else None
    return latencies


async def monitor_known_device_pings(source: str = "monitor") -> int:
    """Record reachability samples for known devices, independent of discovery."""
    db = SessionLocal()
    try:
        devices = (
            db.query(Device)
            .filter(Device.ip_address.isnot(None), Device.ignored == False, Device.is_archived == False)
            .order_by(Device.id.asc())
            .limit(PING_MONITOR_SAMPLE_LIMIT)
            .all()
        )
        secondary_ids = _secondary_host_device_ids(db, devices)
        devices = [device for device in devices if device.id not in secondary_ids]
        if not devices:
            return 0

        checked_at = datetime.utcnow()
        loop = asyncio.get_running_loop()
        tasks = [loop.run_in_executor(None, _ping_host, device.ip_address, 1) for device in devices]
        values = await asyncio.gather(*tasks, return_exceptions=True)

        recorded = 0
        vmware_powered_on_ids = vmware_powered_on_device_ids(db, (device.id for device in devices))
        for device, value in zip(devices, values):
            latency = value if isinstance(value, (int, float)) else None
            success = latency is not None
            vmware_powered_on = device.id in vmware_powered_on_ids
            previous_online = device.is_online
            # VMware power state is authoritative for reachability; the ping
            # result is still kept as network evidence below.
            device.is_online = success or vmware_powered_on
            if vmware_powered_on:
                _record_vmware_network_discrepancy(db, device.id, success, checked_at)
            if success:
                device.last_seen = checked_at
                record_device_ip_history(db, device, device.ip_address, checked_at)
            if previous_online != device.is_online:
                _record_change(db, device.id, "online_state_changed", "is_online", previous_online, device.is_online, source)
            record_ping_sample(db, device.id, success, latency, source, checked_at)
            recorded += 1

        db.commit()
        return recorded
    except Exception:
        db.rollback()
        logger.exception("Ping monitor failed")
        return 0
    finally:
        db.close()


def _main_table_default_interfaces() -> List[str]:
    """Return interfaces with an active IPv4 default route, lowest metric first.

    ``/proc/net/route`` contains the main routing table only, so default routes
    of policy-routing tables cannot interfere. It is missing outside Linux.
    """
    routes: List[tuple[int, str]] = []
    try:
        with open(PROC_NET_ROUTE, encoding="ascii", errors="replace") as handle:
            lines = handle.read().splitlines()[1:]
    except OSError:
        return []
    for line in lines:
        fields = line.split()
        try:
            iface, destination, flags = fields[0], int(fields[1], 16), int(fields[3], 16)
            metric, mask = int(fields[6]), int(fields[7], 16)
        except (IndexError, ValueError):
            continue
        if destination == 0 and mask == 0 and flags & RTF_UP and not flags & RTF_REJECT:
            routes.append((metric, iface))
    return [iface for _, iface in sorted(routes, key=lambda route: route[0])]


def _resolve_default_interface(netifaces) -> Optional[str]:
    """Return the interface of the IPv4 default route, if it has an address.

    netifaces 0.11 reports no default gateway when another routing table holds
    a default route with a lower metric, as on QNAP with container networks.
    The main routing table is then read directly.
    """
    def usable(iface: str) -> bool:
        try:
            return bool(netifaces.ifaddresses(iface).get(netifaces.AF_INET))
        except Exception:
            return False

    try:
        gateway = netifaces.gateways().get("default", {}).get(netifaces.AF_INET)
    except Exception:
        gateway = None
    if gateway and usable(gateway[1]):
        logger.debug("Default interface %s reported by netifaces", gateway[1])
        return gateway[1]
    for iface in _main_table_default_interfaces():
        if usable(iface):
            logger.debug("Default interface %s read from the main routing table", iface)
            return iface
    logger.debug("No usable IPv4 default interface found")
    return None


def _detect_host_network(log_level: int = logging.INFO) -> Optional[ipaddress.IPv4Network]:
    """Detect the host's primary IPv4 network by inspecting active interfaces."""
    try:
        import netifaces

        default_iface = _resolve_default_interface(netifaces)
        interfaces = list(netifaces.interfaces())
        if default_iface in interfaces:
            interfaces.remove(default_iface)
            interfaces.insert(0, default_iface)

        for iface in interfaces:
            # A bridge is normally an internal/container interface, but NAS
            # platforms such as QNAP use ``br0`` as the LAN-facing interface
            # selected by the default route. Never discard that authoritative
            # route solely because its name resembles a virtual bridge.
            if _is_ignored_detection_interface(iface) and iface != default_iface:
                continue
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET not in addrs:
                continue
            for addr_info in addrs[netifaces.AF_INET]:
                ip = addr_info.get("addr")
                netmask = addr_info.get("netmask")
                if not ip or not netmask or ip.startswith("127."):
                    continue
                try:
                    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                    if _is_ignored_detection_network(network):
                        continue
                    logger.log(log_level, f"Detected host network: {network} on interface {iface}")
                    return network
                except Exception:
                    continue
    except Exception as e:
        logger.warning(f"Host network detection failed: {e}")
    return None


def _detect_local_host_result(
    scan_start: str, scan_end: str, log_level: int = logging.INFO
) -> Optional[DiscoveryResult]:
    """Return the host interface identity when it belongs to the ARP range.

    ARP broadcasts do not produce a reply from the sending host itself. In host
    network mode the container can read the host interface directly, so include
    that identity in the same discovery pipeline as normal ARP replies.
    """
    try:
        import netifaces

        start = ipaddress.IPv4Address(scan_start)
        end = ipaddress.IPv4Address(scan_end)
        default_iface = _resolve_default_interface(netifaces)
        point_to_point: Optional[tuple[str, DiscoveryResult]] = None
        interfaces = list(netifaces.interfaces())
        if default_iface in interfaces:
            interfaces.remove(default_iface)
            interfaces.insert(0, default_iface)

        for iface in interfaces:
            # Prefer the default-route interface even when it is named br0.
            # QNAP/QTS commonly exposes its physical LAN this way; the
            # configured scan range remains the second required safeguard.
            if _is_ignored_detection_interface(iface) and iface != default_iface:
                continue
            addresses = netifaces.ifaddresses(iface)
            link_rows = addresses.get(netifaces.AF_LINK, [])
            raw_mac = next((row.get("addr") for row in link_rows if row.get("addr")), None)
            if not raw_mac:
                continue
            mac = normalize_mac(raw_mac)
            if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", mac) or mac == "00:00:00:00:00:00":
                continue
            for row in addresses.get(netifaces.AF_INET, []):
                raw_ip = row.get("addr")
                if not raw_ip or raw_ip.startswith("127."):
                    continue
                candidate = ipaddress.IPv4Address(raw_ip)
                if not start <= candidate <= end:
                    continue
                result = DiscoveryResult(ip=str(candidate), mac=mac)
                # A /32 on a secondary interface is typically a macvlan shim,
                # not the LAN identity. Use it only if nothing better exists.
                if iface != default_iface and row.get("netmask") == "255.255.255.255":
                    point_to_point = point_to_point or (iface, result)
                    continue
                logger.log(log_level, "Including local host identity %s from interface %s", result.ip, iface)
                return result
        if point_to_point:
            iface, result = point_to_point
            logger.log(
                log_level,
                "Including local host identity %s from interface %s (/32 address, no better match)",
                result.ip,
                iface,
            )
            return result
    except Exception as exc:
        logger.warning("Local host identity detection failed: %s", exc)
    return None


def _other_interface_addresses(primary_ip: str) -> set[str]:
    """Return the host's IPv4 addresses on interfaces that do not hold primary_ip.

    Further addresses on the primary interface itself are left out. They may be
    floating addresses that move between hosts, for example with keepalived.
    """
    try:
        import netifaces

        by_interface = [
            {row["addr"] for row in netifaces.ifaddresses(iface).get(netifaces.AF_INET, []) if row.get("addr")}
            for iface in netifaces.interfaces()
        ]
    except Exception as exc:
        logger.debug("Reading the host addresses failed: %s", exc)
        return set()
    if not any(primary_ip in addresses for addresses in by_interface):
        return set()
    return {
        address
        for addresses in by_interface
        if primary_ip not in addresses
        for address in addresses
        if not address.startswith("127.")
    }


def _is_documented_by_user(device: Device) -> bool:
    return any((getattr(device, field) or "").strip() for field in USER_DOCUMENTATION_FIELDS)


def _secondary_host_device_ids(db: Session, devices: List[Device]) -> set[int]:
    """Return undocumented devices that are only another address of this host.

    A ping to an own address (macvlan shim, container bridge) is answered by
    the host itself and never fails. Such an entry, left over from an earlier
    scan, would stay online forever. Without the ping it goes offline after the
    normal grace period. Entries documented by a user are not touched.
    """
    _, _, start, end, _ = _derive_scan_targets(db, logging.DEBUG)
    primary = _detect_local_host_result(start, end, logging.DEBUG)
    if primary is None:
        return set()
    own_addresses = _other_interface_addresses(primary.ip)
    skipped = [
        device
        for device in devices
        if device.ip_address in own_addresses
        and not _is_documented_by_user(device)
        and device.mac_address != primary.mac
    ]
    for device in skipped:
        logger.debug("Not pinging %s: another address of the LanLens host %s", device.ip_address, primary.ip)
    return {device.id for device in skipped}


def _is_ignored_detection_interface(iface: str) -> bool:
    name = iface.lower()
    if name == "lo":
        return True
    if name.startswith(("docker", "br-", "bridge", "veth", "virbr", "tailscale", "zt", "wg")):
        return True
    return name.startswith("br") and name[2:].isdigit()


def _is_ignored_detection_network(network: ipaddress.IPv4Network) -> bool:
    return (
        network.version != 4
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_unspecified
        or network.prefixlen < 8
        or network.prefixlen == 32
    )


def _network_host_bounds(network: ipaddress.IPv4Network) -> tuple[str, str]:
    if network.num_addresses <= 2:
        return str(network.network_address), str(network.broadcast_address)
    start = ipaddress.IPv4Address(int(network.network_address) + 1)
    end = ipaddress.IPv4Address(int(network.broadcast_address) - 1)
    return str(start), str(end)


def _summarize_range(start: str, end: str) -> List[str]:
    start_ip = ipaddress.IPv4Address(start)
    end_ip = ipaddress.IPv4Address(end)
    if int(start_ip) > int(end_ip):
        raise ValueError("scan_start must be less than or equal to scan_end")
    return [str(net) for net in ipaddress.summarize_address_range(start_ip, end_ip)]


def _get_offline_grace_period(db: Session) -> timedelta:
    # Do not mark a device offline just because one ARP/ping round missed it.
    # The grace window scales with the configured interval but never drops below
    # 15 minutes, which avoids noisy offline flapping on busy WLANs.
    interval_minutes = get_scan_interval_minutes(db)
    grace_minutes = max(MIN_OFFLINE_GRACE_MINUTES, interval_minutes * MISSED_SCAN_MULTIPLIER)
    return timedelta(minutes=grace_minutes)


def record_device_ip_history(db: Session, device: Device, ip: str, seen_at: Optional[datetime] = None) -> None:
    # Keep IP history up to date without duplicate rows. SQLite and MySQL have
    # different upsert syntaxes, so use dialect-specific paths and fall back to
    # a portable read/update path for other engines.
    if not ip:
        return

    observed_at = seen_at or datetime.utcnow()
    values = {
        "device_id": device.id,
        "ip_address": ip,
        "first_seen": observed_at,
        "last_seen": observed_at,
        "seen_count": 1,
    }
    dialect = db.bind.dialect.name if db.bind is not None else ""

    if dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as sqlite_insert

        stmt = sqlite_insert(DeviceIpHistory).values(**values)
        stmt = stmt.on_conflict_do_update(
            index_elements=["device_id", "ip_address"],
            set_={
                "last_seen": observed_at,
                "seen_count": DeviceIpHistory.seen_count + 1,
            },
        )
        db.execute(stmt)
        return

    if dialect in {"mysql", "mariadb"}:
        from sqlalchemy.dialects.mysql import insert as mysql_insert

        stmt = mysql_insert(DeviceIpHistory).values(**values)
        stmt = stmt.on_duplicate_key_update(
            last_seen=observed_at,
            seen_count=DeviceIpHistory.seen_count + 1,
        )
        db.execute(stmt)
        return

    existing = (
        db.query(DeviceIpHistory)
        .filter(DeviceIpHistory.device_id == device.id, DeviceIpHistory.ip_address == ip)
        .first()
    )
    if existing:
        existing.last_seen = observed_at
        existing.seen_count = (existing.seen_count or 0) + 1
    else:
        db.add(DeviceIpHistory(**values))


def _matches_segment_pattern(pattern: str, *, ip: str, segment: Optional[Segment]) -> bool:
    if segment and pattern in {str(segment.id).lower(), (segment.name or "").lower()}:
        return True
    try:
        ip_addr = ipaddress.IPv4Address(ip)
        if "/" in pattern:
            return ip_addr in ipaddress.IPv4Network(pattern, strict=False)
        if "-" in pattern:
            start, end = [part.strip() for part in pattern.split("-", 1)]
            return ipaddress.IPv4Address(start) <= ip_addr <= ipaddress.IPv4Address(end)
    except Exception:
        return False
    return False


def _find_matching_segment(segments: list[Segment], ip: str) -> Optional[Segment]:
    try:
        ip_int = int(ipaddress.IPv4Address(ip))
    except Exception:
        return None
    best: tuple[int, Segment] | None = None
    for segment in segments:
        try:
            start = int(ipaddress.IPv4Address(segment.ip_start))
            end = int(ipaddress.IPv4Address(segment.ip_end))
        except Exception:
            continue
        if start <= ip_int <= end:
            span = end - start
            if best is None or span < best[0]:
                best = (span, segment)
    return best[1] if best else None


def _matching_segment(db: Session, ip: str) -> Optional[Segment]:
    return _find_matching_segment(db.query(Segment).all(), ip)


def _matches_ignore_rule(rule: DeviceIgnoreRule, *, ip: str, mac: str, hostname: Optional[str], device_class: Optional[str], segment: Optional[Segment]) -> bool:
    pattern = (rule.pattern or "").strip().lower()
    if not pattern:
        return False
    if rule.rule_type == "mac":
        return pattern == (mac or "").lower()
    if rule.rule_type == "ip":
        return pattern == (ip or "").lower()
    if rule.rule_type == "hostname":
        return pattern in (hostname or "").lower()
    if rule.rule_type == "device_class":
        return pattern in (device_class or "").lower()
    if rule.rule_type == "segment":
        return _matches_segment_pattern(pattern, ip=ip, segment=segment)
    return False


def _matching_ignore_rules(
    db: Session,
    *,
    ip: str,
    mac: str,
    hostname: Optional[str],
    device_class: Optional[str],
    segments: Optional[list[Segment]] = None,
    rules: Optional[list[DeviceIgnoreRule]] = None,
) -> list[DeviceIgnoreRule]:
    segment_rows = segments if segments is not None else db.query(Segment).all()
    rule_rows = rules if rules is not None else db.query(DeviceIgnoreRule).filter(DeviceIgnoreRule.enabled == True).all()
    segment = _find_matching_segment(segment_rows, ip)
    return [rule for rule in rule_rows if _matches_ignore_rule(rule, ip=ip, mac=mac, hostname=hostname, device_class=device_class, segment=segment)]


def _network_change_notifications_enabled(db: Session) -> bool:
    if NETWORK_CHANGE_NOTIFICATIONS_CACHE_KEY in db.info:
        return bool(db.info[NETWORK_CHANGE_NOTIFICATIONS_CACHE_KEY])
    row = db.query(Setting).filter(Setting.key == "notify_on_network_changes").first()
    enabled = bool(row and row.value == "true")
    db.info[NETWORK_CHANGE_NOTIFICATIONS_CACHE_KEY] = enabled
    return enabled


def _setting_enabled(db: Session, key: str, default: bool = False) -> bool:
    row = db.query(Setting).filter(Setting.key == key).first()
    if not row or row.value is None or row.value == "":
        return default
    return row.value == "true"


def _network_change_type_setting(event_type: str, new_value=None) -> Optional[str]:
    subtype = _network_change_notification_subtype(event_type, new_value)
    rule = NETWORK_CHANGE_TYPE_CHANNEL_RULES.get(subtype or "")
    return rule[0] if rule else None


def _network_change_notification_subtype(event_type: str, new_value=None) -> Optional[str]:
    if event_type == "online_state_changed":
        return "device_online" if bool(new_value) else "device_offline"
    if event_type in {"device_archived", "device_unarchived"}:
        return "device_archive_change"
    if event_type in NETWORK_CHANGE_TYPE_CHANNEL_RULES:
        return event_type
    return None


def _network_change_type_notifications_enabled(db: Session, event_type: str, new_value=None) -> bool:
    if not _network_change_notifications_enabled(db):
        return False
    setting_key = _network_change_type_setting(event_type, new_value)
    if setting_key is None:
        return True
    cached = db.info.setdefault(NETWORK_CHANGE_TYPE_NOTIFICATIONS_CACHE_KEY, {})
    if setting_key not in cached:
        cached[setting_key] = _setting_enabled(db, setting_key, NETWORK_CHANGE_TYPE_SETTING_DEFAULTS.get(setting_key, True))
    return bool(cached[setting_key])


def _network_change_notification_message(event_type: str, field_name: Optional[str], old_value, new_value) -> str:
    label = event_type.replace("_", " ")
    if field_name:
        return f"Network change: {label} ({field_name}: {old_value if old_value is not None else '—'} -> {new_value if new_value is not None else '—'})"
    return f"Network change: {label}"


def add_network_change_notification(
    db: Session,
    device_id: int,
    event_type: str,
    field_name: Optional[str] = None,
    old_value=None,
    new_value=None,
) -> None:
    if _network_change_type_notifications_enabled(db, event_type, new_value):
        db.add(Notification(
            device_id=device_id,
            event_type="network_change",
            event_subtype=_network_change_notification_subtype(event_type, new_value),
            message=_network_change_notification_message(event_type, field_name, old_value, new_value),
        ))


def _record_change(db: Session, device_id: int, event_type: str, field_name: Optional[str], old_value, new_value, source: str) -> None:
    if old_value == new_value:
        return
    db.add(DeviceChangeEvent(
        device_id=device_id,
        event_type=event_type,
        field_name=field_name,
        old_value=str(old_value) if old_value is not None else None,
        new_value=str(new_value) if new_value is not None else None,
        source=source,
    ))
    add_network_change_notification(db, device_id, event_type, field_name, old_value, new_value)


def _record_mac_drift_for_ip(db: Session, device: Device, ip: str, observed_mac: str, source: str) -> None:
    previous_identifier = device.mac_address.strip() if device.mac_address else ""
    if _is_ip_only_identifier(previous_identifier):
        return
    previous_mac = normalize_mac(device.mac_address) if device.mac_address else None
    current_mac = normalize_mac(observed_mac) if observed_mac else None
    if not previous_mac or not current_mac or previous_mac == current_mac or _is_ip_only_identifier(previous_mac):
        return
    for row in db.new:
        if (
            isinstance(row, DeviceChangeEvent)
            and row.device_id == device.id
            and row.event_type == "mac_drift_detected"
            and row.field_name == "mac_address"
            and row.old_value == previous_mac
            and row.new_value == current_mac
        ):
            return
    recent_duplicate = (
        db.query(DeviceChangeEvent)
        .filter(
            DeviceChangeEvent.device_id == device.id,
            DeviceChangeEvent.event_type == "mac_drift_detected",
            DeviceChangeEvent.field_name == "mac_address",
            DeviceChangeEvent.old_value == previous_mac,
            DeviceChangeEvent.new_value == current_mac,
        )
        .first()
    )
    if recent_duplicate:
        return
    message = f"MAC drift detected for {ip}: {previous_mac} -> {current_mac}"
    db.add(DeviceChangeEvent(
        device_id=device.id,
        event_type="mac_drift_detected",
        field_name="mac_address",
        old_value=previous_mac,
        new_value=current_mac,
        source=source,
        message=message,
    ))
    if _network_change_type_notifications_enabled(db, "mac_drift_detected"):
        db.add(Notification(
            device_id=device.id,
            event_type="network_change",
            event_subtype="mac_drift_detected",
            message=f"Network security: {message}",
        ))


def _derive_scan_targets(db: Session, log_level: int = logging.INFO) -> tuple[List[str], List[str], str, str, str]:
    # Primary scan range is ARP/L2. Additional routed targets use nmap ping scan
    # because MAC addresses are usually unavailable beyond the local broadcast
    # domain. Return effective bounds/source so scan logs explain what happened.
    start_row = _get_setting_row(db, "scan_start")
    end_row = _get_setting_row(db, "scan_end")
    additional_targets_row = _get_setting_row(db, "scan_additional_targets")
    additional_targets_value = additional_targets_row.value if additional_targets_row else ""
    try:
        routed_targets = parse_additional_scan_targets(additional_targets_value)
    except ValueError as e:
        logger.warning(f"Configured routed scan targets are invalid, ignoring them for this scan: {e}")
        routed_targets = []

    if start_row and end_row and start_row.value and end_row.value:
        try:
            arp_targets = _summarize_range(start_row.value, end_row.value)
            return arp_targets, routed_targets, start_row.value, end_row.value, "configured"
        except Exception as e:
            logger.warning(f"Configured scan range invalid, ignoring it: {e}")

    if start_row and start_row.value and not end_row:
        try:
            ipaddress.IPv4Address(start_row.value)
            network = ipaddress.IPv4Network(f"{start_row.value}/24", strict=False)
            start, end = _network_host_bounds(network)
            return [str(network)], routed_targets, start, end, "configured-start-/24"
        except Exception as e:
            logger.warning(f"Configured scan_start is invalid, ignoring it: {e}")

    detected = _detect_host_network(log_level)
    if detected:
        start, end = _network_host_bounds(detected)
        return [str(detected)], routed_targets, start, end, "auto-detected"

    fallback_targets = _summarize_range(DEFAULT_SCAN_START, DEFAULT_SCAN_END)
    logger.warning(
        "No valid configured scan range and auto-detection failed, falling back to 192.168.1.1-192.168.1.254"
    )
    return fallback_targets, routed_targets, DEFAULT_SCAN_START, DEFAULT_SCAN_END, "fallback"


async def run_scan(scan_type: str = "scheduled") -> Optional[ScanRun]:
    global _scan_running

    async with _scan_lock:
        if _scan_running:
            logger.info("Scan already running, skipping.")
            return None
        _scan_running = True

    db = SessionLocal()
    scan_run = ScanRun(scan_type=scan_type, started_at=datetime.utcnow(), status="running")
    db.add(scan_run)
    db.commit()

    try:
        scan_targets, routed_scan_targets, effective_start, effective_end, source = _derive_scan_targets(db)
        logger.info(
            f"Starting ARP scan using {source} range {effective_start} - {effective_end} "
            f"via ARP targets: {', '.join(scan_targets)}"
        )

        results = await asyncio.get_event_loop().run_in_executor(None, _arp_scan, scan_targets)
        local_host = _detect_local_host_result(effective_start, effective_end)
        if local_host:
            results.append(local_host)
        if routed_scan_targets:
            logger.info(f"Starting routed nmap ping scan via targets: {', '.join(routed_scan_targets)}")
            routed_results = await asyncio.get_event_loop().run_in_executor(None, _nmap_ping_scan, routed_scan_targets)
            results.extend(routed_results)
        results = _dedupe_discovery_results(results)
        latency_by_ip = await _measure_scan_latencies(results)
        logger.info(f"Network scan found {len(results)} hosts")

        # Pre-load all known devices to avoid N+1 queries
        all_devices = db.query(Device).all()
        existing_devices: Dict[str, Device] = {
            d.mac_address: d for d in all_devices if d.mac_address
        }
        existing_devices_by_ip: Dict[str, Device] = {
            d.ip_address: d for d in all_devices if d.ip_address
        }
        vmware_powered_on_ids = vmware_powered_on_device_ids(db, (d.id for d in all_devices))

        enabled_ignore_rules = db.query(DeviceIgnoreRule).filter(DeviceIgnoreRule.enabled == True).all()
        segment_rows = db.query(Segment).all()
        notify_new_devices_row = db.query(Setting).filter(Setting.key == "notify_on_new_device").first()
        notify_new_devices = not notify_new_devices_row or notify_new_devices_row.value != "false"

        found_macs = set()
        direct_claimed_device_ids: set[int] = set()
        devices_new = 0

        for result in results:
            ip = result.ip
            ip_matched_existing = existing_devices_by_ip.get(ip)
            if result.source == "routed":
                mac_normalized = _pseudo_mac_for_ip(ip)
                existing = existing_devices.get(mac_normalized)
                if (
                    existing is None
                    and ip_matched_existing is not None
                    and ip_matched_existing.id not in direct_claimed_device_ids
                ):
                    existing = ip_matched_existing
                    previous_identifier = existing.mac_address
                    if previous_identifier != mac_normalized:
                        if existing_devices.get(previous_identifier) is existing:
                            existing_devices.pop(previous_identifier, None)
                        existing.mac_address = mac_normalized
                        existing_devices[mac_normalized] = existing
            else:
                existing = existing_devices.get(result.mac) if result.mac else None
                if existing is None and ip_matched_existing is not None and (
                    not result.mac or _is_ip_only_identifier(ip_matched_existing.mac_address)
                ):
                    existing = ip_matched_existing
                elif existing is None and ip_matched_existing is not None and result.mac:
                    _record_mac_drift_for_ip(db, ip_matched_existing, ip, result.mac, "scan")
                mac_normalized = result.mac or (
                    existing.mac_address
                    if existing and existing.mac_address
                    else _pseudo_mac_for_ip(ip)
                )
                if result.mac and existing and _is_ip_only_identifier(existing.mac_address):
                    existing_devices.pop(existing.mac_address, None)
                    existing.mac_address = result.mac
                    existing_devices[result.mac] = existing
            found_macs.add(mac_normalized)

            vendor = None if _is_ip_only_identifier(mac_normalized) else lookup_vendor(mac_normalized)
            hostname = await asyncio.get_event_loop().run_in_executor(None, _get_hostname, ip)

            if existing is None:
                existing = existing_devices.get(mac_normalized)

            seen_at = datetime.utcnow()
            if existing is None:
                # New device
                device_class = classify_device(vendor, hostname or "")
                ignore_matches = _matching_ignore_rules(
                    db,
                    ip=ip,
                    mac=mac_normalized,
                    hostname=hostname,
                    device_class=device_class,
                    segments=segment_rows,
                    rules=enabled_ignore_rules,
                )
                if any(rule.ignore_discovery for rule in ignore_matches):
                    logger.info("Ignored discovery by rule: %s (%s)", mac_normalized, ip)
                    continue
                new_device = Device(
                    mac_address=mac_normalized,
                    ip_address=ip,
                    hostname=hostname,
                    vendor=vendor,
                    device_class=device_class,
                    ignored=False,
                    notifications_muted=any(rule.mute_notifications for rule in ignore_matches),
                    is_online=True,
                    first_seen=seen_at,
                    last_seen=seen_at,
                )
                db.add(new_device)
                db.flush()
                if _setting_enabled(db, "dns_names_enabled") and hostname:
                    record_dns_name(db, new_device, hostname, "PTR", "reverse_dns", address=ip)
                db.add(DeviceChangeEvent(device_id=new_device.id, event_type="device_discovered", source="scan", message=f"Discovered at {ip}"))
                record_device_ip_history(db, new_device, ip, seen_at)
                record_ping_sample(db, new_device.id, True, latency_by_ip.get(ip), "scan", seen_at)
                existing_devices[mac_normalized] = new_device
                existing_devices_by_ip[ip] = new_device
                if result.source != "routed":
                    direct_claimed_device_ids.add(new_device.id)
                devices_new += 1

                if notify_new_devices and not new_device.notifications_muted and not new_device.ignored:
                    notification = Notification(
                        device_id=new_device.id,
                        event_type="new_device",
                        message=(
                            f"New device detected: {vendor or 'Unknown vendor'} "
                            f"at {ip} ({mac_normalized})"
                        ),
                    )
                    db.add(notification)
                logger.info(f"New device: {mac_normalized} ({ip}) - {vendor}")
            else:
                previous_ip = existing.ip_address
                previous_online = existing.is_online
                previous_hostname = existing.hostname
                was_archived = bool(existing.is_archived)
                existing.ip_address = ip
                if previous_ip != ip and existing_devices_by_ip.get(previous_ip) is existing:
                    existing_devices_by_ip.pop(previous_ip, None)
                existing_devices_by_ip[ip] = existing
                if result.source != "routed":
                    direct_claimed_device_ids.add(existing.id)
                existing.is_online = True
                existing.is_archived = False
                existing.archived_at = None
                existing.last_seen = seen_at
                _record_change(db, existing.id, "ip_changed", "ip_address", previous_ip, ip, "scan")
                _record_change(db, existing.id, "online_state_changed", "is_online", previous_online, True, "scan")
                if was_archived:
                    _record_change(db, existing.id, "device_unarchived", "is_archived", True, False, "scan")
                record_device_ip_history(db, existing, ip, seen_at)
                record_ping_sample(db, existing.id, True, latency_by_ip.get(ip), "scan", seen_at)
                if existing.id in vmware_powered_on_ids:
                    _record_vmware_network_discrepancy(db, existing.id, True, seen_at)
                if hostname:
                    hostname_changed = apply_hostname(db, existing, hostname, "dns")
                    if _setting_enabled(db, "dns_names_enabled"):
                        record_dns_name(db, existing, hostname, "PTR", "reverse_dns", address=ip)
                    if hostname_changed:
                        _record_change(db, existing.id, "hostname_changed", "hostname", previous_hostname, hostname, "scan")

        # Mark absent devices as offline only after a grace period.
        # A single missed ARP reply should not immediately flip stable devices offline.
        devices_offline = 0
        scan_reference_time = scan_run.started_at or datetime.utcnow()
        offline_cutoff = scan_reference_time - _get_offline_grace_period(db)
        for mac_addr, device in existing_devices.items():
            if mac_addr in found_macs:
                continue
            if device.id in vmware_powered_on_ids:
                # Not seen on the network, but VMware reports the VM powered
                # on: keep it online and record the discrepancy once.
                if not device.is_online:
                    device.is_online = True
                    _record_change(db, device.id, "online_state_changed", "is_online", False, True, "vsphere")
                record_ping_sample(db, device.id, False, None, "scan", scan_reference_time)
                _record_vmware_network_discrepancy(db, device.id, False, scan_reference_time)
                continue
            if not device.is_online:
                continue
            if device.last_seen and device.last_seen > offline_cutoff:
                continue
            previous_online = device.is_online
            device.is_online = False
            record_ping_sample(db, device.id, False, None, "scan", scan_reference_time)
            _record_change(db, device.id, "online_state_changed", "is_online", previous_online, False, "scan")
            devices_offline += 1

        scan_run.devices_found = len(found_macs)
        scan_run.devices_new = devices_new
        scan_run.devices_offline = devices_offline
        scan_run.finished_at = datetime.utcnow()
        scan_run.status = "done"
        from .device_retention import apply_device_retention

        retention_result = apply_device_retention(db, scan_reference_time)
        db.commit()

        # Retry pending deliveries after every completed scan. This lets
        # transient webhook/Telegram failures recover even when no new device is
        # discovered in the next run.
        await _send_notification_deliveries(db)

        logger.info(
            f"Scan complete: {len(found_macs)} found, "
            f"{devices_new} new, {devices_offline} went offline, "
            f"{retention_result['archived']} archived, {retention_result['deleted']} deleted"
        )
        db.refresh(scan_run)
        db.expunge(scan_run)
        return scan_run

    except Exception as e:
        logger.exception(f"Scan error: {e}")
        scan_run.status = "error"
        scan_run.error_message = str(e)
        scan_run.finished_at = datetime.utcnow()
        try:
            db.commit()
        except Exception:
            db.rollback()
        db.refresh(scan_run)
        db.expunge(scan_run)
        return scan_run

    finally:
        db.close()
        _scan_running = False


_notification_delivery_lock = asyncio.Lock()


async def _send_notification_deliveries(db: Session) -> None:
    if _notification_delivery_lock.locked():
        return
    async with _notification_delivery_lock:
        await _deliver_pending_notifications(db)


async def _deliver_pending_notifications(db: Session) -> None:
    """Send configured external deliveries for unsent new-device notifications.

    Only query rows for channels that are currently enabled. Otherwise disabled
    channels leave *_sent=false forever and old notifications would be scanned
    again after every discovery run.
    """
    def get_setting(key: str) -> str:
        row = db.query(Setting).filter(Setting.key == key).first()
        return row.value if row and row.value is not None else ""

    def setting_enabled(key: str, default: str = "false") -> bool:
        value = get_setting(key)
        if value == "":
            value = default
        return value == "true"

    def channel_rule_enabled(key: str, master_key: str, default: str = "false") -> bool:
        if not setting_enabled(master_key, default):
            return False
        value = get_setting(key)
        if value == "":
            value = get_setting(master_key) or default
        return value == "true"

    def network_change_channel_rules(channel: str) -> dict[str, bool]:
        rules = {
            "network_change": channel_rule_enabled(
                f"{channel}_notify_network_changes",
                "notify_on_network_changes",
                "false",
            )
        }
        for event_subtype, (master_key, suffix) in NETWORK_CHANGE_TYPE_CHANNEL_RULES.items():
            if not setting_enabled(master_key, "true"):
                rules[event_subtype] = False
                continue
            inherited = get_setting(f"{channel}_notify_network_changes") or get_setting("notify_on_network_changes") or "false"
            value = get_setting(f"{channel}_{suffix}") or inherited
            rules[event_subtype] = value == "true"
        return rules

    channel_rules = {
        "telegram": {
            "new_device": channel_rule_enabled("telegram_notify_new_device", "notify_on_new_device", "true"),
            **network_change_channel_rules("telegram"),
            "system_error": channel_rule_enabled("telegram_notify_system_error", "notify_on_system_error"),
            "idoit_incomplete": channel_rule_enabled("telegram_notify_idoit_incomplete", "notify_on_idoit_incomplete"),
        },
        "webhook": {
            "new_device": channel_rule_enabled("webhook_notify_new_device", "notify_on_new_device", "true"),
            **network_change_channel_rules("webhook"),
            "system_error": channel_rule_enabled("webhook_notify_system_error", "notify_on_system_error"),
            "idoit_incomplete": channel_rule_enabled("webhook_notify_idoit_incomplete", "notify_on_idoit_incomplete"),
        },
        "smtp": {
            "new_device": channel_rule_enabled("smtp_notify_new_device", "notify_on_new_device", "true"),
            **network_change_channel_rules("smtp"),
            "system_error": channel_rule_enabled("smtp_notify_system_error", "notify_on_system_error"),
            "idoit_incomplete": channel_rule_enabled("smtp_notify_idoit_incomplete", "notify_on_idoit_incomplete"),
        },
    }

    telegram_configured = (
        get_setting("telegram_enabled") == "true"
        and bool(get_setting("telegram_bot_token"))
        and bool(get_setting("telegram_chat_id"))
        and any(channel_rules["telegram"].values())
    )
    webhook_configured = (
        get_setting("webhook_enabled") == "true"
        and bool(get_setting("webhook_url"))
        and any(channel_rules["webhook"].values())
    )
    smtp_configured = (
        get_setting("smtp_enabled") == "true"
        and bool(get_setting("smtp_host"))
        and bool(get_setting("smtp_from_email"))
        and bool(get_setting("smtp_to_email"))
        and any(channel_rules["smtp"].values())
    )

    if not telegram_configured and not webhook_configured and not smtp_configured:
        return

    configured_channel_rules = []
    if telegram_configured:
        configured_channel_rules.append(channel_rules["telegram"])
    if webhook_configured:
        configured_channel_rules.append(channel_rules["webhook"])
    if smtp_configured:
        configured_channel_rules.append(channel_rules["smtp"])

    enabled_events = {
        "network_change" if event_type in NETWORK_CHANGE_TYPE_CHANNEL_RULES else event_type
        for rules in configured_channel_rules
        for event_type, enabled in rules.items()
        if enabled
    }
    if not enabled_events:
        return

    pending_filters = []
    if telegram_configured:
        pending_filters.append(Notification.telegram_sent == False)
    if webhook_configured:
        pending_filters.append(Notification.webhook_sent == False)
    if smtp_configured:
        pending_filters.append(Notification.smtp_sent == False)

    unsent = (
        db.query(Notification)
        .options(joinedload(Notification.device))
        .filter(Notification.event_type.in_(enabled_events), or_(*pending_filters))
        .all()
    )
    if not unsent:
        return

    retry_row = db.query(Setting).filter(Setting.key == NOTIFICATION_RETRY_SETTING).first()
    if retry_row and retry_row.value:
        try:
            last_failure = datetime.fromisoformat(retry_row.value)
            if datetime.utcnow() - last_failure < timedelta(minutes=NOTIFICATION_RETRY_BACKOFF_MINUTES):
                return
        except ValueError:
            pass

    had_failure = False
    for notif in unsent:
        event_rule = notif.event_subtype if notif.event_type == "network_change" and notif.event_subtype else notif.event_type
        if telegram_configured and channel_rules["telegram"].get(event_rule, False) and not notif.telegram_sent:
            if await send_telegram_for_notification(db, notif):
                notif.telegram_sent = True
            else:
                had_failure = True
        if webhook_configured and channel_rules["webhook"].get(event_rule, False) and not notif.webhook_sent:
            if await send_webhook_for_notification(db, notif):
                notif.webhook_sent = True
            else:
                had_failure = True
        if smtp_configured and channel_rules["smtp"].get(event_rule, False) and not notif.smtp_sent:
            if await send_smtp_for_notification(db, notif):
                notif.smtp_sent = True
            else:
                had_failure = True

    if had_failure:
        failure_at = datetime.utcnow().isoformat()
        if retry_row:
            retry_row.value = failure_at
        else:
            db.add(Setting(key=NOTIFICATION_RETRY_SETTING, value=failure_at))
    elif retry_row:
        retry_row.value = ""

    db.commit()

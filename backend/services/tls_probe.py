"""Read the certificate, protocol and cipher a TLS port offers (#191).

The connection only performs the handshake. Nothing is sent over it, so an
untrusted certificate or an outdated protocol is a finding, not a risk.
"""
from __future__ import annotations

import json
import logging
import socket
import ssl
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Iterable, Optional

from sqlalchemy.orm import Session

from ..models import Device, PortScan, TlsEndpoint
from .certificates import parse_certificate

logger = logging.getLogger(__name__)

# Ports that speak TLS from the first byte. STARTTLS is not covered.
TLS_PORTS = frozenset({
    443, 465, 636, 853, 989, 990, 992, 993, 995, 2376, 2379, 3269, 4443, 5061, 5986, 6443, 6514, 6697, 8006, 8007,
    8443, 8883, 8920, 9090, 9443, 10250, 10443, 16993,
})
TLS_SERVICES = ("https", "ssl", "tls", "ldaps", "imaps", "pop3s", "smtps", "ftps", "wsmans")
MAX_ENDPOINTS = 2000


def probe_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pass  # this OpenSSL has no legacy support; modern endpoints still work
    return context


def probe(address: str, port: int, server_hostname: Optional[str] = None, timeout: float = 5) -> dict[str, Any]:
    """Handshake with one address. Raises OSError or ValueError on failure."""
    with socket.create_connection((address, port), timeout=timeout) as sock:
        with probe_context().wrap_socket(sock, server_hostname=server_hostname or address) as tls:
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
            return {"protocol": tls.version(), "cipher": cipher[0] if cipher else None, "certificate": parse_certificate(der or b"")}


def tls_ports(open_ports: Any) -> list[int]:
    """Open ports worth a handshake, from a stored port scan."""
    try:
        rows = json.loads(open_ports or "[]") if isinstance(open_ports, str) else open_ports
    except ValueError:
        return []
    found = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or str(row.get("protocol") or "tcp").lower() != "tcp" or row.get("state", "open") != "open":
            continue
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        service = str(row.get("service") or "").lower()
        if 0 < port < 65536 and (port in TLS_PORTS or any(name in service for name in TLS_SERVICES)):
            found.add(port)
    return sorted(found)


def endpoint_targets(db: Session, device_id: Optional[int] = None) -> list[tuple[int, str, Optional[str], int]]:
    """TLS ports of the latest port scan of every active device."""
    devices = db.query(Device).filter(Device.is_archived.is_(False), Device.ignored.is_(False), Device.ip_address.isnot(None))
    if device_id is not None:
        devices = devices.filter(Device.id == device_id)
    names = {device.id: (device.ip_address, device.hostname) for device in devices}
    latest: dict[int, PortScan] = {}
    for scan in db.query(PortScan).filter(PortScan.device_id.in_(names)).order_by(PortScan.scanned_at, PortScan.id):
        latest[scan.device_id] = scan
    targets = [(key, *names[key], port) for key, scan in sorted(latest.items()) for port in tls_ports(scan.open_ports)]
    return targets[:MAX_ENDPOINTS]


def _check(target: tuple[int, str, Optional[str], int]) -> tuple[tuple, Optional[dict[str, Any]], Optional[str]]:
    _, address, hostname, port = target
    error = None
    # Some servers refuse a handshake without the expected name, others with one.
    for name in dict.fromkeys((hostname, None)):
        try:
            return target, probe(address, port, name), None
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"[:500]
    return target, None, error


def scan_endpoints(db: Session, targets: Iterable[tuple[int, str, Optional[str], int]], workers: int = 16) -> dict[str, int]:
    """Probe and store. An unreachable port keeps its last certificate."""
    targets = list(targets)
    # Do not hold a read transaction while the network is slow.
    db.commit()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_check, targets))
    stored = {(row.device_id, row.port): row for row in db.query(TlsEndpoint).filter(TlsEndpoint.device_id.in_({item[0] for item in targets}))}
    existing = {row[0] for row in db.query(Device.id).filter(Device.id.in_({item[0] for item in targets}))}
    now, counts = datetime.utcnow(), {"checked": 0, "found": 0, "unavailable": 0}
    for (device_id, _, _, port), result, error in results:
        if device_id not in existing:
            continue
        row = stored.get((device_id, port))
        if row is None:
            row = stored[(device_id, port)] = TlsEndpoint(device_id=device_id, port=port, status="unavailable")
            db.add(row)
        row.checked_at, row.error, row.status = now, error, "ok" if result else "unavailable"
        counts["checked"] += 1
        counts["found" if result else "unavailable"] += 1
        if result:
            row.protocol, row.cipher = result["protocol"], result["cipher"]
            row.details_json = json.dumps(result["certificate"])
    db.commit()
    return counts

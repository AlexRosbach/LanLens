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
from itertools import islice
from typing import Any, Iterable, Iterator, Optional

from sqlalchemy import func, tuple_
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
# A lookup by (device_id, port) stays below SQLite's older 999-parameter limit.
BATCH_SIZE = 256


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


def endpoint_targets(db: Session, device_id: Optional[int] = None) -> Iterator[tuple[int, str, Optional[str], int]]:
    """TLS ports of the latest port scan of every active device."""
    devices = (db.query(Device.id, Device.ip_address, Device.hostname)
               .filter(Device.is_archived.is_(False), Device.ignored.is_(False), Device.ip_address.isnot(None)))
    if device_id is not None:
        devices = devices.filter(Device.id == device_id)
    # Page by ID so no database cursor has to stay open during the handshakes.
    last_id = None
    while True:
        page = devices if last_id is None else devices.filter(Device.id > last_id)
        rows = page.order_by(Device.id).limit(BATCH_SIZE).all()
        if not rows:
            return
        names = {key: (address, hostname) for key, address, hostname in rows}
        ranked = (db.query(PortScan.id.label("scan_id"), func.row_number().over(
                      partition_by=PortScan.device_id, order_by=(PortScan.scanned_at.desc(), PortScan.id.desc())).label("position"))
                  .filter(PortScan.device_id.in_(list(names))).subquery())
        latest = (db.query(PortScan.device_id, PortScan.open_ports).join(ranked, ranked.c.scan_id == PortScan.id)
                  .filter(ranked.c.position == 1).order_by(PortScan.device_id).all())
        for key, open_ports in latest:
            for port in tls_ports(open_ports):
                yield key, *names[key], port
        if len(rows) < BATCH_SIZE:
            return
        last_id = rows[-1].id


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
    counts = {"checked": 0, "found": 0, "unavailable": 0}
    pending = iter(targets)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while True:
            batch = list(islice(pending, BATCH_SIZE))
            # Release the read transaction before network I/O, even on an empty scan.
            db.commit()
            if not batch:
                return counts
            _store_batch(db, list(pool.map(_check, batch)), counts)
            db.commit()


def _store_batch(db: Session, results: list[tuple], counts: dict[str, int]) -> None:
    keys = {(target[0], target[3]) for target, _, _ in results}
    stored = {(row.device_id, row.port): row for row in db.query(TlsEndpoint)
              .filter(tuple_(TlsEndpoint.device_id, TlsEndpoint.port).in_(keys))}
    existing = {row[0] for row in db.query(Device.id).filter(Device.id.in_({key[0] for key in keys}))}
    now = datetime.utcnow()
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
            row.last_success_at = now
            row.protocol, row.cipher = result["protocol"], result["cipher"]
            row.details_json = json.dumps(result["certificate"])

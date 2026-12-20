"""UDP collector for flow exports (#85).

Off by default. Datagrams are accepted only from exporters an administrator
entered. Receiving and decoding run in one thread so that a busy exporter does
not slow down the interface; the database is written once a minute.
"""
from __future__ import annotations

import ipaddress
import logging
import selectors
import socket
import threading
import time
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy import and_, exists
from sqlalchemy.orm import Session

from ..database import SessionLocal
from ..models import FlowBucket, FlowExporter, FlowRelation, Notification
from .certificate_inventory import set_value
from .flow_decoder import ExporterState, FlowError, decode
from .flow_roles import INTERNET, relation
from .settings_helpers import get_setting_value, is_advanced_feature_enabled

logger = logging.getLogger(__name__)

FEATURE = "show_traffic_nav"
DEFAULTS: dict[str, Any] = {"enabled": False, "netflow_port": 2055, "sflow_port": 6343, "retention_days": 30,
                            "keep_external": False, "notify_new_relations": False}
LIMITS = {"netflow_port": (1024, 65535), "sflow_port": (1024, 65535), "retention_days": (1, 365)}
FLUSH_SECONDS = 60
MAX_PENDING = 50_000
MAX_RELATIONS = 200_000
LEARNING = timedelta(days=1)
_STARTED_KEY = "traffic_collection_started_at"


def get_config(db: Session) -> dict[str, Any]:
    result = {}
    for name, default in DEFAULTS.items():
        raw = get_setting_value(db, f"traffic_{name}")
        if isinstance(default, bool):
            result[name] = raw == "true"
            continue
        low, high = LIMITS[name]
        result[name] = min(high, max(low, int(raw))) if raw and raw.isdigit() else default
    return result


def save_config(db: Session, values: dict[str, Any]) -> None:
    for name, value in values.items():
        set_value(db, f"traffic_{name}", ("true" if value else "false") if isinstance(value, bool) else str(value))


def normalized(address: str) -> str:
    ip = ipaddress.ip_address(address.split("%")[0])
    return str(ip.ipv4_mapped) if ip.version == 6 and ip.ipv4_mapped else str(ip)


class Collector:
    """Decodes datagrams and adds them up until the next flush."""

    def __init__(self, exporters: dict[str, tuple[int, Optional[int]]], keep_external: bool = False) -> None:
        self.exporters = exporters
        self.keep_external = keep_external
        self.states: dict[str, ExporterState] = {}
        self.pending: dict[tuple[int, datetime, str, str, int, int], list[int]] = {}
        self.statistics: dict[int, Counter] = {}
        self.protocols: dict[int, str] = {}
        self.rejected: Counter = Counter()
        self.overflow = 0
        self.lock = threading.Lock()

    def receive(self, data: bytes, sender: str, now: datetime) -> None:
        address = normalized(sender)
        with self.lock:
            exporter = self.exporters.get(address)
            if exporter is None:
                if address in self.rejected or len(self.rejected) < 100:
                    self.rejected[address] += 1
                return
            exporter_id, sampling = exporter
            statistics = self.statistics.setdefault(exporter_id, Counter())
            statistics["packets"] += 1
            try:
                protocol, flows = decode(data, self.states.setdefault(address, ExporterState()), sampling)
            except FlowError:
                statistics["errors"] += 1
                return
            self.protocols[exporter_id] = protocol
            # The time of arrival: clocks of exporters are often wrong.
            bucket = now.replace(minute=0, second=0, microsecond=0)
            for flow in flows:
                statistics["flows"] += 1
                key = relation(flow.source, flow.destination, flow.protocol, flow.source_port, flow.destination_port, self.keep_external)
                if key is None:
                    continue
                entry = self.pending.get((exporter_id, bucket, *key))
                if entry is None:
                    if len(self.pending) >= MAX_PENDING:
                        self.overflow += 1
                        continue
                    entry = self.pending[(exporter_id, bucket, *key)] = [0, 0, 0]
                entry[0] += flow.bytes
                entry[1] += flow.packets
                entry[2] += 1

    def take(self) -> tuple[dict, dict, dict]:
        with self.lock:
            result = self.pending, self.statistics, dict(self.protocols)
            self.pending, self.statistics = {}, {}
            return result

    def give_back(self, pending: dict, statistics: dict) -> None:
        """Keep the figures of a failed flush for the next one."""
        with self.lock:
            for key, values in pending.items():
                if key in self.pending or len(self.pending) < MAX_PENDING:
                    entry = self.pending.setdefault(key, [0, 0, 0])
                    for index, value in enumerate(values):
                        entry[index] += value
            for exporter_id, values in statistics.items():
                self.statistics.setdefault(exporter_id, Counter()).update(values)


def store(db: Session, pending: dict, statistics: dict, protocols: dict, now: datetime) -> int:
    """Write one interval. Returns the number of new relations."""
    exporters = {row.id: row for row in db.query(FlowExporter).filter(FlowExporter.id.in_(statistics.keys() | {key[0] for key in pending}))}
    for exporter_id, values in statistics.items():
        if row := exporters.get(exporter_id):
            row.packets, row.flows, row.errors = row.packets + values["packets"], row.flows + values["flows"], row.errors + values["errors"]
            row.last_seen_at, row.protocol = now, protocols.get(exporter_id, row.protocol)
    pending = {key: values for key, values in pending.items() if key[0] in exporters}
    identities = {key[2:] for key in pending}
    known: dict[tuple[str, str, int, int], FlowRelation] = {}
    clients = sorted({identity[0] for identity in identities})
    for start in range(0, len(clients), 500):
        for row in db.query(FlowRelation).filter(FlowRelation.client_ip.in_(clients[start:start + 500])):
            known[(row.client_ip, row.server_ip, row.protocol, row.port)] = row
    room = MAX_RELATIONS - db.query(FlowRelation).count()
    created = []
    for identity in sorted(identities):
        if identity in known:
            known[identity].last_seen = now
        elif room > 0:
            row = known[identity] = FlowRelation(client_ip=identity[0], server_ip=identity[1], protocol=identity[2], port=identity[3],
                                                 first_seen=now, last_seen=now)
            db.add(row)
            created.append(row)
            room -= 1
    db.flush()
    hours = {key[1] for key in pending}
    buckets = {(row.relation_id, row.bucket_start, row.exporter_id): row
               for row in db.query(FlowBucket).filter(FlowBucket.bucket_start.in_(hours))} if hours else {}
    for (exporter_id, bucket, *identity), values in pending.items():
        row = known.get(tuple(identity))
        if row is None:
            continue
        key = (row.id, bucket, exporter_id)
        entry = buckets.get(key)
        if entry is None:
            entry = buckets[key] = FlowBucket(relation_id=row.id, bucket_start=bucket, exporter_id=exporter_id, bytes=0, packets=0, flows=0)
            db.add(entry)
        entry.bytes, entry.packets, entry.flows = entry.bytes + values[0], entry.packets + values[1], entry.flows + values[2]
    _notify_new(db, created, now)
    db.commit()
    return len(created)


def _notify_new(db: Session, created: list[FlowRelation], now: datetime) -> None:
    """One summary per interval, after a day of learning what is normal."""
    started = get_setting_value(db, _STARTED_KEY)
    if not started:
        set_value(db, _STARTED_KEY, now.isoformat())
        return
    if not created or not get_config(db)["notify_new_relations"] or now - datetime.fromisoformat(started) < LEARNING:
        return
    internal = [row for row in created if INTERNET not in (row.client_ip, row.server_ip) and row.port]
    if not internal:
        return
    text = ", ".join(f"{row.client_ip} → {row.server_ip}:{row.port}" for row in internal[:5])
    more = f" (+{len(internal) - 5} more)" if len(internal) > 5 else ""
    db.add(Notification(event_type="network_change", event_subtype="new_flow_relation", message=f"New communication relationship: {text}{more}"))


def cleanup(db: Session, now: Optional[datetime] = None) -> dict[str, int]:
    now = now or datetime.utcnow()
    limit = now - timedelta(days=get_config(db)["retention_days"])
    buckets = db.query(FlowBucket).filter(FlowBucket.bucket_start < limit).delete(synchronize_session=False)
    relations = db.query(FlowRelation).filter(and_(FlowRelation.last_seen < limit, ~exists().where(FlowBucket.relation_id == FlowRelation.id))
                                              ).delete(synchronize_session=False)
    db.commit()
    return {"buckets": buckets, "relations": relations}


class CollectorService:
    """Owns the sockets and the thread."""

    def __init__(self) -> None:
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._guard = threading.Lock()
        self.collector: Optional[Collector] = None
        self.error: Optional[str] = None
        self.ports: list[int] = []

    def restart(self) -> None:
        """Apply the stored configuration."""
        with self._guard:
            self._halt()
            with SessionLocal() as db:
                config = get_config(db)
                active = config["enabled"] and is_advanced_feature_enabled(db, FEATURE)
                exporters = {row.address: (row.id, row.sampling_rate) for row in db.query(FlowExporter).filter(FlowExporter.enabled.is_(True))}
            self.error = None
            if not active or not exporters:
                return
            sockets: list[socket.socket] = []
            try:
                for port in dict.fromkeys((config["netflow_port"], config["sflow_port"])):
                    sockets.append(self._open(port))
            except OSError as exc:
                for item in sockets:
                    item.close()
                self.error = f"UDP port {port} cannot be opened: {exc.strerror or exc}"
                logger.warning("Flow collector not started: %s", self.error)
                return
            self.ports = [item.getsockname()[1] for item in sockets]
            self.collector = Collector(exporters, config["keep_external"])
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._run, args=(sockets, self.collector, self._stop), name="flow-collector", daemon=True)
            self._thread.start()
            logger.info("Flow collector listens on UDP ports %s for %s exporters", self.ports, len(exporters))

    @staticmethod
    def _open(port: int) -> socket.socket:
        # Collectors listen on all interfaces; senders are checked one by one.
        for family, address in ((socket.AF_INET6, "::"), (socket.AF_INET, "0.0.0.0")):  # nosec B104
            try:
                item = socket.socket(family, socket.SOCK_DGRAM)
            except OSError:
                continue
            try:
                if family == socket.AF_INET6:
                    item.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                item.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                item.bind((address, port))
                item.setblocking(False)
                return item
            except OSError as exc:
                item.close()
                if family == socket.AF_INET:
                    raise
                logger.debug("IPv6 socket unavailable: %s", exc)
        raise OSError("No UDP socket available")

    def _run(self, sockets: list[socket.socket], collector: Collector, stop: threading.Event) -> None:
        deadline = time.monotonic() + FLUSH_SECONDS
        with selectors.DefaultSelector() as selector:
            for item in sockets:
                selector.register(item, selectors.EVENT_READ)
            while not stop.is_set():
                for key, _ in selector.select(timeout=0.5):
                    for _ in range(200):
                        try:
                            data, sender = key.fileobj.recvfrom(65535)  # type: ignore[union-attr]
                        except (BlockingIOError, InterruptedError):
                            break
                        except OSError:
                            break
                        try:
                            collector.receive(data, sender[0], datetime.utcnow())
                        except Exception:
                            logger.exception("Flow datagram could not be processed")
                if time.monotonic() >= deadline:
                    self.flush(collector)
                    deadline = time.monotonic() + FLUSH_SECONDS
        for item in sockets:
            item.close()
        self.flush(collector)

    @staticmethod
    def flush(collector: Collector) -> None:
        pending, statistics, protocols = collector.take()
        if not pending and not statistics:
            return
        try:
            with SessionLocal() as db:
                store(db, pending, statistics, protocols, datetime.utcnow())
        except Exception:
            logger.exception("Flow data could not be stored; trying again")
            collector.give_back(pending, statistics)

    def _halt(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._thread, self.collector, self.ports = None, None, []

    def stop(self) -> None:
        with self._guard:
            self._halt()

    def status(self) -> dict[str, Any]:
        collector = self.collector
        running = bool(self._thread and self._thread.is_alive())
        return {"running": running, "ports": self.ports, "error": self.error,
                "waiting_relations": len(collector.pending) if collector else 0, "overflow": collector.overflow if collector else 0,
                "missing_templates": sum(state.missing_templates for state in list(collector.states.values())) if collector else 0,
                "rejected": [{"address": address, "packets": count} for address, count in collector.rejected.most_common(10)] if collector else []}


service = CollectorService()

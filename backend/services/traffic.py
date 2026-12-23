"""Read the collected flows: relations, dependencies and their course (#85)."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Iterable, Optional

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..models import Device, DeviceIpHistory, FlowBucket, FlowRelation, Segment, Service
from .agent_queue import Locations
from .flow_roles import INTERNET, PROTOCOLS, service_name
from .sorting import sort_rows

COLUMNS = {name: (lambda row, name=name: row[name]) for name in ("bytes", "packets", "flows", "first_seen", "last_seen")} | {
    "client": lambda row: row["client"]["name"], "server": lambda row: row["server"]["name"],
    "service": lambda row: (row["service"] or "", row["port"]),
}


class Hosts:
    """Names for addresses, from the current inventory and then its history."""

    def __init__(self, db: Session) -> None:
        self.devices: dict[str, Device] = {}
        rows = db.query(Device).filter(Device.is_archived.is_(False)).order_by(Device.last_seen).all()
        by_id = {device.id: device for device in rows}
        for address, device_id in db.query(DeviceIpHistory.ip_address, DeviceIpHistory.device_id).order_by(DeviceIpHistory.last_seen):
            if device_id in by_id:
                self.devices[address] = by_id[device_id]
        self.devices.update({device.ip_address: device for device in rows if device.ip_address})
        self.locations = Locations(db.query(Segment).all())
        self.services = {(row.device_id, row.port): row.name for row in db.query(Service).filter(Service.port.isnot(None))}

    def describe(self, address: str) -> dict[str, Any]:
        if address == INTERNET:
            return {"address": None, "name": "Internet", "device_id": None, "device_class": None, "segment_id": None, "segment_name": None, "internet": True}
        device = self.devices.get(address)
        segment = self.locations.find([address]) if ":" not in address else None
        return {"address": address, "name": (device.label or device.hostname or address) if device else address, "device_id": device.id if device else None,
                "device_class": device.device_class if device else None, "segment_id": segment, "segment_name": self.locations.names[segment] if segment else None,
                "internet": False}

    def service(self, relation: FlowRelation) -> str:
        device = self.devices.get(relation.server_ip)
        return (self.services.get((device.id, relation.port)) if device and relation.port else None) or service_name(relation.protocol, relation.port)


def _traffic(db: Session, since: datetime) -> Any:
    """Per relation and hour the exporter that saw most of it, never a sum of several."""
    return (db.query(FlowBucket.relation_id.label("relation_id"), FlowBucket.bucket_start.label("bucket_start"), func.max(FlowBucket.bytes).label("bytes"),
                     func.max(FlowBucket.packets).label("packets"), func.max(FlowBucket.flows).label("flows"))
            .filter(FlowBucket.bucket_start >= since).group_by(FlowBucket.relation_id, FlowBucket.bucket_start)).subquery()


def collect(db: Session, hours: int, *, search: str = "", device_id: Optional[int] = None, segment_id: Optional[int] = None, protocol: Optional[int] = None,
            port: Optional[int] = None, scope: str = "", only_new: bool = False, now: Optional[datetime] = None) -> list[dict[str, Any]]:
    now = now or datetime.utcnow()
    since = now - timedelta(hours=hours)
    traffic = _traffic(db, since.replace(minute=0, second=0, microsecond=0))
    totals = (db.query(traffic.c.relation_id, func.sum(traffic.c.bytes).label("bytes"), func.sum(traffic.c.packets).label("packets"),
                       func.sum(traffic.c.flows).label("flows")).group_by(traffic.c.relation_id)).subquery()
    query = db.query(FlowRelation, totals.c.bytes, totals.c.packets, totals.c.flows).join(totals, totals.c.relation_id == FlowRelation.id)
    if protocol is not None:
        query = query.filter(FlowRelation.protocol == protocol)
    if port is not None:
        query = query.filter(FlowRelation.port == port)
    if scope == "internal":
        query = query.filter(FlowRelation.client_ip != INTERNET, FlowRelation.server_ip != INTERNET)
    elif scope == "internet":
        query = query.filter(or_(FlowRelation.client_ip == INTERNET, FlowRelation.server_ip == INTERNET))
    if only_new:
        query = query.filter(FlowRelation.first_seen >= since)
    hosts, term = Hosts(db), search.strip().casefold()
    rows = []
    for relation, octets, packets, flows in query:
        client, server = hosts.describe(relation.client_ip), hosts.describe(relation.server_ip)
        if device_id is not None and device_id not in (client["device_id"], server["device_id"]):
            continue
        if segment_id is not None and segment_id not in (client["segment_id"], server["segment_id"]):
            continue
        service = hosts.service(relation)
        if term and not any(term in str(value or "").casefold() for value in (
                client["name"], client["address"], server["name"], server["address"], service, relation.port or None)):
            continue
        rows.append({"id": relation.id, "client": client, "server": server, "protocol": PROTOCOLS.get(relation.protocol, str(relation.protocol)),
                     "protocol_number": relation.protocol, "port": relation.port, "service": service, "bytes": int(octets or 0),
                     "packets": int(packets or 0), "flows": int(flows or 0), "first_seen": relation.first_seen, "last_seen": relation.last_seen,
                     "is_new": relation.first_seen >= since})
    rows.sort(key=lambda row: (-row["bytes"], row["id"]))
    return rows


def list_relations(db: Session, hours: int, sort: str = "", direction: str = "asc", offset: int = 0, limit: int = 25, **filters: Any) -> dict[str, Any]:
    rows = collect(db, hours, **filters)
    ordered = sort_rows(rows, sort, direction, COLUMNS)
    hosts = {side["address"] or INTERNET for row in rows for side in (row["client"], row["server"])}
    return {"total": len(rows), "items": ordered[offset:offset + limit], "summary": {
        "relations": len(rows), "hosts": len(hosts), "bytes": sum(row["bytes"] for row in rows), "new": sum(row["is_new"] for row in rows)}}


def dependency_map(db: Session, hours: int, limit: int = 60, **filters: Any) -> dict[str, Any]:
    """Who depends on whom: one edge per pair with its services, the largest first."""
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    nodes: dict[str, dict[str, Any]] = {}
    rows = collect(db, hours, **filters)
    for row in rows:
        ends = []
        for side in (row["client"], row["server"]):
            key = f"device:{side['device_id']}" if side["device_id"] else side["address"] or INTERNET
            nodes.setdefault(key, {"id": key, **side, "bytes": 0, "serves": set()})["bytes"] += row["bytes"]
            ends.append(key)
        if ends[0] == ends[1]:
            continue
        label = row["service"] or (f"{row['protocol']} {row['port']}" if row["port"] else row["protocol"])
        nodes[ends[1]]["serves"].add(label)
        edge = edges.setdefault((ends[0], ends[1]), {"source": ends[0], "target": ends[1], "bytes": 0, "services": {}, "is_new": True})
        edge["bytes"] += row["bytes"]
        edge["services"][label] = edge["services"].get(label, 0) + row["bytes"]
        edge["is_new"] = edge["is_new"] and row["is_new"]
    shown = sorted(edges.values(), key=lambda edge: (-edge["bytes"], edge["source"], edge["target"]))[:limit]
    used = {end for edge in shown for end in (edge["source"], edge["target"])}
    return {"nodes": [{**nodes[key], "serves": sorted(nodes[key]["serves"])[:20]} for key in sorted(used)], "omitted": len(edges) - len(shown),
            "edges": [{**edge, "services": [name for name, _ in sorted(edge["services"].items(), key=lambda item: -item[1])][:8]} for edge in shown]}


def timeline(db: Session, hours: int, relation_ids: Optional[Iterable[int]] = None, now: Optional[datetime] = None) -> list[dict[str, Any]]:
    """Traffic per hour, or per day for longer periods, without gaps."""
    now = now or datetime.utcnow()
    end = now.replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=hours - 1)
    traffic = _traffic(db, start)
    query = db.query(traffic.c.bucket_start, func.sum(traffic.c.bytes), func.sum(traffic.c.flows)).group_by(traffic.c.bucket_start)
    if relation_ids is not None:
        query = query.filter(traffic.c.relation_id.in_(list(relation_ids)))
    found = {bucket: (int(octets or 0), int(flows or 0)) for bucket, octets, flows in query}
    points: dict[datetime, list[int]] = {}
    for index in range(hours):
        bucket = start + timedelta(hours=index)
        key = bucket.replace(hour=0) if hours > 72 else bucket
        entry = points.setdefault(key, [0, 0])
        octets, flows = found.get(bucket, (0, 0))
        entry[0] += octets
        entry[1] += flows
    return [{"time": key, "bytes": values[0], "flows": values[1]} for key, values in points.items()]

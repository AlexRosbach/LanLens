"""Decode NetFlow v5/v9, IPFIX and sFlow v5 datagrams (#85).

Input comes from the network and is treated as untrusted: every length is
checked, templates are limited, and a malformed datagram raises ``FlowError``
without affecting others. Only the standard library is used.
"""
from __future__ import annotations

import ipaddress
import struct
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterator, NamedTuple, Optional

MAX_TEMPLATES = 512
MAX_FIELDS = 256
MAX_SAMPLING = 1_000_000
_V5_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")


class FlowError(ValueError):
    """The datagram is malformed or not supported."""


class Flow(NamedTuple):
    source: str
    destination: str
    protocol: int
    source_port: int
    destination_port: int
    bytes: int
    packets: int


@dataclass
class Template:
    fields: list[tuple[int, int, int]]  # information element, length, enterprise number
    scope_fields: int = 0
    options: bool = False

    @property
    def minimum(self) -> int:
        return sum(1 if length == 65535 else length for _, length, _ in self.fields)


@dataclass
class ExporterState:
    """Templates and sampling rate an exporter announced."""
    templates: "OrderedDict[tuple[int, int, int], Template]" = field(default_factory=OrderedDict)
    sampling: dict[tuple[int, int], int] = field(default_factory=dict)
    missing_templates: int = 0

    def remember(self, key: tuple[int, int, int], template: Template) -> None:
        self.templates[key] = template
        self.templates.move_to_end(key)
        while len(self.templates) > MAX_TEMPLATES:
            self.templates.popitem(last=False)


def _address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def _number(raw: bytes) -> int:
    return int.from_bytes(raw, "big")


def decode(data: bytes, state: ExporterState, default_sampling: Optional[int] = None) -> tuple[str, list[Flow]]:
    """Return the protocol name and the flows, scaled by the sampling rate."""
    if len(data) < 16:
        raise FlowError("Datagram is too short")
    version = _number(data[:2])
    try:
        if version == 0 and _number(data[:4]) == 5:
            return "sflow", list(_sflow(data))
        if version == 5:
            return "netflow5", list(_netflow5(data, default_sampling))
        if version == 9:
            return "netflow9", list(_templated(data, state, 9, default_sampling))
        if version == 10:
            return "ipfix", list(_templated(data, state, 10, default_sampling))
    except FlowError:
        raise
    except (struct.error, IndexError, ValueError) as exc:
        raise FlowError("Malformed datagram") from exc
    raise FlowError(f"Unsupported version {version}")


def _rate(value: Optional[int]) -> int:
    return min(MAX_SAMPLING, max(1, value or 1))


def _netflow5(data: bytes, default_sampling: Optional[int]) -> Iterator[Flow]:
    count = _number(data[2:4])
    if not 1 <= count <= 30 or len(data) < 24 + count * _V5_RECORD.size:
        raise FlowError("Invalid NetFlow v5 record count")
    rate = _rate((_number(data[22:24]) & 0x3FFF) or default_sampling)
    for index in range(count):
        values = _V5_RECORD.unpack_from(data, 24 + index * _V5_RECORD.size)
        yield Flow(_address(values[0]), _address(values[1]), values[13], values[9], values[10], values[6] * rate, values[5] * rate)


# ── NetFlow v9 and IPFIX ─────────────────────────────────────────────────────

def _templated(data: bytes, state: ExporterState, version: int, default_sampling: Optional[int]) -> Iterator[Flow]:
    if version == 9:
        if len(data) < 20:
            raise FlowError("Datagram is too short")
        domain, offset, end = _number(data[16:20]), 20, len(data)
    else:
        end = _number(data[2:4])
        if not 16 <= end <= len(data):
            raise FlowError("Invalid IPFIX length")
        domain, offset = _number(data[12:16]), 16
    template_set, options_set = (0, 1) if version == 9 else (2, 3)
    while offset + 4 <= end:
        set_id, length = struct.unpack_from("!HH", data, offset)
        if length < 4 or offset + length > end:
            raise FlowError("Invalid set length")
        body = data[offset + 4:offset + length]
        offset += length
        if set_id in (template_set, options_set):
            _read_templates(body, state, version, domain, set_id == options_set)
        elif set_id >= 256:
            template = state.templates.get((version, domain, set_id))
            if template is None:
                # Normal after a restart; exporters repeat their templates.
                state.missing_templates += 1
                continue
            yield from _read_data(body, template, state, version, domain, default_sampling)


def _read_templates(body: bytes, state: ExporterState, version: int, domain: int, options: bool) -> None:
    offset = 0
    while offset + 4 <= len(body):
        template_id, count = struct.unpack_from("!HH", body, offset)
        offset += 4
        if template_id < 256:
            return  # padding
        scope = 0
        if options:
            if offset + 2 > len(body):
                raise FlowError("Truncated options template")
            extra = _number(body[offset:offset + 2])
            offset += 2
            if version == 9:  # lengths in bytes: scope, then options
                scope, count = count // 4, (count + extra) // 4
            else:
                scope = extra
        elif count == 0:
            state.templates.pop((version, domain, template_id), None)  # withdrawal
            continue
        if not 1 <= count <= MAX_FIELDS:
            raise FlowError("Invalid template field count")
        fields = []
        for _ in range(count):
            kind, length = struct.unpack_from("!HH", body, offset)
            offset += 4
            enterprise = 0
            if version == 10 and kind & 0x8000:
                kind, enterprise = kind & 0x7FFF, struct.unpack_from("!I", body, offset)[0]
                offset += 4
            fields.append((kind, length, enterprise))
        template = Template(fields, scope, options)
        if template.minimum < 1:
            raise FlowError("Empty template")
        state.remember((version, domain, template_id), template)


def _read_data(body: bytes, template: Template, state: ExporterState, version: int, domain: int,
               default_sampling: Optional[int]) -> Iterator[Flow]:
    offset = 0
    while offset + template.minimum <= len(body):
        values: dict[int, bytes] = {}
        for index, (kind, length, enterprise) in enumerate(template.fields):
            if length == 65535:
                length, offset = body[offset], offset + 1
                if length == 255:
                    length, offset = _number(body[offset:offset + 2]), offset + 2
            raw = body[offset:offset + length]
            if len(raw) != length:
                return  # padding at the end of the set
            offset += length
            if not enterprise and not (template.options and index < template.scope_fields and version == 9):
                values.setdefault(kind, raw)
        number = lambda *kinds: next((_number(values[kind]) for kind in kinds if kind in values), 0)
        # 34 samplingInterval, 50 samplerRandomInterval, 305 samplingPacketInterval (with 306 samplingPacketSpace)
        rate = number(34, 50, 305)
        if rate and 306 in values:
            rate = (rate + number(306)) // rate
        if template.options:
            if rate:
                state.sampling[(version, domain)] = rate
                while len(state.sampling) > MAX_TEMPLATES:
                    state.sampling.pop(next(iter(state.sampling)))
            continue
        source, destination = values.get(8) or values.get(27), values.get(12) or values.get(28)
        if source is None or destination is None or len(source) not in (4, 16) or len(source) != len(destination):
            continue
        factor = _rate(rate or state.sampling.get((version, domain)) or default_sampling)
        # 1/2 delta, 85/86 total, 23/24 post; 231/232 and 298/299 are both directions of one firewall session.
        octets = number(1, 85, 23) or number(231) + number(232)
        packets = number(2, 86, 24) or number(298) + number(299)
        yield Flow(_address(source), _address(destination), number(4), number(7, 180, 182), number(11, 181, 183), octets * factor, packets * factor)


# ── sFlow v5 ─────────────────────────────────────────────────────────────────

def _sflow(data: bytes) -> Iterator[Flow]:
    address = {1: 4, 2: 16}.get(_number(data[4:8]))
    if address is None:
        raise FlowError("Invalid sFlow agent address")
    offset = 8 + address + 12
    samples = _number(data[offset:offset + 4])
    offset += 4
    if samples > 1024:
        raise FlowError("Invalid sFlow sample count")
    for _ in range(samples):
        kind, length = struct.unpack_from("!II", data, offset)
        offset += 8
        if offset + length > len(data):
            raise FlowError("Invalid sFlow sample length")
        body = data[offset:offset + length]
        offset += length
        if kind == 1:
            rate, records, start = _number(body[8:12]), _number(body[28:32]), 32
        elif kind == 3:
            rate, records, start = _number(body[12:16]), _number(body[40:44]), 44
        else:
            continue  # counters and vendor formats
        for record_kind, record in _sflow_records(body, start, records):
            if flow := _sflow_flow(record_kind, record, _rate(rate)):
                yield flow
                break  # one sampled packet, described more than once


def _sflow_records(body: bytes, offset: int, count: int) -> Iterator[tuple[int, bytes]]:
    for _ in range(min(count, 64)):
        kind, length = struct.unpack_from("!II", body, offset)
        offset += 8
        if offset + length > len(body):
            raise FlowError("Invalid sFlow record length")
        yield kind, body[offset:offset + length]
        offset += length


def _sflow_flow(kind: int, record: bytes, rate: int) -> Optional[Flow]:
    if kind == 1:
        protocol, frame, _, length = struct.unpack_from("!IIII", record)
        parsed = _frame(record[16:16 + length], protocol)
        return Flow(*parsed, frame * rate, rate) if parsed else None
    if kind in (3, 4):
        size = 4 if kind == 3 else 16
        octets, protocol = struct.unpack_from("!II", record)
        source, destination = record[8:8 + size], record[8 + size:8 + 2 * size]
        ports = struct.unpack_from("!II", record, 8 + 2 * size)
        return Flow(_address(source), _address(destination), protocol & 0xFF, ports[0] & 0xFFFF, ports[1] & 0xFFFF, octets * rate, rate)
    return None


def _frame(header: bytes, protocol: int) -> Optional[tuple[str, str, int, int, int]]:
    """Addresses and ports of a sampled packet header."""
    if protocol == 1:  # Ethernet, with any VLAN tags
        offset = 12
        while header[offset:offset + 2] in (b"\x81\x00", b"\x88\xa8", b"\x91\x00"):
            offset += 4
        kind, packet = header[offset:offset + 2], header[offset + 2:]
    else:
        kind, packet = {11: b"\x08\x00", 12: b"\x86\xdd"}.get(protocol, b""), header
    if kind == b"\x08\x00" and len(packet) >= 20:
        size, transport = (packet[0] & 0x0F) * 4, packet[9]
        source, destination, fragment = packet[12:16], packet[16:20], _number(packet[6:8]) & 0x1FFF
        if size < 20:
            return None
        payload = b"" if fragment else packet[size:]
    elif kind == b"\x86\xdd" and len(packet) >= 40:
        transport, source, destination, payload = packet[6], packet[8:24], packet[24:40], packet[40:]
    else:
        return None
    ports = struct.unpack_from("!HH", payload) if transport in (6, 17, 132) and len(payload) >= 4 else (0, 0)
    return _address(source), _address(destination), transport, ports[0], ports[1]

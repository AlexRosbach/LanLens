"""NetFlow, IPFIX and sFlow datagrams built by hand from the specifications (#85)."""
import ipaddress
import random
import struct

import pytest

from backend.services.flow_decoder import ExporterState, Flow, FlowError, decode

A, B = "192.0.2.10", "198.51.100.5"


def ip(value):
    return ipaddress.ip_address(value).packed


def netflow5(records, sampling=0):
    header = struct.pack("!HHIIIIBBH", 5, len(records), 1, 2, 3, 4, 0, 0, sampling)
    return header + b"".join(struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", ip(a), ip(b), ip("0.0.0.0"), 1, 2, packets, octets, 0, 0, sp, dp, 0, 0, proto, 0, 0, 0, 24, 24, 0)
                             for a, b, proto, sp, dp, octets, packets in records)


def test_netflow5_with_sampling():
    name, flows = decode(netflow5([(A, B, 6, 50000, 443, 1500, 3)], sampling=(1 << 14) | 100), ExporterState())
    assert name == "netflow5" and flows == [Flow(A, B, 6, 50000, 443, 150000, 300)]
    with pytest.raises(FlowError):
        decode(netflow5([(A, B, 6, 1, 2, 3, 4)])[:-1], ExporterState())


def sets(*items):
    return b"".join(struct.pack("!HH", kind, 4 + len(body)) + body for kind, body in items)


def netflow9(*items, domain=7):
    return struct.pack("!HHIIII", 9, len(items), 1, 2, 3, domain) + sets(*items)


def ipfix(*items, domain=7):
    body = sets(*items)
    return struct.pack("!HHIII", 10, 16 + len(body), 1, 2, domain) + body


FIELDS = ((8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4))
TEMPLATE = struct.pack("!HH", 300, len(FIELDS)) + b"".join(struct.pack("!HH", *item) for item in FIELDS)
DATA = ip(A) + ip(B) + struct.pack("!HHBII", 50000, 5432, 6, 900, 9)


def test_netflow9_needs_its_template_and_skips_padding():
    state = ExporterState()
    assert decode(netflow9((300, DATA)), state) == ("netflow9", []) and state.missing_templates == 1
    expected = Flow(A, B, 6, 50000, 5432, 900, 9)
    assert decode(netflow9((0, TEMPLATE), (300, DATA + DATA + b"\0\0\0")), state)[1] == [expected, expected]
    assert decode(netflow9((300, DATA), domain=8), state)[1] == []


def test_sampling_rate_from_an_options_template():
    state = ExporterState()
    options = struct.pack("!HHH", 400, 4, 8) + struct.pack("!HH", 1, 4) + struct.pack("!HHHH", 48, 1, 34, 4)
    decode(netflow9((0, TEMPLATE), (1, options)), state)
    decode(netflow9((400, struct.pack("!IBI", 1, 1, 50))), state)
    assert decode(netflow9((300, DATA)), state)[1][0].bytes == 45000
    assert decode(netflow9((300, DATA)), state, default_sampling=9)[1][0].bytes == 45000


def test_ipfix_variable_length_enterprise_fields_and_ipv6():
    fields = struct.pack("!HH", 27, 16) + struct.pack("!HH", 28, 16) + struct.pack("!HHI", 0x8000 | 5, 65535, 9) + struct.pack("!HHHHHHHH", 4, 1, 7, 2, 11, 2, 1, 8)
    template = struct.pack("!HH", 256, 7) + fields
    record = ip("2001:db8::1") + ip("2001:db8::2") + b"\x03abc" + struct.pack("!BHHQ", 17, 5353, 53, 77)
    name, flows = decode(ipfix((2, template), (256, record)), ExporterState())
    assert name == "ipfix" and flows == [Flow("2001:db8::1", "2001:db8::2", 17, 5353, 53, 77, 0)]


def sflow(frame, rate=512, kind=1, length=1000):
    raw = struct.pack("!IIII", 1, length, 4, len(frame)) + frame + b"\0" * (-len(frame) % 4)
    record = struct.pack("!II", 1, len(raw)) + raw
    head = struct.pack("!IIIIIIII", 1, 2, rate, 4, 0, 1, 2, 1) if kind == 1 else struct.pack("!IIIIIIIIIII", 1, 0, 2, rate, 4, 0, 0, 1, 0, 2, 1)
    sample = head + record
    return struct.pack("!II4sIIII", 5, 1, ip("192.0.2.1"), 0, 1, 2, 1) + struct.pack("!II", kind, len(sample)) + sample


def test_sflow_samples_with_vlan_tag():
    packet = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 60, 1, 0, 64, 6, 0, ip(A), ip(B)) + struct.pack("!HH", 51000, 443) + b"\0" * 16
    frame = b"\x02" * 12 + b"\x81\x00\x00\x0a" + b"\x08\x00" + packet
    for kind in (1, 3):
        assert decode(sflow(frame, kind=kind), ExporterState()) == ("sflow", [Flow(A, B, 6, 51000, 443, 512000, 512)])


def test_damaged_datagrams_never_raise_anything_else():
    samples = [netflow5([(A, B, 6, 1, 2, 3, 4)]), netflow9((0, TEMPLATE), (300, DATA)), ipfix((2, TEMPLATE), (300, DATA)), sflow(b"\x02" * 60)]
    generator = random.Random(85)
    for _ in range(4000):
        data = bytearray(generator.choice(samples))
        for _ in range(generator.randint(1, 6)):
            data[generator.randrange(2, len(data))] = generator.randrange(256)
        try:
            decode(bytes(data[:generator.randint(8, len(data))]), ExporterState())
        except FlowError:
            pass


def test_templates_are_limited():
    state = ExporterState()
    for index in range(700):
        decode(netflow9((0, struct.pack("!HH", 300 + index, 1) + struct.pack("!HH", 8, 4))), state)
    assert len(state.templates) == 512

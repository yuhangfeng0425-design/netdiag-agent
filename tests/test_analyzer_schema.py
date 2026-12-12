"""Hand-written v1 values independent of the analyzer dataclasses."""

from dataclasses import FrozenInstanceError
import json

import pytest

from analyzer import SchemaError, validate_record
from analyzer.schema import decode_line


TCP = dict(schema_version=1, packet_id=1, ts_ns=4294967295999999999,
           captured_len=54, original_len=58, src_mac="00:01:02:03:04:05",
           dst_mac="aa:bb:cc:dd:ee:ff", ethertype=2048, src_ip="0.0.0.0",
           dst_ip="255.255.255.255", ip_proto=6, ip_id=65535, fragment_offset=0,
           more_fragments=False, src_port=0, dst_port=65535, tcp_seq=0,
           tcp_ack=4294967295, tcp_flags=511, tcp_payload_len=0, icmp_type=None,
           icmp_code=None, parse_status="ok")
NO_TCP = dict(tcp_seq=None, tcp_ack=None, tcp_flags=None, tcp_payload_len=None)
NO_L4 = dict(**NO_TCP, src_port=None, dst_port=None)


def test_exact_values() -> None:
    p = decode_line(json.dumps(TCP).encode(), 1)
    assert p.ts_ns == 4294967295999999999 and p.tcp_ack == 4294967295
    assert p.tcp_payload_len == p.tcp_seq == p.src_port == 0 and p.icmp_type is None
    with pytest.raises(FrozenInstanceError):
        p.packet_id = 2  # type: ignore[misc]


@pytest.mark.parametrize("key", TCP)
def test_missing(key: str) -> None:
    bad = TCP.copy()
    del bad[key]
    with pytest.raises(SchemaError):
        validate_record(bad, 1)


@pytest.mark.parametrize("key", [k for k, v in TCP.items() if type(v) is int])
@pytest.mark.parametrize("value", [False, True, 0.0, -1, "1", 1 << 65])
def test_numeric_types_and_bounds(key: str, value: object) -> None:
    with pytest.raises(SchemaError):
        validate_record({**TCP, key: value}, 1)


@pytest.mark.parametrize("change", [
    {"extra": 1}, {"packet_id": 0}, {"packet_id": 2}, {"schema_version": 2},
    {"ts_ns": 4294967296000000000}, {"original_len": 53}, {"original_len": 1 << 32},
    {"captured_len": 1048577, "original_len": 1048577}, {"tcp_seq": 1 << 32},
    {"tcp_ack": 1 << 32}, {"tcp_flags": 512}, {"src_port": 65536}, {"ip_id": 65536},
    {"tcp_payload_len": 65496, "captured_len": 65550, "original_len": 65550},
    {"tcp_payload_len": 1}, {"tcp_payload_len": None}, {"tcp_seq": None},
    {"ip_proto": 256}, {"ip_proto": 17}, {"ip_proto": None}, {"src_port": None},
    {"more_fragments": 0}, {"more_fragments": True}, {"fragment_offset": 8},
    {"src_ip": "01.2.3.4"}, {"dst_ip": "256.0.0.1"}, {"dst_ip": "::1"},
    {"src_mac": "AA:BB:CC:DD:EE:FF"}, {"src_mac": None}, {"ethertype": 1535},
    {"ethertype": 1536}, {"icmp_type": 0}, {"icmp_type": 0, "icmp_code": 0},
    {"parse_status": "unknown"}, {"parse_status": []}, {"parse_status": "malformed"},
    {"parse_status": "unsupported"}, {"parse_status": "truncated"},
    {**NO_L4}, {**NO_L4, "parse_status": "unsupported"},
    {**NO_L4, "parse_status": "unsupported", "fragment_offset": 65528},
    {**NO_L4, "parse_status": "malformed", "fragment_offset": 7},
    {**NO_L4, "ip_proto": 1, "icmp_type": 256, "icmp_code": 0},
    {**NO_L4, "ip_proto": 1, "icmp_type": 8, "icmp_code": False},
    {"tcp_payload_len": None, "parse_status": "truncated", "original_len": 54},
])
def test_invalid(change: dict[str, object]) -> None:
    with pytest.raises(SchemaError):
        validate_record({**TCP, **change}, 1)


@pytest.mark.parametrize("change", [
    {"captured_len": 1048576, "original_len": 4294967295, "tcp_payload_len": 65495},
    {**NO_TCP, "ip_proto": 17}, {**NO_L4, "ip_proto": 1, "icmp_type": 255, "icmp_code": 0},
    {**NO_L4, "parse_status": "unsupported", "fragment_offset": 65512},
    {**NO_L4, "parse_status": "malformed", "fragment_offset": 65528},
    {"tcp_payload_len": None, "parse_status": "truncated"},
])
def test_valid_boundaries(change: dict[str, object]) -> None:
    validate_record({**TCP, **change}, 1)


@pytest.mark.parametrize("invalid", [
    b"", b" ", b"[]", b"null", b"\xff{}", b"{invalid}", b'{"x":[1]}',
    b'{"x":' + b"[" * 1900 + b"]" * 1900 + b"}",
    b'{"x":' + b'{"x":' * 600 + b"0" + b"}" * 601,
    json.dumps(TCP).encode() + b"junk", json.dumps(TCP).encode() + b"{}",
    b'{"packet_id":1,' + json.dumps(TCP).encode()[1:],
    *[json.dumps(TCP).encode().replace(b'"tcp_seq": 0', b'"tcp_seq": ' + number)
      for number in (b"NaN", b"Infinity", b"-Infinity", b"0.0", b"0e0", b"true")],
])
def test_wire_rejection(invalid: bytes) -> None:
    with pytest.raises(SchemaError):
        decode_line(invalid, 1)

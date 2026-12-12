"""Validate observable invariants of the S1 v1 wire format."""

from dataclasses import fields
from ipaddress import IPv4Address
import json
import re
from typing import NoReturn

from .models import PacketRecord

_KEYS = frozenset(f.name for f in fields(PacketRecord))
_MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}")
_U32 = (1 << 32) - 1
_OPTIONAL_MAX = {
    "ethertype": 65535, "ip_proto": 255, "ip_id": 65535, "fragment_offset": 65528,
    "src_port": 65535, "dst_port": 65535, "tcp_seq": _U32, "tcp_ack": _U32,
    "tcp_flags": 511, "tcp_payload_len": 65495, "icmp_type": 255, "icmp_code": 255,
}


class SchemaError(ValueError):
    """Invalid record or framing. Never include the untrusted input in diagnostics."""


def _require(valid: bool) -> None:
    if not valid:
        raise SchemaError("invalid v1 record")


def _uint(value: object, maximum: int) -> None:
    _require(type(value) is int and 0 <= value <= maximum)


def _present(*values: object) -> bool:
    present = values[0] is not None
    _require(all((v is not None) == present for v in values))
    return present


def _check_layers(p: PacketRecord) -> None:
    mac = _present(p.src_mac, p.dst_mac)
    ip = _present(p.src_ip, p.dst_ip, p.ip_proto, p.ip_id, p.fragment_offset, p.more_fragments)
    ports = _present(p.src_port, p.dst_port)
    tcp = _present(p.tcp_seq, p.tcp_ack, p.tcp_flags)
    icmp = _present(p.icmp_type, p.icmp_code)
    payload = p.tcp_payload_len is not None
    status = p.parse_status
    cap = p.captured_len

    if status == "truncated":
        _require(cap < p.original_len and p.original_len >= 14)
    if mac:
        _require(cap >= 14)
        if p.ethertype != 2048:
            _require(status == "unsupported")
    else:
        _require(p.ethertype is None and (status == "malformed" or
                                         (status == "truncated" and cap < 14)))
    if ip:
        _require(p.ethertype == 2048 and cap >= 34)
    elif p.ethertype == 2048:
        _require(status == "malformed" or
                 (status == "truncated" and cap < 34 and p.original_len >= 34))

    fragment = bool(p.fragment_offset or p.more_fragments)
    if ip and status != "malformed":
        _require(p.fragment_offset is not None and p.fragment_offset + 20 <= 65535)
    if status == "ok":
        _require(ip and not fragment and (ports or icmp))
    if status == "unsupported" and ip and not fragment:
        # Unknown protocol or UDP surplus area. TCP and ICMP have no such case.
        _require(p.ip_proto not in (1, 6))
        if p.ip_proto == 17:
            _require(cap >= 43)
    if ports or tcp or icmp or payload:
        _require(ip and not fragment and status in ("ok", "truncated"))
        _require(ports == (p.ip_proto in (6, 17)) and tcp == (p.ip_proto == 6))
        _require(icmp == (p.ip_proto == 1) and (ports or icmp))
        _require(payload == (tcp and status == "ok"))
        _require(cap >= (54 if tcp else 42))
        if p.tcp_payload_len is not None:
            _require(cap >= 54 + p.tcp_payload_len)


def validate_record(obj: object, expected_id: int) -> PacketRecord:
    if type(obj) is not dict or obj.keys() != _KEYS:
        raise SchemaError("invalid v1 keys")
    _uint(obj["schema_version"], 1)
    _require(obj["schema_version"] == 1)
    _uint(obj["packet_id"], (1 << 64) - 1)
    _require(type(expected_id) is int and expected_id > 0 and obj["packet_id"] == expected_id)
    _uint(obj["ts_ns"], (1 << 32) * 10**9 - 1)
    _uint(obj["captured_len"], 1 << 20)
    _uint(obj["original_len"], _U32)
    _require(obj["captured_len"] <= obj["original_len"])
    for key, maximum in _OPTIONAL_MAX.items():
        if obj[key] is not None:
            _uint(obj[key], maximum)
    p = PacketRecord(**obj)
    _require(type(p.parse_status) is str and
             p.parse_status in ("ok", "unsupported", "truncated", "malformed"))
    _require(p.ethertype is None or p.ethertype >= 1536)
    _require(p.fragment_offset is None or p.fragment_offset % 8 == 0)
    _require(p.more_fragments is None or type(p.more_fragments) is bool)
    for mac in (p.src_mac, p.dst_mac):
        _require(mac is None or (type(mac) is str and _MAC.fullmatch(mac) is not None))
    for ip in (p.src_ip, p.dst_ip):
        if ip is not None:
            _require(type(ip) is str and len(ip) <= 15)
            try:
                _require(str(IPv4Address(ip)) == ip)
            except ValueError:
                raise SchemaError("invalid IPv4 address") from None
    _check_layers(p)
    return p


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise SchemaError("duplicate key")
    return obj


def _reject_number(_: str) -> NoReturn:
    raise SchemaError("non-integer number")


def decode_line(line: bytes, expected_id: int) -> PacketRecord:
    # No legal v1 key or string contains these delimiters. Reject nesting
    # before invoking the recursive JSON decoder, even on a very small stack.
    if line.count(b"{") != 1 or line.count(b"}") != 1 or b"[" in line or b"]" in line:
        raise SchemaError("expected flat object")
    try:
        obj = json.loads(line.decode("utf-8"), object_pairs_hook=_unique,
                         parse_float=_reject_number, parse_constant=_reject_number)
    except ValueError:
        raise SchemaError("invalid NDJSON") from None
    return validate_record(obj, expected_id)

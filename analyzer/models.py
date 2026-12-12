"""Immutable S1 metadata and per-import budgets (Linux, Python 3.11+)."""

from dataclasses import dataclass, fields
from math import isfinite
from typing import Literal

Status = Literal["ok", "unsupported", "truncated", "malformed"]


@dataclass(frozen=True, slots=True)
class PacketRecord:
    schema_version: int
    packet_id: int
    ts_ns: int
    captured_len: int
    original_len: int
    src_mac: str | None
    dst_mac: str | None
    ethertype: int | None
    src_ip: str | None
    dst_ip: str | None
    ip_proto: int | None
    ip_id: int | None
    fragment_offset: int | None
    more_fragments: bool | None
    src_port: int | None
    dst_port: int | None
    tcp_seq: int | None
    tcp_ack: int | None
    tcp_flags: int | None
    tcp_payload_len: int | None
    icmp_type: int | None
    icmp_code: int | None
    parse_status: Status


@dataclass(frozen=True, slots=True)
class Capture:
    records: tuple[PacketRecord, ...]


@dataclass(frozen=True, slots=True)
class ParserLimits:
    """Defaults are hard ceilings. Callers may only tighten individual budgets."""

    wall_seconds: float = 30.0
    cpu_soft: int = 20
    cpu_hard: int = 25
    address_bytes: int = 256 << 20
    stdout_bytes: int = 64 << 20
    stderr_bytes: int = 64 << 10
    line_bytes: int = 4 << 10  # excludes LF
    max_records: int = 100_000
    nofile: int = 32
    chunk_bytes: int = 64 << 10

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name == "wall_seconds":
                if not (type(value) in (int, float) and 0 < value <= field.default
                        and isfinite(value)):
                    raise ValueError(field.name)
            elif type(value) is not int or not 1 <= value <= field.default:
                raise ValueError(field.name)
        if self.cpu_soft > self.cpu_hard or self.nofile < 8 or self.address_bytes < 16 << 20:
            raise ValueError("invalid CPU, descriptor or address-space budget")

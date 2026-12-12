"""Capture-local, bidirectional frame statistics. Input is a validated S2.1 capture."""

from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import IPv4Address
from collections.abc import Sequence

from .evidence import EvidenceIndex, Exclusion, build_evidence_index, classify_packet
from .models import Capture


class Direction(StrEnum):
    A_TO_B = "a_to_b"
    B_TO_A = "b_to_a"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True, order=True)
class Endpoint:
    ip: IPv4Address
    port: int


@dataclass(frozen=True, slots=True)
class FlowKey:
    protocol: int
    a: Endpoint
    b: Endpoint


@dataclass(frozen=True, slots=True)
class IcmpKey:
    protocol: int
    a: IPv4Address
    b: IPv4Address


@dataclass(frozen=True, slots=True)
class FlowPacket:
    packet_id: int
    direction: Direction


@dataclass(frozen=True, slots=True)
class IcmpPacket(FlowPacket):
    icmp_type: int
    icmp_code: int


@dataclass(frozen=True, slots=True)
class DirectionStats:
    packets: int
    captured_bytes: int
    original_bytes: int
    truncated: int


@dataclass(frozen=True, slots=True)
class TrafficStats:
    total: DirectionStats
    a_to_b: DirectionStats
    b_to_a: DirectionStats
    unknown: DirectionStats
    first_ns: int
    last_ns: int

    @property
    def duration_ns(self) -> int:
        return self.last_ns - self.first_ns

    @property
    def throughput_bps(self) -> float | None:
        """Captured frame bits per second over the observed min/max window."""
        if not self.duration_ns:
            return None
        return self.total.captured_bytes * 8_000_000_000 / self.duration_ns


@dataclass(frozen=True, slots=True)
class FlowStats(TrafficStats):
    flow_id: int
    key: FlowKey
    evidence: tuple[FlowPacket, ...]


@dataclass(frozen=True, slots=True)
class IcmpStats(TrafficStats):
    key: IcmpKey
    evidence: tuple[IcmpPacket, ...]


@dataclass(frozen=True, slots=True)
class CaptureSummary:
    records: int
    port_packets: int
    icmp_packets: int
    excluded: int
    exclusions: tuple[tuple[Exclusion, int], ...]


@dataclass(frozen=True, slots=True)
class FlowTable:
    index: EvidenceIndex = field(repr=False)
    flows: tuple[FlowStats, ...]
    icmp: tuple[IcmpStats, ...]
    summary: CaptureSummary


def _direction(src: Endpoint | IPv4Address, dst: Endpoint | IPv4Address) -> Direction:
    if src == dst:
        return Direction.UNKNOWN
    return Direction.A_TO_B if src < dst else Direction.B_TO_A


_ZERO = DirectionStats(0, 0, 0, 0)


def _stats(index: EvidenceIndex, refs: Sequence[FlowPacket]) -> tuple[
    DirectionStats, DirectionStats, DirectionStats, DirectionStats, int, int
]:
    # Each packet belongs to just one group. Visit its original metadata once here.
    low = high = index.lookup(refs[0].packet_id).ts_ns
    sums: dict[Direction, list[int]] = {}
    for ref in refs:
        p = index.lookup(ref.packet_id)
        low = min(low, p.ts_ns)
        high = max(high, p.ts_ns)
        counts = sums.setdefault(ref.direction, [0, 0, 0, 0])
        counts[0] += 1
        counts[1] += p.captured_len
        counts[2] += p.original_len
        counts[3] += p.parse_status == "truncated"
    by_direction = {d: DirectionStats(*counts) for d, counts in sums.items()}
    total = DirectionStats(*(sum(column) for column in zip(*sums.values(), strict=True)))
    return (total, by_direction.get(Direction.A_TO_B, _ZERO),
            by_direction.get(Direction.B_TO_A, _ZERO),
            by_direction.get(Direction.UNKNOWN, _ZERO), low, high)


def build_flows(capture: Capture) -> FlowTable:
    """Number TCP/UDP keys in first-seen order. ICMP has its own portless groups."""
    index = build_evidence_index(capture)
    ports: dict[FlowKey, list[FlowPacket]] = {}
    icmp: dict[IcmpKey, list[IcmpPacket]] = {}
    exclusions: Counter[Exclusion] = Counter()
    for p in capture.records:
        rules = classify_packet(p)
        if not (rules.flow_eligible or rules.icmp_eligible):
            # Count one primary reason, even when several uses are excluded.
            reason = rules.icmp_exclusion if p.ip_proto == 1 else rules.flow_exclusion
            assert reason is not None
            exclusions[reason] += 1
            continue

        assert p.src_ip is not None and p.dst_ip is not None and p.ip_proto is not None
        src, dst = IPv4Address(p.src_ip), IPv4Address(p.dst_ip)
        if rules.flow_eligible:
            assert p.src_port is not None and p.dst_port is not None
            left, right = Endpoint(src, p.src_port), Endpoint(dst, p.dst_port)
            direction = _direction(left, right)
            if direction == Direction.B_TO_A:
                left, right = right, left
            key = FlowKey(p.ip_proto, left, right)
            ports.setdefault(key, []).append(FlowPacket(p.packet_id, direction))
        else:
            assert p.icmp_type is not None and p.icmp_code is not None
            group = IcmpKey(p.ip_proto, min(src, dst), max(src, dst))
            icmp.setdefault(group, []).append(
                IcmpPacket(p.packet_id, _direction(src, dst), p.icmp_type, p.icmp_code))

    flows = tuple(FlowStats(*_stats(index, refs), i, key, tuple(refs))
                  for i, (key, refs) in enumerate(ports.items(), 1))
    groups = tuple(IcmpStats(*_stats(index, refs), key, tuple(refs))
                   for key, refs in icmp.items())
    summary = CaptureSummary(len(capture.records), sum(f.total.packets for f in flows),
                             sum(f.total.packets for f in groups), exclusions.total(),
                             tuple(exclusions.items()))
    return FlowTable(index, flows, groups, summary)

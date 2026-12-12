"""Bounded observations, never a loss estimate. All IDs belong to one table."""

from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import StrEnum

from .connections import ConnectionKey, TcpConnection, TcpConnectionTable
from .evidence import classify_packet
from .flows import Direction
from .models import PacketRecord
from .sequence import (
    MAX_DISTANCE, MAX_SEGMENTS, Coverage, Observation, SequenceInterval, SequenceTracker,
    unwrap_seq,
)

_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16
_CONTROL = _SYN | _FIN | _RST
_PURE_FLAGS = _ACK | 0x40 | 0x80  # ECE and CWR remain visible on the record


class AckKind(StrEnum):
    UNANCHORED = "no_reverse_range"
    BASELINE = "initial_ack"
    ADVANCE = "ack_advance"
    SAME = "non_advancing_ack"
    DUPLICATE = "duplicate_ack_candidate"
    STALE = "stale_ack"
    BEYOND = "ack_beyond_coverage"
    AMBIGUOUS = "ambiguous_ack"
    STOPPED = "ack_tracking_stopped"


class Overlap(StrEnum):
    REPEAT = "duplicate_observation_candidate"
    RETRANSMISSION = "suspected_retransmission"
    PARTIAL = "ambiguous_overlap"


@dataclass(frozen=True, slots=True)
class TcpEvent:
    connection: ConnectionKey
    direction: Direction
    packet_id: int
    kind: Coverage
    interval: SequenceInterval | None
    overlap_bytes: int
    overlap: Overlap | None
    evidence_ids: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class TcpAck:
    connection: ConnectionKey
    direction: Direction  # packet carrying the ACK, opposite the sequence axis
    packet_id: int
    kind: AckKind
    previous: int | None
    position: int | None
    evidence_ids: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class TcpExclusion:
    packet_id: int
    reason: str
    connection: ConnectionKey | None = None
    cause_id: int | None = None


@dataclass(frozen=True, slots=True)
class TcpAnalysis:
    key: ConnectionKey
    packet_count: int
    events: tuple[TcpEvent, ...]
    acknowledgements: tuple[TcpAck, ...]
    exclusions: tuple[TcpExclusion, ...]


@dataclass(frozen=True, slots=True)
class TcpAnalysisTable:
    connections: TcpConnectionTable = field(repr=False)
    analyses: tuple[TcpAnalysis, ...]
    unassigned: tuple[TcpExclusion, ...]
    counts: tuple[tuple[str, int], ...]


@dataclass(slots=True)
class _Sender:
    """Sequence and reverse ACK history of a single sending direction."""

    start: int | None = None
    frontier: int | None = None
    data_end: int | None = None
    data_id: int | None = None
    ack: int | None = None
    ack_id: int | None = None
    pre_ack: int | None = None
    stopped: int | None = None
    fingerprints: dict[tuple[object, ...], int] = field(default_factory=dict)

    def send(self, row: PacketRecord, flags: int, obs: Observation,
             key: ConnectionKey, direction: Direction) -> TcpEvent:
        span = obs.interval
        ids = obs.witnesses
        overlap = None
        if span is not None:
            self.frontier = obs.contiguous_end
            if self.start is None:
                self.start = span.start
                if self.pre_ack == span.start or flags & _SYN:
                    self.ack = span.start
                elif self.pre_ack is not None:
                    self.stopped = self.ack_id
            if not flags & _CONTROL and (self.data_end is None or span.end > self.data_end):
                self.data_end, self.data_id = span.end, row.packet_id
            # Endpoints and protocol are fixed on this axis. Ignore observation
            # time and local number. No payload or TCP window is available.
            signature = (span, flags, row.tcp_ack, row.ip_id, row.src_mac, row.dst_mac,
                         row.captured_len, row.original_len)
            first = self.fingerprints.setdefault(signature, row.packet_id)
            if first != row.packet_id:
                overlap, ids = Overlap.REPEAT, (first,)
            elif obs.kind == Coverage.FULL:
                overlap = Overlap.RETRANSMISSION
            elif obs.kind == Coverage.PARTIAL:
                overlap = Overlap.PARTIAL
        return TcpEvent(key, direction, row.packet_id, obs.kind, span,
                        obs.overlap_bytes, overlap, ids)

    def confirm(self, p: PacketRecord, flags: int, key: ConnectionKey, d: Direction) -> TcpAck:
        raw = p.tcp_ack
        assert raw is not None
        previous = self.ack
        ids = (self.ack_id,) if self.ack_id is not None else ()
        position = None
        if self.stopped is not None:
            kind, ids = AckKind.STOPPED, (self.stopped,)
        elif self.frontier is None:
            # Remember an observed baseline only if the first later send
            # actually starts there. No interval can yet be confirmed.
            kind = AckKind.UNANCHORED
            if self.pre_ack is None:
                self.pre_ack, self.ack_id = raw, p.packet_id
            elif raw != self.pre_ack:
                self.stopped = p.packet_id
                kind = AckKind.AMBIGUOUS
        else:
            assert self.start is not None
            anchor = self.start if previous is None else previous
            position = unwrap_seq(raw, anchor)
            if (position is None or self.frontier - anchor > MAX_DISTANCE
                    or abs(position - anchor) > MAX_DISTANCE):
                kind, self.stopped = AckKind.AMBIGUOUS, p.packet_id
            elif position > self.frontier:
                kind, self.stopped = AckKind.BEYOND, p.packet_id
            elif position < anchor:
                kind = AckKind.STALE
            elif position == previous:
                kind = AckKind.SAME
                if (self.ack_id is not None and p.tcp_payload_len == 0
                        and not flags & ~_PURE_FLAGS and self.data_end is not None
                        and position < self.data_end <= self.frontier):
                    assert self.data_id is not None
                    kind, ids = AckKind.DUPLICATE, (self.ack_id, self.data_id)
            else:
                kind = AckKind.BASELINE if previous is None else AckKind.ADVANCE
                self.ack, self.ack_id = position, p.packet_id
        return TcpAck(key, d, p.packet_id, kind, previous, position, ids)


class _Gaps:
    """Index unassignable observations once. Never assign them to a connection."""

    def __init__(self, source: TcpConnectionTable) -> None:
        self.unknown: list[int] = []
        self.pairs: dict[tuple[str, str], list[int]] = defaultdict(list)
        self.flows: dict[int, list[int]] = defaultdict(list)
        self.excluded: list[TcpExclusion] = []
        self.events = {e.packet_id: e for e in source.events}
        for flow in source.flows.flows:
            if flow.key.protocol == 6:
                for ref in flow.evidence:
                    if self.events[ref.packet_id].connection is None:
                        self.flows[flow.flow_id].append(ref.packet_id)
        for pid in range(1, source.flows.summary.records + 1):
            event = self.events.get(pid)
            if event is not None:
                if event.connection is None:
                    self.excluded.append(TcpExclusion(pid, str(event.reason)))
                continue
            row = source.flows.index.lookup(pid)
            if row.ip_proto not in (None, 6) or row.ethertype not in (None, 2048):
                continue
            if row.ip_proto == 6 and row.src_ip is not None and row.dst_ip is not None:
                self.pairs[tuple(sorted((row.src_ip, row.dst_ip)))].append(pid)
            elif row.parse_status in ("malformed", "truncated"):
                self.unknown.append(pid)
            else:
                continue
            self.excluded.append(TcpExclusion(pid, "unresolved_tcp_or_outer_header"))

    def first(self, c: TcpConnection) -> int | None:
        pair = tuple(sorted((str(c.key.flow.a.ip), str(c.key.flow.b.ip))))
        first, last = c.packet_ids[0], c.packet_ids[-1]
        cutoff = last + 1
        for ids in (self.unknown, self.pairs.get(pair, []), self.flows.get(c.flow_id, [])):
            i = bisect_right(ids, first)
            if i < len(ids):
                cutoff = min(cutoff, ids[i])
        return cutoff if cutoff <= last else None


def _analyze(c: TcpConnection, source: TcpConnectionTable, gaps: _Gaps,
             tracker: SequenceTracker) -> TcpAnalysis:
    cutoff = gaps.first(c)
    lookup = source.flows.index.lookup
    segments: dict[Direction, list[tuple[int, int, int]]] = defaultdict(list)
    for pid in c.packet_ids:
        if cutoff is not None and pid >= cutoff:
            break
        event = gaps.events[pid]
        row = lookup(pid)
        if (event.connection != c.key or event.direction == Direction.UNKNOWN
                or not classify_packet(row).tcp_candidate):
            cutoff = pid
            break
        assert row.tcp_seq is not None and row.tcp_payload_len is not None
        flags = event.flags
        if not flags & _RST:
            length = row.tcp_payload_len + bool(flags & _SYN) + bool(flags & _FIN)
            if length:
                segments[event.direction].append((pid, row.tcp_seq, length))

    observed = {o.packet_id: o for items in segments.values() for o in tracker.track(items)}
    axes: dict[Direction, _Sender] = defaultdict(_Sender)
    sends: list[TcpEvent] = []
    acks: list[TcpAck] = []
    excluded: list[TcpExclusion] = []
    for pid in c.packet_ids:
        if cutoff is not None and pid >= cutoff:
            excluded.append(TcpExclusion(pid, "observation_gap", c.key, cutoff))
            continue
        e = gaps.events[pid]
        if e.flags & _RST:
            excluded.append(TcpExclusion(pid, "reset", c.key))
            continue
        p = lookup(pid)
        d = e.direction
        if pid in observed:
            obs = observed[pid]
            sends.append(axes[d].send(p, e.flags, obs, c.key, d))
            if obs.interval is None:
                cutoff = pid
                excluded.append(TcpExclusion(pid, obs.kind.value, c.key))
                continue
        if e.flags & _ACK:
            peer = Direction.B_TO_A if d == Direction.A_TO_B else Direction.A_TO_B
            acks.append(axes[peer].confirm(p, e.flags, c.key, d))
    return TcpAnalysis(c.key, len(c.packet_ids), tuple(sends), tuple(acks), tuple(excluded))


def analyze_tcp(connections: TcpConnectionTable, *,
                segment_limit: int = MAX_SEGMENTS) -> TcpAnalysisTable:
    """Use one bound chain only. Counts are observations, not distinct packet totals."""
    if type(connections) is not TcpConnectionTable:
        raise TypeError("expected TcpConnectionTable")
    tracker = SequenceTracker(segment_limit)
    gaps = _Gaps(connections)
    analyses = tuple(_analyze(c, connections, gaps, tracker) for c in connections.connections)
    counts: Counter[str] = Counter()
    for analysis in analyses:
        for event in analysis.events:
            counts[event.kind.value] += 1
            if event.overlap is not None:
                counts[event.overlap.value] += 1
        counts.update(a.kind.value for a in analysis.acknowledgements)
    return TcpAnalysisTable(connections, analyses, tuple(gaps.excluded), tuple(counts.items()))

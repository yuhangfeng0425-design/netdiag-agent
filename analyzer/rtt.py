"""Passive data-to-ACK intervals, using only the bound TCP observation table."""

from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass, field
from fractions import Fraction

from .connections import ConnectionKey
from .evidence import EvidenceIndex
from .flows import Direction
from .sequence import Coverage, SequenceInterval
from .tcp import AckKind, TcpAnalysis, TcpAnalysisTable, TcpEvent


@dataclass(frozen=True, slots=True)
class RttSample:
    connection: ConnectionKey
    direction: Direction
    send_packet_id: int
    ack_packet_id: int
    rtt_ns: int
    interval: SequenceInterval


@dataclass(frozen=True, slots=True)
class RttSummary:
    connection: ConnectionKey
    count: int
    min_ns: int | None
    max_ns: int | None
    mean_ns: Fraction | None


@dataclass(frozen=True, slots=True)
class RttExclusion:
    connection: ConnectionKey | None
    packet_id: int
    reason: str
    related_id: int | None = None


@dataclass(frozen=True, slots=True)
class RttAnalysis:
    tcp_analysis: TcpAnalysisTable = field(repr=False)
    samples: tuple[RttSample, ...]
    summaries: tuple[RttSummary, ...]
    exclusions: tuple[RttExclusion, ...]
    exclusion_counts: tuple[tuple[str, int], ...]


def _match(axis: Direction, analysis: TcpAnalysis, index: EvidenceIndex,
           rollback: list[int], excluded: list[RttExclusion]) -> list[RttSample]:
    key = analysis.key
    windows = [a for a in analysis.acknowledgements
               if a.direction != axis and a.kind == AckKind.ADVANCE]
    ids = [a.packet_id for a in windows]
    starts: list[int] = []
    ends: list[int] = []
    for ack in windows:
        assert ack.position is not None and ack.previous is not None
        starts.append(ack.previous)
        ends.append(ack.position)

    # An observation contributes once to every later intersecting ACK window.
    # Two difference arrays avoid enumerating send/ACK pairs for long spans.
    count = [0] * (len(ids) + 1)
    taint = [0] * (len(ids) + 1)
    exact: dict[int, TcpEvent] = {}
    for send in analysis.events:
        span = send.interval
        if send.direction != axis or span is None:
            continue
        first = max(bisect_right(ids, send.packet_id), bisect_right(ends, span.start))
        stop = min(len(ids), bisect_left(ends, span.end) + 1)
        if first >= stop or starts[first] >= span.end:
            excluded.append(RttExclusion(key, send.packet_id, "no_matching_advance"))
            continue
        count[first] += 1
        count[stop] -= 1
        if send.overlap is not None:
            taint[first] += 1
            taint[stop] -= 1
        if starts[first] == span.start and ends[first] == span.end:
            exact.setdefault(first, send)

    matches = []
    active = ambiguous = 0
    for i, ack in enumerate(windows):
        active += count[i]
        ambiguous += taint[i]
        candidate = exact.get(i)
        reply = index.lookup(ack.packet_id)
        assert reply.tcp_flags is not None
        if ambiguous:
            reason = "overlap_before_ack"
        elif active != 1:
            reason = "cumulative_or_missing"
        elif candidate is None:
            reason = "partial_confirmation"
        elif candidate.kind != Coverage.ADVANCE:
            reason = "uncertain_send_order"
        elif reply.tcp_payload_len or reply.tcp_flags & ~0xD0:
            # Only pure ACK, optionally ECE/CWR. The ACK flag was checked upstream.
            reason = "not_pure_ack"
        else:
            sent = index.lookup(candidate.packet_id)
            assert sent.tcp_flags is not None
            delta = reply.ts_ns - sent.ts_ns
            if sent.tcp_flags & 7:
                reason = "control_send"
            elif delta < 0:
                reason = "negative_delta"
            elif rollback[ack.packet_id] > sent.packet_id:
                reason = "clock_reversal"
            elif delta == 0:
                reason = "zero_delta"
            else:
                assert candidate.interval is not None
                matches.append(RttSample(key, axis, sent.packet_id, ack.packet_id,
                                         delta, candidate.interval))
                continue
        excluded.append(RttExclusion(key, ack.packet_id, reason,
                                     candidate.packet_id if candidate else None))
    return matches


def estimate_rtt(tcp_analysis: TcpAnalysisTable) -> RttAnalysis:
    """Per-instance exact statistics. Exclusions count decisions, not packets."""
    if type(tcp_analysis) is not TcpAnalysisTable:
        raise TypeError("expected TcpAnalysisTable")
    flows = tcp_analysis.connections.flows
    rollback = [0]
    previous = 0
    for pid in range(1, flows.summary.records + 1):
        now = flows.index.lookup(pid).ts_ns
        rollback.append(pid if now < previous else rollback[-1])
        previous = now

    samples: list[RttSample] = []
    summaries = []
    excluded = [RttExclusion(e.connection, e.packet_id, e.reason, e.cause_id)
                for e in tcp_analysis.unassigned]
    for analysis in tcp_analysis.analyses:
        excluded.extend(RttExclusion(e.connection, e.packet_id, e.reason, e.cause_id)
                        for e in analysis.exclusions)
        excluded.extend(RttExclusion(analysis.key, a.packet_id, a.kind.value)
                        for a in analysis.acknowledgements if a.kind != AckKind.ADVANCE)
        local = []
        for axis in (Direction.A_TO_B, Direction.B_TO_A):
            local.extend(_match(axis, analysis, flows.index, rollback, excluded))
        samples.extend(local)
        values = [s.rtt_ns for s in local]
        mean = Fraction(sum(values), len(values)) if values else None
        summaries.append(RttSummary(analysis.key, len(values), min(values, default=None),
                                    max(values, default=None), mean))
    counts = Counter(e.reason for e in excluded)
    return RttAnalysis(tcp_analysis, tuple(sorted(samples, key=lambda s: s.ack_packet_id)),
                       tuple(summaries), tuple(excluded), tuple(counts.items()))

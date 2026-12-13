"""End-to-end T04 labels and invariants. Real CLI, no fixture directory."""

from collections import Counter
from dataclasses import FrozenInstanceError
from fractions import Fraction
from pathlib import Path

import pytest

from analyzer import AnalysisResult, Capture, analyze_capture, classify_packet
from flow_samples import frame, read_frames
from t04_cases import CASES, Case, evaluate, run


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_manual_labels(tmp_path: Path, case: Case) -> None:
    report = evaluate(case, tmp_path)
    assert report["status"] == "PASS", (report["differences"], report["expected"], report["actual"])


def check_scope(r: AnalysisResult) -> None:
    assert r.rtt.tcp_analysis is r.tcp and r.tcp.connections is r.connections
    assert r.connections.flows is r.flows and r.flows.index is r.index
    lookup = r.index.lookup
    s = r.summary
    assert s.port_packets + s.icmp_packets + s.excluded == s.records
    assert sum(dict(s.exclusions).values()) == s.excluded
    groups = (*r.flows.flows, *r.flows.icmp)
    refs = [e.packet_id for f in groups for e in f.evidence]
    assert len(set(refs)) == len(refs) == s.port_packets + s.icmp_packets
    for f in groups:
        for d in ("a_to_b", "b_to_a", "unknown", "total"):
            rows = [lookup(e.packet_id) for e in f.evidence if d == "total" or e.direction == d]
            stat = getattr(f, d)
            assert stat.packets == len(rows)
            assert stat.captured_bytes == sum(p.captured_len for p in rows)
            assert stat.original_bytes == sum(p.original_len for p in rows)
            assert stat.truncated == sum(p.parse_status == "truncated" for p in rows)
        assert f.total.packets == f.a_to_b.packets + f.b_to_a.packets + f.unknown.packets

    tcp_refs = {e.packet_id: (f.key, e.direction) for f in r.flows.flows
                if f.key.protocol == 6 for e in f.evidence}
    events = {e.packet_id: e for e in r.connections.events}
    assert set(events) == set(tcp_refs)
    owned = {}
    for c, a, summary in zip(r.connections.connections, r.tcp.analyses, r.rtt.summaries, strict=True):
        assert c.key == a.key == summary.connection
        assert c.key.flow == r.flows.flows[c.flow_id-1].key
        assert a.packet_count == len(c.packet_ids)
        for pid in c.packet_ids:
            assert pid not in owned and events[pid].connection == c.key
            assert tcp_refs[pid] == (c.key.flow, events[pid].direction)
            assert classify_packet(lookup(pid)).tcp_candidate
            owned[pid] = c.key
        h = c.handshake
        ids = [h.syn_id, h.syn_ack_id, h.ack_id, c.rst_id]
        for fin in c.close.fins:
            ids.extend([fin.packet_id, fin.confirmed_by])
        assert all(owned[pid] == c.key for pid in ids if pid is not None)
        for e in (*a.events, *a.acknowledgements):
            assert e.connection == owned[e.packet_id] == a.key
            assert events[e.packet_id].direction == e.direction
            assert all(pid < e.packet_id and owned[pid] == a.key for pid in e.evidence_ids)
        for ex in a.exclusions:
            assert owned[ex.packet_id] == ex.connection == a.key
            if ex.cause_id is not None:
                lookup(ex.cause_id)
        values = [s.rtt_ns for s in r.rtt.samples if s.connection == c.key]
        assert summary.count == len(values)
        assert summary.mean_ns == (Fraction(sum(values), len(values)) if values else None)
        assert summary.min_ns == min(values, default=None) and summary.max_ns == max(values, default=None)
    assert owned == {pid: e.connection for pid, e in events.items() if e.connection is not None}
    for ex in r.tcp.unassigned:
        assert ex.packet_id not in owned
        lookup(ex.packet_id)
    for ex in r.rtt.exclusions:
        lookup(ex.packet_id)
        if ex.related_id is not None:
            lookup(ex.related_id)
    assert dict(r.rtt.exclusion_counts) == Counter(ex.reason for ex in r.rtt.exclusions)
    for sample in r.rtt.samples:
        x, y = sample.send_packet_id, sample.ack_packet_id
        assert x < y and owned[x] == owned[y] == sample.connection
        assert events[x].direction == sample.direction != events[y].direction
        assert lookup(y).tcp_flags & 16 and lookup(y).tcp_payload_len == 0
        assert lookup(x).tcp_payload_len == sample.interval.end - sample.interval.start > 0
        assert lookup(y).tcp_ack == sample.interval.end % 2**32
        assert lookup(y).ts_ns - lookup(x).ts_ns == sample.rtt_ns > 0


def test_evidence_invariants(tmp_path: Path) -> None:
    for case in CASES:
        if "error" not in case.expected:
            check_scope(run(case, tmp_path))


def test_determinism_and_ownership(tmp_path: Path) -> None:
    case = next(c for c in CASES if c.name == "WRAP")
    capture = read_frames(tmp_path / "first", case.frames)
    a, b = analyze_capture(capture), analyze_capture(capture)
    assert a.index is not b.index
    for p in capture.records:
        assert a.index.lookup(p.packet_id) is b.index.lookup(p.packet_id) is p
    assert (a.flows.flows, a.connections.connections, a.connections.events,
            a.tcp.analyses, a.rtt.samples, a.rtt.exclusions, a.rtt.summaries) == (
        b.flows.flows, b.connections.connections, b.connections.events,
        b.tcp.analyses, b.rtt.samples, b.rtt.exclusions, b.rtt.summaries)
    assert sum(dict(a.tcp.counts).values()) > a.summary.records
    with pytest.raises(FrozenInstanceError):
        a.rtt = b.rtt
    with pytest.raises(TypeError):
        AnalysisResult(a.rtt, b.flows)


def test_decision_denominators(tmp_path: Path) -> None:
    r = analyze_capture(read_frames(tmp_path / "data", [frame(data=5)]))
    assert r.summary.records == 1
    assert len(r.rtt.exclusions) == 2
    assert {e.packet_id for e in r.rtt.exclusions} == {1}
    assert dict(r.rtt.exclusion_counts) == {"no_matching_advance": 1, "no_reverse_range": 1}


@pytest.mark.parametrize("limit", [0, -1, True, 100001])
def test_segment_limit(limit: int) -> None:
    with pytest.raises(ValueError):
        analyze_capture(Capture(()), segment_limit=limit)


def test_invalid_batch(tmp_path: Path) -> None:
    row, = read_frames(tmp_path / "one", [frame()]).records
    with pytest.raises(ValueError, match="record budget"):
        analyze_capture(Capture((row,) * 100001))
    with pytest.raises(ValueError, match="consecutive"):
        analyze_capture(Capture((row, row)))
    with pytest.raises(TypeError):
        analyze_capture(None)

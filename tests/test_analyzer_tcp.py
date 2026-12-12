"""Candidate indicators over real parser output. All labels are local packet IDs."""

from pathlib import Path

import pytest

from analyzer import Capture, TcpAnalysisTable, analyze_tcp, build_flows, split_connections
from flow_samples import A, frame, read_frames


def analyze(tmp_path: Path, *rows: bytes, limit: int = 100_000) -> TcpAnalysisTable:
    capture = read_frames(tmp_path / "trace", rows)
    connections = split_connections(build_flows(capture))
    table = analyze_tcp(connections, segment_limit=limit)
    assert table.connections is connections
    for a in table.analyses:
        for event in (*a.events, *a.acknowledgements):
            assert event.connection == a.key
            assert all(1 <= pid < event.packet_id for pid in event.evidence_ids)
            assert table.connections.flows.index.lookup(event.packet_id) is capture.records[event.packet_id-1]
    return table


def test_hand_labels(tmp_path: Path) -> None:
    t = analyze(tmp_path, frame(seq=10, data=10, ts=99), frame(seq=20, data=10),
                frame(seq=40, data=5), frame(seq=30, data=10), frame(seq=10, data=10),
                frame(seq=10, flags=24, data=10), frame(seq=42, data=9))
    a, = t.analyses
    assert a.packet_count == 7
    assert [(e.kind, e.overlap, e.overlap_bytes) for e in a.events] == [
        ("advance", None, 0), ("advance", None, 0), ("forward_gap", None, 0),
        ("out_of_order_candidate", None, 0), ("full_overlap", "duplicate_observation_candidate", 10),
        ("full_overlap", "suspected_retransmission", 10), ("partial_overlap", "ambiguous_overlap", 3)]
    assert [e.evidence_ids for e in a.events[2:]] == [(2,), (1, 3), (1,), (1,), (3,)]
    assert dict(t.counts)["full_overlap"] == 2


def test_controls_wrap_zero(tmp_path: Path) -> None:
    t = analyze(tmp_path, frame(flags=2, seq=4294967295),
                frame(flags=18, reverse=True, seq=0, ack=0), frame(seq=0, ack=1),
                frame(flags=17, seq=0, ack=1, data=5))
    a, = t.analyses
    assert [(e.packet_id, e.interval.start, e.interval.end) for e in a.events] == [
        (1, 4294967295, 4294967296), (2, 0, 1), (4, 4294967296, 4294967302)]
    assert a.acknowledgements[0].position == 4294967296
    assert t.connections.flows.index.lookup(2).tcp_ack == 0


@pytest.mark.parametrize("flags,kind", [(16, "duplicate_ack_candidate"),
                                        (80, "duplicate_ack_candidate"),
                                        (144, "duplicate_ack_candidate"),
                                        (24, "non_advancing_ack")])
def test_duplicate_ack(tmp_path: Path, flags: int, kind: str) -> None:
    t = analyze(tmp_path, frame(reverse=True, ack=0), frame(seq=0, data=12, flags=0),
                frame(reverse=True, ack=0, flags=flags), frame(reverse=True, ack=12),
                frame(reverse=True, ack=0), frame(reverse=True, ack=12))
    a, = t.analyses
    assert [e.packet_id for e in a.events] == [2]
    assert [e.kind for e in a.acknowledgements] == [
        "no_reverse_range", kind, "ack_advance", "stale_ack", "non_advancing_ack"]
    if flags == 16:
        assert a.acknowledgements[1].evidence_ids == (1, 2)
    assert "suspected_retransmission" not in dict(t.counts)


def test_no_ack_no_reverse_or_wrong_direction(tmp_path: Path) -> None:
    t = analyze(tmp_path, frame(seq=1, data=5), frame(seq=6), frame(seq=6),
                frame(reverse=True, flags=0, ack=6), frame(reverse=True, ack=6))
    a, = t.analyses
    assert [e.packet_id for e in a.acknowledgements] == [1, 2, 3, 5]
    assert a.acknowledgements[-1].kind == "initial_ack"
    assert "duplicate_ack_candidate" not in dict(t.counts)


def test_coverage_gap_ack_stops(tmp_path: Path) -> None:
    t = analyze(tmp_path, frame(seq=10, data=5), frame(seq=20, data=5),
                frame(reverse=True, ack=25), frame(seq=15, data=5), frame(reverse=True, ack=25))
    assert [e.kind for e in t.analyses[0].acknowledgements if e.direction == "b_to_a"] == [
        "ack_beyond_coverage", "ack_tracking_stopped"]


@pytest.mark.parametrize("bad", [frame(data=2, cut=1), frame(cut=1), frame(fragment=1),
                                 frame(fragment=0x8000), frame(flags=2)])
def test_gap_barrier(tmp_path: Path, bad: bytes) -> None:
    t = analyze(tmp_path, frame(data=3), bad, frame(data=3))
    assert t.unassigned[0].packet_id == 2
    assert [e.packet_id for e in t.analyses[0].events] == [1]
    assert "full_overlap" not in dict(t.counts)


def test_unrelated_flow_not_interrupted(tmp_path: Path) -> None:
    t = analyze(tmp_path, frame(data=5), frame(sport=13, data=5, cut=1), frame(data=5))
    assert t.analyses[0].events[-1].kind == "full_overlap"


def test_reuse_and_direction(tmp_path: Path) -> None:
    syn = frame(flags=2, seq=10)
    t = analyze(tmp_path, syn, frame(reverse=True, flags=18, seq=10, ack=11),
                frame(seq=11, ack=11), frame(flags=4), syn,
                frame(reverse=True, flags=18, seq=15, ack=11), frame(seq=11, ack=16),
                frame(seq=11, ack=16, data=4), frame(seq=15, ack=16, data=4))
    first, second = t.analyses
    assert [e.packet_id for e in first.events] == [1, 2]
    assert [e.packet_id for e in second.events] == [5, 6, 8]
    assert all(e.kind == "advance" for e in first.events+second.events)
    assert t.unassigned[-1].packet_id == 9 and second.key.instance == 2


def test_ambiguous_sequence_and_capacity(tmp_path: Path) -> None:
    for seq, limit, reason in [(2**31+11, 10, "ambiguous_sequence"), (11, 1, "segment_limit")]:
        a, = analyze(tmp_path, frame(data=1), frame(seq=seq, data=2),
                     frame(seq=13, data=1), limit=limit).analyses
        assert a.events[-1].kind == reason and a.events[-1].interval is None
        assert a.exclusions[-1].cause_id == 2


def test_scope_and_empty(tmp_path: Path) -> None:
    first = analyze(tmp_path, frame(data=3))
    second = analyze(tmp_path, frame(seq=80, data=2))
    assert first.analyses[0].events[0].interval.start == 10
    assert second.analyses[0].events[0].interval.start == 80
    with pytest.raises(TypeError):
        analyze_tcp(first.connections, second.connections)  # type: ignore[call-arg]
    assert not analyze_tcp(split_connections(build_flows(Capture(())))).analyses
    assert not analyze(tmp_path, frame(dst=A, dport=1000, data=5)).analyses

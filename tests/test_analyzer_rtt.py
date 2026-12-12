"""Explicit packet/order/time labels, all read through the production CLI."""

from fractions import Fraction
from pathlib import Path

import pytest

from analyzer import RttAnalysis, analyze_tcp, build_flows, estimate_rtt, split_connections
from flow_samples import A, frame, read_frames


def observe(tmp_path: Path, *rows: bytes) -> RttAnalysis:
    capture = read_frames(tmp_path / "trace", rows)
    table = analyze_tcp(split_connections(build_flows(capture)))
    result = estimate_rtt(table)
    assert result.tcp_analysis is table
    for s in result.samples:
        assert 1 <= s.send_packet_id < s.ack_packet_id <= len(rows)
        assert table.connections.flows.index.lookup(s.send_packet_id) is capture.records[s.send_packet_id-1]
    return result


def handshake(seq: int = 100, data: int = 0, end: int = 101) -> tuple[bytes, ...]:
    return (frame(flags=2, seq=seq, data=data),
            frame(reverse=True, flags=18, seq=500, ack=end),
            frame(seq=end, ack=501))


def send(seq: int = 101, data: int = 5, ts: int = 10, flags: int = 16) -> bytes:
    return frame(seq=seq, ack=501, ts=ts, data=data, flags=flags)


def reply(ack: int = 106, ts: int = 30, flags: int = 16) -> bytes:
    return frame(reverse=True, seq=501, ack=ack, ts=ts, flags=flags)


def test_hand_labels(tmp_path: Path) -> None:
    base = 1_700_000_000_000_000_000
    result = observe(tmp_path, *handshake(), send(ts=base), reply(ts=base+13),
                     send(106, 2, base+14), reply(108, base+43),
                     frame(reverse=True, seq=501, ack=108, data=4, ts=base+45),
                     frame(seq=108, ack=505, ts=base+98))
    assert [(s.direction, s.send_packet_id, s.ack_packet_id, s.rtt_ns,
             s.interval.start, s.interval.end) for s in result.samples] == [
        ("a_to_b", 4, 5, 13, 101, 106), ("a_to_b", 6, 7, 29, 106, 108),
        ("b_to_a", 8, 9, 53, 501, 505)]
    summary, = result.summaries
    assert all(s.connection == summary.connection for s in result.samples)
    assert (summary.count, summary.min_ns, summary.max_ns, summary.mean_ns) == (3, 13, 53, Fraction(95, 3))
    assert dict(result.exclusion_counts) == {"not_pure_ack": 1, "control_send": 1,
                                             "non_advancing_ack": 3}
    print("expected_ns=[13,29,53]", "actual_ns=", [s.rtt_ns for s in result.samples],
          "max_error_ns=", max(abs(s.rtt_ns-n) for s, n in zip(result.samples, (13, 29, 53))),
          "exclusions=", dict(result.exclusion_counts))


def test_control_consumption(tmp_path: Path) -> None:
    r = observe(tmp_path, *handshake(data=2, end=103), send(103), reply(108),
                send(108, 2, 40, 17), reply(111, 50))
    assert [(s.send_packet_id, s.ack_packet_id, s.rtt_ns) for s in r.samples] == [(4, 5, 20)]
    assert (7, "control_send") in [(e.packet_id, e.reason) for e in r.exclusions]


def test_wrap(tmp_path: Path) -> None:
    r = observe(tmp_path, *handshake(4294967293, end=4294967294),
                send(4294967294, 2), reply(0), send(0, 5, 40), reply(5, 63))
    assert [(s.interval.end, s.rtt_ns) for s in r.samples] == [(4294967296, 20), (4294967301, 23)]


@pytest.mark.parametrize("rows,reason", [
    ([send(), reply(flags=0)], "no_matching_advance"),
    ([send(), frame(seq=106, ack=106, ts=30)], "no_matching_advance"),
    ([send(), reply(107), reply(106, 31)], "ack_beyond_coverage"),
    ([send(), reply(103), reply(106, 31)], "partial_confirmation"),
    ([send(), send(ts=11), reply()], "overlap_before_ack"),
    ([send(), send(ts=11, flags=24), reply()], "overlap_before_ack"),
    ([send(), send(104, 5, 11), reply(109)], "overlap_before_ack"),
    ([send(), send(106, 3, 11), reply(109)], "cumulative_or_missing"),
    ([send(), reply(ts=10)], "zero_delta"),
    ([send(), reply(ts=9)], "negative_delta"),
    ([send(), frame(protocol=17, ts=9), reply()], "clock_reversal"),
    ([send(), frame(data=3, cut=1, ts=11), reply()], "observation_gap"),
    ([send(), frame(fragment=1, ts=11), reply()], "unresolved_tcp_or_outer_header"),
    ([send(), frame(flags=2, seq=89), reply()], "unexpected_active_syn"),
    ([send(), send(2147483754, 1, 11), reply()], "ambiguous_sequence"),
    ([send(), frame(reverse=True, seq=501, ack=106, ts=30, data=1)], "not_pure_ack"),
])
def test_exclusions(tmp_path: Path, rows: list[bytes], reason: str) -> None:
    r = observe(tmp_path, *handshake(), *rows)
    assert not r.samples
    s, = r.summaries
    assert (s.count, s.min_ns, s.max_ns, s.mean_ns) == (0, None, None, None)
    assert reason in dict(r.exclusion_counts)


def test_stale_duplicate_and_later_repeat(tmp_path: Path) -> None:
    r = observe(tmp_path, *handshake(), send(), reply(101, 15), reply(), reply(101, 31),
                reply(106, 32), send(ts=33), send(106, 2, 35), reply(108, 47))
    assert [(s.send_packet_id, s.ack_packet_id, s.rtt_ns) for s in r.samples] == [
        (4, 6, 20), (10, 11, 12)]
    assert {"stale_ack", "duplicate_ack_candidate", "non_advancing_ack"} <= dict(r.exclusion_counts).keys()


def test_overlap_across_advances(tmp_path: Path) -> None:
    r = observe(tmp_path, *handshake(), send(), send(106, 5, 11), send(102, 7, 12),
                reply(), reply(111, 31), send(111, 2, 35), reply(113, 67))
    assert dict(r.exclusion_counts)["overlap_before_ack"] == 2
    assert [(s.send_packet_id, s.ack_packet_id, s.rtt_ns) for s in r.samples] == [(9, 10, 32)]


def test_baselines(tmp_path: Path) -> None:
    unknown = observe(tmp_path, send(), reply(), send(106, 5, 31), reply(111, 39))
    assert "initial_ack" in dict(unknown.exclusion_counts)
    assert [(s.send_packet_id, s.rtt_ns) for s in unknown.samples] == [(3, 8)]
    known = observe(tmp_path, reply(101, 1), send(), reply())
    assert [(s.send_packet_id, s.rtt_ns) for s in known.samples] == [(2, 20)]


def test_reuse(tmp_path: Path) -> None:
    r = observe(tmp_path, *handshake(), send(), frame(flags=4, ts=11),
                frame(flags=2, seq=100, ts=12), frame(reverse=True, flags=18, seq=600, ack=101, ts=13),
                frame(seq=101, ack=601, ts=14), reply())
    assert [(s.connection.instance, s.count) for s in r.summaries] == [(1, 0), (2, 0)]
    assert (9, "possible_previous_instance") in [(e.packet_id, e.reason) for e in r.exclusions]


def test_local_scope(tmp_path: Path) -> None:
    first = observe(tmp_path, *handshake(), send(), reply())
    second = observe(tmp_path, *handshake(), send(), reply(ts=11))
    assert first.samples[0].rtt_ns == 20 and second.samples[0].rtt_ns == 1
    with pytest.raises(TypeError):
        estimate_rtt(first.tcp_analysis, second.tcp_analysis)  # type: ignore[call-arg]
    assert not observe(tmp_path).summaries
    unknown = observe(tmp_path, frame(dst=A, dport=1000, data=1))
    assert not unknown.samples and dict(unknown.exclusion_counts) == {"unknown_direction": 1}


def test_many_pending(tmp_path: Path) -> None:
    r = observe(tmp_path, reply(0, 0), *(send(i, 1, i+1, 0) for i in range(4096)),
                reply(4096, 9000))
    assert not r.samples and dict(r.exclusion_counts)["cumulative_or_missing"] == 1

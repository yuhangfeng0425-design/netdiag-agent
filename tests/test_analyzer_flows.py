"""Independent counts, directions and IDs over real C -> Python imports."""

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from analyzer import Capture, DirectionStats, build_flows
from flow_samples import A, B, frame, many_frames, read_frames


def test_numeric_order_evidence_and_totals(tmp_path: Path) -> None:
    start = 1_700_000_000_000_000_000
    capture = read_frames(tmp_path / "reverse", [
        frame(reverse=True, ts=start+2_000_000_000),
        frame(data=10, cut=5, ts=start),
        frame(data=3, padding=4, cut=4, ts=start+1),
    ])
    table = build_flows(capture)
    flow, = table.flows
    assert (str(flow.key.a.ip), str(flow.key.b.ip)) == (A, B)
    assert (flow.key.a.port, flow.key.b.port, flow.key.protocol) == (1000, 80, 6)
    assert [(p.packet_id, p.direction) for p in flow.evidence] == [
        (1, "b_to_a"), (2, "a_to_b"), (3, "a_to_b")]
    assert flow.total == DirectionStats(3, 170, 179, 1)
    assert flow.a_to_b == DirectionStats(2, 116, 125, 1)
    assert flow.b_to_a == DirectionStats(1, 54, 54, 0)
    assert flow.unknown == DirectionStats(0, 0, 0, 0)
    assert (flow.first_ns, flow.last_ns, flow.duration_ns) == (start, start+2_000_000_000, 2_000_000_000)
    assert flow.throughput_bps == 680
    assert table.index.lookup(2) is capture.records[1]
    assert table.index.lookup(3).parse_status == "ok"
    with pytest.raises(FrozenInstanceError):
        flow.flow_id = 2  # type: ignore[misc]


@pytest.mark.parametrize("small,large", [(0, 65535), (2, 10), (443, 1000)])
def test_same_ip_port_order(tmp_path: Path, small: int, large: int) -> None:
    capture = read_frames(tmp_path / "ports", [
        frame(dst=A, sport=large, dport=small), frame(dst=A, sport=small, dport=large)])
    flow, = build_flows(capture).flows
    assert (flow.key.a.port, flow.key.b.port) == (small, large)
    assert [p.direction for p in flow.evidence] == ["b_to_a", "a_to_b"]


@pytest.mark.parametrize("protocol,size", [(6, 54), (17, 42)])
def test_unknown_direction(tmp_path: Path, protocol: int, size: int) -> None:
    same = frame(protocol=protocol, dst=A, sport=0, dport=0)
    flow, = build_flows(read_frames(tmp_path / "identical", [same, same])).flows
    assert flow.unknown == flow.total == DirectionStats(2, 2*size, 2*size, 0)
    assert flow.a_to_b.packets == flow.b_to_a.packets == 0
    assert all(p.direction == "unknown" for p in flow.evidence)


def test_protocol_and_first_seen_order(tmp_path: Path) -> None:
    capture = read_frames(tmp_path / "mixed", [
        frame(protocol=17, data=5, cut=2), frame(), frame(sport=9),
        frame(protocol=17, reverse=True), frame(reverse=True)])
    table = build_flows(capture)
    assert table.flows == build_flows(capture).flows
    assert [(f.flow_id, f.key.protocol, f.key.a.port, [r.packet_id for r in f.evidence])
            for f in table.flows] == [(1, 17, 1000, [1, 4]), (2, 6, 1000, [2, 5]), (3, 6, 9, [3])]
    assert table.flows[0].total == DirectionStats(2, 87, 89, 1)
    assert table.summary.port_packets == 5


def test_icmp_exclusions_and_conservation(tmp_path: Path) -> None:
    capture = read_frames(tmp_path / "icmp", [
        frame(), frame(protocol=1, ts=2),
        frame(protocol=1, reverse=True, icmp_type=3, code=1, ts=3),
        frame(protocol=1, data=4, cut=1), frame(data=4, fragment=0x2000),
        frame(fragment=1), frame(protocol=17, udp_length=7),
        frame(protocol=47), frame(protocol=17, data=5, udp_length=8),
        frame(protocol=17, data=5, udp_length=8, cut=1), frame(cut=1),
        frame(protocol=17, cut=1), frame(cut=53)])
    table = build_flows(capture)
    s = table.summary
    assert (s.records, s.port_packets, s.icmp_packets, s.excluded) == (13, 1, 2, 10)
    assert s.port_packets + s.icmp_packets + s.excluded == s.records
    assert dict(s.exclusions) == {"truncated_icmp": 1, "ipv4_fragment": 2, "malformed": 1,
                                  "unsupported": 2, "transport_fields_unavailable": 3,
                                  "missing_ethernet": 1}
    assert sum(dict(s.exclusions).values()) == s.excluded
    assert table.index.lookup(4).parse_status == "truncated"
    group, = table.icmp
    assert (group.key.protocol, str(group.key.a), str(group.key.b)) == (1, A, B)
    assert not hasattr(group.key.a, "port")
    assert group.total == DirectionStats(2, 84, 84, 0)
    assert [(r.packet_id, r.icmp_type, r.icmp_code, r.direction) for r in group.evidence] == [
        (2, 8, 0, "a_to_b"), (3, 3, 1, "b_to_a")]
    assert all(table.index.lookup(r.packet_id).src_port is None for r in group.evidence)


@pytest.mark.parametrize("count", [1, 2, 5])
def test_zero_window(tmp_path: Path, count: int) -> None:
    flow, = build_flows(read_frames(tmp_path / "zero", [frame(ts=7)]*count)).flows
    assert flow.duration_ns == 0 and flow.throughput_bps is None


def test_fractional_bps_and_nanoseconds(tmp_path: Path) -> None:
    base = 4_000_000_000_000_000_000
    table = build_flows(read_frames(tmp_path / "ns", [frame(ts=base+7), frame(ts=base)]))
    assert table.flows[0].duration_ns == 7
    assert table.flows[0].throughput_bps == pytest.approx(864_000_000_000 / 7)


def test_empty() -> None:
    table = build_flows(Capture(()))
    s = table.summary
    assert (s.records, s.port_packets, s.icmp_packets, s.excluded) == (0, 0, 0, 0)
    assert table.flows == table.icmp == s.exclusions == ()


def test_local_scope(tmp_path: Path) -> None:
    first = build_flows(read_frames(tmp_path / "first", [frame()]))
    second = build_flows(read_frames(tmp_path / "second", [frame(protocol=17)]))
    assert first.flows[0].flow_id == second.flows[0].flow_id == 1
    assert first.index.lookup(1).ip_proto == 6 and second.index.lookup(1).ip_proto == 17


@pytest.mark.parametrize("distinct", [False, True])
def test_scale(tmp_path: Path, distinct: bool) -> None:
    n = 100_000
    table = build_flows(read_frames(tmp_path / "large", many_frames(n, distinct)))
    assert len(table.flows) == (n if distinct else 1)
    assert table.summary.records == table.summary.port_packets == n
    assert table.flows[-1].evidence[-1].packet_id == n
    assert sum(f.total.captured_bytes for f in table.flows) == 5_400_000
    for f in table.flows:
        for field in ("packets", "captured_bytes", "original_bytes", "truncated"):
            assert sum(getattr(d, field) for d in (f.a_to_b, f.b_to_a, f.unknown)) == getattr(f.total, field)

"""Hand-labelled TCP observations. Every non-empty path uses the real parser."""

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from analyzer import Capture, TcpConnectionTable, build_flows, split_connections
from flow_samples import A, frame, many_frames, read_frames


def observe(tmp_path: Path, *rows: bytes) -> TcpConnectionTable:
    capture = read_frames(tmp_path / "controls", rows)
    flows = build_flows(capture)
    table = split_connections(flows)
    assert table.flows is flows
    ids = [e.packet_id for e in table.events]
    assert ids == sorted(set(ids))
    assert sorted(i for c in table.connections for i in c.packet_ids) == [
        e.packet_id for e in table.events if e.connection is not None]
    for event in table.events:
        assert flows.index.lookup(event.packet_id) is capture.records[event.packet_id - 1]
        assert (event.reason is None) == (event.connection is not None)
    return table


# Labels for the default A:1000 -> B:80 connection. Time deliberately decreases.
SYN = frame(flags=2, seq=100, ack=0, ts=30)
REPLY = frame(reverse=True, flags=18, seq=500, ack=101, ts=20)
ACK = frame(seq=101, ack=501, ts=10)
OPEN = (SYN, REPLY, ACK)
FIN_A = frame(flags=17, seq=101, ack=501)
FIN_B = frame(reverse=True, flags=17, seq=501, ack=102)
LAST = frame(seq=102, ack=502)
RESET = frame(reverse=True, flags=20, seq=501, ack=101)
REUSE = (frame(flags=2, seq=200), frame(reverse=True, flags=18, seq=700, ack=201),
         frame(seq=201, ack=701))


@pytest.mark.parametrize("reverse", [False, True])
def test_control_labels(tmp_path: Path, reverse: bool) -> None:
    rows = OPEN if not reverse else (
        frame(flags=2, seq=100, reverse=True), frame(flags=18, seq=500, ack=101),
        frame(seq=101, ack=501, reverse=True))
    table = observe(tmp_path, *rows)
    c, = table.connections
    assert c.key.flow == table.flows.flows[0].key
    assert c.key.instance == c.flow_id == 1
    assert c.packet_ids == (1, 2, 3)
    h = c.handshake
    assert (h.state, h.syn_id, h.syn_ack_id, h.ack_id) == ("complete", 1, 2, 3)
    assert [e.kind for e in table.events] == ["syn", "syn_ack", "handshake_ack"]
    assert [e.direction for e in table.events] == (
        ["b_to_a", "a_to_b", "b_to_a"] if reverse else ["a_to_b", "b_to_a", "a_to_b"])
    assert all(e.connection == c.key for e in table.events)
    assert c.close.state == "none" and c.rst_id is None and not c.limitations
    with pytest.raises(FrozenInstanceError):
        c.rst_id = 10  # type: ignore[misc]


def test_repeats(tmp_path: Path) -> None:
    t = observe(tmp_path, SYN, SYN, REPLY, REPLY, ACK)
    c, = t.connections
    assert (c.handshake.syn_id, c.handshake.syn_ack_id, c.handshake.ack_id) == (1, 3, 5)
    assert t.events[1].kind == "syn_repeat_candidate"
    assert t.events[3].kind == "syn_ack_repeat_candidate"


@pytest.mark.parametrize("rows", [
    (SYN, frame(flags=18, seq=500, ack=101), ACK),
    (SYN, frame(reverse=True, flags=18, seq=500, ack=100), ACK),
    (SYN, REPLY, frame(reverse=True, seq=101, ack=501)),
    (SYN, REPLY, frame(seq=101, ack=500)),
    (SYN, REPLY, frame(seq=100, ack=501)),
    (SYN, REPLY, frame(flags=0, seq=101, ack=501)),
    (frame(flags=2, seq=100, data=5), REPLY, ACK),
])
def test_mismatch(tmp_path: Path, rows: tuple[bytes, ...]) -> None:
    table = observe(tmp_path, *rows)
    c, = table.connections
    assert c.handshake.state == "ambiguous" and c.handshake.ack_id is None
    assert table.events[-1].reason == "handshake_mismatch"
    assert table.events[-1].connection is None


@pytest.mark.parametrize("rows,state,ids", [
    ((REPLY, ACK), "partial", (None, 1, None)),
    ((SYN, ACK), "ambiguous", (1, None, None)),
    ((SYN, REPLY), "partial", (1, 2, None)),
    ((SYN,), "partial", (1, None, None)),
    ((ACK,), "midstream", (None, None, None)),
    ((frame(data=12), ACK), "midstream", (None, None, None)),
])
def test_missing_handshake(tmp_path: Path, rows: tuple[bytes, ...], state: str,
                           ids: tuple[int | None, ...]) -> None:
    c, = observe(tmp_path, *rows).connections
    h = c.handshake
    assert h.state == state and (h.syn_id, h.syn_ack_id, h.ack_id) == ids


def test_syn_data_and_wrap(tmp_path: Path) -> None:
    table = observe(tmp_path, frame(flags=2, seq=4294967294, data=4),
                    frame(reverse=True, flags=18, seq=4294967295, ack=3, data=2),
                    frame(seq=3, ack=2, data=1))
    assert table.connections[0].handshake.state == "complete"


@pytest.mark.parametrize("start,extra,reason", [
    ((SYN,), frame(reverse=True, flags=2, seq=500), "possible_simultaneous_open"),
    (OPEN, frame(flags=2, seq=200, ts=4_000_000_000_000_000_000), "unexpected_active_syn"),
    (OPEN, frame(flags=3), "conflicting_flags"),
    ((ACK,), SYN, "unexpected_active_syn"),
])
def test_uncertain_ownership(tmp_path: Path, start: tuple[bytes, ...], extra: bytes,
                             reason: str) -> None:
    t = observe(tmp_path, *start, extra, ACK, RESET)
    c, = t.connections
    assert c.packet_ids == tuple(range(1, len(start)+1)) and c.rst_id is None
    assert t.events[-3].reason == reason
    assert t.events[-1].reason == "unresolved_ownership"
    assert all(e.connection is None for e in t.events[-3:])


def test_close_labels_and_reuse(tmp_path: Path) -> None:
    t = observe(tmp_path, *OPEN, FIN_A, FIN_B, LAST, FIN_B, *REUSE)
    first, second = t.connections
    assert first.close.state == "complete"
    assert [(f.direction, f.packet_id, f.confirmed_by) for f in first.close.fins] == [
        ("a_to_b", 4, 5), ("b_to_a", 5, 6)]
    assert first.packet_ids == (1, 2, 3, 4, 5, 6)
    assert t.events[6].reason == "after_boundary"
    assert first.key.flow == second.key.flow and second.key.instance == 2
    assert second.packet_ids == (8, 9, 10) and second.handshake.state == "complete"


@pytest.mark.parametrize("rows,state,confirmations", [
    ((FIN_A,), "one_fin", [None]),
    ((FIN_A, frame(reverse=True, seq=501, ack=102)), "one_fin", [5]),
    ((FIN_A, FIN_A, FIN_B), "both_fins_unconfirmed", [6, None]),
    ((FIN_A, frame(reverse=True, flags=1, seq=501, ack=102)), "both_fins_unconfirmed", [None, None]),
    ((FIN_A, FIN_B, frame(seq=102, ack=501)), "both_fins_unconfirmed", [5, None]),
    ((FIN_A, FIN_B, frame(seq=102, flags=0, ack=502)), "both_fins_unconfirmed", [5, None]),
    ((FIN_A, FIN_B, frame(seq=101, ack=502)), "ambiguous", [5, None]),
    ((FIN_A, frame(flags=17, seq=102, ack=501)), "ambiguous", [None]),
    ((FIN_A, FIN_A, FIN_B, FIN_B, LAST), "complete", [6, 8]),
])
def test_fin_evidence(tmp_path: Path, rows: tuple[bytes, ...], state: str,
                      confirmations: list[int | None]) -> None:
    table = observe(tmp_path, *OPEN, *rows)
    c, = table.connections
    assert c.close.state == state
    assert [f.confirmed_by for f in c.close.fins] == confirmations
    assert c.close.fins[0].packet_id == 4
    if rows.count(FIN_A) > 1:
        assert table.events[4].kind == "fin_repeat_candidate"


def test_fin_data_wrap_and_separate_acks(tmp_path: Path) -> None:
    t = observe(tmp_path, frame(flags=17, seq=4294967293, data=4, ack=60),
                frame(reverse=True, seq=60, ack=2),
                frame(reverse=True, flags=17, seq=60, ack=2, data=5),
                frame(seq=2, ack=66))
    c, = t.connections
    assert c.handshake.state == "midstream" and c.close.state == "complete"
    assert [(f.packet_id, f.confirmed_by) for f in c.close.fins] == [(1, 2), (3, 4)]


def test_reset_reuse_and_late_packets(tmp_path: Path) -> None:
    t = observe(tmp_path, *OPEN, RESET, RESET, FIN_A, *REUSE, LAST, RESET, FIN_B)
    first, second = t.connections
    assert first.rst_id == 4 and first.close.state == "none"
    rst = t.events[3]
    assert (rst.packet_id, rst.direction, rst.kind, rst.flags, rst.connection) == (
        4, "b_to_a", "rst", 20, first.key)
    assert [e.reason for e in t.events[4:6]] == ["after_boundary"] * 2
    assert second.packet_ids == (7, 8, 9) and second.rst_id is None
    assert "reuse_after_observed_rst" in second.limitations
    assert all(e.reason == "possible_previous_instance" for e in t.events[9:])


def test_same_isn_new_peer_and_identical_old_reply(tmp_path: Path) -> None:
    table = observe(tmp_path, *OPEN, RESET, SYN, REPLY,
                    frame(reverse=True, flags=18, seq=800, ack=101), frame(seq=101, ack=801))
    _, second = table.connections
    assert "reused_initial_sequence" in second.limitations
    assert table.events[5].reason == "possible_previous_instance"
    assert second.packet_ids == (5, 7, 8)
    assert second.handshake.state == "complete"


def test_identical_pair_is_ambiguous(tmp_path: Path) -> None:
    table = observe(tmp_path, *OPEN, RESET, *OPEN)
    _, second = table.connections
    assert second.handshake.state != "complete"
    assert second.packet_ids == (5,)
    assert table.events[-1].connection is None


def test_excluded_controls_do_not_advance(tmp_path: Path) -> None:
    table = observe(tmp_path, frame(flags=2, data=4, cut=1), SYN,
                    frame(reverse=True, flags=18, seq=500, ack=101, data=2, cut=1),
                    frame(data=4, fragment=0x2000), frame(flags=2, cut=1), REPLY,
                    frame(seq=101, ack=501, data=1, cut=1), ACK,
                    frame(flags=4, data=1, cut=1), frame(flags=17, data=1, cut=1))
    c, = table.connections
    assert c.packet_ids == (2, 6, 8)
    assert c.handshake.ack_id == 8 and c.rst_id is None and not c.close.fins
    assert [e.packet_id for e in table.events if e.reason == "not_tcp_candidate"] == [1, 3, 7, 9, 10]
    assert table.flows.summary.port_packets == 8


def test_unknown_direction(tmp_path: Path) -> None:
    t = observe(tmp_path, frame(dst=A, sport=80, dport=80, flags=2))
    assert not t.connections and t.events[0].reason == "unknown_direction"


def test_interleaved_flows(tmp_path: Path) -> None:
    t = observe(tmp_path, SYN, frame(protocol=17), frame(sport=20, flags=2),
                frame(protocol=1), REPLY, frame(sport=20, flags=4), ACK)
    assert [(c.flow_id, c.key.instance, c.packet_ids, c.rst_id) for c in t.connections] == [
        (1, 1, (1, 5, 7), None), (3, 1, (3, 6), 6)]
    assert [e.packet_id for e in t.events] == [1, 3, 5, 6, 7]
    assert t.connections[0].handshake.state == "complete"


def test_empty_and_scope(tmp_path: Path) -> None:
    empty = split_connections(build_flows(Capture(())))
    assert empty.connections == empty.events == ()
    a = read_frames(tmp_path / "a", [RESET])
    b = read_frames(tmp_path / "b", [SYN])
    table = build_flows(a)
    assert split_connections(table).flows.index.lookup(1) is a.records[0]
    assert split_connections(build_flows(b)).connections[0].rst_id is None
    with pytest.raises(TypeError):
        split_connections(b, table)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        split_connections(a)  # type: ignore[arg-type]


@pytest.mark.parametrize("mode", ["single", "distinct", "reuse"])
def test_scale(tmp_path: Path, mode: str) -> None:
    n = 100_000
    if mode == "reuse":
        frames = (r for i in range(n // 2) for r in (
            frame(flags=2, seq=i), frame(reverse=True, flags=20, ack=i+1)))
    else:
        frames = many_frames(n, mode == "distinct")
    table = split_connections(build_flows(read_frames(tmp_path / "load", frames)))
    assert len(table.events) == n
    assert len(table.connections) == {"single": 1, "distinct": n, "reuse": n//2}[mode]
    assert sum(len(c.packet_ids) for c in table.connections) == n
    assert table.events[-1].packet_id == n


def test_two_plausible_replies_do_not_select_first(tmp_path: Path) -> None:
    other_reply = frame(reverse=True, flags=18, seq=900, ack=101)
    t = observe(tmp_path, SYN, REPLY, other_reply, ACK)
    c, = t.connections
    assert c.handshake.state == "ambiguous" and c.handshake.ack_id is None
    assert t.events[2].connection is None and t.events[3].connection is None


def test_old_reset_cannot_end_reused_isn_attempt(tmp_path: Path) -> None:
    # The old reset also acknowledges the identical new SYN. No peer anchor yet.
    t = observe(tmp_path, *OPEN, RESET, SYN, RESET,
                frame(reverse=True, flags=18, seq=800, ack=101), frame(seq=101, ack=801))
    _, second = t.connections
    assert t.events[5].reason == "possible_previous_instance"
    assert second.rst_id is None and second.handshake.ack_id == 8


def test_reused_handshake_and_anchored_close(tmp_path: Path) -> None:
    t = observe(tmp_path, *OPEN, RESET, *REUSE,
                frame(flags=17, seq=201, ack=701, data=4),
                frame(reverse=True, flags=17, seq=701, ack=206, data=7),
                frame(seq=206, ack=709))
    _, second = t.connections
    assert second.close.state == "complete"
    assert [f.confirmed_by for f in second.close.fins] == [9, 10]


def test_late_repeated_syn_after_handshake(tmp_path: Path) -> None:
    t = observe(tmp_path, *OPEN, SYN)
    c, = t.connections
    assert t.events[-1].kind == "syn_repeat_candidate"
    assert t.events[-1].connection is None
    assert c.handshake.state == "complete"


def test_equal_syn_end_from_different_payload_sizes(tmp_path: Path) -> None:
    # SYN 97 plus 3 data bytes and SYN 100 both consume through ACK 101.
    table = observe(tmp_path, *OPEN, RESET, frame(flags=2, seq=97, data=3), RESET)
    assert table.events[-1].reason == "possible_previous_instance"
    assert table.connections[1].rst_id is None


def test_partial_syn_ack_does_not_complete(tmp_path: Path) -> None:
    t = observe(tmp_path, SYN, frame(reverse=True, flags=18, seq=500, ack=101, data=2), ACK)
    c, = t.connections
    assert c.handshake.ack_id is None and c.handshake.state == "ambiguous"


def test_prior_connection_after_new_syn_not_assigned(tmp_path: Path) -> None:
    table = observe(tmp_path, *OPEN, FIN_A, FIN_B, LAST, REUSE[0], ACK, REPLY,
                    REUSE[1], REUSE[2], frame(seq=10000, ack=20000, data=5))
    c = table.connections[1]
    assert c.packet_ids == (7, 10, 11)
    assert all(table.events[i-1].connection is None for i in (8, 9, 12))
    assert table.events[-1].reason == "possible_previous_instance"


# F07/F08. Capture begins with a reply. There is no observed first SYN.
@pytest.mark.parametrize("tail", [(REPLY, ACK), (RESET,)], ids=["F07", "F08"])
def test_historical_partial_controls(tmp_path: Path, tail: tuple[bytes, ...]) -> None:
    table = observe(tmp_path, REPLY, RESET, SYN, *tail)
    old, new = table.connections
    assert (old.packet_ids, old.handshake.state, old.rst_id) == ((1, 2), "partial", 2)
    print(new.packet_ids, new.handshake.state, new.rst_id)
    assert new.packet_ids == (3,)
    assert new.handshake.state != "complete" and new.rst_id is None
    assert table.events[3].connection is None
    assert table.events[3].reason == "possible_previous_instance"


@pytest.mark.parametrize("old", [REPLY, RESET], ids=["reply", "reset"])
def test_historical_then_distinct_reply(tmp_path: Path, old: bytes) -> None:
    reply = frame(reverse=True, flags=18, seq=600, ack=101)
    t = observe(tmp_path, REPLY, RESET, SYN, old, reply, reply, frame(seq=101, ack=601))
    new = t.connections[1]
    assert new.packet_ids == (3, 5, 6, 7)
    assert new.handshake.state == "complete" and new.handshake.syn_ack_id == 5
    assert t.events[5].kind == "syn_ack_repeat_candidate"


def test_historical_reply_different_direction(tmp_path: Path) -> None:
    t = observe(tmp_path, frame(flags=18, seq=500, ack=101), RESET, *OPEN)
    assert t.connections[1].handshake.state == "complete"


@pytest.mark.parametrize("old", [
    frame(flags=20, seq=501, ack=101),  # other direction
    frame(reverse=True, flags=4, seq=501, ack=101),  # no ACK semantics
    frame(reverse=True, flags=20, seq=501, ack=111),
    frame(reverse=True, flags=20, seq=601, ack=101),
])
def test_historical_reset_partial_match(tmp_path: Path, old: bytes) -> None:
    t = observe(tmp_path, old, SYN, RESET)
    assert t.connections[1].rst_id == 3


def test_historical_reset_after_new_handshake(tmp_path: Path) -> None:
    t = observe(tmp_path, RESET, *OPEN, RESET)
    assert t.connections[1].rst_id is None
    assert t.events[-1].reason == "possible_previous_instance"


def test_historical_reply_with_data(tmp_path: Path) -> None:
    old = frame(reverse=True, flags=18, ack=101, seq=499, data=1)
    t = observe(tmp_path, old, RESET, SYN, old, ACK)
    assert t.connections[1].handshake.state != "complete"
    assert t.events[3].reason == "possible_previous_instance"

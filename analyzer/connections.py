"""Conservative TCP control observations over a capture-bound flow table."""

from dataclasses import dataclass, field
from enum import StrEnum

from .evidence import classify_packet
from .flows import Direction, FlowKey, FlowStats, FlowTable
from .models import PacketRecord

_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16
_MASK = (1 << 32) - 1


class HandshakeState(StrEnum):
    MIDSTREAM = "midstream"
    PARTIAL = "partial"
    COMPLETE = "complete"
    AMBIGUOUS = "ambiguous"


class CloseState(StrEnum):
    NONE = "none"
    HALF = "one_fin"
    BOTH = "both_fins_unconfirmed"
    COMPLETE = "complete"
    AMBIGUOUS = "ambiguous"


class EventKind(StrEnum):
    EXCLUDED = "excluded"
    SYN = "syn"
    SYN_REPEAT = "syn_repeat_candidate"
    SYN_ACK = "syn_ack"
    SYN_ACK_REPEAT = "syn_ack_repeat_candidate"
    HANDSHAKE_ACK = "handshake_ack"
    FIN = "fin"
    FIN_REPEAT = "fin_repeat_candidate"
    FIN_ACK = "fin_ack"
    RST = "rst"
    OTHER = "other"


class Limitation(StrEnum):
    NOT_CANDIDATE = "not_tcp_candidate"
    UNKNOWN_DIRECTION = "unknown_direction"
    CONFLICTING_FLAGS = "conflicting_flags"
    ACTIVE_SYN = "unexpected_active_syn"
    SIMULTANEOUS = "possible_simultaneous_open"
    HANDSHAKE_MISMATCH = "handshake_mismatch"
    COMPETING_REPLIES = "competing_syn_ack"
    NO_SYN = "initial_syn_not_observed"
    AFTER_BOUNDARY = "after_boundary"
    AFTER_RST = "reuse_after_observed_rst"
    REUSED_ISN = "reused_initial_sequence"
    REUSED_SYN_END = "reused_syn_end"
    POSSIBLE_OLD = "possible_previous_instance"
    FIN_CONFLICT = "conflicting_fin_or_post_fin_data"
    UNCERTAIN = "unresolved_ownership"


@dataclass(frozen=True, slots=True)
class ConnectionKey:
    flow: FlowKey
    instance: int


@dataclass(frozen=True, slots=True)
class HandshakeObservation:
    state: HandshakeState
    syn_id: int | None
    syn_ack_id: int | None
    ack_id: int | None


@dataclass(frozen=True, slots=True)
class FinObservation:
    direction: Direction
    packet_id: int
    confirmed_by: int | None


@dataclass(frozen=True, slots=True)
class CloseObservation:
    state: CloseState
    fins: tuple[FinObservation, ...]


@dataclass(frozen=True, slots=True)
class TcpConnectionEvent:
    packet_id: int
    direction: Direction
    flags: int
    kind: EventKind
    connection: ConnectionKey | None
    reason: Limitation | None


@dataclass(frozen=True, slots=True)
class TcpConnection:
    key: ConnectionKey
    flow_id: int
    packet_ids: tuple[int, ...]
    handshake: HandshakeObservation
    close: CloseObservation
    rst_id: int | None
    limitations: tuple[Limitation, ...]


@dataclass(frozen=True, slots=True)
class TcpConnectionTable:
    flows: FlowTable = field(repr=False)
    connections: tuple[TcpConnection, ...]
    events: tuple[TcpConnectionEvent, ...]  # One per TCP flow packet, in file order.


def _peer(d: Direction) -> Direction:
    return Direction.B_TO_A if d == Direction.A_TO_B else Direction.A_TO_B


def _end(p: PacketRecord) -> int:
    """Only for a candidate carrying exactly one of SYN and FIN."""
    assert p.tcp_seq is not None and p.tcp_payload_len is not None
    return (p.tcp_seq + p.tcp_payload_len + 1) & _MASK


def _kind(flags: int) -> EventKind:
    if flags & _RST:
        return EventKind.RST
    if flags & _SYN:
        return EventKind.SYN_ACK if flags & _ACK else EventKind.SYN
    return EventKind.FIN if flags & _FIN else EventKind.OTHER


def _same_control(first: PacketRecord, p: PacketRecord) -> bool:
    return (first.tcp_seq, first.tcp_payload_len) == (p.tcp_seq, p.tcp_payload_len)


@dataclass(slots=True)
class _Instance:
    key: ConnectionKey
    origin: Direction
    syn: PacketRecord | None = None
    reply: PacketRecord | None = None
    final_id: int | None = None
    rst_id: int | None = None
    ids: list[int] = field(default_factory=list)
    fins: dict[Direction, PacketRecord] = field(default_factory=dict)
    confirmed: dict[Direction, int] = field(default_factory=dict)
    limits: dict[Limitation, None] = field(default_factory=dict)
    blocked: bool = False

    @property
    def boundary(self) -> bool:
        return self.rst_id is not None or len(self.confirmed) == 2

    def freeze(self, flow_id: int) -> TcpConnection:
        if self.final_id is not None:
            handshake = HandshakeState.COMPLETE
        elif self.blocked or Limitation.HANDSHAKE_MISMATCH in self.limits:
            handshake = HandshakeState.AMBIGUOUS
        elif self.syn is not None or self.reply is not None:
            handshake = HandshakeState.PARTIAL
        else:
            handshake = HandshakeState.MIDSTREAM
        if self.blocked and self.fins:
            close = CloseState.AMBIGUOUS
        elif len(self.confirmed) == 2:
            close = CloseState.COMPLETE
        elif len(self.fins) == 2:
            close = CloseState.BOTH
        else:
            close = CloseState.HALF if self.fins else CloseState.NONE
        return TcpConnection(
            self.key, flow_id, tuple(self.ids),
            HandshakeObservation(handshake, self.syn.packet_id if self.syn else None,
                                 self.reply.packet_id if self.reply else None, self.final_id),
            CloseObservation(close, tuple(FinObservation(d, p.packet_id, self.confirmed.get(d))
                                          for d, p in self.fins.items())),
            self.rst_id, tuple(self.limits))

    def observe_close(self, p: PacketRecord, d: Direction, flags: int) -> EventKind | None:
        own, other = self.fins.get(d), self.fins.get(_peer(d))
        kind = EventKind.OTHER
        if flags & _FIN:
            if own and not _same_control(own, p):
                return None
            kind = EventKind.FIN_REPEAT if own else EventKind.FIN
            self.fins.setdefault(d, p)
        elif own and (p.tcp_payload_len != 0 or p.tcp_seq != _end(own)):
            return None
        if (other and flags & _ACK and p.tcp_ack == _end(other)
                and _peer(d) not in self.confirmed):
            self.confirmed[_peer(d)] = p.packet_id
            if kind == EventKind.OTHER:
                kind = EventKind.FIN_ACK
        return kind

    def anchored(self, p: PacketRecord, d: Direction, flags: int) -> bool:
        # After reuse only accept controls tied to known handshake/FIN ends.
        # No data-range tracking. Unanchored packets remain at flow scope.
        if self.syn is None or self.reply is None or self.final_id is None or not flags & _ACK:
            return False
        left, right = (self.syn, self.reply) if d == self.origin else (self.reply, self.syn)
        own = self.fins.get(d)
        if own and flags & _FIN and _same_control(own, p):
            return p.tcp_ack == _end(self.fins.get(_peer(d), right))
        return (p.tcp_seq == _end(self.fins.get(d, left))
                and p.tcp_ack == _end(self.fins.get(_peer(d), right)))


class _Stream:
    """At most one live observation per flow. Never search old connections."""

    def __init__(self, flow: FlowStats, output: list[TcpConnection]) -> None:
        self.flow = flow
        self.output = output
        self.current: _Instance | None = None
        self.starts: set[tuple[Direction, int]] = set()
        self.syn_ends: set[tuple[Direction, int]] = set()
        # Map the observed control relationship to its first observation
        # instance. A partial SYN+ACK supplies a peer ACK, not a guessed ISN.
        self.replies: dict[tuple[Direction, int, int], int] = {}
        self.resets: dict[tuple[Direction, int, int | None], int] = {}

    def finish(self) -> None:
        if self.current:
            self.output.append(self.current.freeze(self.flow.flow_id))

    def observe(self, p: PacketRecord, d: Direction) -> TcpConnectionEvent:
        flags = p.tcp_flags
        assert flags is not None
        kind = _kind(flags)
        c = self.current

        def unresolved(why: Limitation, *, block: bool = False) -> TcpConnectionEvent:
            if c and not c.boundary and why != Limitation.NOT_CANDIDATE:
                c.limits[why] = None
                c.blocked |= block
            return TcpConnectionEvent(p.packet_id, d, flags, kind, None, why)

        if not classify_packet(p).tcp_candidate:
            kind = EventKind.EXCLUDED
            return unresolved(Limitation.NOT_CANDIDATE)
        if d == Direction.UNKNOWN:
            return unresolved(Limitation.UNKNOWN_DIRECTION)
        if (flags & (_SYN | _FIN | _RST)).bit_count() > 1:
            return unresolved(Limitation.CONFLICTING_FLAGS, block=True)
        assert p.tcp_seq is not None and p.tcp_ack is not None
        if c and c.blocked:
            return unresolved(Limitation.UNCERTAIN)

        # Even a late control after a boundary remains historical evidence.
        # Never mix signatures between flows, directions or control kinds.
        instance = c.key.instance if c else 1
        if kind == EventKind.SYN_ACK:
            first = self.replies.setdefault((d, p.tcp_ack, _end(p)), instance)
            if first < instance and c and not c.boundary:
                return unresolved(Limitation.POSSIBLE_OLD)
        elif kind == EventKind.RST:
            ack = p.tcp_ack if flags & _ACK else None
            first = self.resets.setdefault((d, p.tcp_seq, ack), instance)
            if first < instance and c and not c.boundary:
                return unresolved(Limitation.POSSIBLE_OLD)

        if c is None or c.boundary:
            if c and kind != EventKind.SYN:
                return unresolved(Limitation.AFTER_BOUNDARY)
            previous = c
            self.finish()
            number = previous.key.instance + 1 if previous else 1
            c = self.current = _Instance(ConnectionKey(self.flow.key, number), d)
            if previous and previous.rst_id is not None:
                c.limits[Limitation.AFTER_RST] = None
            if kind == EventKind.SYN:
                c.syn = p
                if (d, p.tcp_seq) in self.starts:
                    c.limits[Limitation.REUSED_ISN] = None
                self.starts.add((d, p.tcp_seq))
                # Different initial numbers can still expect the same ACK.
                end = (d, _end(p))
                if end in self.syn_ends:
                    c.limits[Limitation.REUSED_SYN_END] = None
                self.syn_ends.add(end)
            else:
                c.limits[Limitation.NO_SYN] = None
                if kind == EventKind.SYN_ACK:
                    c.origin, c.reply = _peer(d), p

        if flags & _SYN:
            if kind == EventKind.SYN and p is not c.syn:
                if c.syn and d == c.origin and _same_control(c.syn, p):
                    kind = EventKind.SYN_REPEAT
                    if c.fins or c.final_id is not None:
                        return unresolved(Limitation.ACTIVE_SYN, block=True)
                else:
                    simultaneous = c.syn and d != c.origin and not c.reply
                    return unresolved(Limitation.SIMULTANEOUS if simultaneous else
                                      Limitation.ACTIVE_SYN, block=True)
            elif kind == EventKind.SYN_ACK and p is not c.reply:
                if (c.reply and d != c.origin and _same_control(c.reply, p)
                        and p.tcp_ack == c.reply.tcp_ack):
                    kind = EventKind.SYN_ACK_REPEAT
                elif not c.syn or d == c.origin or p.tcp_ack != _end(c.syn):
                    return unresolved(Limitation.HANDSHAKE_MISMATCH)
                else:
                    if c.reply:
                        return unresolved(Limitation.COMPETING_REPLIES, block=True)
                    c.reply = p
        elif c.syn and c.final_id is None:
            if kind == EventKind.RST:
                if c.key.instance > 1:
                    if (Limitation.REUSED_ISN in c.limits or Limitation.REUSED_SYN_END in c.limits
                            or d == c.origin
                            or not flags & _ACK or p.tcp_ack != _end(c.syn)):
                        return unresolved(Limitation.POSSIBLE_OLD)
                c.rst_id = p.packet_id
            elif (c.reply and d == c.origin and flags & _ACK and not flags & _FIN
                  and p.tcp_seq == _end(c.syn) and p.tcp_ack == _end(c.reply)):
                c.final_id = p.packet_id
                kind = EventKind.HANDSHAKE_ACK
            else:
                return unresolved(Limitation.HANDSHAKE_MISMATCH)
        elif c.key.instance > 1 and not c.anchored(p, d, flags):
            return unresolved(Limitation.POSSIBLE_OLD)
        elif kind == EventKind.RST:
            c.rst_id = p.packet_id
        else:
            observed = c.observe_close(p, d, flags)
            if observed is None:
                return unresolved(Limitation.FIN_CONFLICT, block=True)
            kind = observed

        c.ids.append(p.packet_id)
        return TcpConnectionEvent(p.packet_id, d, flags, kind, c.key, None)


def split_connections(flows: FlowTable) -> TcpConnectionTable:
    """Consume only the bound result of build_flows, never a second capture."""
    if type(flows) is not FlowTable:
        raise TypeError("expected a capture-bound FlowTable")
    connections: list[TcpConnection] = []
    events: list[TcpConnectionEvent | None] = [None] * flows.summary.records
    for flow in flows.flows:
        if flow.key.protocol != 6:
            continue
        stream = _Stream(flow, connections)
        for ref in flow.evidence:
            packet = flows.index.lookup(ref.packet_id)
            events[ref.packet_id - 1] = stream.observe(packet, ref.direction)
        stream.finish()
    return TcpConnectionTable(flows, tuple(connections), tuple(e for e in events if e is not None))

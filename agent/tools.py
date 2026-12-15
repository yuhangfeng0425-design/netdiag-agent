"""Projections of the accepted passive chain and the live three-slot decision."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import chain
from typing import Callable, Iterable

from analyzer import (AnalysisResult, ConnectionKey, Direction, Endpoint, FlowStats,
                      PacketRecord, TcpConnection)
from analyzer.link_quality import Decision
from .live import LINKS, LiveWindow

Row = dict[str, object]
Alias = Callable[[str, object], str]
MAX_ROWS = 20


def elapsed(start: int, end: int, limits: list[str]) -> int | None:
    # Zero may be a placeholder. Subtracting it exposes any nonzero end verbatim.
    if start == 0 and end != 0:
        if "uncertain_time_origin" not in limits:
            limits.append("uncertain_time_origin")
        return None
    return end - start


@dataclass(frozen=True, slots=True)
class Summary:
    """Local-only scope, ordered members, and original calculation inputs/results."""
    analysis: AnalysisResult
    scope: str
    flow: FlowStats
    members: tuple[PacketRecord, ...]
    source: tuple


class Batch:
    """Bind the host's one immutable analyze_capture result. Never accept split tables."""

    def __init__(self, result: AnalysisResult):
        if type(result) is not AnalysisResult:
            raise TypeError("analysis")
        self.result = result
        self.index = result.index
        self.flows = result.flows.flows
        self.origin = min((f.first_ns for f in self.flows), default=0)
        self.refs = {}
        self.connections = {}
        self.by_flow = defaultdict(list)
        self.unowned = defaultdict(list)
        self.samples = defaultdict(list)
        self.exclusions = defaultdict(list)
        for number, flow in enumerate(self.flows, 1):
            if flow.flow_id != number or flow.key.protocol not in (6, 17):
                raise ValueError("flow")
            for ref in flow.evidence:
                if ref.packet_id in self.refs:
                    raise ValueError("duplicate")
                self.refs[ref.packet_id] = (flow, ref.direction)
        owners = {}
        for e in result.connections.events:
            flow, direction = self.refs[e.packet_id]
            if direction is not e.direction or flow.key.protocol != 6:
                raise ValueError("direction")
            if e.connection is None:
                self.unowned[flow.flow_id].append(e)
            owners[e.packet_id] = e.connection
        for c, tcp, rtt in zip(result.connections.connections, result.tcp.analyses,
                               result.rtt.summaries, strict=True):
            flow = self.flows[c.flow_id - 1]
            if (c.key.flow is not flow.key or tcp.key is not c.key or rtt.connection is not c.key
                    or c.key in self.connections or len(c.packet_ids) != tcp.packet_count
                    or any(owners[pid] is not c.key or self.refs[pid][0] is not flow
                           for pid in c.packet_ids)):
                raise ValueError("connection")
            self.connections[c.key] = (c, tcp, rtt)
            self.by_flow[c.flow_id].append(c)
        for s in result.rtt.samples:
            if owners[s.send_packet_id] is not s.connection or owners[s.ack_packet_id] is not s.connection:
                raise ValueError("sample")
            self.samples[s.connection].append(s)
        for ex in result.rtt.exclusions:
            if ex.connection is not None and owners[ex.packet_id] is not ex.connection:
                raise ValueError("exclusion")
            self.exclusions[ex.connection].append(ex)

    def lookup(self, pid: int) -> PacketRecord:
        if self.result.index is not self.index:
            raise ValueError("index")
        p = self.index.lookup(pid)
        if p.packet_id != pid:
            raise ValueError("packet")
        return p

    def summary(self, key: tuple) -> Summary:
        scope, number, instance = key
        flow = self.flows[number - 1]
        if scope == "flow":
            ids = (ref.packet_id for ref in flow.evidence)
            source = (flow,)
        else:
            k = ConnectionKey(flow.key, instance)
            c, tcp, rtt = self.connections[k]
            if scope == "rtt":
                samples = tuple(self.samples.get(k, ()))
                ids = (p for s in samples for p in (s.send_packet_id, s.ack_packet_id))
                source = (rtt, samples, tuple(self.exclusions.get(k, ())))
            elif scope == "connection":
                ids = iter(c.packet_ids)
                source = (c, tcp)
            else:
                raise ValueError("scope")
        return Summary(self.result, scope, flow, tuple(self.lookup(p) for p in ids), source)


def page(rows: list[Row], total: int, **fields: object) -> Row:
    return dict(total=total, shown=len(rows), truncated=len(rows) < total, rows=rows, **fields)


class Tools:
    """One dispatch only. Alias allocations are provisional until delivery."""

    def __init__(self, batch: Batch, alias: Alias, check: Callable[[], None]):
        self.batch, self.alias, self.check = batch, alias, check
        self.decision: Decision | None = None

    def packet(self, pid: int | None) -> str | None:
        if pid is None:
            return None
        self.batch.lookup(pid)
        return self.alias("pkt", pid)

    def endpoint(self, ep: Endpoint) -> list[str]:
        return [self.alias("ip", ep.ip), self.alias("port", ep.port)]

    def flow_stats(self, flow: FlowStats | None, limit: int) -> tuple[Row, list[str]]:
        choices = (flow,) if flow else self.batch.flows
        limits = ["captured_frames_only"]
        rows = []
        for f in choices[:limit]:
            row = dict(flow=self.alias("flow", f.flow_id), protocol=f.key.protocol,
                       a=self.endpoint(f.key.a), b=self.endpoint(f.key.b),
                       duration_ns=elapsed(f.first_ns, f.last_ns, limits),
                       summary=self.alias("sum", ("flow", f.flow_id, None)),
                       first_packet=self.packet(f.evidence[0].packet_id))
            for d, stats in zip(Direction, (f.a_to_b, f.b_to_a, f.unknown), strict=True):
                row[d.value] = [stats.packets, stats.captured_bytes, stats.original_bytes, stats.truncated]
            rows.append(row)
        return page(rows, len(choices), columns=["packets", "captured_bytes", "original_bytes",
                                                "truncated_packets"]), limits

    def inspect(self, ids: list[int]) -> tuple[Row, list[str]]:
        rows = []
        limits = ["relative_to_first_flow_frame"]
        for pid in ids:
            p = self.batch.lookup(pid)
            ref = self.batch.refs.get(pid)
            direction = ref[1] if ref else Direction.UNKNOWN
            row = dict(packet=self.packet(pid), direction=direction.value,
                       relative_ns=elapsed(self.batch.origin, p.ts_ns, limits), protocol=p.ip_proto,
                       captured_bytes=p.captured_len, original_bytes=p.original_len,
                       flags=p.tcp_flags if p.ip_proto == 6 else None)
            if ref:
                key = ref[0].key
                src, dst = (key.b, key.a) if direction is Direction.B_TO_A else (key.a, key.b)
                row.update(src=self.endpoint(src), dst=self.endpoint(dst))
            rows.append(row)
        return page(rows, len(rows)), limits

    def instance(self, c: TcpConnection) -> Row:
        h = c.handshake
        return dict(flow=self.alias("flow", c.flow_id),
                    connection=self.alias("sum", ("connection", c.flow_id, c.key.instance)),
                    packets=len(c.packet_ids), handshake=h.state.value,
                    handshake_packets=[self.packet(p) for p in (h.syn_id, h.syn_ack_id, h.ack_id)],
                    close=c.close.state.value, fins=[[self.packet(f.packet_id), self.packet(f.confirmed_by)]
                                                   for f in c.close.fins],
                    rst=self.packet(c.rst_id), limitations=[x.value for x in c.limitations])

    def unassigned(self, flow: FlowStats | None) -> list:
        if flow:
            return self.batch.unowned.get(flow.flow_id, [])
        return [e for events in self.batch.unowned.values() for e in events]

    def connections(self, flow: FlowStats | None) -> tuple[Row, list[str]]:
        instances = (self.batch.by_flow.get(flow.flow_id, ()) if flow
                     else self.batch.result.connections.connections)
        events = self.unassigned(flow)
        rows = [self.instance(c) for c in instances[:MAX_ROWS]]
        for e in events[:MAX_ROWS - len(rows)]:
            rows.append(dict(packet=self.packet(e.packet_id), direction=e.direction.value,
                             event=e.kind.value, reason=e.reason.value))
        return page(rows, len(instances) + len(events), instances=len(instances),
                    unassigned=len(events)), ["observations_only", "reset_not_proof"]

    def tcp(self, flow: FlowStats) -> tuple[Row, list[str]]:
        instances = self.batch.by_flow.get(flow.flow_id, ())
        rows = []
        for c in instances[:MAX_ROWS]:
            self.check()
            _, a, _ = self.batch.connections[c.key]
            row = self.instance(c)
            signals = []
            counts = Counter()
            for i, e in enumerate(chain(a.events, a.acknowledgements)):
                if i % 256 == 0:
                    self.check()
                if e.connection is not c.key:
                    raise ValueError("event")
                kind = e.overlap.value if getattr(e, "overlap", None) else e.kind.value
                if kind in ("advance", "initial_ack", "ack_advance"):
                    continue
                counts[kind] += 1
                if len(signals) < 8:
                    signals.append(dict(event=kind, direction=e.direction.value,
                                        packets=[self.packet(p) for p in (e.packet_id, *e.evidence_ids)]))
            row.update(signals=page(signals, sum(counts.values())), counts=dict(counts),
                       excluded=self.rejections(a.exclusions))
            rows.append(row)
        events = self.unassigned(flow)
        unowned = [dict(packet=self.packet(e.packet_id), reason=e.reason.value,
                        direction=e.direction.value) for e in events[:8]]
        return page(rows, len(instances), unassigned=page(unowned, len(events))), [
            "observations_only", "retransmission_not_proof_of_loss", "reset_not_proof"]

    def rejections(self, exclusions: Iterable) -> Row:
        rows, counts = [], Counter()
        for i, ex in enumerate(exclusions):
            if i % 256 == 0:
                self.check()
            counts[ex.reason] += 1
            if len(rows) < 6:
                related = getattr(ex, "related_id", getattr(ex, "cause_id", None))
                rows.append(dict(reason=ex.reason, packet=self.packet(ex.packet_id),
                                 related=self.packet(related)))
        return page(rows, sum(counts.values()), counts=dict(counts))

    def rtt(self, flow: FlowStats) -> tuple[Row, list[str]]:
        instances = self.batch.by_flow.get(flow.flow_id, ())
        limits = ["passive_tcp_only", "mean_numerator_denominator", "not_propagation_delay"]
        rows = []
        for c in instances[:MAX_ROWS]:
            self.check()
            _, _, s = self.batch.connections[c.key]
            samples = self.batch.samples.get(c.key, ())
            if len(samples) != s.count:
                raise ValueError("sample_count")
            # The original aggregate includes even the pairs outside the display page.
            pairs = []
            hide_stats = False
            for i, x in enumerate(samples):
                if i % 256 == 0:
                    self.check()
                sent = self.batch.lookup(x.send_packet_id)
                ack = self.batch.lookup(x.ack_packet_id)
                delta = elapsed(sent.ts_ns, ack.ts_ns, limits)
                if delta is None:
                    hide_stats = True
                elif delta != x.rtt_ns:
                    raise ValueError("sample_time")
                if i < 8:
                    pairs.append(dict(send=self.packet(x.send_packet_id), ack=self.packet(x.ack_packet_id),
                                      direction=x.direction.value, rtt_ns=delta))
            mean = None if hide_stats else s.mean_ns
            rows.append(dict(connection=self.alias("sum", ("connection", c.flow_id, c.key.instance)),
                             summary=self.alias("sum", ("rtt", c.flow_id, c.key.instance)),
                             count=s.count, min_ns=None if hide_stats else s.min_ns,
                             max_ns=None if hide_stats else s.max_ns,
                             mean_ns=None if mean is None else [mean.numerator, mean.denominator],
                             samples=page(pairs, s.count),
                             excluded=self.rejections(self.batch.exclusions.get(c.key, ()))))
        unowned = self.rejections(e for e in self.batch.exclusions.get(None, ())
                                  if self.batch.refs.get(e.packet_id, (None,))[0] is flow)
        if not any(self.batch.samples.get(c.key) for c in instances):
            limits.append("no_samples")
        return page(rows, len(instances), unit="ns", unassigned=unowned), limits

    def compare(self, live: LiveWindow, selected: list[str]) -> tuple[Row, list[str]]:
        decision = live.evaluate()
        evidence = live.evidence(decision)
        self.decision = decision
        p, policy = decision.profile, decision.policy
        rows = []
        for link in decision.links:
            if link.link_id not in selected:
                continue
            s = link.metrics
            summary, config = link.evidence_ids
            if summary not in evidence or config not in evidence:
                raise ValueError("link")
            rank = next((i for i, group in enumerate(decision.ranks, 1) if link.link_id in group), None)
            rows.append(dict(link=link.link_id, state=link.state, reasons=list(link.reasons), rank=rank,
                             sent=s.sent, send_errors=s.send_errors, samples=s.samples, timeouts=s.timeouts,
                             loss_ppm=s.loss_millionths, jitter_pairs=s.jitter_pairs, jitter_ns=s.jitter_ns,
                             p50_ns=s.p50_ns, p95_ns=s.p95_ns, age_ns=decision.as_of_ns-link.finished_ns,
                             summary=self.alias("sum", summary), config=self.alias("cfg", config)))
        data = page(rows, len(rows), source=decision.source, strategy=decision.strategy,
                    scope=list(LINKS), comparison_scope=list(decision.comparison_scope),
                    profile=p.id, version=p.version, max_loss_ppm=p.max_loss_ppm,
                    max_p95_ns=p.max_p95_ns, max_jitter_ns=p.max_jitter_ns,
                    max_age_ns=policy.max_age_ns, max_start_skew_ns=policy.max_start_skew_ns,
                    reason=decision.reason)
        if len(selected) == 3:
            data.update(preferred=list(decision.preferred), backup=list(decision.backup))
        return data, list(decision.limitations)

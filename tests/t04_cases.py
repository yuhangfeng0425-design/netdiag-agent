"""Synthetic T04 inputs and independent expected labels, shared by pytest and replay."""

from dataclasses import dataclass
from pathlib import Path

from analyzer import AnalysisResult, ParserError, ParserLimits, analyze_capture, load_capture
from flow_samples import frame, read_frames
from scripts.generate_pcap_fixtures import header


@dataclass(frozen=True)
class Case:
    name: str
    method: str
    boundary: str
    frames: tuple[bytes, ...]
    expected: dict
    signals: tuple[tuple, ...] = ()
    rtts: tuple[tuple[int, int, int], ...] = ()
    limit: int = 100_000


SYN = frame(flags=2, seq=100, ack=0)
REPLY = frame(reverse=True, flags=18, seq=500, ack=101)
ACK = frame(seq=101, ack=501)
RST = frame(reverse=True, flags=20, seq=501, ack=101)
OPEN = (SYN, REPLY, ACK)
BASE = 1_700_000_000_000_000_000


def data(seq: int, size: int, ts: int = 10, flags: int = 16) -> bytes:
    return frame(seq=seq, ack=501, data=size, flags=flags, ts=ts)


def back(ack: int, ts: int = 30) -> bytes:
    return frame(reverse=True, seq=501, ack=ack, ts=ts)


CASES = (
    Case("MIX", "TCP both ways, UDP same endpoints, ICMP echo pair, truncated UDP, second TCP port",
         "Frame bytes, no payload or capacity estimate",
         (frame(), frame(reverse=True), frame(protocol=17), frame(protocol=1),
          frame(protocol=1, reverse=True, icmp_type=0),
          frame(protocol=17, reverse=True, data=5, cut=2), frame(sport=0)),
         {"totals": [7, 5, 2, 0], "flows": [[6, [1, 2], 108, 108], [17, [3, 6], 87, 89],
                                             [6, [7], 54, 54]],
          "directions": [["a_to_b", "b_to_a"], ["a_to_b", "b_to_a"], ["a_to_b"]],
          "icmp": [[4, 8, 0], [5, 0, 0]], "instances": [[1, 1, [1, 2]], [3, 1, [7]]],
          "handshakes": [["midstream", None, None, None], ["midstream", None, None, None]]}),
    Case("REUSE", "Three-way handshake, FIN/FIN+ACK/ACK, new SYN and handshake, reverse RST",
         "Observed RST does not establish acceptance or cause",
         OPEN + (frame(flags=17, seq=101, ack=501), frame(reverse=True, flags=17, seq=501, ack=102),
                 frame(seq=102, ack=502), frame(flags=2, seq=200),
                 frame(reverse=True, flags=18, seq=700, ack=201), frame(seq=201, ack=701),
                 frame(reverse=True, flags=20, seq=701, ack=201)),
         {"instances": [[1, 1, [1, 2, 3, 4, 5, 6]], [1, 2, [7, 8, 9, 10]]],
          "handshakes": [["complete", 1, 2, 3], ["complete", 7, 8, 9]],
          "closes": [["complete", [[4, 5], [5, 6]]], ["none", []]], "resets": [[10, "b_to_a"]],
          "spans": [[1, 100, 101], [2, 500, 501], [4, 101, 102], [5, 501, 502],
                    [7, 200, 201], [8, 700, 701]]}),
    Case("F07", "Reply and reset before SYN, historical SYN+ACK and ACK repeated",
         "The old reply cannot prove completion of the new handshake",
         (REPLY, RST, SYN, REPLY, ACK),
         {"instances": [[1, 1, [1, 2]], [1, 2, [3]]], "resets": [[2, "b_to_a"]],
          "handshakes": [["partial", None, 1, None], ["ambiguous", 3, None, None]],
          "unowned": [[4, "possible_previous_instance"], [5, "handshake_mismatch"]]}),
    Case("F08", "Reply and reset before SYN, historical RST+ACK repeated",
         "Uncertain reset is not a new boundary", (REPLY, RST, SYN, RST),
         {"instances": [[1, 1, [1, 2]], [1, 2, [3]]], "resets": [[2, "b_to_a"]],
          "handshakes": [["partial", None, 1, None], ["partial", 3, None, None]],
          "unowned": [[4, "possible_previous_instance"]]}),
    Case("WRAP", "SYN near uint32 limit, two data sends and ACKs including zero at 1.7e18 ns",
         "Only unique non-control sends have timing labels",
         (frame(flags=2, seq=4294967293), frame(reverse=True, flags=18, seq=500, ack=4294967294),
          frame(seq=4294967294, ack=501), data(4294967294, 2, BASE), back(0, BASE+13),
          data(0, 5, BASE+16), back(5, BASE+45)),
         {"spans": [[1, 4294967293, 4294967294], [2, 500, 501],
                    [4, 4294967294, 4294967296], [6, 4294967296, 4294967301]]},
         rtts=((4, 5, 13), (6, 7, 29))),
    Case("ORDER", "Send [10,20), [30,40), fill [20,30), then [38,43)",
         "A filled gap is only an out-of-order candidate",
         (data(10, 10), data(30, 10), data(20, 10), data(38, 5)),
         {"overlap_bytes": [[4, 2]], "instances": [[1, 1, [1, 2, 3, 4]]]},
         (("out_of_order_candidate", 3, 1, 2), ("ambiguous_overlap", 4, 2))),
    Case("RETX", "Repeat data with PSH flag change before confirmation",
         "Retransmission candidate only, Karn exclusion",
         OPEN + (data(101, 5), data(101, 5, 11, 24), back(106)),
         {"overlap_bytes": [[5, 5]], "timing_rejections": [[6, "overlap_before_ack"]]},
         (("suspected_retransmission", 5, 4),)),
    Case("REPEAT", "Same visible data metadata twice, then ACK",
         "Payload equality and reason for duplication are unknown",
         OPEN + (data(101, 5), data(101, 5, 11), back(106)),
         {"timing_rejections": [[6, "overlap_before_ack"]]},
         (("duplicate_observation_candidate", 5, 4),)),
    Case("DUPACK", "Reverse baseline, data, repeated pure ACK, advancing ACK",
         "Window updates are indistinguishable", (back(101, 0), data(101, 5), back(101, 20), back(106, 63)),
         {"spans": [[2, 101, 106]]}, (("duplicate_ack_candidate", 3, 1, 2),), ((2, 4, 53),)),
    Case("CUMULATIVE", "Two data segments covered by one ACK",
         "No unique send time", OPEN + (data(101, 5), data(106, 5, 11), back(111)),
         {"timing_rejections": [[6, "cumulative_or_missing"]]}),
    Case("GAP", "Truncated TCP payload, fragment, malformed IP between send and ACK",
         "Only the intact header of the truncated segment may contribute to flow totals",
         (back(101, 0), data(101, 5), frame(data=4, cut=1), frame(fragment=1),
          frame(fragment=0x8000), back(106)),
         {"totals": [6, 4, 0, 2], "instances": [[1, 1, [1, 2, 6]]],
          "unowned": [[3, "not_tcp_candidate"]], "spans": [[2, 101, 106]],
          "stops": [[6, "observation_gap", 3]], "excluded_ids": [4, 5]}),
    Case("CLOCK", "Reverse ACK timestamp precedes its send",
         "Negative interval excluded", (back(101, 0), data(101, 5), back(106, 9)),
         {"timing_rejections": [[3, "negative_delta"]]}),
    Case("ZERO", "Reverse ACK and data share a timestamp",
         "Resolution unknown, no delay inferred", (back(101, 0), data(101, 5), back(106, 10)),
         {"timing_rejections": [[3, "zero_delta"]]}),
    Case("BUDGET", "Two sends with per-direction segment limit one",
         "Tracking stops without pretending full coverage", (data(101, 5), data(106, 5), back(111)),
         {"spans": [[1, 101, 106]], "stops": [[2, "segment_limit", None], [3, "observation_gap", 2]]},
         limit=1),
    Case("EMPTY", "Valid 24-byte PCAP header", "No traffic metrics",
         (), {"totals": [0, 0, 0, 0], "flows": [], "instances": [], "icmp": []}),
    Case("SCOPE", "Separate files with local ID 1 and different timestamps",
         "Local identifiers only", (frame(ts=17),),
         {"timestamps": [17, 23], "distinct_records": True, "instances": [[1, 1, [1]]]}),
    Case("INVALID", "One record then one byte of the next header",
         "Discard partial batch", (frame(),), {"error": ["format", 2]}),
    Case("LIMIT", "Two records with import budget one", "Discard partial batch",
         (frame(), frame()), {"error": ["record_limit", None]}),
)


def run(case: Case, folder: Path) -> AnalysisResult:
    path = folder / "synthetic"
    tail = b"x" if case.name == "INVALID" else b""
    path.write_bytes(header(magic=0xA1B23C4D) + b"".join(case.frames) + tail)
    limits = ParserLimits(max_records=1) if case.name == "LIMIT" else ParserLimits()
    return analyze_capture(load_capture(path, limits=limits), segment_limit=case.limit)


TIMING = {"overlap_before_ack", "cumulative_or_missing", "negative_delta", "zero_delta",
          "clock_reversal", "partial_confirmation", "uncertain_send_order"}


def metrics(r: AnalysisResult) -> dict:
    s = r.summary
    cs = r.connections.connections
    events = [e for a in r.tcp.analyses for e in a.events]
    covered = {ref.packet_id for f in (*r.flows.flows, *r.flows.icmp) for ref in f.evidence}
    return {
        "totals": [s.records, s.port_packets, s.icmp_packets, s.excluded],
        "flows": [[f.key.protocol, [e.packet_id for e in f.evidence], f.total.captured_bytes,
                   f.total.original_bytes] for f in r.flows.flows],
        "directions": [[e.direction for e in f.evidence] for f in r.flows.flows],
        "icmp": [[e.packet_id, e.icmp_type, e.icmp_code] for f in r.flows.icmp for e in f.evidence],
        "instances": [[c.flow_id, c.key.instance, list(c.packet_ids)] for c in cs],
        "handshakes": [[h.state, h.syn_id, h.syn_ack_id, h.ack_id] for h in (c.handshake for c in cs)],
        "closes": [[c.close.state, [[f.packet_id, f.confirmed_by] for f in c.close.fins]] for c in cs],
        "resets": [[e.packet_id, e.direction] for e in r.connections.events if e.kind == "rst" and e.connection],
        "unowned": [[e.packet_id, e.reason] for e in r.connections.events if e.connection is None],
        "excluded_ids": sorted(set(range(1, s.records+1)) - covered),
        "spans": [[e.packet_id, e.interval.start, e.interval.end] for e in events if e.interval],
        "overlap_bytes": [[e.packet_id, e.overlap_bytes] for e in events if e.overlap_bytes],
        "stops": [[e.packet_id, e.reason, e.cause_id] for a in r.tcp.analyses for e in a.exclusions],
        "timing_rejections": [[e.packet_id, e.reason] for e in r.rtt.exclusions if e.reason in TIMING],
    }


def signals(r: AnalysisResult) -> list[tuple]:
    found = []
    for a in r.tcp.analyses:
        for event in a.events:
            if event.overlap or event.kind == "out_of_order_candidate":
                found.append((event.overlap or event.kind, event.packet_id, *event.evidence_ids))
        for ack in a.acknowledgements:
            if ack.kind == "duplicate_ack_candidate":
                found.append((ack.kind, ack.packet_id, *ack.evidence_ids))
    return sorted(found, key=lambda item: item[1])


def evaluate(case: Case, folder: Path) -> dict:
    expected = dict(case.expected, signals=list(case.signals), rtt_ns=list(case.rtts))
    stats = {}
    try:
        result = run(case, folder)
    except ParserError as exc:
        actual = {"error": [exc.reason, exc.returncode], "signals": [], "rtt_ns": []}
    else:
        m = metrics(result)
        if case.name == "SCOPE":
            other = analyze_capture(read_frames(folder / "other", [frame(ts=23)]))
            a, b = result.index.lookup(1), other.index.lookup(1)
            m.update(timestamps=[a.ts_ns, b.ts_ns], distinct_records=a is not b)
        actual = {k: m.get(k) for k in case.expected}
        actual["signals"] = signals(result)
        actual["rtt_ns"] = [(s.send_packet_id, s.ack_packet_id, s.rtt_ns) for s in result.rtt.samples]
        stats = {"totals": m["totals"], "unowned": m["unowned"],
                 "tcp_counts": dict(result.tcp.counts),
                 "rtt_exclusions": dict(result.rtt.exclusion_counts),
                 "distinct_excluded_ids": len({e.packet_id for e in result.rtt.exclusions})}
    mismatches = [k for k in sorted(expected.keys() | actual.keys()) if expected.get(k) != actual.get(k)]
    return {"id": case.name, "input": case.method, "limit": case.boundary, "expected": expected,
            "actual": actual, "statistics": stats, "differences": mismatches,
            "status": "FAIL" if mismatches else "PASS"}

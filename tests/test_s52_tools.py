"""S5.2: synthetic PCAP -> real parser -> one immutable analysis -> checked bytes."""
import builtins
import copy
from dataclasses import replace
import json
import socket
import subprocess
from types import SimpleNamespace

import pytest

from agent import session as api
from agent.session import DiagnosticSession
from analyzer import analyze_capture
from flow_samples import frame, read_frames
from t04_cases import CASES, OPEN, data, back

CASES_BY_NAME = {c.name: c for c in CASES}
MARK = "CANARY-do-not-send"
BASE = 1_700_000_000_000_000_000


def analysis(tmp_path, frames, limit=100000):
    capture = read_frames(tmp_path / (MARK + ".pcap"), frames)
    return analyze_capture(capture, segment_limit=limit)


def case(tmp_path, name):
    c = CASES_BY_NAME[name]
    return DiagnosticSession(analysis(tmp_path, c.frames, c.limit))


def call(session, name, **args):
    raw = session.dispatch(name, json.dumps(args))
    assert len(raw) <= 8192
    result = json.loads(raw)
    assert set(result) == {"status", "data", "evidence_ids", "limitations", "error"}
    assert result["status"] in ("ok", "insufficient"), result["error"]
    assert result["error"] is None
    assert len(set(result["evidence_ids"])) == len(result["evidence_ids"])
    return result


def rejected(session, name, raw):
    aliases = session._returned.copy()
    result = json.loads(session.dispatch(name, raw))
    assert result["status"] == "error" and result["error"]
    assert result["data"] is None and result["evidence_ids"] == [] and result["limitations"] == []
    assert session._returned == aliases
    assert MARK not in json.dumps([result, session.last_audit])
    return result["error"]


def flow(s):
    return call(s, "get_flow_stats", limit=1)["data"]["rows"][0]


def test_mixed_stats_and_refs(tmp_path):
    s = case(tmp_path, "MIX")
    r = call(s, "get_flow_stats", flow_id=None, limit=20)
    a, u, b = r["data"]["rows"]
    assert [a["protocol"], u["protocol"], b["protocol"]] == [6, 17, 6]
    assert a["a"] == u["a"] and b["a"][0] == a["a"][0] and b["a"][1] != a["a"][1]
    assert a["a_to_b"] == a["b_to_a"] == [1, 54, 54, 0]
    assert u["b_to_a"] == [1, 45, 47, 1] and u["a_to_b"] == [1, 42, 42, 0]
    assert u["duration_ns"] == 0 and "captured_frames_only" in r["limitations"]
    assert a == flow(s)
    assert call(s, "get_flow_stats", flow_id=u["flow"], limit=1)["data"]["rows"] == [u]
    assert [p.packet_id for p in s.resolve(u["summary"], "sum", flow_id=u["flow"]).members] == [3, 6]
    with pytest.raises(ValueError):
        s.resolve(u["summary"], "sum", flow_id=a["flow"])
    for tool in ("analyze_tcp", "analyze_rtt", "analyze_connections"):
        rejected(s, tool, json.dumps({"flow_id": u["flow"]}))


@pytest.mark.parametrize("origin", [0, BASE], ids=["uncertain", "nonzero"])
def test_rtt_fraction_and_inspection(tmp_path, origin):
    opening = OPEN if origin == 0 else (
        frame(flags=2, seq=100, ack=0, ts=origin),
        frame(reverse=True, flags=18, seq=500, ack=101, ts=origin),
        frame(seq=101, ack=501, ts=origin),
    )
    result = analysis(tmp_path, (*opening, data(101, 2, origin+5), back(103, origin+18),
                                 data(103, 3, origin+21), back(106, origin+51)))
    s = DiagnosticSession(result)
    stats = call(s, "get_flow_stats", limit=1)
    f, = stats["data"]["rows"]
    assert f["duration_ns"] == (None if origin == 0 else 51)
    assert ("uncertain_time_origin" in stats["limitations"]) == (origin == 0)
    out = call(s, "analyze_rtt", flow_id=f["flow"])
    assert "uncertain_time_origin" not in out["limitations"]
    row, = out["data"]["rows"]
    assert out["data"]["unit"] == "ns"
    assert (row["min_ns"], row["max_ns"], row["count"], row["mean_ns"]) == (13, 30, 2, [43, 2])
    summary = s.resolve(row["summary"], "sum")
    assert summary.analysis is result and summary.source[0] is result.rtt.summaries[0]
    assert [p.packet_id for p in summary.members] == [4, 5, 6, 7]
    pair = row["samples"]["rows"][0]
    assert pair["rtt_ns"] == 13
    ids = [pair["send"], pair["ack"]]
    assert all(k in out["evidence_ids"] for k in ids)
    assert s.resolve(ids[0], "pkt", flow_id=f["flow"]) is result.index.lookup(4)
    packets = call(s, "inspect_packets", evidence_ids=ids)
    sent, ack = packets["data"]["rows"]
    assert ("uncertain_time_origin" in packets["limitations"]) == (origin == 0)
    assert (sent["relative_ns"], ack["relative_ns"]) == ((None, None) if origin == 0 else (5, 18))
    assert sent["src"] == ack["dst"] == f["a"] and sent["dst"] == ack["src"] == f["b"]
    assert (sent["direction"], ack["direction"]) == ("a_to_b", "b_to_a")
    assert sent["flags"] == 16 and sent["original_bytes"] == 56


@pytest.mark.parametrize("name,signal,ids", [
    ("RETX", "suspected_retransmission", [5, 4]), ("REPEAT", "duplicate_observation_candidate", [5, 4]),
    ("ORDER", "out_of_order_candidate", [3, 1, 2]), ("ORDER", "ambiguous_overlap", [4, 2]),
    ("DUPACK", "duplicate_ack_candidate", [3, 1, 2]),
])
def test_tcp_observations(tmp_path, name, signal, ids):
    s = case(tmp_path, name)
    out = call(s, "analyze_tcp", flow_id=flow(s)["flow"])
    row, = out["data"]["rows"]
    event, = [e for e in row["signals"]["rows"] if e["event"] == signal]
    assert row["counts"][signal] == 1
    assert [s.resolve(k, "pkt").packet_id for k in event["packets"]] == ids
    assert "retransmission_not_proof_of_loss" in out["limitations"]


@pytest.mark.parametrize("name,reason", [
    ("RETX", "overlap_before_ack"), ("CUMULATIVE", "cumulative_or_missing"),
    ("CLOCK", "negative_delta"), ("ZERO", "zero_delta"), ("GAP", "observation_gap"),
    ("BUDGET", "segment_limit"),
])
def test_exclusions_no_samples(tmp_path, name, reason):
    s = case(tmp_path, name)
    row = flow(s)
    out = call(s, "analyze_rtt", flow_id=row["flow"])
    stats, = out["data"]["rows"]
    assert stats["count"] == 0 and "no_samples" in out["limitations"]
    assert stats["mean_ns"] is stats["min_ns"] is stats["max_ns"] is None
    assert stats["excluded"]["counts"][reason] >= 1
    if name in ("GAP", "BUDGET"):
        tcp = call(s, "analyze_tcp", flow_id=row["flow"])["data"]
        assert tcp["rows"][0]["excluded"]["counts"][reason] >= 1


def test_instances_and_control(tmp_path):
    s = case(tmp_path, "REUSE")
    fid = flow(s)["flow"]
    a, b = call(s, "analyze_connections", flow_id=fid)["data"]["rows"]
    assert [a["handshake"], b["handshake"]] == ["complete", "complete"]
    assert [a["close"], b["close"]] == ["complete", "none"]
    assert a["connection"] != b["connection"]
    assert [s.resolve(k, "pkt").packet_id for k in b["handshake_packets"]] == [7, 8, 9]
    assert s.resolve(b["rst"], "pkt").packet_id == 10
    assert [[s.resolve(k, "pkt").packet_id for k in pair] for pair in a["fins"]] == [[4, 5], [5, 6]]
    tcp = call(s, "analyze_tcp", flow_id=fid)["data"]["rows"]
    assert [r["connection"] for r in tcp] == [a["connection"], b["connection"]]
    assert [p.packet_id for p in s.resolve(b["connection"], "sum").members] == [7, 8, 9, 10]


def test_ambiguous_and_unassigned(tmp_path):
    s = DiagnosticSession(analysis(tmp_path, [frame(src="10.0.0.2", dst="10.0.0.2", dport=1000)]))
    f = flow(s)
    assert f["unknown"] == [1, 54, 54, 0]
    r = call(s, "analyze_connections")["data"]
    assert r["instances"] == 0 and r["rows"][0]["reason"] == "unknown_direction"
    for name in ("analyze_tcp", "analyze_rtt"):
        out = call(s, name, flow_id=f["flow"])
        assert out["data"]["unassigned"]["rows"][0]["reason"] == "unknown_direction"
    s = case(tmp_path, "F07")
    assert "possible_previous_instance" in {x.get("reason") for x in
                                           call(s, "analyze_connections")["data"]["rows"]}


@pytest.mark.parametrize("tool,args", [("get_flow_stats", {"limit": 1}), ("analyze_connections", {})])
def test_empty(tmp_path, tool, args):
    r = call(case(tmp_path, "EMPTY"), tool, **args)
    assert r["status"] == "insufficient" and not r["evidence_ids"] and r["data"]["total"] == 0


def test_limits_and_atomic_visibility(tmp_path):
    s = DiagnosticSession(analysis(tmp_path, [frame(sport=i) for i in range(21)]))
    r = call(s, "get_flow_stats", limit=20)["data"]
    assert r["total"] == 21 and r["truncated"] and 1 <= r["shown"] <= 20
    assert len([v for v in s._returned.values() if v[0] == "flow"]) == r["shown"]
    r = call(s, "analyze_connections", flow_id=None)["data"]
    assert r["total"] == 21 and r["truncated"] and r["shown"] == 20
    s = DiagnosticSession(analysis(tmp_path, [frame(sport=i, flags=2) for i in range(21)]))
    ids = [r["handshake_packets"][0] for r in call(s, "analyze_connections")["data"]["rows"]]
    assert len(ids) == 20
    out = call(s, "inspect_packets", evidence_ids=ids)
    assert out["data"]["shown"] == 20
    for invalid in (ids + ["new"], [], [ids[0]] * 2, ids + ids[:1], [True]):
        rejected(s, "inspect_packets", json.dumps({"evidence_ids": invalid}))


def test_boundaries_and_unseen(tmp_path):
    s, other = case(tmp_path, "MIX"), case(tmp_path, "MIX")
    f, foreign = flow(s), flow(other)
    assert set(s._returned).isdisjoint(other._returned)
    unpublished = api.Delivery(s).alias("pkt", 2)
    for bad in [foreign["first_packet"], f["summary"], f["flow"], f["a"][0], unpublished, "pkt_1"]:
        rejected(s, "inspect_packets", json.dumps({"evidence_ids": [bad]}))
        with pytest.raises(ValueError):
            s.resolve(bad, "pkt")
    rejected(s, "analyze_tcp", json.dumps({"flow_id": foreign["flow"]}))
    with pytest.raises(TypeError):
        copy.copy(s)
    s.close()
    assert not s._returned and not s._aliases
    with pytest.raises(ValueError):
        s.resolve(f["first_packet"], "pkt")
    rejected(s, "get_flow_stats", '{"limit":1}')


@pytest.fixture(scope="module")
def mixed(tmp_path_factory):
    return analysis(tmp_path_factory.mktemp("mixed"), CASES_BY_NAME["MIX"].frames)


@pytest.mark.parametrize("name,raw", [
    ("read_file", "{}"), ("../analyze_tcp", "{}"), ("get_flow_stats", '{"limit":1,"limit":1}'),
    ("get_flow_stats", '{"limit":1,"path":"../file"}'), ("analyze_tcp", "{}"),
    ("analyze_rtt", '{"flow_id":null}'), ("analyze_connections", '{"flow_id":1}'),
    ("inspect_packets", '{"evidence_ids":"a"}'), ("get_flow_stats", '{"limit":1}' + " " * 2038),
    *(("get_flow_stats", '{"limit":' + x + '}') for x in
      ("true", "null", "-1", "0", "21", "1.0", "1e0", "NaN", "Infinity", '"1"', "[]", "{}")),
    ("get_flow_stats", "[]"), ("get_flow_stats", "{"), ("get_flow_stats", b"{}"),
])
def test_illegal_no_effect(mixed, monkeypatch, name, raw):
    s = DiagnosticSession(mixed)
    def forbidden(*a, **kw):
        pytest.fail("external effect or dispatch")
    monkeypatch.setattr(s, "_project", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    rejected(s, name, raw)


def test_intents_and_full_serialization(tmp_path):
    result = analysis(tmp_path, [frame(ts=BASE, sport=63579), frame(ts=BASE+9, sport=63579, reverse=True)])
    s = DiagnosticSession(result)
    raw = s.dispatch("get_flow_stats", '{"limit":1}'.ljust(2048))
    f = json.loads(raw)["data"]["rows"][0]
    for q in ("查看流量 1", "分析TCP " + f["flow"], "分析RTT " + f["flow"],
              "分析连接", "检查报文 " + f["first_packet"], "比较链路 L1 L3"):
        assert json.loads(s.question(q))["intent"] in api.NAMES
    for q in (MARK, "检查报文 ../../file", "分析TCP flow_123", "查看流量 1\n", "分析连接 10.0.0.2",
              "分析连接 " + f["first_packet"], "比较链路 L1 L1", "分析TCP " + f["flow"] + " " + MARK):
        with pytest.raises(ValueError):
            s.question(q)
    inspected = call(s, "inspect_packets", evidence_ids=[f["first_packet"]])
    assert inspected["data"]["rows"][0]["relative_ns"] == 0
    combined = raw.decode() + json.dumps([s.last_audit, inspected])
    for marker in (MARK, "10.0.0.", "00:11:22:33:44:55", str(BASE), str(tmp_path), "Authorization"):
        assert marker not in combined
    assert 63579 not in inspected["data"]["rows"][0].values()


@pytest.mark.parametrize("fault", ["clock", "large", "leak", "failure", "wire", "unknown"])
def test_failure_is_atomic(tmp_path, monkeypatch, fault):
    s = case(tmp_path, "MIX")
    project, encode = s._project, api.encode

    def inject(*args):
        data, limits = project(*args)
        if fault == "large":
            monkeypatch.setattr(api, "MAX_OUTPUT", 200)
        elif fault == "leak":
            limits.append(MARK)
        elif fault == "failure":
            raise RuntimeError(MARK)
        elif fault == "unknown":
            data["rows"][0]["payload"] = 123
        elif fault == "wire":
            monkeypatch.setattr(api, "encode", lambda obj: encode(dict(obj, path=MARK)))
        elif fault == "clock":
            monkeypatch.setattr(api, "time", SimpleNamespace(monotonic_ns=lambda: 3_000_000_000))
        return data, limits

    monkeypatch.setattr(s, "_project", inject)
    if fault == "clock":
        monkeypatch.setattr(api, "time", SimpleNamespace(monotonic_ns=lambda: 0))
    error = rejected(s, "get_flow_stats", '{"limit":1}')
    assert error == {"clock": "timeout", "large": "output_limit", "failure": "unavailable"}.get(
        fault, "unsafe_result")
    assert not s._aliases and not s._returned


def test_cross_batch_connection_rejected(tmp_path):
    one, other = (analysis(tmp_path, OPEN) for _ in range(2))
    mixed = replace(one.tcp, analyses=other.tcp.analyses)
    with pytest.raises(ValueError):
        DiagnosticSession(replace(one, rtt=replace(one.rtt, tcp_analysis=mixed)))


def test_real_payload_and_metadata_never_serialized(tmp_path):
    raw = frame(ts=BASE, data=len(MARK))
    raw = raw[:-len(MARK)] + MARK.encode()
    result = analysis(tmp_path, [raw])
    # A corrupted non-projected field must stay local even on a normally resolvable packet.
    record = result.index.lookup(1)
    object.__setattr__(record, "src_mac", MARK)
    s = DiagnosticSession(result)
    f = flow(s)
    for name, args in [("analyze_connections", {}), ("analyze_rtt", {"flow_id": f["flow"]}),
                       ("analyze_tcp", {"flow_id": f["flow"]}),
                       ("inspect_packets", {"evidence_ids": [f["first_packet"]]})]:
        obj = call(s, name, **args)
        assert MARK not in json.dumps([obj, s.last_audit, f])


def test_untrusted_reason_is_rejected(tmp_path):
    c = CASES_BY_NAME["RETX"]
    result = analysis(tmp_path, c.frames)
    object.__setattr__(result.rtt.exclusions[0], "reason", MARK)
    s = DiagnosticSession(result)
    args = json.dumps({"flow_id": flow(s)["flow"]})
    assert rejected(s, "analyze_rtt", args) == "unsafe_result"


def test_oversize_prefix_registers_only_published_rows(tmp_path, monkeypatch):
    result = analysis(tmp_path, [frame(sport=n) for n in range(20)])
    s = DiagnosticSession(result)
    monkeypatch.setattr(api, "MAX_OUTPUT", 1350)
    doc = call(s, "get_flow_stats", limit=20)
    page = doc["data"]
    assert page["truncated"] and 0 < page["shown"] < page["total"] == 20
    assert all(k in json.dumps(doc) for k in s._returned)
    assert set(doc["evidence_ids"]) == {k for k, v in s._returned.items() if v[0] in api.EVIDENCE}
    assert len(doc["evidence_ids"]) == 2 * page["shown"]


def test_full_sample_scope_despite_truncation(tmp_path):
    frames = list(OPEN)
    for i in range(15):
        frames.extend([data(101+i, 1, 10*i+1), back(102+i, 10*i+6)])
    s = DiagnosticSession(analysis(tmp_path, frames))
    row, = call(s, "analyze_rtt", flow_id=flow(s)["flow"])["data"]["rows"]
    assert row["samples"]["truncated"] and row["samples"]["total"] == row["count"] == 15
    assert row["mean_ns"] == [5, 1]
    evidence = s.resolve(row["summary"], "sum")
    assert [p.packet_id for p in evidence.members] == list(range(4, 34))
    assert ("pkt", 33) not in s._aliases


def test_mutating_serializer_rejected(mixed, monkeypatch):
    s = DiagnosticSession(mixed)
    encoder = api.encode
    def mutate(doc):
        doc["data"]["rows"][0]["path"] = MARK
        return encoder(doc)
    monkeypatch.setattr(api, "encode", mutate)
    assert rejected(s, "get_flow_stats", '{"limit":1}') == "unsafe_result"
    assert not s._aliases


def test_mixed_zero_epoch_does_not_echo_absolute_time(tmp_path):
    s = case(tmp_path, "WRAP")
    out = call(s, "get_flow_stats", limit=1)
    f = out["data"]["rows"][0]
    assert f["duration_ns"] is None and "uncertain_time_origin" in out["limitations"]
    rtt = call(s, "analyze_rtt", flow_id=f["flow"])
    row, = rtt["data"]["rows"]
    assert row["mean_ns"] == [21, 1] and row["count"] == 2
    assert [p["rtt_ns"] for p in row["samples"]["rows"]] == [13, 29]
    assert "uncertain_time_origin" not in rtt["limitations"]
    pair = row["samples"]["rows"][0]
    inspect = call(s, "inspect_packets", evidence_ids=[pair["send"], pair["ack"]])
    assert all(r["relative_ns"] is None for r in inspect["data"]["rows"])
    assert "uncertain_time_origin" in inspect["limitations"]
    combined = json.dumps([out, rtt, inspect, s.last_audit])
    assert all(str(BASE + delta) not in combined for delta in (0, 13, 16, 45))


@pytest.mark.parametrize("end", [
    BASE, 3_600_000_000_000, 1, 86_400_000_000_000 - 1, 86_400_000_000_000,
    86_400_000_000_000 + 1,
], ids=["epoch", "hour", "nanosecond", "before_day", "day", "after_day"])
def test_zero_origin_single_sample(tmp_path, end):
    result = analysis(tmp_path, (*OPEN, data(101, 2, 0), back(103, end)))
    s = DiagnosticSession(result)
    wire = []

    def capture(name, **args):
        raw = s.dispatch(name, json.dumps(args))
        wire.extend([raw, json.dumps(s.last_audit).encode()])
        doc = json.loads(raw)
        assert doc["status"] == "ok" and s.last_audit["status"] == "delivered"
        return doc["data"]["rows"], doc["limitations"]

    (f,), flow_limits = capture("get_flow_stats", limit=1)
    (row,), rtt_limits = capture("analyze_rtt", flow_id=f["flow"])
    pair, = row["samples"]["rows"]
    ids = [pair["send"], pair["ack"]]
    (sent, ack), packet_limits = capture("inspect_packets", evidence_ids=ids)
    summary = s.resolve(row["summary"], "sum")
    assert summary.analysis is result and summary.source[0] is result.rtt.summaries[0]
    assert summary.source[0].mean_ns == summary.source[1][0].rtt_ns == end
    assert row["count"] == summary.source[0].count == 1
    assert row["excluded"]["total"] == len(summary.source[2])
    for pid, alias, packet in zip((4, 5), ids, summary.members, strict=True):
        assert s.resolve(alias, "pkt") is packet is result.index.lookup(pid)
    assert [p.ts_ns for p in summary.members] == [0, end]
    assert sent["relative_ns"] == 0
    observed = (f["duration_ns"], ack["relative_ns"], pair["rtt_ns"],
                row["min_ns"], row["max_ns"], row["mean_ns"])
    assert observed == (None,) * 6, observed
    assert all("uncertain_time_origin" in limits for limits in (flow_limits, rtt_limits, packet_limits))
    if end != 1:  # A literal 1 also occurs in counts and the audit.
        assert all(str(end).encode() not in raw for raw in wire)


@pytest.mark.parametrize("hidden", [False, True], ids=["visible", "beyond_page"])
def test_zero_origin_mixed_samples(tmp_path, hidden):
    frames = list(OPEN)
    if hidden:
        for i in range(8):
            frames.extend([data(101+i, 1, 10*i+1), back(102+i, 10*i+6)])
        frames.extend([data(109, 1, 0), back(110, BASE)])
        expected = [5] * 8 + [BASE]
    else:
        frames.extend([data(101, 2, 0), back(103, BASE), data(103, 3, BASE+5), back(106, BASE+18)])
        expected = [BASE, 13]
    result = analysis(tmp_path, frames)
    s = DiagnosticSession(result)
    out = call(s, "analyze_rtt", flow_id=flow(s)["flow"])
    row, = out["data"]["rows"]
    evidence = s.resolve(row["summary"], "sum")
    original, samples, excluded = evidence.source
    assert original is result.rtt.summaries[0]
    assert [x.rtt_ns for x in samples] == expected
    assert original.mean_ns * len(expected) == sum(expected)
    assert evidence.members == tuple(result.index.lookup(i) for i in range(4, len(frames)+1))
    assert row["count"] == row["samples"]["total"] == len(expected)
    assert row["excluded"]["total"] == len(excluded)
    assert row["samples"]["truncated"] is hidden
    assert row["min_ns"] is row["max_ns"] is row["mean_ns"] is None
    assert "uncertain_time_origin" in out["limitations"]
    visible = [p["rtt_ns"] for p in row["samples"]["rows"]]
    assert visible == ([5] * 8 if hidden else [None, 13])
    serialized = json.dumps([out, s.last_audit])
    assert all(str(value) not in serialized for value in (BASE, original.mean_ns.numerator))


def test_rtt_mismatched_sample_time_rejected(tmp_path):
    result = analysis(tmp_path, (*OPEN, data(101, 2, 5), back(103, 18)))
    sample, = result.rtt.samples
    inconsistent = replace(result.rtt, samples=(replace(sample, rtt_ns=BASE),))
    s = DiagnosticSession(replace(result, rtt=inconsistent))
    args = json.dumps({"flow_id": flow(s)["flow"]})
    assert rejected(s, "analyze_rtt", args) == "unavailable"

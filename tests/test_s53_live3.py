"""LIVE-3. Real local captures and published evidence, offline model transport only."""
import json

import pytest

from agent import loop, provider, report
from agent.report_selection import DETAILS
from agent.session import DiagnosticSession, MAX_OUTPUT
from flow_samples import frame
from s53_provider import Fake, call, message, pairs
from test_s52_live import ARGS, END, publication, publish
from test_s52_tools import BASE, MARK, analysis, case
from test_s53_fix4 import FIRST, SECOND, tcp


def pick(metric, ref, **extra):
    return dict(evidence_id=ref, metric=metric, **extra)


def draft(*facts, cause=None, tips=()):
    # Deliberately use different key order from the prompt.
    return dict(recommendations=list(tips), possible_causes=[cause] if cause else [], facts=list(facts))


def run(session, question, decide, detail=None):
    fake = Fake(decide)
    try:
        audit = loop.diagnose(session, question, fake)
        assert len(fake.bodies) == audit["requests"] == audit["rounds"] <= 6
        for body, wire in zip(fake.bodies, fake.wires):
            assert question.encode() not in body and not provider.wire_unsafe(body)
            assert len(body) <= provider.MAX_BODY
            assert json.loads(wire["input"][1]["content"]) == provider.project_question(question)
            assert wire["reasoning"] == {"effort": "none"}
            for item in wire["input"]:
                if item.get("type") == "function_call_output":
                    assert len(item["output"].encode()) <= MAX_OUTPUT
        blob = json.dumps(audit).encode()
        for marker in [MARK, "10.0.0.2", "10.0.0.10", str(BASE), "Authorization", "../"]:
            assert marker.encode() not in blob and all(marker.encode() not in b for b in fake.bodies)
        assert not provider.wire_unsafe(blob)
        assert set(audit["report"]) == set(report.FIELDS)
        assert audit["model_confidence"] is None
        assert audit["error_detail"] == detail, (audit["status"], audit["error"], audit["error_detail"])
        if detail:
            assert detail in DETAILS and audit["error"] and audit["status"] != "PASS"
            assert audit["report_confidence"] == "insufficient"
            assert audit["report"]["finding"] == "insufficient_evidence"
        else:
            assert audit["status"] == "PASS" and audit["error"] is None
        return audit
    finally:
        session.close()


def flows(select, limit=1):
    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": limit}, "flow")
        assert n == 2 and pairs(wire)[0][0] == "get_flow_stats"
        obj = select(outputs[0]["data"]["rows"])
        return message(json.dumps(obj) if type(obj) is dict else obj)
    return decide


@pytest.mark.parametrize("number", [2, 4])
def test_real_flow_counts_and_local_fields(tmp_path, number):
    session = (case(tmp_path, "MIX") if number == 2 else
               DiagnosticSession(analysis(tmp_path, [frame(reverse=bool(i % 2)) for i in range(number)])))
    row = {}

    def choose(rows):
        row.update(rows[0])
        return draft(pick("packets", row["summary"]))

    a = run(session, loop.DEFAULT_QUESTION, flows(choose))
    assert a["tools"] == ["get_flow_stats"] and a["flow_limits"] == [1]
    assert a["report"] == dict(finding=f"Flow {row['flow']} has {number} packets.",
                               evidence_ids=[row["summary"]], possible_causes=[], recommendations=[],
                               limitations=["captured_frames_only"] + (["truncated"] if number == 2 else []),
                               confidence="high")


@pytest.mark.parametrize("limit,question,idx,metric,detail", [
    (2, loop.DEFAULT_QUESTION, 0, "packets", "goal_limit_mismatch"),
    (3, loop.DEFAULT_QUESTION, 0, "packets", "goal_limit_mismatch"),
    (1, loop.DEFAULT_QUESTION, 0, "total", "goal_metric_mismatch"),
    (1, "分析RTT", 0, "total", "goal_tool_missing"),
    (3, "Report the packet count of the first flow.", 1, "packets", "goal_object_mismatch"),
    (3, "Report the packet count of the second flow.", 1, "packets", None),
    (3, "Report the packet count of the second flow.", 0, "packets", "goal_object_mismatch"),
    (3, "Report the a_to_b packet count of the first flow.", 0, "packets", "goal_direction_mismatch"),
])
def test_goal_details_on_equal_flows(tmp_path, limit, question, idx, metric, detail):
    def choose(rows):
        if len(rows) > 1:
            assert [sum(row[d][0] for d in ("a_to_b", "b_to_a", "unknown"))
                    for row in rows[:2]] == [2, 2]
        return draft(pick(metric, rows[idx]["summary"]))
    a = run(case(tmp_path, "MIX"), question, flows(choose, limit), detail)
    assert a["flow_limits"] == [limit]
    if detail:
        assert a["error"] == "goal_not_answered"


@pytest.mark.parametrize("mutate,detail", [
    (lambda r: draft(), "report_no_facts"),
    (lambda r: draft({"metric": "packets"}), "report_format_mismatch"),
    (lambda r: draft(pick("packets", r["summary"], value=999)), "report_format_mismatch"),
    (lambda r: dict(draft(pick("packets", r["summary"])), confidence="high"), "report_format_mismatch"),
    (lambda r: draft(pick("packets", r["first_packet"])), "goal_evidence_mismatch"),
    (lambda r: draft(pick("packets", "sum_" + "a"*16)), "goal_evidence_mismatch"),
    (lambda r: draft(pick("../" + MARK, r["summary"])), "goal_metric_mismatch"),
    (lambda r: draft(pick("packets", r["summary"]), cause="uncertain"), "report_unsupported_cause"),
    (lambda r: draft(pick("packets", r["summary"]), tips=["metadata"]), "report_unsupported_advice"),
    (lambda r: '{"facts":[],"facts":[]}', "report_format_mismatch"),
])
def test_invalid_selections_never_echo_model_data(tmp_path, mutate, detail):
    run(case(tmp_path, "MIX"), loop.DEFAULT_QUESTION, flows(lambda rows: mutate(rows[0])), detail)


def follow(tool, select, index=0):
    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, "flow")
        if n == 2:
            row = outputs[0]["data"]["rows"][index]
            args = ({"evidence_ids": [row["first_packet"]]} if tool == "inspect_packets"
                    else {"flow_id": row["flow"]})
            return call(tool, args, "check")
        assert n == 3 and pairs(wire)[1][0] == tool
        return message(json.dumps(select(outputs[-1]["data"]["rows"][0])))
    return decide


@pytest.mark.parametrize("question,index,metrics,cause,detail", [
    (FIRST, 1, ["rtt_min"], None, "goal_object_mismatch"),
    (SECOND, 1, ["rtt_min"], None, None),
    (FIRST.replace("minimum", "minimum and maximum"), 0, ["rtt_min"], None, "goal_metric_mismatch"),
    (FIRST.replace("minimum", "minimum and maximum"), 0, ["rtt_max", "rtt_min"], None, None),
    ("分析RTT", 0, ["rtt_mean"], "delayed_ack", None),
    ("分析RTT", 0, ["rtt_mean"], "retransmit", "report_unsupported_cause"),
    ("分析RTT", 0, ["rtt_mean"], MARK, "report_unsupported_cause"),
])
def test_typed_rtt(tmp_path, question, index, metrics, cause, detail):
    session = DiagnosticSession(analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 80))))

    def choose(row):
        return draft(*(pick(m, row["summary"]) for m in metrics), cause=cause,
                     tips=["review_rtt"] if cause else [])

    a = run(session, question, follow("analyze_rtt", choose, index), detail)
    if not detail:
        assert "80 ns" in a["report"]["finding"] if index else "13" in a["report"]["finding"]
        if cause:
            assert "13/1 ns" in a["report"]["finding"]
            assert a["report"]["possible_causes"] == ["The receiver may have delayed acknowledgements."]
            assert a["report"]["recommendations"] == ["Review the RTT samples for this connection."]


def test_missing_samples_and_hidden_values(tmp_path):
    from t04_cases import OPEN, data, back
    empty = follow("analyze_rtt", lambda r: draft(pick("rtt_count", r["summary"])))
    a = run(case(tmp_path, "RETX"), "分析RTT", empty)
    assert a["report_confidence"] == "insufficient" and "no_samples" in a["report"]["limitations"]
    source = DiagnosticSession(analysis(tmp_path, (*OPEN, data(101, 2, 0), back(103, 13))))
    hidden = follow("analyze_rtt", lambda r: draft(pick("rtt_min", r["summary"])))
    a = run(source, FIRST, hidden, "goal_value_unavailable")
    assert "uncertain_time_origin" in a["report"]["limitations"]


@pytest.mark.parametrize("intent,tool,metric,slot,word", [
    ("分析TCP", "analyze_tcp", "handshake", "connection", "handshake"),
    ("分析连接", "analyze_connections", "close", "connection", "close"),
    ("Diagnose this capture.", "inspect_packets", "captured_bytes", "packet", "bytes"),
])
def test_other_passive_tools(tmp_path, intent, tool, metric, slot, word):
    a = run(case(tmp_path, "MIX"), intent, follow(tool, lambda r: draft(pick(metric, r[slot]))))
    assert word in a["report"]["finding"] and len(a["report"]["evidence_ids"]) == 1


@pytest.mark.parametrize("tips,expired,detail", [
    (["prefer_L1", "prefer_L2"], False, None),
    (["prefer_L1"], False, "report_unsupported_advice"),
    (["change_route"], False, "report_unsupported_advice"),
    ([], True, "goal_evidence_mismatch"),
])
def test_live_binding(tmp_path, publish, tips, expired, detail):
    bind, clock = publish
    source = bind(publication([[10**6]*100, [10**6]*100, [10**7]*100]))
    session = DiagnosticSession(analysis(tmp_path, []), live=source)

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "links")
        if expired:
            clock[0] = END + 300 * 10**9 + 1
        rows = outputs[0]["data"]["rows"]
        return message(json.dumps(draft(*(pick("link_quality", r["summary"]) for r in rows), tips=tips)))

    a = run(session, "比较链路 L1 L2 L3", decide, detail)
    if not detail:
        assert len(a["report"]["evidence_ids"]) == 6 and len(a["report"]["recommendations"]) == 2
        assert "active_udp_only" in a["report"]["limitations"]


def test_audit_rejects_unbounded_or_untrusted_details():
    for extra in (dict(error_detail=MARK), dict(flow_limits=[True]), dict(flow_limits=[21])):
        a = dict(loop._audit("fake"), **extra)
        loop._seal(a)
        assert a["error"] == "audit_unsafe" and a["error_detail"] is None and not a["flow_limits"]
        assert MARK not in json.dumps(a)


def test_positive_direction_and_byte_binding(tmp_path):
    q = "Report the a_to_b packets and bytes of the first flow."

    def choose(rows):
        alias = rows[0]["summary"]
        return draft(*(pick(m, alias, direction="a_to_b") for m in ("packets", "bytes")))

    a = run(case(tmp_path, "MIX"), q, flows(choose))
    assert "sent 1 packets a_to_b." in a["report"]["finding"]
    assert " bytes a_to_b." in a["report"]["finding"] and len(a["report"]["evidence_ids"]) == 1


@pytest.mark.parametrize("both", [False, True])
def test_single_positive_rtt_reference_disambiguates_exploration(tmp_path, both):
    session = DiagnosticSession(analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 80))))

    def decide(out, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 2}, "discover")
        if n < 4:
            flow = out[0]["data"]["rows"][n-2]["flow"]
            return call("analyze_rtt", {"flow_id": flow}, f"measure{n}")
        refs = [d["data"]["rows"][0]["summary"] for d in out[1:]]
        facts = [pick("rtt_min", refs[1])]
        if both:
            facts.append(pick("rtt_max", refs[0]))
        return message(json.dumps(draft(*facts)))

    a = run(session, "分析RTT", decide, "goal_ambiguous" if both else None)
    if not both:
        assert a["report"]["finding"] == "The RTT minimum is 80 ns."
        assert len(a["report"]["evidence_ids"]) == 1


def test_once_and_empty_capture(tmp_path):
    def decide(outputs, wire, n):
        if n < 3:
            return call("get_flow_stats", {"flow_id": None, "limit": n}, f"query{n}")
        return message(json.dumps(draft(pick("packets", outputs[0]["data"]["rows"][0]["summary"]))))
    run(case(tmp_path, "MIX"), loop.DEFAULT_QUESTION, decide, "goal_call_count_mismatch")
    a = run(DiagnosticSession(analysis(tmp_path, [])), loop.DEFAULT_QUESTION,
            flows(lambda _: draft()), "report_no_facts")
    assert "no_observations" in a["report"]["limitations"] and a["published"] == 0

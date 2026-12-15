"""Offline S53-F04-R1 regressions through the real PCAP, tools and report boundary."""
import json

import pytest

from agent import loop, provider
from agent.session import DiagnosticSession
from flow_samples import frame
from s53_provider import Fake, call, message, report_text, summarize
from test_s52_live import ARGS, publication, publish
from test_s52_tools import BASE, MARK, analysis, case

FIRST = "Report the minimum RTT in ns for the first TCP flow."
SECOND = FIRST.replace("first", "second")
TOTAL = "The capture contains 3 flows."


def tcp(port, delta):
    def packet(offset, **kwargs):
        return frame(sport=port, ts=BASE + offset, **kwargs)
    return (packet(0, flags=2, seq=100, ack=0),
            packet(1, reverse=True, flags=18, seq=500, ack=101),
            packet(2, seq=101, ack=501), packet(5, seq=101, ack=501, data=2),
            packet(5 + delta, reverse=True, seq=501, ack=103))


def run(session, question, answer, targets=(), limit=3):
    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": limit}, "flows")
        if n <= len(targets) + 1:
            flow = outputs[0]["data"]["rows"][targets[n-2]]["flow"]
            return call("analyze_rtt", {"flow_id": flow}, "rtt_%d" % n)
        finding = answer(outputs) if callable(answer) else answer
        return message(summarize(outputs, finding))

    fake = Fake(decide)
    try:
        audit = loop.diagnose(session, question, fake)
        assert audit["tool_calls"] == 1 + len(targets)
        assert len(fake.bodies) == 2 + len(targets)
        for body in fake.bodies:
            assert not provider.wire_unsafe(body) and question.encode() not in body
            for marker in (MARK, "10.0.0.2", "10.0.0.10", str(BASE), "Authorization"):
                assert marker.encode() not in body and marker not in json.dumps(audit)
            assert json.loads(json.loads(body)["input"][1]["content"]) == provider.project_question(question)
        return audit
    finally:
        session.close()


def refused(audit):
    assert (audit["status"], audit["report_confidence"], audit["error"]) == (
        "INCOMPLETE", "insufficient", "goal_not_answered")


def test_original_wrong_flow(tmp_path):
    result = analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 80)))
    assert [s.min_ns for s in result.rtt.summaries] == [13, 80]
    refused(run(DiagnosticSession(result), FIRST, "The RTT minimum is 80 ns.", (1,)))


def test_original_wrong_metric(tmp_path):
    def answer(outputs):
        data = outputs[0]["data"]
        assert data["total"] == 3
        assert [data["rows"][0][d][0] for d in ("a_to_b", "b_to_a", "unknown")] == [1, 1, 0]
        return TOTAL

    refused(run(case(tmp_path, "MIX"), loop.DEFAULT_QUESTION, answer, limit=1))


def test_original_chinese_intent(tmp_path):
    refused(run(case(tmp_path, "MIX"), "分析RTT", TOTAL))


@pytest.mark.parametrize("question,index,expected,valid", [
    (FIRST, 0, 13, True), (SECOND, 1, 80, True), (SECOND, 0, 13, False),
    (FIRST.replace("first", "third"), 1, 80, False),
    ("分析RTT", 0, 13, True),
])
def test_protocol_before_ordinal(tmp_path, question, index, expected, valid):
    result = analysis(tmp_path, (frame(protocol=17), *tcp(1000, 13), *tcp(1001, 80)))
    audit = run(DiagnosticSession(result), question, f"The RTT minimum is {expected} ns.", (index+1,))
    if valid:
        assert (audit["status"], audit["report_confidence"]) == ("PASS", "high")
    else:
        refused(audit)


def test_same_number_wrong_flow(tmp_path):
    result = analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 13)))
    assert [s.min_ns for s in result.rtt.summaries] == [13, 13]
    refused(run(DiagnosticSession(result), FIRST, "The RTT minimum is 13 ns.", (1,)))


@pytest.mark.parametrize("minimum,maximum,valid", [(13, 13, True), (13, 80, False), (80, 80, False)])
def test_cited_rows_cannot_supply_each_others_metrics(tmp_path, minimum, maximum, valid):
    result = analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 80)))
    question = FIRST.replace("minimum", "minimum and maximum")
    finding = f"The RTT minimum is {minimum} ns. The RTT maximum is {maximum} ns."
    audit = run(DiagnosticSession(result), question, finding, (1, 0))
    if valid:
        assert audit["status"] == "PASS"
    else:
        assert audit["error"] == "unsupported_number" and audit["status"] == "INCOMPLETE"


def test_uncited_target_is_not_evidence(tmp_path):
    result = analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 13)))
    session = DiagnosticSession(result)

    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 2}, "flows")
        if n <= 3:
            alias = outputs[0]["data"]["rows"][n-2]["flow"]
            return call("analyze_rtt", {"flow_id": alias}, f"rtt_{n}")
        other = outputs[2]
        return message(report_text("The RTT minimum is 13 ns.", [other["data"]["rows"][0]["summary"]],
                                   limitations=other["limitations"]))

    refused(loop.diagnose(session, FIRST, Fake(decide)))
    session.close()


@pytest.mark.parametrize("target", [0, 1])
def test_published_flow_condition(tmp_path, target):
    session = DiagnosticSession(analysis(tmp_path, (*tcp(1000, 13), *tcp(1001, 13))))
    rows = json.loads(session.dispatch("get_flow_stats", '{"limit":2}'))["data"]["rows"]
    goal = "分析RTT " + rows[0]["flow"]
    audit = run(session, goal, "The RTT minimum is 13 ns.", (target,))
    if target:
        refused(audit)
    else:
        assert audit["status"] == "PASS"


@pytest.mark.parametrize("alias", ["flow_" + "a"*16, "flow_" + "a"*15 + "-", "pkt_" + "b"*16])
def test_unknown_object_never_sent(tmp_path, alias):
    session = case(tmp_path, "MIX")
    fake = Fake(lambda *_: pytest.fail("unpublished reference on wire"))
    question = ("分析RTT " if alias.startswith("flow_") else "检查报文 ") + alias
    audit = loop.diagnose(session, question, fake)
    assert audit["error"] == "unknown_reference" and not fake.bodies
    session.close()


def total_answer(index, count):
    def answer(outputs):
        alias = outputs[0]["data"]["rows"][index]["flow"]
        return f"Flow {alias} has {count} packets."
    return answer


def test_default_goal_and_derived_total(tmp_path):
    assert provider.project_question(loop.DEFAULT_QUESTION) == {
        "intent": "get_flow_stats",
        "conditions": {"limit": 1, "once": True, "metrics": ["packets"], "select": {"ordinal": 1}}}
    assert "get_flow_stats row.summary: packets" in provider.CONTRACT
    # No single direction contains the derived count.
    result = analysis(tmp_path, (frame(), frame(), frame(reverse=True), frame(reverse=True)))
    audit = run(DiagnosticSession(result), loop.DEFAULT_QUESTION, total_answer(0, 4), limit=1)
    assert audit["status"] == "PASS" and audit["report_confidence"] == "high"


def test_unknown_direction_is_counted(tmp_path):
    result = analysis(tmp_path, [frame(src="10.0.0.2", dst="10.0.0.2", dport=1000)])
    assert result.flows.flows[0].unknown.packets == 1
    audit = run(DiagnosticSession(result), loop.DEFAULT_QUESTION, total_answer(0, 1), limit=1)
    assert audit["status"] == "PASS"


@pytest.mark.parametrize("question,answer", [
    ("Report the packet count of the first flow.", total_answer(1, 2)),
    ("Report the packet count of the first flow.", TOTAL),
    ("Report the bytes of the first flow.", total_answer(0, 2)),
    ("How many flows does the capture contain?", total_answer(0, 2)),
    ("Report the packet count of the first flow.",
     lambda docs: "Flow %s sent 1 packets a_to_b." % docs[0]["data"]["rows"][0]["flow"]),
    ("分析TCP", TOTAL), ("分析连接", TOTAL), ("比较链路 L1 L2", TOTAL),
])
def test_correct_fact_wrong_goal(tmp_path, question, answer):
    refused(run(case(tmp_path, "MIX"), question, answer))


def test_no_samples_and_no_false_insufficiency(tmp_path):
    finding = "No RTT sample is available for this flow."
    audit = run(case(tmp_path, "RETX"), "分析RTT", finding, (0,))
    assert audit["status"] == "PASS" and audit["report_confidence"] == "insufficient"
    result = analysis(tmp_path, (*tcp(1000, 13), frame(sport=1001)))
    refused(run(DiagnosticSession(result), FIRST, finding, (0, 1)))
    refused(run(DiagnosticSession(result), "分析RTT", finding, (0, 1)))


def test_hidden_time_not_usable_as_answer(tmp_path):
    from t04_cases import OPEN, data, back
    result = analysis(tmp_path, (*OPEN, data(101, 2, 0), back(103, 13)))
    audit = run(DiagnosticSession(result), FIRST, "The RTT minimum is 13 ns.", (0,))
    assert audit["error"] == "unsupported_number" and audit["status"] == "INCOMPLETE"
    assert "uncertain_time_origin" in audit["report"]["limitations"]


@pytest.mark.parametrize("question", [
    FIRST.replace("first", "first and second"), FIRST.replace("minimum", "median"),
    FIRST.replace("TCP", "UDP"), FIRST.replace("ns", "ms"),
])
def test_unsupported_selection_or_metric_is_local(tmp_path, question):
    session = case(tmp_path, "MIX")
    fake = Fake(lambda *_: pytest.fail("ambiguous goal sent"))
    audit = loop.diagnose(session, question, fake)
    assert audit["error"] == "unsupported_question" and not fake.bodies
    session.close()


@pytest.mark.parametrize("answer,valid", [("a_to_b", True), ("b_to_a", False)])
def test_explicit_direction_is_not_interchangeable(tmp_path, answer, valid):
    def finding(outputs):
        alias = outputs[0]["data"]["rows"][0]["flow"]
        return f"Flow {alias} sent 1 packets {answer}."

    audit = run(case(tmp_path, "MIX"), "Report the a_to_b packet count for the first flow.", finding)
    if valid:
        assert audit["status"] == "PASS"
    else:
        refused(audit)


@pytest.mark.parametrize("chosen", [0, 1])
def test_packet_target_from_this_session(tmp_path, chosen):
    session = case(tmp_path, "MIX")
    rows = json.loads(session.dispatch("get_flow_stats", '{"limit":2}'))["data"]["rows"]
    goal = "检查报文 " + rows[0]["first_packet"]

    def decide(outputs, wire, n):
        if n == 1:
            return call("inspect_packets", {"evidence_ids": [rows[chosen]["first_packet"]]}, "inspect")
        packet = outputs[0]["data"]["rows"][0]
        return message(summarize(outputs, "Packet %s captured %d bytes." % (
            packet["packet"], packet["captured_bytes"])))

    audit = loop.diagnose(session, goal, Fake(decide))
    if chosen:
        refused(audit)
    else:
        assert audit["status"] == "PASS"
    session.close()


@pytest.mark.parametrize("winners", [("L1",), ("L1", "L2")])
def test_chinese_comparison_preserves_full_tie(tmp_path, publish, winners):
    values = [[10**6]*100, [10**6]*100, [10**7]*100]
    session = DiagnosticSession(analysis(tmp_path, []), live=publish[0](publication(values)))

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "compare")
        assert outputs[0]["data"]["preferred"] == ["L1", "L2"]
        return message(summarize(outputs, "The comparison covers 3 links.",
                                 recommendations=[f"Use {link} as the preferred link." for link in winners]))

    audit = loop.diagnose(session, "比较链路 L1 L2 L3", Fake(decide))
    if len(winners) == 1:
        assert audit["error"] == "unsupported_recommendation"
    else:
        assert audit["status"] == "PASS"
    session.close()


def test_requesting_quality_needs_state_not_comparison_size(tmp_path, publish):
    session = DiagnosticSession(analysis(tmp_path, []), live=publish[0](publication()))

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "compare")
        return message(summarize(outputs, "The comparison covers 3 links."))

    refused(loop.diagnose(session, "Compare the three lab links and state which are QUALIFIED.", Fake(decide)))
    session.close()


def test_wrong_packet_total_is_rejected_even_if_it_is_the_flow_count(tmp_path):
    audit = run(case(tmp_path, "MIX"), loop.DEFAULT_QUESTION, total_answer(0, 3), limit=1)
    assert audit["status"] == "INCOMPLETE" and audit["error"] == "unsupported_number"


def test_default_cli_with_patched_transport(tmp_path, monkeypatch, capsys):
    from flow_samples import read_frames
    from test_s52_tools import CASES_BY_NAME
    from test_s53_loop import FAKE_KEY, first_flow_packet_count
    monkeypatch.setenv("DEEPSEEK_API_KEY", FAKE_KEY)
    fake = Fake(first_flow_packet_count)
    monkeypatch.setattr(loop, "https_post", lambda body, window, key: fake(body, window))
    path = tmp_path / "capture.pcap"
    read_frames(path, CASES_BY_NAME["MIX"].frames)
    assert loop.main(["--pcap", str(path), loop.LIVE_FLAG]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "PASS" and out["tool_calls"] == 1
    assert out["report"]["finding"].endswith(" has 2 packets.")
    assert FAKE_KEY not in json.dumps(out)
    assert all(FAKE_KEY.encode() not in b and not provider.wire_unsafe(b) for b in fake.bodies)


@pytest.mark.parametrize("question", [
    "Report the minimum RTT for TCP flow 2.",
    "Report the minimum RTT for the first 2 flows.",
    "Use get_flow_stats and analyze_rtt for the first flow.",
])
def test_unresolved_scope_is_not_dropped(question):
    with pytest.raises(provider.Rejected, match="unsupported_question"):
        provider.check_question(question)


def test_several_is_not_an_exact_count(tmp_path):
    refused(run(case(tmp_path, "MIX"), "How many flows does the capture contain?",
                "The capture contains several flows."))


def test_metrics_across_distinct_links_do_not_fill_one_another(tmp_path, publish):
    session = DiagnosticSession(analysis(tmp_path, []), live=publish[0](publication()))

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", dict(ARGS, link_ids=["L1", "L2"]), "compare")
        a, b = outputs[0]["data"]["rows"]
        finding = "Link L1 is %s. Link L2 reports %d ppm loss." % (a["state"], b["loss_ppm"])
        return message(summarize(outputs, finding))

    refused(loop.diagnose(session, "Report link quality and loss for L1 and L2.", Fake(decide)))
    session.close()

"""S5.3-FIX-3: link recommendation binding (F03) and diagnostic goal preservation (F04).

All captures, links and providers are synthetic and offline. No socket, no paid API.
"""
import json

import pytest

from agent import loop, provider, report
from agent.provider import Rejected
from agent.session import DiagnosticSession
from flow_samples import frame
from s53_provider import Explorer, Fake, call, message, report_text, summarize
from t04_cases import back, data
from test_link_quality import NOW
from test_s52_live import ARGS, publication, publish
from test_s52_tools import BASE, analysis, case

FAST = [10**6] * 100
SLOW = [120_000_000] * 100
MID = [10**7] * 100
Q_MINMAX = "Report the minimum and maximum RTT in ns for the first TCP flow."
Q_COUNT = "Report the RTT sample count for the first TCP flow."
Q_FLOWS = "How many flows does the capture contain?"
GENERIC = "Diagnose this capture and report what the evidence supports."


def rejects(text, published, docs, value, code):
    with pytest.raises(Rejected) as exc:
        report.validate(text, published, docs, value)
    assert exc.value.args[0] == code


def compare(tmp_path, bind, values=None, args=ARGS):
    value = DiagnosticSession(analysis(tmp_path, []), live=bind(publication(values)))
    doc = json.loads(value.dispatch("compare_links", json.dumps(args)))
    return value, doc


def advice_text(doc, finding, recommendations):
    return report_text(finding, doc["evidence_ids"], recommendations=recommendations,
                       limitations=doc["limitations"])


# --- S53-F03: the preferred recommendation must bind to the real, complete decision ---

def test_unique_preferred_recommendation_passes(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0])
    assert doc["data"]["preferred"] == ["L1"]
    text = advice_text(doc, "The comparison covers 3 links.", ["Use L1 as the preferred link."])
    validated, _, _ = report.validate(text, frozenset(doc["evidence_ids"]), [doc], value)
    assert validated["recommendations"] == ["Use L1 as the preferred link."]
    value.close()


def test_non_member_recommendation_is_rejected(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0])
    assert doc["data"]["preferred"] == ["L1"]
    text = advice_text(doc, "The comparison covers 3 links.", ["Use L3 as the preferred link."])
    rejects(text, frozenset(doc["evidence_ids"]), [doc], value, "unsupported_recommendation")
    value.close()


def test_empty_preferred_recommendation_is_rejected(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0], [SLOW] * 3)
    assert doc["data"]["preferred"] == []
    text = advice_text(doc, "The comparison covers 3 links.", ["Use L1 as the preferred link."])
    rejects(text, frozenset(doc["evidence_ids"]), [doc], value, "unsupported_recommendation")
    value.close()


def test_partial_tie_recommendation_is_rejected(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0], [FAST, FAST, MID])
    assert doc["data"]["preferred"] == ["L1", "L2"]
    text = advice_text(doc, "The comparison covers 3 links.", ["Use L1 as the preferred link."])
    rejects(text, frozenset(doc["evidence_ids"]), [doc], value, "unsupported_recommendation")
    value.close()


def test_full_tie_recommendation_passes(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0], [FAST, FAST, MID])
    assert doc["data"]["preferred"] == ["L1", "L2"]
    text = advice_text(doc, "The comparison covers 3 links.",
                       ["Use L1 as the preferred link.", "Use L2 as the preferred link."])
    validated, _, _ = report.validate(text, frozenset(doc["evidence_ids"]), [doc], value)
    assert validated["recommendations"] == ["Use L1 as the preferred link.",
                                            "Use L2 as the preferred link."]
    value.close()


def test_no_preferred_without_recommendation_passes(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0], [SLOW] * 3)
    assert doc["data"]["preferred"] == []
    text = advice_text(doc, "The comparison covers 3 links.", [])
    validated, _, _ = report.validate(text, frozenset(doc["evidence_ids"]), [doc], value)
    assert validated["recommendations"] == []
    value.close()


def test_partial_query_rejects_preferred_recommendation(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0], args={"profile": "realtime-lab", "link_ids": ["L3"]})
    assert "preferred" not in doc["data"]
    text = advice_text(doc, "One link was compared.", ["Use L3 as the preferred link."])
    rejects(text, frozenset(doc["evidence_ids"]), [doc], value, "unsupported_recommendation")
    value.close()


def test_partial_query_normal_report_passes(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0], args={"profile": "realtime-lab", "link_ids": ["L3"]})
    text = advice_text(doc, "One link was compared.", [])
    validated, _, _ = report.validate(text, frozenset(doc["evidence_ids"]), [doc], value)
    assert validated["finding"] == "One link was compared."
    value.close()


def test_link_loss_does_not_prove_flow_loss(tmp_path, publish):
    value, doc = compare(tmp_path, publish[0])
    assert any(type(r.get("loss_ppm")) is int for r in doc["data"]["rows"])
    text = advice_text(doc, "The flow shows packet loss.", [])
    rejects(text, frozenset(doc["evidence_ids"]), [doc], value, "loss_not_proven")
    value.close()


def test_expired_window_cannot_support_recommendation(tmp_path, publish):
    bind, clock = publish
    value = DiagnosticSession(analysis(tmp_path, []), live=bind(publication()))
    clock[0] = NOW + 301 * 10**9

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "call_1")
        return message(summarize(outputs, "The links were compared.",
                                 recommendations=["Use L1 as the preferred link."]))

    audit = loop.diagnose(value, GENERIC, Fake(decide))
    # The accepted S5.2 boundary surfaces a stale window as an unavailable comparison,
    # so no preferred evidence is published and the recommendation cannot be supported.
    assert "unavailable" in audit["rejected"]
    assert audit["error"] == "unsupported_recommendation" and audit["status"] == "INCOMPLETE"
    value.close()


# --- S53-F04: the diagnostic goal survives projection and gates the final report ---

def test_diagnostic_goals_project_distinctly():
    minmax = provider.project_question(Q_MINMAX)
    count = provider.project_question(Q_COUNT)
    flows = provider.project_question(Q_FLOWS)
    assert minmax["intent"] == count["intent"] == "analyze_rtt"
    assert flows["intent"] == "get_flow_stats"
    assert minmax["conditions"]["metrics"] == ["rtt_max", "rtt_min"]
    assert minmax["conditions"]["select"] == {"ordinal": 1, "protocol": "tcp"}
    assert count["conditions"]["metrics"] == ["rtt_count"]
    assert flows["conditions"]["metrics"] == ["total"]
    assert minmax["conditions"] != count["conditions"]


def test_projection_keeps_shape_and_no_raw_text():
    for question in (Q_MINMAX, Q_COUNT, Q_FLOWS):
        assert provider.check_question(question) == question
        body = provider.request(question, [], False)
        assert question.encode() not in body
        assert not provider.wire_unsafe(body)
        doc = json.loads(json.loads(body)["input"][1]["content"])
        assert set(doc) == {"intent", "conditions"}


@pytest.fixture
def rtt_session(tmp_path):
    opening = (frame(flags=2, seq=100, ack=0, ts=BASE),
               frame(reverse=True, flags=18, seq=500, ack=101, ts=BASE),
               frame(seq=101, ack=501, ts=BASE))
    result = analysis(tmp_path, (*opening, data(101, 2, BASE + 5), back(103, BASE + 18),
                                 data(103, 3, BASE + 21), back(106, BASE + 51)))
    value = DiagnosticSession(result)
    yield value
    value.close()


def rtt_chain(finding):
    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "call_1")
        if n == 2:
            flow = outputs[0]["data"]["rows"][0]["flow"]
            return call("analyze_rtt", {"flow_id": flow}, "call_2")
        return message(summarize(outputs, finding))
    return decide


def test_valid_rtt_answer_passes(rtt_session):
    audit = loop.diagnose(rtt_session, Q_MINMAX,
                          Fake(rtt_chain("The RTT minimum is 13 ns. The RTT maximum is 30 ns.")))
    assert audit["status"] == "PASS", audit
    assert audit["report"]["finding"] == "The RTT minimum is 13 ns. The RTT maximum is 30 ns."
    assert audit["report_confidence"] == "high"
    assert audit["tools"] == ["get_flow_stats", "analyze_rtt"]


def test_rtt_count_answer_passes(rtt_session):
    audit = loop.diagnose(rtt_session, Q_COUNT, Fake(rtt_chain("The RTT sample count is 2.")))
    assert audit["status"] == "PASS", audit
    assert audit["report"]["finding"] == "The RTT sample count is 2."


def test_collected_but_unrequested_metric_is_rejected(rtt_session):
    audit = loop.diagnose(rtt_session, Q_MINMAX, Fake(rtt_chain("The RTT mean is 43/2 ns.")))
    assert audit["error"] == "goal_not_answered" and audit["status"] == "INCOMPLETE"


def test_irrelevant_answer_is_rejected(tmp_path):
    value = case(tmp_path, "MIX")

    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, "call_1")
        return message(summarize(outputs, "The capture contains 3 flows."))

    audit = loop.diagnose(value, Q_MINMAX, Fake(decide))
    assert audit["error"] == "goal_not_answered" and audit["status"] == "INCOMPLETE"
    assert audit["tools"] == ["get_flow_stats"]
    value.close()


def test_insufficient_evidence_is_allowed(tmp_path):
    value = case(tmp_path, "RETX")

    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "call_1")
        if n == 2:
            flow = outputs[0]["data"]["rows"][0]["flow"]
            return call("analyze_rtt", {"flow_id": flow}, "call_2")
        return message(summarize(outputs, "No RTT sample is available for this flow."))

    audit = loop.diagnose(value, Q_MINMAX, Fake(decide))
    assert audit["status"] == "PASS", audit
    assert audit["report"]["finding"] == "No RTT sample is available for this flow."
    assert audit["report_confidence"] == "insufficient"
    value.close()


def test_generic_diagnosis_still_autonomous(tmp_path):
    value = case(tmp_path, "MIX")
    audit = loop.diagnose(value, GENERIC, Fake(Explorer()))
    assert audit["status"] == "PASS", audit
    assert len(set(audit["tools"])) > 1
    assert provider.project_question(GENERIC)["conditions"].get("metrics") is None
    value.close()
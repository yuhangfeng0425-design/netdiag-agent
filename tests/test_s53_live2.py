"""Offline LIVE-2 report contract checks on the serialized DeepSeek request."""
import json

import pytest

from agent import loop, provider, report, report_contract as spec
from s53_provider import Fake, call, message, report_text
from test_s52_tools import case

DIAGNOSE = "Diagnose this capture and report what the evidence supports."


def instructions(question, final=False):
    body = provider.request(question, [], final)
    assert len(body) <= provider.MAX_BODY and not provider.wire_unsafe(body)
    assert question.encode() not in body
    doc = json.loads(body)
    assert len(doc["tools"]) == (0 if final else 6)
    return doc["input"][0]["content"]


def test_fact_query_requires_empty_arrays():
    text = instructions(loop.DEFAULT_QUESTION)
    assert '"possible_causes":[]' in text and '"recommendations":[]' in text
    assert all(item not in text for item in report._CAUSES | report._ADVICE)


@pytest.mark.parametrize("allowed", [report._CAUSES, report._ADVICE], ids=["causes", "advice"])
def test_diagnosis_exposes_exact_closed_choices(allowed):
    text = instructions(DIAGNOSE)
    options = spec.HYPOTHESES if allowed == report._CAUSES else spec.TIPS
    assert set(options.values()) == allowed
    assert ",".join(options) in text


def test_all_intents_and_last_round_share_the_local_contract():
    questions = [DIAGNOSE, loop.DEFAULT_QUESTION, "分析RTT", "分析TCP", "分析连接",
                 "比较链路 L1 L2 L3", "检查报文 pkt_" + "a"*16]
    assert {provider.project_question(q)["intent"] for q in questions} == provider.NAMES | {"diagnose"}
    for question in questions:
        intent = provider.project_question(question)["intent"]
        text = instructions(question)
        assert text == instructions(question, final=True)
        assert len(text.encode()) <= provider.MAX_QUESTION == 2048
        # Only the internal selection grammar is advertised. The host renders R05.
        assert all(f'"{key}"' in text for key in spec.FACT_FIELDS)
        assert "No values, prose, confidence" in text
        assert f"1-{report.MAX_EVIDENCE} distinct" in text
        for tool, (slot, options) in spec.SLOTS.items():
            expected = ("packets",) if question == loop.DEFAULT_QUESTION else options
            assert (f"{tool} row.{slot}: {','.join(expected)}." in text) == (intent in ("diagnose", tool))
        if intent in ("get_flow_stats", "inspect_packets"):
            assert "both arrays" in text.lower()
            continue
        for key, allowed in (("possible_causes", spec.HYPOTHESES), ("recommendations", spec.TIPS)):
            line = next(line for line in text.splitlines() if line.startswith(key + ": "))
            assert line.split(": ", 1)[1].split(",") == list(allowed)
        assert all((code in text) == (intent in ("compare_links", "diagnose"))
                   for code in spec.PREFER)


@pytest.mark.parametrize("question", [
    "How many flows does the capture contain?",
    "Report the minimum and maximum RTT in ns for the first TCP flow.",
    "Report the RTT sample count for the first TCP flow.",
    "Report the number of connection instances.",
])
def test_statistics_never_prompt_for_speculation(question):
    text = instructions(question)
    assert '"possible_causes":[],"recommendations":[]' in text
    assert all(item not in text for item in report._CAUSES | report._ADVICE)


@pytest.mark.parametrize("question,cause,advice,error", [
    (loop.DEFAULT_QUESTION, None, None, None),
    (DIAGNOSE, "The evidence may be insufficient to identify a cause.",
     "Collect a longer capture and compare again.", None),
    (DIAGNOSE, "The sender may have changed its clock.", None, "unsupported_cause"),
    (DIAGNOSE, None, "Review a different flow.", "unsupported_recommendation"),
    (DIAGNOSE, None, "Disable the firewall.", "unsafe_recommendation"),
    (DIAGNOSE, None, "Use L1 as the preferred link.", "unsupported_recommendation"),
])
def test_live2_offline_report(tmp_path, question, cause, advice, error):
    from agent.session import MAX_OUTPUT
    session = case(tmp_path, "MIX")
    causes, tips = [cause] if cause else [], [advice] if advice else []

    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "flow")
        doc, = outputs
        row, = doc["data"]["rows"]
        if question == loop.DEFAULT_QUESTION:
            finding = f"Flow {row['flow']} has {row['packets']} packets."
        else:
            finding = "The capture contains %d flows." % doc["data"]["total"]
        return message(report_text(finding, [row["summary"]], causes=causes, recommendations=tips,
                                   limitations=doc["limitations"], confidence="low"))

    fake = Fake(decide)
    try:
        audit = loop.diagnose(session, question, fake)
        assert audit["tools"] == ["get_flow_stats"] and len(fake.bodies) == 2
        for body in fake.bodies:
            assert len(body) <= provider.MAX_BODY and not provider.wire_unsafe(body)
            assert question.encode() not in body
            assert json.loads(body)["input"][0]["content"] == instructions(question)
        assert len(fake.wires[-1]["input"][-1]["output"].encode()) <= MAX_OUTPUT == 8192
        assert audit["error"] == error
        if error:
            assert audit["status"] == "INCOMPLETE" and audit["report_confidence"] == "insufficient"
            assert all(item not in json.dumps(audit) for item in causes + tips)
        else:
            assert audit["status"] == "PASS"
            assert audit["report_confidence"] == "high" and audit["model_confidence"] == "low"
            assert audit["report"]["possible_causes"] == causes
            assert audit["report"]["recommendations"] == tips
    finally:
        session.close()


def test_contract_byte_limit_before_send(monkeypatch):
    # Character count alone cannot enforce a UTF-8 wire budget.
    monkeypatch.setattr(provider, "CONTRACT", "字" * 700)
    with pytest.raises(provider.Rejected, match="request_size"):
        provider.request(DIAGNOSE, [], False)


def test_every_offered_literal_is_accepted_by_the_real_validator(tmp_path):
    session = case(tmp_path, "MIX")
    try:
        doc = json.loads(session.dispatch("get_flow_stats", '{"limit":1}'))
        cited = [doc["data"]["rows"][0]["summary"]]
        for phrase in sorted(report._CAUSES | report._ADVICE):
            text = report_text("The capture contains 3 flows.", cited,
                               causes=[phrase] if phrase in report._CAUSES else [],
                               recommendations=[phrase] if phrase in report._ADVICE else [],
                               limitations=doc["limitations"])
            validated, _, _ = report.validate(text, frozenset(doc["evidence_ids"]), [doc], session)
            assert validated["possible_causes"] + validated["recommendations"] == [phrase]
    finally:
        session.close()

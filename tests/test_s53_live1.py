"""Offline LIVE-1: inspect actual serialized evidence, never a live model response."""
import json

import pytest

from agent import loop, provider
from agent.session import DiagnosticSession, FIELDS, MAX_OUTPUT
from flow_samples import frame
from s53_provider import Fake, call, message, report_text
from test_s52_tools import MARK, analysis, case


def exercise(session, question=loop.DEFAULT_QUESTION, *, limit=1, number=None, cite="summary"):
    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": limit}, "read_flows")
        doc, = outputs
        row = doc["data"]["rows"][0]
        # Copy one returned fact and its own summary. No fixture answer or addition here.
        value = row.get("packets") if number is None else number
        return message(report_text(f"Flow {row['flow']} has {value} packets.",
                                   [row[cite]], limitations=doc["limitations"]))

    fake = Fake(decide)
    try:
        audit = loop.diagnose(session, question, fake)
        assert len(fake.bodies) == 2 and audit["tool_calls"] == 1
        for body in fake.bodies:
            assert not provider.wire_unsafe(body) and question.encode() not in body
            assert MARK.encode() not in body and b"10.0.0.2" not in body
        assert not provider.wire_unsafe(json.dumps(audit).encode())
        invocation, output = fake.wires[1]["input"][2:]
        assert invocation["call_id"] == output["call_id"] == "read_flows"
        assert json.loads(invocation["arguments"]) == {"flow_id": None, "limit": limit}
        assert len(output["output"].encode()) <= MAX_OUTPUT
        return audit, json.loads(output["output"])
    finally:
        session.close()


def test_mix_exposes_the_target_count_directly(tmp_path):
    audit, doc = exercise(case(tmp_path, "MIX"))
    data = doc["data"]
    row, = data["rows"]
    assert (data["total"], data["shown"], data["truncated"]) == (3, 1, True)
    assert row.get("packets") == 2
    assert "packets" in FIELDS and set(row) <= FIELDS
    assert audit["status"] == "PASS" and audit["report_confidence"] == "high"
    assert audit["report"]["evidence_ids"] == [row["summary"]]
    assert audit["report"]["limitations"] == ["captured_frames_only"]
    assert audit["report"]["finding"] == f"Flow {row['flow']} has 2 packets."


@pytest.mark.parametrize("frames,expected", [
    ([frame()] * 7, 7),
    ([frame(reverse=True)] * 4 + [frame()] * 5, 9),
    ([frame(src="10.0.0.2", dst="10.0.0.2", dport=1000)] * 3, 3),
])
def test_copy_count_on_other_inputs(tmp_path, frames, expected):
    audit, doc = exercise(DiagnosticSession(analysis(tmp_path, frames)))
    assert doc["data"]["rows"][0]["packets"] == expected
    assert audit["status"] == "PASS"
    assert audit["report"]["finding"].endswith(f" has {expected} packets.")


@pytest.mark.parametrize("number,cite", [
    (1, "summary"), (3, "summary"), (999, "summary"), (2, "first_packet"),
])
def test_wrong_values_and_packet_only_citation_still_rejected(tmp_path, number, cite):
    audit, _ = exercise(case(tmp_path, "MIX"), number=number, cite=cite)
    assert (audit["status"], audit["error"], audit["report_confidence"]) == (
        "INCOMPLETE", "unsupported_number", "insufficient")


def test_wire_copy_preserves_original_evidence_and_limits(tmp_path):
    session = case(tmp_path, "MIX")
    original = json.loads(session.dispatch("get_flow_stats", '{"limit":3}'))
    audit, doc = exercise(session, "Report the packet count of the first flow.", limit=3)
    assert audit["status"] == "PASS"
    assert [row.pop("packets") for row in doc["data"]["rows"]] == [2, 2, 1]
    assert doc == original


def test_instructions_bind_fields_in_both_rounds(tmp_path):
    session = case(tmp_path, "MIX")

    def decide(outputs, wire, n):
        contract = wire["input"][0]["content"]
        assert all(fragment in contract for fragment in (
            "get_flow_stats row.summary: packets", "packets = one flow packet count",
            "total = all flows", '"evidence_id":"ID"', "No values, prose"))
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "flow")
        row, = outputs[0]["data"]["rows"]
        return message(report_text(f"Flow {row['flow']} has {row['packets']} packets.",
                                   [row["summary"]], limitations=outputs[0]["limitations"]))

    try:
        assert loop.diagnose(session, loop.DEFAULT_QUESTION, Fake(decide))["status"] == "PASS"
    finally:
        session.close()


def test_no_extra_fields_for_other_goals_or_tools(tmp_path):
    session = case(tmp_path, "MIX")
    try:
        original = session.dispatch("get_flow_stats", '{"limit":1}')
        for question in ("How many flows does the capture contain?", "分析RTT",
                         "Report the a_to_b packet count of the first flow."):
            goal = provider.project_question(question)
            assert loop._model_output("get_flow_stats", goal, original) == original
        packets = json.loads(original)["data"]["rows"][0]["first_packet"]
        raw = session.dispatch("inspect_packets", json.dumps({"evidence_ids": [packets]}))
        assert loop._model_output("inspect_packets", provider.project_question(loop.DEFAULT_QUESTION), raw) == raw
    finally:
        session.close()


def test_projection_budget_stops_before_second_send(tmp_path, monkeypatch):
    session = case(tmp_path, "MIX")
    original = session.dispatch("get_flow_stats", '{"limit":1}')
    monkeypatch.setattr(loop, "MAX_OUTPUT", len(original))
    fake = Fake(lambda *_: call("get_flow_stats", {"flow_id": None, "limit": 1}, "one"))
    try:
        audit = loop.diagnose(session, loop.DEFAULT_QUESTION, fake)
        assert audit["status"] == "INCOMPLETE" and audit["error"] == "output_limit"
        assert len(fake.bodies) == 1 and audit["published"] == 0
    finally:
        session.close()


def test_misleading_wire_value_cannot_override_local_evidence(tmp_path, monkeypatch):
    # Simulate an incorrect arithmetic projection independently of the report validator.
    original = loop._model_output

    def corrupt(*args):
        obj = json.loads(original(*args))
        obj["data"]["rows"][0]["packets"] = obj["data"]["total"]
        return json.dumps(obj).encode()

    monkeypatch.setattr(loop, "_model_output", corrupt)
    audit, doc = exercise(case(tmp_path, "MIX"))
    assert doc["data"]["rows"][0]["packets"] == 3
    assert (audit["status"], audit["error"]) == ("INCOMPLETE", "unsupported_number")

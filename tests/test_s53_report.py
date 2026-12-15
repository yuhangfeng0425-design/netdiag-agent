"""T08 report credibility: local semantic validation over real delivered tool results."""
import json

import pytest

from agent import report
from agent.provider import Rejected
from agent.session import DiagnosticSession
from s53_provider import report_text, summarize
from test_s52_live import ARGS, publication, publish
from test_s52_tools import MARK, analysis, case


@pytest.fixture
def evidence(tmp_path):
    value = case(tmp_path, "MIX")
    docs = [json.loads(value.dispatch("get_flow_stats", json.dumps({"flow_id": None, "limit": 3})))]
    flow = docs[0]["data"]["rows"][0]["flow"]
    for name, args in (("analyze_tcp", {"flow_id": flow}), ("analyze_rtt", {"flow_id": flow}),
                       ("analyze_connections", {"flow_id": None})):
        docs.append(json.loads(value.dispatch(name, json.dumps(args))))
    packets = list(dict.fromkeys(a for d in docs for a in d["evidence_ids"] if a.startswith("pkt_")))
    docs.append(json.loads(value.dispatch("inspect_packets", json.dumps({"evidence_ids": packets}))))
    published = frozenset(a for d in docs for a in d["evidence_ids"])
    yield value, docs, published
    value.close()


def rejects(text, published, docs, value, code):
    with pytest.raises(Rejected) as exc:
        report.validate(text, published, docs, value)
    assert exc.value.args[0] == code


def test_valid_report_and_local_confidence(evidence):
    value, docs, published = evidence
    flows = docs[0]
    text = summarize([flows], "The capture contains %d flows." % flows["data"]["total"])
    validated, local, claimed = report.validate(text, published, [flows], value)
    assert local == "high" and claimed == "high"
    assert validated["evidence_ids"] == sorted(flows["evidence_ids"])
    assert validated["limitations"] == sorted(flows["limitations"])
    assert validated["finding"] == "The capture contains 3 flows."


def test_packet_only_evidence_is_medium(evidence):
    value, docs, published = evidence
    inspect = docs[-1]
    row = inspect["data"]["rows"][0]
    text = summarize([inspect], "The packet captured %d bytes." % row["captured_bytes"])
    validated, local, _ = report.validate(text, published, [inspect], value)
    assert local == "medium"
    assert all(a.startswith("pkt_") for a in validated["evidence_ids"])


def test_qualitative_finding_is_low(evidence):
    value, docs, published = evidence
    text = summarize([docs[0]], "The capture contains several flows.", confidence="high")
    validated, local, claimed = report.validate(text, published, [docs[0]], value)
    assert local == "low" and claimed == "high"
    assert validated["confidence"] == "low"


def test_no_samples_is_insufficient(evidence):
    value, docs, published = evidence
    rtt = docs[2]
    text = summarize([rtt], "The RTT sample count is %d." % rtt["data"]["rows"][0]["count"])
    validated, local, _ = report.validate(text, published, [rtt], value)
    assert local == "insufficient"
    assert "no_samples" in validated["limitations"]


def test_empty_capture_is_insufficient(tmp_path):
    value = DiagnosticSession(analysis(tmp_path, []))
    doc = json.loads(value.dispatch("get_flow_stats", json.dumps({"flow_id": None, "limit": 1})))
    assert doc["status"] == "insufficient"
    text = summarize([doc], "No flow was observed.")
    validated, local, _ = report.validate(text, frozenset(doc["evidence_ids"]), [doc], value)
    assert local == "insufficient" and validated["evidence_ids"] == []
    assert "no_observations" in validated["limitations"]
    value.close()


def test_forged_evidence_id(evidence):
    value, docs, published = evidence
    text = report_text("The capture contains 3 flows.", ["sum_" + "a" * 16],
                       limitations=sorted(docs[0]["limitations"]))
    rejects(text, published, docs, value, "unknown_evidence")


def test_cross_session_evidence_id(tmp_path, evidence):
    value, docs, published = evidence
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other = case(other_dir, "RETX")
    alien = json.loads(other.dispatch("get_flow_stats",
                                      json.dumps({"flow_id": None, "limit": 1})))["evidence_ids"][0]
    text = report_text("The capture contains 3 flows.", [alien],
                       limitations=sorted(docs[0]["limitations"]))
    rejects(text, published, docs, value, "unknown_evidence")
    other.close()


def test_real_id_wrong_value(evidence):
    value, docs, published = evidence
    flows = docs[0]
    text = summarize([flows], "The capture contains %d flows." % (flows["data"]["total"] + 1))
    rejects(text, published, [flows], value, "unsupported_number")


def test_wrong_unit(evidence):
    value, docs, published = evidence
    text = summarize([docs[2]], "The RTT unit is ms.")
    rejects(text, published, [docs[2]], value, "unsupported_unit")


def test_wrong_direction(evidence):
    value, docs, published = evidence
    inspect = docs[-1]
    row = inspect["data"]["rows"][0]
    wrong = "b_to_a" if row["direction"] == "a_to_b" else "a_to_b"
    text = report_text("The packet direction is %s." % wrong, [row["packet"]],
                       limitations=sorted(inspect["limitations"]))
    rejects(text, published, [inspect], value, "unsupported_direction")


def test_missing_limitation_propagation(evidence):
    value, docs, published = evidence
    flows = docs[0]
    text = report_text("The capture contains %d flows." % flows["data"]["total"],
                       flows["evidence_ids"], limitations=[])
    rejects(text, published, [flows], value, "missing_limitations")


def test_unknown_limitation_code(evidence):
    value, docs, published = evidence
    flows = docs[0]
    text = report_text("The capture contains %d flows." % flows["data"]["total"],
                       flows["evidence_ids"], limitations=["made_up_code"])
    rejects(text, published, [flows], value, "report_limitations")


def test_report_field_set(evidence):
    value, docs, published = evidence
    base = json.loads(summarize([docs[0]], "The capture contains 3 flows."))
    extra = dict(base, surprise=1)
    rejects(json.dumps(extra), published, docs, value, "report_fields")
    missing = {k: v for k, v in base.items() if k != "confidence"}
    rejects(json.dumps(missing), published, docs, value, "report_fields")


def test_report_json_is_strict(evidence):
    value, docs, published = evidence
    flows = docs[0]
    alias = flows["evidence_ids"][0]
    limits = json.dumps(sorted(flows["limitations"]))
    head = '"finding":"The capture contains 3 flows.","evidence_ids":["%s"]' % alias
    tail = '"possible_causes":[],"confidence":"high","limitations":%s,"recommendations":[]' % limits
    rejects("{" + head + "," + tail + ',"finding":"x"}', published, docs, value, "duplicate_key")
    rejects("{" + head + "," + tail + ',"extra":1}', published, docs, value, "report_fields")
    rejects("{" + head + "," + tail + ',"extra":1.5}', published, docs, value, "invalid_json")
    rejects('{"finding":1,"evidence_ids":[],"possible_causes":[],"confidence":"high",'
            '"limitations":[],"recommendations":[]}', published, docs, value, "report_finding")
    rejects("not json", published, docs, value, "invalid_json")


def test_report_list_bounds(evidence):
    value, docs, published = evidence
    flows = docs[0]
    limits = sorted(flows["limitations"])
    many = ["pkt_" + chr(97 + i) * 16 for i in range(21)]
    rejects(report_text("The capture contains 3 flows.", many, limitations=limits),
            published, docs, value, "report_evidence")
    rejects(report_text("The capture contains 3 flows.", flows["evidence_ids"],
                        causes=["hypothesis"] * 9, limitations=limits),
            published, docs, value, "report_causes")
    rejects(report_text("x" * 2049, flows["evidence_ids"], limitations=limits),
            published, docs, value, "report_finding")
    rejects(report_text("The capture contains 3 flows.", flows["evidence_ids"],
                        confidence="certain", limitations=limits),
            published, docs, value, "report_confidence")


@pytest.mark.parametrize("finding", [
    "Peer 10.0.0.2 dropped the segment.", "Read ../../etc/passwd for details.", MARK,
    "The MAC 00:11:22:33:44:55 answered.", "At 2026-12-16 the flow started.",
])
def test_unsafe_report_text(evidence, finding):
    value, docs, published = evidence
    text = report_text(finding, docs[0]["evidence_ids"], limitations=sorted(docs[0]["limitations"]))
    rejects(text, published, docs, value, "unsafe_report")


def test_causes_stay_hypotheses(evidence):
    value, docs, published = evidence
    text = summarize(docs, "The capture contains 3 flows.",
                     causes=["The root cause is confirmed buffer loss."])
    rejects(text, published, docs, value, "cause_overclaim")


def test_route_recommendation_rejected(evidence):
    value, docs, published = evidence
    text = summarize(docs, "The capture contains 3 flows.",
                     recommendations=["Run sudo ip route add default via the backup."])
    rejects(text, published, docs, value, "unsafe_recommendation")


def test_absolute_time_never_leaves(evidence):
    value, docs, published = evidence
    text = summarize(docs, "The flow started at %d." % 1700000000000000000)
    rejects(text, published, docs, value, "unsupported_number")
    text = summarize(docs, "The capture contains 3 flows.",
                     causes=["The outage began at 1700000000."])
    rejects(text, published, docs, value, "unsafe_report")
    text = summarize(docs, "The capture contains 3 flows.",
                     recommendations=["Restart the sender at 1700000000000000000."])
    rejects(text, published, docs, value, "unsafe_report")


def test_non_evidence_domain_rejected(evidence):
    value, docs, published = evidence
    flow_alias = docs[0]["data"]["rows"][0]["flow"]
    text = report_text("The capture contains 3 flows.", [flow_alias],
                       limitations=sorted(docs[0]["limitations"]))
    rejects(text, published | {flow_alias}, docs, value, "evidence_domain")


def test_closed_session_cannot_vouch(evidence):
    value, docs, published = evidence
    text = summarize(docs, "The capture contains 3 flows.")
    value.close()
    rejects(text, published, docs, value, "evidence_unavailable")


def test_fallback_report(evidence):
    value, docs, published = evidence
    out = report.fallback(published, docs)
    assert out["finding"] == "insufficient_evidence" and out["confidence"] == "insufficient"
    assert out["possible_causes"] == [] and out["recommendations"] == []
    assert "incomplete" in out["limitations"]
    assert set(out["limitations"]) <= report.ALLOWED_LIMITS
    assert len(out["evidence_ids"]) <= report.MAX_EVIDENCE
    wide = frozenset("pkt_" + chr(97 + i) * 16 for i in range(25))
    truncated = report.fallback(wide, [])
    assert len(truncated["evidence_ids"]) == report.MAX_EVIDENCE
    assert "truncated" in truncated["limitations"]


def test_unknown_state_is_preserved_not_upgraded(tmp_path, publish):
    bind, _ = publish
    missing = ["T"] * 100
    slow = [120_000_000] * 100
    value = DiagnosticSession(analysis(tmp_path, []),
                              live=bind(publication([missing, slow, missing])))
    doc = json.loads(value.dispatch("compare_links", json.dumps(ARGS)))
    row = next(r for r in doc["data"]["rows"] if r["state"] == "UNKNOWN")
    published = frozenset(doc["evidence_ids"])
    good = report_text("Link %s is UNKNOWN." % row["link"], [row["summary"], row["config"]],
                       limitations=sorted(doc["limitations"]))
    validated, _, _ = report.validate(good, published, [doc], value)
    assert "UNKNOWN" in validated["finding"]
    assert set(doc["limitations"]) <= set(validated["limitations"])
    bad = report_text("Link %s is QUALIFIED." % row["link"], [row["summary"], row["config"]],
                      limitations=sorted(doc["limitations"]))
    rejects(bad, published, [doc], value, "unsupported_state")
    value.close()


def test_tie_does_not_invent_a_single_winner(tmp_path, publish):
    bind, _ = publish
    fast = [10**6] * 100
    value = DiagnosticSession(analysis(tmp_path, []),
                              live=bind(publication([fast, fast, [10**7] * 100])))
    doc = json.loads(value.dispatch("compare_links", json.dumps(ARGS)))
    assert [r["rank"] for r in doc["data"]["rows"]] == [1, 1, 2]
    published = frozenset(doc["evidence_ids"])
    text = summarize([doc], "The comparison covers %d links." % len(doc["data"]["rows"]))
    validated, _, _ = report.validate(text, published, [doc], value)
    assert set(doc["limitations"]) <= set(validated["limitations"])
    assert doc["data"]["preferred"] == ["L1", "L2"]
    value.close()
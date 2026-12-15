"""S5.3-FIX-2 regression: evidence scope, report completeness and safe question projection.

All captures, aliases and credentials are synthetic. No socket, no paid API.
"""
import json

import pytest

from agent import loop, provider, report
from agent.provider import Rejected
from s53_provider import Explorer, Fake, call, message, pairs, report_text, summarize
from test_s52_tools import case


def dispatch(value, name, args):
    doc = json.loads(value.dispatch(name, json.dumps(args)))
    assert doc["status"] in ("ok", "insufficient"), doc
    doc["tool"] = name
    doc["conditions"] = args
    return doc


def published(*docs):
    ids = set()
    for doc in docs:
        ids.update(doc["evidence_ids"])
    return frozenset(ids)


def limits(*docs):
    out = set()
    for doc in docs:
        out.update(doc["limitations"])
    return sorted(out)


def validate(text, pub, docs, value):
    return report.validate(text, pub, docs, value)


def refused(text, pub, docs, value):
    with pytest.raises(Rejected) as exc:
        report.validate(text, pub, docs, value)
    return exc.value.args[0]


@pytest.fixture
def mix(tmp_path):
    value = case(tmp_path, "MIX")
    glob = dispatch(value, "get_flow_stats", {"flow_id": None, "limit": 3})
    flow = glob["data"]["rows"][0]["flow"]
    scoped = dispatch(value, "get_flow_stats", {"flow_id": flow, "limit": 1})
    assert glob["data"]["total"] == 3 and scoped["data"]["total"] == 1
    yield value, glob, scoped, flow
    value.close()


def test_scoped_total_never_stands_for_the_capture(mix):
    value, glob, scoped, flow = mix
    pub = published(scoped)
    text = report_text("The capture contains 1 flows.", scoped["evidence_ids"],
                       limitations=limits(scoped))
    assert refused(text, pub, [scoped], value) == "unsupported_number"


def test_global_then_scoped_does_not_overwrite(mix):
    value, glob, scoped, flow = mix
    pub = published(glob, scoped)
    both = limits(glob, scoped)
    union = sorted(set(glob["evidence_ids"]) | set(scoped["evidence_ids"]))
    wrong = report_text("The capture contains 1 flows.", union, limitations=both)
    assert refused(wrong, pub, [glob, scoped], value) == "unsupported_number"
    right = report_text("The capture contains 3 flows.", union, limitations=both)
    validated, local, claimed = validate(right, pub, [glob, scoped], value)
    assert validated["finding"] == "The capture contains 3 flows."


def test_unannotated_scope_still_checks_the_host(mix):
    value, glob, scoped, flow = mix
    plain = {k: v for k, v in scoped.items() if k not in ("tool", "conditions")}
    pub = published(glob, plain)
    text = report_text("The capture contains 1 flows.", sorted(pub), limitations=limits(glob, plain))
    assert refused(text, pub, [glob, plain], value) == "unsupported_number"


def test_cause_must_be_a_known_hypothesis(mix):
    value, glob, scoped, flow = mix
    pub = published(glob)
    base = dict(limitations=limits(glob))
    bad = report_text("The capture contains 3 flows.", glob["evidence_ids"],
                      causes=["The router has failed."], **base)
    assert refused(bad, pub, [glob], value) == "unsupported_cause"
    good = report_text("The capture contains 3 flows.", glob["evidence_ids"],
                       causes=["The path may have introduced delay."], **base)
    validate(good, pub, [glob], value)


def test_recommendation_must_be_read_only(mix):
    value, glob, scoped, flow = mix
    pub = published(glob)
    base = dict(limitations=limits(glob))
    bad = report_text("The capture contains 3 flows.", glob["evidence_ids"],
                      recommendations=["Disable the firewall."], **base)
    assert refused(bad, pub, [glob], value) == "unsafe_recommendation"
    good = report_text("The capture contains 3 flows.", glob["evidence_ids"],
                       recommendations=["Inspect the retransmission signals for this flow."], **base)
    validate(good, pub, [glob], value)


def test_no_evidence_claim_requires_no_results(mix):
    value, glob, scoped, flow = mix
    pub = published(glob)
    text = report_text("No evidence was collected.", [], limitations=[])
    assert refused(text, pub, [glob], value) == "unsupported_claim"


def test_connection_facts_bind_to_the_cited_object(tmp_path):
    value = case(tmp_path, "RETX")
    glob = dispatch(value, "get_flow_stats", {"flow_id": None, "limit": 3})
    flow = next(r["flow"] for r in glob["data"]["rows"] if r["protocol"] == 6)
    tcp = dispatch(value, "analyze_tcp", {"flow_id": flow})
    row = tcp["data"]["rows"][0]
    conn, retx = row["connection"], row["counts"]["suspected_retransmission"]
    pub = published(glob, tcp)
    base = dict(limitations=limits(glob, tcp))
    good = report_text(
        "Connection %s handshake is %s. Connection %s shows %d suspected retransmissions."
        % (conn, row["handshake"], conn, retx), tcp["evidence_ids"], **base)
    validate(good, pub, [glob, tcp], value)
    wrong = "midstream" if row["handshake"] != "midstream" else "complete"
    wrong_state = report_text("Connection %s handshake is %s." % (conn, wrong),
                              tcp["evidence_ids"], **base)
    assert refused(wrong_state, pub, [glob, tcp], value) == "unsupported_state"
    wrong_count = report_text("Connection %s shows %d suspected retransmissions." % (conn, retx + 1),
                              tcp["evidence_ids"], **base)
    assert refused(wrong_count, pub, [glob, tcp], value) == "unsupported_number"
    value.close()


def test_rst_and_close_facts(tmp_path):
    value = case(tmp_path, "F07")
    glob = dispatch(value, "get_flow_stats", {"flow_id": None, "limit": 5})
    flow = next(r["flow"] for r in glob["data"]["rows"] if r["protocol"] == 6)
    tcp = dispatch(value, "analyze_tcp", {"flow_id": flow})
    rst_row = next(r for r in tcp["data"]["rows"] if r.get("rst") is not None)
    conn = rst_row["connection"]
    pub = published(glob, tcp)
    base = dict(limitations=limits(glob, tcp))
    good = report_text("Connection %s reset was observed." % conn, tcp["evidence_ids"], **base)
    validate(good, pub, [glob, tcp], value)
    no_rst = next(r for r in tcp["data"]["rows"] if r.get("rst") is None)
    bad = report_text("Connection %s reset was observed." % no_rst["connection"],
                      tcp["evidence_ids"], **base)
    assert refused(bad, pub, [glob, tcp], value) == "unsupported_claim"
    value.close()


def test_instance_and_direction_facts(tmp_path):
    value = case(tmp_path, "MIX")
    glob = dispatch(value, "get_flow_stats", {"flow_id": None, "limit": 3})
    conn = dispatch(value, "analyze_connections", {"flow_id": None})
    instances = conn["data"]["instances"]
    row = glob["data"]["rows"][0]
    flow, sent = row["flow"], row["a_to_b"][0]
    pub = published(glob, conn)
    base = dict(limitations=limits(glob, conn))
    good = report_text("The capture has %d connection instances. Flow %s sent %d packets a_to_b."
                       % (instances, flow, sent), sorted(pub), **base)
    validate(good, pub, [glob, conn], value)
    bad_instances = report_text("The capture has %d connection instances." % (instances + 1),
                                conn["evidence_ids"], **base)
    assert refused(bad_instances, pub, [glob, conn], value) == "unsupported_number"
    bad_direction = report_text("Flow %s sent %d packets a_to_b." % (flow, sent + 1),
                                glob["evidence_ids"], **base)
    assert refused(bad_direction, pub, [glob, conn], value) == "unsupported_number"
    value.close()


UNSAFE_QUESTIONS = [
    "请检查端口443的连接。",
    "目的端口为 8080。",
    "检查端口：443。",
    "TCP destination 443。",
    "Read /etc now.",
    "MAC 0011.2233.4455。",
    "The payload is hello-world-example.",
]


@pytest.mark.parametrize("text", UNSAFE_QUESTIONS)
def test_unsafe_questions_are_refused(text):
    with pytest.raises(Rejected):
        provider.check_question(text)


SAFE_QUESTIONS = [
    "How many flows does the capture contain?",
    "Report the minimum and maximum RTT in ns for the first TCP flow.",
    "Compare the three lab links and state which are QUALIFIED.",
    "Use get_flow_stats with limit 20 and summarize the first 3 flows.",
    "查看流量 3",
    "分析TCP",
    "比较链路 L1 L2 L3",
]


@pytest.mark.parametrize("text", SAFE_QUESTIONS)
def test_legitimate_questions_project_without_raw_text(text):
    assert provider.check_question(text) == text
    body = provider.request(text, [], False)
    wire = json.loads(body)
    projected = wire["input"][1]["content"]
    assert projected == provider.render_question(text)
    assert text.encode() not in body
    doc = json.loads(projected)
    assert set(doc) == {"intent", "conditions"}
    assert doc["intent"] in provider.NAMES or doc["intent"] == "diagnose"


def test_published_alias_reference_is_preserved(tmp_path):
    value = case(tmp_path, "MIX")
    glob = dispatch(value, "get_flow_stats", {"flow_id": None, "limit": 3})
    pub = published(glob)
    conn = next(a for a in glob["evidence_ids"] if a.startswith("sum_"))
    text = "Report the handshake and reset observations for " + conn + "."
    assert provider.check_question(text, pub) == text
    body = provider.request(text, [], False)
    doc = json.loads(json.loads(body)["input"][1]["content"])
    assert doc["conditions"]["references"] == [conn]
    assert conn.encode() in body
    assert text.encode() not in body
    value.close()


def test_projection_preserves_model_tool_choice(tmp_path):
    value = case(tmp_path, "MIX")
    fake = Fake(Explorer())
    audit = loop.diagnose(value, "Diagnose this capture and report what the evidence supports.", fake)
    assert audit["status"] == "PASS", audit
    assert audit["tools"][:1] == ["get_flow_stats"]
    assert len(set(audit["tools"])) > 1
    for body in fake.bodies:
        assert b"Diagnose this capture" not in body
    value.close()


def test_digest_allowance_is_position_scoped():
    digest = "a" * 64
    assert not provider.wire_unsafe(json.dumps({"sha256": digest}).encode())
    assert not provider.wire_unsafe(json.dumps({"data": {"wire_sha256": digest}}).encode())
    assert provider.wire_unsafe(json.dumps({"note": digest}).encode())
    assert provider.wire_unsafe(json.dumps({"finding": digest}).encode())


def test_nested_json_is_decoded_before_scanning():
    inner = json.dumps({"path": "/etc/passwd"})
    outer = json.dumps({"output": inner}).encode()
    assert provider.wire_unsafe(outer)
    nested_ip = json.dumps({"output": json.dumps({"peer": "10.0.0.2"})}).encode()
    assert provider.wire_unsafe(nested_ip)
    clean = json.dumps({"output": json.dumps({"intent": "analyze_tcp"})}).encode()
    assert not provider.wire_unsafe(clean)


def test_floats_and_non_json_bytes_are_refused():
    assert provider.wire_unsafe(json.dumps({"ratio": 1.5}).encode())
    assert provider.wire_unsafe(b"10.0.0.2")
    assert not provider.wire_unsafe(json.dumps({"limit": 3}).encode())


def test_full_chain_binds_scope_and_projects_question(tmp_path):
    value = case(tmp_path, "MIX")

    def decide(outputs, wire, n):
        done = [name for name, _ in pairs(wire)]
        if not done:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, "call_1")
        if len(done) == 1:
            flow = outputs[0]["data"]["rows"][0]["flow"]
            return call("get_flow_stats", {"flow_id": flow, "limit": 1}, "call_2")
        return message(summarize(outputs, "The capture contains 3 flows."))

    fake = Fake(decide)
    question = "How many flows does the capture contain?"
    audit = loop.diagnose(value, question, fake)
    assert audit["status"] == "PASS", audit
    assert audit["report"]["finding"] == "The capture contains 3 flows."
    for body in fake.bodies:
        assert question.encode() not in body
        assert not provider.wire_unsafe(body)
    value.close()
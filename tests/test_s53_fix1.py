"""S53-F01/S53-F02 regression: fact binding and complete outbound sanitization.

All captures and credentials here are synthetic. No real key, socket or paid API is used.
"""
import json

import pytest

from agent import loop, provider, report
from agent.provider import Rejected
from agent.session import DiagnosticSession
from s53_provider import Explorer, Fake, call, message, report_text, summarize
from test_s52_live import ARGS, publication, publish
from test_s52_tools import CASES_BY_NAME, MARK, analysis, case

QUESTION = "Diagnose this capture and report what the evidence supports."


def rejects(text, published, docs, value, code):
    with pytest.raises(Rejected) as exc:
        report.validate(text, published, docs, value)
    assert exc.value.args[0] == code


def accepts(text, published, docs, value):
    return report.validate(text, published, docs, value)


@pytest.fixture
def mix(tmp_path):
    value = case(tmp_path, "MIX")
    flows = json.loads(value.dispatch("get_flow_stats", json.dumps({"flow_id": None, "limit": 3})))
    packets = list(dict.fromkeys(a for a in flows["evidence_ids"] if a.startswith("pkt_")))
    inspect = json.loads(value.dispatch("inspect_packets",
                                        json.dumps({"evidence_ids": packets[:20]})))
    published = frozenset(a for d in (flows, inspect) for a in d["evidence_ids"])
    yield value, flows, inspect, published
    value.close()


# --- S53-F01: numbers must be bound to the object and metric that delivered them ---

@pytest.mark.parametrize("token", ["1", "0", "-3", "+3", "03", "4", "54"])
def test_wrong_or_noncanonical_flow_count(mix, token):
    value, flows, _, published = mix
    assert flows["data"]["total"] == 3
    text = report_text("The capture contains %s flows." % token, flows["evidence_ids"],
                       limitations=sorted(flows["limitations"]))
    rejects(text, published, [flows], value, "unsupported_number")


@pytest.mark.parametrize("finding", [
    "The capture contains 3 flows and the router has failed.",
    "The capture contains 3 flows. The router has failed.",
    "The capture contains 3 flows. The switch is broken.",
    "The capture contains 3 flows, so the link is down.",
    "The network is healthy.",
])
def test_unproven_failure_is_fail_closed(mix, finding):
    value, flows, _, published = mix
    text = report_text(finding, flows["evidence_ids"], limitations=sorted(flows["limitations"]))
    rejects(text, published, [flows], value, "unsupported_claim")


def test_real_value_wrong_metric(mix):
    value, _, inspect, published = mix
    row = inspect["data"]["rows"][0]
    text = summarize([inspect], "The RTT sample count is %d." % row["captured_bytes"])
    rejects(text, published, [inspect], value, "unsupported_number")


def test_real_value_wrong_object(mix):
    value, _, inspect, published = mix
    rows = inspect["data"]["rows"]
    first = rows[0]
    other = next(r for r in rows if r["captured_bytes"] != first["captured_bytes"])
    cited = [first["packet"]]
    limits = sorted(inspect["limitations"])
    sentence = "Packet %s captured %d bytes." % (first["packet"], first["captured_bytes"])
    good = report_text(sentence, cited, limitations=limits)
    validated, local, _ = accepts(good, published, [inspect], value)
    assert validated["finding"] == sentence and local == "medium"
    bad = report_text("Packet %s captured %d bytes." % (first["packet"], other["captured_bytes"]),
                      cited, limitations=limits)
    rejects(bad, published, [inspect], value, "unsupported_number")


def test_multi_evidence_wrong_splicing(mix):
    value, flows, inspect, published = mix
    packets = [r["packet"] for r in inspect["data"]["rows"]][:3]
    evidence = list(dict.fromkeys(flows["evidence_ids"][:4] + packets))
    limits = sorted(set(flows["limitations"]) | set(inspect["limitations"]))
    for finding in ("The packet captured %d bytes." % flows["data"]["total"],
                    "The capture contains %d flows." % inspect["data"]["rows"][0]["captured_bytes"]):
        text = report_text(finding, evidence, limitations=limits)
        rejects(text, published, [flows, inspect], value, "unsupported_number")


def test_legitimate_fact_with_reasonable_cause(mix):
    value, flows, _, published = mix
    text = summarize([flows], "The capture contains 3 flows.",
                     causes=["The sender may have retransmitted a segment.",
                             "The path may have introduced delay."])
    validated, local, claimed = accepts(text, published, [flows], value)
    assert local == "high" and claimed == "high"
    assert validated["possible_causes"] and validated["confidence"] == "high"


def test_qualitative_and_empty_findings_preserved(mix, tmp_path):
    value, flows, _, published = mix
    validated, local, _ = accepts(summarize([flows], "The capture contains several flows."),
                                  published, [flows], value)
    assert local == "low"
    empty = case(tmp_path, "EMPTY")
    try:
        doc = json.loads(empty.dispatch("get_flow_stats", json.dumps({"flow_id": None, "limit": 3})))
        pub = frozenset(doc["evidence_ids"])
        text = summarize([doc], "No flow was observed.")
        validated, local, _ = accepts(text, pub, [doc], empty)
        assert local == "insufficient"
        rejects(summarize([doc], "The capture contains 3 flows."), pub, [doc], empty,
                "unsupported_number")
    finally:
        empty.close()


def test_precise_rtt_values_are_bound(tmp_path):
    value = case(tmp_path, "DUPACK")
    try:
        flows = json.loads(value.dispatch("get_flow_stats",
                                          json.dumps({"flow_id": None, "limit": 3})))
        flow = flows["data"]["rows"][0]["flow"]
        doc = json.loads(value.dispatch("analyze_rtt", json.dumps({"flow_id": flow})))
        row = doc["data"]["rows"][0]
        assert row["count"] > 0 and row["min_ns"] is not None
        pub = frozenset(doc["evidence_ids"])
        for finding in ("The RTT sample count is %d." % row["count"],
                        "The RTT minimum is %d ns." % row["min_ns"],
                        "The RTT maximum is %d ns." % row["max_ns"],
                        "The RTT mean is %d/%d ns." % tuple(row["mean_ns"])):
            validated, local, _ = accepts(summarize([doc], finding), pub, [doc], value)
            assert validated["finding"] == finding and local == "high"
        validated, local, _ = accepts(summarize([doc], "The RTT unit is ns."), pub, [doc], value)
        assert local == "low"
        rejects(summarize([doc], "The RTT minimum is %d ns." % (row["min_ns"] + 1)),
                pub, [doc], value, "unsupported_number")
        rejects(summarize([doc], "The RTT maximum is %d ns." % (row["max_ns"] + 1)),
                pub, [doc], value, "unsupported_number")
        rejects(summarize([doc], "The RTT sample count is %d." % (row["count"] + 1)),
                pub, [doc], value, "unsupported_number")
        rejects(summarize([doc], "The RTT mean is %d/%d ns." % (row["mean_ns"][0] + 1,
                                                               row["mean_ns"][1])),
                pub, [doc], value, "unsupported_number")
        rejects(summarize([doc], "The RTT unit is ms."), pub, [doc], value, "unsupported_unit")
    finally:
        value.close()


def test_unknown_state_and_link_loss_binding(tmp_path, publish):
    bind, _ = publish
    value = DiagnosticSession(analysis(tmp_path, CASES_BY_NAME["MIX"].frames),
                              live=bind(publication()))
    try:
        doc = json.loads(value.dispatch("compare_links", json.dumps(ARGS)))
        pub = frozenset(doc["evidence_ids"])
        row = doc["data"]["rows"][0]
        accepts(summarize([doc], "Link %s is %s." % (row["link"], row["state"])), pub, [doc], value)
        wrong = "QUALIFIED" if row["state"] != "QUALIFIED" else "UNQUALIFIED"
        rejects(summarize([doc], "Link %s is %s." % (row["link"], wrong)),
                pub, [doc], value, "unsupported_state")
        if type(row.get("loss_ppm")) is int:
            accepts(summarize([doc], "Link %s reports %d ppm loss." % (row["link"], row["loss_ppm"])),
                    pub, [doc], value)
            rejects(summarize([doc], "Link %s reports %d ppm loss."
                               % (row["link"], row["loss_ppm"] + 1)),
                    pub, [doc], value, "unsupported_number")
        accepts(summarize([doc], "The comparison covers %d links." % len(doc["data"]["rows"])),
                pub, [doc], value)
        rejects(summarize([doc], "The comparison covers %d links." % (len(doc["data"]["rows"]) + 1)),
                pub, [doc], value, "unsupported_number")
    finally:
        value.close()


def test_no_evidence_claim_requires_no_citation(mix):
    value, flows, _, published = mix
    rejects(report_text("No evidence was collected.", flows["evidence_ids"][:1],
                        limitations=sorted(flows["limitations"])),
            published, [flows], value, "unsupported_claim")
    text = report_text("No evidence was collected.", [], limitations=["no_observations"])
    validated, local, _ = accepts(text, frozenset(), [], value)
    assert local == "insufficient"


# --- S53-F02: every frozen outbound category, on questions and on every round ---

# Synthetic credential samples. Labels and values stay in separate literals so the
# review-package secret scanner does not mistake them for real credentials.
CREDENTIALS = [
    "Authorization:",
    "Authorization=",
    "api_key=",
    "password:",
    "secret:",
    "token=",
    "cookie:",
    "credential=",
    "Authorization:" + " Basic dXNlcjpwYXNzMTIz",
    "Basic dXNlcjpwYXNzMTIz",
    "Bearer" + " abcdef123456789",
    "api_key=" + "abcdef123456",
    "password:" + " hunter2xyz",
    "-----BEGIN" + " RSA PRIVATE KEY-----",
    "sk-" + "abcdef1234567890",
    "sk-abcdef12345",
]

UNSAFE = [
    "Peer 10.0.0.2 dropped the segment.",
    "Peer 192.168.1.1 is unreachable.",
    "Host 2001:db8::1 is unreachable.",
    "Host 2001:0db8:0000:0000:0000:0000:0000:0001 is up.",
    "Host ::1 is loopback.",
    "The MAC 00:11:22:33:44:55 answered.",
    "The MAC aa:bb:cc:dd:ee:ff answered.",
    "Check port 443 on the server.",
    "Inspect port=8080 now.",
    "Look at tcp/443.",
    "The service listens on 8443 port.",
    "sport: 12345 was used.",
    "dport#53 was targeted.",
    "At 2026-12-16 the flow started.",
    "At 12:30:00 the flow started.",
    "The timestamp 1700000000000000000 is absolute.",
    "Read /data/private.pcap for details.",
    "Open /home/user/capture.pcap please.",
    "Read ../../etc/passwd for details.",
    "Open C:\\users\\me\\capture.pcap now.",
    "The file capture.pcapng holds it.",
    MARK,
    "The payload contains CANARY-do-not-send bytes.",
] + CREDENTIALS

SAFE = [
    QUESTION,
    loop.DEFAULT_QUESTION,
    "Report the RTT sample count for the first TCP flow.",
    "Compare the three lab links and state which are QUALIFIED.",
    "Inspect up to 20 packets and report the captured bytes of the first one.",
    "How many flows does the capture contain?",
    "Report the minimum and maximum RTT in ns for the first TCP flow.",
    "Use get_flow_stats with limit 20 and summarize the first 3 flows.",
]


@pytest.mark.parametrize("text", UNSAFE)
def test_unsafe_question_is_rejected(text):
    with pytest.raises(Rejected) as exc:
        provider.check_question(text)
    assert exc.value.args[0] == "unsafe_question"


@pytest.mark.parametrize("text", SAFE)
def test_legitimate_question_still_passes(text):
    assert provider.check_question(text) == text
    body = provider.request(text, [], False)
    assert not provider.wire_unsafe(body)


@pytest.mark.parametrize("text", UNSAFE)
def test_unsafe_text_is_rejected_on_every_round(text):
    """The check must cover later rounds and the final report-only round, not only round 1."""
    history = [{"type": "function_call", "name": "get_flow_stats", "call_id": "call_1",
                "arguments": '{"flow_id":null,"limit":1}'},
               {"type": "function_call_output", "call_id": "call_1", "output": text}]
    for final in (False, True):
        with pytest.raises(Rejected) as exc:
            provider.request(QUESTION, history, final)
        assert exc.value.args[0] == "unsafe_request"
    with pytest.raises(Rejected) as exc:
        provider.request(QUESTION, [{"role": "user", "content": "tool_rejected:" + text}], False)
    assert exc.value.args[0] == "unsafe_request"


def test_unsafe_tool_arguments_are_rejected():
    history = [{"type": "function_call", "name": "analyze_rtt", "call_id": "call_1",
                "arguments": '{"flow_id":"10.0.0.2"}'}]
    with pytest.raises(Rejected) as exc:
        provider.request(QUESTION, history, False)
    assert exc.value.args[0] == "unsafe_request"


def test_unsafe_report_text_is_rejected():
    for text in ("The peer 10.0.0.2 failed.", "See /data/private.pcap.",
                 "Authorization:" + " Basic dXNlcjpwYXNzMTIz"):
        assert provider.text_unsafe(text, numbers=True)


def test_wire_patterns_are_general_not_sample_specific():
    """Variants beyond the four audit samples must also be blocked."""
    for raw in (b"host 172.16.254.1 down", b"fe80::1", b"port 22", b"udp/5353",
                b"/var/log/private.cap", b"api-key=" + b"zzzzzzzz",
                b"passwd:" + b" zzzzzzzz", b"cookie:" + b" zzzzzzzz",
                b"2020-01-01", b"00:00:00", b"1700000000000000000"):
        assert provider.wire_unsafe(raw), raw
    for obj in ({"limit": 20}, {"protocol": 6}, {"alias": "port_abcdef0123456789"},
                {"count": 53}, {"unit": "ns"}, {"state": "QUALIFIED"}, {"mean": "53/1 ns"},
                {"relative_ns": 1_000_000_000}, {"sha256": "1234567890123" + "a" * 51}):
        raw = json.dumps(obj, separators=(",", ":")).encode("ascii")
        assert not provider.wire_unsafe(raw), raw


def test_audit_and_every_request_are_clean(tmp_path):
    value = case(tmp_path, "MIX")
    try:
        fake = Fake(Explorer())
        audit = loop.diagnose(value, QUESTION, fake)
        assert audit["status"] == "PASS" and len(fake.bodies) >= 2
        for body in fake.bodies:
            assert not provider.wire_unsafe(body)
            for pattern in provider._WIRE_LEAK:
                assert pattern.search(body) is None
            assert not provider._integers(json.loads(body))
        sealed = json.dumps(audit, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True, allow_nan=False).encode("ascii")
        assert not provider.wire_unsafe(sealed)
        assert MARK.encode() not in sealed
    finally:
        value.close()


def test_unsafe_tool_output_stops_the_loop(tmp_path, monkeypatch):
    value = case(tmp_path, "MIX")
    real = provider.wire_unsafe

    def guarded(data):
        if data.startswith(b'{"status":'):
            return True
        return real(data)

    monkeypatch.setattr(provider, "wire_unsafe", guarded)
    try:
        fake = Fake(Explorer())
        audit = loop.diagnose(value, QUESTION, fake)
        assert audit["error"] == "unsafe_tool_output" and audit["status"] == "FAIL"
        assert audit["tool_calls"] == 0 and audit["published"] == 0
        assert audit["report"]["finding"] == "insufficient_evidence"
    finally:
        value.close()


def test_s52_f01_boundary_survives_the_binding(tmp_path):
    value = case(tmp_path, "ZERO")
    try:
        flows = json.loads(value.dispatch("get_flow_stats",
                                          json.dumps({"flow_id": None, "limit": 3})))
        flow = flows["data"]["rows"][0]["flow"]
        doc = json.loads(value.dispatch("analyze_rtt", json.dumps({"flow_id": flow})))
        docs = [flows, doc]
        pub = frozenset(a for d in docs for a in d["evidence_ids"])
        row = doc["data"]["rows"][0]
        assert row["min_ns"] is None and row["max_ns"] is None and row["mean_ns"] is None
        assert "uncertain_time_origin" in flows["limitations"]
        text = summarize(docs, "No RTT sample is available for this flow.")
        validated, local, _ = accepts(text, pub, docs, value)
        assert local == "insufficient"
        assert "uncertain_time_origin" in validated["limitations"]
        rejects(summarize(docs, "The RTT minimum is 0 ns."), pub, docs, value,
                "unsupported_number")
    finally:
        value.close()


def test_full_chain_still_concludes(tmp_path):
    value = case(tmp_path, "RETX")
    try:
        fake = Fake(Explorer())
        audit = loop.diagnose(value, QUESTION, fake)
        assert audit["status"] == "PASS" and audit["tool_calls"] >= 3
        assert audit["report"]["finding"].startswith("The capture contains ")
        assert all(not provider.wire_unsafe(b) for b in fake.bodies)
    finally:
        value.close()


def test_message_finding_grammar_is_in_the_contract():
    assert "analyze_rtt row.summary: rtt_min,rtt_max,rtt_mean,rtt_count" in provider.CONTRACT
    assert "No values, prose" in provider.CONTRACT
    assert len(provider.CONTRACT) <= provider.MAX_QUESTION

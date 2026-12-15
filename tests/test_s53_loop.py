"""T08/T09: the bounded S5.3 loop over the real S5.2 tools with a marked fake provider."""
import json

import pytest

from agent import loop, provider
from agent.session import DiagnosticSession, NAMES
from flow_samples import frame, read_frames
from s53_provider import (Explorer, Fake, call, envelope, message, pairs, raw_call, report_text,
                          summarize)
from test_link_quality import END
from test_s52_live import ARGS, publication, publish
from test_s52_tools import BASE, CASES_BY_NAME, MARK, analysis, case

FAKE_KEY = "offline-fake-value-abcdef123456"
QUESTION = "Diagnose this capture and report what the evidence supports."


@pytest.fixture
def session(tmp_path):
    value = case(tmp_path, "MIX")
    yield value
    value.close()


@pytest.fixture
def retx(tmp_path):
    value = case(tmp_path, "RETX")
    yield value
    value.close()


@pytest.fixture
def live_session(tmp_path, publish):
    bind, clock = publish
    value = DiagnosticSession(analysis(tmp_path, CASES_BY_NAME["MIX"].frames),
                              live=bind(publication()))
    yield value, clock
    value.close()


def flows_then_report(finding="The capture contains 3 flows.", **kwargs):
    def decide(outputs, wire, n):
        if n == 1:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, "call_1")
        return message(summarize(outputs, finding, **kwargs))
    return decide


def test_contract_limits():
    assert (provider.MAX_ROUNDS, provider.MAX_ATTEMPTS) == (6, 12)
    assert (provider.MAX_QUESTION, provider.MAX_ARGUMENTS) == (2048, 2048)
    assert (provider.MAX_BODY, provider.MAX_REPLY) == (64 * 1024, 128 * 1024)
    assert provider.MAX_OUTPUT_TOKENS == 2048
    assert (provider.REQUEST_SECONDS, provider.TOTAL_SECONDS) == (30.0, 120.0)
    assert provider.CAP_MICRO_CNY == 2_000_000
    assert {s["name"] for s in provider.SCHEMAS} == set(NAMES)
    assert all(s["parameters"]["additionalProperties"] is False for s in provider.SCHEMAS)
    assert all(s["parameters"]["required"] == list(s["parameters"]["properties"])
               for s in provider.SCHEMAS)


def first_flow_packet_count(outputs, wire, n):
    if n == 1:
        return call("get_flow_stats", {"flow_id": None, "limit": 1}, "call_1")
    first, = outputs[0]["data"]["rows"]
    # MIX has two packets on the first flow. The global three-flow count is unrelated.
    return message(summarize(outputs, "Flow %s has 2 packets." % first["flow"]))


def test_minimal_chain(session):
    fake = Fake(first_flow_packet_count)
    audit = loop.diagnose(session, loop.DEFAULT_QUESTION, fake)
    assert audit["status"] == "PASS" and audit["error"] is None
    assert (audit["rounds"], audit["requests"], audit["attempts"], audit["tool_calls"]) == (2, 2, 1, 1)
    assert audit["tools"] == ["get_flow_stats"] and audit["rejected"] == []
    assert audit["report_confidence"] == "high" and audit["model_confidence"] == "high"
    assert audit["estimated_micro_cny"] == 2 * (100 * 2 + 20 * 8)
    assert audit["model"] == "deepseek-flash" and audit["model_alias_changed"] is False
    assert audit["report"]["limitations"] == ["captured_frames_only"]
    assert audit["report"]["finding"].endswith(" has 2 packets.")
    assert len(audit["wire_sha256"]) == 2 and len(set(audit["wire_sha256"])) == 2
    assert fake.windows == [provider.REQUEST_SECONDS, provider.REQUEST_SECONDS]


def test_autonomous_exploration(session):
    fake = Fake(Explorer())
    audit = loop.diagnose(session, QUESTION, fake)
    assert audit["status"] == "PASS", audit
    assert audit["tools"] == ["get_flow_stats", "analyze_tcp", "analyze_rtt", "analyze_connections"]
    assert audit["rounds"] == 5 and audit["tool_calls"] == 4
    assert audit["report"]["finding"] == "The capture contains 3 flows."
    assert audit["report_confidence"] == "insufficient"
    assert "no_samples" in audit["report"]["limitations"]


def test_selection_depends_on_real_data(retx):
    fake = Fake(Explorer())
    audit = loop.diagnose(retx, QUESTION, fake)
    assert audit["status"] == "PASS", audit
    assert audit["tools"] == ["get_flow_stats", "analyze_tcp", "inspect_packets",
                              "analyze_connections", "analyze_rtt"]
    assert audit["rounds"] == 6 and audit["tool_calls"] == 5
    assert fake.wires[-1]["tools"] == [] and fake.wires[-1]["tool_choice"] == "none"
    assert audit["report"]["finding"] == "The capture contains 1 flows."


def test_five_tools_and_report_at_round_limit(live_session):
    value, _ = live_session

    def decide(outputs, wire, n):
        done = [name for name, _ in pairs(wire)]
        tag = "call_%d" % n
        if not done:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, tag)
        flow = outputs[0]["data"]["rows"][0]["flow"]
        for name, args in (("analyze_tcp", {"flow_id": flow}), ("analyze_rtt", {"flow_id": flow}),
                           ("analyze_connections", {"flow_id": None}), ("compare_links", ARGS)):
            if name not in done:
                return call(name, args, tag)
        return message(summarize(outputs, "The capture contains %d flows." % outputs[0]["data"]["total"]))

    fake = Fake(decide)
    audit = loop.diagnose(value, QUESTION, fake)
    assert audit["status"] == "PASS", audit
    assert audit["tools"] == ["get_flow_stats", "analyze_tcp", "analyze_rtt",
                              "analyze_connections", "compare_links"]
    assert audit["rounds"] == 6 and audit["attempts"] == 5
    assert fake.wires[-1]["tools"] == [] and fake.wires[-1]["tool_choice"] == "none"
    assert audit["published"] > 5


def test_inspect_packets_uses_returned_aliases(session):
    def decide(outputs, wire, n):
        done = [name for name, _ in pairs(wire)]
        tag = "call_%d" % n
        if not done:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, tag)
        flow = outputs[0]["data"]["rows"][0]["flow"]
        if "analyze_tcp" not in done:
            return call("analyze_tcp", {"flow_id": flow}, tag)
        if "inspect_packets" not in done:
            packets = list(dict.fromkeys(a for doc in outputs for a in doc["evidence_ids"]
                                         if a.startswith("pkt_")))
            return call("inspect_packets", {"evidence_ids": packets[:20]}, tag)
        return message(summarize(outputs, "The capture contains %d flows." % outputs[0]["data"]["total"]))

    audit = loop.diagnose(session, QUESTION, Fake(decide))
    assert audit["status"] == "PASS", audit
    assert audit["tools"] == ["get_flow_stats", "analyze_tcp", "inspect_packets"]
    assert audit["report_confidence"] in ("medium", "high", "insufficient")


def test_round_limit_stops(session):
    def decide(outputs, wire, n):
        return call("get_flow_stats", {"flow_id": None, "limit": n}, "call_%d" % n)

    fake = Fake(decide)
    audit = loop.diagnose(session, QUESTION, fake)
    assert audit["status"] == "INCOMPLETE" and audit["error"] == "round_limit"
    assert audit["rounds"] == 6 and audit["requests"] == 6 and audit["tool_calls"] == 5
    assert fake.wires[-1]["tools"] == [] and fake.wires[-1]["tool_choice"] == "none"
    assert audit["report"]["confidence"] == "insufficient"
    assert "incomplete" in audit["report"]["limitations"]


def test_attempt_guard_stops_illegal_retries(session, monkeypatch):
    monkeypatch.setattr(loop, "MAX_ATTEMPTS", 2)

    def decide(outputs, wire, n):
        return call("run_shell", {"command": "id"}, "call_%d" % n)

    audit = loop.diagnose(session, QUESTION, Fake(decide))
    assert audit["status"] == "INCOMPLETE" and audit["error"] == "attempt_limit"
    assert audit["attempts"] == 3 and audit["tool_calls"] == 0
    assert audit["rejected"] == ["unknown_tool", "unknown_tool"]


def test_no_progress_stops(session):
    def decide(outputs, wire, n):
        if n <= 2:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "call_%d" % n)
        return message(summarize(outputs, "The capture contains 3 flows."))

    audit = loop.diagnose(session, QUESTION, Fake(decide))
    assert audit["status"] == "INCOMPLETE" and audit["error"] == "no_progress"
    assert audit["rounds"] == 2 and audit["tool_calls"] == 1


@pytest.mark.parametrize("item,code", [
    (call("run_shell", {"command": "id"}, "c1"), "unknown_tool"),
    (call("analyze_tcp", {"flow_id": None}, "c1"), "invalid_arguments"),
    (call("analyze_tcp", {"flow_id": "flow_" + "z" * 16}, "c1"), "invalid_arguments"),
    (call("get_flow_stats", {"flow_id": None, "limit": 0}, "c1"), "invalid_arguments"),
    (call("get_flow_stats", {"flow_id": None, "limit": 21}, "c1"), "invalid_arguments"),
    (call("get_flow_stats", {"flow_id": None, "limit": 1, "extra": 1}, "c1"), "invalid_arguments"),
    (call("compare_links", {"profile": "other", "link_ids": ["L1"]}, "c1"), "invalid_arguments"),
    (call("compare_links", {"profile": "realtime-lab", "link_ids": ["L1", "L1"]}, "c1"), "invalid_arguments"),
    (call("inspect_packets", {"evidence_ids": []}, "c1"), "invalid_arguments"),
    (call("inspect_packets", {"evidence_ids": ["pkt_" + "a" * 16] * 2}, "c1"), "invalid_arguments"),
    (raw_call("analyze_rtt", "not-json", "c1"), "invalid_arguments"),
    (raw_call("analyze_rtt", '{"flow_id":1.5}', "c1"), "invalid_arguments"),
    (raw_call("analyze_rtt", '{"flow_id":"a","flow_id":"b"}', "c1"), "duplicate_key"),
    (raw_call("analyze_rtt", "x" * 2049, "c1"), "invalid_arguments"),
    (raw_call("analyze_rtt", '{"flow_id":"a"} trailing', "c1"), "invalid_arguments"),
    (raw_call("analyze_rtt", '{"flow_id":NaN}', "c1"), "invalid_arguments"),
])
def test_illegal_calls_rejected_and_loop_continues(session, item, code):
    def decide(outputs, wire, n):
        if n == 1:
            return item
        if n == 2:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, "call_ok")
        return message(summarize(outputs, "The capture contains 3 flows."))

    audit = loop.diagnose(session, QUESTION, Fake(decide))
    assert audit["status"] == "PASS", audit
    assert audit["rejected"] == [code] and audit["tools"] == ["get_flow_stats"]
    assert audit["attempts"] == 2 and audit["tool_calls"] == 1
    assert audit["rounds"] == 3
    assert MARK not in json.dumps(audit)


def test_duplicate_call_id_rejected(session):
    def decide(outputs, wire, n):
        if n <= 2:
            return call("get_flow_stats", {"flow_id": None, "limit": n}, "same_call",
                        id="item_%d" % n)
        return message(summarize(outputs, "The capture contains 3 flows."))

    audit = loop.diagnose(session, QUESTION, Fake(decide))
    assert audit["status"] == "PASS", audit
    assert audit["rejected"] == ["duplicate_call_id"] and audit["tool_calls"] == 1


def test_multiple_calls_abort_before_execution(session):
    def decide(outputs, wire, n):
        return [call("get_flow_stats", {"flow_id": None, "limit": 1}, "c_a"),
                call("analyze_connections", {"flow_id": None}, "c_b")]

    audit = loop.diagnose(session, QUESTION, Fake(decide))
    assert audit["status"] == "FAIL" and audit["error"] == "multiple_calls"
    assert audit["requests"] == 1 and audit["tool_calls"] == 0 and audit["published"] == 0


def test_duplicate_response_id_abort(session):
    def transport(body, window):
        return 200, envelope([call("get_flow_stats", {"flow_id": None, "limit": 1}, "c1")], "same")

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["status"] == "FAIL" and audit["error"] == "duplicate_id"
    assert audit["tool_calls"] == 1 and audit["requests"] == 2


@pytest.mark.parametrize("status,code,kind", [
    (301, "redirect", "FAIL"), (302, "redirect", "FAIL"), (429, "rate_limited", "BLOCKED"),
    (401, "unavailable", "BLOCKED"), (402, "unavailable", "BLOCKED"),
    (403, "unavailable", "BLOCKED"), (404, "unavailable", "BLOCKED"), (500, "http", "FAIL"),
])
def test_http_errors_are_classified_and_never_retried(session, status, code, kind):
    def transport(body, window):
        return status, b""

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == code and audit["status"] == kind
    assert audit["requests"] == 1 and audit["tool_calls"] == 0
    assert audit["estimated_micro_cny"] is None
    assert audit["report"]["confidence"] == "insufficient"


@pytest.mark.parametrize("extra,code", [
    ({"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}}, "incomplete"),
    ({"store": True}, "storage"),
    ({"previous_response_id": "resp_earlier"}, "storage"),
    ({"conversation": "conv_1"}, "storage"),
    ({"reasoning": {"effort": "high"}}, "unsafe_reasoning"),
    ({"error": {"message": "boom"}}, "api"),
    ({"object": "chat.completion"}, "api"),
    ({"model": "other-model"}, "model"),
])
def test_protocol_violations_abort(session, extra, code):
    def transport(body, window):
        return 200, envelope([call("get_flow_stats", {"flow_id": None, "limit": 1}, "c1")],
                             "r1", **extra)

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == code and audit["tool_calls"] == 0
    assert audit["status"] in ("FAIL", "INCOMPLETE", "BLOCKED")


def test_refusal_and_reasoning_items(session):
    def transport(body, window):
        return 200, envelope([{"type": "message", "id": "m1", "role": "assistant",
                               "status": "completed",
                               "content": [{"type": "refusal", "refusal": "no"}]}], "r1")

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == "refusal" and audit["status"] == "INCOMPLETE"

    def reasoning(body, window):
        return 200, envelope([{"type": "reasoning", "id": "rs1", "summary": []}], "r2")

    audit = loop.diagnose(session, QUESTION, reasoning)
    assert audit["error"] == "unsafe_reasoning" and audit["status"] == "FAIL"


def test_unknown_usage_is_never_zero(session):
    def transport(body, window):
        doc = json.loads(envelope([call("get_flow_stats", {"flow_id": None, "limit": 1}, "c1")], "r1"))
        del doc["usage"]
        return 200, json.dumps(doc).encode()

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == "cost_unknown" and audit["estimated_micro_cny"] is None
    assert audit["tool_calls"] == 0


def test_reasoning_tokens_are_not_paid_silently(session):
    def transport(body, window):
        doc = json.loads(envelope([call("get_flow_stats", {"flow_id": None, "limit": 1}, "c1")], "r1"))
        doc["usage"]["output_tokens_details"] = {"reasoning_tokens": 5}
        return 200, json.dumps(doc).encode()

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == "cost_unknown" and audit["estimated_micro_cny"] is None


def test_output_token_budget(session):
    fake = Fake(flows_then_report(), usage=(100, provider.MAX_OUTPUT_TOKENS + 1))
    audit = loop.diagnose(session, QUESTION, fake)
    assert audit["error"] == "output_budget" and audit["status"] == "INCOMPLETE"
    assert audit["tool_calls"] == 0


def test_cost_budget_stops_before_next_request(session):
    fake = Fake(Explorer(), usage=(100000, 2000))
    audit = loop.diagnose(session, QUESTION, fake, cap=220000)
    assert audit["error"] == "cost_budget" and audit["status"] == "INCOMPLETE"
    assert audit["requests"] == 1 and audit["estimated_micro_cny"] == 216000
    assert audit["report"]["confidence"] == "insufficient"


def test_request_body_limit(session, monkeypatch):
    monkeypatch.setattr(provider, "MAX_BODY", 2000)
    fake = Fake(flows_then_report())
    audit = loop.diagnose(session, QUESTION, fake)
    assert audit["error"] == "request_size" and audit["status"] == "INCOMPLETE"
    assert audit["requests"] == 0 and fake.bodies == []


def test_response_size_limit(session):
    def transport(body, window):
        return 200, b"x" * (provider.MAX_REPLY + 1)

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == "response_size" and audit["requests"] == 1


def test_transport_timeout_and_failure(session):
    def slow(body, window):
        raise TimeoutError("slow")

    audit = loop.diagnose(session, QUESTION, slow)
    assert audit["error"] == "timeout" and audit["status"] == "INCOMPLETE"
    assert audit["estimated_micro_cny"] is None

    def broken(body, window):
        raise OSError("reset")

    audit = loop.diagnose(session, QUESTION, broken)
    assert audit["error"] == "transport" and audit["status"] == "BLOCKED"


def test_total_time_budget(session, monkeypatch):
    monkeypatch.setattr(loop, "TOTAL_SECONDS", 0.0)
    fake = Fake(flows_then_report())
    audit = loop.diagnose(session, QUESTION, fake)
    assert audit["error"] == "timeout" and audit["requests"] == 0


def test_live_requires_explicit_approval(session, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    audit = loop.diagnose(session, QUESTION)
    assert audit["error"] == "approval_required" and audit["status"] == "BLOCKED"
    assert audit["requests"] == 0 and audit["mode"] == "live"


def test_missing_key_is_blocked(session, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    audit = loop.diagnose(session, QUESTION, approved=True)
    assert audit["error"] == "missing_key" and audit["status"] == "BLOCKED"
    assert audit["requests"] == 0


def test_key_is_read_but_never_serialized(session, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", FAKE_KEY)
    seen = {}
    fake = Fake(first_flow_packet_count)

    def post(body, window, key):
        seen["key"], seen["body"] = key, body
        return fake(body, window)

    monkeypatch.setattr(loop, "https_post", post)
    audit = loop.diagnose(session, loop.DEFAULT_QUESTION, approved=True)
    assert audit["status"] == "PASS" and audit["mode"] == "live"
    assert seen["key"] == FAKE_KEY
    assert FAKE_KEY.encode() not in seen["body"]
    assert FAKE_KEY not in json.dumps(audit)


def test_key_in_question_is_rejected_before_send(session, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", FAKE_KEY)

    def post(body, window, key):
        raise AssertionError("must not send")

    monkeypatch.setattr(loop, "https_post", post)
    audit = loop.diagnose(session, "Diagnose " + FAKE_KEY, approved=True)
    # FIX-2: the question is projected locally, so an embedded credential is an unknown
    # token refused at the question gate before any request body is built.
    assert audit["error"] == "unsupported_question" and audit["requests"] == 0


@pytest.mark.parametrize("text", [
    "", "x" * 2049, "分析 10.0.0.2", "检查 ../../etc/passwd", MARK, "a\nb", "a\x7f",
    str(BASE), "sum_" + "a" * 16, "00:11:22:33:44:55", "2026-12-16", "12:30:45",
])
def test_question_gate(session, text):
    fake = Fake(flows_then_report())
    audit = loop.diagnose(session, text, fake)
    assert audit["requests"] == 0 and fake.bodies == []
    assert audit["status"] in ("FAIL", "INCOMPLETE")
    assert audit["error"] in ("question", "unsafe_question", "unknown_reference")


def test_history_is_rebuilt_from_the_whitelist(session):
    fake = Fake(Explorer())
    audit = loop.diagnose(session, QUESTION, fake)
    assert audit["status"] == "PASS", audit
    for wire in fake.wires:
        assert wire["model"] == "deepseek-flash"
        assert wire["reasoning"] == {"effort": "none"}
        assert wire["parallel_tool_calls"] is False
        assert wire["max_output_tokens"] == provider.MAX_OUTPUT_TOKENS
        assert "store" not in wire and "previous_response_id" not in wire
        assert wire["input"][0] == {"role": "user", "content": provider.CONTRACT}
        # FIX-2: only the safe local projection is transmitted, never the raw wording.
        assert wire["input"][1] == {"role": "user", "content": provider.render_question(QUESTION)}
        assert QUESTION.encode() not in json.dumps(wire).encode()
        for item in wire["input"][2:]:
            kind = item.get("type")
            if kind == "function_call":
                assert set(item) == {"type", "name", "call_id", "arguments"}
                assert item["name"] in NAMES
            elif kind == "function_call_output":
                assert set(item) == {"type", "call_id", "output"}
            else:
                assert set(item) == {"role", "content"}
                assert item["content"].startswith("tool_rejected:")
    assert len(fake.wires[-1]["input"]) == 2 + 2 * audit["tool_calls"]


def test_unknown_provider_fields_are_not_echoed(session):
    def transport(body, window):
        item = call("get_flow_stats", {"flow_id": None, "limit": 3}, "c1")
        item["trace"] = MARK
        return 200, envelope([item], "r1", vendor_trace=MARK)

    audit = loop.diagnose(session, QUESTION, transport)
    assert audit["error"] == "call_fields" and audit["tool_calls"] == 0
    assert MARK not in json.dumps(audit)


def test_outbound_sanitization(tmp_path, publish):
    bind, _ = publish
    canary = frame(ts=BASE + 18, sport=63579, data=len(MARK))
    frames = [frame(ts=BASE, sport=63579), frame(ts=BASE + 9, sport=63579, reverse=True),
              canary[:-len(MARK)] + MARK.encode()]
    value = DiagnosticSession(analysis(tmp_path, frames), live=bind(publication()))
    fake = Fake(Explorer())
    audit = loop.diagnose(value, QUESTION, fake)
    assert audit["status"] == "PASS", audit
    forbidden = [MARK, "10.0.0.", "00:11:22:33:44:55", str(BASE), str(tmp_path),
                 "Authorization", FAKE_KEY, "sk-", "63579"]
    for body in fake.bodies:
        assert not provider.wire_unsafe(body)
        for marker in forbidden:
            assert marker.encode() not in body
    blob = json.dumps(audit, sort_keys=True)
    for marker in forbidden:
        assert marker not in blob
    value.close()


def test_s52_f01_boundary_inside_the_full_chain(tmp_path):
    value = case(tmp_path, "ZERO")

    def decide(outputs, wire, n):
        done = [name for name, _ in pairs(wire)]
        if not done:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "call_1")
        flow = outputs[0]["data"]["rows"][0]["flow"]
        if "analyze_rtt" not in done:
            return call("analyze_rtt", {"flow_id": flow}, "call_%d" % n)
        row = outputs[-1]["data"]["rows"][0]
        assert row["min_ns"] is None and row["max_ns"] is None and row["mean_ns"] is None
        return message(summarize(outputs, "No RTT sample is available for this flow.",
                                 confidence="high"))

    audit = loop.diagnose(value, QUESTION, Fake(decide))
    assert audit["status"] == "PASS", audit
    assert "uncertain_time_origin" in audit["report"]["limitations"]
    assert "no_samples" in audit["report"]["limitations"]
    assert audit["report_confidence"] == "insufficient"
    assert audit["model_confidence"] == "high"
    value.close()


def test_expired_link_evidence_is_rejected(live_session):
    value, clock = live_session

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "call_1")
        clock[0] = END + 300 * 10**9 + 1
        return message(summarize(outputs, "The links were compared."))

    audit = loop.diagnose(value, QUESTION, Fake(decide))
    assert audit["error"] == "evidence_unavailable" and audit["status"] == "INCOMPLETE"
    assert audit["report"]["confidence"] == "insufficient"


def test_wrong_link_state_is_rejected(live_session):
    value, _ = live_session

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "call_1")
        doc = outputs[-1]
        row = doc["data"]["rows"][0]
        wrong = "QUALIFIED" if row["state"] != "QUALIFIED" else "UNQUALIFIED"
        return message(report_text("Link %s is %s." % (row["link"], wrong),
                                   [row["summary"], row["config"]],
                                   limitations=sorted(doc["limitations"])))

    audit = loop.diagnose(value, QUESTION, Fake(decide))
    assert audit["error"] == "unsupported_state" and audit["status"] == "INCOMPLETE"


def test_preferred_needs_the_full_comparison(live_session):
    value, _ = live_session

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", {"profile": "realtime-lab", "link_ids": ["L1"]}, "call_1")
        assert "preferred" not in outputs[-1]["data"]
        return message(summarize(outputs, "One link was compared.",
                                 recommendations=["Use L1 as the preferred link."]))

    audit = loop.diagnose(value, QUESTION, Fake(decide))
    assert audit["error"] == "unsupported_recommendation" and audit["status"] == "INCOMPLETE"


def test_loss_claim_with_active_evidence(live_session):
    value, _ = live_session

    def decide(outputs, wire, n):
        if n == 1:
            return call("compare_links", ARGS, "call_1")
        row = outputs[-1]["data"]["rows"][0]
        return message(summarize(outputs, "Link %s reports %d ppm loss."
                                 % (row["link"], row["loss_ppm"])))

    audit = loop.diagnose(value, QUESTION, Fake(decide))
    assert audit["status"] == "PASS", audit
    assert audit["report_confidence"] in ("high", "insufficient")


def test_retransmission_is_not_proven_loss(retx):
    def decide(outputs, wire, n):
        done = [name for name, _ in pairs(wire)]
        if not done:
            return call("get_flow_stats", {"flow_id": None, "limit": 1}, "call_1")
        flow = outputs[0]["data"]["rows"][0]["flow"]
        if "analyze_tcp" not in done:
            return call("analyze_tcp", {"flow_id": flow}, "call_%d" % n)
        return message(summarize(outputs, "The flow shows packet loss."))

    audit = loop.diagnose(retx, QUESTION, Fake(decide))
    assert audit["error"] == "loss_not_proven" and audit["status"] == "INCOMPLETE"


def test_illegal_calls_have_no_side_effects(tmp_path):
    value = case(tmp_path, "MIX")
    before = sorted(p.name for p in tmp_path.iterdir())
    returned = dict(value._returned)

    def decide(outputs, wire, n):
        if n == 1:
            return call("run_shell", {"command": "id"}, "c1")
        if n == 2:
            return call("analyze_tcp", {"flow_id": "flow_" + "z" * 16}, "c2")
        return message(summarize([], "No evidence was collected.", confidence="insufficient"))

    audit = loop.diagnose(value, QUESTION, Fake(decide))
    # No published fact means no successful report, even for a generic request.
    assert audit["status"] == "INCOMPLETE" and audit["error_detail"] == "report_no_facts"
    assert audit["rejected"] == ["unknown_tool", "invalid_arguments"]
    assert audit["tool_calls"] == 0 and audit["published"] == 0
    assert value._returned == returned
    assert sorted(p.name for p in tmp_path.iterdir()) == before
    assert MARK not in json.dumps(audit)
    value.close()


def test_cli_offline_requires_approval(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    path = tmp_path / "capture.pcap"
    read_frames(path, CASES_BY_NAME["MIX"].frames)
    code = loop.main(["--pcap", str(path)])
    out = json.loads(capsys.readouterr().out)
    assert code == 2 and out["error"] == "approval_required" and out["requests"] == 0


def test_cli_missing_capture(tmp_path, capsys):
    code = loop.main(["--pcap", str(tmp_path / "absent.pcap")])
    out = json.loads(capsys.readouterr().out)
    assert code == 2 and out["error"] == "capture_unavailable"


def test_cli_closed_loop_with_patched_transport(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DEEPSEEK_API_KEY", FAKE_KEY)
    fake = Fake(Explorer())
    monkeypatch.setattr(loop, "https_post", lambda body, window, key: fake(body, window))
    path = tmp_path / "capture.pcap"
    read_frames(path, CASES_BY_NAME["MIX"].frames)
    # Explorer answers a general diagnosis, not the default per-flow question.
    code = loop.main(["--pcap", str(path), "--question", QUESTION, loop.LIVE_FLAG])
    printed = capsys.readouterr().out
    out = json.loads(printed)
    assert code == 0 and out["status"] == "PASS"
    assert out["tool_calls"] == 4 and out["mode"] == "live"
    assert FAKE_KEY not in printed
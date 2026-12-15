"""All responses, credentials and accounting in this suite are synthetic."""
from __future__ import annotations

import json
import signal
import socket
import sys
from typing import Any

import pytest

from agent import s51_poc as poc

Record = dict[str, Any]
MODEL = "deepseek-flash"
CALL = {"type": "function_call", "name": "get_flow_stats", "call_id": "fc1",
        "status": "completed", "id": "4e706f35-6ea2-468a-bd19-a9c1adc54726", "arguments": '{"flow_id":"flow_A","limit":1}'}
REASON = {"type": "reasoning", "id": "rs_fake", "summary": [], "encrypted_content": "YWJjZA=="}
EVIDENCE = "ev_" + "a" * 24
ANSWER = "packets=731 evidence_id=" + EVIDENCE
CANARY = "offline-only-canary-12345"


def response(*items: Record, **overrides: Any) -> bytes:
    final = any(x.get("type") == "message" for x in items)
    result = {"id": "response-2" if final else "response-1", "created_at": 1793084842,
              "parallel_tool_calls": True, "previous_response_id": None,
              "reasoning": {"effort": "none", "summary": None},
              "object": "response", "status": "completed", "model": MODEL,
              "usage": {"input_tokens": 320, "output_tokens": 41, "total_tokens": 361,
                        "input_tokens_details": {"cached_tokens": 128},
                        "output_tokens_details": {"reasoning_tokens": 0}},
              "output": items, "store": False, "error": None}
    return json.dumps({**result, **overrides}).encode()


def message(text: str = ANSWER) -> Record:
    return {"type": "message", "role": "assistant", "status": "completed",
            "id": "answer-2", "phase": "final_answer",
            "content": [{"type": "output_text", "text": text, "annotations": [], "logprobs": []}]}


class Fake:
    def __init__(self, *replies: bytes | int | Exception) -> None:
        self.replies = replies
        self.bodies: list[bytes] = []
        self.timeouts: list[float] = []

    def __call__(self, body: bytes, timeout: float) -> tuple[int, bytes]:
        self.bodies.append(body)
        self.timeouts.append(timeout)
        reply = self.replies[len(self.bodies) - 1]
        if isinstance(reply, Exception):
            raise reply
        return (reply, b"") if isinstance(reply, int) else (200, reply)


@pytest.fixture(autouse=True)
def isolation(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int]]:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("DNS"))
    monkeypatch.setattr(socket, "create_connection", lambda *a, **kw: pytest.fail("network"))
    monkeypatch.setattr(poc.secrets, "token_hex", lambda n: "a" * (n * 2))
    calls = []
    original = poc.get_flow_stats

    def spy(flow_id: str, limit: int) -> Record:
        calls.append((flow_id, limit))
        return original(flow_id, limit)

    monkeypatch.setattr(poc, "get_flow_stats", spy)
    return calls


@pytest.mark.parametrize("call_id", ["fc1", "1bc465bb-07a5-460a-9384-dadc50239ab6"])
def test_capture(call_id: str, isolation: list) -> None:
    call = dict(CALL, call_id=call_id, arguments=' { "limit": 1, "flow_id": "flow_A" } ')
    fake = Fake(response(call, metadata={"untrusted": CANARY}), response(message()))
    audit = poc.run(fake)
    assert audit["mode"] == "fake" and audit["status"] == "PASS"
    assert audit["requests"] == len(fake.bodies) == 2
    assert audit["tool_calls"] == 1 and isolation == [("flow_A", 1)]
    assert audit["paired"] and audit["packets_match"] and audit["evidence_match"]
    assert audit["body_bytes"] == list(map(len, fake.bodies))
    assert audit["estimated_micro_cny"] == 1936 and len(audit["usage"]) == 2
    assert 0 < fake.timeouts[1] <= fake.timeouts[0] <= 60
    first, second = map(json.loads, fake.bodies)
    for doc, raw in zip((first, second), fake.bodies):
        assert set(doc) == {"model", "reasoning", "input", "tools", "tool_choice", "max_output_tokens"}
        assert doc["model"] == MODEL and doc["reasoning"] == {"effort": "none"}
        assert doc["max_output_tokens"] == 1024 and len(raw) <= 16384
        for forbidden in (b"Authorization", b"Bearer", CANARY.encode(), b".pcap", b"/home/",
                          b"127.0.0.1", b"port", b"payload", b"00:11:22:33:44:55", b".private"):
            assert forbidden not in raw
    assert first["tool_choice"] == "auto" and len(first["tools"]) == 1
    tool = first["tools"][0]
    assert tool["name"] == CALL["name"] and tool["type"] == "function" and "strict" not in tool
    assert tool["parameters"]["additionalProperties"] is False
    assert len(first["input"]) == 1 and first["input"][0]["role"] == "user"
    assert b"731" not in fake.bodies[0] and EVIDENCE.encode() not in fake.bodies[0]
    assert second["tool_choice"] == "none" and second["tools"] == []
    replay = {"type": "function_call", "name": "get_flow_stats", "arguments": CALL["arguments"],
              "call_id": call_id}
    assert second["input"][:-1] == first["input"] + [replay]
    output = second["input"][-1]
    assert output["type"] == "function_call_output" and output["call_id"] == call_id
    assert json.loads(output["output"]) == {
        "status": "ok", "data": [{"flow_id": "flow_A", "packets": 731}],
        "evidence_ids": [EVIDENCE], "limitations": ["synthetic"], "error": None}
    for forbidden in (call_id, EVIDENCE, "encrypted_content", "arguments", ANSWER, "Bearer"):
        assert forbidden not in json.dumps(audit)


@pytest.mark.parametrize("arguments", [
    None, {}, [], "null", "[]", "1", "{", "{}", "x" * 257, '{"limit":1}',
    '{"flow_id":"flow_A"}', '{"limit":1,"flow_id":"flow_A","path":"../file"}',
    '{"limit":1,"flow_id":"flow_A","limit":1}', '{"flow_id":"flow_A","limit":NaN}',
    *(json.dumps({"limit": x, "flow_id": "flow_A"}) for x in
      [True, False, 0, -1, 2, 1.0, "1", 10**50, [], {}, None]),
    *(json.dumps({"limit": 1, "flow_id": x}) for x in
      [None, True, 1, "../file", "flow_B", "127.0.0.1", "00:11:22:33:44:55", ["flow_A"]]),
])
def test_invalid_arguments(arguments: Any, isolation: list) -> None:
    fake = Fake(response(dict(CALL, arguments=arguments)))
    audit = poc.run(fake)
    assert audit["status"] == "FAIL" and not isolation and len(fake.bodies) == 1


@pytest.mark.parametrize("bad", [
    response(), response(CALL, CALL), response(CALL, dict(CALL, call_id="call_two")),
    response(message(json.dumps(CALL))), response(message(), CALL), response(CALL, message()),
    response(dict(CALL, name="read_file")), response(dict(CALL, type="function_call_output")),
    response(dict(CALL, status="incomplete")), response(dict(CALL, call_id="")),
    response(dict(CALL, call_id=123)), response(dict(CALL, call_id="call_x\n")),
    response(dict(CALL, call_id="call_../key")), response(dict(CALL, id="/home/demo")),
    response(dict(CALL, origin=CANARY)), response({k: v for k, v in CALL.items() if k != "call_id"}),
    response(dict(REASON, summary=[CANARY]), CALL), response(dict(REASON, content=[CANARY]), CALL),
    response(dict(REASON, encrypted_content=None), CALL), response(dict(REASON, path=CANARY), CALL),
    response(dict(REASON, encrypted_content="/home/demo"), CALL),
    response(dict(REASON, encrypted_content="a=bcd"), CALL),
    response(CALL, store=True), response(CALL, model="alternate"), response(CALL, status="incomplete"),
    response(CALL, incomplete_details={"reason": "max_output_tokens"}), response(CALL, usage=None),
    response(CALL, usage=dict(input_tokens=1, output_tokens=1025, total_tokens=1026)),
    response(CALL, usage=dict(input_tokens=1, output_tokens=True, total_tokens=2)),
    response(CALL, usage=dict(input_tokens=1, output_tokens=2, total_tokens=4)),
    response(CALL, usage=dict(input_tokens=500001, output_tokens=1, total_tokens=500002)),
    response(CALL, error={"message": CANARY}), b'{"output":[],"output":[]}', b"{", b"\xff",
    b"[" * 2000, b" " * 131073, response(dict(message(), content=[{"type": "refusal"}])),
])
def test_no_dispatch(bad: bytes, isolation: list) -> None:
    fake = Fake(bad)
    audit = poc.run(fake)
    assert audit["status"] == "FAIL" and audit["error"] != "internal"
    assert not isolation and audit["tool_calls"] == 0 and len(fake.bodies) == 1
    assert CANARY not in json.dumps(audit)


@pytest.mark.parametrize("bad", [
    response(dict(CALL, id="new-id"), id="response-2"), response(message(), CALL), response(message(), message()),
    response(dict(message(), role="user")), response(message(ANSWER + " and 999")),
    response(message(ANSWER.replace("731", "732"))), response(message(ANSWER.replace("ev_a", "ev_b"))),
    response(message(), status="incomplete"), response(dict(message(), content=[{"type": "refusal"}])),
    response(message(CANARY)), response(message(), error={"message": CANARY}), b"null",
])
def test_no_false_success_or_third_request(bad: bytes, isolation: list) -> None:
    fake = Fake(response(CALL), bad)
    audit = poc.run(fake)
    assert audit["status"] == "FAIL" and audit["error"] != "internal"
    assert len(isolation) == 1 and len(fake.bodies) == 2 and audit["paired"]
    assert CANARY not in json.dumps(audit)


@pytest.mark.parametrize("failure,code", [
    (301, "redirect"), (307, "redirect"), (400, "http"), (401, "unavailable"),
    (403, "unavailable"), (404, "unavailable"), (429, "unavailable"), (500, "http"),
    (TimeoutError(CANARY), "timeout"), (OSError(CANARY), "transport"),
    (poc.http.client.BadStatusLine(CANARY), "transport"),
])
@pytest.mark.parametrize("stage", [1, 2])
def test_no_retry(failure: int | Exception, code: str, stage: int, isolation: list) -> None:
    fake = Fake(*([response(CALL)] * (stage - 1)), failure)
    audit = poc.run(fake)
    assert audit["error"] == code and audit["status"] != "PASS"
    assert audit["requests"] == len(fake.bodies) == stage and len(isolation) == stage - 1
    assert audit["estimated_micro_cny"] is None and CANARY not in json.dumps(audit)


def test_pair_and_tool_output(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(poc.Rejected, match="pair"):
        poc.request_body([CALL], poc.get_flow_stats("flow_A", 1), "call_other")
    result = poc.get_flow_stats("flow_A", 1)
    result["data"][0]["payload"] = CANARY
    monkeypatch.setattr(poc, "get_flow_stats", lambda **kw: result)
    fake = Fake(response(CALL))
    assert poc.run(fake)["error"] == "result" and len(fake.bodies) == 1


def test_wire_injection(monkeypatch: pytest.MonkeyPatch, isolation: list) -> None:
    original = poc.encode

    def inject(obj: Record) -> bytes:
        return original(dict(obj, path=CANARY))

    monkeypatch.setattr(poc, "encode", inject)
    fake = Fake()
    assert poc.run(fake)["error"] == "wire" and not fake.bodies and not isolation


def test_body_limits(monkeypatch: pytest.MonkeyPatch, isolation: list) -> None:
    monkeypatch.setattr(poc, "QUESTION", "a" * 15900)
    fake = Fake(response(dict(CALL, call_id="a" * 128)))
    assert poc.run(fake)["error"] == "request_size" and len(fake.bodies) == len(isolation) == 1
    monkeypatch.setattr(poc, "QUESTION", "a" * 16384)
    fake = Fake()
    assert poc.run(fake)["error"] == "request_size" and not fake.bodies


def test_total_timeout(monkeypatch: pytest.MonkeyPatch, isolation: list) -> None:
    ticks = iter([0, 0, 40, 40, 41, 60, 60])
    monkeypatch.setattr(poc.time, "monotonic", lambda: next(ticks))
    fake = Fake(response(CALL), response(message()))
    audit = poc.run(fake)
    assert fake.timeouts == [60, 19] and audit["error"] == "timeout" and len(isolation) == 1


def test_live_gate(monkeypatch: pytest.MonkeyPatch, isolation: list) -> None:
    monkeypatch.setattr(poc, "https_post", lambda *a: pytest.fail("unexpected send"))
    assert poc.run(approved=True)["error"] == "missing_key"
    monkeypatch.setenv("DEEPSEEK_API_KEY", CANARY)
    assert poc.run()["error"] == "approval_required"
    for bad in (CANARY + "\r\n", "max_output_tokens"):
        monkeypatch.setenv("DEEPSEEK_API_KEY", bad)
        audit = poc.run(approved=True)
        assert audit["error"] == "key_safety" and audit["requests"] == 0
    assert not isolation


@pytest.mark.parametrize("truncated", [False, True])
def test_https_intercept(monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
                         capsys: pytest.CaptureFixture, truncated: bool) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEEPSEEK_API_KEY", CANARY)
    sent, closed = [], []

    class Intercept:
        def __init__(self, host: str, timeout: float, context: Any):
            assert host == "api.deepseek.com" and 0 < timeout <= 60
            assert context.check_hostname and context.verify_mode == poc.ssl.CERT_REQUIRED

        def request(self, method: str, path: str, body: bytes, headers: Record) -> None:
            assert (method, path) == ("POST", "/responses")
            assert headers["Authorization"] == "Bearer " + CANARY
            assert CANARY.encode() not in body
            sent.append(json.loads(body))

        def getresponse(self) -> Any:
            from unittest.mock import MagicMock
            reply = MagicMock()
            reply.__enter__.return_value = reply
            reply.status = 200 if len(sent) == 1 else 308
            reply.length = 9 if truncated else 0
            reply.read.side_effect = lambda n: response(CALL) if n == 131073 else pytest.fail()
            return reply

        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(poc.http.client, "HTTPSConnection", Intercept)
    monkeypatch.setattr(sys, "argv", ["s51_poc.py", poc.LIVE_FLAG])
    previous = signal.getsignal(signal.SIGALRM)
    try:
        assert poc.main() == 1
        assert signal.getitimer(signal.ITIMER_REAL)[0] == 0
    finally:
        signal.signal(signal.SIGALRM, previous)
    captured = capsys.readouterr()
    assert not captured.err
    assert json.loads(captured.out)["error"] == ("incomplete" if truncated else "redirect")
    assert len(closed) == len(sent) == (1 if truncated else 2)
    assert [x["tool_choice"] for x in sent] == ["auto", "none"][:len(sent)]
    assert not list(tmp_path.iterdir())
    assert all(s not in captured.out for s in (CANARY, "Authorization", "Bearer", "fc1"))


def test_stale_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(poc.secrets, "token_hex", lambda n: "b" * (n * 2))
    fake = Fake(response(CALL), response(message()))
    audit = poc.run(fake)
    assert audit["error"] == "truth" and audit["packets_match"] and not audit["evidence_match"]
    assert EVIDENCE.encode() not in fake.bodies[1]


def test_second_reservation() -> None:
    fake = Fake(response(CALL, usage=dict(input_tokens=495000, output_tokens=1, total_tokens=495001)))
    audit = poc.run(fake)
    assert audit["error"] == "cost_budget" and len(fake.bodies) == 1


@pytest.mark.parametrize("extra", [0, 1])
def test_exact_size(extra: int, isolation: list, monkeypatch: pytest.MonkeyPatch) -> None:
    call = dict(CALL, call_id="a" * 128)
    base = len(poc.request_body([call], poc.get_flow_stats("flow_A", 1), call["call_id"]))
    isolation.clear()
    # No reasoning is accepted. Pad the fixed test prompt to exercise the same limit.
    monkeypatch.setattr(poc, "QUESTION", poc.QUESTION + " " * (16384 - base + extra))
    fake = Fake(response(call), response(message()))
    audit = poc.run(fake)
    assert len(isolation) == 1
    if extra:
        assert audit["error"] == "request_size" and len(fake.bodies) == 1
    else:
        assert audit["status"] == "PASS" and len(fake.bodies[1]) == 16384


def test_alarm_interrupts_transport(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    def stalled(*args: Any) -> None:
        signal.raise_signal(signal.SIGALRM)
        pytest.fail("alarm not handled")

    monkeypatch.setenv("DEEPSEEK_API_KEY", CANARY)
    monkeypatch.setattr(sys, "argv", ["s51_poc.py", poc.LIVE_FLAG])
    monkeypatch.setattr(poc, "https_post", stalled)
    previous = signal.getsignal(signal.SIGALRM)
    try:
        assert poc.main() == 1
    finally:
        signal.signal(signal.SIGALRM, previous)
    audit = json.loads(capsys.readouterr().out)
    assert audit["error"] == "timeout" and audit["requests"] == 1 and not audit["tool_calls"]


@pytest.mark.parametrize("field", ["id", "call_id"])
@pytest.mark.parametrize("value", ["x" * 129, "abc def", "a.1", "a:b", "x/1", "密文", "sk-demo", False])
def test_invalid_ids(field: str, value: Any, isolation: list) -> None:
    fake = Fake(response(dict(CALL, **{field: value})))
    audit = poc.run(fake)
    assert audit["error"] in ("item_id", "call_id") and not isolation and len(fake.bodies) == 1


@pytest.mark.parametrize("bad", [
    response(CALL, id=None), response(CALL, created_at=True), response(CALL, object="completion"),
    response(CALL, previous_response_id=CANARY), response(CALL, conversation=CANARY),
    response(CALL, reasoning={"effort": "low"}), response(CALL, reasoning=None),
    response(CALL, reasoning={"effort": "none", "summary": CANARY}),
    response(REASON), response(REASON, CALL), response(CALL, REASON),
    response({"type": "reasoning", "content": [{"type": "reasoning_text", "text": CANARY}]}, CALL),
    response(dict(CALL, reasoning_content=CANARY)), response(dict(CALL, content=CANARY)),
    response(dict(CALL, arguments=CALL["arguments"] + CANARY)),
    response(CALL, dict(CALL, id="different", call_id="another", name="dangerous")),
    response(CALL, dict(CALL, id="different")),
    response(CALL).replace(b'"call_id":', b'"call_id":"other","call_id":'),
])
def test_reject_before_execution(bad: bytes, isolation: list) -> None:
    fake = Fake(bad)
    audit = poc.run(fake)
    assert audit["status"] == "FAIL" and audit["error"] != "internal"
    assert not isolation and len(fake.bodies) == 1 and CANARY not in json.dumps(audit)


@pytest.mark.parametrize("extra", [
    {"input_tokens_details": {"cached_tokens": 321}}, {"input_tokens_details": {"cached_tokens": True}},
    {"output_tokens_details": {"reasoning_tokens": 1}}, {"output_tokens_details": {"reasoning_tokens": False}},
    {"server_tool_use": {"tool_search": 1}}, {"output_tokens": 0, "total_tokens": 320},
    {"output_tokens_details": "malformed"}, {"input_tokens_details": None},
])
def test_usage_details(extra: Record, isolation: list) -> None:
    usage = dict(input_tokens=320, output_tokens=41, total_tokens=361) | extra
    fake = Fake(response(CALL, usage=usage))
    assert poc.run(fake)["error"] == "usage" and not isolation


@pytest.mark.parametrize("bad", [
    response(message(), id="response-1"), response(dict(message(), id=CALL["id"])),
    response(message(), model="deepseek-v4-pro"), response(REASON, message()),
    response(dict(message(), phase="commentary")), response(dict(message(), call_id="another")),
    response(dict(message(), content=[dict(message()["content"][0], unknown=CANARY)])),
    response(message(), reasoning={"effort": "high"}), response(message(), store=True),
])
def test_invalid_final(bad: bytes, isolation: list) -> None:
    fake = Fake(response(CALL), bad)
    audit = poc.run(fake)
    assert audit["status"] == "FAIL" and audit["error"] != "internal" and len(isolation) == 1
    assert len(fake.bodies) == 2 and CANARY not in json.dumps(audit)


@pytest.mark.parametrize("over", [0, 1])
def test_cny_threshold(over: int) -> None:
    # 968 micro-CNY first turn, then exactly the remaining amount or one extra input token.
    count = (1_000_000 - 968 - 8) // 2 + over
    usage = dict(input_tokens=count, output_tokens=1, total_tokens=count + 1)
    fake = Fake(response(CALL), response(message(), usage=usage))
    audit = poc.run(fake)
    assert audit["estimated_micro_cny"] == 1_000_000 + 2 * over
    assert audit["status"] == ("FAIL" if over else "PASS")
    assert audit["error"] == ("cost_budget" if over else None)


def test_credential_isolation(monkeypatch: pytest.MonkeyPatch, isolation: list) -> None:
    class OnlyDeepSeek:
        def get(self, name: str, default: str) -> str:
            assert name == "DEEPSEEK_API_KEY"
            return CANARY

    sent = []

    def intercept(body: bytes, remaining: float, key: str) -> tuple[int, bytes]:
        assert key == CANARY and CANARY.encode() not in body
        sent.append(body)
        return 200, response(dict(CALL, call_id=CANARY))

    from types import SimpleNamespace
    monkeypatch.setattr(poc, "os", SimpleNamespace(environ=OnlyDeepSeek()))
    monkeypatch.setattr(poc, "https_post", intercept)
    audit = poc.run(approved=True)
    assert audit["error"] == "key_safety" and len(sent) == 1 and not isolation
    assert CANARY not in json.dumps(audit)


def test_no_second_wire_injection(monkeypatch: pytest.MonkeyPatch, isolation: list) -> None:
    original = poc.encode

    def inject(obj: Record) -> bytes:
        if obj.get("tool_choice") == "none":
            return original(dict(obj, reasoning_content=CANARY))
        return original(obj)

    monkeypatch.setattr(poc, "encode", inject)
    fake = Fake(response(CALL))
    assert poc.run(fake)["error"] == "wire" and len(fake.bodies) == len(isolation) == 1


@pytest.mark.parametrize("extra", [0, 1])
def test_response_boundary(extra: int, isolation: list) -> None:
    raw = response(CALL).ljust(131072 + extra)
    fake = Fake(raw, response(message()))
    audit = poc.run(fake)
    assert audit["error"] == ("response_size" if extra else None)
    assert len(isolation) == 1 - extra


def test_payment_required(isolation: list) -> None:
    fake = Fake(402)
    audit = poc.run(fake)
    assert audit["status"] == "BLOCKED" and audit["http_status"] == [402] and not isolation

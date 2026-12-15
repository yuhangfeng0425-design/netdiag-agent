"""One synthetic Responses API exchange. Linux CLI, no persistent session."""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import signal
import ssl
import sys
import time
from typing import Any, Callable

MODEL = "deepseek-flash"
HOST = "api.deepseek.com"
PATH = "/responses"
TOOL = "get_flow_stats"
FLOW = "flow_A"
PACKETS = 731
MAX_BODY = 16 * 1024
MAX_REPLY = 128 * 1024
SECONDS = 60
# Peak, cache miss, micro-CNY per token (2026-12-15). Estimates only.
INPUT_RATE, OUTPUT_RATE = 2, 8
CAP_MICRO_CNY = 1_000_000
LIVE_FLAG = "--live-confirm-scope-account-region-cny-1"
QUESTION = (
    "Use get_flow_stats once for synthetic flow_A with limit 1. "
    "How many packets are in that flow? From the tool result alone, "
    "reply exactly packets=<integer> evidence_id=<ID> with no other text."
)
FUNCTION = {
    "type": "function", "name": TOOL,
    "description": "Read the packet count for the single synthetic flow.",
    "parameters": {
        "type": "object", "additionalProperties": False,
        "properties": {
            "flow_id": {"type": "string", "enum": [FLOW]},
            "limit": {"type": "integer", "minimum": 1, "maximum": 1},
        },
        "required": ["flow_id", "limit"],
    },
}
Record = dict[str, Any]
Transport = Callable[[bytes, float], tuple[int, bytes]]


class Rejected(Exception):
    """Only internal, fixed error codes may reach the audit."""


def require(condition: object, code: str) -> None:
    if not condition:
        raise Rejected(code)


def encode(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def decode(raw: bytes | str) -> Record:
    def unique(pairs: list[tuple[str, Any]]) -> Record:
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate_key")
        return obj

    def invalid(_: str) -> None:
        raise Rejected("invalid_json")

    try:
        obj = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw,
                         object_pairs_hook=unique, parse_constant=invalid)
    except (ValueError, RecursionError):
        raise Rejected("invalid_json") from None
    require(isinstance(obj, dict), "invalid_object")
    return obj


def get_flow_stats(flow_id: str, limit: int) -> Record:
    """Local read-only stub. The evidence identifier lives for this exchange only."""
    return {"status": "ok", "data": [{"flow_id": flow_id, "packets": PACKETS}][:limit],
            "evidence_ids": ["ev_" + secrets.token_hex(12)], "limitations": ["synthetic"],
            "error": None}


def identifier(value: object) -> bool:
    # No provider-specific prefix. Do not echo paths, free text or key-like IDs.
    return (isinstance(value, str) and not value.lower().startswith("sk-")
            and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", value)))


def single_output(items: list[Record]) -> Record:
    # Parallel calls cannot be disabled server-side. Inspect the whole list first.
    require(len(items) == 1 and isinstance(items[0], dict), "output")
    item = items[0]
    require(item.get("type") != "reasoning", "unsafe_reasoning")
    require(item.get("status", "completed") == "completed", "incomplete")
    require("id" not in item or identifier(item["id"]), "item_id")
    content = item.get("content")
    if isinstance(content, list):
        require(not any(isinstance(c, dict) and c.get("type") == "refusal"
                        for c in content), "refusal")
    return item


def validate_call(items: list[Record]) -> Record:
    call = single_output(items)
    require(call.get("type") == "function_call" and call.get("name") == TOOL, "tool")
    require(set(call) <= {"type", "id", "name", "arguments", "call_id", "status"}
            and identifier(call.get("call_id")), "call_id")
    raw = call.get("arguments")
    require(isinstance(raw, str) and len(raw) <= 256, "arguments")
    args = decode(raw)
    require(set(args) == {"flow_id", "limit"} and args["flow_id"] == FLOW
            and type(args["limit"]) is int and args["limit"] == 1, "arguments")
    return {"flow_id": args["flow_id"], "limit": args["limit"]}


def validate_result(result: Record) -> None:
    ids = result.get("evidence_ids")
    require(isinstance(ids, list) and len(ids) == 1 and isinstance(ids[0], str)
            and re.fullmatch(r"ev_[0-9a-f]{24}", ids[0]), "evidence")
    expected = {"status": "ok", "data": [{"flow_id": FLOW, "packets": PACKETS}],
                "evidence_ids": ids, "limitations": ["synthetic"], "error": None}
    require(result == expected and type(result["data"][0]["packets"]) is int, "result")


def request_body(items: list[Record], result: Record | None, original_id: str | None) -> bytes:
    inputs: list[Record] = [{"role": "user", "content": QUESTION}]
    first = result is None
    if first:
        require(not items and original_id is None, "round")
    else:
        args = validate_call(items)
        validate_result(result)
        require(items[-1]["call_id"] == original_id, "pair")
        # Replay only documented inputs, with canonical arguments and the same call ID.
        inputs.append({"type": "function_call", "name": TOOL, "call_id": original_id,
                       "arguments": encode(args).decode("ascii")})
        inputs.append({"type": "function_call_output", "call_id": original_id,
                       "output": encode(result).decode("ascii")})
    payload = {"model": MODEL, "reasoning": {"effort": "none"}, "max_output_tokens": 1024,
               "input": inputs, "tools": [FUNCTION] if first else [],
               "tool_choice": "auto" if first else "none"}
    body = encode(payload)
    require(len(body) <= MAX_BODY, "request_size")
    # Check the complete wire document, including nested JSON strings, before I/O.
    wire = decode(body)
    require(wire == payload and body == json.dumps(payload, separators=(",", ":")).encode("ascii"),
            "wire")
    if result is not None:
        output = wire["input"][-1]
        require(output["call_id"] == wire["input"][-2]["call_id"] == original_id, "pair")
        validate_call([wire["input"][-2]])
        decoded_result = decode(output["output"])
        validate_result(decoded_result)
        require(decoded_result == result, "result")
    return body


def https_post(body: bytes, remaining: float, key: str) -> tuple[int, bytes]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    connection = http.client.HTTPSConnection(HOST, timeout=remaining, context=context)
    try:
        headers = {"Content-Type": "application/json"}
        headers["Authorization"] = f"Bearer {key}"
        connection.request("POST", PATH, body, headers)
        with connection.getresponse() as response:
            # http.client never follows redirects. Discard all non-200 bodies.
            if response.status != 200:
                return response.status, b""
            raw = response.read(MAX_REPLY + 1)
            require(len(raw) <= MAX_REPLY, "response_size")
            require(response.length in (None, 0), "incomplete")
            return response.status, raw
    finally:
        connection.close()


def parse_reply(status: int, raw: bytes, audit: Record, seen: set[tuple[str, str]]) -> list[Record]:
    require(not 300 <= status < 400, "redirect")
    require(status not in (401, 402, 403, 404, 429), "unavailable")
    require(status == 200, "http")
    require(len(raw) <= MAX_REPLY, "response_size")
    reply = decode(raw)
    require(reply.get("error") is None and reply.get("object") == "response", "api")
    require(reply.get("model") == MODEL, "model")
    audit["model"] = MODEL
    require(identifier(reply.get("id")) and type(reply.get("created_at")) is int
            and reply["created_at"] > 0, "response")
    usage = reply.get("usage")
    fields = ("input_tokens", "output_tokens", "total_tokens")
    require(isinstance(usage, dict) and all(type(usage.get(k)) is int
            and 0 < usage[k] <= 1_000_000 for k in fields)
            and usage["input_tokens"] + usage["output_tokens"] == usage["total_tokens"], "usage")
    cached = usage.get("input_tokens_details", {})
    generated = usage.get("output_tokens_details", {})
    require(isinstance(cached, dict) and type(cached.get("cached_tokens", 0)) is int
            and 0 <= cached.get("cached_tokens", 0) <= usage["input_tokens"]
            and isinstance(generated, dict) and type(generated.get("reasoning_tokens", 0)) is int
            and generated.get("reasoning_tokens", 0) == 0 and "server_tool_use" not in usage, "usage")
    audit["usage"].append({k: usage[k] for k in fields})
    audit["estimated_micro_cny"] += (usage["input_tokens"] * INPUT_RATE
                                     + usage["output_tokens"] * OUTPUT_RATE)
    require(audit["estimated_micro_cny"] <= CAP_MICRO_CNY, "cost_budget")
    require(usage["output_tokens"] <= 1024, "output_budget")
    require(reply.get("status") == "completed" and reply.get("incomplete_details") is None,
            "incomplete")
    require(reply.get("store") is False and reply.get("previous_response_id") is None
            and reply.get("conversation") is None, "storage")
    require(reply.get("reasoning") in ({"effort": "none"}, {"effort": "none", "summary": None}),
            "unsafe_reasoning")
    output = reply.get("output")
    require(isinstance(output, list), "output")
    item = single_output(output)
    for kind, obj in (("response", reply), ("item", item)):
        if "id" in obj:
            pair = (kind, obj["id"])
            require(pair not in seen, "duplicate_id")
            seen.add(pair)
    return output


def check_answer(items: list[Record], evidence: str, audit: Record) -> None:
    message = single_output(items)
    content = message.get("content")
    require(message.get("type") == "message" and message.get("role") == "assistant"
            and set(message) <= {"type", "id", "role", "status", "phase", "content"}
            and message.get("phase", "final_answer") == "final_answer"
            and isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict)
            and set(content[0]) <= {"type", "text", "annotations", "logprobs"}
            and content[0].get("annotations") in (None, []) and content[0].get("logprobs") in (None, [])
            and content[0].get("type") == "output_text" and isinstance(content[0].get("text"), str),
            "answer")
    match = re.fullmatch(r"packets=([0-9]+) evidence_id=(ev_[0-9a-f]{24})", content[0]["text"].strip())
    audit["packets_match"] = bool(match and match[1] == str(PACKETS))
    audit["evidence_match"] = bool(match and match[2] == evidence)
    require(audit["packets_match"] and audit["evidence_match"], "truth")


def run(fake: Transport | None = None, *, approved: bool = False) -> Record:
    start = time.monotonic()
    audit: Record = dict(mode="fake" if fake is not None else "live", requested_model=MODEL,
                 model=None, requests=0, tool_calls=0, tool=None, paired=None,
                 packets=PACKETS, packets_match=None, evidence_match=None, usage=[],
                 body_bytes=[], http_status=[], estimated_micro_cny=0, status="FAIL", error=None)
    seen: set[tuple[str, str]] = set()
    key = ""

    def remaining() -> float:
        left = SECONDS - (time.monotonic() - start)
        if left <= 0:
            raise TimeoutError
        return left

    def exchange(body: bytes) -> list[Record]:
        # Reserve one input token per byte plus protocol overhead and full output.
        reserve = (len(body) + 4096) * INPUT_RATE + 1024 * OUTPUT_RATE
        require(audit["estimated_micro_cny"] + reserve <= CAP_MICRO_CNY, "cost_budget")
        require(not key or key.encode() not in body, "key_safety")
        left = remaining()
        audit["body_bytes"].append(len(body))
        audit["requests"] += 1
        status, raw = fake(body, left) if fake is not None else https_post(body, left, key)
        audit["http_status"].append(status)
        remaining()
        return parse_reply(status, raw, audit, seen)

    try:
        if fake is None:
            require(approved, "approval_required")
            key = os.environ.get("DEEPSEEK_API_KEY", "")
            require(key, "missing_key")
            require(re.fullmatch(r"[A-Za-z0-9._-]{16,512}", key), "key_safety")
        items = exchange(request_body([], None, None))
        args = validate_call(items)
        call_id = items[0]["call_id"]
        require(not key or key not in call_id, "key_safety")
        remaining()
        audit.update(tool=TOOL, tool_calls=1)
        result = get_flow_stats(**args)
        body = request_body(items, result, call_id)
        audit["paired"] = True
        check_answer(exchange(body), result["evidence_ids"][0], audit)
        remaining()
        audit["status"] = "PASS"
    except Rejected as exc:
        audit["error"] = exc.args[0]
        if audit["error"] in ("approval_required", "missing_key", "unavailable"):
            audit["status"] = "BLOCKED"
    except TimeoutError:
        audit["error"] = "timeout"
    except (OSError, http.client.HTTPException):
        audit.update(error="transport", status="BLOCKED")
    except Exception:
        audit["error"] = "internal"
    if len(audit["usage"]) != audit["requests"]:
        audit["estimated_micro_cny"] = None
    audit["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    return audit


def expire(signum: int, frame: object) -> None:
    # A socket may catch TimeoutError and try the next address after the alarm.
    raise Rejected("timeout")


def main() -> int:
    # Standalone Linux entry point. One wall-clock timer across both HTTP reads.
    signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, SECONDS)
    try:
        audit = run(approved=sys.argv[1:] == [LIVE_FLAG])
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    print(json.dumps(audit, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 2}[audit["status"]]


if __name__ == "__main__":
    sys.exit(main())

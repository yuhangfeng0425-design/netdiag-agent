"""Bounded S5.3 diagnostic loop over the accepted S5.2 session boundary."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import signal
import sys
import time
from pathlib import Path
from typing import Any

from analyzer import ParserLimits, analyze_capture, load_capture
from . import provider, report
from .provider import (CAP_MICRO_CNY, INPUT_RATE, MAX_ATTEMPTS, MAX_OUTPUT_TOKENS, MAX_ROUNDS,
                       OVERHEAD_BYTES, OUTPUT_RATE, REQUEST_SECONDS, TOTAL_SECONDS, Rejected,
                       decode, identifier, require)
from .report_selection import DETAILS
from .s51_poc import https_post
from .session import DiagnosticSession, MAX_OUTPUT, NAMES, checked_bytes

Record = dict[str, Any]
LIVE_FLAG = "--live-confirm-scope-account-region-cny-2"
DEFAULT_QUESTION = ("Use get_flow_stats once with limit 1, then report the packet count of that "
                    "flow in the required JSON report.")
EXIT = {"PASS": 0, "INCOMPLETE": 1, "BLOCKED": 2, "FAIL": 3}
_BLOCKED = frozenset({"approval_required", "missing_key", "unavailable", "rate_limited",
                      "transport", "key_safety"})
_STOPPED = frozenset({"timeout", "cost_budget", "round_limit", "attempt_limit", "request_size",
                      "no_progress", "refusal", "incomplete", "output_limit", "output_budget",
                      "evidence_unavailable"}) | report.CODES


def _status(code: str) -> str:
    if code in _BLOCKED:
        return "BLOCKED"
    if code in _STOPPED:
        return "INCOMPLETE"
    return "FAIL"


def _audit(mode: str) -> Record:
    return {"mode": mode, "requested_model": provider.MODEL, "model": None,
            "model_alias_changed": False, "status": "FAIL", "error": None, "requests": 0,
            "error_detail": None, "flow_limits": [],
            "rounds": 0, "attempts": 0, "tool_calls": 0, "tools": [], "rejected": [],
            "usage": [], "body_bytes": [], "http_status": [], "wire_sha256": [],
            "estimated_micro_cny": 0, "elapsed_ms": 0, "published": 0, "report": None,
            "report_confidence": None, "model_confidence": None}


def _seal(audit: Record) -> None:
    """The audit itself is an outbound artifact: it must pass the same wire check."""
    limits = audit["flow_limits"]
    detail = audit["error_detail"]
    if (type(limits) is not list or len(limits) > MAX_ROUNDS
            or not all(type(x) is int and 1 <= x <= 20 for x in limits)
            or detail is not None and (type(detail) is not str or detail not in DETAILS)):
        audit.update(error_detail=None, flow_limits=[], status="FAIL", error="audit_unsafe",
                     report=None, report_confidence="insufficient")
    raw = json.dumps(audit, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False).encode("ascii")
    if provider.wire_unsafe(raw):
        audit.update(report=None, report_confidence="insufficient",
                     status="FAIL", error="audit_unsafe")


def _model_output(name: str, goal: Record, delivered: bytes) -> bytes:
    """Only enrich a wire copy. Local validation keeps the original directional evidence."""
    require(not provider.wire_unsafe(delivered), "unsafe_tool_output")
    conditions = goal["conditions"]
    if (name != "get_flow_stats" or goal["intent"] != name
            or "packets" not in conditions.get("metrics", ()) or "direction" in conditions):
        return delivered
    projection = decode(delivered)
    for row in projection["data"]["rows"]:
        counts = [row[d][0] for d in ("a_to_b", "b_to_a", "unknown")]
        require(row["summary"] in projection["evidence_ids"] and "packets" not in row
                and all(type(n) is int and n >= 0 for n in counts), "unsafe_tool_output")
        row["packets"] = sum(counts)
    try:
        output = checked_bytes(projection, MAX_OUTPUT)
    except OverflowError:
        raise Rejected("output_limit") from None
    require(not provider.wire_unsafe(output), "unsafe_tool_output")
    return output


def diagnose(session: DiagnosticSession, question: str,
             transport: provider.Transport | None = None, *, approved: bool = False,
             cap: int = CAP_MICRO_CNY) -> Record:
    """One bounded run. ``transport`` is the explicitly marked offline fake provider."""
    return _diagnose(session, question, transport, approved, cap)


def _diagnose(session: DiagnosticSession, question: str, transport: provider.Transport | None,
              approved: bool, cap: int, *, arm: str | None = None, gate=None) -> Record:
    """The paired harness supplies an accounting gate, never an evidence collection."""
    start = time.monotonic()
    audit = _audit("fake" if transport is not None else "live")
    history: list[Record] = []
    results: list[Record] = []
    published: set[str] = set()
    seen_responses: set[tuple[str, str]] = set()
    seen_calls: set[str] = set()
    executed: set[tuple[str, str]] = set()
    key = ""
    rounds = attempts = 0
    try:
        require(type(session) is DiagnosticSession, "session")
        provider.check_question(question, session=session)
        goal = provider.project_question(question)
        initial = None
        if arm is not None:
            require(arm in ("A", "B") and gate is not None, "evaluation")
            initial = provider._Initial(session)
            results.extend(initial.documents())
            published.update(ref for doc in results for ref in doc["evidence_ids"])
        if transport is None:
            require(approved, "approval_required")
            key = os.environ.get("DEEPSEEK_API_KEY", "")
            require(key, "missing_key")
            require(re.fullmatch(r"[A-Za-z0-9._-]{16,512}", key), "key_safety")
        while True:
            rounds += 1
            audit["rounds"] = rounds
            require(rounds <= MAX_ROUNDS, "round_limit")
            final = arm == "A" or rounds == MAX_ROUNDS
            left = TOTAL_SECONDS - (time.monotonic() - start)
            require(left > 0, "timeout")
            body = (provider.request(question, history, final) if initial is None else
                    provider.request(question, history, final, initial=initial))
            reserve = (len(body) + OVERHEAD_BYTES) * INPUT_RATE + MAX_OUTPUT_TOKENS * OUTPUT_RATE
            require(audit["estimated_micro_cny"] + reserve <= cap, "cost_budget")
            require(not key or key.encode("utf-8") not in body, "key_safety")
            if initial is not None:
                gate("request", body)
            audit["requests"] += 1
            audit["body_bytes"].append(len(body))
            audit["wire_sha256"].append(hashlib.sha256(body).hexdigest())
            window = min(REQUEST_SECONDS, left)
            if transport is not None:
                status, raw = transport(body, window)
            else:
                status, raw = https_post(body, window, key)
            audit["http_status"].append(status)
            item = provider.parse_reply(status, raw, audit, seen_responses)
            require(time.monotonic() - start < TOTAL_SECONDS, "timeout")

            if initial is not None:
                gate("response", (audit["model"], audit["usage"][-1],
                                  item.get("type") == "function_call"))
            if item.get("type") == "function_call":
                require(not final, "round_limit")
                attempts += 1
                audit["attempts"] = attempts
                require(attempts <= MAX_ATTEMPTS, "attempt_limit")
                try:
                    name = item.get("name")
                    require(type(name) is str and name in NAMES, "unknown_tool")
                    call_id = item.get("call_id")
                    require(identifier(call_id) and call_id not in seen_calls, "duplicate_call_id")
                    args = provider.arguments(name, item.get("arguments"))
                    canonical = provider.canonical(args)
                    require((name, canonical) not in executed, "no_progress")
                except Rejected as exc:
                    code = exc.args[0]
                    if code == "no_progress":
                        raise
                    audit["rejected"].append(code)
                    history.append({"role": "user", "content": "tool_rejected:" + code})
                    continue
                seen_calls.add(call_id)
                delivered = session.dispatch(name, canonical)
                doc = decode(delivered)
                # Keep tool provenance local, separate from the model-facing copy.
                doc["tool"] = name
                doc["conditions"] = args
                if doc.get("status") == "error":
                    code = doc.get("error")
                    require(type(code) is str, "tool_error")
                    audit["rejected"].append(code)
                    history.append({"role": "user", "content": "tool_rejected:" + code})
                    continue
                output = _model_output(name, goal, delivered)
                if name == "get_flow_stats":
                    audit["flow_limits"].append(args["limit"])
                audit["tools"].append(name)
                executed.add((name, canonical))
                published.update(doc["evidence_ids"])
                results.append(doc)
                history.append({"type": "function_call", "name": name,
                                "call_id": call_id, "arguments": canonical})
                history.append({"type": "function_call_output", "call_id": call_id,
                                "output": output.decode("ascii")})
                audit["tool_calls"] += 1
                continue

            text = provider.message_text(item)
            if initial is not None:
                gate("selection", text)
                # Paired runs use the closed fact selector only, never the legacy prose path.
                require("facts" in provider.strict_json(text), "report_fields")
            try:
                validated, local, claimed = report.validate(text, frozenset(published), results,
                                                            session, goal)
            except Rejected as exc:
                detail = {
                    "unknown_evidence": "goal_evidence_mismatch",
                    "evidence_unavailable": "goal_evidence_mismatch",
                    "unsupported_cause": "report_unsupported_cause",
                    "cause_overclaim": "report_unsupported_cause",
                    "unsupported_recommendation": "report_unsupported_advice",
                    "unsafe_recommendation": "report_unsupported_advice",
                    "unsupported_number": "report_value_mismatch",
                    "unsupported_direction": "goal_direction_mismatch",
                }.get(exc.args[0], "report_format_mismatch")
                if len(exc.args) == 2 and type(exc.args[1]) is str and exc.args[1] in DETAILS:
                    detail = exc.args[1]
                audit["error_detail"] = detail
                raise
            audit.update(report=validated, report_confidence=local, model_confidence=claimed,
                         status="PASS")
            break
    except Rejected as exc:
        audit["error"] = exc.args[0]
        audit["status"] = _status(audit["error"])
    except TimeoutError:
        audit.update(error="timeout", status="INCOMPLETE")
    except (OSError, http.client.HTTPException):
        audit.update(error="transport", status="BLOCKED")
    except Exception:
        audit.update(error="internal", status="FAIL")
    if len(audit["usage"]) != audit["requests"]:
        audit["estimated_micro_cny"] = None
    if audit["status"] != "PASS":
        audit.update(report=report.fallback(frozenset(published), results),
                     report_confidence="insufficient", model_confidence=None)
    audit["published"] = len(published)
    audit["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    history.clear()
    results.clear()
    _seal(audit)
    return audit


def _expire(signum: int, frame: object) -> None:
    raise Rejected("timeout")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent.loop",
        description="Bounded read-only diagnosis of one local PCAP. Live model calls need the "
                    "explicit scope/account/region/CNY confirmation flag.")
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--question", default=DEFAULT_QUESTION)
    parser.add_argument(LIVE_FLAG, action="store_true", dest="approved",
                        help="authorize one paid DeepSeek run within the recorded budget")
    args = parser.parse_args(argv)
    signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, TOTAL_SECONDS)
    session = None
    try:
        capture = load_capture(args.pcap, limits=ParserLimits())
        session = DiagnosticSession(analyze_capture(capture))
        audit = diagnose(session, args.question, approved=args.approved)
    except Rejected as exc:
        audit = _audit("live" if args.approved else "offline")
        audit.update(error=exc.args[0], status=_status(exc.args[0]),
                     report=report.fallback(frozenset(), []), report_confidence="insufficient")
    except Exception:
        audit = _audit("live" if args.approved else "offline")
        audit.update(error="capture_unavailable", status="BLOCKED",
                     report=report.fallback(frozenset(), []), report_confidence="insufficient")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if session is not None:
            session.close()
    _seal(audit)
    print(json.dumps(audit, sort_keys=True, ensure_ascii=True))
    return EXIT[audit["status"]]


if __name__ == "__main__":
    sys.exit(main())
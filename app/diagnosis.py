"""One bounded local transaction, one worker-owned S5 session, no RPC service."""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
from uuid import uuid4

from agent import provider
from agent.report_contract import ADVICE, CAUSES, FIELDS, CONFIDENCE, MAX_EVIDENCE, PREFERRED
from agent.report import ALLOWED_LIMITS
from agent.session import NAMES
from app.analysis import MAX_UPLOAD
from app.guard import UNAVAILABLE

GUARD = Path(__file__).resolve().with_name("guard.py")
BUDGET = provider.TOTAL_SECONDS
MAX_REPLY = 64 * 1024
AUDIT = "mode model status error error_detail rounds requests tool_calls tools rejected usage elapsed_ms estimated_micro_cny report".split()
PROJECTIONS = {
    "packet": {"protocol", "captured_bytes", "original_bytes"},
    "flow": {"protocol", "packets", "captured_bytes", "original_bytes"},
    "connection": {"packets", "handshake", "rst", "suspected_retransmission", "out_of_order"},
    "rtt": {"samples", "minimum_ns", "maximum_ns", "mean_fraction_ns"},
}


def check(ok: object) -> None:
    if not ok:
        raise ValueError("invalid local message")


def encode(doc: dict) -> bytes:
    return json.dumps(doc, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def validate(raw: bytes, identity: dict, mode: str) -> dict:
    check(len(raw) <= MAX_REPLY)
    doc = provider.strict_json(raw.decode())
    check(set(doc) == {"type", "identity", "audit", "evidence"} and doc["type"] == "result"
          and doc["identity"] == identity)
    a, evidence = doc["audit"], doc["evidence"]
    check(not provider.wire_unsafe(encode({"audit": a, "evidence": evidence})))
    check(type(a) is dict and set(a) == set(AUDIT) and a["mode"] == mode
          and a["status"] in ("PASS", "INCOMPLETE", "BLOCKED", "FAIL"))
    for key in ("requests", "rounds", "tool_calls", "elapsed_ms", "estimated_micro_cny"):
        v = a[key]
        check((key == "estimated_micro_cny" and v is None) or type(v) is int and v >= 0)
    check(a["requests"] <= a["rounds"] <= 6 and a["tool_calls"] <= 5
          and type(a["tools"]) is list and len(a["tools"]) == a["tool_calls"]
          and all(name in NAMES for name in a["tools"]))
    check(type(a["rejected"]) is list and len(a["rejected"]) <= 6)
    for v in [a["model"], a["error"], a["error_detail"], *a["rejected"]]:
        check(v is None or type(v) is str and re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", v))
    check(type(a["usage"]) is list and len(a["usage"]) <= a["requests"])
    for row in a["usage"]:
        check(set(row) == {"input_tokens", "output_tokens", "total_tokens"}
              and all(type(v) is int and v >= 0 for v in row.values())
              and row["total_tokens"] == row["input_tokens"] + row["output_tokens"])
    report = a["report"]
    check(type(evidence) is dict)
    if a["status"] != "PASS":
        check(report is None and not evidence)
        return doc
    check(a["error"] is None and type(report) is dict and set(report) == set(FIELDS)
          and report["confidence"] in CONFIDENCE and type(report["finding"]) is str)
    for k in ("evidence_ids", "possible_causes", "recommendations", "limitations"):
        check(type(report[k]) is list and all(type(v) is str for v in report[k]))
    check(set(report["possible_causes"]) <= CAUSES
          and set(report["limitations"]) <= ALLOWED_LIMITS
          and set(report["recommendations"]) <= ADVICE | set(PREFERRED))
    ids = report["evidence_ids"]
    check(0 < len(ids) == len(evidence) <= MAX_EVIDENCE and set(ids) == set(evidence))
    for ref, row in evidence.items():
        kind = row["source"]
        check(set(row) == PROJECTIONS[kind] | {"source"})
        prefix = "pkt" if kind == "packet" else "sum"
        check(re.fullmatch(prefix + r"_[A-Za-z0-9_-]{16}", ref))
        for k, v in row.items():
            if k == "source":
                continue
            if k == "handshake":
                check(v in ("complete", "partial", "ambiguous", "midstream"))
            elif k == "mean_fraction_ns":
                check(v is None or re.fullmatch(r"[0-9]+(/[0-9]+)?", v))
            else:
                check(v is None or type(v) is int and v >= 0)
    return doc


def remaining(end: int) -> float:
    left = end - time.monotonic_ns()
    if left <= 0:
        raise TimeoutError
    return left / 1e9


class SupervisionUnavailable(Exception):
    """Guardian refused before starting a worker."""


def exchange(proc: subprocess.Popen, parts: list[memoryview], end: int) -> bytes:
    out = bytearray()
    with selectors.DefaultSelector() as sel:
        for pipe in (proc.stdin, proc.stdout):
            os.set_blocking(pipe.fileno(), False)
        sel.register(proc.stdin, selectors.EVENT_WRITE)
        sel.register(proc.stdout, selectors.EVENT_READ)
        while sel.get_map():
            for key, event in sel.select(remaining(end)):
                remaining(end)
                if event == selectors.EVENT_WRITE:
                    chunk = parts[0]
                    try:
                        size = os.write(key.fd, chunk[:65536])
                    except BrokenPipeError:
                        # A preflight refusal can precede even the first write.
                        # Still collect stdout and exit status under the same deadline.
                        sel.unregister(key.fd)
                        proc.stdin.close()
                        continue
                    parts[0] = chunk[size:]
                    if not parts[0]:
                        parts.pop(0)
                    if not parts:
                        sel.unregister(key.fd)
                        proc.stdin.close()
                else:
                    data = os.read(key.fd, 8192)
                    if not data:
                        sel.unregister(key.fd)
                    out.extend(data)
                    check(len(out) <= MAX_REPLY)
    code = proc.wait(timeout=remaining(end))
    remaining(end)
    if code == UNAVAILABLE and not out:
        raise SupervisionUnavailable
    check(code == 0 and not parts)
    return bytes(out)


def stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=1.2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=1)
    proc.stdin.close()
    proc.stdout.close()


def run(data: memoryview, digest: bytes, question: str, *, approved: bool,
        test_guard: Path | None = None) -> dict:
    start = time.monotonic_ns()
    end = start + int(min(BUDGET, provider.TOTAL_SECONDS) * 1e9)
    mode = "fake" if test_guard else "live"

    def failure(status: str, error: str) -> dict:
        return {"audit": dict(mode=mode, status=status, error=error, report=None), "evidence": {}}

    if approved is not True:
        return failure("BLOCKED", "approval_required")
    env = {"LC_ALL": "C.UTF-8"}
    if not test_guard:
        if not os.environ.get("DEEPSEEK_API_KEY"):
            return failure("BLOCKED", "missing_key")
        env["DEEPSEEK_API_KEY"] = os.environ["DEEPSEEK_API_KEY"]
    try:
        provider.check_question(question)
        check(24 <= data.nbytes <= MAX_UPLOAD and hashlib.sha256(data).digest() == digest)
        identity = {"run": uuid4().hex, "sha256": digest.hex()}
        header = encode(dict(type="diagnose", identity=identity, mode=mode,
                             question=question, size=data.nbytes)) + b"\n"
        check(len(header) <= 8192)
        remaining(end)
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-S", str(test_guard or GUARD),
                                 str(os.getpid()), str(end)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                                bufsize=0, start_new_session=True)
        try:
            reply = exchange(proc, [memoryview(header), data], end)
        finally:
            stop(proc)
        doc = validate(reply, identity, mode)
        remaining(end)
        return doc
    except SupervisionUnavailable:
        if time.monotonic_ns() < end:
            return failure("BLOCKED", "supervision_unavailable")
    except provider.Rejected as exc:
        if time.monotonic_ns() < end:
            return failure("FAIL", exc.args[0])
    except (TimeoutError, subprocess.TimeoutExpired):
        pass
    except (ValueError, KeyError, TypeError, OSError, RecursionError, AttributeError):
        if time.monotonic_ns() < end:
            return failure("FAIL", "worker_error")
    return failure("INCOMPLETE", "timeout")

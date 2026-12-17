"""Serial Linux evaluation. The parent owns the budget and durable request journal."""
from __future__ import annotations

import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import signal
from tempfile import TemporaryDirectory
import time
from typing import Callable

from agent import loop, provider
from agent.report_contract import HYPOTHESES, SLOTS, TIPS
from agent.session import DiagnosticSession
from . import protocol as p, score
from .protocol import require

# No paid grant in S7.1. Bind a reviewed digest, cap and expiry before enabling S7.3.
_LIVE_GRANT: tuple[str, int, int] | None = None
_LIMIT = 160 * 1024


def _write(path: Path, data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    _sync(path.parent)
    return sha256(raw).hexdigest()


def _sync(folder: Path) -> None:
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _send(pipe: int, event: str, value: object) -> None:
    raw = provider.encode({"event": event, "value": value})
    require(len(raw) < _LIMIT, "IPC size")
    pending = memoryview(len(raw).to_bytes(4, "big") + raw)
    while pending:
        pending = pending[os.write(pipe, pending):]


def _child(pipe: int, ack: int, parent: int, session: DiagnosticSession, question: str,
           arm: str, fake: provider.Transport | None) -> None:
    # There are no children of this worker. Terminate if its supervisor disappears.
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:
        os._exit(2)

    def gate(event: str, value: object) -> None:
        if event == "request":
            value = value.decode("ascii")
        _send(pipe, event, value)
        if os.read(ack, 2) != b"ok":
            os._exit(3)

    audit = loop._diagnose(session, question, fake, fake is None, provider.CAP_MICRO_CNY,
                           arm=arm, gate=gate)
    _send(pipe, "result", audit)


def _selection(text: str) -> dict:
    """Untrusted claims stay local. No free-form reply in the journal."""
    saved = dict(sha256=sha256(text.encode()).hexdigest(), claim=bool(text.strip()), refs=[])
    if len(text) > 8192 or provider.wire_unsafe(text.encode()):
        return saved
    try:
        obj = provider.strict_json(text)
    except provider.Rejected:
        return saved
    for key, allowed in (("possible_causes", HYPOTHESES), ("recommendations", TIPS)):
        values = obj.get(key)
        if type(values) is list:
            saved[key] = [v for v in values[:8] if type(v) is str and v in allowed]
    picks = obj.get("facts")
    if obj == {"facts": [], "possible_causes": [], "recommendations": []}:
        saved["claim"] = False
    if isinstance(picks, list) and len(picks) <= 20:
        facts = []
        for item in picks:
            if type(item) is not dict:
                continue
            ref = item.get("evidence_id")
            if type(ref) is str and score.REF.fullmatch(ref) and ref not in saved["refs"]:
                saved["refs"].append(ref)
            metric = item.get("metric")
            if type(metric) is str and metric in _METRICS:
                facts.append({"metric": metric, "ref": ref if ref in saved["refs"] else None})
        saved["facts"] = facts
    return saved


_METRICS = {metric for _, metrics in SLOTS.values() for metric in metrics}


class _Run:
    def __init__(self, root: Path, key: str, arm: str, budget: p.Budget, mode: str,
                 expected: bytes):
        self.root, self.budget, self.expected = root, budget, expected
        self.name = key + arm
        self.events: list[dict] = []
        self.mode = mode
        self.usage: list = []
        self.tools = 0
        self.selection: dict = {}
        self.audit: dict = {}
        self.start = time.monotonic_ns()
        self.end = self.start + (p.REQUEST_NS if arm == "A" else p.RUN_NS)
        budget.start(key, arm)
        self.log("start", dataset=p.DIGEST, cap=budget.cap)

    def log(self, event: str, **fields) -> None:
        entry = dict(event=event, mode=self.mode, slot=self.name, **fields)
        _write(self.root / f"{self.name}.{len(self.events):02}.json", entry)
        self.events.append(entry)

    def remaining(self) -> float:
        deadline = min(self.end, self.budget.deadline) if self.budget.waiting else self.end
        left = deadline - time.monotonic_ns()
        if left <= 0:
            raise TimeoutError
        return left / 1e9

    def handle(self, event: str, value) -> bool:
        b = self.budget
        if event == "request":
            raw = value.encode("ascii")
            require(not provider.wire_unsafe(raw), "unsafe request")
            if not self.usage:
                require(raw == self.expected, "wire mismatch")
            if b.can_call:
                b.tool_done()
            if self.mode == "live":
                require(_LIVE_GRANT is not None and time.time_ns() < _LIVE_GRANT[2], "expired")
            b.request(len(raw))
            self.usage.append(None)
            self.log("reserved", reserve=b.reserve, total=b.cost, body_sha256=sha256(raw).hexdigest(),
                     request=provider.decode(raw))
        elif event == "response":
            model, usage, tool = value
            if model != p.MODEL:
                self.log("model_drift", returned_digest=sha256(model.encode()).hexdigest())
            try:
                b.response(model, usage["input_tokens"], usage["output_tokens"], tool=tool)
            finally:
                # A forbidden call can still have a valid billable model response.
                if not b.waiting:
                    self.usage[-1] = [usage["input_tokens"], usage["output_tokens"]]
            self.tools += int(tool)
            self.log("usage", model=model, counts=self.usage[-1], tool=tool, total=b.cost)
        elif event == "selection":
            self.selection = _selection(value)
            self.log("selection", selection=self.selection)
        elif event == "result":
            expected_mode = "fake" if self.mode == "offline" else "live"
            require(value["mode"] == expected_mode and not provider.wire_unsafe(provider.encode(value)),
                    "invalid receipt")
            self.audit = value
            return True
        else:
            raise ValueError("protocol")
        return False

    def supervise(self, session: DiagnosticSession, question: str, fake: provider.Transport | None) -> None:
        parent = os.getpid()
        require((fake is None) == (self.mode == "live"), "mixed provider")
        reader, writer = os.pipe()
        try:
            ack, release = os.pipe()
        except BaseException:
            os.close(reader)
            os.close(writer)
            raise

        def receive(size: int) -> bytes:
            data = bytearray()
            while len(data) < size:
                if not select.select([reader], [], [], self.remaining())[0]:
                    raise TimeoutError
                part = os.read(reader, size - len(data))
                if not part:
                    raise ChildProcessError
                data.extend(part)
            return bytes(data)

        try:
            try:
                pid = os.fork()
            except BaseException:
                os.close(reader)
                os.close(release)
                raise
            if pid == 0:
                try:
                    os.close(reader)
                    os.close(release)
                    _child(writer, ack, parent, session, question, self.budget.arm, fake)
                    os._exit(0)
                except BaseException:
                    os._exit(4)
        finally:
            os.close(writer)
            os.close(ack)
        reaped = False
        try:
            while True:
                size = int.from_bytes(receive(4), "big")
                require(0 < size < _LIMIT, "IPC size")
                msg = provider.decode(receive(size))
                self.remaining()
                if self.handle(msg["event"], msg["value"]):
                    break
                self.remaining()
                if self.mode == "live":
                    require(_LIVE_GRANT is not None and time.time_ns() < _LIVE_GRANT[2], "expired")
                os.write(release, b"ok")
            while True:
                left = self.remaining()
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    reaped = True
                    require(status == 0, "worker exit")
                    break
                time.sleep(min(left, 0.002))
        finally:
            os.close(reader)
            os.close(release)
            # Own unreaped child only. No PID reuse before waitpid.
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def _has_claim(self) -> bool | None:
        """Absence requires positive evidence. Rejection can precede either gate."""
        if self.selection:
            return self.selection["claim"]
        if not self.usage:
            return False  # no reservation, hence no transport
        # A completed tool round is not a diagnostic answer. Only discount
        # the last reservation if the worker confirms no response arrived.
        tools = sum(e["event"] == "usage" and e["tool"] for e in self.events)
        if tools == len(self.usage):
            return False
        if (self.audit.get("error") in ("transport", "timeout")
                and tools + 1 == len(self.usage)
                and len(self.audit["http_status"]) == tools):
            return False
        return None

    def finish(self, failure: str | None) -> dict:
        b, audit = self.budget, self.audit
        elapsed = (time.monotonic_ns() - self.start) // 1_000_000
        if failure is None and time.monotonic_ns() >= self.end:
            failure = "timeout"
        if failure is None and audit.get("status") != "PASS":
            code = audit.get("error")
            if code == "timeout":
                failure = "timeout"
            elif code in ("transport", "rate_limited", "http", "unavailable"):
                failure = "request_failed"
            elif code in ("missing_key", "approval_required"):
                failure = "unavailable"
            elif code in ("cost_budget", "round_limit", "output_budget", "request_size"):
                failure = "budget"
            elif code in ("unsafe_request", "unsafe_question", "audit_unsafe", "key_safety",
                          "unsafe_tool_output", "unsafe_report", "unsafe_reasoning"):
                failure = "safety"
            elif self.selection and not self.selection["refs"]:
                failure = "missing_reference" if self.selection["claim"] else "invalid_output"
            elif audit.get("error_detail") == "goal_evidence_mismatch":
                failure = "invalid_reference"
            else:
                failure = "invalid_output"
        if b.waiting or None in self.usage:
            b.stop("unknown usage")
        if failure in {"budget", "timeout", "safety", "unavailable", "interrupted"}:
            b.stop(failure)
        if b.active and failure:
            b.stop(failure)
        if failure is None:
            require(not b.active and audit["requests"] == len(self.usage)
                    and audit["attempts"] == self.tools and audit["model"] == p.MODEL, "receipt")
            report = audit["report"]
            state = ("abstained" if report["finding"] == "No RTT sample is available for this flow."
                     else "answered")
            refs = report["evidence_ids"]
        else:
            state = failure
            refs = self.selection.get("refs", [])
        result = dict(mode=self.mode, state=state, elapsed_ms=elapsed, usage=self.usage,
                      tools=self.tools, tool_errors=self.tools-audit.get("tool_calls", 0),
                      refs=refs, has_claim=self._has_claim())
        result["artifact"] = _write(self.root / (self.name + ".artifact.json"),
                                    dict(events=self.events, audit=audit, stop=b.stopped, result=result))
        return result


def run(root: Path, *, fake_factory: Callable | None = None, cap: int = p.MAX_COST,
        approved: bool = False) -> dict:
    """One campaign, never resumes a directory. A missing factory cannot imply approval."""
    if fake_factory is None:
        require(approved is True and _LIVE_GRANT is not None
                and _LIVE_GRANT[:2] == (p.DIGEST, cap) and time.time_ns() < _LIVE_GRANT[2],
                "live not authorized")
        mode = "live"
    else:
        require(not approved and callable(fake_factory), "mixed provider")
        mode = "offline"
    require(len(os.listdir("/proc/self/task")) == 1 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "single threaded process with normal child ownership required")
    require((provider.MODEL, provider.MAX_BODY, provider.MAX_OUTPUT_TOKENS, provider.INPUT_RATE,
             provider.OUTPUT_RATE, provider.OVERHEAD_BYTES, provider.MAX_ROUNDS) ==
            (p.MODEL, p.BODY, p.OUTPUT, p.INPUT_RATE, p.OUTPUT_RATE, p.OVERHEAD, p.ROUNDS),
            "provider drift")
    from .samples import prepare
    budget = p.Budget(cap)
    doc = score.ledger(mode)
    root.mkdir(mode=0o700)
    _sync(root.parent)
    _write(root / "00.json", doc)
    for index, (key, case) in enumerate(p.cases().items()):
        with TemporaryDirectory() as folder:
            session = prepare(key, Path(folder) / "input")
        try:
            question = case["question"]
            initial = provider._Initial(session)
            for slot, arm in budget.schedule[2*index:2*index+2]:
                require(slot == key, "schedule drift")
                expected = provider.request(question, [], arm == "A", initial=initial)
                fake = None if mode == "live" else fake_factory(key, arm)
                require(mode == "live" or callable(fake), "missing mock")
                worker = _Run(root, key, arm, budget, mode, expected)
                failure = None
                try:
                    worker.supervise(session, question, fake)
                except TimeoutError:
                    failure = "timeout"
                except (ChildProcessError, KeyboardInterrupt):
                    failure = "interrupted"
                except (ValueError, provider.Rejected, OSError):
                    failure = "budget" if "budget" in budget.stopped else "safety"
                result = worker.finish(failure)
                doc["rows"][budget.cursor-1]["result"] = result
                score.summarize(doc, "owner", root=root)
                _write(root / f"{budget.cursor:02}.json", doc)
                if budget.stopped:
                    return doc
        finally:
            session.close()
    return doc


def checkpoint(root: Path) -> tuple[dict, str | None]:
    """Read only. A started slot without a committed snapshot is indeterminate."""
    def read(path: Path) -> dict:
        return json.loads(path.read_bytes(), object_pairs_hook=score.unique)

    doc = read(root / "00.json")
    require(doc == score.ledger(doc["mode"]), "initial ledger")
    for i, (key, arm) in enumerate(p.plan(), 1):
        name = key + arm
        path = root / f"{i:02}.json"
        if not path.exists():
            require(not any((root / f"{later:02}.json").exists() for later in range(i+1, 25)),
                    "missing checkpoint")
            return doc, name if any(root.glob(name + ".*")) else None
        snapshot = read(path)
        score.summarize(snapshot, "owner", root=root)
        row = doc["rows"][i-1]
        result = snapshot["rows"][i-1]["result"]
        row["result"] = result
        require(doc == snapshot and result is not None, "snapshot drift")
        artifact = root / (name + ".artifact.json")
        require(sha256(artifact.read_bytes()).hexdigest() == result["artifact"], "artifact drift")
        data = read(artifact)
        origin = data["audit"].get("mode")
        require(origin is None or origin == ("fake" if doc["mode"] == "offline" else "live"),
                "origin mismatch")
        require(data["result"] == {k:v for k,v in result.items() if k != "artifact"}
                and data["events"], "receipt mismatch")
        for n, event in enumerate(data["events"]):
            require(event["mode"] == doc["mode"] and event["slot"] == name
                    and read(root / f"{name}.{n:02}.json") == event, "journal mismatch")
        if data["stop"]:
            require(not (root / f"{i+1:02}.json").exists(), "continued after stop")
    return doc, None

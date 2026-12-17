"""S7.1 fixed paired schedule and serial accounting."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from time import monotonic_ns

DIGEST = "86f1bea2336fd29ce4dc38c3aca242ff1502c5f9582179b0c3e64e9c12705a50"
MODEL = "deepseek-flash"
ROUNDS, TOOLS = 6, 5
BODY, OVERHEAD, OUTPUT = 65536, 4096, 2048
INPUT_RATE, OUTPUT_RATE = 2, 8
MAX_REQUESTS, MAX_TOOLS = 84, 60
MAX_COST = MAX_REQUESTS * ((BODY + OVERHEAD) * INPUT_RATE + OUTPUT * OUTPUT_RATE)
REQUEST_NS, RUN_NS = 30_000_000_000, 120_000_000_000


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise ValueError(reason)


def cases(*, historical: bool = False) -> dict[str, dict]:
    raw = Path(__file__).with_name("cases.json").read_bytes()
    require(sha256(raw).hexdigest() == DIGEST, "dataset drift")
    gate = "history_only" if historical else "paired"
    return {c["id"]: c for c in json.loads(raw) if c["gate"] == gate}


def plan() -> list[tuple[str, str]]:
    return [(key, arm) for i, key in enumerate(cases()) for arm in ("AB" if i % 2 == 0 else "BA")]


def bounded(n: int, limit: int) -> bool:
    return type(n) is int and 0 <= n <= limit


class Budget:
    """Serial parent-side gate. Stops latch. No implicit retry or authorization."""

    def __init__(self, cap: int = MAX_COST, *, clock=monotonic_ns):
        require(bounded(cap, MAX_COST), "cap")
        self.clock = clock
        self.cap = cap
        self.stopped = ""
        self.requests = self.tools = self.cost = 0
        self.inputs = self.outputs = 0
        self.schedule = plan()
        self.cursor = 0
        self.active = self.waiting = self.can_call = False

    def guard(self, ok: bool, reason: str) -> None:
        if not ok or self.stopped:
            self.stopped = self.stopped or reason
            raise ValueError(self.stopped)

    def start(self, key: str, arm: str) -> None:
        self.guard(not self.active and self.cursor < len(self.schedule)
                   and self.schedule[self.cursor] == (key, arm), "duplicate or out of order")
        self.cursor += 1
        self.active = True
        self.arm = arm
        self.start_ns = self.clock()
        self.count = self.spent = 0

    def check_time(self) -> int:
        self.guard(self.active, "inactive")
        now = self.clock()
        self.guard(0 <= now - self.start_ns < RUN_NS, "timeout")
        return now

    def request(self, size: int) -> int:
        now = self.check_time()
        self.guard(not self.waiting and not self.can_call and bounded(size, BODY) and size > 0,
                   "request state")
        self.guard(self.requests < MAX_REQUESTS and self.count < (1 if self.arm == "A" else ROUNDS),
                   "request budget")
        self.reserve = (size + OVERHEAD) * INPUT_RATE + OUTPUT * OUTPUT_RATE
        self.guard(self.cost + self.reserve <= self.cap and self.spent + self.reserve <= 2_000_000,
                   "cost budget")
        self.cost += self.reserve
        self.count += 1
        self.requests += 1
        self.waiting = True
        self.deadline = min(self.start_ns + RUN_NS, now + REQUEST_NS)
        return self.deadline - now

    def response(self, model: str, incoming: int, outgoing: int, *, tool: bool) -> None:
        now = self.check_time()
        self.guard(self.waiting and now < self.deadline, "timeout")
        self.guard(model == MODEL, "model drift")
        self.guard(bounded(incoming, BODY + OVERHEAD) and bounded(outgoing, OUTPUT)
                   and incoming > 0 and outgoing > 0, "usage unknown or over limit")
        actual = incoming * INPUT_RATE + outgoing * OUTPUT_RATE
        self.guard(actual <= self.reserve, "reservation exceeded")
        self.spent += actual
        self.cost += actual - self.reserve
        self.inputs += incoming
        self.outputs += outgoing
        self.waiting = False
        self.guard(type(tool) is bool, "tool flag")
        if tool:
            self.guard(self.arm == "B" and self.count < ROUNDS and self.tools < MAX_TOOLS,
                       "tool forbidden")
            self.tools += 1
            self.can_call = True
        else:
            self.active = False

    def tool_done(self) -> None:
        self.check_time()
        self.guard(self.can_call, "unexpected tool")
        self.can_call = False

    def stop(self, reason: str) -> None:
        self.stopped = self.stopped or reason or "stopped"

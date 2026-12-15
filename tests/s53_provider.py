"""Explicitly marked offline fake DeepSeek provider. Never opens a socket."""
from __future__ import annotations

import json
from typing import Any, Callable

MODEL = "deepseek-flash"
Record = dict[str, Any]


def envelope(output: list[Record], response_id: str, *, usage: tuple[int, int] = (100, 20),
             **extra: Any) -> bytes:
    doc: Record = {"id": response_id, "object": "response", "created_at": 1700000000,
                   "model": MODEL, "status": "completed", "store": False,
                   "reasoning": {"effort": "none"}, "output": output,
                   "usage": {"input_tokens": usage[0], "output_tokens": usage[1],
                             "total_tokens": usage[0] + usage[1]}}
    doc.update(extra)
    return json.dumps(doc, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def call(name: str, arguments: Record, call_id: str, **extra: Any) -> Record:
    item: Record = {"type": "function_call", "id": "item_" + call_id, "call_id": call_id,
                    "name": name, "status": "completed",
                    "arguments": json.dumps(arguments, separators=(",", ":"), sort_keys=True)}
    item.update(extra)
    return item


def raw_call(name: str, arguments: str, call_id: str, **extra: Any) -> Record:
    """Verbatim argument text, for malformed-wire cases."""
    item: Record = {"type": "function_call", "id": "item_" + call_id, "call_id": call_id,
                    "name": name, "status": "completed", "arguments": arguments}
    item.update(extra)
    return item


def message(text: str, item_id: str = "item_message") -> Record:
    return {"type": "message", "id": item_id, "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text}]}


def report_text(finding: str, evidence_ids: list[str], causes: list[str] | None = None,
                confidence: str = "high", limitations: list[str] | None = None,
                recommendations: list[str] | None = None) -> str:
    return json.dumps({"finding": finding, "evidence_ids": evidence_ids,
                       "possible_causes": causes or [], "confidence": confidence,
                       "limitations": limitations or [],
                       "recommendations": recommendations or []},
                      separators=(",", ":"), ensure_ascii=True)


def pairs(wire: Record) -> list[tuple[str, Record]]:
    """Recover (tool, delivered document) from the rebuilt whitelist request only."""
    names = {i["call_id"]: i["name"] for i in wire["input"] if i.get("type") == "function_call"}
    return [(names[i["call_id"]], json.loads(i["output"]))
            for i in wire["input"] if i.get("type") == "function_call_output"]


def summarize(docs: list[Record], finding: str, **kwargs: Any) -> str:
    evidence: list[str] = []
    for doc in docs:
        for alias in doc["evidence_ids"]:
            if alias not in evidence and len(evidence) < 20:
                evidence.append(alias)
    cited = set(evidence)
    limits: set[str] = set()
    for doc in docs:
        if cited.intersection(doc["evidence_ids"]) or doc["status"] != "ok":
            limits.update(doc["limitations"])
    kwargs.setdefault("limitations", sorted(limits))
    return report_text(finding, evidence, **kwargs)


class Fake:
    """Offline transport. ``decide`` sees only what the loop actually put on the wire."""

    def __init__(self, decide: Callable[[list, Record, int], Any], *,
                 usage: tuple[int, int] = (100, 20), status: int = 200) -> None:
        self.decide = decide
        self.usage = usage
        self.status = status
        self.bodies: list[bytes] = []
        self.wires: list[Record] = []
        self.windows: list[float] = []

    def __call__(self, body: bytes, window: float) -> tuple[int, bytes]:
        self.bodies.append(body)
        wire = json.loads(body)
        self.wires.append(wire)
        self.windows.append(window)
        outputs = [doc for _, doc in pairs(wire)]
        item = self.decide(outputs, wire, len(self.bodies))
        output = item if isinstance(item, list) else [item]
        return self.status, envelope(output, "resp_%d" % len(self.bodies), usage=self.usage)


class Explorer:
    """Data-driven selection: the next tool depends on what the local tools returned."""

    def __init__(self, *, connections: bool = True) -> None:
        self.connections = connections
        self.docs: list[Record] = []

    def __call__(self, outputs: list[Record], wire: Record, n: int) -> Record:
        history = pairs(wire)
        self.docs = [doc for _, doc in history]
        done = [name for name, _ in history]
        tag = "call_%d" % n
        if not history:
            return call("get_flow_stats", {"flow_id": None, "limit": 3}, tag)
        rows = self.docs[0]["data"]["rows"]
        tcp = [row["flow"] for row in rows if row["protocol"] == 6]
        flow = tcp[0] if tcp else None
        if flow and "analyze_tcp" not in done:
            return call("analyze_tcp", {"flow_id": flow}, tag)
        if "analyze_tcp" in done:
            doc = next(d for name, d in history if name == "analyze_tcp")
            counts = doc["data"]["rows"][0]["counts"] if doc["data"]["rows"] else {}
            retx = bool(counts.get("suspected_retransmission"))
            if retx and "inspect_packets" not in done:
                signals = doc["data"]["rows"][0].get("signals", {}).get("rows", [])
                packets = list(dict.fromkeys(p for signal in signals for p in signal["packets"]))[:20]
                if packets:
                    return call("inspect_packets", {"evidence_ids": packets}, tag)
            if not retx and flow and "analyze_rtt" not in done:
                return call("analyze_rtt", {"flow_id": flow}, tag)
        if self.connections and "analyze_connections" not in done:
            return call("analyze_connections", {"flow_id": None}, tag)
        if flow and "analyze_rtt" not in done:
            return call("analyze_rtt", {"flow_id": flow}, tag)
        total = self.docs[0]["data"]["total"]
        return message(summarize(self.docs, "The capture contains %d flows." % total))
"""DeepSeek Responses adapter, tool schemas and wire checks for the S5.3 loop."""
from __future__ import annotations

import json
import re
from typing import Any, Callable

from .live import LINKS
from .report_contract import instructions
from .s51_poc import (INPUT_RATE, MODEL, OUTPUT_RATE, Rejected, decode, encode,
                      identifier, require)
from .session import INTENTS, NAMES, DiagnosticSession

MAX_ROUNDS = 6
MAX_ATTEMPTS = 12
MAX_QUESTION = 2048
MAX_ARGUMENTS = 2048
MAX_BODY = 64 * 1024
MAX_REPLY = 128 * 1024
MAX_OUTPUT_TOKENS = 2048
REQUEST_SECONDS = 30.0
TOTAL_SECONDS = 120.0
CAP_MICRO_CNY = 2_000_000
OVERHEAD_BYTES = 4096
ABSOLUTE_NS = 10**15

Record = dict[str, Any]
Transport = Callable[[bytes, float], tuple[int, bytes]]

_IP = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(rb"(?i)(?:\b[0-9a-f]{1,4}:){2,}[0-9a-f]{0,4}\b|::")
_MAC = re.compile(rb"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_CLOCK = re.compile(rb"\b\d{4}-\d{2}-\d{2}\b|\b\d{2}:\d{2}:\d{2}\b")
_KEYISH = re.compile(rb"(?i)\bsk-[A-Za-z0-9_-]{8,}|-----BEGIN"
                     rb"|\b(?:bearer|basic)\s+[A-Za-z0-9._=+/-]{6,}"
                     rb"|\b(?:authorization|authentication|api[_-]?key|access[_-]?key|secret"
                     rb"|password|passwd|credential|token|cookie)\s*[:=]")
_PATH = re.compile(rb"\.\./|\.\.\\|[A-Za-z]:\\"
                   rb"|/(?:[A-Za-z0-9_.-]+/)+|/[A-Za-z0-9_.-]*\.[A-Za-z0-9]{1,8}\b"
                   rb"|\.(?:pcap|pcapng|cap)\b")
_PORT = re.compile(rb"(?i)\b(?:port|sport|dport)\s*[:=#]?\s*\d{1,5}\b"
                   rb"|\b\d{1,5}\s*(?:/tcp|/udp|port)\b|\b(?:tcp|udp)\s*[:/]\s*\d{1,5}\b")
_MARK = re.compile(rb"(?i)canary|do-not-send|credential|passwd")
_BIG = re.compile(rb"\b\d{10,}\b")
_EPOCH = re.compile(rb"\b\d{13,}\b")
_ALIAS = re.compile(r"\b(?:pkt|sum|cfg|flow|ip|port)_[A-Za-z0-9_-]{16}(?![A-Za-z0-9_-])")
_LEAK = (_IP, _IPV6, _MAC, _CLOCK, _KEYISH, _PATH, _MARK, _PORT)
_WIRE_LEAK = _LEAK + (_EPOCH,)

CONTRACT = instructions("diagnose")


def _object(pairs: list) -> Record:
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate_key")
    return obj


def strict_json(raw: str, code: str = "invalid_json") -> Record:
    def number(_: str) -> Any:
        raise Rejected(code)

    try:
        obj = json.loads(raw, object_pairs_hook=_object, parse_float=number, parse_constant=number)
    except (ValueError, RecursionError):
        raise Rejected(code) from None
    require(isinstance(obj, dict), code)
    return obj


def _integers(node: Any) -> bool:
    if type(node) is int:
        return node >= ABSOLUTE_NS or node <= -ABSOLUTE_NS
    if type(node) is dict:
        return any(_integers(v) for v in node.values())
    if type(node) is list:
        return any(_integers(v) for v in node)
    return False


_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGEST_FIELDS = frozenset({"sha256", "wire_sha256"})


def _text_leak(text: str) -> bool:
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return any(pattern.search(data) for pattern in _LEAK)


def _walk(node: Any, key: str | None = None):
    """Yield every decoded key, string and number, descending into nested JSON text."""
    if type(node) is dict:
        for name, value in node.items():
            yield key, name
            yield from _walk(value, name)
    elif type(node) is list:
        for value in node:
            yield from _walk(value, key)
    elif type(node) is str:
        yield key, node
        stripped = node.strip()
        if stripped.startswith("{"):
            try:
                nested = decode(stripped)
            except Rejected:
                return
            yield from _walk(nested, key)
    elif type(node) in (int, float):
        yield key, node


def wire_unsafe(data: bytes) -> bool:
    """Decoded-field gate first, then the whole-body byte gate as defence in depth."""
    try:
        doc = decode(data)
    except Rejected:
        return any(pattern.search(data) for pattern in _WIRE_LEAK)
    digests: list[bytes] = []
    for key, value in _walk(doc):
        if type(value) is int:
            if value >= ABSOLUTE_NS or value <= -ABSOLUTE_NS:
                return True
            continue
        if type(value) is float:
            return True
        if _HEX64.fullmatch(value):
            # A digest is admissible only at a field whose meaning and source are local.
            if key not in _DIGEST_FIELDS:
                return True
            digests.append(value.encode("ascii"))
            continue
        if _text_leak(value):
            return True
    scanned = data
    for digest in digests:
        scanned = scanned.replace(digest, b"")
    return any(pattern.search(scanned) for pattern in _WIRE_LEAK)


def text_unsafe(text: str, numbers: bool = False) -> bool:
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    if any(pattern.search(data) for pattern in _LEAK):
        return True
    return bool(numbers and _BIG.search(data))


_PUNCT = ".,;:!?'\"()[]{}、。，；：！？（）【】《》…—·"
_CJK = re.compile(r"[\u2e80-\u9fff\uf900-\ufaff\uff00-\uffef\u3000-\u303f]")
# Closed diagnostic vocabulary. The projection emits only these words, tool names,
# bounded numbers, link ids and already published aliases; anything else is refused.
_WORDS = frozenset("""
a an the this that these those of for and or to in on at is are was were be been being
what which how many much does do did can could should would will may might must
first second third one two three four five six seven eight nine ten
use using with without up down out over under again once then than so as by from
diagnose diagnostic diagnosis report summarize summary inspect compare analyze analysis
capture captured packet packets flow flows stream streams connection connections instance instances
tcp udp icmp ip link links lab realtime quality qualified unqualified unknown
rtt delay latency jitter loss losses retransmission retransmissions duplicate ack acknowledgements
handshake syn fin reset rst close closed open complete partial ambiguous midstream
bytes byte count counts number minimum maximum mean median unit units ns us ms ppm
direction directions a_to_b b_to_a evidence alias aliases sample samples window windows
support supports supported contain contains contained show shows showed observed observation observations
state states status limit limits total several empty no not none all any each every
json required necessary available unavailable insufficient truncated expired
sender receiver path network host server client peer
""".split())
_METRIC = (("rtt", "analyze_rtt"), ("handshake", "analyze_tcp"), ("retransmission", "analyze_tcp"),
           ("reset", "analyze_tcp"), ("rst", "analyze_tcp"), ("tcp", "analyze_tcp"),
           ("packet", "inspect_packets"), ("byte", "inspect_packets"),
           ("link", "compare_links"), ("qualified", "compare_links"),
           ("connection", "analyze_connections"), ("instance", "analyze_connections"),
           ("flow", "get_flow_stats"))
# Closed, intent-scoped diagnostic goal vocabulary. The projection keeps the requested
# metric and object selection as bounded whitelist labels so the local report gate can
# check the answer; the raw wording still never leaves. No general NLU is implied.
_GOAL_METRICS = {
    "analyze_rtt": {"minimum": "rtt_min", "maximum": "rtt_max", "mean": "rtt_mean",
                    "count": "rtt_count", "counts": "rtt_count", "number": "rtt_count",
                    "sample": "rtt_count", "samples": "rtt_count"},
    "analyze_tcp": {"handshake": "handshake", "close": "close", "closed": "close",
                    "reset": "reset", "rst": "reset", "retransmission": "retransmission",
                    "retransmissions": "retransmission", "state": "tcp_state",
                    "status": "tcp_state"},
    "compare_links": {"qualified": "link_quality", "quality": "link_quality",
                      "loss": "link_loss", "state": "link_quality", "status": "link_quality"},
    "analyze_connections": {"instance": "instances", "instances": "instances",
                            "connection": "connections", "connections": "connections",
                            "handshake": "handshake", "close": "close", "closed": "close",
                            "reset": "reset", "rst": "reset"},
    "get_flow_stats": {"flow": "total", "flows": "total", "packet": "packets",
                       "packets": "packets", "byte": "bytes", "bytes": "bytes",
                       "direction": "direction", "directions": "direction"},
    "inspect_packets": {"packet": "packets", "packets": "packets", "byte": "bytes",
                        "bytes": "bytes", "direction": "direction", "directions": "direction"},
}
_ORDINAL = {"first": 1, "second": 2, "third": 3}
_PROTOCOL = frozenset({"tcp", "udp", "icmp"})


def _project_cjk(text: str) -> Record:
    """The accepted S5.2 intent grammar: one intent phrase plus its allowed arguments."""
    intent, *parts = text.split(" ")
    require(intent in INTENTS, "unsupported_question")
    name = INTENTS[intent]
    conditions: Record = {}
    if name == "compare_links":
        require(parts and all(p in LINKS for p in parts) and len(set(parts)) == len(parts),
                "unsupported_question")
        conditions = {"profile": "realtime-lab", "link_ids": parts}
    elif name == "inspect_packets":
        require(parts and len(parts) <= 20 and len(set(parts)) == len(parts)
                and all(p.startswith("pkt_") and _ALIAS.fullmatch(p) for p in parts),
                "unsupported_question")
        conditions = {"evidence_ids": parts}
    else:
        if name == "get_flow_stats":
            require(parts and parts[0].isdigit() and 1 <= int(parts[0]) <= 20,
                    "unsupported_question")
            conditions["limit"] = int(parts.pop(0))
        require(len(parts) <= 1, "unsupported_question")
        if parts:
            require(parts[0].startswith("flow_") and _ALIAS.fullmatch(parts[0]),
                    "unsupported_question")
            conditions["flow_id"] = parts[0]
    return {"intent": name, "conditions": conditions}


def _project_en(text: str) -> Record:
    tokens = [t for t in (raw.strip(_PUNCT) for raw in text.split()) if t]
    require(tokens, "unsupported_question")
    intent: str | None = None
    flows: list[str] = []
    packets: list[str] = []
    refs: list[str] = []
    links: list[str] = []
    words: list[str] = []
    limit: int | None = None
    for index, token in enumerate(tokens):
        if _ALIAS.fullmatch(token):
            # Published anonymous references keep their exact case; ip_/port_ are never allowed.
            if token.startswith("flow_"):
                flows.append(token)
            elif token.startswith("pkt_"):
                packets.append(token)
            elif token.startswith(("sum_", "cfg_")):
                refs.append(token)
            else:
                raise Rejected("unsupported_question")
            continue
        lowered = token.lower()
        if token in LINKS:
            links.append(token)
            continue
        words.append(lowered)
        if lowered in NAMES:
            require(intent in (None, lowered), "unsupported_question")
            intent = lowered
        elif lowered.isdigit():
            value = int(lowered)
            require(value <= 20, "unsupported_question")
            if index and tokens[index - 1].strip(_PUNCT).lower() == "limit":
                require(1 <= value <= 20, "unsupported_question")
                require(limit is None, "unsupported_question")
                limit = value
            else:
                # Only existing bounded overview phrases admit non-limit numerals.
                # A numeric object label such as "flow 2" is not a session alias.
                require(index and tokens[index - 1].lower() in ("first", "to")
                        and index + 1 < len(tokens)
                        and tokens[index + 1].strip(_PUNCT).lower() in ("flows", "packets"),
                        "unsupported_question")
        else:
            require(lowered in _WORDS, "unsupported_question")
    # In a flow measurement, "flow" denotes the object; "TCP" may just filter it.
    terms = set(words)
    flow_measure = bool(terms & {"packet", "packets", "byte", "bytes"}) and (
        bool(terms & {"flow", "flows"}) or bool(flows))
    if intent is None and "rtt" in terms:
        intent = "analyze_rtt"
    if intent is None and flow_measure and not terms & {"inspect", "connection", "connections"}:
        intent = "get_flow_stats"
    if intent is None:
        for word in words:
            stem = word[:-1] if word.endswith("s") else word
            intent = next((name for key, name in _METRIC if word == key or stem == key), None)
            if intent is not None:
                break
    intent = intent or "diagnose"
    conditions: Record = {}
    if intent == "compare_links" and links:
        require(len(set(links)) == len(links), "unsupported_question")
        conditions = {"profile": "realtime-lab", "link_ids": links}
    elif intent == "inspect_packets" and packets:
        require(len(packets) <= 20 and len(set(packets)) == len(packets), "unsupported_question")
        conditions = {"evidence_ids": packets}
    elif intent in ("get_flow_stats", "analyze_tcp", "analyze_rtt", "analyze_connections"):
        if limit is not None and intent == "get_flow_stats":
            conditions["limit"] = limit
        if flows:
            require(len(flows) == 1, "unsupported_question")
            conditions["flow_id"] = flows[0]
    require(not flows or "flow_id" in conditions, "unsupported_question")
    require(not packets or "evidence_ids" in conditions, "unsupported_question")
    require(not links or "link_ids" in conditions, "unsupported_question")
    if "once" in terms:
        require(intent != "diagnose", "unsupported_question")
        conditions["once"] = True
    if refs:
        require(len(set(refs)) == len(refs), "unsupported_question")
        conditions["references"] = refs
    metric_map = _GOAL_METRICS.get(intent, {})
    metrics = {metric_map[word] for word in words if word in metric_map}
    if intent == "get_flow_stats" and metrics - {"total"}:
        # A flow is the subject of a per-flow measurement. Don't silently drop
        # a simultaneous request for a capture-wide count.
        require(not re.search(r"\bflows? (count|and)\b|\b(count of|many) flows\b",
                              " ".join(words)), "unsupported_question")
        metrics.discard("total")
    if intent == "inspect_packets" and metrics - {"packets"}:
        metrics.discard("packets")
    if intent == "analyze_connections" and metrics - {"connections"}:
        metrics.discard("connections")
    if intent == "compare_links" and not links and terms & {"three", "all"}:
        conditions["link_ids"] = list(LINKS)
    require("rtt" not in terms or intent == "analyze_rtt", "unsupported_question")
    if intent == "analyze_rtt":
        require(not any(word.isdigit() for word in words), "unsupported_question")
        require(not terms & {"median", "ms", "us", "udp", "icmp", "packet", "packets",
                             "byte", "bytes", "handshake", "loss", "direction"}, "unsupported_question")
    directions = terms & {"a_to_b", "b_to_a"}
    if directions:
        require(len(directions) == 1 and intent in ("get_flow_stats", "inspect_packets"),
                "unsupported_question")
        conditions["direction"] = directions.pop()
    if metrics:
        conditions["metrics"] = sorted(metrics)
    select: Record = {}
    if intent == "get_flow_stats" and "that" in terms and not flows:
        require(limit == 1, "unsupported_question")
        select["ordinal"] = 1
    for word in words:
        if word in _ORDINAL:
            require("ordinal" not in select, "unsupported_question")
            select["ordinal"] = _ORDINAL[word]
        elif word in _PROTOCOL:
            require(select.get("protocol", word) == word, "unsupported_question")
            select["protocol"] = word
    if select:
        conditions["select"] = select
    return {"intent": intent, "conditions": conditions}


def project_question(text: str) -> Record:
    """Local projection: the raw wording never leaves, only the minimal diagnostic intent."""
    require(type(text) is str and text, "unsupported_question")
    return _project_cjk(text) if _CJK.search(text) else _project_en(text)


def render_question(text: str) -> str:
    return canonical(project_question(text))


def check_question(text: str, published: frozenset[str] = frozenset(), *,
                   session: DiagnosticSession | None = None) -> str:
    require(type(text) is str and 0 < len(text) <= MAX_QUESTION, "question")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise Rejected("question") from None
    require(len(data) <= MAX_QUESTION, "question")
    require(not any(ord(c) < 32 or ord(c) == 127 for c in text), "question")
    require(not text_unsafe(text, numbers=True), "unsafe_question")
    for alias in _ALIAS.findall(text):
        if alias in published:
            continue
        require(session is not None, "unknown_reference")
        try:
            # Only the session can establish prior delivery. Never send a raw alias on trust.
            if alias.startswith("flow_"):
                session.question("查看流量 1 " + alias)
            elif alias.startswith("pkt_"):
                session.resolve(alias, "pkt")
            else:
                raise Rejected("unknown_reference")
        except (ValueError, TypeError):
            raise Rejected("unknown_reference") from None
    project_question(text)
    return text


def _function(name: str, description: str, properties: dict, required: list[str]) -> Record:
    return {"type": "function", "name": name, "description": description,
            "parameters": {"type": "object", "additionalProperties": False,
                           "properties": properties, "required": required}}


_NULLABLE_FLOW = {"type": ["string", "null"]}
_FLOW = {"type": "string"}
SCHEMAS = [
    _function("get_flow_stats",
              "Read flow aliases, anonymized endpoints, protocol, per-direction counts and bytes.",
              {"flow_id": _NULLABLE_FLOW, "limit": {"type": "integer", "minimum": 1, "maximum": 20}},
              ["flow_id", "limit"]),
    _function("analyze_tcp",
              "Read handshake, close, RST and suspected retransmission or out-of-order observations.",
              {"flow_id": _FLOW}, ["flow_id"]),
    _function("analyze_rtt",
              "Read passive TCP RTT sample count, minimum, maximum and mean for one TCP flow.",
              {"flow_id": _FLOW}, ["flow_id"]),
    _function("inspect_packets",
              "Read anonymized metadata for up to 20 packet aliases already returned this session.",
              {"evidence_ids": {"type": "array", "items": {"type": "string"},
                                "minItems": 1, "maxItems": 20, "uniqueItems": True}},
              ["evidence_ids"]),
    _function("compare_links",
              "Read the published three-link quality decision of the controlled realtime lab.",
              {"profile": {"type": "string", "enum": ["realtime-lab"]},
               "link_ids": {"type": "array", "items": {"type": "string", "enum": list(LINKS)},
                            "minItems": 1, "maxItems": 3, "uniqueItems": True}},
              ["profile", "link_ids"]),
    _function("analyze_connections",
              "Read connection instance counts, handshake and close anomalies and RST observations.",
              {"flow_id": _NULLABLE_FLOW}, ["flow_id"]),
]
BY_NAME = {schema["name"]: schema for schema in SCHEMAS}


def arguments(name: str, raw: object) -> Record:
    require(type(name) is str and name in NAMES, "unknown_tool")
    require(isinstance(raw, str) and len(raw) <= MAX_ARGUMENTS, "invalid_arguments")
    try:
        require(len(raw.encode("utf-8")) <= MAX_ARGUMENTS, "invalid_arguments")
    except UnicodeEncodeError:
        raise Rejected("invalid_arguments") from None
    args = strict_json(raw, "invalid_arguments")
    if name == "inspect_packets":
        require(set(args) == {"evidence_ids"}, "invalid_arguments")
        values = args["evidence_ids"]
        require(type(values) is list and 1 <= len(values) <= 20
                and all(type(v) is str for v in values)
                and len(set(values)) == len(values), "invalid_arguments")
    elif name == "compare_links":
        require(set(args) == {"profile", "link_ids"}
                and args["profile"] == "realtime-lab", "invalid_arguments")
        values = args["link_ids"]
        require(type(values) is list and 1 <= len(values) <= 3
                and all(type(v) is str and v in LINKS for v in values)
                and len(set(values)) == len(values), "invalid_arguments")
    elif name == "get_flow_stats":
        require(set(args) == {"flow_id", "limit"} and type(args["limit"]) is int
                and 1 <= args["limit"] <= 20, "invalid_arguments")
        require(args["flow_id"] is None or type(args["flow_id"]) is str, "invalid_arguments")
    elif name == "analyze_connections":
        require(set(args) == {"flow_id"}
                and (args["flow_id"] is None or type(args["flow_id"]) is str), "invalid_arguments")
    else:
        require(set(args) == {"flow_id"} and type(args["flow_id"]) is str, "invalid_arguments")
    return args


def canonical(args: Record) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def _history(history: list[Record]) -> None:
    for item in history:
        kind = item.get("type")
        if kind == "function_call":
            require(set(item) == {"type", "name", "call_id", "arguments"}
                    and item["name"] in NAMES and identifier(item["call_id"])
                    and isinstance(item["arguments"], str), "history")
        elif kind == "function_call_output":
            require(set(item) == {"type", "call_id", "output"}
                    and identifier(item["call_id"]) and isinstance(item["output"], str), "history")
        else:
            require(set(item) == {"role", "content"} and item["role"] == "user"
                    and isinstance(item["content"], str)
                    and item["content"].startswith("tool_rejected:"), "history")


class _Initial:
    """Fixed local read set for paired evaluation. Never accept caller-supplied facts."""
    __slots__ = ("_raw",)

    def __init__(self, session: DiagnosticSession):
        require(type(session) is DiagnosticSession, "session")
        docs = []

        def collect(name: str, args: Record) -> Record:
            raw = session.dispatch(name, canonical(args))
            require(not wire_unsafe(raw), "unsafe_tool_output")
            doc = decode(raw)
            require(doc["status"] == "ok" and not doc["data"]["truncated"], "initial_data")
            for ref in doc["evidence_ids"]:
                session.resolve(ref, ref.split("_", 1)[0])
            doc.update(tool=name, conditions=args)
            docs.append(doc)
            return doc["data"]

        flows = collect("get_flow_stats", {"flow_id": None, "limit": 2})
        for row in flows["rows"]:
            if row["protocol"] == 6:
                for name in ("analyze_tcp", "analyze_rtt"):
                    collect(name, {"flow_id": row["flow"]})
        self._raw = encode({"initial_statistics": docs})
        require(len(self._raw) <= MAX_BODY // 2 and not wire_unsafe(self._raw), "initial_data")

    @property
    def content(self) -> str:
        return self._raw.decode("ascii")

    def documents(self) -> list[Record]:
        return decode(self._raw)["initial_statistics"]


def request(question: str, history: list[Record], final: bool, *,
            initial: _Initial | None = None) -> bytes:
    """Rebuild the whole stateless input from the local whitelist. No provider state.

    The operator wording stays local: only its safe projection is transmitted.
    """
    _history(history)
    goal = project_question(question)
    intent = goal["intent"]
    contract = CONTRACT if intent == "diagnose" else instructions(intent, goal["conditions"].get("metrics", ()))
    require(len(contract.encode("utf-8")) <= MAX_QUESTION, "request_size")
    inputs: list[Record] = [{"role": "user", "content": contract},
                            {"role": "user", "content": canonical(goal)}]
    if initial is not None:
        require(type(initial) is _Initial, "initial_data")
        inputs.append({"role": "user", "content": initial.content})
    inputs.extend(history)
    payload = {"model": MODEL, "reasoning": {"effort": "none"},
               "max_output_tokens": MAX_OUTPUT_TOKENS, "input": inputs,
               "tools": [] if final else SCHEMAS,
               "tool_choice": "none" if final else "auto", "parallel_tool_calls": False}
    body = encode(payload)
    require(len(body) <= MAX_BODY, "request_size")
    wire = decode(body)
    require(wire == payload, "wire")
    require(not wire_unsafe(body), "unsafe_request")
    return body


def message_text(item: Record) -> str:
    require(item.get("type") == "message" and item.get("role") == "assistant"
            and set(item) <= {"type", "id", "role", "status", "phase", "content"}
            and item.get("phase", "final_answer") == "final_answer", "answer")
    content = item.get("content")
    require(isinstance(content, list) and len(content) == 1
            and isinstance(content[0], dict), "answer")
    part = content[0]
    require(set(part) <= {"type", "text", "annotations", "logprobs"}
            and part.get("type") == "output_text"
            and part.get("annotations") in (None, [])
            and part.get("logprobs") in (None, []), "answer")
    text = part.get("text")
    require(isinstance(text, str) and 0 < len(text) <= MAX_REPLY, "answer")
    return text


def parse_reply(status: int, raw: bytes, audit: Record, seen: set[tuple[str, str]]) -> Record:
    """Validate the complete response before the caller may execute anything."""
    require(not 300 <= status < 400, "redirect")
    require(status != 429, "rate_limited")
    require(status not in (401, 402, 403, 404), "unavailable")
    require(status == 200, "http")
    require(isinstance(raw, bytes) and len(raw) <= MAX_REPLY, "response_size")
    reply = decode(raw)
    require(reply.get("error") is None and reply.get("object") == "response", "api")
    model = reply.get("model")
    require(isinstance(model, str) and identifier(model)
            and model.lower().startswith("deepseek"), "model")
    audit["model"] = model
    audit["model_alias_changed"] = model != MODEL
    require(identifier(reply.get("id")) and type(reply.get("created_at")) is int
            and reply["created_at"] > 0, "response")
    usage = reply.get("usage")
    fields = ("input_tokens", "output_tokens", "total_tokens")
    require(isinstance(usage, dict) and all(type(usage.get(k)) is int
            and 0 < usage[k] <= 1_000_000 for k in fields)
            and usage["input_tokens"] + usage["output_tokens"] == usage["total_tokens"], "cost_unknown")
    cached = usage.get("input_tokens_details", {})
    generated = usage.get("output_tokens_details", {})
    require(isinstance(cached, dict) and type(cached.get("cached_tokens", 0)) is int
            and 0 <= cached.get("cached_tokens", 0) <= usage["input_tokens"]
            and isinstance(generated, dict) and type(generated.get("reasoning_tokens", 0)) is int
            and generated.get("reasoning_tokens", 0) == 0 and "server_tool_use" not in usage, "cost_unknown")
    audit["usage"].append({k: usage[k] for k in fields})
    audit["estimated_micro_cny"] += (usage["input_tokens"] * INPUT_RATE
                                     + usage["output_tokens"] * OUTPUT_RATE)
    require(usage["output_tokens"] <= MAX_OUTPUT_TOKENS, "output_budget")
    require(reply.get("status") == "completed" and reply.get("incomplete_details") is None, "incomplete")
    require(reply.get("store") is False and reply.get("previous_response_id") is None
            and reply.get("conversation") is None, "storage")
    require(reply.get("reasoning") in ({"effort": "none"}, {"effort": "none", "summary": None}),
            "unsafe_reasoning")
    output = reply.get("output")
    require(isinstance(output, list), "output")
    calls = [i for i in output if isinstance(i, dict) and i.get("type") == "function_call"]
    require(len(calls) <= 1, "multiple_calls")
    require(len(output) == 1 and isinstance(output[0], dict), "output_count")
    item = output[0]
    require(item.get("type") != "reasoning", "unsafe_reasoning")
    if item.get("type") == "function_call":
        require(set(item) <= {"type", "id", "name", "arguments", "call_id", "status"}, "call_fields")
    require(item.get("status", "completed") == "completed", "incomplete")
    require("id" not in item or identifier(item["id"]), "item_id")
    content = item.get("content")
    if isinstance(content, list):
        require(not any(isinstance(c, dict) and c.get("type") == "refusal" for c in content), "refusal")
    for kind, obj in (("response", reply), ("item", item)):
        if "id" in obj:
            pair = (kind, obj["id"])
            require(pair not in seen, "duplicate_id")
            seen.add(pair)
    return item
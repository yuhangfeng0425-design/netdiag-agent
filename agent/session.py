"""Session-scoped, synchronous S5.2 boundary. Only dispatch arguments are model-controlled."""
from __future__ import annotations

import json
import re
import secrets
import time
from threading import Lock
from typing import Any

from analyzer import (AckKind, AnalysisResult, CloseState, Coverage, Direction, EventKind,
                      HandshakeState, Limitation, Overlap)
from .live import LINKS, LiveWindow
from .tools import Batch, Tools

MAX_INPUT, MAX_OUTPUT, TIME_NS = 2048, 8192, 2_000_000_000
INTENTS = {"查看流量": "get_flow_stats", "分析TCP": "analyze_tcp", "分析RTT": "analyze_rtt",
           "检查报文": "inspect_packets", "比较链路": "compare_links", "分析连接": "analyze_connections"}
NAMES = frozenset(INTENTS.values())
EVIDENCE = {"pkt", "sum", "cfg"}
FIELDS = frozenset("""
status data evidence_ids limitations error total shown truncated rows flow protocol a b duration_ns
summary first_packet a_to_b b_to_a unknown columns packet direction relative_ns captured_bytes
original_bytes flags src dst connection packets handshake handshake_packets close fins rst event
reason instances unassigned signals counts excluded related send ack rtt_ns count min_ns max_ns
mean_ns samples unit link state reasons rank sent send_errors timeouts loss_ppm jitter_pairs
jitter_ns p50_ns p95_ns age_ns config source strategy scope comparison_scope profile version
max_loss_ppm max_p95_ns max_jitter_ns max_age_ns max_start_skew_ns preferred backup
intent conditions flow_id link_ids limit
""".split())
CODES = frozenset(v.value for enum in (AckKind, Coverage, Overlap, Direction, EventKind,
                                       CloseState, HandshakeState, Limitation) for v in enum) | {
    "no_matching_advance", "overlap_before_ack", "cumulative_or_missing", "partial_confirmation",
    "uncertain_send_order", "not_pure_ack", "control_send", "negative_delta", "clock_reversal",
    "zero_delta", "observation_gap", "reset", "unresolved_tcp_or_outer_header"}
VALUES = CODES | NAMES | set(LINKS) | frozenset("""
ok insufficient packets captured_bytes original_bytes truncated_packets captured_frames_only
relative_to_first_flow_frame uncertain_time_origin observations_only reset_not_proof retransmission_not_proof_of_loss
passive_tcp_only mean_numerator_denominator not_propagation_delay no_samples ns no_observations
live active-lexicographic-v1 realtime-lab QUALIFIED UNKNOWN UNQUALIFIED send_error zero_sent
all_timeout single_sample missing_p95 missing_loss missing_jitter p95_exceeded loss_exceeded
jitter_exceeded within_thresholds partial_unknown ranked unknown_and_exceeded insufficient_evidence
all_exceeded active_udp_only same_window_only qualified_only experimental_not_sla advice_only
""".split())


def require(valid: object) -> None:
    if not valid:
        raise ValueError("invalid")


def unique(items: list[tuple]) -> dict:
    result = dict(items)
    require(len(result) == len(items))
    return result


def invalid(_: str) -> None:
    raise ValueError("number")


def encode(document: dict) -> bytes:
    return json.dumps(document, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def checked_bytes(projection: dict, limit: int) -> bytes:
    """Serialize only a prevalidated projection. Freeze the expected bytes before encoding."""
    expected = json.dumps(projection, separators=(",", ":"), allow_nan=False).encode("ascii")
    raw = encode(projection)
    require(type(raw) is bytes and raw == expected)
    if len(expected) > limit:
        raise OverflowError
    require(json.loads(raw, object_pairs_hook=unique, parse_constant=invalid) == projection)
    return raw


def failure(code: str) -> bytes:
    # Never reflect a rejected field, tool, exception, or unvalidated serializer output.
    return json.dumps(dict(status="error", data=None, evidence_ids=[], limitations=[], error=code),
                      separators=(",", ":")).encode("ascii")


class Delivery:
    """Each attempt has its own candidate aliases. Only visible references are published."""

    def __init__(self, session: DiagnosticSession):
        self.session = session
        self.pending: dict[tuple, str] = {}
        self.tokens: dict[str, tuple] = {}

    def alias(self, domain: str, key: object) -> str:
        ref = (domain, key)
        known = self.session._aliases.get(ref) or self.pending.get(ref)
        if known:
            return known
        suffix = secrets.token_urlsafe(12)
        require(domain in EVIDENCE | {"ip", "port", "flow"} and re.fullmatch("[A-Za-z0-9_-]{16}", suffix))
        alias_id = domain + "_" + suffix
        require(alias_id not in self.session._returned and alias_id not in self.tokens)
        self.pending[ref] = alias_id
        self.tokens[alias_id] = ref
        return alias_id

    def validate(self, obj: Any, visible: dict[str, tuple]) -> None:
        if type(obj) is dict:
            for k, v in obj.items():
                require(type(k) is str and k in FIELDS)
                if k == "counts":
                    require(type(v) is dict and all(type(reason) is str and reason in CODES
                            and type(n) is int and n > 0 for reason, n in v.items()))
                else:
                    self.validate(v, visible)
        elif type(obj) is list:
            for value in obj:
                self.validate(value, visible)
        elif type(obj) is str:
            if obj not in VALUES:
                ref = self.tokens.get(obj) or self.session._returned.get(obj)
                require(ref is not None)
                visible[obj] = ref
        else:
            require(obj is None or type(obj) in (int, bool))

    def result(self, data: dict, limits: list[str]) -> tuple[bytes, dict]:
        while True:
            visible: dict[str, tuple] = {}
            self.validate(data, visible)
            require(all(type(v) is str and v in VALUES for v in limits))
            ids = [key for key, ref in visible.items() if ref[0] in EVIDENCE]
            empty = not ids
            doc = dict(status="insufficient" if empty else "ok", data=data, evidence_ids=ids,
                       limitations=limits + (["no_observations"] if empty else []), error=None)
            try:
                return checked_bytes(doc, MAX_OUTPUT), visible
            except OverflowError:
                if len(data["rows"]) <= 1:
                    raise
            data["rows"].pop()
            data.update(shown=len(data["rows"]), truncated=True)


class DiagnosticSession:
    """One trusted host result, optionally one published window. No file or network interface."""

    def __init__(self, result: AnalysisResult, *, live: LiveWindow | None = None):
        self._batch = Batch(result)
        self._live = live
        self._aliases: dict[tuple, str] = {}
        self._returned: dict[str, tuple] = {}
        self._lock = Lock()
        self.last_audit: dict = {}

    def __reduce__(self) -> None:
        raise TypeError("session cannot be copied")

    def close(self) -> None:
        with self._lock:
            self._batch = self._live = None
            self._aliases.clear()
            self._returned.clear()
            self.last_audit.clear()

    def _key(self, alias_id: str, domain: str) -> Any:
        require(type(alias_id) is str and alias_id in self._returned)
        kind, key = self._returned[alias_id]
        require(kind == domain and self._aliases.get((kind, key)) == alias_id)
        return key

    def resolve(self, alias_id: str, domain: str, *, flow_id: str | None = None,
                link_id: str | None = None) -> object:
        """Host-only lookup. Never serialize this return value or expose it as a tool."""
        with self._lock:
            require(domain in EVIDENCE)
            key = self._key(alias_id, domain)
            if domain == "pkt":
                require(link_id is None)
                if flow_id is not None:
                    ref = self._batch.refs.get(key)
                    require(ref and ref[0].flow_id == self._key(flow_id, "flow"))
                return self._batch.lookup(key)
            if type(key) is tuple:
                require(domain == "sum" and link_id is None)
                require(flow_id is None or self._key(flow_id, "flow") == key[1])
                return self._batch.summary(key)
            live = self._live
            require(flow_id is None and type(live) is LiveWindow)
            decision = live.evaluate()
            require(any((link_id is None or link_id == x.link_id)
                        and key == x.evidence_ids[0 if domain == "sum" else 1] for x in decision.links))
            evidence = live.evidence(decision)[key]
            live.check_fresh(decision)
            return evidence

    def _arguments(self, name: str, args: dict) -> None:
        require(type(name) is str and name in NAMES and type(args) is dict and self._batch is not None)
        if name in ("inspect_packets", "compare_links"):
            packets = name == "inspect_packets"
            field = "evidence_ids" if packets else "link_ids"
            require(set(args) == ({field} if packets else {field, "profile"}))
            values = args[field]
            require(type(values) is list and 1 <= len(values) <= (20 if packets else 3)
                    and all(type(v) is str for v in values) and len(set(values)) == len(values))
            if packets:
                for alias_id in values:
                    self._key(alias_id, "pkt")
            else:
                require(args["profile"] == "realtime-lab" and all(v in LINKS for v in values))
            return
        if name == "get_flow_stats":
            require(type(args.get("limit")) is int and 1 <= args["limit"] <= 20)
            require(set(args) <= {"flow_id", "limit"})
        else:
            require(set(args) <= {"flow_id"})
        if args.get("flow_id") is None:
            require(name in ("get_flow_stats", "analyze_connections"))
        else:
            number = self._key(args["flow_id"], "flow")
            if name != "get_flow_stats":
                require(self._batch.flows[number - 1].key.protocol == 6)

    def question(self, text: str) -> bytes:
        """Controlled intent grammar only. Reject ambiguous free text for rephrasing."""
        with self._lock:
            require(type(text) is str and len(text) <= MAX_INPUT and len(text.encode()) <= MAX_INPUT)
            intent, *parts = text.split(" ")
            require(intent in INTENTS)
            name = INTENTS[intent]
            if name == "compare_links":
                args = dict(profile="realtime-lab", link_ids=parts)
            elif name == "inspect_packets":
                args = dict(evidence_ids=parts)
            else:
                args = {}
                if name == "get_flow_stats":
                    require(parts and parts[0] in {str(i) for i in range(1, 21)})
                    args["limit"] = int(parts.pop(0))
                require(len(parts) <= 1)
                args["flow_id"] = parts[0] if parts else None
            self._arguments(name, args)
            doc = dict(intent=name, conditions=args)
            Delivery(self).validate(doc, {})
            return checked_bytes(doc, MAX_INPUT)

    def _project(self, tools: Tools, name: str, args: dict) -> tuple[dict, list[str]]:
        if name == "inspect_packets":
            return tools.inspect([self._key(t, "pkt") for t in args["evidence_ids"]])
        if name == "compare_links":
            require(type(self._live) is LiveWindow)
            return tools.compare(self._live, args["link_ids"])
        alias_id = args.get("flow_id")
        flow = self._batch.flows[self._key(alias_id, "flow") - 1] if alias_id else None
        if name == "get_flow_stats":
            return tools.flow_stats(flow, args["limit"])
        if name == "analyze_connections":
            return tools.connections(flow)
        if name == "analyze_tcp":
            return tools.tcp(flow)
        return tools.rtt(flow)

    def dispatch(self, name: str, arguments: str) -> bytes:
        """Successful return of the checked bytes is the delivery boundary."""
        start = time.monotonic_ns()

        def check() -> None:
            if time.monotonic_ns() - start >= TIME_NS:
                raise TimeoutError

        if not self._lock.acquire(blocking=False):
            return failure("busy")
        try:
            code = "invalid_arguments"
            require(type(arguments) is str and len(arguments) <= MAX_INPUT
                    and len(arguments.encode()) <= MAX_INPUT)
            args = json.loads(arguments, object_pairs_hook=unique, parse_float=invalid, parse_constant=invalid)
            self._arguments(name, args)
            check()
            code = "unavailable"
            delivery = Delivery(self)
            tools = Tools(self._batch, delivery.alias, check)
            data, limits = self._project(tools, name, args)
            check()
            code = "unsafe_result"
            raw, visible = delivery.result(data, limits)
            check()
            if name == "compare_links":
                code = "unavailable"
                require(tools.decision is not None)
                self._live.check_fresh(tools.decision)
            code = None
        except TimeoutError:
            code = "timeout"
        except OverflowError:
            code = "output_limit"
        except Exception:
            pass  # Only the fixed phase code is public.
        finally:
            if code is not None:
                raw = failure(code)
            else:
                self._returned.update(visible)
                self._aliases.update((v, k) for k, v in visible.items())
            self.last_audit = dict(tool=name if type(name) is str and name in NAMES else None,
                                   status=code or "delivered", bytes=len(raw),
                                   elapsed_ms=(time.monotonic_ns() - start) // 1_000_000)
            self._lock.release()
        return raw

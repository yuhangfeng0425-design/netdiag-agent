"""Local report validation: evidence ownership, semantic support and confidence."""
from __future__ import annotations

import re
from typing import Any

from .live import LINKS
from .provider import Rejected, require, strict_json, text_unsafe
from .report_contract import (ADVICE as _ADVICE, CAUSES as _CAUSES, CONFIDENCE, FIELDS,
                              MAX_EVIDENCE, MAX_FINDING, MAX_ITEM, MAX_LIMITS, MAX_LIST, PREFERRED)
from .report_selection import check_support, goal_require, render, scoped
from .session import EVIDENCE, VALUES

EXTRA_LIMITS = frozenset({"incomplete", "expired", "truncated", "model_alias_changed"})
ALLOWED_LIMITS = VALUES | EXTRA_LIMITS
WEAK_LIMITS = frozenset({"no_samples", "no_observations", "insufficient_evidence", "expired"})
CODES = frozenset("""
report_fields report_finding report_evidence report_causes report_confidence report_limitations
report_recommendations unsafe_report unknown_evidence evidence_domain evidence_unavailable
missing_limitations unsupported_number unsupported_unit unsupported_direction unsupported_state
loss_not_proven cause_overclaim unsafe_recommendation unsupported_recommendation unsupported_claim
unsupported_cause goal_not_answered
""".split())

_ALIAS = re.compile(r"\b(?:pkt|sum|cfg|flow|ip|port)_[A-Za-z0-9_-]{16}(?![A-Za-z0-9_-])")
_NOISE = re.compile(r"\b(?:IPv4|IPv6|TCP|UDP|ICMP|L1|L2|L3)\b")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_UNIT = re.compile(r"\b(?:ns|us|ms|ppm|ppb)\b|%")
_DIRECTION = re.compile(r"\b(?:a_to_b|b_to_a)\b")
_STATE = re.compile(r"\b(?:QUALIFIED|UNQUALIFIED|UNKNOWN)\b")
_LOSS = re.compile(r"(?i)\bloss\b|loss_ppm|丢包")
_ROUTE = re.compile(r"(?i)\b(?:ip route|tc qdisc|iptables|sudo|failover|reroute)\b|修改路由|切换链路|下发路由")
_OVERCLAIM = ("confirmed", "proven", "definitely", "root cause is", "已确认", "已证实", "确定根因")
_CHANGE_TARGET = re.compile(r"(?i)\b(?:firewall|iptables|nftables|route|routing|config|configuration"
                            r"|interface|mtu|dns|gateway|nat|qdisc|netem|sender|receiver|host)\b")
_CHANGE_ACTION = re.compile(r"(?i)\b(?:disable|enable|change|modify|edit|restart|reboot|flush|block"
                            r"|deny|drop|shutdown|set|apply|install|remove|delete|turn|reset)\b")
Record = dict[str, Any]


class _Support:
    """Truth collected only from results that actually delivered the cited aliases."""

    __slots__ = ("numbers", "units", "directions", "states", "limits", "link_loss", "flow_loss",
                 "preferred", "weak")

    def __init__(self) -> None:
        self.numbers: set[Any] = set()
        self.units: set[str] = set()
        self.directions: set[str] = set()
        self.states: set[str] = set()
        self.limits: set[str] = set()
        self.link_loss = False
        self.flow_loss = False
        self.preferred: set[str] = set()
        self.weak = False


def _mentions(node: Any, cited: frozenset[str]) -> bool:
    if type(node) is str:
        return node in cited
    if type(node) is dict:
        return any(_mentions(value, cited) for value in node.values())
    if type(node) is list:
        return any(_mentions(value, cited) for value in node)
    return False


def _flow_total(row: Record, index: int = 0) -> int:
    return sum(row[d][index] for d in ("a_to_b", "b_to_a", "unknown"))


def _collect(node: Any, cited: frozenset[str], acc: _Support) -> None:
    if type(node) is dict:
        if "a_to_b" in node and node.get("summary") in cited:
            acc.numbers.add(_flow_total(node))
            acc.numbers.add(_flow_total(node, 1))
        for name, value in node.items():
            if name == "rows" and type(value) is list:
                for row in value:
                    if _mentions(row, cited):
                        _collect(row, cited, acc)
                continue
            if name == "unit" and type(value) is str:
                acc.units.add(value)
            elif name in ("a_to_b", "b_to_a"):
                acc.directions.add(name)
            elif name.endswith("_ns"):
                acc.units.add("ns")
            elif name.endswith("_ppm"):
                acc.units.add("ppm")
                if type(value) is int:
                    # Attribute loss to the evidence type that actually carries it: only the
                    # active link comparison reports loss_ppm; passive TCP flows never do.
                    if type(node.get("link")) is str:
                        acc.link_loss = True
                    elif type(node.get("flow")) is str or type(node.get("connection")) is str:
                        acc.flow_loss = True
            elif name == "preferred" and type(value) is list:
                acc.preferred.update(v for v in value if v in LINKS)
            _collect(value, cited, acc)
    elif type(node) is list:
        for value in node:
            _collect(value, cited, acc)
    elif type(node) is int:
        acc.numbers.add(node)
    elif type(node) is str:
        if node in ("a_to_b", "b_to_a"):
            acc.directions.add(node)
        elif node in ("QUALIFIED", "UNQUALIFIED", "UNKNOWN"):
            acc.states.add(node)


class _Facts:
    """Metric values bound to the specific cited object and statistical scope."""

    __slots__ = ("totals", "instances", "packets", "rtt", "unit", "links", "flows", "connections",
                 "host_flows", "host_connections")

    def __init__(self) -> None:
        self.totals: set[int] = set()
        self.instances: set[int] = set()
        self.packets: dict[str, Record] = {}
        self.rtt: dict[str, Record] = {}
        self.unit: str | None = None
        self.links: dict[str, Record] = {}
        self.flows: dict[str, Record] = {}
        self.connections: dict[str, Record] = {}
        self.host_flows: int | None = None
        self.host_connections: int | None = None


def _rows(node: Any):
    if type(node) is dict:
        for name, value in node.items():
            if name == "rows" and type(value) is list:
                for row in value:
                    if type(row) is dict:
                        yield row
            yield from _rows(value)
    elif type(node) is list:
        for value in node:
            yield from _rows(value)


def _tool_of(data: Record) -> str | None:
    """Identify the delivering tool from the checked result shape, not from model text."""
    if "columns" in data:
        return "get_flow_stats"
    if "instances" in data and "unassigned" in data:
        return "analyze_connections"
    if "comparison_scope" in data:
        return "compare_links"
    if type(data.get("unit")) is str:
        return "analyze_rtt"
    rows = data.get("rows")
    if type(rows) is list and rows and type(rows[0]) is dict:
        if "relative_ns" in rows[0]:
            return "inspect_packets"
        if "handshake" in rows[0]:
            return "analyze_tcp"
    return None


def _host_counts(session: Any, cited: frozenset[str]) -> tuple[int | None, int | None]:
    """Trusted capture-wide counts, read locally from the accepted analysis boundary."""
    for alias in sorted(cited):
        if not alias.startswith("sum_"):
            continue
        try:
            summary = session.resolve(alias, "sum")
        except (ValueError, TypeError, TimeoutError, OverflowError):
            continue
        analysis = getattr(summary, "analysis", None)
        if analysis is not None:
            return len(analysis.flows.flows), len(analysis.connections.connections)
    return None, None


def _facts(results: list[Record], cited: frozenset[str], session: Any) -> _Facts:
    facts = _Facts()
    facts.host_flows, facts.host_connections = _host_counts(session, cited)
    for doc in results:
        used = bool(cited.intersection(doc["evidence_ids"]))
        if not used and doc["status"] == "ok":
            continue
        data = doc["data"]
        if type(data) is not dict:
            continue
        tool = doc.get("tool") or _tool_of(data)
        conditions = doc.get("conditions")
        # A flow-scoped call counts one flow; it must never stand in for the capture.
        scoped = type(conditions) is dict and conditions.get("flow_id") is not None
        if tool == "get_flow_stats" and type(data.get("total")) is int and not scoped:
            facts.totals.add(data["total"])
        if tool == "analyze_connections" and type(data.get("instances")) is int and not scoped:
            facts.instances.add(data["instances"])
        unit = data.get("unit")
        for row in _rows(data):
            if not _mentions(row, cited):
                continue
            if type(row.get("packet")) is str and type(row.get("captured_bytes")) is int:
                facts.packets[row["packet"]] = row
            if type(row.get("flow")) is str and type(row.get("a_to_b")) is list:
                facts.flows[row["flow"]] = row
            if type(row.get("connection")) is str and "handshake" in row:
                facts.connections[row["connection"]] = row
            if "min_ns" in row and type(row.get("count")) is int:
                key = row.get("summary") or row.get("connection") or str(len(facts.rtt))
                facts.rtt[key] = row
                if type(unit) is str:
                    facts.unit = unit
            if type(row.get("link")) is str and type(row.get("state")) is str:
                facts.links[row["link"]] = row
    return facts


_SENTENCES = (
    (re.compile(r"The capture contains (?P<n>[+-]?\d+) flows"), "total"),
    (re.compile(r"The capture contains several flows"), "several"),
    (re.compile(r"No flow was observed"), "empty"),
    (re.compile(r"The packet captured (?P<n>[+-]?\d+) bytes"), "packet_bytes"),
    (re.compile(r"Packet (?P<obj>pkt_[A-Za-z0-9_-]{16}) captured (?P<n>[+-]?\d+) bytes"), "packet_obj"),
    (re.compile(r"Packet (?P<obj>pkt_[A-Za-z0-9_-]{16}) direction is (?P<v>[A-Za-z_]+)"), "packet_dir"),
    (re.compile(r"The packet direction is (?P<v>[A-Za-z_]+)"), "direction"),
    (re.compile(r"The RTT sample count is (?P<n>[+-]?\d+)"), "rtt_count"),
    (re.compile(r"The RTT (?P<m>minimum|maximum) is (?P<n>[+-]?\d+) ns"), "rtt_stat"),
    (re.compile(r"The RTT mean is (?P<num>\d+)/(?P<den>\d+) ns"), "rtt_mean"),
    (re.compile(r"The RTT unit is (?P<v>[A-Za-z_]+)"), "rtt_unit"),
    (re.compile(r"No RTT sample is available for this flow"), "rtt_empty"),
    (re.compile(r"Link (?P<obj>L[123]) is (?P<v>[A-Z_]+)"), "link_state"),
    (re.compile(r"Link (?P<obj>L[123]) reports (?P<n>[+-]?\d+) ppm loss"), "link_loss"),
    (re.compile(r"The comparison covers (?P<n>[+-]?\d+) links"), "link_count"),
    (re.compile(r"The links were compared"), "compared"),
    (re.compile(r"One link was compared"), "one_link"),
    (re.compile(r"No evidence was collected"), "no_evidence"),
    (re.compile(r"The flow shows packet loss"), "loss"),
    (re.compile(r"Connection (?P<obj>sum_[A-Za-z0-9_-]{16}) handshake is (?P<v>[a-z_]+)"),
     "conn_handshake"),
    (re.compile(r"Connection (?P<obj>sum_[A-Za-z0-9_-]{16}) close is (?P<v>[a-z_]+)"), "conn_close"),
    (re.compile(r"Connection (?P<obj>sum_[A-Za-z0-9_-]{16}) has (?P<n>[+-]?\d+) packets"),
     "conn_packets"),
    (re.compile(r"Connection (?P<obj>sum_[A-Za-z0-9_-]{16}) reset was observed"), "conn_rst"),
    (re.compile(r"Connection (?P<obj>sum_[A-Za-z0-9_-]{16}) shows (?P<n>[+-]?\d+) "
                r"suspected retransmissions"), "conn_retx"),
    (re.compile(r"The capture has (?P<n>[+-]?\d+) connection instances"), "instances"),
    (re.compile(r"Flow (?P<obj>flow_[A-Za-z0-9_-]{16}) has (?P<n>\d+) packets"), "flow_total"),
    (re.compile(r"Flow (?P<obj>flow_[A-Za-z0-9_-]{16}) has (?P<n>\d+) bytes"), "bytes_total"),
    (re.compile(r"Flow (?P<obj>flow_[A-Za-z0-9_-]{16}) sent (?P<n>[+-]?\d+) packets "
                r"(?P<v>a_to_b|b_to_a|unknown)"), "flow_packets"),
    (re.compile(r"Flow (?P<obj>flow_[A-Za-z0-9_-]{16}) captured (?P<n>[+-]?\d+) bytes "
                r"(?P<v>a_to_b|b_to_a|unknown)"), "flow_bytes"),
)
_RTT_KEY = {"minimum": "min_ns", "maximum": "max_ns"}
# Map each renderable finding sentence to the diagnostic metric it actually answers.
_KIND_METRIC = {
    "total": "total", "empty": "total",
    "packet_bytes": "bytes", "packet_obj": "bytes", "packet_dir": "direction", "direction": "direction",
    "flow_total": "packets", "bytes_total": "bytes",
    "rtt_count": "rtt_count", "rtt_mean": "rtt_mean",
    "link_state": "link_quality", "link_loss": "link_loss",
    "conn_handshake": "handshake", "conn_close": "close", "conn_packets": "packets",
    "conn_rst": "reset", "conn_retx": "retransmission", "instances": "instances",
}
# An explicit intent needs a finding from its own tool, even without named metrics.
_CONNECTION = {"conn_handshake", "conn_close", "conn_packets", "conn_rst", "conn_retx"}
_KINDS = {
    "get_flow_stats": {"total", "several", "empty", "flow_total", "bytes_total", "flow_packets", "flow_bytes"},
    "analyze_tcp": _CONNECTION,
    "analyze_connections": _CONNECTION | {"instances"},
    "analyze_rtt": {"rtt_count", "rtt_stat", "rtt_mean", "rtt_empty"},
    "inspect_packets": {"packet_bytes", "packet_obj", "packet_dir", "direction"},
    "compare_links": {"link_state", "link_loss", "link_count", "compared", "one_link"},
}


def _target(session: Any, key: str, conditions: Record, scope: str) -> bool:
    """Use capture order after protocol filtering, never the order of tool calls."""
    try:
        summary = session.resolve(key, "sum", flow_id=conditions.get("flow_id"))
    except (ValueError, TypeError):
        return False
    if summary.scope != scope:
        return False
    select = conditions.get("select", {})
    protocol = select.get("protocol")
    number = {"tcp": 6, "udp": 17}.get(protocol)
    if protocol and summary.flow.key.protocol != number:
        return False
    ordinal = select.get("ordinal")
    if ordinal is None:
        return True
    index = 0
    for flow in summary.analysis.flows.flows:
        if number is None or flow.key.protocol == number:
            index += 1
            if index == ordinal:
                return flow is summary.flow
    return False


def _goal_check(goal: Record, parts: list[str], results: list[Record], cited: frozenset[str],
                session: Any) -> _Facts:
    """Restrict the fact table before checking values, including negative claims."""
    intent = goal["intent"]
    conditions = goal["conditions"]
    required = set(conditions.get("metrics", ()))
    docs = scoped(results, goal)
    answered = set()
    kinds = set()
    objects = set()
    object_metrics: dict[str, set[str]] = {}
    direction = conditions.get("direction")
    for part in parts:
        for pattern, kind in _SENTENCES:
            match = pattern.fullmatch(part)
            if match is None:
                continue
            goal_require(kind in _KINDS[intent], "goal_metric_mismatch")
            kinds.add(kind)
            if "obj" in match.groupdict():
                objects.add(match["obj"])
            if direction and kind != "packet_obj":
                goal_require(kind in ("flow_packets", "flow_bytes", "direction", "packet_dir")
                             and match["v"] == direction, "goal_direction_mismatch")
            metric = _KIND_METRIC.get(kind)
            if kind in ("flow_packets", "flow_bytes") and direction:
                metric = "packets" if kind == "flow_packets" else "bytes"
            elif kind == "rtt_stat":
                metric = "rtt_min" if match["m"] == "minimum" else "rtt_max"
            if metric:
                answered.add(metric)
                if "obj" in match.groupdict():
                    object_metrics.setdefault(match["obj"], set()).add(metric)
            break
        else:
            raise Rejected("unsupported_claim")

    empty = kinds == {"rtt_empty"}
    goal_require(empty or required <= answered, "goal_metric_mismatch")
    if len(objects) > 1:
        goal_require(all(required <= object_metrics.get(obj, set()) for obj in objects),
                     "goal_metric_mismatch")
    facts = _facts(docs, cited, session)
    selected = bool(conditions.get("select") or conditions.get("flow_id"))
    if intent == "analyze_rtt":
        # RTT sentences have no object slot. Bind all of them to one cited summary.
        # Include uncited members in the ambiguity check for a selected flow.
        rows = {}
        for doc in docs:
            data = doc["data"]
            for row in data["rows"]:
                if _target(session, row["summary"], conditions, "rtt"):
                    goal_require(not data["truncated"], "goal_truncated")
                    rows[row["summary"]] = row
        goal_require(rows, "goal_object_mismatch")
        # With no explicit object, a single cited instance disambiguates a
        # positive observation. Never hide available samples behind an empty row.
        if not selected and not empty:
            rows = {k: v for k, v in rows.items() if k in cited}
        goal_require(len(rows) <= 1, "goal_ambiguous")
        goal_require(rows and rows.keys() <= cited, "goal_evidence_mismatch")
        if "rtt_empty" in kinds:
            goal_require(empty and next(iter(rows.values()))["count"] == 0, "goal_value_unavailable")
        facts.rtt = rows
    elif intent == "get_flow_stats":
        if selected:
            goal_require(not kinds & {"total", "several", "empty"}, "goal_object_mismatch")
        for alias in objects:
            row = facts.flows.get(alias)
            goal_require(row and row["summary"] in cited, "goal_evidence_mismatch")
            goal_require(_target(session, row["summary"], conditions, "flow"), "goal_object_mismatch")
    elif intent in ("analyze_tcp", "analyze_connections"):
        goal_require(not selected or "instances" not in kinds, "goal_object_mismatch")
        for alias in objects:
            goal_require(alias in facts.connections and alias in cited, "goal_evidence_mismatch")
            goal_require(_target(session, alias, conditions, "connection"), "goal_object_mismatch")
    elif intent == "inspect_packets":
        requested = set(conditions.get("evidence_ids", ()))
        goal_require(not selected and (not requested or requested == (objects or set(facts.packets))),
                     "goal_object_mismatch")
        if direction:
            goal_require(all(row["direction"] == direction for row in facts.packets.values()),
                         "goal_direction_mismatch")
        if kinds - {"packet_obj", "packet_dir"}:
            goal_require(len(facts.packets) == 1, "goal_ambiguous")
    elif intent == "compare_links":
        requested = set(conditions.get("link_ids", ()))
        goal_require(not selected and (not requested or requested == (objects or set(facts.links))),
                     "goal_object_mismatch")
    return facts


def _bind(part: str, facts: _Facts, cited: frozenset[str], loss: bool, collected: bool) -> tuple[str, Record]:
    """Fail-closed: only locally renderable facts bound to a cited object and scope are accepted."""
    for pattern, kind in _SENTENCES:
        match = pattern.fullmatch(part)
        if match is None:
            continue
        group = match.groupdict()
        slot = group.get("n", "")
        if kind == "total":
            require(slot in {str(v) for v in facts.totals}, "unsupported_number")
            require(facts.host_flows is None or slot == str(facts.host_flows), "unsupported_number")
        elif kind == "several":
            require(any(v > 1 for v in facts.totals)
                    and (facts.host_flows is None or facts.host_flows > 1), "unsupported_claim")
        elif kind == "empty":
            require(0 in facts.totals
                    and (facts.host_flows is None or facts.host_flows == 0), "unsupported_claim")
        elif kind == "packet_bytes":
            require(any(slot == str(r["captured_bytes"]) for r in facts.packets.values()),
                    "unsupported_number")
        elif kind == "packet_obj":
            row = facts.packets.get(group["obj"])
            require(row is not None and slot == str(row["captured_bytes"]), "unsupported_number")
        elif kind == "packet_dir":
            row = facts.packets.get(group["obj"])
            require(row is not None and row["direction"] == group["v"], "unsupported_direction")
        elif kind == "direction":
            require(group["v"] in {r["direction"] for r in facts.packets.values()},
                    "unsupported_direction")
        elif kind == "rtt_count":
            require(any(slot == str(r["count"]) for r in facts.rtt.values()), "unsupported_number")
        elif kind == "rtt_stat":
            key = _RTT_KEY[group["m"]]
            require(any(slot == str(r[key]) for r in facts.rtt.values()
                        if r.get(key) is not None), "unsupported_number")
        elif kind == "rtt_mean":
            pair = [group["num"], group["den"]]
            require(any(r.get("mean_ns") is not None
                        and pair == [str(v) for v in r["mean_ns"]] for r in facts.rtt.values()),
                    "unsupported_number")
        elif kind == "rtt_unit":
            require(facts.unit is not None and group["v"] == facts.unit, "unsupported_unit")
        elif kind == "rtt_empty":
            require(any(r["count"] == 0 for r in facts.rtt.values()), "unsupported_claim")
        elif kind == "link_state":
            row = facts.links.get(group["obj"])
            require(row is not None and row["state"] == group["v"], "unsupported_state")
        elif kind == "link_loss":
            row = facts.links.get(group["obj"])
            require(row is not None and type(row.get("loss_ppm")) is int, "loss_not_proven")
            require(slot == str(row["loss_ppm"]), "unsupported_number")
        elif kind == "link_count":
            require(slot == str(len(facts.links)), "unsupported_number")
        elif kind == "compared":
            require(len(facts.links) >= 1, "unsupported_claim")
        elif kind == "one_link":
            require(len(facts.links) == 1, "unsupported_claim")
        elif kind == "no_evidence":
            require(not cited and not collected, "unsupported_claim")
        elif kind == "loss":
            require(loss, "loss_not_proven")
        elif kind in ("conn_handshake", "conn_close", "conn_packets", "conn_rst", "conn_retx"):
            row = facts.connections.get(group["obj"])
            require(row is not None, "unsupported_claim")
            if kind == "conn_handshake":
                require(row["handshake"] == group["v"], "unsupported_state")
            elif kind == "conn_close":
                require(row["close"] == group["v"], "unsupported_state")
            elif kind == "conn_packets":
                require(slot == str(row["packets"]), "unsupported_number")
            elif kind == "conn_rst":
                require(row.get("rst") is not None, "unsupported_claim")
            else:
                counts = row.get("counts")
                require(type(counts) is dict, "unsupported_claim")
                require(slot == str(counts.get("suspected_retransmission", 0)),
                        "unsupported_number")
        elif kind == "instances":
            require(slot in {str(v) for v in facts.instances}, "unsupported_number")
            require(facts.host_connections is None or slot == str(facts.host_connections),
                    "unsupported_number")
        elif kind in ("flow_total", "bytes_total"):
            row = facts.flows.get(group["obj"])
            require(row is not None and row["summary"] in cited, "unsupported_claim")
            require(slot == str(_flow_total(row, int(kind == "bytes_total"))), "unsupported_number")
        elif kind in ("flow_packets", "flow_bytes"):
            row = facts.flows.get(group["obj"])
            require(row is not None, "unsupported_claim")
            stats = row.get(group["v"])
            require(type(stats) is list and len(stats) == 4, "unsupported_claim")
            index = 0 if kind == "flow_packets" else 1
            require(slot == str(stats[index]), "unsupported_number")
        return kind, group
    raise Rejected("unsupported_claim")


def _ownership(session: Any, cited: frozenset[str]) -> None:
    for alias in cited:
        domain = alias.split("_", 1)[0]
        require(domain in EVIDENCE, "evidence_domain")
        try:
            session.resolve(alias, domain)
        except (ValueError, TypeError, TimeoutError, OverflowError):
            raise Rejected("evidence_unavailable") from None


def validate(text: str, published: frozenset[str], results: list[Record],
             session: Any, goal: Record | None = None) -> tuple[Record, str, str | None]:
    """Return the locally corrected report, the mapped confidence and the claimed one."""
    obj = strict_json(text)
    # Disjoint formats. A malformed selection is never retried as prose.
    # Retain strict validation of complete R05 drafts for compatibility.
    selection = "facts" in obj
    if selection:
        require(goal is not None, "report_fields")
        obj = render(obj, published, results, goal)
    require(set(obj) == set(FIELDS), "report_fields")
    finding = obj["finding"]
    require(type(finding) is str and 0 < len(finding) <= MAX_FINDING, "report_finding")
    ids = obj["evidence_ids"]
    require(type(ids) is list and len(ids) <= MAX_EVIDENCE
            and all(type(i) is str for i in ids) and len(set(ids)) == len(ids), "report_evidence")
    cited = frozenset(ids)
    require(cited <= published, "unknown_evidence")
    causes = obj["possible_causes"]
    require(type(causes) is list and len(causes) <= MAX_LIST
            and all(type(c) is str and 0 < len(c) <= MAX_ITEM for c in causes), "report_causes")
    claimed = obj["confidence"]
    require(type(claimed) is str and claimed in CONFIDENCE, "report_confidence")
    limits = obj["limitations"]
    require(type(limits) is list and len(limits) <= MAX_LIMITS
            and all(type(l) is str and l in ALLOWED_LIMITS for l in limits)
            and len(set(limits)) == len(limits), "report_limitations")
    advice = obj["recommendations"]
    require(type(advice) is list and len(advice) <= MAX_LIST
            and all(type(r) is str and 0 < len(r) <= MAX_ITEM for r in advice), "report_recommendations")
    require(not text_unsafe(finding), "unsafe_report")
    for value in (*causes, *advice):
        require(not text_unsafe(value, numbers=True), "unsafe_report")

    acc = _Support()
    for doc in results:
        used = bool(cited.intersection(doc["evidence_ids"]))
        if used or doc["status"] != "ok":
            acc.limits.update(doc["limitations"])
            acc.weak = (acc.weak or doc["status"] != "ok"
                        or bool(WEAK_LIMITS.intersection(doc["limitations"])))
        if used:
            _collect(doc["data"], cited, acc)
    require(acc.limits <= set(limits), "missing_limitations")
    _ownership(session, cited)

    clean = _NOISE.sub(" ", _ALIAS.sub(" ", finding))
    numbers = _NUMBER.findall(clean)
    for token in numbers:
        value = float(token) if "." in token else int(token)
        require(value in acc.numbers, "unsupported_number")
    require(set(_UNIT.findall(clean)) <= acc.units, "unsupported_unit")
    require(set(_DIRECTION.findall(clean)) <= acc.directions, "unsupported_direction")
    require(set(_STATE.findall(clean)) <= acc.states, "unsupported_state")
    if _LOSS.search(clean):
        require(acc.link_loss or acc.flow_loss, "loss_not_proven")
    for cause in causes:
        lowered = cause.lower()
        require(not any(word in lowered for word in _OVERCLAIM), "cause_overclaim")
        require(cause in _CAUSES, "unsupported_cause")
    recommended: set[str] = set()
    for item in advice:
        require(not _ROUTE.search(item), "unsafe_recommendation")
        require(not (_CHANGE_TARGET.search(item) and _CHANGE_ACTION.search(item)),
                "unsafe_recommendation")
        preferred = PREFERRED.get(item)
        if preferred is not None:
            recommended.add(preferred)
        else:
            require(item in _ADVICE, "unsupported_recommendation")
    if recommended:
        # Bind the advice to the real, complete, currently-valid preferred set: reject a
        # non-member, an empty decision, an expired window, and any partial tie winner.
        require(acc.preferred, "unsupported_recommendation")
        require("expired" not in acc.limits, "unsupported_recommendation")
        require(recommended == acc.preferred, "unsupported_recommendation")

    parts = [part.strip() for part in finding.split(".")]
    parts = [part for part in parts if part]
    require(parts, "unsupported_claim")
    if goal is not None and goal["intent"] != "diagnose":
        facts = _goal_check(goal, parts, results, cited, session)
    else:
        facts = _facts(results, cited, session)
    bound = [_bind(part, facts, cited, acc.flow_loss, bool(results)) for part in parts]

    if goal is not None:
        goal_require(cited, "report_no_facts")
        check_support(goal, bound, causes, advice, results, cited)

    if not cited or acc.weak:
        local = "insufficient"
    elif not numbers:
        local = "low"
    elif any(alias.startswith(("sum_", "cfg_")) for alias in cited):
        local = "high"
    else:
        local = "medium"
    report = {"finding": finding, "evidence_ids": sorted(cited), "possible_causes": list(causes),
              "confidence": local, "limitations": sorted(set(limits)), "recommendations": list(advice)}
    return report, local, None if selection else claimed


def fallback(published: frozenset[str], results: list[Record]) -> Record:
    """Marked-incomplete local report. Never invents a finding or a cause."""
    limits = {"incomplete"}
    for doc in results:
        limits.update(doc["limitations"])
    evidence = sorted(published)
    if len(evidence) > MAX_EVIDENCE:
        evidence = evidence[:MAX_EVIDENCE]
        limits.add("truncated")
    return {"finding": "insufficient_evidence", "evidence_ids": evidence, "possible_causes": [],
            "confidence": "insufficient", "limitations": sorted(limits), "recommendations": []}
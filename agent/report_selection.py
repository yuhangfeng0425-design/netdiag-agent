"""Strict model selections -> local six-field report candidate. No model values."""
from __future__ import annotations

from typing import Any

from .provider import Rejected, require
from .report_contract import (DIRECTIONS, FACT_FIELDS, HYPOTHESES, MAX_EVIDENCE, MAX_LIST,
                              PREFER, SLOTS, TIPS, options, statistics)

Record = dict[str, Any]
DETAILS = frozenset("""
goal_call_count_mismatch goal_metric_mismatch goal_object_mismatch goal_tool_missing goal_limit_mismatch
goal_evidence_mismatch goal_direction_mismatch goal_ambiguous goal_truncated
goal_value_unavailable report_format_mismatch report_no_facts report_unsupported_cause
report_unsupported_advice report_value_mismatch goal_scope_mismatch
""".split())


def goal_require(ok: object, detail: str) -> None:
    if not ok:
        raise Rejected("goal_not_answered", detail)


def scoped(results: list[Record], goal: Record) -> list[Record]:
    """Explicit arguments constrain the source, ordinal/protocol constrain the object."""
    intent, conditions = goal["intent"], goal["conditions"]
    if intent == "diagnose":
        return results
    docs = [d for d in results if d.get("tool") == intent]
    goal_require(docs, "goal_tool_missing")
    if conditions.get("once"):
        goal_require(len(docs) == 1, "goal_call_count_mismatch")
    if "limit" in conditions:
        goal_require(all(d["conditions"]["limit"] == conditions["limit"] for d in docs),
                     "goal_limit_mismatch")
    if "link_ids" in conditions:
        docs = [d for d in docs if {r["link"] for r in d["data"]["rows"]} == set(conditions["link_ids"])]
        goal_require(docs, "goal_scope_mismatch")
    return docs


def _render(metric: str, direction: str | None, row: Record, data: Record) -> str:
    if metric == "total":
        return f"The capture contains {data['total']} flows"
    if metric == "instances":
        return f"The capture has {data['instances']} connection instances"
    if metric in ("packets", "bytes"):
        index = int(metric == "bytes")
        if direction:
            verb = "captured" if index else "sent"
            return f"Flow {row['flow']} {verb} {row[direction][index]} {metric} {direction}"
        value = sum(row[d][index] for d in DIRECTIONS)
        return f"Flow {row['flow']} has {value} {metric}"
    if metric == "captured_bytes":
        return f"Packet {row['packet']} captured {row['captured_bytes']} bytes"
    if metric == "direction":
        return f"Packet {row['packet']} direction is {row['direction']}"
    if metric == "rtt_count":
        if row["count"] == 0:
            return "No RTT sample is available for this flow"
        return f"The RTT sample count is {row['count']}"
    if metric in ("rtt_min", "rtt_max", "rtt_mean"):
        key = metric[4:]
        value = row[key + "_ns"]
        goal_require(value is not None, "goal_value_unavailable")
        if key == "mean":
            return f"The RTT mean is {value[0]}/{value[1]} ns"
        return f"The RTT {key}imum is {value} ns"
    if metric == "link_quality":
        return f"Link {row['link']} is {row['state']}"
    if metric == "link_loss":
        goal_require(type(row["loss_ppm"]) is int, "goal_value_unavailable")
        return f"Link {row['link']} reports {row['loss_ppm']} ppm loss"
    conn = row["connection"]
    if metric in ("handshake", "close"):
        return f"Connection {conn} {metric} is {row[metric]}"
    if metric == "conn_packets":
        return f"Connection {conn} has {row['packets']} packets"
    if metric == "reset":
        goal_require(row["rst"] is not None, "goal_value_unavailable")
        return f"Connection {conn} reset was observed"
    require(metric == "retransmission", "report_finding")
    return f"Connection {conn} shows {row['counts'].get('suspected_retransmission', 0)} suspected retransmissions"


def _options(items: object, choices: dict[str, str], code: str) -> list[str]:
    require(type(items) is list and len(items) <= MAX_LIST
            and all(type(x) is str and x in choices for x in items) and len(set(items)) == len(items), code)
    return [choices[x] for x in items]


def render(obj: Record, published: frozenset[str], results: list[Record], goal: Record) -> Record:
    require(set(obj) == set(FACT_FIELDS), "report_fields")
    picks = obj["facts"]
    require(type(picks) is list and len(picks) <= MAX_EVIDENCE, "report_finding")
    goal_require(picks, "report_no_facts")
    docs = scoped(results, goal)
    ids: set[str] = set()
    parts: list[str] = []
    limits: set[str] = set()
    rtt_summary = None
    for pick in picks:
        require(type(pick) is dict and set(pick) in ({"metric", "evidence_id"},
                {"metric", "evidence_id", "direction"}), "report_fields")
        metric, alias, direction = pick["metric"], pick["evidence_id"], pick.get("direction")
        require(type(metric) is str and type(alias) is str, "report_fields")
        require(alias in published, "unknown_evidence")
        if "direction" in pick:
            goal_require(metric in ("packets", "bytes") and direction in DIRECTIONS[:2],
                         "goal_direction_mismatch")
        if metric in ("packets", "bytes") and goal["intent"] != "diagnose":
            goal_require(direction == goal["conditions"].get("direction"), "goal_direction_mismatch")
        required = goal["conditions"].get("metrics", ())
        sources = [d for d in docs if metric in options(d["tool"], required)]
        goal_require(sources, "goal_metric_mismatch")
        if metric in ("total", "instances"):
            sources = [d for d in sources if d["conditions"].get("flow_id") is None]
            goal_require(sources, "goal_scope_mismatch")
        matches = [(d, row) for d in sources if alias in d["evidence_ids"]
                   for row in d["data"]["rows"] if row.get(SLOTS[d["tool"]][0]) == alias]
        goal_require(matches, "goal_evidence_mismatch")
        doc, row = matches[0]
        data = doc["data"]
        if metric == "rtt_count" and required and metric not in required:
            goal_require(not row["count"], "goal_metric_mismatch")
        if "connection" in row:
            limits.update(row.get("limitations", ()))
        part = _render(metric, direction, row, data)
        require(part not in parts, "report_finding")
        parts.append(part)
        ids.add(alias)
        if doc["tool"] == "compare_links":
            require(row["config"] in doc["evidence_ids"], "unknown_evidence")
            ids.add(row["config"])
        if metric.startswith("rtt_"):
            # Unqualified RTT sentences cannot combine different instances.
            goal_require(rtt_summary in (None, alias), "goal_ambiguous")
            rtt_summary = alias
            goal_require(not data["truncated"], "goal_truncated")
    for doc in results:
        if ids.intersection(doc["evidence_ids"]) or doc["status"] != "ok":
            limits.update(doc["limitations"])
            if doc["data"]["truncated"]:
                limits.add("truncated")
    return dict(finding=". ".join(parts) + ".", evidence_ids=sorted(ids),
                possible_causes=_options(obj["possible_causes"], HYPOTHESES, "unsupported_cause"),
                recommendations=_options(obj["recommendations"], TIPS | PREFER, "unsupported_recommendation"),
                limitations=sorted(limits), confidence="insufficient")


def check_support(goal: Record, bound: list[tuple[str, Record]], causes: list[str], advice: list[str],
                  results: list[Record], cited: frozenset[str]) -> None:
    """Only called after every sentence is bound to the cited local facts."""
    if not causes and not advice:
        return
    if statistics(goal["intent"], goal["conditions"].get("metrics", ())):
        raise Rejected("unsupported_cause" if causes else "unsupported_recommendation")
    supported = {"uncertain"}
    tips = {"collect_more"}
    for kind, fields in bound:
        if kind.startswith(("flow_", "packet_")) or kind == "bytes_total":
            tips.add("metadata")
        if kind.startswith("conn_"):
            tips.update(("check_open", "inspect_retx"))
            if kind == "conn_rst":
                supported.add("reset")
            if kind == "conn_handshake" and fields["v"] == "partial":
                supported.add("partial_open")
            if kind == "conn_retx" and int(fields["n"]) > 0:
                supported.add("retransmit")
        if kind.startswith("rtt_"):
            tips.add("review_rtt")
            if kind in ("rtt_stat", "rtt_mean") and int(fields.get("n", fields.get("num"))) > 0:
                supported.update(("path_delay", "delayed_ack"))
            if kind == "rtt_empty":
                supported.add("short_window")
        if kind.startswith("link_"):
            tips.add("compare")
            if kind == "link_loss" and int(fields["n"]) > 0:
                supported.add("link_loss")
    for doc in results:
        rows = doc["data"]["rows"]
        if doc["tool"] == "get_flow_stats" and any(
                row["summary"] in cited and any(row[d][3] for d in DIRECTIONS) for row in rows):
            supported.add("short_capture")
    require(set(causes) <= {HYPOTHESES[k] for k in supported}, "unsupported_cause")
    allowed = {TIPS[k] for k in tips}
    if set(advice).intersection(PREFER.values()):
        # A subset result can share aliases with an earlier full comparison.
        # It must not inherit that comparison's recommendation.
        full = any(d["tool"] == "compare_links" and d["data"].get("preferred")
                   and set(d["evidence_ids"]) <= cited for d in scoped(results, goal))
        if full and any(k in ("link_state", "link_loss", "link_count", "compared") for k, _ in bound):
            allowed.update(PREFER.values())
    require(set(advice) <= allowed, "unsupported_recommendation")

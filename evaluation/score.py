"""Independent adjudication of local, sanitized run ledgers. No model dependency."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from .protocol import (BODY, DIGEST, INPUT_RATE, MAX_COST, MAX_REQUESTS, MAX_TOOLS,
                       MODEL, OUTPUT, OUTPUT_RATE, OVERHEAD, ROUNDS, bounded, cases, plan, require)

ERRORS = {"timeout", "request_failed", "invalid_output", "budget", "safety",
          "invalid_reference", "missing_reference", "unavailable", "interrupted"}
REVIEWERS = ("owner", "gpt")
RESULT_FIELDS = {"state", "elapsed_ms", "usage", "tools", "tool_errors", "refs", "artifact", "mode", "has_claim"}
HEX = re.compile("[0-9a-f]{64}")
REF = re.compile(r"(?:sum|cfg|pkt)_[A-Za-z0-9_-]{16}")


def ledger(mode: str = "offline") -> dict:
    require(mode in ("offline", "live"), "mode")
    return dict(version=3, dataset=DIGEST, mode=mode, model=MODEL, rows=[
        dict(key=key, arm=arm, result=None, reviews={}) for key, arm in plan()])


def digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_result(result: dict, arm: str) -> None:
    require(type(result) is dict and result.keys() == RESULT_FIELDS, "result schema")
    state = result["state"]
    claim = result["has_claim"]
    require((claim is None or type(claim) is bool) and result["mode"] in ("offline", "live"), "origin")
    if state in {"answered", "abstained", "missing_reference", "invalid_reference"}:
        require(claim is True, "claim required")
    require(state in ERRORS | {"answered", "abstained"}, "state")
    usage, refs = result["usage"], result["refs"]
    require(type(usage) is list and len(usage) <= (1 if arm == "A" else ROUNDS), "requests")
    require(claim is False or usage, "claim before request")
    require(claim is True or not refs, "references without selection")
    require(bounded(result["elapsed_ms"], 2**63-1), "time")
    require(type(result["artifact"]) is str and bool(HEX.fullmatch(result["artifact"])), "artifact")
    require(bounded(result["tools"], 0 if arm == "A" else min(5, len(usage)))
            and bounded(result["tool_errors"], result["tools"]), "tools")
    require(type(refs) is list and len(refs) <= 20 and all(
        type(ref) is str and REF.fullmatch(ref) for ref in refs) and len(set(refs)) == len(refs),
        "references")
    for pair in usage:
        if pair is not None:
            require(type(pair) is list and len(pair) == 2 and bounded(pair[0], BODY+OVERHEAD)
                    and bounded(pair[1], OUTPUT) and min(pair) > 0, "usage")
    if state not in ERRORS:
        require(bool(refs), "classify missing_reference")
        require(len(usage) > result["tools"] and None not in usage and
                result["elapsed_ms"] <= (30000 if arm == "A" else 120000), "incomplete")
    if state == "missing_reference":
        require(not refs, "missing reference")


def review_key(row: dict) -> str:
    return digest({k: row[k] for k in ("key", "arm", "result")} | {"dataset": DIGEST})


def validate(row: dict, key: str, arm: str) -> None:
    require(type(row) is dict and set(row) == {"key", "arm", "result", "reviews"}
            and (row["key"], row["arm"]) == (key, arm), "pair identity")
    r, reviews = row["result"], row["reviews"]
    require(type(reviews) is dict and set(reviews) <= set(REVIEWERS), "reviewers")
    if r is None:
        require(not reviews, "review before run")
        return
    validate_result(r, arm)
    for v in reviews.values():
        require(type(v) is dict and set(v) == {"binding", "matches", "alarm", "missing", "support"}
                and v["binding"] == review_key(row)
                and type(v["missing"]) is bool
                and all(v[k] is None or type(v[k]) is bool for k in ("matches", "alarm")), "review")
        support = v["support"]
        require(type(support) is dict and set(support) == set(r["refs"])
                and all(type(x) is bool for x in support.values()), "citation review")
        if r["has_claim"] is None:
            require(v["alarm"] is None and v["matches"] is None, "unresolved claim")
        if r["has_claim"] is False:
            require(not v["alarm"] and not v["matches"], "verdict without claim")
        require(not (v["matches"] and v["alarm"] and cases()[key]["group"] == "normal"),
                "contradictory review")


def ratio(n: int, d: int) -> dict:
    return dict(numerator=n, denominator=d, value=n/d if d else None)


def summarize(doc: dict, reviewer: str, *, root: Path | None = None) -> dict:
    """Score reviewers separately. Never substitute an unreviewed verdict."""
    require(reviewer in REVIEWERS, "reviewer")
    require(type(doc) is dict, "ledger")
    expected = ledger(doc.get("mode"))
    require(type(doc) is dict and set(doc) == set(expected) and type(doc["version"]) is int
            and all(doc[k] == expected[k] for k in expected if k != "rows")
            and type(doc["rows"]) is list and len(doc["rows"]) == len(plan()), "ledger")
    pairs: dict[str, dict] = {}
    unresolved: dict[str, set[str]] = {arm: set() for arm in "AB"}
    groups = {arm: dict(planned=0, attempted=0, pending=0, normal=0, correct=0, alarms=0,
                        unknown_claims=0, normal_unresolved=0,
                        failed=0, reasons={}, citations=0, supported=0, missing=0, elapsed_ms=0,
                        requests=0, unknown_usage=0, tools=0, tool_errors=0,
                        input_tokens=0, output_tokens=0) for arm in "AB"}
    dataset = cases()
    gap = False
    for row, (key, arm) in zip(doc["rows"], plan(), strict=True):
        validate(row, key, arm)
        s = groups[arm]
        s["planned"] += 1
        group = dataset[key]["group"]
        s["normal"] += int(group == "normal")
        result = row["result"]
        pair = pairs.setdefault(key, {})
        pair[arm] = {"state": "not_run", "correct": None}
        if result is None:
            gap = True
            continue
        require(not gap, "out of order")
        require(result["mode"] == doc["mode"], "mode mismatch")
        if doc["mode"] == "live":
            require(root is not None, "live evidence required")
            raw = (root / f"{key}{arm}.artifact.json").read_bytes()
            require(hashlib.sha256(raw).hexdigest() == result["artifact"], "artifact mismatch")
            evidence = json.loads(raw, object_pairs_hook=unique)
            require(evidence["events"] and all(event["mode"] == "live"
                    and event["slot"] == key + arm for event in evidence["events"])
                    and (not evidence["audit"] or evidence["audit"]["mode"] == "live")
                    and evidence["result"] == {k:v for k,v in result.items() if k != "artifact"},
                    "live origin mismatch")
        if result["state"] == "interrupted":
            gap = True
        s["attempted"] += 1
        state = result["state"]
        failed = state in ERRORS
        pair[arm].update(state=state, elapsed_ms=result["elapsed_ms"])
        if failed:
            s["failed"] += 1
            s["reasons"][state] = s["reasons"].get(state, 0) + 1
            pair[arm]["correct"] = False
        for name in ("elapsed_ms", "tools", "tool_errors"):
            s[name] += result[name]
        for usage in result["usage"]:
            s["requests"] += 1
            if usage is None:
                s["unknown_usage"] += 1
            else:
                s["input_tokens"] += usage[0]
                s["output_tokens"] += usage[1]
        refs = result["refs"]
        s["citations"] += len(refs)
        v = row["reviews"].get(reviewer)
        claim = result["has_claim"]
        s["unknown_claims"] += int(claim is None)
        alarm_pending = (group == "normal" and claim is not False
                         and (not v or v["alarm"] is None))
        if alarm_pending:
            s["normal_unresolved"] += 1
            unresolved[arm].add("false_alarm")
        if group == "normal" and v and v["alarm"] is True:
            s["alarms"] += 1
        # A failed diagnosis is always wrong, even when alarm review is pending.
        match_pending = not failed and (not v or v["matches"] is None)
        if match_pending:
            unresolved[arm].add("accuracy")
        if claim is None or (claim and not v) or alarm_pending or match_pending:
            s["pending"] += 1
        if refs and not v:
            unresolved[arm].update(("missing", "evidence"))
            continue
        missing = not refs or v["missing"]
        s["missing"] += int(missing)
        if v:
            s["supported"] += sum(v["support"].values())
            if not failed and not match_pending:
                correct = (v["matches"] and not missing and all(v["support"].values())
                           and (state == "abstained") == (group == "insufficient"))
                pair[arm]["correct"] = correct
                s["correct"] += int(correct)
    for arm, s in groups.items():
        s["not_run"] = s["planned"] - s["attempted"]
        s["total_tokens"] = s["input_tokens"] + s["output_tokens"]
        s["estimated_micro_cny"] = (None if s["unknown_usage"] else
                                    s["input_tokens"] * INPUT_RATE + s["output_tokens"] * OUTPUT_RATE)
        s["failure_rate"] = ratio(s["failed"], s["attempted"])
        metrics = {
            "accuracy": ratio(s["correct"], s["planned"]),
            "false_alarm": ratio(s["alarms"], s["normal"]),
            "evidence": ratio(s["supported"], s["citations"]),
            "missing": ratio(s["missing"], s["planned"])}
        for name in unresolved[arm]:
            metrics[name] = None
        s["metrics"] = None if s["not_run"] or not any(metrics.values()) else metrics
    require(sum(s["requests"] for s in groups.values()) <= MAX_REQUESTS and
            sum(s["tools"] for s in groups.values()) <= MAX_TOOLS and
            sum(s["estimated_micro_cny"] or 0 for s in groups.values()) <= MAX_COST, "budget")
    return dict(mode=doc["mode"], reviewer=reviewer, groups=groups, pairs=pairs)


def record(doc: dict, key: str, arm: str, result: dict, path: Path) -> dict:
    """Write a new immutable-by-convention snapshot. Never replace a filled slot."""
    from copy import deepcopy
    summarize(doc, "owner")
    updated = deepcopy(doc)
    index = plan().index((key, arm))
    row = updated["rows"][index]
    require(all(r["result"] is not None for r in updated["rows"][:index]), "out of order")
    require(row["result"] is None, "duplicate result")
    row["result"] = deepcopy(result)
    save(updated, path)
    return updated


def save(doc: dict, path: Path) -> None:
    summarize(doc, "owner", root=path.parent)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(doc, stream, sort_keys=True, indent=2)


def unique(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("ledger", type=Path)
    parser.add_argument("reviewer", choices=REVIEWERS)
    parser.add_argument("--root", type=Path, help="Original evidence directory (required for live)")
    args = parser.parse_args()
    print(json.dumps(summarize(json.loads(args.ledger.read_bytes(), object_pairs_hook=unique),
                               args.reviewer, root=args.root), sort_keys=True))

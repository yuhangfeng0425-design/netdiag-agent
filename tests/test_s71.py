"""S7.1 only. Synthetic inputs and explicit offline providers."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
import subprocess
import sys
import time

import pytest

from evaluation import protocol as p, samples, score, runner

from agent import loop, provider
from agent.session import DiagnosticSession
from analyzer import analyze_capture
from flow_samples import frame, read_frames
from s53_provider import Fake, call, message


def selection(ref):
    return message(json.dumps(dict(facts=[dict(metric="packets", evidence_id=ref)],
                                   possible_causes=[], recommendations=[])))


def test_product_publication_boundary(tmp_path):
    """Same real local evidence, once without and once with in-loop publication."""
    result = analyze_capture(read_frames(tmp_path / "case", [frame(), frame(reverse=True)]))
    session = DiagnosticSession(result)
    question = "How many packets are in the first flow?"
    args = {"flow_id": None, "limit": 1}
    try:
        doc = json.loads(session.dispatch("get_flow_stats", json.dumps(args)))
        ref = doc["data"]["rows"][0]["summary"]
        assert session.resolve(ref, "sum") is not None
        early = Fake(lambda docs, wire, n: selection(ref))
        refused = loop.diagnose(session, question, early)
        assert len(early.bodies) == 1 and len(early.wires[0]["tools"]) == 6
        assert ref.encode() not in early.bodies[0] and len(early.wires[0]["input"]) == 2
        assert refused["mode"] == "fake" and refused["published"] == 0
        assert refused["status"] != "PASS" and refused["error_detail"] == "goal_tool_missing"
        normal = Fake(lambda docs, wire, n: call("get_flow_stats", args, "flows")
                      if n == 1 else selection(docs[0]["data"]["rows"][0]["summary"]))
        good = loop.diagnose(session, question, normal)
        assert early.bodies[0] == normal.bodies[0]
        assert good["mode"] == "fake" and good["status"] == "PASS"
        assert good["requests"] == 2 and good["tool_calls"] == 1
        assert good["report"]["evidence_ids"] == [ref]
        print("S71-F01 fake: pre-dispatch ->", refused["status"], refused["error_detail"],
              "published=0; in-loop dispatch ->", good["status"], "requests=2 tools=1")
    finally:
        session.close()


def test_frozen_coverage_and_provenance():
    cases = p.cases()
    assert tuple(cases) == samples.IDS
    assert len(p.plan()) == len(set(p.plan())) == 24
    assert Counter(c["group"] for c in cases.values()) == {
        "normal": 4, "abnormal": 4, "insufficient": 4}
    cases.update(p.cases(historical=True))
    categories = {v for c in cases.values() for v in c["scenario"].split("+")}
    assert categories >= {"communication", "delay", "random_loss", "multilink", "jitter",
                          "handshake_failure", "rst", "truncation", "out_of_order",
                          "suspected_retransmission", "duplicate_ack"}
    assert len({(c["sha256"], c["question"]) for c in cases.values()}) == 15
    for key, c in cases.items():
        assert samples.sha(samples.source(key)) == c["sha256"]
        assert all(c[k] for k in ("recipe", "truth", "alternative", "verify", "required",
                                  "limits", "source", "rule", "summary"))
        assert (c["rule"] == "supported_abstention") == (c["group"] == "insufficient")


def test_historical_measurements_are_local_only():
    rows = samples.history_table(samples.source("E06"))
    assert rows["B/L2"]["p50_ns"] - rows["A/L2"]["p50_ns"] == 50_047_805
    assert rows["C/L2"]["jitter_ns"] - rows["B/L2"]["jitter_ns"] == 9_550_704
    assert [(rows["B/"+k]["timeouts"], rows["B/"+k]["sent"]) for k in ("L1", "L2", "L3")] == [
        (0, 100), (0, 100), (9, 100)]
    assert rows["B/L1"]["p95_ns"] < rows["B/L2"]["p95_ns"] <= 100_000_000
    for key in samples.HISTORY:
        case = p.cases(historical=True)[key]
        assert case["summary"] == {s: rows[s] for s in case["recipe"].split()}
        assert not case["initial_refs"]
        assert key not in p.cases()


def test_limits_and_full_schedule_without_io():
    assert (p.MODEL, p.BODY, p.OVERHEAD, p.OUTPUT, p.INPUT_RATE, p.OUTPUT_RATE, p.ROUNDS) == (
        provider.MODEL, provider.MAX_BODY, provider.OVERHEAD_BYTES, provider.MAX_OUTPUT_TOKENS,
        provider.INPUT_RATE, provider.OUTPUT_RATE, provider.MAX_ROUNDS)
    assert p.REQUEST_NS == provider.REQUEST_SECONDS * 10**9
    assert p.RUN_NS == provider.TOTAL_SECONDS * 10**9
    assert provider.CAP_MICRO_CNY == 2_000_000
    b = p.Budget()
    for key, arm in p.plan():
        b.start(key, arm)
        for _ in range(0 if arm == "A" else 5):
            b.request(p.BODY)
            b.response(p.MODEL, p.BODY+p.OVERHEAD, p.OUTPUT, tool=True)
            b.tool_done()
        b.request(p.BODY)
        b.response(p.MODEL, p.BODY+p.OVERHEAD, p.OUTPUT, tool=False)
    assert (b.requests, b.tools, b.outputs, b.cost) == (84, 60, 172032, 13074432)
    with pytest.raises(ValueError, match="duplicate"):
        b.start("E01", "A")


def test_stop_latches_deadlines_and_reservations():
    now = [0]
    b = p.Budget(clock=lambda: now[0])
    b.start("E01", "A")
    b.request(10)
    b.response(p.MODEL, 1, 1, tool=False)
    b.start("E01", "B")
    assert b.request(512) == p.REQUEST_NS
    now[0] = p.REQUEST_NS
    with pytest.raises(ValueError, match="timeout"):
        b.response(p.MODEL, 10, 10, tool=False)
    assert b.cost == 10 + (512+4096)*2+2048*8
    with pytest.raises(ValueError, match="timeout"):
        b.start("E02", "B")
    b = p.Budget(clock=lambda: now[0])
    b.start("E01", "A")
    b.request(10)
    b.response(p.MODEL, 1, 1, tool=False)
    b.start("E01", "B")
    now[0] += p.RUN_NS - 1
    assert b.request(10) == 1
    now[0] += 1
    with pytest.raises(ValueError, match="timeout"):
        b.response(p.MODEL, 1, 1, tool=False)
    b = p.Budget(155647)
    b.start("E01", "A")
    with pytest.raises(ValueError, match="cost budget"):
        b.request(p.BODY)
    assert b.requests == 0
    for model, incoming, tool in ((p.MODEL, None, False), (p.MODEL, 12, True), ("other", 2, False)):
        b = p.Budget()
        b.start("E01", "A")
        b.request(100)
        with pytest.raises(ValueError):
            b.response(model, incoming, 1, tool=tool)
        assert b.stopped and b.requests == 1 and not b.tools
    b = p.Budget()
    b.start("E01", "A")
    b.request(200)
    b.response(p.MODEL, 21, 11, tool=False)
    with pytest.raises(ValueError):
        b.request(200)


def outcome(state="answered", cited=True):
    return dict(state=state, mode="offline",
                has_claim=state in {"answered", "abstained", "missing_reference", "invalid_reference"},
                usage=[[100, 20]], elapsed_ms=100, tools=0, tool_errors=0,
                refs=["sum_0123456789abcdef"] if cited else [],
                artifact=hashlib.sha256(b"offline example").hexdigest())


def review(row, *, matches=True, supports=True, alarm=False, reviewer="owner"):
    row["reviews"][reviewer] = dict(binding=score.review_key(row), matches=matches, alarm=alarm,
                                  missing=False, support={r: supports for r in row["result"]["refs"]})


def test_paired_metrics_manual_review_and_replay(tmp_path):
    doc = score.ledger()
    for row in doc["rows"]:
        key, arm = row["key"], row["arm"]
        row["result"] = outcome("abstained" if key in {"E09","E10","E11","E12"} else "answered")
        if arm == "A" and key == "E01":
            review(row, matches=False, alarm=True)
        elif arm == "A" and key == "E02":
            row["result"] = outcome("timeout", False)
            row["result"]["usage"] = [None]
        elif arm == "A" and key == "E03":
            review(row, supports=False)
        else:
            review(row)
    path = tmp_path / "results.json"
    score.save(doc, path)
    with pytest.raises(FileExistsError):
        score.save(doc, path)
    result = score.summarize(doc, "owner")
    assert result["pairs"]["E02"]["A"]["correct"] is False
    a, b = result["groups"].values()
    assert a["metrics"] == dict(accuracy=score.ratio(9, 12), false_alarm=score.ratio(1, 4),
                                evidence=score.ratio(10, 11), missing=score.ratio(1, 12))
    assert a["failure_rate"] == score.ratio(1, 12) and a["estimated_micro_cny"] is None
    assert b["correct"] == 12 and b["total_tokens"] == 1440 and b["estimated_micro_cny"] == 4320
    assert score.summarize(doc, "gpt")["groups"]["A"]["metrics"] is None
    cli = subprocess.check_output([sys.executable, "-B", "-m", "evaluation.score", str(path), "owner"])
    assert json.loads(cli) == result


def test_incomplete_failures_and_zero_denominators():
    doc = score.ledger()
    empty = score.summarize(doc, "owner")["groups"]["A"]
    assert empty["not_run"] == 12 and empty["failure_rate"]["value"] is None
    for i, row in enumerate(doc["rows"]):
        errors = sorted(score.ERRORS - {"interrupted"})
        row["result"] = outcome(errors[i % len(errors)], False)
        if row["result"]["has_claim"]:
            review(row, matches=False)
    result = score.summarize(doc, "owner")
    for group in result["groups"].values():
        assert group["failed"] == 12 and group["correct"] == 0 and group["missing"] == 12
        assert group["metrics"]["evidence"]["value"] is None
    assert set.union(*(set(g["reasons"]) for g in result["groups"].values())) == score.ERRORS - {"interrupted"}


def test_invalid_or_rebound_records_rejected():
    doc = score.ledger()
    row = doc["rows"][0]
    row["result"] = outcome()
    review(row)
    for change in ({"tools": 1}, {"usage": [[1, 1], [1, 1]]}, {"elapsed_ms": True},
                   {"refs": ["unexpected"]}, {"extra": 1}, {"artifact": "f"*64}):
        bad = deepcopy(doc)
        bad["rows"][0]["result"].update(change)
        with pytest.raises(ValueError):
            score.summarize(bad, "owner")
    doc["rows"][1] = deepcopy(row)
    with pytest.raises(ValueError, match="pair identity"):
        score.summarize(doc, "owner")
    with pytest.raises(ValueError, match="duplicate JSON"):
        score.unique([("state", 1), ("state", 2)])


def test_schema_failure_checkpoint_and_independent_verdicts(tmp_path):
    """Only synthetic offline review decisions. Never score an actual model here."""
    from jsonschema import Draft202012Validator
    schema = json.loads((samples.ROOT / "evaluation/result.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    original = score.ledger()
    validator.validate(original)
    with pytest.raises(ValueError, match="out of order"):
        score.record(original, "E01", "B", outcome(), tmp_path / "bad")
    with pytest.raises(ValueError, match="missing_reference"):
        score.record(original, "E01", "A", outcome(cited=False), tmp_path / "missing")
    doc = score.record(original, "E01", "A", outcome("missing_reference", False), tmp_path / "one")
    assert score.summarize(doc, "owner")["groups"]["A"]["pending"] == 1
    with pytest.raises(ValueError, match="duplicate result"):
        score.record(doc, "E01", "A", outcome(), tmp_path / "duplicate")
    row = doc["rows"][0]
    review(row, matches=False, alarm=True)
    review(row, matches=False, reviewer="gpt")
    failed = outcome("request_failed", False)
    failed.update(usage=[[100,20],None], tools=1, tool_errors=1)
    doc = score.record(doc, "E01", "B", failed, tmp_path / "two")
    validator.validate(doc)
    assert original == score.ledger() and doc == json.loads((tmp_path / "two").read_bytes())
    assert not validator.is_valid(dict(doc, question="extra field"))
    with pytest.raises(ValueError, match="mode mismatch"):
        score.summarize(dict(doc, mode="live"), "owner")
    a, b = score.summarize(doc, "owner")["groups"].values()
    assert a["alarms"] == a["failed"] == 1 and not a["correct"]
    assert not score.summarize(doc, "gpt")["groups"]["A"]["alarms"]
    assert b["unknown_usage"] == b["tool_errors"] == 1 and b["estimated_micro_cny"] is None
    assert b["not_run"] == 11 and b["metrics"] is None


def draft(*facts):
    return message(json.dumps(dict(facts=[dict(metric=m, evidence_id=r) for m, r in facts],
                                   possible_causes=[], recommendations=[])))


def initial_docs(wire):
    return json.loads(wire["input"][2]["content"])["initial_statistics"]


def decide(outputs, wire, n):
    """Offline selector sees only the contract, projected goal and delivered statistics."""
    goal = json.loads(wire["input"][1]["content"])
    docs = initial_docs(wire)
    if wire["tools"] and n == 1:
        packet = docs[0]["data"]["rows"][0]["first_packet"]
        return call("inspect_packets", {"evidence_ids": [packet]}, "inspect")
    tool = goal["intent"]
    ordinal = goal["conditions"].get("select", {}).get("ordinal", 1)
    row = [d for d in docs if d["tool"] == tool][ordinal-1]["data"]["rows"][0]
    metrics = goal["conditions"]["metrics"]
    if tool == "analyze_rtt" and row["count"] == 0:
        metrics = ["rtt_count"]
    return draft(*[(m, row["connection" if tool == "analyze_tcp" else "summary"]) for m in metrics])


def test_campaign_real_serialization_ground_truth_and_isolation(tmp_path):
    root = tmp_path / "paired"
    ledger = runner.run(root, fake_factory=lambda *_: Fake(decide))
    expected = {
        "E01": ["2 packets"], "E02": ["handshake is complete"], "E03": ["maximum is 29 ns"],
        "E04": ["contains 2 flows"], "E05": ["handshake is partial", "reset was observed"],
        "E13": ["handshake is complete", "reset was observed"],
        "E14": ["1 suspected retransmissions"], "E15": ["reset was observed"],
        **{f"E{k:02}": ["No RTT sample"] for k in range(9, 13)}}
    assert json.loads((root / "24.json").read_bytes()) == ledger
    assert runner.checkpoint(root) == (ledger, None)
    relabeled = deepcopy(ledger)
    relabeled["mode"] = "live"
    for slot in relabeled["rows"]:
        slot["result"]["mode"] = "live"
    with pytest.raises(ValueError, match="live origin mismatch"):
        score.summarize(relabeled, "owner", root=root)
    for key, case in p.cases().items():
        requests = []
        for arm in "AB":
            artifact = root / (key + arm + ".artifact.json")
            result = ledger["rows"][p.plan().index((key,arm))]["result"]
            assert result["artifact"] == hashlib.sha256(artifact.read_bytes()).hexdigest()
            data = json.loads(artifact.read_bytes())
            audit = data["audit"]
            assert audit["status"] == "PASS", (key, arm, audit)
            assert audit["mode"] == "fake" and result["mode"] == "offline"
            assert result["state"] == ("abstained" if case["group"] == "insufficient" else "answered")
            assert all(item in audit["report"]["finding"] for item in expected[key])
            assert result["refs"] == audit["report"]["evidence_ids"] and len(result["refs"]) == 1
            if case["group"] == "insufficient":
                assert "no_samples" in audit["report"]["limitations"]
            assert (audit["requests"], result["tools"]) == ((1,0) if arm == "A" else (2,1))
            logs = [e for e in data["events"] if e["event"] == "reserved"]
            assert audit["wire_sha256"] == [e["body_sha256"] for e in logs]
            wire = logs[0]["request"]
            assert not provider.wire_unsafe(provider.encode(wire))
            assert len(wire["input"]) == 3 and all(i["role"] == "user" for i in wire["input"])
            assert wire["tool_choice"] == ("none" if arm == "A" else "auto")
            assert len(wire["tools"]) == (0 if arm == "A" else 6)
            assert json.loads(wire["input"][1]["content"]) == provider.project_question(case["question"])
            normalized = samples.normalized(wire["input"][2]["content"].encode())
            assert normalized == case["summary"]
            # Some formal observations (e.g. handshake=complete) match a label.
            # Independently re-dispatch each projection without consulting any label.
            check = samples.prepare(key, tmp_path / (arm + key))
            try:
                original = provider._Initial(check)
                for raw in original.documents():
                    fields = dict(raw)
                    args = fields.pop("conditions")
                    name = fields.pop("tool")
                    assert json.loads(check.dispatch(name, provider.canonical(args))) == fields
                assert samples.normalized(original.content.encode()) == normalized
            finally:
                check.close()
            assert case["initial_refs"] == list(dict.fromkeys(
                ref for d in normalized["initial_statistics"] for ref in d["evidence_ids"]))
            for hidden in (case["question"], case["verify"], case["sha256"],
                           case["alternative"], '"scenario"', '"truth"', '10.0.0.2'):
                assert hidden not in json.dumps(wire)
            if arm == "B":
                assert logs[1]["request"]["input"][:3] == wire["input"]
                assert audit["tools"] == ["inspect_packets"]
            requests.append({k:v for k,v in wire.items() if k not in ("tools","tool_choice")})
        assert requests[0] == requests[1]
        if key == "E15":
            assert result["refs"] == [initial_docs(wire)[3]["data"]["rows"][0]["connection"]]
    print("offline 12 pairs, 24 validated reports, 36 requests, B tools=12; first inputs equal")


def test_source_scope_and_unpublished_refusal(tmp_path):
    with pytest.raises(provider.Rejected):
        provider.request("How many flows?", [], True, initial={"evidence_ids": []})
    with pytest.raises(provider.Rejected):
        provider._Initial(object())
    session = samples.prepare("E15", tmp_path / "one")
    other = samples.prepare("E15", tmp_path / "two")
    try:
        docs = provider._Initial(session).documents()
        wrong = docs[1]["data"]["rows"][0]["connection"]
        right = docs[3]["data"]["rows"][0]["connection"]
        foreign = provider._Initial(other).documents()[3]["data"]["rows"][0]["connection"]
        q = p.cases()["E15"]["question"]
        for metric, alias in [("reset", wrong), ("handshake", right), ("reset", foreign),
                              ("reset", "sum_0123456789abcdef"), ("reset", docs[0]["evidence_ids"][0])]:
            fake = Fake(lambda *_: draft((metric, alias)))
            r = loop._diagnose(session, q, fake, False, 2000000, arm="A", gate=lambda *_: None)
            assert r["status"] != "PASS"
        # Even an otherwise valid tool request cannot execute on arm A.
        r = loop._diagnose(session, q, Fake(lambda *_: call("get_flow_stats", {"limit":1}, "x")),
                           False, 2000000, arm="A", gate=lambda *_: None)
        assert r["status"] != "PASS" and r["tool_calls"] == 0 and r["requests"] == 1
    finally:
        session.close()
        other.close()


def test_runner_fail_closed_and_no_retry(tmp_path, monkeypatch):
    def forbidden(*args):
        raise AssertionError("no paid transport")
    monkeypatch.setattr(loop, "https_post", forbidden)
    for params in ({}, {"approved": True}, {"approved": True, "fake_factory": lambda *_: None}):
        with pytest.raises(ValueError):
            runner.run(tmp_path / "closed", **params)
    assert not (tmp_path / "closed").exists()
    for key, arm in (("E12","B"), ("E01","B"), ("E06","A")):
        with pytest.raises(ValueError, match="order"):
            p.Budget().start(key, arm)
    root = tmp_path / "zero"
    doc = runner.run(root, fake_factory=lambda *_: forbidden, cap=0)
    assert doc["rows"][0]["result"]["state"] == "budget"
    assert doc["rows"][0]["result"]["usage"] == []
    assert doc["rows"][0]["result"]["has_claim"] is False
    assert runner.checkpoint(root) == (doc, None)
    with pytest.raises(FileExistsError):
        runner.run(root, fake_factory=lambda *_: Fake(decide))


def test_runner_request_reservation_and_interrupt(tmp_path):
    from s53_provider import envelope
    for fault in ("unknown", "drift", "interrupt", "tool_forbidden"):
        root = tmp_path / fault

        def mock(body, window):
            entry = json.loads((root / "E01A.01.json").read_bytes())
            assert entry["event"] == "reserved" and entry["total"] == entry["reserve"]
            assert entry["body_sha256"] == hashlib.sha256(body).hexdigest()
            if fault == "interrupt":
                os._exit(19)
            item = (call("get_flow_stats", {"limit":1}, "x") if fault == "tool_forbidden"
                    else message("{}"))
            response = json.loads(envelope([item], "test_response"))
            if fault == "unknown":
                del response["usage"]
            if fault == "drift":
                response["model"] = "deepseek-other"
            return 200, json.dumps(response).encode()

        doc = runner.run(root, fake_factory=lambda *_: mock)
        slot = doc["rows"][0]["result"]
        assert sum(r["result"] is None for r in doc["rows"]) == 23
        assert slot["state"] == {"unknown":"invalid_output","drift":"safety",
                                 "interrupt":"interrupted","tool_forbidden":"safety"}[fault]
        assert not slot["tools"]
        assert runner.checkpoint(root) == (doc, None)
        assert slot["usage"] == ([[100, 20]] if fault == "tool_forbidden" else [None])
        if fault == "interrupt":
            # Simulate losing only the last publication, not the durable intent.
            (root / "01.json").rename(root / "uncommitted")
            assert runner.checkpoint(root) == (score.ledger(), "E01A")
        else:
            with (root / "E01A.artifact.json").open("ab") as f:
                f.write(b" ")
            with pytest.raises(ValueError, match="artifact drift"):
                runner.checkpoint(root)


def test_runner_stops_blocking_provider_and_preserves_claim(tmp_path, monkeypatch):
    def blocked(*args):
        time.sleep(3)
        raise AssertionError("deadline failure")
    def fake(key, arm):
        if arm == "A":
            return Fake(lambda *_: message(json.dumps({"facts":[{"metric":"reset"}],
                                                       "possible_causes":["reset"]})))
        return blocked
    monkeypatch.setattr(p, "REQUEST_NS", 300_000_000)
    start = time.monotonic()
    doc = runner.run(tmp_path / "slow", fake_factory=fake)
    assert time.monotonic() - start < 2.5
    a, b = doc["rows"][:2]
    assert a["result"]["has_claim"] and a["result"]["state"] == "missing_reference"
    assert b["result"]["state"] == "timeout" and b["result"]["usage"] == [None]
    assert b["result"]["has_claim"] is None  # supervisor killed an in-flight worker
    assert score.summarize(doc, "owner")["groups"]["A"]["pending"] == 1
    review(a, matches=False, alarm=True)
    assert score.summarize(doc, "owner")["groups"]["A"]["alarms"] == 1
    assert runner._selection('{"finding":"canary /tmp/not-safe.pcap"}').keys() == {
        "sha256", "claim", "refs"}


def test_worker_total_deadline_and_unseen_facts(tmp_path, monkeypatch):
    monkeypatch.setattr(p, "RUN_NS", 250_000_000)
    def stall(*args):
        time.sleep(3)
    doc = runner.run(tmp_path / "total", fake_factory=lambda k,a: Fake(decide) if a=="A" else stall)
    assert doc["rows"][1]["result"]["state"] == "timeout"
    session = samples.prepare("E01", tmp_path / "flow")
    try:
        # Claim an unseen packet metric with a genuine but wrong-domain flow anchor.
        ref = provider._Initial(session).documents()[0]["evidence_ids"][0]
        fake = Fake(lambda *_: draft(("captured_bytes", ref)))
        audit = loop._diagnose(session, "Inspect packets", fake, False, 2000000, arm="A",
                               gate=lambda *_: None)
        assert audit["status"] != "PASS" and audit["error_detail"] == "goal_tool_missing"
    finally:
        session.close()


def test_b_only_packet_fact_never_becomes_available_to_a(tmp_path):
    # Exercise the same genuine ID before and after B, without changing the dataset.
    # Identity is public in the summary, but the per-packet byte fact is not.
    session = samples.prepare("E02", tmp_path / "source")
    goal = "Diagnose this capture."
    initial = provider._Initial(session)
    ref = initial.documents()[0]["data"]["rows"][0]["first_packet"]
    def select_packet(outputs, wire, n):
        if n == 1 and wire["tools"]:
            return call("inspect_packets", {"evidence_ids":[ref]}, "additional")
        return draft(("captured_bytes", ref))
    try:
        for order in ("AB", "BA"):
            for arm in order:
                fake = Fake(select_packet)
                audit = loop._diagnose(session, goal, fake, False, 2000000, arm=arm,
                                       gate=lambda *_: None)
                assert fake.bodies[0] == provider.request(goal, [], arm == "A", initial=initial)
                if arm == "B":
                    assert audit["status"] == "PASS" and audit["tools"] == ["inspect_packets"]
                else:
                    assert audit["status"] != "PASS" and not audit["tools"]
    finally:
        session.close()


@pytest.mark.parametrize("probe,error", [("P01", "answer"), ("P02", "output_count"),
                                          ("P03", "invalid_json")])
def test_f04_rejected_diagnosis(tmp_path, probe, error):
    """Only synthetic verdicts. Exercise the actual response and selection gates."""
    from jsonschema import Draft202012Validator
    validator = Draft202012Validator(json.loads(
        (samples.ROOT / "evaluation/result.schema.json").read_bytes()))
    marker = "Unexpected reset detected in this normal capture."

    def malformed(*_):
        item = message(marker)
        if probe == "P01":
            item["content"].append(message(marker)["content"][0])
        if probe == "P02":
            return [item, message(marker, "item_second")]
        return item

    root = tmp_path / probe
    doc = runner.run(root, fake_factory=lambda k, a: Fake(malformed if k+a == "E01A" else decide))
    assert runner.checkpoint(root) == (doc, None)
    assert all(marker.encode() not in f.read_bytes() for f in root.iterdir())
    first = doc["rows"][0]
    result = first["result"]
    artifact = json.loads((root / "E01A.artifact.json").read_bytes())
    events = [event["event"] for event in artifact["events"]]
    for row in doc["rows"][1:]:
        if row["result"] is not None:
            assert row["result"]["state"] in ("answered", "abstained")
            for reviewer in score.REVIEWERS:
                review(row, reviewer=reviewer)
    a = score.summarize(doc, "owner")["groups"]["A"]
    print(probe, json.dumps(dict(state=result["state"], has_claim=result["has_claim"],
          refs=result["refs"], usage=result["usage"], error=artifact["audit"]["error"],
          events=events, stop=artifact["stop"], A=a), sort_keys=True))
    assert artifact["audit"]["error"] == error
    assert events == ["start", "reserved"] + ([] if probe == "P02" else ["usage"]) + (
        ["selection"] if probe == "P03" else [])
    assert result["state"] == ("missing_reference" if probe == "P03" else "invalid_output")
    assert result["refs"] == [] and result["usage"] == ([None] if probe == "P02" else [[100, 20]])
    assert result["has_claim"] is (True if probe == "P03" else None)
    assert a["pending"] == a["normal_unresolved"] == a["failed"] == a["missing"] == 1
    assert a["alarms"] == 0 and a["unknown_claims"] == int(probe != "P03")
    assert a["failure_rate"] == score.ratio(1, a["attempted"])
    if probe == "P02":
        assert artifact["stop"] and a["estimated_micro_cny"] is None
        assert a["attempted"] == 1 and a["metrics"] is None
        assert sum(row["result"] is None for row in doc["rows"]) == 23
    else:
        assert a["attempted"] == 12
        assert a["metrics"] == dict(accuracy=score.ratio(11, 12), false_alarm=None,
                                    evidence=score.ratio(11, 11), missing=score.ratio(1, 12))
    for reviewer in score.REVIEWERS:
        review(first, matches=None, alarm=None, reviewer=reviewer)
        first["reviews"][reviewer]["missing"] = True
    validator.validate(doc)
    assert score.summarize(doc, "gpt")["groups"]["A"] == a
    if probe == "P03":
        first["reviews"]["owner"].update(matches=False, alarm=True)
        judged = score.summarize(doc, "owner")["groups"]["A"]
        assert judged["metrics"]["false_alarm"] == score.ratio(1, 4)
        assert judged["normal_unresolved"] == judged["pending"] == 0
        assert judged["correct"] == 11 and judged["failed"] == 1
        assert score.summarize(doc, "gpt")["groups"]["A"] == a
    else:
        for verdict in (False, True):
            first["reviews"]["owner"]["alarm"] = verdict
            assert not validator.is_valid(doc)
            with pytest.raises(ValueError):
                score.summarize(doc, "owner")
        first["reviews"]["owner"]["alarm"] = None
    path = tmp_path / "reviewed.json"
    score.save(doc, path)
    replay = json.loads(path.read_bytes())
    assert replay == doc and score.summarize(replay, "gpt")["groups"]["A"] == a
    first["result"]["elapsed_ms"] += 1
    with pytest.raises(ValueError, match="review"):
        score.summarize(doc, "gpt")


def test_f04_no_response_and_known_empty(tmp_path):
    def disconnected(*_):
        raise OSError

    def factory(key, arm):
        if arm == "A":
            return Fake(lambda *_: draft())
        if key == "E01":
            return disconnected
        raise AssertionError("unexpected retry")

    root = tmp_path / "no-output"
    doc = runner.run(root, fake_factory=factory)
    assert runner.checkpoint(root) == (doc, None)
    a, b = doc["rows"][:2]
    assert a["result"]["state"] == "invalid_output" and a["result"]["usage"] == [[100, 20]]
    audit = json.loads((root / "E01B.artifact.json").read_bytes())["audit"]
    assert audit["error"] == "transport" and audit["http_status"] == []
    assert b["result"]["state"] == "request_failed" and b["result"]["usage"] == [None]
    assert a["result"]["has_claim"] is b["result"]["has_claim"] is False
    summary = score.summarize(doc, "owner")
    for arm, group in summary["groups"].items():
        assert summary["pairs"]["E01"][arm]["correct"] is False
        assert group["failed"] == group["attempted"] == group["missing"] == 1
        assert group["pending"] == group["alarms"] == group["normal_unresolved"] == 0
    review(b, matches=False, alarm=True)
    with pytest.raises(ValueError, match="without claim"):
        score.summarize(doc, "owner")


def test_f04_partial_verdict_does_not_impute_alarm_or_match():
    doc = score.ledger()
    for row in doc["rows"]:
        row["result"] = outcome()
        review(row)
    first, second = [row for row in doc["rows"] if row["arm"] == "A"][:2]
    review(first, matches=False, alarm=True)
    review(second, matches=None, alarm=None)
    group = score.summarize(doc, "owner")["groups"]["A"]
    assert group["pending"] == group["normal_unresolved"] == group["alarms"] == 1
    assert group["metrics"]["accuracy"] is group["metrics"]["false_alarm"] is None
    assert group["metrics"]["evidence"] == score.ratio(12, 12)
    second["reviews"]["owner"]["alarm"] = False
    group = score.summarize(doc, "owner")["groups"]["A"]
    assert group["metrics"]["false_alarm"] == score.ratio(1, 4)
    assert group["pending"] == 1 and group["metrics"]["accuracy"] is None
    with pytest.raises(ValueError, match="ledger"):
        score.summarize(dict(doc, version=2), "owner")

"""Offline fixtures at S4's trusted publication boundary. No real receiver or network."""
import base64
from contextlib import nullcontext
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest

from agent import live
from agent.session import DiagnosticSession
from analyzer import link_quality
from analyzer.active_import import validate_v2
from scripts import s4_run as run
from scripts.s4_lab import canonical, sha
from test_active_import import batch_bytes
from test_link_quality import synthetic, NOW, END, RUN
from test_s52_tools import analysis, call, rejected, MARK

ARGS = {"profile": "realtime-lab", "link_ids": ["L1", "L2", "L3"]}


def queue(n):
    return (f"qdisc noqueue 0: root Sent {n} bytes 0 pkt (dropped 0, overlimits 0 requeues 0) "
            "backlog 0b 0p requeues 0")


def publication(values=None, bad=False):
    # Reuse the S4 offline generator, augment stage A with distinct per-device readbacks.
    result = synthetic()
    events = list(map(json.loads, result.journal.splitlines()))
    window = result.windows[0]
    sample = events[2]
    if values:
        slots = []
        for i, (m, series) in enumerate(zip(window.slots, values, strict=True)):
            raw = batch_bytes(series, batch=m.batch_id).replace(b'"L1"', b'"'+m.link_id.encode()+b'"')
            rows, summary = validate_v2(raw, RUN, m.batch_id, m.link_id, 100, 200)
            sample["data"][i] = base64.b64encode(raw).decode()
            slots.append(replace(m, rows=rows, summary=summary, raw_sha256=sha(raw)))
        window = replace(window, slots=tuple(slots))
    before = [[queue(i), queue(10+i)] for i in range(3)]
    after = [[queue(100+i), queue(110+i)] for i in range(3)]
    if bad:
        after[2][1] = MARK
    events[2:3] = [dict(event="before", stage="A", queues=before), sample,
                   dict(event="after", stage="A", queues=after)]
    del events[-3:-1]
    journal = b"".join(canonical(e) + b"\n" for e in events)
    return replace(result, windows=(window, *result.windows[1:]), journal=journal, journal_sha256=sha(journal))


@pytest.fixture(scope="module")
def empty(tmp_path_factory):
    return analysis(tmp_path_factory.mktemp("empty"), [])


@pytest.fixture
def publish(monkeypatch):
    clock = [NOW]
    listener = SimpleNamespace(bind=lambda *_: None, listen=lambda *_: None, close=lambda: None,
                               settimeout=lambda *_: None, accept=lambda: (nullcontext(), None))
    monkeypatch.setattr(run, "socket", SimpleNamespace(socket=lambda *_: listener, AF_UNIX=1, SOCK_STREAM=1))
    monkeypatch.setattr(run, "controller_source", lambda *args: b"offline")
    monkeypatch.setattr(run, "_read_frame", lambda *_: (123, b"synthetic"))
    for module in (live, run):
        monkeypatch.setattr(module, "time", SimpleNamespace(monotonic_ns=lambda: clock[0]))

    def bind(result):
        monkeypatch.setattr(run, "_validate_round", lambda *_: result)
        session = run.LiveSession(1)
        assert session.receive() is result
        return live.LiveWindow(session, result, result.windows[0])
    return bind, clock


def test_full_and_subset(empty, publish):
    bind, _ = publish
    source = bind(publication())
    s = DiagnosticSession(empty, live=source)
    doc = call(s, "compare_links", **ARGS)
    result = doc["data"]
    assert result["scope"] == result["comparison_scope"] == ["L1", "L2", "L3"]
    assert result["preferred"] == ["L1"] and result["backup"] == ["L2"]
    assert [x["p95_ns"] for x in result["rows"]] == [1000000, 2000000, 3000000]
    assert [x["rank"] for x in result["rows"]] == [1, 2, 3]
    assert all(x["state"] == "QUALIFIED" and x["age_ns"] == NOW-END for x in result["rows"])
    assert (result["max_loss_ppm"], result["max_p95_ns"], result["max_jitter_ns"]) == (10000, 10**8, 2*10**7)
    assert (result["max_age_ns"], result["max_start_skew_ns"]) == (300*10**9, 250*10**6)
    assert len(doc["evidence_ids"]) == 6
    for i, row in enumerate(result["rows"]):
        slot = source.window.slots[i]
        assert s.resolve(row["summary"], "sum", link_id=row["link"]) is slot
        cfg = s.resolve(row["config"], "cfg", link_id=row["link"])
        assert cfg.plan_sha256 == slot.plan_sha256 and cfg.sampling is slot.sampling
        assert cfg.before == (queue(i), queue(10+i)) and cfg.after == (queue(100+i), queue(110+i))
        with pytest.raises(ValueError):
            s.resolve(row["config"], "cfg", link_id=f"L{(i+1)%3+1}")
        with pytest.raises(ValueError):
            s.resolve(row["summary"], "cfg")
    subset = call(s, "compare_links", profile="realtime-lab", link_ids=["L3"])["data"]
    assert subset["rows"] == result["rows"][2:] and subset["rows"][0]["rank"] == 3
    assert "preferred" not in subset and "backup" not in subset
    assert subset["comparison_scope"] == result["comparison_scope"]
    for alias_id in doc["evidence_ids"]:
        rejected(s, "inspect_packets", json.dumps({"evidence_ids": [alias_id]}))
    text = json.dumps([doc, s.last_audit])
    for forbidden in (RUN, "192.0.2.1", "41001", "controller", "qdisc", "device", str(NOW), str(END),
                      source.window.window_id, source.window.slots[0].batch_id, "journal", "namespace"):
        assert forbidden not in text


@pytest.mark.parametrize("mode", ["tie", "unknown", "all_bad"])
def test_policy_truth(empty, publish, mode):
    fast, slow, missing = [10**6]*100, [120_000_000]*100, ["T"]*100
    values = {"tie": [fast, fast, [10**7]*100], "unknown": [missing, slow, missing],
              "all_bad": [slow]*3}[mode]
    s = DiagnosticSession(empty, live=publish[0](publication(values)))
    result = call(s, "compare_links", **ARGS)["data"]
    if mode == "tie":
        assert [x["rank"] for x in result["rows"]] == [1, 1, 2]
        assert result["preferred"] == ["L1", "L2"] and result["backup"] == ["L3"]
    else:
        assert result["preferred"] == result["backup"] == []
        assert all(r["rank"] is None for r in result["rows"])
        if mode == "unknown":
            assert result["rows"][0]["state"] == "UNKNOWN" and result["rows"][0]["p95_ns"] is None
            assert "all_timeout" in result["rows"][0]["reasons"]
        else:
            assert all(r["state"] == "UNQUALIFIED" for r in result["rows"])


def test_expiry_and_lookup(empty, publish):
    bind, clock = publish
    s = DiagnosticSession(empty, live=bind(publication()))
    clock[0] = END + 300*10**9
    alias_id = call(s, "compare_links", **ARGS)["data"]["rows"][0]["summary"]
    clock[0] += 1
    rejected(s, "compare_links", json.dumps(ARGS))
    with pytest.raises(ValueError):
        s.resolve(alias_id, "sum")


@pytest.mark.parametrize("mode", ["absent", "copy", "round", "foreign", "missing", "config", "replay", "future"])
def test_untrusted(empty, publish, mode):
    bind, clock = publish
    result = publication(bad=mode == "config")
    source = bind(result)
    if mode == "absent":
        source = None
    elif mode == "copy":
        source = replace(source, window=replace(source.window))
    elif mode == "round":
        source = replace(source, publication=replace(result))
    elif mode == "foreign":
        source = replace(source, session=bind(publication()).session)
    elif mode == "missing":
        wrong = replace(source.window, slots=(*source.window.slots[:2], None))
        source = bind(replace(result, windows=(wrong, *result.windows[1:])))
    elif mode == "replay":
        replay = link_quality.replay(result, source.window)
        assert replay.source == "replay"
        source = replace(source, session=replay)
    elif mode == "future":
        clock[0] = END-1
    s = DiagnosticSession(empty, live=source)
    rejected(s, "compare_links", json.dumps(ARGS))
    assert not s._returned


@pytest.mark.parametrize("args", [
    dict(ARGS, profile="other"), dict(ARGS, link_ids=[]), dict(ARGS, link_ids=["L1", "L1"]),
    dict(ARGS, link_ids=["L2", "L3", "L1", "L4"]), dict(ARGS, link_ids=["L4"]),
    dict(ARGS, link_ids=[True]), dict(ARGS, path="../file"), dict(ARGS, as_of_ns=NOW),
])
def test_no_evaluation_on_bad_input(empty, args, monkeypatch):
    s = DiagnosticSession(empty)
    monkeypatch.setattr(s, "_project", lambda *a: pytest.fail("evaluated"))
    assert rejected(s, "compare_links", json.dumps(args)) == "invalid_arguments"


def test_expiry_between_projection_and_delivery(empty, publish, monkeypatch):
    bind, clock = publish
    s = DiagnosticSession(empty, live=bind(publication()))
    project = s._project
    def expire(*args):
        output = project(*args)
        clock[0] = END + 300*10**9 + 1
        return output
    monkeypatch.setattr(s, "_project", expire)
    rejected(s, "compare_links", json.dumps(ARGS))
    assert not s._returned


def test_reject_wrong_batch_evidence(empty, publish, monkeypatch):
    source = publish[0](publication())
    s = DiagnosticSession(empty, live=source)
    original = run.LiveSession.evaluate
    def mismatch(*args, **kwargs):
        decision = original(*args, **kwargs)
        a, b, c = decision.links
        return replace(decision, links=(replace(a, evidence_ids=b.evidence_ids), b, c))
    monkeypatch.setattr(run.LiveSession, "evaluate", mismatch)
    rejected(s, "compare_links", json.dumps(ARGS))
    assert not s._returned

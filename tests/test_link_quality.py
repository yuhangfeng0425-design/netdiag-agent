"""T07 synthetic truth and receiver boundary tests. No privileged or network operations."""
import base64
import builtins
from contextlib import nullcontext
from dataclasses import asdict, replace
from itertools import permutations
import os
import socket
import subprocess
from types import SimpleNamespace

import pytest

from analyzer import link_quality as q
from analyzer.active_import import InvalidMeasurement, validate_v2
from analyzer.active_models import Measurement, MeasurementRound, MeasurementWindow, ProcessReceipt, ProbeSummary
from scripts import s4_run as run
from scripts.s4_lab import canonical, sha
from test_active_import import batch_bytes

P, W = q.DEFAULT_PROFILE, q.DEFAULT_POLICY
RUN = "a" * 32
NOW = 500_000_000_000
END = NOW - 1_000_000_000
START = END - 10_000_000_000
LIMITS = ProbeSummary(100, 0, 99, 1, 10_000, 90_000_000, 100_000_000, 98, 20_000_000)


@pytest.mark.parametrize("metric", ["p95_ns", "jitter_ns"])
@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_ns_boundary(metric, delta):
    s = replace(LIMITS, **{metric: getattr(LIMITS, metric) + delta})
    assert q._classify(s, P)[0] == ("UNQUALIFIED" if delta > 0 else "QUALIFIED")


@pytest.mark.parametrize("lost,sent,ppm,ok", [
    (0, 100, 0, True), (1, 100, 9999, False), (1, 100, 10000, True),
    (1, 100, 10001, True), (1, 99, 10000, False), (2, 100, 10000, False),
    (1, 3, 333333, False), (1, 3, 333334, True), (1, 99, 10101, False)])
def test_exact_loss(lost, sent, ppm, ok):
    s = replace(LIMITS, samples=sent-lost, sent=sent, timeouts=lost,
                loss_millionths=(lost*1_000_000 + sent//2)//sent)
    assert q._classify(s, replace(P, max_loss_ppm=ppm))[0] == ("QUALIFIED" if ok else "UNQUALIFIED")


@pytest.mark.parametrize("changes,reason", [
    (dict(sent=0, samples=0, send_errors=100, timeouts=0, p95_ns=None,
          jitter_ns=None, loss_millionths=None), "zero_sent"),
    (dict(samples=0, timeouts=100, p95_ns=None, jitter_ns=None, loss_millionths=1_000_000),
     "all_timeout"),
    (dict(samples=1, timeouts=99, jitter_ns=None), "single_sample"),
    (dict(sent=99, samples=98, send_errors=1), "send_error"),
    (dict(p95_ns=None), "missing_p95"), (dict(jitter_ns=None), "missing_jitter"),
    (dict(loss_millionths=None), "missing_loss")])
def test_unknown_precedes_failure(changes, reason):
    s = replace(LIMITS, **changes)
    state, reasons = q._classify(s, P)
    assert state == "UNKNOWN" and reason in reasons
    if s.sent and s.timeouts*100 > s.sent:
        assert "loss_exceeded" in reasons


@pytest.mark.parametrize("value", [-1, True, 1.5, float("inf"), float("nan"), "1", None, 2**64])
def test_no_implicit_conversion(value):
    for field in ("max_loss_ppm", "max_p95_ns", "max_jitter_ns", "version"):
        with pytest.raises(InvalidMeasurement):
            replace(P, **{field: value})
    for field in ("max_age_ns", "max_start_skew_ns"):
        with pytest.raises(InvalidMeasurement):
            replace(W, **{field: value})


def test_bad_configuration():
    with pytest.raises(InvalidMeasurement):
        replace(P, max_loss_ppm=1_000_001)
    with pytest.raises(InvalidMeasurement):
        replace(W, max_start_skew_ns=250_000_001)
    with pytest.raises(InvalidMeasurement):
        replace(P, id="")
    with pytest.raises(TypeError):
        q.BusinessProfile("abc", 1, 0, 0)
    with pytest.raises(TypeError):
        replace(P, unknown=1)


def synthetic():
    """Build offline data and only those journal fields consumed by the rules."""
    windows = []
    events = [dict(event="begin", run=RUN)]
    sampling = run._MATRIX
    for n, stage in enumerate("ABC"):
        wid = f"{n+1:032x}"
        slots, data, records = [], [], {}
        for i in range(1, 4):
            link, batch = f"L{i}", f"{10+n*3+i:032x}"
            raw = batch_bytes([i*1_000_000]*100, batch=batch).replace(b'"L1"', b'"'+link.encode()+b'"')
            rows, summary = validate_v2(raw, RUN, batch, link, 100, 200)
            data.append(base64.b64encode(raw).decode())
            c = ProcessReceipt("c", "192.0.2.1", 41000+i, "device", 2, (4, i), 30+i, 20,
                               "a"*64, 3, 4, 5, 6, START, END, 0, len(raw), 0, True, True)
            records[f"c{i}"] = asdict(c)
            slots.append(Measurement(RUN, wid, link, batch, sampling, sha(canonical(asdict(sampling))),
                         str(n)*64, "b"*64, 100, 101, "c"*64, "plain", c, replace(c, role="s"),
                         rows, summary, sha(raw)))
        windows.append(MeasurementWindow(wid, tuple(slots)))
        events.extend([dict(event="base", stage=stage, window=wid),
                       dict(event="sample", stage=stage, ns=END, batches=[m.batch_id for m in slots],
                            records=records, released={f"c{i}": START for i in range(1, 4)}, data=data)])
    events += [dict(event="other")]*21 + [dict(event="end", ns=NOW, run=RUN)]
    journal = b"".join(canonical(e) + b"\n" for e in events)
    return MeasurementRound(1, tuple(windows), journal, sha(journal))


@pytest.fixture(scope="module")
def result():
    return synthetic()


def decide(window, summaries=None, starts=(START,)*3, now=NOW, profile=P, policy=W):
    if summaries is not None:
        window = replace(window, slots=tuple(replace(m, summary=s)
                         for m, s in zip(window.slots, summaries, strict=True)))
    return q._assess(window, starts, now, profile, policy)


def test_ties_explanations_and_order(result):
    first = result.windows[0]
    failure = replace(LIMITS, p95_ns=101_000_000, timeouts=2, samples=98, jitter_ns=20_000_001)
    decision = decide(first, (LIMITS, LIMITS, failure))
    assert decision.preferred == ("L1", "L2") and not decision.backup
    assert decision.links[2].reasons == ("p95_exceeded", "loss_exceeded", "jitter_exceeded")
    assert decision.links[2].metrics == failure
    assert decide(first, (LIMITS,)*3).ranks == (("L1", "L2", "L3"),)
    fast = replace(LIMITS, p95_ns=99_999_999)
    decision = decide(first, (LIMITS, fast, LIMITS))
    assert decision.preferred == ("L2",) and decision.backup == ("L1", "L3")
    assert decision.first_differences == ("p95_ns",)
    for order in permutations(decision.links):
        assert q._rank(order) == (decision.ranks, decision.first_differences)


def test_second_and_third_keys(result):
    lossless = replace(LIMITS, samples=100, timeouts=0, loss_millionths=0)
    smooth = replace(LIMITS, jitter_ns=1)
    d = decide(result.windows[0], (LIMITS, smooth, lossless))
    assert d.ranks == (("L3",), ("L2",), ("L1",))
    assert d.first_differences == ("timeouts/sent", "jitter_ns")
    # 1/50 and 2/100 tie. 1/49 ranks lower with the same p95 and jitter.
    a = replace(LIMITS, sent=49, samples=48, timeouts=1, loss_millionths=20408)
    b = replace(LIMITS, sent=50, samples=49, timeouts=1, loss_millionths=20000)
    c = replace(LIMITS, sent=100, samples=98, timeouts=2, loss_millionths=20000)
    assert decide(result.windows[0], (a, b, c), profile=replace(P, max_loss_ppm=21000)).ranks == (
        ("L2", "L3"), ("L1",))


def test_unknown_scope_and_no_solution(result):
    window = result.windows[0]
    bad = replace(LIMITS, jitter_ns=20_000_001)
    missing = replace(LIMITS, send_errors=1, sent=99, samples=98)
    d = decide(window, (missing, LIMITS, bad))
    assert d.links[0].metrics is missing and d.links[0].state == "UNKNOWN"
    assert d.comparison_scope == d.preferred == ("L2",) and not d.backup
    assert d.reason == "partial_unknown"
    d = decide(window, (missing, LIMITS, replace(LIMITS, jitter_ns=1)))
    assert d.preferred == ("L3",) and d.backup == ("L2",)
    for items, reason in [((missing,)*3, "insufficient_evidence"), ((bad,)*3, "all_exceeded"),
                          ((missing, bad, bad), "unknown_and_exceeded")]:
        d = decide(window, items)
        assert d.reason == reason and d.preferred == d.backup == d.ranks == ()


@pytest.mark.parametrize("key,bad", [
    ("batch_id", f"{11:032x}"), ("run_id", "e"*32), ("window_id", "d"*32), ("link_id", "L3"),
    ("plan_sha256", "b"*64), ("sampling_sha256", "a"*64), ("ledger_sha256", "d"*64),
    ("controller_pid", 999), ("supervisor_pid", 1), ("controller_sha256", "c"*64),
    ("sampling", replace(run._MATRIX, timeout_ms=100))])
def test_incomparable(result, key, bad):
    win = result.windows[0]
    a, b, c = win.slots
    with pytest.raises(InvalidMeasurement):
        decide(replace(win, slots=(a, replace(b, **{key: bad}), c)))


def test_time_and_slots(result):
    win = result.windows[0]
    assert decide(win, now=END+W.max_age_ns, starts=(START, START+250_000_000, START)).preferred
    for kw in (dict(now=END-1), dict(now=True), dict(now=END+W.max_age_ns+1),
               dict(starts=(START, START+250_000_001, START)), dict(profile=None), dict(policy=None),
               dict(policy=q.WindowPolicy(max_age_ns=1))):
        with pytest.raises(InvalidMeasurement):
            decide(win, **kw)
    a, b, c = win.slots
    for slots in ((b, a, c), (a, None, c), (a, b), (a, result.windows[1].slots[1], c)):
        with pytest.raises(InvalidMeasurement):
            decide(replace(win, slots=slots))


def test_pure_replay(result, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("side effect")
    for obj, key in ((socket, "socket"), (subprocess, "Popen"), (os, "system"),
                     (os, "open"), (builtins, "open")):
        monkeypatch.setattr(obj, key, forbidden)
    win = result.windows[0]
    d = q.replay(result, win)
    assert d == q.replay(result, win) and d.as_of_ns == NOW and d.source == "replay"
    assert d.links[0].evidence_ids[0] == f"{RUN}/{win.window_id}/L1/{win.slots[0].batch_id}/summary"
    with pytest.raises(InvalidMeasurement):
        q.replay(result, replace(win))
    with pytest.raises(InvalidMeasurement):
        q.replay(replace(result, journal=result.journal+b" "), win)
    changed = replace(win, slots=(replace(win.slots[0], summary=LIMITS), *win.slots[1:]))
    with pytest.raises(InvalidMeasurement):
        q.replay(replace(result, windows=(changed, *result.windows[1:])), changed)


def test_receiver_ownership(monkeypatch, result):
    # Simulate only the trusted receiver boundary. This is not a live experiment.
    clock = [NOW]
    listener = SimpleNamespace(bind=lambda *_: None, listen=lambda *_: None, close=lambda: None,
                               settimeout=lambda *_: None, accept=lambda: (nullcontext(), None))
    monkeypatch.setattr(run.socket, "socket", lambda *_: listener)
    monkeypatch.setattr(run.os, "getuid", lambda: 1000)
    monkeypatch.setattr(run.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(run.time, "monotonic_ns", lambda: clock[0])
    monkeypatch.setattr(run, "_read_frame", lambda *_: (123, b"synthetic"))
    monkeypatch.setattr(run, "_validate_round", lambda *_: result)
    session, other = run.LiveSession(1), run.LiveSession(1)
    window = result.windows[0]
    with pytest.raises(InvalidMeasurement):
        other.evaluate(window, as_of_ns=NOW)
    assert session.receive() is result
    d = session.evaluate(window, as_of_ns=NOW)
    assert d.source == "live" and d.preferred == ("L1",)
    for candidate, at in [(replace(window), NOW), (synthetic().windows[0], NOW),
                          (window, NOW+1), (window, NOW-1)]:
        with pytest.raises(InvalidMeasurement):
            session.evaluate(candidate, as_of_ns=at)
    clock[0] = END+W.max_age_ns+1
    with pytest.raises(InvalidMeasurement):
        session.evaluate(window, as_of_ns=NOW)
    assert q.replay(result, window).as_of_ns == NOW


def test_age_of_oldest_slot_controls_the_whole_window(result):
    win = result.windows[0]
    a, b, c = win.slots
    older = replace(a, client=replace(a.client, finished_ns=END-1))
    with pytest.raises(InvalidMeasurement, match="batch_time"):
        decide(replace(win, slots=(older, b, c)), now=END+W.max_age_ns)


def test_replay_clock_and_release_binding(result):
    import json

    win = result.windows[0]
    events = list(map(json.loads, result.journal.splitlines()))

    def read():
        raw = b"".join(canonical(e) + b"\n" for e in events)
        return q.replay(replace(result, journal=raw, journal_sha256=sha(raw)), win)

    events[-1]["ns"] = END-1
    with pytest.raises(InvalidMeasurement, match="journal_time"):
        read()
    events[-1]["ns"] = NOW
    events[2]["released"]["c3"] += 250_000_001
    with pytest.raises(InvalidMeasurement, match="window_clock"):
        read()

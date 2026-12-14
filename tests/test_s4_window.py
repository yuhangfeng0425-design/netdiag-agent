"""S4.4 process, transport and queue boundaries. No privilege or UDP."""
import base64
import os
import selectors
import signal
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from analyzer.active_import import InvalidMeasurement
from scripts import s4_lab as lab, s4_measure as measure, s4_probe, s4_run as run
from scripts import s4_window as matrix
from test_s4_run import Peer

PLAIN = "qdisc noqueue 0: root refcnt 2 "
FIXED = "qdisc netem 41: root refcnt 13 limit 1000 delay 50ms"
STATS = "\n Sent 6600 bytes 100 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n"


@pytest.mark.parametrize("header,kind", [(PLAIN, "plain"), (FIXED, "fixed"),
                          (FIXED + "  15ms", "variation"),
                          (FIXED.replace("delay 50ms", "loss 10%"), "loss")])
def test_readback(header, kind):
    row = header + STATS.replace("dropped 0", "dropped 8")
    assert matrix.queue_counters(row, kind) == (6600, 100, 8)
    for other in {"plain", "fixed", "loss", "variation"} - {kind}:
        with pytest.raises(ValueError):
            matrix.queue_counters(row, other)


@pytest.mark.parametrize("row", [FIXED.replace("41:", "42:") + STATS, FIXED + STATS * 2,
                         FIXED + STATS.replace("0b", "1b"), FIXED + STATS.replace("0p", "1p"),
                         FIXED.replace("1000", "999") + STATS, "qdisc noop 0: root" + STATS,
                         FIXED + " 15ms 5%" + STATS, FIXED + STATS + PLAIN + STATS])
def test_unknown_queue(row):
    with pytest.raises(ValueError):
        matrix.queue_counters(row, "fixed")


def spawn(source):
    return subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", source],
                            start_new_session=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)


@pytest.mark.parametrize("source,reason,code", [
    ("print('ok')", "", 0), ("raise SystemExit(3)", "", 3),
    ("import os;os.write(1,b'a'*65537)", "OverflowError", None),
    ("import os;os.write(2,b'a'*65537)", "OverflowError", None),
    ("import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(10)", "TimeoutError", -signal.SIGKILL),
    ("import os,signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);os.close(1);os.close(2);time.sleep(10)", "TimeoutError", -signal.SIGKILL),
    ("import os,time;time.sleep(10) if os.fork()==0 else None", "TimeoutError", 0),
])
def test_controller(source, reason, code):
    start = time.monotonic_ns()
    child = spawn(source)
    status = measure.watch_controller(lab, child, start, 0.5, 0)
    assert status["failure"] == reason
    assert child.returncode is not None and child.stdout.closed and child.stderr.closed
    if code is not None:
        assert status["rc"] == code
    if not reason:
        assert status["eof"] == [True, True]
    assert not status.get("clean")


def test_exception_allows_separate_cleanup(tmp_path, monkeypatch):
    # Consumer failure during work. The owned child can still finish its TERM path.
    marker = tmp_path / "undo"
    child = spawn(f"""
import signal, time
def stop(*args):
    with open({str(marker)!r}, "x") as f:
        f.write("done")
    raise SystemExit(2)
signal.signal(signal.SIGTERM, stop)
print("started", flush=True)
time.sleep(10)
""")
    with selectors.DefaultSelector() as poll:
        poll.register(child.stdout, selectors.EVENT_READ)
        assert poll.select(2)
    original = os.read
    def error(fd, size):
        if fd == child.stdout.fileno():
            raise OSError()
        return original(fd, size)
    with monkeypatch.context() as m:
        m.setattr(os, "read", error)
        r = measure.watch_controller(lab, child, time.monotonic_ns(), 2, 1)
    assert marker.read_text() == "done" and r["rc"] == 2 and r["failure"]
    assert not r.get("clean")


def test_fixed_source():
    assert s4_probe._abort is measure._abort
    ids = tuple((f"{i:032x}", tuple(f"{j+i*3:032x}" for j in range(4, 7))) for i in range(3))
    src = run.controller_source("a"*32, "b"*32, 1, ids)
    compile(src, "s4_lab.py", "exec")
    assert src.count(b"matrix(sys.modules") == 1 and b"actions[:10]" not in src
    assert b"d = budget(240)" in src and b"stack.callback(_abort," in src
    for number, binding in ((0, ids), (4, ids), (True, ids), (2, ids[:1]*3)):
        with pytest.raises(InvalidMeasurement):
            run.controller_source("a"*32, "b"*32, number, binding)


def test_large_transport():
    a, b = socket.socketpair()
    with a, b:
        data = b"x" * 66000
        b.sendall(b"ND43" + len(data).to_bytes(4, "big") + data)
        b.shutdown(socket.SHUT_WR)
        assert run._read_frame(Peer(a, 0), lab.budget(1), run._FRAME) == (100, data)


@pytest.mark.parametrize("fault", ["", "ready", "exit", "diagnostic", "oversize"])
def test_six_processes(fault):
    plan = lab.p.plan_topology("abcdef123456", lab.CLEAR)
    book = SimpleNamespace(plan=plan, pair=lambda _: SimpleNamespace(client=None, server=None))
    ctl = SimpleNamespace(_active=lambda d: d.left())
    children = []
    def launch(module, stack, book, ep, peer, batch, digest, matrix):
        if ep.role.value == "s":
            assert len(children) < 3 and matrix
            port = ep.port + int(fault == "ready" and ep.link.value == 2)
            code = (f"import sys,time,signal;signal.signal(signal.SIGTERM,lambda *a:sys.exit(0));"
                    f"print('READY {port}',file=sys.stderr,flush=True);time.sleep(6)")
        else:
            assert len(children) >= 3
            code = "import os,time;time.sleep(.1);os.write(1,b'x'*65536)"
            if ep.link.value == 3:
                code += {"exit": ";raise SystemExit(3)", "oversize": ";os.write(1,b'x')",
                         "diagnostic": ";os.write(2,b'x')"}.get(fault, "")
        p = spawn(code)
        p.released_ns = time.monotonic_ns()
        stack.callback(measure._abort, lab, p)
        children.append(p)
        return p

    def register(module, poll, child, ep, v, book, batch, key):
        for stream, name in ((child.stdout, "out"), (child.stderr, "err")):
            os.set_blocking(stream.fileno(), False)
            poll.register(stream, selectors.EVENT_READ, (key, name))
        return dict(issued_ns=child.released_ns)

    module = SimpleNamespace(**vars(lab))
    module._launch, module._register = launch, register
    module._exited, module._finish, module._drain = measure._exited, measure._finish, measure._drain
    args = (module, ctl, book, ("a", "b", "c"), lab.budget(4), ("", ""))
    if fault:
        with pytest.raises(lab.Blocked):
            matrix._three(*args)
    else:
        sample = matrix._three(*args)
        run._timing(sample, 0, time.monotonic_ns())
        assert all(len(base64.b64decode(v)) == 65536 for v in sample["data"])
        for key, delta in (("c1", -1_000_000_000), ("c3", 300_000_000), ("s2", 4_000_000_000)):
            changed = sample["released"].copy()
            changed[key] += delta
            with pytest.raises(InvalidMeasurement):
                run._timing(dict(sample, released=changed), 0, time.monotonic_ns())
    assert len(children) == (3 if fault == "ready" else 6)
    assert all(p.returncode is not None and p.stdout.closed and p.stderr.closed for p in children)


@pytest.mark.parametrize("interrupted", [False, True])
def test_journal_and_directed_rollback(monkeypatch, tmp_path, interrupted):
    from pathlib import Path
    from scripts import s4_lab_test as fixture

    store, adapter = fixture.built()
    book = store.load()
    ctl = lab.Lifecycle(store, adapter)
    module = SimpleNamespace(**vars(lab))
    module._deployment = lambda: (Path("nd4." + fixture.TAG), fixture.VERSION)
    module.secure = lambda st, mode: None
    dest = tmp_path / "journal"
    monkeypatch.setattr(matrix, "Path", lambda name: dest)
    ids = tuple((str(i), ("a", "b", "c")) for i in range(3))
    active = {}
    actions = []
    def tc(lab, ep, d, action, profile):
        d.left()
        actions.append((action, ep.link.name))
        if action == "add":
            assert ep.link not in active
            active[ep.link] = profile
        else:
            assert active.pop(ep.link) == profile

    def state(lab, control, book, link, profile, d):
        assert active.get(link, "plain") == profile
        row = {"plain": PLAIN, "fixed": FIXED, "variation": FIXED+"  15ms",
               "loss": FIXED.replace("delay 50ms", "loss 10%")}[profile]
        return [PLAIN+STATS, row+STATS]

    def sample(lab, control, book, batches, d, hashes):
        if interrupted and active:
            raise lab.Blocked("interrupted")
        roles = ("c1", "c2", "c3", "s1", "s2", "s3")
        t = time.monotonic_ns()
        return dict(started=t, ready=t, stopping=t+1, finished=t+1,
                    released=dict.fromkeys(roles, t), batches=batches,
                    records=dict.fromkeys(roles, dict(issued_ns=t, finished_ns=t+1)),
                    ready_lines=[f"READY 4200{i}\n" for i in (1, 2, 3)], data=[])

    monkeypatch.setattr(matrix, "_tc", tc)
    monkeypatch.setattr(matrix, "_pair_state", state)
    monkeypatch.setattr(matrix, "_three", sample)
    args = module, ctl, book, lab.budget(5), 1, ids, ("", "")
    if interrupted:
        with pytest.raises(lab.Blocked, match="interrupted"):
            matrix.matrix(*args)
    else:
        matrix.matrix(*args)
    assert not active
    assert actions[:4] == [("add", "L2"), ("add", "L3"), ("del", "L3"), ("del", "L2")]
    def validate(data):
        obj = dict(run=book.run_id, controller_pid=os.getpid(), journal_sha256=lab.sha(data))
        return run._events(data, obj, 1, ids, 0, book.plan)
    raw = dest.read_bytes()
    if interrupted:
        with pytest.raises(InvalidMeasurement):
            validate(raw)
    else:
        assert len(validate(raw)) == 3
        for bad in (raw[:-1], raw.replace(b"41:", b"42:"), raw.replace(b"add_ok", b"del_ok"),
                    raw.replace(b"READY 42003", b"READY 42002"), raw.replace(b"variation", b"loss")):
            with pytest.raises(ValueError):
                validate(bad)

"""Offline F03, channel provenance and receipt mutations. No elevation or UDP."""
import base64
from dataclasses import FrozenInstanceError, replace
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from analyzer.active_import import InvalidMeasurement
from scripts import s4_lab as lab, s4_measure as measure, s4_run as run
from test_active_import import BATCH, MIX, RUN, batch_bytes

WINDOW = "c" * 32
HOST = {k: "a" * 64 for k in ("link show", "addr show", "-4 route show table all",
                              "-6 route show table all", "-4 rule", "-6 rule")}


def receipt(window=WINDOW, batch=BATCH):
    tag = window[:12]
    controller = lab.sha(run.controller_source(window, batch))
    now = time.monotonic_ns()
    raw = batch_bytes(MIX, batch=batch)
    terminal = dict(status="clean", run_id=RUN, phase="done", steps=10, verified=3,
                    issues=[], blocked={}, remaining=[])
    event = dict(run=RUN, window=window, batch=batch, link="L1", controller=101,
                 count=5, timeout_ms=200, ready="READY 42001\n", queue="noqueue",
                 data=base64.b64encode(raw).decode())
    interfaces = []
    for i, role in enumerate(["client", "server"]):
        ns = [4, 40+i]
        name = role[0]+"1"+tag
        addr, port = f"192.0.2.{1+i}", 41001+i*1000
        interfaces.append([name, ns, 3])
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        record = (f"ND42v1 {tag} {role[0]} L1 {RUN} {batch} 5 200 {addr} {port} "
                  f"192.0.2.{2-i} {42001-i*1000} {boot} {102+i} 101 25 4 {40+i} "
                  f"8 {500+i} {now} {now+3000000000}\n").encode()
        event[role] = dict(role=role[0], pid=102+i, start_ticks=25, address=addr, port=port,
                           interface=name, ifindex=3, namespace=ns, grant_sha256=lab.sha(record),
                           gate_device=8, gate_inode=500+i, stdout_pipe=100+i, stderr_pipe=200+i,
                           issued_ns=now, finished_ns=now, returncode=0, stdout_eof=True,
                           stderr_eof=True, stdout_bytes=0 if i else len(raw), stderr_bytes=12 if i else 0)
    files = [["s4_lab.py", 1, controller], ["s4_plan.py", 1, lab.PLANNER],
             ["probe_lab_client", 1, run._SAMPLE.client_sha256],
             ["probe_lab_server", 1, run._SAMPLE.server_sha256]]
    inspect = dict(terminal, status="inspected", observation=[])
    result = dict(rc=0, stderr="", elapsed_ns=1)
    body = dict(supervisor=100, controller_pid=101, window=window, batch=batch, tag=tag,
                files=files, run=RUN, ledger="e"*64, interfaces=interfaces, pre=HOST, post=HOST.copy(),
                clean=True, creates=[[i, "CONFIRMED", "exit:0"] for i in range(1, 11)],
                deletes=[[t, True, "exit:0"] for t in ("PAIR", "SERVER_NS", "CLIENT_NS")],
                topology=dict(result, stdout=lab.canonical(terminal).decode()+"\n"),
                inspect=dict(result, stdout=lab.canonical(inspect).decode()+"\n"))
    return body, event, controller


def encode(body, event):
    body["topology"]["stdout"] = lab.canonical(event).decode()+"\n"+body["topology"]["stdout"]
    return lab.canonical(body)


@pytest.mark.parametrize("path,bad", [
    ("window", RUN), ("tag", "d"*12), ("controller_pid", 99), ("supervisor", 99),
    ("batch", RUN), ("run", BATCH), ("ledger", ""), ("files.2.2", "e"*64),
    ("files.0.2", "e"*64), ("files.1.0", "other"), ("clean", 1), ("clean", False),
    ("creates.1.1", "INTENT"), ("deletes.0.1", False), ("deletes.1.0", "PAIR"),
    ("topology.rc", False), ("topology.rc", -9), ("topology.stderr", "diagnostic"),
    ("topology.stdout", ""), ("inspect.stdout", "{}\n"), ("inspect.rc", 2),
    ("post.link show", "d"*64), ("interfaces.0.1.1", 45), ("interfaces.0.2", True),
    ("trusted", True), ("event.queue", "unknown"), ("event.link", "L2"),
    ("event.run", WINDOW), ("event.window", RUN), ("event.batch", RUN), ("event.count", 4),
    ("event.timeout_ms", 199), ("event.ready", "READY 42002\n"), ("event.data", "AA=="),
    ("event.client.pid", 112), ("event.client.start_ticks", 26), ("event.server.role", "c"),
    ("event.server.pid", 102), ("event.client.address", "192.0.2.5"), ("event.server.port", 42003),
    ("event.server.returncode", 2), ("event.client.returncode", -15),
    ("event.client.stdout_bytes", 1), ("event.client.stderr_bytes", 1),
    ("event.client.stdout_eof", False), ("event.server.stderr_eof", 1),
    ("event.server.stdout_eof", False), ("event.client.stderr_eof", False),
    ("event.client.stderr_pipe", 100), ("event.server.gate_inode", 999),
    ("event.server.grant_sha256", "0"*64), ("event.client.namespace", [4, 22]),
    ("event.client.finished_ns", 1), ("event.server.issued_ns", 1),
])
def test_receipt_mismatch(path, bad):
    body, event, expected = receipt()
    fields = path.split(".")
    node = event if fields[0] == "event" else body
    if node is event:
        fields.pop(0)
    for field in fields[:-1]:
        node = node[int(field) if field.isdigit() else field]
    key = fields[-1]
    node[int(key) if key.isdigit() else key] = bad
    with pytest.raises(InvalidMeasurement):
        run._validate(encode(body, event), WINDOW, BATCH, 100, expected, 0)


def session_for_test(monkeypatch):
    # Permit a container running pytest as root to test receiver logic offline.
    if os.getuid() == 0:
        with monkeypatch.context() as m:
            m.setattr(os, "getuid", lambda: 1000)
            m.setattr(os, "geteuid", lambda: 1000)
            return run.LiveSession()
    return run.LiveSession()


def test_single_publication(monkeypatch):
    session = session_for_test(monkeypatch)
    other = session_for_test(monkeypatch)
    try:
        window, batch, controller = session.binding
        body, event, expected = receipt(window, batch)
        assert controller == expected
        payload = encode(body, event)
        offline = run._validate(payload, window, batch, 100, expected, 0)
        assert not session.owns(offline)
        with socket.socket(socket.AF_UNIX) as client:
            client.connect("\0netdiag.s43."+window)
            monkeypatch.setattr(run, "_read_frame", lambda conn, deadline: (100, payload))
            published = session.receive()
        value, l2, l3 = published.slots
        assert l2 is l3 is None and value == offline and value.summary.timeouts == 1
        assert session.owns(value) and not session.owns(replace(value)) and not other.owns(value)
        assert type(value.client.namespace) is tuple
        with pytest.raises(FrozenInstanceError):
            value.server.pid = 1
        with pytest.raises(InvalidMeasurement, match="consumed"):
            session.receive()
        with pytest.raises(InvalidMeasurement):
            run._validate(payload, *other.binding[:2], 100, other.binding[2], 0)
    finally:
        session.close()
        other.close()


def test_caller_supplied_frame_never_authorizes(monkeypatch):
    session = session_for_test(monkeypatch)
    window, batch, controller = session.binding
    body, event, _ = receipt(window, batch)
    data = encode(body, event)
    with socket.socket(socket.AF_UNIX) as client:
        client.connect("\0netdiag.s43."+window)
        client.sendall(b"ND43" + len(data).to_bytes(4, "big") + data)
    # A root test container has different kernel credentials but no matching PID.
    with pytest.raises(InvalidMeasurement):
        session.receive()
    with pytest.raises(InvalidMeasurement, match="consumed"):
        session.receive()
    assert not session.owns(run._validate(data, window, batch, 100, controller, 0))


class Peer:
    def __init__(self, conn, uid):
        self.conn, self.uid = conn, uid

    def getsockopt(self, *_):
        return struct.pack("3i", 100, self.uid, 0)

    def __getattr__(self, name):
        return getattr(self.conn, name)


@pytest.mark.parametrize("size,sent,uid,hold,err", [
    (1, 1, 1000, False, InvalidMeasurement), (1, 1, 0, True, TimeoutError),
    (2, 1, 0, False, InvalidMeasurement), (1, 2, 0, False, InvalidMeasurement),
    (16385, 16385, 0, False, InvalidMeasurement), (16384, 16384, 0, False, None),
])
def test_channel(size, sent, uid, hold, err):
    a, b = socket.socketpair()
    with a, b:
        b.sendall(b"ND43" + size.to_bytes(4, "big") + b"x"*sent)
        if not hold:
            b.shutdown(socket.SHUT_WR)
        if err:
            with pytest.raises(err):
                run._read_frame(Peer(a, uid), lab.budget(0.1))
        else:
            assert run._read_frame(Peer(a, uid), lab.budget(1)) == (100, b"x"*sent)


@pytest.mark.parametrize("case,reason", [
    ("normal", ""), ("busy", "early_server"), ("missing", "early_server"),
    ("wrong", "server_output"), ("noise", "server_output"), ("exit", "c_exit:3"),
    ("signal", "c_exit:-15"), ("diagnostic", "client_diagnostic"),
    ("limit", "c_out_limit"), ("held", "timeout"), ("stop", "s_exit:3"),
])
def test_concurrent_pipes_and_reap(monkeypatch, case, reason):
    template = r"""
import os,signal,sys,time
signal.signal(signal.SIGTERM,lambda *_:sys.exit(STATUS))
os.write(2,b'READY ')
time.sleep(.01)
os.write(2,b'42001\n')
time.sleep(4)
"""
    srv = template.replace("STATUS", "3" if case == "stop" else "0")
    srv = {"busy": "raise SystemExit(3)", "missing": "pass",
           "wrong": srv.replace("42001", "41001"), "noise": "print(1,flush=True)"}.get(case, srv)
    cli = "import os,signal,time;os.write(1,b'x'*65536);"
    cli += {"exit": "os._exit(3)", "signal": "os.kill(os.getpid(),signal.SIGTERM)",
            "diagnostic": "os.write(2,b'x')", "limit": "os.write(1,b'x')",
            "held": "p=os.fork();time.sleep(4) if not p else None"}.get(case, "")
    procs = []

    def launch(module, stack, book, ep, peer, batch, digest):
        p = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", srv if not procs else cli],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, start_new_session=True, bufsize=0)
        procs.append(p)
        stack.callback(measure._abort, lab, p)
        return p

    def register(module, poll, child, ep, *args):
        for stream, key in [(child.stdout, "out"), (child.stderr, "err")]:
            os.set_blocking(stream.fileno(), False)
            poll.register(stream, selectors.EVENT_READ, (ep.role.value, key))
        return {}

    plan = lab.p.plan_topology(WINDOW[:12], lab.CLEAR)
    left, right = plan.endpoints[:2]
    pair = SimpleNamespace(client=SimpleNamespace(name=left.interface),
                           server=SimpleNamespace(name=right.interface))
    book = SimpleNamespace(plan=plan, pair=lambda _: pair, phase="setup", deletes=(),
                           results=("exit:0",)*10, journal=SimpleNamespace(entries=()), run_id=RUN)
    ctl = SimpleNamespace(errors=[], _active=lambda d: d.left())
    budget = lab.budget
    monkeypatch.setattr(lab, "budget", lambda seconds: budget(min(seconds, 0.8)))
    monkeypatch.setattr(measure, "_register", register)
    args = (lab, SimpleNamespace(_launch=launch), ctl, book, WINDOW, BATCH, "", "")
    if reason:
        with pytest.raises(lab.Blocked, match=reason):
            measure._collect(*args)
    else:
        event = measure._collect(*args)
        assert len(base64.b64decode(event["data"])) == 65536
        assert event["server"]["stderr_eof"] and event["client"]["stdout_eof"]
    assert procs and all(p.returncode is not None and p.stdout.closed and p.stderr.closed for p in procs)


def test_sealed_abort_binding():
    code = run.controller_source(WINDOW, BATCH)
    assert code.count(b"stack.callback(_abort, lab, child)") == 1
    assert b"stack.callback(_reap, lab, child)" not in code
    compile(code, "s4_lab.py", "exec")


def test_abort_with_waitable_leader():
    child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", "raise SystemExit(3)"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
    measure._abort(lab, child)
    assert child.returncode == 3 and child.stderr.closed and child.stdout.closed
    measure._abort(lab, child)


@pytest.mark.parametrize("size,reason", [(4096, "client_diagnostic"), (4097, "c_err_limit")])
def test_stderr_boundary(size, reason):
    rd, wr = os.pipe()
    try:
        os.set_blocking(rd, False)
        with selectors.DefaultSelector() as poll:
            poll.register(rd, selectors.EVENT_READ, ("c", "err"))
            # One byte left to read, independent of the system pipe size.
            streams = {("c", "err"): bytearray(size - 1)}
            os.write(wr, b"x")
            with pytest.raises(lab.Blocked, match=reason):
                measure._drain(lab, poll, streams, lab.budget(1))
            assert len(streams["c", "err"]) == 4096
    finally:
        os.close(rd)
        os.close(wr)

"""Offline only. Linux inventories are synthetic, children run no networking code."""
import ast
import copy
from contextlib import nullcontext
from dataclasses import replace
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from scripts import s4_lab as lab
from scripts import s4_plan as p
from scripts.s4_lab_test import BASELINE, BOOT, HOST, TAG, VERSION, Memory, Simulation, built

L1, L2, L3 = p.Link
Q = lab.Query
IP = "/usr/sbin/ip"


@pytest.fixture(scope="module")
def full():
    return built()


@pytest.fixture
def ready(full):
    s, k = full
    store = Memory()
    store.data = s.data
    return store, copy.deepcopy(k)


def known():
    create, delete = [], []
    for i, ca, sa in (("1", "192.0.2.1", "192.0.2.2"), ("2", "192.0.2.5", "192.0.2.6"),
                      ("3", "192.0.2.9", "192.0.2.10")):
        c, s = "nd4-Abc012XYZ789-c" + i, "nd4-Abc012XYZ789-s" + i
        x, y = "c" + i + "Abc012XYZ789", "s" + i + "Abc012XYZ789"
        left, right = (IP, "-n", c), (IP, "-n", s)
        create.extend([
            (IP, "netns", "add", c), (IP, "netns", "add", s),
            (*left, "link", "add", x, "type", "veth", "peer", "name", y),
            (*left, "link", "set", y, "netns", s),
            (*left, "addr", "add", ca + "/30", "dev", x),
            (*right, "addr", "add", sa + "/30", "dev", y),
            (*left, "link", "set", "dev", x, "up"), (*right, "link", "set", "dev", y, "up"),
            (*left, "neigh", "add", sa, "lladdr", "02:00:00:00:0" + i + ":02",
             "nud", "permanent", "dev", x),
            (*right, "neigh", "add", ca, "lladdr", "02:00:00:00:0" + i + ":01",
             "nud", "permanent", "dev", y)])
        delete[0:0] = [(*left, "link", "del", "dev", x, "type", "veth"),
                       (IP, "netns", "del", s), (IP, "netns", "del", c)]
    return create, delete


def test_known_answers_and_repeat():
    store, kernel = Memory(), Simulation()
    result = lab.Lifecycle(store, kernel).run("topology")
    create, delete = known()
    assert kernel.commands == create + delete
    assert result["status"] == "clean" and result["verified"] == 9 and kernel.closed
    assert not kernel.pairs and not kernel.names
    saved = store.load()
    assert saved.results == ("exit:0",) * 30 and saved.phase == "done"
    assert saved.journal.entries[2].receipt.server.ifindex == 3
    assert saved.journal.entries[3].receipt.server.ifindex == 7
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
    assert len(kernel.commands) == 39 and store.load() == saved


@pytest.mark.parametrize("n", range(1, 31))
@pytest.mark.parametrize("status,applied", [("exit:2", False), ("timeout", True), ("exit:0", True)])
def test_each_prefix(n, status, applied, monkeypatch):
    store, kernel = Memory(), Simulation()
    kernel.faults[n] = status, applied
    save = store.save

    def interrupt(book):
        if (status == "exit:0" and len(book.results) == n and book.phase == "setup"
                and book.journal.entries[-1].outcome is p.Outcome.CONFIRMED):
            raise OSError("receipt lost")
        save(book)

    monkeypatch.setattr(store, "save", interrupt)
    result = lab.Lifecycle(store, kernel).run("topology")
    book = store.load()
    assert result["status"] == "blocked" and book.results[-1] == status
    assert book.journal.entries[-1].outcome is p.Outcome.INTENT
    earlier = (n - 1) // 10
    create, delete = known()
    assert kernel.commands == create[:n] + delete[9 - earlier * 3:]
    assert all(x.verified and x.link.value <= earlier for x in book.deletes)
    assert "CREATION_RECEIPT" in result["blocked"][f"L{earlier + 1}"]


@pytest.mark.parametrize("stage", ["before", "durable", "applied"])
def test_interrupted_intent(stage):
    class Crash(Memory):
        def save(self, book):
            if book.phase == "setup" and len(book.results) == 3:
                if stage == "before":
                    raise OSError()
                if stage == "durable":
                    super().save(book)
                    raise OSError()
                if book.results[-1] == "exit:0":
                    raise OSError()
            super().save(book)

    store, kernel = Crash(), Simulation()
    result = lab.Lifecycle(store, kernel).run("topology")
    if stage == "before":
        assert result["status"] == "failed_clean" and not kernel.names
    else:
        assert result["status"] == "blocked" and len(kernel.names) == 2
        assert bool(kernel.pairs) == (stage == "applied")
        assert store.load().results[-1] == "pending"


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
@pytest.mark.parametrize("after", [1, 3, 4, 30])
def test_signals_at_verified_step(sig, after, monkeypatch):
    store, kernel = Memory(), Simulation()
    control = lab.Lifecycle(store, kernel)
    save = store.save

    def notify(book):
        save(book)
        if book.phase == "cleaning" or (len(book.results) == after
                                      and book.journal.entries[-1].outcome is p.Outcome.CONFIRMED):
            control.stop(sig)
            control.stop(signal.SIGHUP)

    monkeypatch.setattr(store, "save", notify)
    assert control.run("topology")["status"] == "failed_clean"
    assert control.stopped == sig and not kernel.names and not kernel.pairs
    assert len(kernel.commands) == after + {1: 1, 3: 3, 4: 3, 30: 9}[after]
    with pytest.raises(lab.Blocked):
        control._cleanup()


@pytest.mark.parametrize("hazard", list(p.Hazard))
def test_independent_links(ready, hazard):
    store, kernel = ready
    kernel.hazards["nd4-Abc012XYZ789-s2"] = (hazard,)
    result = lab.Lifecycle(store, kernel).run("recover")
    assert result["status"] == "blocked" and list(kernel.pairs) == [L2]
    assert kernel.commands[30:] == known()[1][:3] + known()[1][6:]
    assert len(kernel.names) == 2


@pytest.mark.parametrize("problem", ["host", "boot", "baseline", "namespace", "index", "mac",
                                    "iflink", "peer", "migration", "foreign", "missing", "reuse"])
def test_reject_drift(ready, problem):
    store, kernel = ready

    def drift(book, live):
        snap = live.snapshot
        views = list(snap.views)
        v = views[0]
        x = v.interfaces[0]
        if problem == "host":
            snap = replace(snap, host=p.NamespaceId(4, 99))
        elif problem == "boot":
            snap = replace(snap, boot_id="9" + BOOT[1:])
        elif problem == "baseline":
            return replace(live, baseline="a" * 64)
        elif problem == "namespace":
            views[0] = replace(v, identity=p.NamespaceId(4, 999), interfaces=())
        elif problem == "missing":
            views.pop()
        elif problem == "reuse":
            snap = replace(snap, conflicts=p.Conflicts((), (v.name,), (), ()))
        elif problem == "foreign":
            views[0] = replace(v, interfaces=(x, replace(x, name="foreign", ifindex=99)))
        else:
            changes = {"index": dict(ifindex=9), "mac": dict(mac="02:00:00:00:ff:ff"),
                       "iflink": dict(iflink=8), "peer": dict(peer_namespace=p.NamespaceId(4, 206)),
                       "migration": dict(peer_namespace=x.namespace)}
            views[0] = replace(v, interfaces=(replace(x, **changes[problem]),))
        return replace(live, snapshot=replace(snap, views=tuple(views)))

    kernel.hook = drift
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert L1 in kernel.pairs
    if problem == "peer":
        assert L3 in kernel.pairs and L2 not in kernel.pairs
    if problem in ("host", "boot", "baseline", "missing"):
        assert len(kernel.commands) == 30


def test_revalidate_after_intent(ready, monkeypatch):
    store, kernel = ready
    original = store.save
    seen = []

    def save(book):
        original(book)
        if book.deletes and book.deletes[-1].result == "pending":
            seen.append(kernel.observations)
            if book.deletes[-1].link is L3:
                kernel.hazards["nd4-Abc012XYZ789-c3"] = (p.Hazard.HOLDER,)

    mutate = kernel.mutate

    def guarded(book, deadline):
        assert kernel.observations > seen[-1]
        assert store.load() == book
        return mutate(book, deadline)

    monkeypatch.setattr(store, "save", save)
    monkeypatch.setattr(kernel, "mutate", guarded)
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert kernel.commands[30:] == known()[1][3:]
    assert store.load().deletes[0].result == "precondition"


def test_no_historical_absence_or_standalone_plan(ready):
    store, kernel = ready
    pair = kernel.pairs.pop(L3)

    def stale(book, live):
        return replace(live, snapshot=replace(live.snapshot, absent_pairs=(pair,)))

    kernel.hook = stale
    plan = lab.assess(store.load(), kernel.observe(store.load(), None))
    assert plan.blocked[0].link is L3
    with pytest.raises(lab.Blocked):
        lab.mutation_argv(plan)
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert len(kernel.names) == 2


def test_pair_absence_needs_independent_confirmation(ready):
    store, kernel = ready
    kernel.hook = lambda book, live: replace(live, vanished=())
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert not kernel.pairs and len(kernel.names) == 6
    assert kernel.commands[30:] == known()[1][::3]
    kernel.hook = lambda book, live: live
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
    assert not kernel.names


@pytest.mark.parametrize("ordinal", [31, 32, 33, 37])
@pytest.mark.parametrize("status,applied", [("timeout", False), ("exit:1", True),
                                            ("exit:0", False), ("timeout", True)])
def test_deletion_and_recovery(ready, ordinal, status, applied):
    store, kernel = ready
    kernel.faults[ordinal] = status, applied
    result = lab.Lifecycle(store, kernel).run("recover")
    record = store.load().deletes[ordinal - 31]
    assert record.result == status and record.verified is applied
    assert result["status"] == ("failed_clean" if applied else "blocked")
    assert kernel.commands.count(known()[1][ordinal - 31]) == 1
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
    assert not kernel.names and not kernel.pairs


def test_kill_gap_during_deletion(ready, monkeypatch):
    store, kernel = ready
    save = store.save

    def crash(book):
        if book.deletes and book.deletes[-1].result == "exit:0":
            raise OSError()
        save(book)

    monkeypatch.setattr(store, "save", crash)
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert store.load().deletes[0].result == "pending"
    monkeypatch.setattr(store, "save", save)
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert len(kernel.names) == 2 and not kernel.pairs


def test_read_only_inspect(ready):
    store, kernel = ready
    before = store.data
    result = lab.Lifecycle(store, kernel).run("inspect")
    assert result["status"] == "inspected" and len(result["remaining"]) == 9
    assert store.data == before and not store.writes and len(kernel.commands) == 30
    store.data = b""
    for mode in ("inspect", "recover"):
        assert lab.Lifecycle(store, kernel).run(mode)["status"] == "blocked"
        assert not store.writes and len(kernel.commands) == 30


@pytest.mark.parametrize("change", [
    lambda x: x.pop("host"), lambda x: x.update(extra=1), lambda x: x.update(schema=True),
    lambda x: x.update(phase="done"), lambda x: x.update(tag="../x"),
    lambda x: x["creates"][0].update(seq=True), lambda x: x["creates"][1].update(seq=7),
    lambda x: x["creates"][2].update(step=["L2", "CREATE_PAIR", "CLIENT"]),
    lambda x: x["creates"][3].update(state="INTENT", proof=None),
    lambda x: x["creates"][2].update(result="timeout"), lambda x: x.update(phase="invalid"),
    lambda x: x["creates"][2]["proof"][0].__setitem__(3, "01:00:00:00:00:00"),
    lambda x: x.update(phase="cleaning", deletes=[dict(seq=1, link="L1", target="CLIENT_NS",
                                                     result="exit:0", verified=True)])])
def test_schema_even_with_recomputed_checksum(ready, change):
    store, kernel = ready
    data = lab.decode(store.data)["data"]
    change(data)
    store.data = lab.canonical(dict(data=data, sha256=lab.sha(lab.canonical(data))))
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert len(kernel.commands) == 30 and not store.writes


def test_parse_limits(ready):
    s, _ = ready
    for raw in [s.data[:-1], b" " * (lab.MAX_BOOK + 1), b'{"data":1,"data":2}', b'{"x":NaN}',
                b'{"n":1e1000}', b'{"x":Infinity}', b'[', b'\xff', s.data + b"\n",
                s.data.replace(b'"baseline":"b', b'"baseline":"a')]:
        with pytest.raises(lab.Blocked):
            lab.restore(raw, TAG, VERSION)
    with pytest.raises(lab.Blocked):
        lab.restore(s.data, TAG, "e" * 64)


@pytest.fixture
def directory(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    for name in ("s4_plan.py", "s4_lab.py"):
        (tmp_path / name).write_bytes(b"synthetic")
    fd = os.open(tmp_path, os.O_DIRECTORY)
    original = lab.secure

    def synthetic(st, mode, directory=False):
        # Only replace uid/gid in this temporary directory. No privilege required.
        original(SimpleNamespace(st_uid=0, st_gid=0, st_mode=st.st_mode, st_nlink=st.st_nlink),
                 mode, directory)

    monkeypatch.setattr(lab, "secure", synthetic)
    try:
        yield fd, tmp_path
    finally:
        os.close(fd)


def test_lock_and_atomic_interruption(directory, ready, monkeypatch):
    fd, folder = directory
    book = ready[0].load()
    store = lab.Store(fd, TAG, VERSION, "topology")
    store.save(book)
    with pytest.raises(BlockingIOError):
        lab.Store(fd, TAG, VERSION, "recover")
    with pytest.raises(lab.Blocked):
        lab.Store(fd, TAG, VERSION, "topology")
    with monkeypatch.context() as m:
        m.setattr(os, "fsync", lambda _: (_ for _ in ()).throw(OSError()))
        with pytest.raises(OSError):
            store.save(replace(book, phase="cleaning"))
    assert lab.restore((folder / "ledger").read_bytes(), TAG, VERSION) == book
    assert (folder / ".next").exists()
    with pytest.raises(lab.Blocked, match="ledger_residue"):
        store.load()
    with pytest.raises(lab.Blocked, match="ledger_residue"):
        store.save(book)
    store.close()
    before = {x.name: x.read_bytes() for x in folder.iterdir()}
    read = lab.Store(fd, TAG, VERSION, "inspect")
    with pytest.raises(lab.Blocked, match="ledger_residue"):
        read.load()
    with pytest.raises(lab.Blocked):
        read.save(book)
    read.close()
    assert before == {x.name: x.read_bytes() for x in folder.iterdir()}


@pytest.mark.parametrize("file", ["lock", "ledger", ".next"])
def test_no_symlink(directory, ready, file):
    fd, folder = directory
    obj = lab.Store(fd, TAG, VERSION, "topology")
    obj.save(ready[0].load())
    obj.close()
    path = folder / file
    path.unlink(missing_ok=True)
    path.symlink_to(folder / "missing")
    with pytest.raises((lab.Blocked, OSError)):
        obj = lab.Store(fd, TAG, VERSION, "recover")
        try:
            obj.save(obj.load())
        finally:
            obj.close()


@pytest.mark.parametrize("uid,mode,nlink", [(1, 0o600, 1), (0, 0o640, 1), (0, 0o600, 2)])
def test_untrusted_owner_mode(uid, mode, nlink):
    st = SimpleNamespace(st_uid=uid, st_gid=0, st_nlink=nlink, st_mode=stat.S_IFREG | mode)
    with pytest.raises(lab.Blocked):
        lab.secure(st, 0o600)


def test_no_free_dispatch(ready, monkeypatch):
    store, _ = ready
    book = store.load()
    ep = book.plan.endpoints[0]
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: pytest.fail("unexpected spawn"))
    for request in ("ip", "/bin/sh", ("ip", "route", "flush"), book, object()):
        with pytest.raises(lab.Blocked):
            lab._run(request, None, lab.budget(1))
    for field, value in (("interface", "eth0"), ("namespace", "../../host"),
                         ("address", "8.8.8.8"), ("port", 22)):
        with pytest.raises(lab.Blocked):
            lab._run(Q.LINKS, replace(ep, **{field: value}), lab.budget(1))
    for q in Q:
        argv = lab.query_argv(q, None if q in (Q.HOST, Q.DEFAULT4, Q.DEFAULT6) else ep)
        assert argv[0] in (IP, "/usr/sbin/tc", "/usr/bin/nsenter")
        assert not set(argv) & {"set", "del", "add", "replace", "exec", "flush", "sudo"}
    with pytest.raises(lab.Blocked):
        lab.Linux()
    for mode in ("simulate", "--fault", "../recover"):
        with pytest.raises(lab.Blocked):
            lab.Lifecycle(store, Simulation()).run(mode)


def test_entry_separation():
    source = Path(lab.__file__).read_text()
    tree = ast.parse(source)
    assert "s4_lab_test" not in source and lab.MODES == ("topology", "inspect", "recover")
    assert "os.environ" not in source and "getenv" not in source
    calls = [ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert calls.count("subprocess.Popen") == 1
    assert not set(calls) & {"eval", "exec", "os.system", "subprocess.run", "socket.socket"}


def child(code):
    return subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", code], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)


@pytest.mark.parametrize("code,status", [
    ("import os; os.write(1,b'x'*65536); os.write(2,b'e'*65536)", "exit:0"),
    ("import os; os.write(1,b'x'*65537)", "stdout_limit"),
    ("import os; os.write(2,b'x'*65537)", "stderr_limit"),
    ("raise SystemExit(23)", "exit:23"),
    ("import time; time.sleep(10)", "timeout"),
    ("import os,time; os.close(1); os.close(2); time.sleep(10)", "timeout"),
    ("import os\nwhile True: os.write(2,b'a'*4096); os.write(1,b'b'*4096)", "stderr_limit")])
def test_real_harmless_pipes(code, status):
    proc = child(code)
    start = time.monotonic()
    result = lab.supervise(proc, lab.budget(0.4 if status == "timeout" else 3))
    if "while True" in code:
        assert result.status in ("stdout_limit", "stderr_limit")
    else:
        assert result.status == status
    assert proc.returncode is not None and proc.stdout.closed and proc.stderr.closed
    assert time.monotonic() - start < 5
    assert max(len(result.out), len(result.err)) <= 65536
    if status == "exit:0":
        assert result.out == b"x" * 65536 and result.err == b"e" * 65536


def test_reap_failure(monkeypatch):
    proc = child("pass")
    original = proc.wait

    def failed(timeout):
        original(timeout=timeout)
        raise subprocess.TimeoutExpired("test", timeout)

    monkeypatch.setattr(proc, "wait", failed)
    assert lab.supervise(proc, lab.budget(3)).status == "reap_failed"


def test_blocked_report():
    rd, wr = os.pipe()
    try:
        assert not lab.report(wr, b"x" * 4097)
        while lab.report(wr, b"x" * 4096):
            pass
        assert not lab.report(wr, b"x") and os.get_blocking(wr)
        os.close(rd)
        assert not lab.report(wr, b"x")
    finally:
        os.close(wr)


def test_deadlines_independent(monkeypatch):
    store, kernel = Memory(), Simulation()
    old = kernel.observe
    now = [1.0]
    monkeypatch.setattr(lab.time, "monotonic", lambda: now[0])

    def expire(book, d):
        if book.phase == "setup" and len(book.results) == 1 and book.journal.entries[-1].receipt:
            now[0] = 182
        if book.phase == "cleaning":
            assert d.end == 302
        return old(book, d)

    kernel.observe = expire
    result = lab.Lifecycle(store, kernel).run("topology")
    assert result["status"] == "failed_clean" and result["issues"] == ("timeout",)
    assert len(kernel.commands) == 2 and not kernel.names


def example():
    ep, other = p.plan_topology(TAG, lab.CLEAR).endpoints[:2]
    a, b = p.NamespaceId(4, 202), p.NamespaceId(4, 203)
    x = p.Veth("c1Abc012XYZ789", a, 2, "02:00:00:00:01:01", b, 7)
    y = p.Veth("s1Abc012XYZ789", b, 7, "02:00:00:00:01:02", a, 2)
    lo = dict(ifname="lo", ifindex=1, flags=["LOOPBACK"], qdisc="noqueue", link_type="loopback")
    row = dict(ifname=x.name, ifindex=2, address=x.mac, link_index=7, link_netnsid=0,
               flags=["UP"], linkinfo=dict(info_kind="veth"), link_type="ether", qdisc="noqueue")
    default = [dict(priority=0, src="all", table="local"), dict(priority=32766, src="all", table="main")]
    proc = ("Inter-| Receive | Transmit\n face |bytes\n" +
            "".join(f"{name}:" + " 0" * 16 + "\n" for name in ("lo", x.name))).encode()
    config = {
        Q.LINKS: [lo, row],
        Q.ADDR: [dict(lo, addr_info=[]), dict(row, addr_info=[
            dict(family="inet", local="192.0.2.1", scope="global", prefixlen=30)])],
        Q.ROUTE4: [dict(dst="192.0.2.0/30", dev=x.name, protocol="kernel", flags=[],
                        scope="link", prefsrc="192.0.2.1"),
                   dict(dst="192.0.2.1", dev=x.name, type="local", table="local",
                        scope="host", protocol="kernel", flags=[], prefsrc="192.0.2.1")],
        Q.ROUTE6: [], Q.RULE6: default,
        Q.RULE4: default + [dict(priority=32767, src="all", table="default")],
        Q.QUEUES: [dict(dev=v, root=True, kind="noqueue", handle="0:") for v in ("lo", x.name)],
        Q.NEIGH: [dict(dst="192.0.2.2", dev=x.name, lladdr=y.mac, state=["PERMANENT"])]}
    return ep, other, 10, p.Pair(x, y), config, proc


def test_synthetic_linux_parser():
    args = example()
    lab.validate_config(*args)
    _, other, _, pair, data, _ = args
    x = pair.client
    row = data[Q.LINKS][1]
    other_row = dict(ifindex=7, ifname=pair.server.name)
    nsids = b"nsid 0 (iproute2 netns name: nd4-Abc012XYZ789-s1)\n"
    assert lab.read_end(row, x.namespace, x.peer_namespace, other.namespace, other_row, nsids) == x
    for bad in (b"", nsids * 2, nsids.replace(b"s1", b"s2")):
        with pytest.raises(lab.Blocked):
            lab.read_end(row, x.namespace, x.peer_namespace, other.namespace, other_row, bad)
    same = dict(row, link=pair.server.name)
    del same["link_netnsid"]
    assert lab.read_end(same, x.namespace, x.namespace, "", other_row, b"").iflink == 7
    with pytest.raises(lab.Blocked):
        lab.read_end(dict(same, link="eth0"), x.namespace, x.namespace, "", other_row, b"")


@pytest.mark.parametrize("mutate", [
    lambda data: data.pop(Q.RULE4), lambda data: data[Q.RULE6].append(dict(priority=1, src="all", table="main")),
    lambda data: data[Q.ROUTE4][0].update(dst="default"),
    lambda data: data[Q.ROUTE4][0].update(gateway="192.0.2.2"),
    lambda data: data[Q.ROUTE6].append(dict(dst="::/0", protocol="kernel", flags=[], dev="eth0")),
    lambda data: data[Q.QUEUES][0].update(kind="unknown"),
    lambda data: data[Q.NEIGH][0].update(lladdr="02:00:00:00:00:00"),
    lambda data: data[Q.ADDR][1]["addr_info"].append(dict(family="inet6", scope="global", local="2001:db8::1")),
    lambda data: data[Q.LINKS][1].update(master="br0"),
    lambda data: data[Q.LINKS].append(dict(ifname="foreign")),
    lambda data: data[Q.LINKS][0].update(ifindex=True),
    lambda data: data[Q.ADDR][1].update(flags=[])])
def test_unknown_dependencies(mutate):
    args = example()
    mutate(args[4])
    with pytest.raises((lab.Blocked, KeyError)):
        lab.validate_config(*args)


@pytest.mark.parametrize("raw", [b"", b"null", b"{}", b'[{"a":1,"a":2}]', b"[false]"])
def test_incomplete_inventory(raw):
    with pytest.raises(lab.Blocked):
        lab.rows(raw)


def test_unreaped_delete_quarantined(ready):
    store, kernel = ready
    kernel.faults[31] = ("reap_failed", True)
    for _ in range(2):
        assert lab.Lifecycle(store, kernel).run("recover")["status"] == "blocked"
    assert len(kernel.names) == 2 and len(kernel.commands) == 37
    assert not store.load().deletes[0].verified


def test_cleanup_own_timeout(ready, monkeypatch):
    store, kernel = ready
    clock = [0.0]
    monkeypatch.setattr(lab.time, "monotonic", lambda: clock[0])
    orig = kernel.observe

    def expire(book, d):
        if book.deletes:
            clock[0] = 121
        return orig(book, d)

    kernel.observe = expire
    result = lab.Lifecycle(store, kernel).run("recover")
    assert result["status"] == "blocked" and "timeout" in result["issues"]
    assert len(kernel.commands) == 30 and store.load().deletes[-1].result == "pending"
    kernel.observe = orig
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"


def test_read_budget_and_scope(ready, monkeypatch):
    store, _ = ready
    ep = store.load().plan.endpoints[0]
    monkeypatch.setattr(lab, "_deployment", lambda: (Path("/run/nd4." + TAG), VERSION))
    seen = []

    def spawn(argv, **kwargs):
        assert argv == (IP, "-n", ep.namespace, "-j", "-d", "link", "show")
        assert kwargs["shell"] is False and kwargs["start_new_session"] and kwargs["cwd"] == "/"
        assert kwargs["env"] == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
        seen.append(argv)
        return object()

    def bounded(proc, d):
        assert 0 < d.left() <= 5
        return lab.Result("exit:0", b"[]", b"partial")

    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(lab, "supervise", bounded)
    with pytest.raises(lab.Blocked):
        lab._read(Q.LINKS, ep, lab.budget(100))
    with pytest.raises(lab.Blocked):
        lab._read(Q.LINKS, p.plan_topology("XXXXXXXXXXXX", lab.CLEAR).endpoints[0], lab.budget(100))
    with pytest.raises(lab.Blocked):
        lab._read(Q.LINKS, ep, lab.budget(0))
    assert len(seen) == 1


def test_synthetic_adapter_full_inventory(ready, monkeypatch):
    """Exercise Linux.observe through both sides of all three links, with no OS access."""
    store, kernel = ready
    book = store.load()
    driver = object.__new__(lab.Linux)
    driver.pins = {}
    names = kernel.names.copy()
    data = {}
    for e in book.plan.endpoints:
        pair = kernel.pairs[e.link]
        a, b = lab.endpoints(book.plan, e.link)
        x, y, other = (pair.client, pair.server, b) if e == a else (pair.server, pair.client, a)
        _, _, _, _, config, proc = example()
        for query in (Q.ADDR, Q.LINKS):
            config[query][1].update(ifname=x.name, ifindex=x.ifindex, address=x.mac, link_index=x.iflink)
        config[Q.ADDR][1]["addr_info"][0]["local"] = e.address
        config[Q.QUEUES][1]["dev"] = x.name
        config[Q.NEIGH][0].update(lladdr=y.mac, dev=x.name, dst=other.address)
        for route, dst in zip(config[Q.ROUTE4], (e.subnet, e.address)):
            route.update(dev=x.name, dst=dst, prefsrc=e.address)
        data[e] = {key: lab.canonical(value) for key, value in config.items()}
        data[e].update({Q.FORWARD: b"0\n0\n", Q.PIDS: b"",
                        Q.DEVICES: proc.replace(b"c1Abc012XYZ789", x.name.encode()),
                        Q.IDS: f"nsid 0 (iproute2 netns name: {other.namespace})\n".encode()})

    # Replace only the module-local OS reference, never the process's os.stat.
    def fake_stat(path, **kwargs):
        ns = names[path.removeprefix("/run/netns/")]
        return SimpleNamespace(st_dev=ns.device, st_ino=ns.inode)

    monkeypatch.setattr(lab, "os", SimpleNamespace(stat=fake_stat))
    monkeypatch.setattr(lab, "_read", lambda q, e, d: data[e][q])
    monkeypatch.setattr(lab, "holders", lambda pins, d: set())
    monkeypatch.setattr(lab, "directory_names", lambda path: set(names) if path == "/run/netns" else set())
    monkeypatch.setattr(lab, "namespace_mounts", lambda: tuple(
        lab.Mount(i, "/run/netns/" + name, ns) for i, (name, ns) in enumerate(names.items(), 1)))
    monkeypatch.setattr(driver, "_pin", names.__getitem__)
    monkeypatch.setattr(driver, "_host", lambda d: (BOOT, HOST, BASELINE, [{"ifname": "lo"}]))

    def observed():
        return lab.assess(book, driver.observe(book, lab.budget(5)))

    assert len(observed().actions) == 9
    first = book.plan.endpoints[0]
    for key, broken in [(Q.PIDS, b"7\n"), (Q.FORWARD, b"0\n"), (Q.IDS, b""),
                        (Q.ROUTE4, b"{}"), (Q.LINKS, b"[]"), (Q.DEVICES, b""), (Q.NEIGH, b"[]")]:
        valid = data[first][key]
        data[first][key] = broken
        plan = observed()
        assert [x.link for x in plan.blocked] == [L1] and len(plan.actions) == 6
        data[first][key] = valid
    names["unowned"] = names[first.namespace]
    assert [x.link for x in observed().blocked] == [L1]
    del names["unowned"]
    for early, late in [({p.NamespaceId(4, 202)}, set()), (set(), {p.NamespaceId(4, 202)}),
                        ({p.NamespaceId(9, 202)}, {p.NamespaceId(9, 202)})]:
        scans = iter([early, late])
        monkeypatch.setattr(lab, "holders", lambda pins, d: next(scans))
        plan = observed()
        assert [x.link for x in plan.blocked] == ([L1] if names[first.namespace] in early | late else [])
    # A fresh reference to an unlinked parent still blocks a done ledger.
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
    book = store.load()
    names.clear()
    scans = iter([set(), {p.NamespaceId(4, 202)}])
    assert [x.link for x in observed().blocked] == [L1]


def test_another_journal_same_parent_plan_cannot_supply_proof(ready):
    store, kernel = ready
    book = store.load()
    pair = kernel.pairs.pop(L3)
    old = replace(book, phase="cleaning", deletes=(lab.Erasure(L3, lab.PAIR, "exit:0", True),))
    changed = []
    for item in old.journal.entries:
        if item.step.link is L3 and type(item.receipt) is p.Pair:
            client = replace(item.receipt.client, mac="02:00:00:ff:03:01")
            item = replace(item, receipt=replace(item.receipt, client=client))
        changed.append(item)
    new = replace(old, journal=replace(old.journal, entries=tuple(changed)))
    first, second = kernel.observe(old, None), kernel.observe(new, None)
    assert pair != new.pair(L3)
    assert lab.assess(old, first) == lab.assess(new, second)
    assert lab.assess(old, second).blocked[0].link is L3
    assert lab.assess(new, first).blocked[0].link is L3


def test_every_intent_gets_a_fresh_pre_action_view(monkeypatch):
    store, kernel = Memory(), Simulation()
    save, observe, mutate = store.save, kernel.observe, kernel.mutate
    pending, checked = [], []

    def record(book):
        save(book)
        if book.phase == "setup" and book.results[-1:] == ("pending",):
            pending.append((book, kernel.observations))

    def watch(book, deadline):
        if pending:
            durable, _ = pending[-1]
            assert store.load() == durable
            assert book.results == durable.results[:-1]
            assert book.journal.entries == durable.journal.entries[:-1]
            assert all(x.outcome is p.Outcome.CONFIRMED for x in book.journal.entries)
        return observe(book, deadline)

    def dispatch(book, deadline):
        if book.phase == "setup":
            durable, before = pending.pop()
            assert book == durable and kernel.observations > before
            checked.append(len(book.results))
        return mutate(book, deadline)

    monkeypatch.setattr(store, "save", record)
    kernel.observe, kernel.mutate = watch, dispatch
    assert lab.Lifecycle(store, kernel).run("topology")["status"] == "clean"
    assert checked == list(range(1, 31)) and not pending


@pytest.mark.parametrize("n,problem", [
    (1, "collision"), (2, "identity"), (3, "identity"), (4, "peer"), (5, "holder"),
    (6, "identity"), (7, "holder"), (8, "peer"), (9, "peer"), (10, "holder"),
    (15, "holder")])
def test_no_dispatch_after_late_change(n, problem, monkeypatch):
    store, kernel = Memory(), Simulation()
    save = store.save
    link = L2 if n == 15 else L1
    name = "nd4-Abc012XYZ789-c" + str(link.value)

    def inject(book):
        save(book)
        if book.phase != "setup" or len(book.results) != n or book.results[-1] != "pending":
            return
        if problem == "holder":
            kernel.hazards[name] = (p.Hazard.HOLDER,)
        elif problem in ("identity", "collision"):
            kernel.names[name] = p.NamespaceId(4, 9999)
        else:
            pair = kernel.pairs[link]
            kernel.pairs[link] = replace(pair, client=replace(pair.client, iflink=999))

    monkeypatch.setattr(store, "save", inject)
    result = lab.Lifecycle(store, kernel).run("topology")
    book = store.load()
    assert result["status"] == "blocked" and link.name in result["blocked"]
    assert book.results == ("exit:0",) * (n - 1) + ("not_dispatched",)
    last = book.journal.entries[-1]
    assert last.receipt is None and last.outcome is p.Outcome.INTENT
    create, delete = known()
    assert kernel.commands == create[:n - 1] + (delete[6:] if n == 15 else [])
    if problem == "holder":
        kernel.hazards.clear()
        assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
        assert not kernel.names and not kernel.pairs
        assert store.load().journal == book.journal


@pytest.mark.parametrize("fault", ["signal", "budget", "persistent", "cancel_write", "dispatch", "changed_ledger"])
def test_dispatch_boundary(fault, monkeypatch):
    store, kernel = Memory(), Simulation()
    control = lab.Lifecycle(store, kernel)
    save, mutate = store.save, kernel.mutate

    def inject(book):
        if book.phase == "setup" and len(book.results) == 4:
            if book.results[-1] == "pending":
                save(book)
                if fault in ("signal", "cancel_write"):
                    control.stop(signal.SIGINT)
                if fault in ("budget", "persistent"):
                    def expire(b, live):
                        if fault == "budget":
                            kernel.hook = lambda book, observed: observed
                        raise lab.Blocked("timeout")
                    kernel.hook = expire
                if fault == "changed_ledger":
                    save(replace(book, run_id="f" * 32))
                return
            if book.results[-1] == "not_dispatched" and fault == "cancel_write":
                raise OSError()
        save(book)

    def issue(book, deadline):
        result = mutate(book, deadline)
        if fault == "dispatch" and book.phase == "setup" and len(book.results) == 4:
            raise OSError()
        return result

    monkeypatch.setattr(store, "save", inject)
    kernel.mutate = issue
    result = control.run("topology")
    book = store.load()
    assert book.journal.entries[-1].receipt is None
    if fault in ("signal", "budget"):
        assert result["status"] == "failed_clean" and book.results[-1] == "not_dispatched"
        assert not kernel.names and kernel.commands == known()[0][:3] + known()[1][6:]
    elif fault == "persistent":
        assert result["status"] == "blocked" and book.results[-1] == "not_dispatched"
        assert kernel.commands == known()[0][:3] and kernel.pairs and not book.deletes
    else:
        assert result["status"] == "blocked" and book.results[-1] == "pending"
        assert len(kernel.commands) == (4 if fault == "dispatch" else 3)
        assert kernel.pairs and not book.deletes


@pytest.mark.parametrize("phase", ["setup", "cleaning", "blocked", "done"])
@pytest.mark.parametrize("kind", ["file", "directory", "dangling", "fifo", "other"])
def test_residue_blocks_even_done(directory, ready, phase, kind):
    fd, folder = directory
    store, kernel = ready
    if phase == "done":
        assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
    owner = lab.Store(fd, TAG, VERSION, "topology")
    owner.save(replace(store.load(), phase=phase))
    owner.close()
    path = folder / ("ledger.old" if kind == "other" else ".next")
    if kind == "directory":
        path.mkdir()
    elif kind == "dangling":
        path.symlink_to(folder / "missing")
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path.write_bytes(store.data)  # valid bytes never authorize recovery either
    before = {f.name: f.lstat() for f in folder.iterdir()}
    ledger = (folder / "ledger").read_bytes()
    calls = list(kernel.commands)
    reads = kernel.observations
    for mode in ("inspect", "recover"):
        active = lab.Store(fd, TAG, VERSION, mode)
        try:
            result = lab.Lifecycle(active, kernel).run(mode)
        finally:
            active.close()
        assert result["status"] == "blocked"
        assert ("unexpected_residue" if kind == "other" else "ledger_residue.next") in result["issues"]
        assert kernel.commands == calls and kernel.observations == reads
        assert (folder / "ledger").read_bytes() == ledger
        assert before.keys() == {f.name for f in folder.iterdir()}
        for item in folder.iterdir():
            st = item.lstat()
            old = before[item.name]
            assert (st.st_ino, st.st_mode, st.st_mtime_ns) == (old.st_ino, old.st_mode, old.st_mtime_ns)


def test_residue_during_recheck(directory, ready):
    fd, folder = directory
    memory, kernel = ready
    owner = lab.Store(fd, TAG, VERSION, "topology")
    owner.save(memory.load())
    owner.close()
    obj = lab.Store(fd, TAG, VERSION, "recover")

    def race(book, live):
        if book.deletes:
            (folder / ".next").write_bytes(b"incomplete")
        return live

    kernel.hook = race
    try:
        result = lab.Lifecycle(obj, kernel).run("recover")
        assert result["status"] == "blocked" and "ledger_residue.next" in result["issues"]
        assert len(kernel.commands) == 30 and (folder / ".next").read_bytes() == b"incomplete"
    finally:
        obj.close()


class SyntheticProc:
    """A private thread FD table with no fallback to real procfs."""
    def __init__(self):
        self.entries = {"/proc": ["21"], "/proc/21/task": ["21", "22"],
                        "/proc/21/task/21/fd": [], "/proc/21/task/22/fd": ["8"]}
        self.target = "/proc/21/task/22/fd/8"
        self.identities = {self.target: (4, 202)}
        self.problems = {}
        self.gone = set()
        self.fstat_id = (4, 202)

    def getpid(self):
        return 21

    def scandir(self, path):
        if path in self.problems:
            raise self.problems[path]
        return nullcontext([SimpleNamespace(name=x, path=path + "/" + x) for x in self.entries[path]])

    def stat(self, path):
        if path in self.problems:
            raise self.problems[path]
        dev, ino = (4, 100) if path.endswith("/ns/net") else self.identities[path]
        return SimpleNamespace(st_dev=dev, st_ino=ino)

    def lstat(self, path):
        if path in self.gone:
            raise FileNotFoundError()
        return SimpleNamespace()

    def fstat(self, fd):
        assert fd == 8
        return SimpleNamespace(st_dev=self.fstat_id[0], st_ino=self.fstat_id[1])


@pytest.mark.parametrize("text", ["net:[202]", "/run/netns/nd4-Abc012XYZ789-c1", "/alias (deleted)"])
@pytest.mark.parametrize("dev,ino", [(4, 202), (9, 202), (4, 203)])
def test_visible_thread_fd_metadata(monkeypatch, text, dev, ino):
    proc = SyntheticProc()
    proc.readlink = lambda path: text
    proc.identities[proc.target] = (dev, ino)
    monkeypatch.setattr(lab, "os", proc)
    held = lab.holders({}, lab.budget(1))
    assert held == {p.NamespaceId(4, 100), p.NamespaceId(dev, ino)}
    assert (p.NamespaceId(4, 202) in held) == ((dev, ino) == (4, 202))


def test_internal_pin_is_exact(monkeypatch):
    proc = SyntheticProc()
    proc.entries["/proc/21/task/21/fd"] = ["8"]
    proc.identities["/proc/21/task/21/fd/8"] = (4, 202)
    ns = p.NamespaceId(4, 202)
    pins = {"nd4-Abc012XYZ789-c1": lab.Pin(8, ns)}
    monkeypatch.setattr(lab, "os", proc)
    # Same descriptor number on a different thread is not the controller pin.
    assert ns in lab.holders(pins, lab.budget(1))
    proc.entries["/proc/21/task/22/fd"] = []
    assert ns not in lab.holders(pins, lab.budget(1))
    proc.entries["/proc/21/task/21/fd"].append("9")
    proc.identities["/proc/21/task/21/fd/9"] = (4, 202)
    assert ns in lab.holders(pins, lab.budget(1))
    proc.fstat_id = (9, 202)
    with pytest.raises(lab.Blocked, match="pin_changed"):
        lab.holders(pins, lab.budget(1))


@pytest.mark.parametrize("kind", ["task", "process", "fd"])
@pytest.mark.parametrize("gone", [True, False])
def test_proc_disappearance_must_be_confirmed(monkeypatch, kind, gone):
    proc = SyntheticProc()
    path, missing = {"fd": (proc.target, proc.target),
                     "process": ("/proc/21/task", "/proc/21"),
                     "task": ("/proc/21/task/22/fd", "/proc/21/task/22")}[kind]
    proc.problems[path] = FileNotFoundError()
    monkeypatch.setattr(lab, "os", proc)
    if gone:
        proc.gone.add(missing)
        assert p.NamespaceId(4, 202) not in lab.holders({}, lab.budget(1))
    else:
        with pytest.raises(lab.Blocked, match="proc_race"):
            lab.holders({}, lab.budget(1))


def test_proc_incomplete_and_budget(monkeypatch):
    proc = SyntheticProc()
    monkeypatch.setattr(lab, "os", proc)
    proc.problems[proc.target] = PermissionError()
    with pytest.raises(lab.Blocked, match="proc_incomplete"):
        lab.holders({}, lab.budget(1))
    proc.problems.clear()
    monkeypatch.setattr(lab, "PROC_LIMIT", 3)
    with pytest.raises(lab.Blocked, match="proc_limit"):
        lab.holders({}, lab.budget(1))
    with pytest.raises(lab.Blocked, match="timeout"):
        lab.holders({}, lab.budget(0))


def test_cancellation_only_for_last_unconfirmed_create(ready):
    store, _ = ready
    book = store.load()
    for bad in (
        replace(book, results=book.results[:-1] + ("not_dispatched",)),
        replace(book, phase="cleaning", deletes=(lab.Erasure(L3, lab.PAIR, "not_dispatched", False),)),
    ):
        with pytest.raises(lab.Blocked):
            lab.restore(lab.encode(bad), TAG, VERSION)


def test_residue_prevents_new_topology(directory):
    fd, folder = directory
    (folder / ".next").symlink_to(folder / "missing")
    with pytest.raises(lab.Blocked, match="ledger_residue"):
        lab.Store(fd, TAG, VERSION, "topology")
    assert (folder / ".next").is_symlink() and not (folder / "lock").exists()


# LIVE-2: command succeeded but the post-action view cannot attest the resource.
@pytest.mark.parametrize("n", range(1, 11))
@pytest.mark.parametrize("fault", ["problem", "unknown", "missing", "holder"])
def test_confirmation_gap(n, fault, monkeypatch):
    store, kernel = Memory(), Simulation()
    constructed = []
    original = p.Entry.__init__

    def watch(self, step, outcome, receipt):
        if outcome is p.Outcome.CONFIRMED and step == p.plan_topology(TAG, lab.CLEAR).actions[n-1].step:
            constructed.append(receipt)
        original(self, step, outcome, receipt)

    def after(book, live):
        if book.phase != "setup" or len(book.results) != n or book.results[-1] != "exit:0":
            return live
        if fault == "problem":
            return replace(live, problems=("L1.inventory_mismatch",))
        views = list(live.snapshot.views)
        i = int(n == 2)
        v = views[i]
        if fault == "unknown":
            views[i] = p.View(v.name, lab.UNKNOWN, None, (), (p.Hazard.INCOMPLETE_INSPECTION,))
        elif fault == "holder":
            views[i] = replace(v, hazards=(p.Hazard.HOLDER,))
        elif n <= 2:
            views[i] = replace(v, identity=None)
        else:
            views[i] = replace(v, interfaces=())
        return replace(live, snapshot=replace(live.snapshot, views=tuple(views)))

    monkeypatch.setattr(p.Entry, "__init__", watch)
    kernel.hook = after
    result = lab.Lifecycle(store, kernel).run("topology")
    assert not constructed
    book = store.load()
    assert book.journal.entries[-1].outcome is p.Outcome.INTENT
    assert book.journal.entries[-1].receipt is None and book.results == ("exit:0",) * n
    assert result["status"] == "blocked" and not book.deletes
    assert kernel.commands == known()[0][:n]
    assert any(i.startswith("confirm_") for i in book.issues)
    assert not {"TypeError", "ValueError", "KeyError"} & set(book.issues)
    if fault == "problem":
        assert "L1.inventory_mismatch" in book.issues


def test_live2_unknown_creation():
    store, kernel = Memory(), Simulation()

    def observe(book, live):
        if book.results:
            v, *rest = live.snapshot.views
            missing = p.View(v.name, lab.UNKNOWN, None, (), (p.Hazard.INCOMPLETE_INSPECTION,))
            return replace(live, problems=("L1.inventory_mismatch",),
                           snapshot=replace(live.snapshot, views=(missing, *rest)))
        return live

    kernel.hook = observe
    result = lab.Lifecycle(store, kernel).run("topology")
    book = store.load()
    print(result, book.results, book.journal.entries, book.deletes, kernel.commands)
    assert result["status"] == "blocked" and "L1.inventory_mismatch" in book.issues
    assert kernel.commands == [("/usr/sbin/ip", "netns", "add", "nd4-Abc012XYZ789-c1")]
    assert book.results == ("exit:0",) and not book.deletes
    assert book.journal.entries[-1].outcome is p.Outcome.INTENT
    assert "TypeError" not in book.issues and "confirm_observation" in book.issues


@pytest.mark.parametrize("source,code", [
    ("proc", "p1l0a0q0"), ("link", "p0l1a0q0"), ("addr", "p0l0a1q0"),
    ("queue", "p0l0a0q1"), ("extra", "p0l8a0q0"), ("queue_extra", "p0l0a0q8"),
    ("missing_end", "p0l0a2q0"), ("all_extra", "p8l8a8q8"),
    ("duplicate", "proc_duplicate"), ("malformed", "proc_invalid"),
    ("duplicate_key", "QUEUES_invalid"), ("missing_key", "LINKS_invalid")])
def test_inventory_diagnostics(source, code):
    ep, other, count, pair, data, proc = example()
    if source == "proc":
        proc = proc.replace(proc.splitlines(keepends=True)[2], b"")
    elif source == "link":
        data[Q.LINKS].pop(0)
    elif source == "addr":
        data[Q.ADDR].pop(0)
    elif source == "queue":
        data[Q.QUEUES].pop(0)
    elif source == "missing_end":
        data[Q.ADDR].pop()
    elif source == "duplicate":
        proc += proc.splitlines(keepends=True)[2]
    elif source == "malformed":
        proc += b"\xff"
    elif source == "duplicate_key":
        data[Q.QUEUES].append(data[Q.QUEUES][0])
    elif source == "missing_key":
        data[Q.LINKS][0].pop("ifname")
    else:
        if source in ("extra", "all_extra"):
            data[Q.LINKS].append({"ifname": "private_name"})
        if source in ("queue_extra", "all_extra"):
            data[Q.QUEUES].append({"dev": "private_name"})
        if source == "all_extra":
            proc += b"private_name:" + b" 0" * 16 + b"\n"
            data[Q.ADDR].append({"ifname": "private_name"})
    with pytest.raises(lab.Blocked) as error:
        lab.validate_config(ep, other, count, pair, data, proc)
    assert lab.reason(error.value) == "inventory_c." + code
    assert len(str(error.value)) < 80 and "private_name" not in str(error.value)


def test_inventory_first_step_loopback():
    ep, other, _, _, data, proc = example()
    for key in (Q.LINKS, Q.ADDR, Q.QUEUES):
        data[key].pop()
    data[Q.NEIGH] = data[Q.ROUTE4] = []
    proc = b"".join(proc.splitlines(keepends=True)[:3])
    lab.validate_config(ep, other, 1, None, data, proc)
    data[Q.QUEUES] = []
    with pytest.raises(lab.Blocked, match="inventory_c.p0l0a0q1"):
        lab.validate_config(ep, other, 1, None, data, proc)
    data[Q.QUEUES] = [{"dev": "if1"}]
    with pytest.raises(lab.Blocked, match="inventory_c.p0l0a0q9"):
        lab.validate_config(ep, other, 1, None, data, proc)


def test_confirm_inconsistent_identity_and_peer():
    store, kernel = Memory(), Simulation()
    observed = {}

    def record(book, live):
        if (book.phase == "setup" and book.results[-1:] == ("exit:0",)
                and book.journal.entries[-1].outcome is p.Outcome.INTENT):
            observed[len(book.results)] = book, live
        return live

    kernel.hook = record
    assert lab.Lifecycle(store, kernel).run("topology")["status"] == "clean"
    for i in (3, 4, 5, 7, 10):
        book, live = observed[i]
        a, b, *rest = live.snapshot.views
        x = a.interfaces[0]

        def change(**values):
            v = replace(a, interfaces=(replace(x, **values), *a.interfaces[1:]))
            return replace(live, snapshot=replace(live.snapshot, views=(v, b, *rest)))
        with pytest.raises(lab.Blocked, match="confirm_peer"):
            lab.confirm(book, change(iflink=777))
        if i != 3:
            with pytest.raises(lab.Blocked, match="confirm_(migration|configuration)"):
                lab.confirm(book, change(mac="02:ff:00:00:00:99"))
        with pytest.raises(lab.Blocked, match="confirm_intent"):
            lab.confirm(replace(book, results=book.results[:-1]+("timeout",)), live)
        with pytest.raises(lab.Blocked, match="confirm_observation"):
            lab.confirm(book, replace(live, baseline="c"*64))


ROOT = b"10 9 0:1 / / rw - ext4 disk rw\n"
PARENT = b"11 10 0:2 /netns /run/netns rw shared:5 - tmpfs tmpfs rw\n"
CHILD = b"12 11 0:4 net:[202] /run/netns/nd4-Abc012XYZ789-c1 rw - nsfs nsfs rw\n"


@pytest.mark.parametrize("raw", [
    b"", PARENT, ROOT[:-1], ROOT+ROOT, ROOT+b"corrupt\n", ROOT+CHILD.replace(b"net:", b"mnt:"),
    ROOT+CHILD.replace(b"nsfs", b"tmpfs"), ROOT+CHILD.replace(b"0:4", b"0:x"),
    ROOT+CHILD.replace(b"-c1 ", b"-c1/hidden "), ROOT+CHILD.replace(b"/run/", b"/var/run/")])
def test_invalid_mounts_fail_closed(raw, monkeypatch):
    monkeypatch.setattr(lab, "bounded_file", lambda path: raw)
    with pytest.raises(lab.Blocked):
        lab.namespace_mounts()


def test_live2_mount_counts_not_namespaces(monkeypatch):
    name = "nd4-Abc012XYZ789-c1"
    ns = p.NamespaceId(4, 202)
    data = ROOT+PARENT
    monkeypatch.setattr(lab, "bounded_file", lambda path: data)
    lab.check_mounts(name, None, ns, lab.namespace_mounts())
    with pytest.raises(lab.Blocked, match="rows0_ids0"):
        lab.check_mounts(name, ns, ns, lab.namespace_mounts())
    data += CHILD
    lab.check_mounts(name, ns, ns, lab.namespace_mounts())
    with pytest.raises(lab.Blocked, match="rows1_ids1"):
        lab.check_mounts(name, p.NamespaceId(5, 202), ns, lab.namespace_mounts())
    data += CHILD.replace(b"12 11", b"13 10")
    mounts = lab.namespace_mounts()
    assert len(mounts) == 3
    for current in (None, ns):
        with pytest.raises(lab.Blocked, match="rows2_ids1"):
            lab.check_mounts(name, current, ns, mounts)
    data = data.replace(b"13 10 0:4", b"13 10 0:5")
    with pytest.raises(lab.Blocked, match="rows2_ids2"):
        lab.check_mounts(name, ns, ns, lab.namespace_mounts())
    data = ROOT + CHILD.replace(b"/run/netns/nd4-Abc012XYZ789-c1", b"/other/alias")
    with pytest.raises(lab.Blocked, match="mount_alias"):
        lab.check_mounts(name, None, ns, lab.namespace_mounts())


@pytest.mark.parametrize("fault", ["hidden", "alias", "race", "incomplete"])
def test_no_clean_for_hidden_mount(ready, monkeypatch, fault):
    store, kernel = ready
    assert lab.Lifecycle(store, kernel).run("recover")["status"] == "clean"
    driver = object.__new__(lab.Linux)
    driver.pins = {}
    monkeypatch.setattr(driver, "_host", lambda d: (BOOT, HOST, BASELINE, [{"ifname": "lo"}]))
    monkeypatch.setattr(lab, "holders", lambda pins, d: set())
    monkeypatch.setattr(lab, "directory_names", lambda path: set())
    child = CHILD.replace(b"/run/netns/nd4-Abc012XYZ789-c1", b"/other/alias") if fault == "alias" else CHILD
    calls = []
    def sample(path):
        assert path == "/proc/self/mountinfo"
        calls.append(path)
        if fault == "incomplete":
            raise PermissionError
        return ROOT + PARENT + (b"" if fault == "race" and len(calls) % 2 else child)
    monkeypatch.setattr(lab, "bounded_file", sample)
    monkeypatch.setattr(driver, "mutate", lambda *args: pytest.fail("unexpected mutation"))
    before = store.data
    for mode in ("inspect", "recover"):
        result = lab.Lifecycle(store, driver).run(mode)
        assert result["status"] == "blocked"
        assert store.data == before
    assert calls


@pytest.mark.parametrize("fault", [None, "up", "operstate", "one_view", "queue", "missing_up", "extra"])
def test_down_noop_requires_both_ip_views(fault):
    ep, other, count, pair, data, proc = example()
    for key in (Q.LINKS, Q.ADDR):
        data[key][0].update(qdisc="noop", operstate="DOWN")
    data[Q.QUEUES].pop(0)
    if fault == "up":
        for key in (Q.LINKS, Q.ADDR):
            data[key][0]["flags"] = ["LOOPBACK", "UP"]
    elif fault == "operstate":
        data[Q.ADDR][0].pop("operstate")
    elif fault == "one_view":
        data[Q.LINKS][0]["qdisc"] = "noqueue"
    elif fault == "queue":
        data[Q.QUEUES].append(dict(dev="lo", root=True, kind="noqueue", handle="0:"))
    elif fault == "missing_up":
        data[Q.QUEUES].clear()
    elif fault == "extra":
        data[Q.QUEUES].append({"dev": "unknown"})
    with pytest.raises(lab.Blocked) if fault else nullcontext():
        lab.validate_config(ep, other, count, pair, data, proc)


def test_unmoved_pair_noop():
    ep, other, _, pair, data, proc = example()
    for key in (Q.LINKS, Q.ADDR):
        data[key].append(dict(data[key][1], ifname=other.interface, ifindex=7, address=pair.server.mac))
        for row in data[key]:
            row.update(qdisc="noop", operstate="DOWN", flags=["BROADCAST"] if row["ifindex"] != 1 else ["LOOPBACK"])
            if key is Q.ADDR:
                row["addr_info"] = []
    data[Q.NEIGH] = data[Q.ROUTE4] = data[Q.QUEUES] = []
    proc += other.interface.encode() + b":" + b" 0" * 16 + b"\n"
    local = pair.client.namespace
    pair = p.Pair(replace(pair.client, peer_namespace=local), replace(pair.server, namespace=local))
    lab.validate_config(ep, other, 3, pair, data, proc)
    data[Q.ADDR][2]["qdisc"] = "noqueue"
    with pytest.raises(lab.Blocked):
        lab.validate_config(ep, other, 3, pair, data, proc)


@pytest.mark.parametrize("fault", [None, "group", "parent", "peer", "source", "device", "extra", "alias",
                                   "missing", "stack", "options", "no_identity", "changed"])
def test_shared_run_mount_propagation(monkeypatch, fault):
    ns = p.NamespaceId(4, 202)
    name = "nd4-Abc012XYZ789-c1"
    run = b"9 10 0:2 / /run rw shared:5 - tmpfs tmpfs rw\n"
    parent = PARENT.replace(b"11 10", b"11 9")
    first = CHILD.replace(b"rw -", b"rw shared:7 -")
    second = first.replace(b"12 11", b"13 9")
    if fault == "group":
        second = second.replace(b"shared:7", b"shared:8")
    elif fault == "parent":
        second = second.replace(b"13 9", b"13 11")
    elif fault == "peer":
        run = run.replace(b"shared:5", b"shared:6")
    elif fault == "source":
        parent = parent.replace(b"/netns ", b"/other ", 1)
    elif fault == "device":
        second = second.replace(b"0:4", b"0:5")
    elif fault == "extra":
        second += first.replace(b"12 11", b"14 9")
    elif fault == "alias":
        second += CHILD.replace(b"12 11", b"14 9").replace(b"/run/netns/", b"/alias/")
    elif fault == "missing":
        second = b""
    elif fault == "stack":
        second = second.replace(b"13 9", b"13 12")
    elif fault == "options":
        first = first.replace(b"shared:7", b"shared:7 master:2")
    raw = ROOT + run + parent + first + second
    monkeypatch.setattr(lab, "bounded_file", lambda path: raw)
    mounts = lab.namespace_mounts()
    current = None if fault == "no_identity" else ns
    if fault == "changed":
        current = p.NamespaceId(4, 203)
    with pytest.raises(lab.Blocked) if fault else nullcontext():
        lab.check_mounts(name, current, ns, mounts)
    if not fault:
        raw = raw.replace(b"shared:7", b"shared:8")
        assert mounts != lab.namespace_mounts()


@pytest.mark.parametrize("fault", [None, "live", "fd", "reused", "restored", "denied", "truncated"])
def test_zombie_requires_stable_identity_empty_fds_and_missing_netns(monkeypatch, fault):
    proc = SyntheticProc()
    task = "/proc/21/task/22"
    proc.entries[task + "/fd"] = ["8"] if fault == "fd" else []
    proc.problems[task + "/ns/net"] = PermissionError() if fault == "denied" else FileNotFoundError()
    stamp = b"22 (some ) comm) " + (b"S" if fault == "live" else b"Z") + b" 0" * 18 + b" 123"
    reads = iter([stamp, stamp + b"4" if fault == "reused" else stamp] * 2)

    def read(path):
        assert path == task + "/stat"
        if fault == "restored":
            proc.problems.clear()
        return b"22 (x) Z" if fault == "truncated" else next(reads)

    monkeypatch.setattr(lab, "os", proc)
    monkeypatch.setattr(lab, "bounded_file", read)
    with pytest.raises(lab.Blocked) if fault else nullcontext():
        assert lab.holders({}, lab.budget(1)) == {p.NamespaceId(4, 100)}


def test_proc_rescan_keeps_sightings_and_budget(monkeypatch):
    proc = SyntheticProc()
    proc.entries["/proc/21/task/21/fd"] = ["8"]
    proc.identities["/proc/21/task/21/fd/8"] = (4, 203)
    calls = []

    def changed(path):
        assert path == proc.target
        calls.append(path)
        proc.entries["/proc/21/task/21/fd"] = []
        proc.problems.clear()
        return SimpleNamespace()

    proc.lstat = changed
    proc.problems[proc.target] = FileNotFoundError()
    monkeypatch.setattr(lab, "os", proc)
    held = lab.holders({}, lab.budget(1))
    assert calls == [proc.target]
    assert {p.NamespaceId(4, 202), p.NamespaceId(4, 203)} <= held
    proc.problems[proc.target] = FileNotFoundError()
    monkeypatch.setattr(lab, "PROC_LIMIT", 5)
    with pytest.raises(lab.Blocked, match="proc_limit"):
        lab.holders({}, lab.budget(1))

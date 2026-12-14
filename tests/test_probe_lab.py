"""F04/F05. Real inherited descriptors, offline kernel identities and UDP traces."""
from contextlib import ExitStack
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import subprocess
import time

import pytest

from probe_oracle import matches, number, summary, unique
from scripts import s4_plan

ROOT = Path(__file__).resolve().parents[1]
TAG, RUN, BATCH = "0123456789ab", "f" * 32, "0" * 31 + "a"
SUFFIX = os.environ.get("LAB_SUFFIX", "")


def check_v2(raw: bytes, link: str, run: str, batch: str, count: int, ms: int) -> list[str]:
    assert link in ("L1", "L2", "L3") and all(re.fullmatch("[a-f0-9]{32}", x) for x in (run, batch))
    assert len(raw) <= 65536 and raw.endswith(b"\n") and b"\r" not in raw
    lines = raw[:-1].split(b"\n")
    assert len(lines) == count + 1 and all(0 < len(line) < 512 for line in lines)
    objects = [json.loads(line.decode("ascii"), object_pairs_hook=unique,
                          parse_float=number, parse_constant=number) for line in lines]
    identity = dict(schema_version=2, link_id=link, run_id=run, batch_id=batch)
    values: list[int | str] = []
    for i, row in enumerate(objects[:-1], 1):
        status, rtt = row["status"], row["rtt_ms"]
        assert status in ("ok", "timeout", "send_error")
        if status == "ok":
            assert type(rtt) is Decimal and 0 <= rtt < ms
            values.append(int(rtt * 1000000))
        else:
            assert rtt is None
            values.append("T" if status == "timeout" else "F")
        matches(row, dict(**identity, type="probe", seq=i, status=status, rtt_ms=rtt,
                          received=status == "ok", sent=status != "send_error",
                          timeout=status == "timeout"))
    matches(objects[-1], summary(values, ms) | identity)
    return [obj["status"] for obj in objects[:-1]]


def trace(path: Path, role: str = "c", case: str = "ok", link: int = 1,
          change: tuple[int, str] | None = None, count: int = 1, ms: int = 200,
          code: int = 0) -> tuple[bytes, bytes, list[int]]:
    pair = s4_plan.plan_topology(TAG, s4_plan.Conflicts((), (), (), ())).endpoints
    index = 2 * (link - 1) + int(role == "s")
    local, peer = pair[index], pair[index ^ 1]
    name = "client" if role == "c" else "server"
    env = dict(os.environ, LAB_CASE=case, LAB_ROLE=role, LAB_LINK=str(link))
    file = path / "grant"
    with ExitStack() as stack:
        writer = stack.enter_context(file.open("xb"))
        fd = os.open(file, os.O_RDWR if case == "writable" else os.O_RDONLY)
        gate, send = os.pipe()
        stack.callback(os.close, fd)
        stack.callback(os.close, gate)
        stream = stack.enter_context(os.fdopen(send, "wb"))
        proc = subprocess.Popen([ROOT / "build" / ("test_lab_" + name + SUFFIX),
                                 "--tag", TAG, "--grant-fd", str(fd), "--gate-fd", str(gate)],
                                env=env, pass_fds=(fd, gate), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            start = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            ns, pipe = os.stat("/proc/self/ns/net"), os.fstat(gate)
            issued = time.monotonic_ns()
            if case == "expired":
                issued -= 4_000_000_000
            if case == "future":
                issued += 4_000_000_000
            expires = issued + (3_000_000_001 if case == "ttl" else 3_000_000_000)
            fields = ["ND42v1", TAG, role, local.link.name, RUN, BATCH, count, ms, local.address,
                      local.port, peer.address, peer.port, boot, proc.pid, os.getpid(), start,
                      ns.st_dev, ns.st_ino, pipe.st_dev, pipe.st_ino, issued, expires]
            if change:
                fields[change[0]] = change[1]
            raw = (" ".join(map(str, fields)) + "\n").encode()
            writer.write(raw[:-1] if case == "short" else raw)
            writer.close()
            if case == "consumed":
                os.read(fd, 1)
            stream.write({"replay": b"", "extra": b"!!", "bad_gate": b"?"}.get(case, b"!"))
            stream.close()
            out, err = proc.communicate(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
    diag, sep, audit = err.partition(b"trace ")
    assert proc.returncode == code and sep and len(err) <= 4096, (proc.returncode, err)
    return out, diag, list(map(int, audit.split()))


@pytest.mark.parametrize("role", ["c", "s"])
@pytest.mark.parametrize("case", [
    "root", "groups", "cap", "nnp", "foreign_gate", "dir", "symlink", "owner", "mode",
    "alias", "swap", "writable", "consumed", "expired", "future", "ttl", "replay",
    "extra", "bad_gate", "short",
])
def test_refuse_before_socket(tmp_path: Path, role: str, case: str) -> None:
    assert trace(tmp_path, role, case, code=2) == (b"", b"grant_error\n", [0] * 4)


@pytest.mark.parametrize("change", [
    (0, "ND42v2"), (1, "../other"), (2, "s"), (3, "L0"), (3, "L2"), (3, "L4"),
    (4, "A"*32), (5, "1"*31), (4, "a"*33), (5, "a"*513), (4, "a\0b"), (5, "a b"),
    (6, "0"), (6, "101"), (6, "01"), (7, "0"), (7, "1001"), (8, "0.0.0.0"),
    (8, "192.0.2.5"), (9, "41002"), (10, "localhost"), (10, "192.0.2.6"),
    (11, "42002"), (12, "-"), (13, "0"), (14, "1"), (15, "01"), (16, "0"),
    (17, "0"), (18, "0"), (19, "0"), (20, "-1"), (21, str(2**64)), (21, "1 extra"),
])
def test_invalid_record(tmp_path: Path, change: tuple[int, str]) -> None:
    assert trace(tmp_path, change=change, code=2) == (b"", b"grant_error\n", [0] * 4)


def test_joint_limit(tmp_path: Path) -> None:
    assert trace(tmp_path, count=100, ms=251, code=2) == (b"", b"grant_error\n", [0] * 4)


@pytest.mark.parametrize("name", ["client", "server"])
@pytest.mark.parametrize("args", [[], ["--host", "192.0.2.2", "--port", "42001"],
                                   ["--tag", TAG, "--grant-fd", "8", "--gate-fd", "9"]])
def test_no_public_target(name: str, args: list[str]) -> None:
    p = subprocess.run([ROOT / "build" / ("probe_lab_" + name + SUFFIX), *args],
                       env=dict(os.environ, LAB_ROLE="s", NETDIAG_AUTH="1", LINK_ID="L1"),
                       capture_output=True, timeout=4)
    assert (p.returncode, p.stdout, p.stderr) == (2, b"", b"grant_error\n")


@pytest.mark.parametrize("link", [1, 2, 3])
def test_server_source_port_address_and_sequence(tmp_path: Path, link: int) -> None:
    assert trace(tmp_path, "s", link=link) == (b"", f"READY {42000 + link}\n".encode(), [1, 0, 4, 1])


@pytest.mark.parametrize("role", ["c", "s"])
@pytest.mark.parametrize("case", ["wrong_bind", "busy"])
def test_no_fallback(tmp_path: Path, role: str, case: str) -> None:
    raw, diag, audit = trace(tmp_path, role, case, code=3)
    assert not raw and audit == [1, 0, 0, 0]
    assert diag == (b"bind_error\n" if case == "busy" else b"endpoint_error\n")


@pytest.mark.parametrize("link", [1, 2, 3])
@pytest.mark.parametrize("case,count,ms,status", [
    ("ok", 100, 250, "ok"), ("timeout", 25, 1000, "timeout"),
    ("send_error", 100, 200, "send_error"), ("wrong", 1, 200, "timeout"),
])
def test_metrics(tmp_path: Path, link: int, case: str, count: int, ms: int, status: str) -> None:
    data, diag, audit = trace(tmp_path, "c", case, link, count=count, ms=ms)
    assert not diag and audit == [1, count, count if case in ("ok", "wrong") else 0, 0]
    assert check_v2(data, f"L{link}", RUN, BATCH, count, ms) == [status] * count
    with pytest.raises(AssertionError):
        check_v2(data.replace(BATCH.encode(), RUN.encode(), 1), f"L{link}", RUN, BATCH, count, ms)


@pytest.mark.parametrize("fault,expected", [
    ("prefix", "probe_prefix"), ("cancel", "signal_2"), ("ready", "server_ready"),
    ("client", "client_result"), ("large", "client_result"), ("server", "server_result"),
    ("sink", "probe_report"),
])
def test_launcher_stops_and_unwinds(monkeypatch: pytest.MonkeyPatch, fault: str, expected: str) -> None:
    """Synthetic ledger, real READY pipe, no namespace, elevation or network."""
    from dataclasses import replace
    from types import SimpleNamespace
    from scripts import s4_lab as lab, s4_lab_test as fixture, s4_probe

    store, adapter = fixture.built()
    ctl = lab.Lifecycle(store, adapter)
    book = store.load()
    if fault != "prefix":
        book = replace(book, results=book.results[:10],
                       journal=replace(book.journal, entries=book.journal.entries[:10]))
    if fault == "cancel":
        ctl.stop(2)
    monkeypatch.setattr(lab, "_deployment", lambda: (Path("nd4." + fixture.TAG), fixture.VERSION))
    opened: list[str] = []
    closed: list[str] = []

    def launch(module, stack, ledger, ep, peer, batch, digest):
        assert module is lab and ledger is book and ep.link is peer.link is s4_plan.Link.L1
        assert re.fullmatch("[0-9a-f]{32}", batch)
        role = ep.role.value
        opened.append(role)
        stack.callback(closed.append, role)
        r, w = os.pipe()
        stack.callback(os.close, r)
        with os.fdopen(w, "wb") as pipe:
            pipe.write(b"READY 42002\n" if fault == "ready" else b"READY 42001\n")
        return SimpleNamespace(stderr=SimpleNamespace(fileno=lambda: r), pid=1 if role == "s" else 2)

    def supervise(proc, deadline):
        deadline.left()
        if proc.pid == 1:
            return lab.Result("exit:3" if fault == "server" else "exit:0")
        return lab.Result("timeout" if fault == "client" else "exit:0",
                          b"x" * (2401 if fault == "large" else 1))

    monkeypatch.setattr(s4_probe, "_launch", launch)
    monkeypatch.setattr(s4_probe, "_exited", lambda child: False)
    monkeypatch.setattr(s4_probe.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(lab, "supervise", supervise)
    monkeypatch.setattr(lab, "report", lambda fd, data: False)
    with pytest.raises(lab.Blocked, match=f"^{expected}$"):
        s4_probe.run_l1(lab, ctl, book, "a"*64, "b"*64)
    assert opened == ([] if fault in ("prefix", "cancel") else ["s"] if fault == "ready" else ["s", "c"])
    assert closed == opened[::-1]

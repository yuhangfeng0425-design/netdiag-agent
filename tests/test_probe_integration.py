"""R08/T05. Only an explicit Make target enables these supervised experiments."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time
from typing import Iterator

import pytest

import probe_helpers
from probe_helpers import endpoint, running_server
from probe_oracle import accept, summary
from test_probe_client import CLIENT, args, reply, scripted

pytestmark = pytest.mark.skipif(
    not all(k in os.environ for k in ("PROBE_CLIENT", "PROBE_SERVER", "CLIENT_FAULTS")),
    reason="explicit integration target only",
)


@pytest.fixture(autouse=True)
def fd_balance() -> Iterator[None]:
    descriptors = Path("/proc/self/fd")
    before = len(list(descriptors.iterdir()))
    yield
    assert len(list(descriptors.iterdir())) == before


@contextmanager
def launch(port: int, count: int, ms: int) -> Iterator[subprocess.Popen[bytes]]:
    child = subprocess.Popen([CLIENT, *args(port, count, ms)], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        yield child
        assert child.returncode is not None
    finally:
        try:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)
                    raise
        finally:
            for pipe in (child.stdout, child.stderr):
                if pipe:
                    pipe.close()


def collect(child: subprocess.Popen[bytes], deadline: float, code: int = 0) -> bytes:
    # These batches (<=10 probes) fit even a 4 KiB pipe. Excess output fails under supervision.
    actual = child.wait(timeout=max(0, deadline - time.monotonic()))
    assert child.stdout and child.stderr
    out, err = child.stdout.read(65537), child.stderr.read(4097)
    assert (actual, err) == (code, b"time_or_stop\n" if code else b""), (actual, err, out)
    assert len(out) <= 65536
    return out


def evidence(case: str, data: bytes, ms: int, pattern: str, **extra: object) -> None:
    rows, _ = accept(data, len(pattern), ms)
    status = {"O": "ok", "T": "timeout", "F": "send_error"}
    assert [r["status"] for r in rows] == [status[c] for c in pattern]
    values = [int(r["rtt_ms"] * 10**6) if c == "O" else c for r, c in zip(rows, pattern)]
    emit(case, exit=0, count=len(pattern), timeout_ms=ms, ndjson=data.decode(),
         recomputed=summary(values, ms), **extra)


def emit(case: str, **fields: object) -> None:
    print("\nT05 " + json.dumps(dict(id=case, **fields), default=str), flush=True)


def test_I01_products() -> None:
    with running_server() as (_, port), launch(port, 5, 500) as child:
        data = collect(child, time.monotonic() + 6)
    evidence("I01", data, 500, "OOOOO", server_exit=0, server_rebound=True)


def exchange(count: int, ms: int, silent: set[int], *, adversarial: bool = False) -> bytes:
    """Send old replies only once a *new* request is observed, without timing sleeps."""
    history: list[bytes] = []
    deadline = time.monotonic() + 8
    with endpoint() as sock, endpoint() as other, launch(sock.getsockname()[1], count, ms) as child:
        peer = None
        for seq in range(1, count + 1):
            sock.settimeout(min(2, max(0, deadline - time.monotonic())))
            valid, addr = reply(sock, seq)
            if peer is None:
                peer = addr
            assert peer == addr and child.poll() is None
            assert all(old[12:] != valid[12:] for old in history)
            if adversarial:
                if seq == 2:
                    sock.sendto(history[0], addr)  # late first reply
                if seq == 3:
                    sock.sendto(history[1], addr)  # duplicate of completed second probe
                    sock.sendto(valid[:12] + history[1][12:], addr)
                other.sendto(valid, addr)
                for bad in (valid[:-1], valid + b"x", valid[:5] + b"\1" + valid[6:],
                            valid[:11] + bytes([seq + 1]) + valid[12:],
                            valid[:-1] + bytes([valid[-1] ^ 1])):
                    sock.sendto(bad, addr)
            if seq not in silent:
                assert sock.sendto(valid, addr) == 24
            history.append(valid)
        data = collect(child, deadline)
        sock.setblocking(False)
        with pytest.raises(BlockingIOError):
            sock.recvfrom(128)
        assert peer is not None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(peer)
    return data


def test_I02_silent() -> None:
    data = exchange(3, 150, {1, 2, 3})
    evidence("I02", data, 150, "TTT", requests=3, client_rebound=True)


def test_I03_selected_loss() -> None:
    data = exchange(10, 300, {3, 6, 9})
    evidence("I03", data, 300, "OOTOOTOOTO", requests=10, client_rebound=True)


def test_I04_isolation() -> None:
    data = exchange(4, 400, {1, 3}, adversarial=True)
    evidence("I04", data, 400, "TOTO", requests=4, client_rebound=True)


def test_I05_send_outcomes() -> None:
    for case, pattern in (("again", "FFFF"), ("mixed", "OFTOO")):
        data, audit = scripted(case, args(count=len(pattern)))
        assert audit["send"] == len(pattern) and audit["close"] == audit["finish"] == 1
        assert audit["recv"] == pattern.count("O")
        evidence("I05-" + case, data, 200, pattern, audit=audit)
    data, audit = scripted("late_error", args(count=2), 3)
    assert not data and audit["send"] == 2 and audit["recv"] == audit["close"] == 1
    assert audit["write"] == 0
    emit("I05-late_error", exit=3, stdout_bytes=len(data), audit=audit)


def test_I06_real_batch_mutations() -> None:
    data = exchange(2, 300, {2})
    accept(data, 2, 300)
    lines = data.splitlines(keepends=True)
    damaged = [data[:-8], b"".join(lines[:-1]), data + lines[-1]]
    for old, new in [(b'"seq":1', b'"seq":1,"seq":1'), (b'"seq":2', b'"seq":3'),
                     (b'"sample_count":1', b'"sample_count":2'),
                     (b'"loss_rate":0.500000', b'"loss_rate":0.000000')]:
        assert old in data
        damaged.append(data.replace(old, new, 1))
    for bad in damaged:
        with pytest.raises((AssertionError, ValueError)):
            accept(bad, 2, 300)
    with pytest.raises(AssertionError):
        accept(data, 2, 300, 3)
    evidence("I06", data, 300, "OT", rejected=len(damaged) + 1)


def test_I07_stop_and_recover() -> None:
    # A cancelled batch cannot poison the next run on the same owned endpoint.
    with endpoint() as sock:
        port = sock.getsockname()[1]
        with launch(port, 2, 1000) as child:
            _, peer = reply(sock, 1)
            child.send_signal(signal.SIGTERM)
            assert not collect(child, time.monotonic() + 4, 3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(peer)
        with launch(port, 1, 500) as child:
            valid, addr = reply(sock, 1)
            assert child.poll() is None
            sock.sendto(valid, addr)
            data = collect(child, time.monotonic() + 4)
    evidence("I07", data, 500, "O", cancelled_exit=3, cancelled_bytes=0, client_rebound=True)


def test_I07_lost_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    """Consume the only READY before the supervisor sees it. Exercise real timeout cleanup."""
    read_ready = probe_helpers.ready
    started = []

    def lost(child: subprocess.Popen[bytes]) -> int:
        started.append((child, read_ready(child)))
        with pytest.raises(AssertionError):
            read_ready(child)
        assert child.poll() is None
        raise TimeoutError("lost READY")

    monkeypatch.setattr(probe_helpers, "ready", lost)
    with pytest.raises(TimeoutError, match="lost READY"):
        with running_server():
            pytest.fail("unexpected second READY")
    (child, port), = started
    assert child.returncode == 0
    assert child.stdout and child.stdout.closed and child.stderr and child.stderr.closed
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
        check.bind((probe_helpers.HOST, port))

"""Offline scripted Linux calls plus explicitly selected, owned loopback endpoints."""
from contextlib import contextmanager
from decimal import Decimal
import os
import re
import signal
import socket
import struct
import subprocess
from typing import Iterator

import pytest

from probe_oracle import accept
from probe_helpers import ROOT, HOST, endpoint, running_server

CLIENT = ROOT / os.getenv("PROBE_CLIENT", "build/probe_client")
FAULTS = ROOT / os.getenv("CLIENT_FAULTS", "build/test_client_faults")
loopback = pytest.mark.skipif("PROBE_CLIENT" not in os.environ, reason="explicit loopback target only")


def args(port: int = 42000, count: int = 1, ms: int = 200) -> list[str]:
    return ["--host", HOST, "--port", str(port), "--count", str(count), "--timeout-ms", str(ms)]


def records(data: bytes, count: int, ms: int) -> list[dict]:
    return accept(data, count, ms)[0]


def scripted(case: str, argv: list[str], rc: int = 0) -> tuple[bytes, dict[str, int]]:
    p = subprocess.run([FAULTS, *argv], env={**os.environ, "CLIENT_SCENARIO": case},
                       capture_output=True, timeout=5)
    assert p.returncode == rc, (p.returncode, p.stderr)
    error, sep, audit = p.stderr.partition(b"trace ")
    assert sep and len(p.stderr) <= 4096
    if not rc:
        assert error == b""
    elif rc == 2:
        assert error == b"argument_error\n" and not p.stdout
    else:
        assert re.fullmatch(rb"[a-z_]{1,32}\n", error)
        if case not in ("partial", "close_out"):
            assert not p.stdout
    counts = dict(zip("socket bind connect random send poll recv close write finish".split(),
                      map(int, audit.split()), strict=True))
    return p.stdout, counts


@pytest.mark.parametrize("argv", [
    [], args() + ["extra"], args()[:-1], args() + ["--host", HOST],
    *(args()[:i] + args()[i+2:] for i in range(0, 8, 2)),
    *(args()[:i] + [args()[(i+2) % 8]] + args()[i+1:] for i in range(0, 8, 2)),
    ["--unknown", *args()[1:]], ["--host", HOST, "port", *args()[3:]],
    *[["--host", host, *args()[2:]] for host in ("localhost", "::1", "::ffff:127.0.0.1",
        "0.0.0.0", "127.0.0.2", "127.1", "127.0.0.01", "127.0.0.1 ", "192.168.1.1",
        "8.8.8.8", "255.255.255.255", "224.0.0.1", "127.0.0.1,127.0.0.2", "127.0.0.0/8")],
    *(args()[:i] + [v] + args()[i+1:] for i in (3, 5, 7)
      for v in ("", "0", "01", "-1", "+1", " 1", "1 ", "1x", "0x10", "9"*50)),
    args(1023), args(65536), args(count=101), args(ms=1001), args(count=26, ms=1000),
    args(count=100, ms=251),
])
def test_rejected(argv: list[str]) -> None:
    assert not any(scripted("invalid", argv, 2)[1].values())


@pytest.mark.parametrize("port,count,ms", [(1024, 1, 1), (65535, 25, 1000), (42000, 100, 250)])
def test_limits(port: int, count: int, ms: int) -> None:
    argv = args(port, count, ms)
    data, c = scripted("ok", argv[4:] + argv[:4])
    assert c["send"] == c["random"] == c["recv"] == count
    assert c["close"] == c["finish"] == 1
    assert all(r["rtt_ms"] == 0 for r in records(data, count, ms))


@pytest.mark.parametrize("case", [
    "clock", "negative", "bad_nsec", "overflow", "add_overflow", "socket", "bind", "name",
    "local_ip", "local_size", "local_low", "self", "connect", "window", "expire", "global",
    "random_again", "random_hard", "random_zero", "random_limit", "short", "badfd", "poll",
    "pollerr", "hup", "nval", "receive", "refused", "clock_recv", "backward", "poll_limit",
    "close", "blocked", "epipe", "output_zero", "partial", "close_out", "output_limit",
    "late_error", "pace_limit",
])
def test_fatal(case: str) -> None:
    data, c = scripted(case, args(count=2 if case in ("late_error", "pace_limit") else 1), 3)
    if case == "partial":
        assert data == b'{"sch'
    if case == "close_out":
        assert data.endswith(b"\n") and c["finish"] == 1
    if case == "random_limit":
        assert c["random"] == 16
    if case in ("window", "expire", "connect", "name", "self") or case.startswith("random"):
        assert not c["send"]
    if case == "poll_limit":
        assert c["poll"] == 256 and c["send"] == 1
    if case == "late_error":
        assert c["send"] == 2 and c["recv"] == 1
    if case == "output_limit":
        assert c["write"] == 512


@pytest.mark.parametrize("case,ns", [
    ("zero", 0), ("cross", 2), ("before", 199999999), ("early", 199999999),
    ("at", None), ("after", None), ("silent", None), ("invalid_stream", None),
    ("transient", 6000000), ("poll_exact", 0),
])
def test_deadline(case: str, ns: int | None) -> None:
    data, c = scripted(case, args())
    row, = records(data, 1, 200)
    assert c["send"] == 1
    assert row["status"] == ("timeout" if ns is None else "ok")
    assert row["rtt_ms"] == (None if ns is None else Decimal(ns) / 1000000)
    if case == "invalid_stream":
        assert c["recv"] == 5
    if case == "poll_exact":
        assert c["poll"] == 256


@pytest.mark.parametrize("case", ["trunc", "addr_short", "addr_long", "family", "ip", "port",
                                   "nonce", "future", "direction", "reserved", "short_reply"])
def test_ignore_then_valid(case: str) -> None:
    data, c = scripted(case, args())
    assert c["recv"] == 2 and c["send"] == 1 and records(data, 1, 200)[0]["received"]


@pytest.mark.parametrize("case", ["again", "send_intr", "nobufs", "pace", "pace_intr", "old"])
def test_once(case: str) -> None:
    data, c = scripted(case, args(count=3))
    assert c["random"] == c["send"] == 3
    statuses = [r["status"] for r in records(data, 3, 200)]
    if case in ("again", "send_intr", "nobufs"):
        assert statuses == ["send_error"] * 3 and not c["poll"]
    elif case == "pace":
        assert statuses == ["send_error", "ok", "ok"]
    else:
        assert statuses == ["ok"] * 3
        assert c["recv"] == (4 if case == "old" else 3)


@pytest.mark.parametrize("case,n", [("random_short", 12), ("random_intr", 2), ("random_exact", 16),
                                     ("short_write", 1), ("output_intr", 1)])
def test_short_and_interrupt(case: str, n: int) -> None:
    data, c = scripted(case, args())
    assert c["random"] == n and records(data, 1, 200)[0]["received"]
    if n == 1:
        assert c["write"] == 2


@contextmanager
def client(sock: socket.socket, n: int, ms: int) -> Iterator[subprocess.Popen[bytes]]:
    proc = subprocess.Popen([CLIENT, *args(sock.getsockname()[1], n, ms)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
                raise AssertionError("forced termination")
        for pipe in (proc.stdout, proc.stderr):
            if pipe:
                pipe.close()


def reply(sock: socket.socket, seq: int) -> tuple[bytes, tuple[str, int]]:
    data, addr = sock.recvfrom(128)
    assert addr[0] == HOST and addr[1] >= 1024
    assert len(data) == 24 and data[:12] == struct.pack("!4sBBHI", b"NDGP", 1, 1, 0, seq)
    return data[:5] + b"\2" + data[6:], addr


def finish(proc: subprocess.Popen[bytes], n: int, ms: int) -> list[dict]:
    out, err = proc.communicate(timeout=5)
    assert (proc.returncode, err) == (0, b"")
    return records(out, n, ms)


@loopback
@pytest.mark.parametrize("case", ["silent", "nonce", "port", "seq", "kind", "short", "long",
                                   "magic", "version", "reserved", "empty", "mixed"])
def test_loopback_bad(case: str) -> None:
    with endpoint() as sock, endpoint() as other, client(sock, 1, 150) as proc:
        data, addr = reply(sock, 1)
        invalid = dict(nonce=data[:-1] + bytes([data[-1] ^ 1]), port=data,
                       seq=data[:11] + b"\2" + data[12:], kind=data[:5] + b"\1" + data[6:],
                       short=data[:-1], long=data+b"x", magic=b"Z"+data[1:],
                       version=data[:4]+b"\2"+data[5:], reserved=data[:6]+b"\1"+data[7:], empty=b"")
        for k, bad in invalid.items():
            if case in (k, "mixed"):
                (other if k == "port" else sock).sendto(bad, addr)
        if case == "mixed":
            sock.sendto(data, addr)
        assert finish(proc, 1, 150)[0]["status"] == ("ok" if case == "mixed" else "timeout")
        sock.setblocking(False)
        with pytest.raises(BlockingIOError):
            sock.recvfrom(128)


@loopback
@pytest.mark.parametrize("late", [True, False])
def test_loopback_previous(late: bool) -> None:
    with endpoint() as sock, client(sock, 2, 200) as proc:
        first, a = reply(sock, 1)
        if not late:
            sock.sendto(first, a)
        second, b = reply(sock, 2)
        assert a == b and first[12:] != second[12:]
        sock.sendto(first, b)
        sock.sendto(second[:12] + first[12:], b)
        rows = finish(proc, 2, 200)
        assert [r["status"] for r in rows] == ["timeout" if late else "ok", "timeout"]


@loopback
def test_loopback_server() -> None:
    with running_server() as (_, port):
        result = subprocess.run([CLIENT, *args(port, 3, 500)], capture_output=True, timeout=5)
        assert (result.returncode, result.stderr) == (0, b"")
        assert all(r["received"] for r in records(result.stdout, 3, 500))


@loopback
def test_loopback_signal() -> None:
    with endpoint() as sock, client(sock, 2, 1000) as proc:
        _, addr = reply(sock, 1)
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=3)
        assert proc.returncode == 3 and not out and err == b"time_or_stop\n"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as checked:
            checked.bind(addr)


@loopback
def test_loopback_pipe() -> None:
    with endpoint() as sock, client(sock, 1, 500) as proc:
        data, addr = reply(sock, 1)
        assert proc.stdout and proc.stderr
        proc.stdout.close()
        sock.sendto(data, addr)
        assert proc.wait(timeout=3) == 3 and proc.stderr.read() == b"output_error\n"


@loopback
def test_loopback_injected_first_send() -> None:
    binary = ROOT / os.environ["CLIENT_SEND"]
    with endpoint() as sock:
        p = subprocess.run([binary, *args(sock.getsockname()[1], 2, 100)],
                           capture_output=True, timeout=4)
        assert (p.returncode, p.stderr) == (0, b"")
        assert [r["status"] for r in records(p.stdout, 2, 100)] == ["send_error", "timeout"]
        reply(sock, 2)
        sock.setblocking(False)
        with pytest.raises(BlockingIOError):
            sock.recvfrom(128)


@loopback
def test_loopback_full_pipe() -> None:
    reader, writer = os.pipe()
    try:
        os.set_blocking(writer, False)
        with pytest.raises(BlockingIOError):
            for _ in range(4096):
                os.write(writer, bytes(4096))
        os.set_blocking(writer, True)
        with endpoint() as sock:
            p = subprocess.run([CLIENT, *args(sock.getsockname()[1], 1, 50)],
                               stdout=writer, stderr=subprocess.PIPE, timeout=4)
            assert (p.returncode, p.stderr) == (3, b"output_error\n")
            assert os.get_blocking(writer)
    finally:
        os.close(writer)
        os.close(reader)

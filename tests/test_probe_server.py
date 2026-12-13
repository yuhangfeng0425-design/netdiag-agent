"""Server fault traces are fully offline. Loopback requires an explicit Make target."""
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess

import pytest

from probe_helpers import FAULTS, HOST, SERVER, args, endpoint, running_server

loopback = pytest.mark.skipif("PROBE_SERVER" not in os.environ, reason="explicit loopback target only")


def trace(name: str, argv: list[str], code: int, stderr: bytes) -> tuple[int, ...]:
    proc = subprocess.run([FAULTS, *argv], capture_output=True, timeout=5,
                          env={**os.environ, "PROBE_SCENARIO": name})
    assert (proc.returncode, proc.stderr) == (code, stderr)
    counts = tuple(map(int, proc.stdout.split()))
    assert len(counts) == 6 and counts[0] <= 1 and counts[1] <= 1
    assert counts[5] == counts[0] - int(name == "socket")
    return counts


@pytest.mark.parametrize("argv", [
    [], ["--port", "0"], ["--bind", HOST], args()[:-1], args() + ["extra"],
    args() + ["--port", "0"], ["--port", "0"] * 2, ["--bind", HOST] * 2,
    ["--ip", HOST, "--port", "0"], ["--bind", HOST, "positional", "0"],
    *[["--bind", ip, "--port", "0"] for ip in (
        "", "0.0.0.0", "127.0.0.2", "localhost", "::1", "::ffff:127.0.0.1", "10.0.0.1",
        "192.168.1.1", "8.8.8.8", "255.255.255.255", "224.0.0.1", "127.1", "127.0.00.1",
        "2130706433", "127.0.0.1,127.0.0.1", " 127.0.0.1", "127.0.0.1 ")],
    *[args()[:-1] + [value] for value in (
        "", "00", "01024", "+1024", "-1", " 1024", "1024 ", "1024x", "1", "1023",
        "65536", "65537", "9999999999999999999999999999999999999", "0x400", "1.0")],
])
def test_reject_before_socket(argv: list[str]) -> None:
    assert trace("bad", argv, 2, b"argument_error\n") == (0,) * 6


@pytest.mark.parametrize("port", [0, 1024, 65535])
def test_explicit_port(port: int) -> None:
    argv = args(port)
    assert trace("expire", argv[2:] + argv[:2], 0, f"READY {port or 32000}\n".encode()) == (
        1, 1, 0, 0, 0, 1)


@pytest.mark.parametrize("name,reason", [
    ("clock", "clock"), ("backward", "clock"), ("negative", "clock"),
    ("negative_ns", "clock"), ("bad_ns", "clock"), ("multiply", "clock"),
    ("addition", "clock"), ("socket", "socket"), ("bind", "bind"),
    ("name", "endpoint"), ("name_ip", "endpoint"), ("name_family", "endpoint"),
    ("name_length", "endpoint"), ("name_low", "endpoint"), ("name_port", "endpoint"),
    ("ready", "ready"), ("short_ready", "ready"),
])
def test_startup(name: str, reason: str) -> None:
    after_ready = name == "backward"
    err = (b"READY 2000\n" if after_ready else b"") + f"{reason}_error\n".encode()
    counts = trace(name, args(2000), 3, err)
    assert counts[2:5] == (0, 0, 0)
    assert counts[0] == int(reason != "clock" or after_ready)


def test_two_diagnostics() -> None:
    assert trace("double_fault", args(), 3, b"bind_error\nclose_error\n")[-1] == 1


@pytest.mark.parametrize("name,error,counts", [
    ("poll", "poll_error", (1, 0, 0)), ("pollerr", "poll_event", (1, 0, 0)),
    ("hup", "poll_event", (1, 0, 0)), ("nval", "poll_event", (1, 0, 0)),
    ("receive", "receive_error", (1, 1, 0)), ("clock_after", "clock_error", (1, 1, 1)),
    ("close", "close_error", (1, 1, 1)), ("backward_after", "clock_error", (1, 1, 1)),
    *((n, "send_error", (1, 1, 1)) for n in ("send", "send_short", "send_again", "send_intr")),
    ("round", "", (1, 0, 0)), ("near", "", (1, 1, 1)), ("poll_expire", "", (1, 0, 0)),
    ("recv_expire", "", (1, 1, 0)), ("busy_expire", "", (450, 449, 0)),
    ("transient", "", (7, 3, 1)), ("reset", "", (2, 2, 1)),
    ("spacing", "", (3, 3, 2)), ("wait_exact", "", (8192, 0, 0)),
    ("wait_limit", "wait_limit", (8192, 0, 0)),
    ("datagram_exact", "", (4096, 4096, 0)), ("datagram_limit", "datagram_limit", (4097, 4096, 0)),
    ("reply_exact", "", (100, 100, 100)), ("reply_limit", "reply_limit", (101, 101, 100)),
    *((n, "", (2, 2, 0)) for n in ("family", "ip", "low", "self", "short_addr", "long_addr", "trunc")),
])
def test_trace(name: str, error: str, counts: tuple[int, int, int]) -> None:
    err = b"READY 32000\n" + ((error + "\n").encode() if error else b"")
    assert trace(name, args(), 3 if error else 0, err) == (1, 1, *counts, 1)


def request(seq: int) -> bytes:
    return struct.pack("!4sBBHI12s", b"NDGP", 1, 1, 0, seq, bytes(range(12)))


@loopback
@pytest.mark.parametrize("seq,stop", [(1, signal.SIGTERM), (100, signal.SIGINT)])
def test_loopback_echo(seq: int, stop: int) -> None:
    with running_server(stop) as address, endpoint() as sock:
        frame = request(seq)
        assert sock.sendto(frame, address) == 24
        assert sock.recvfrom(128) == (frame[:5] + b"\2" + frame[6:], address)
        sock.settimeout(0.12)
        with pytest.raises(socket.timeout):
            sock.recvfrom(128)
        # Stateless duplicate request outside the minimum spacing.
        sock.settimeout(2)
        sock.sendto(frame, address)
        assert sock.recvfrom(128) == (frame[:5] + b"\2" + frame[6:], address)


@loopback
def test_loopback_mixed() -> None:
    frame = request(1)
    invalid = [b"", frame[:1], frame[:-1], frame + b"x", frame + bytes(512),
               request(0), request(101), request(2**32 - 1)]
    for offset, value in [(0, 0), (4, 2), (5, 0), (5, 2), (5, 3), (6, 1), (7, 1)]:
        invalid.append(frame[:offset] + bytes([value]) + frame[offset + 1:])
    with running_server() as address, endpoint() as sock:
        for data in invalid:
            assert sock.sendto(data, address) == len(data)
        sock.settimeout(0.2)
        with pytest.raises(socket.timeout):
            sock.recvfrom(1024)
        sock.settimeout(2)
        sock.sendto(frame, address)
        assert sock.recvfrom(128) == (frame[:5] + b"\2" + frame[6:], address)


@loopback
def test_loopback_conflict() -> None:
    with endpoint() as held:
        result = subprocess.run([SERVER, *args(held.getsockname()[1])],
                                capture_output=True, timeout=4)
        assert (result.returncode, result.stdout, result.stderr) == (3, b"", b"bind_error\n")


@loopback
def test_loopback_ready_io_failure() -> None:
    with Path("/dev/full").open("wb") as full:
        result = subprocess.run([SERVER, *args()], stdout=subprocess.PIPE, stderr=full, timeout=4)
    assert (result.returncode, result.stdout) == (3, b"")


@loopback
def test_loopback_hangup() -> None:
    with running_server(signal.SIGHUP):
        pass


@loopback
def test_loopback_broken_ready_pipe() -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = subprocess.run([SERVER, *args()], stdout=subprocess.PIPE, stderr=writer, timeout=4)
        assert (result.returncode, result.stdout) == (3, b"")
    finally:
        os.close(writer)


@loopback
def test_loopback_cleanup_on_exception() -> None:
    before = len(list(Path("/proc/self/fd").iterdir()))
    for _ in range(3):
        with pytest.raises(RuntimeError, match="injected"):
            with running_server():
                raise RuntimeError("injected")
    assert len(list(Path("/proc/self/fd").iterdir())) == before

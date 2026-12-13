"""Bounded supervision of one owned IPv4 loopback test server."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import time
from typing import Iterator

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / os.getenv("PROBE_SERVER", "build/probe_server")
FAULTS = ROOT / os.getenv("PROBE_FAULTS", "build/test_probe_faults")
HOST = "127.0.0.1"


def args(port: int = 0) -> list[str]:
    return ["--bind", HOST, "--port", str(port)]


@contextmanager
def endpoint() -> Iterator[socket.socket]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((HOST, 0))
        assert sock.getsockname()[1] >= 1024
        sock.settimeout(2)
        yield sock


def ready(child: subprocess.Popen[bytes]) -> int:
    assert child.stderr is not None and child.stdout is not None
    end = time.monotonic() + 3
    data = b""
    while b"\n" not in data:
        left = end - time.monotonic()
        assert left > 0 and len(data) < 128, data
        readable, _, _ = select.select([child.stderr, child.stdout], [], [], left)
        assert child.stderr in readable, (child.poll(), data)
        chunk = os.read(child.stderr.fileno(), 128)
        assert chunk, (child.poll(), data)
        data += chunk
    match = re.fullmatch(rb"READY ([1-9][0-9]{3,4})\n", data)
    assert match, data
    port = int(match[1])
    assert 1024 <= port <= 65535 and child.poll() is None
    return port


@contextmanager
def running_server(stop: int = signal.SIGTERM) -> Iterator[tuple[str, int]]:
    child = subprocess.Popen([SERVER, *args()], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True)
    address = None
    try:
        address = (HOST, ready(child))
        yield address
    finally:
        try:
            running = child.poll() is None
            if running:
                child.send_signal(stop)
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
                raise AssertionError("forced termination")
            assert child.stdout is not None and child.stderr is not None
            out, err = child.stdout.read(4097), child.stderr.read(4097)
            expected = (3, b"", b"hangup_error\n") if stop == signal.SIGHUP else (0, b"", b"")
            assert running and (child.returncode, out, err) == expected, (child.returncode, out, err)
        finally:
            for pipe in (child.stdout, child.stderr):
                if pipe:
                    pipe.close()
        if address is not None:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
                check.bind(address)

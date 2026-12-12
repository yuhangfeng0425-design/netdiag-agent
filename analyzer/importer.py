"""Linux/WSL importer. Only publish a batch after validation and child reaping."""

import fcntl
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
from time import monotonic, sleep

from .models import Capture, PacketRecord, ParserLimits
from .schema import SchemaError, decode_line

_LAUNCHER = Path(__file__).resolve().with_name("_launcher.py")
_PYTHON = Path(sys.executable).resolve()
_REAP_SECONDS = 1.0
_FORMAT_ERRORS = frozenset(message + b"\n" for message in (
    b"empty file", b"truncated global header", b"invalid magic", b"unsupported pcapng",
    b"unsupported version", b"invalid snaplen", b"invalid link reserved bits",
    b"unsupported linktype", b"truncated record header", b"truncated record data",
    b"invalid timestamp", b"invalid record lengths", b"record too large",
))


class ParserError(Exception):
    """Stable reason and optional raw subprocess status, without paths or output."""

    def __init__(self, reason: str, returncode: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.returncode = returncode


def _remaining(deadline: float) -> float:
    delay = deadline - monotonic()
    if delay <= 0:
        raise ParserError("timeout")
    return delay


def _start(fd: int, limits: ParserLimits) -> subprocess.Popen[bytes]:
    if not _LAUNCHER.is_file():
        raise ParserError("launch")
    argv = [str(_PYTHON), "-I", "-S", "-B", str(_LAUNCHER), str(fd),
            str(limits.cpu_soft), str(limits.cpu_hard), str(limits.address_bytes),
            str(limits.nofile)]
    try:
        return subprocess.Popen(argv, shell=False, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                bufsize=0, close_fds=True, pass_fds=(fd,),
                                start_new_session=True, env={"LC_ALL": "C"})
    except OSError:
        raise ParserError("launch") from None


def _read(proc: subprocess.Popen[bytes], limits: ParserLimits, deadline: float,
          records: list[PacketRecord]) -> tuple[int, bytes, bool]:
    """Drain both streams fairly. Count bytes before allocating parsed objects."""
    assert proc.stdout is not None and proc.stderr is not None
    size = 24
    tail = bytearray()
    diagnostic = bytearray()
    budgets = {proc.stdout: limits.stdout_bytes, proc.stderr: limits.stderr_bytes}
    with selectors.DefaultSelector() as selector:
        for stream in budgets:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            for key, _ in selector.select(_remaining(deadline)):
                _remaining(deadline)
                stream = key.fileobj
                try:
                    data = os.read(key.fd, min(limits.chunk_bytes, budgets[stream] + 1))
                except BlockingIOError:
                    continue
                if not data:
                    selector.unregister(stream)
                    continue
                budgets[stream] -= len(data)
                if budgets[stream] < 0:
                    raise ParserError("stderr_limit" if stream is proc.stderr else "stdout_limit")
                if stream is proc.stderr:
                    # One extra byte distinguishes a longer diagnostic from a known one.
                    diagnostic.extend(data[:129 - len(diagnostic)])
                    continue
                start = 0
                while start < len(data):
                    _remaining(deadline)
                    end = data.find(b"\n", start)
                    stop = len(data) if end == -1 else end
                    if len(tail) + stop - start > limits.line_bytes:
                        raise ParserError("line_limit")
                    tail.extend(data[start:stop])
                    if end == -1:
                        break
                    if len(records) >= limits.max_records:
                        raise ParserError("record_limit")
                    record = decode_line(bytes(tail), len(records) + 1)
                    records.append(record)
                    size += 16 + record.captured_len
                    tail.clear()
                    start = end + 1
    return size, bytes(diagnostic), bool(tail)


def _reap(proc: subprocess.Popen[bytes]) -> int:
    # The direct child is still waitable. Its PID cannot be reused as a PGID
    # before killpg, even if it exited first and a descendant kept a pipe open.
    try:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        try:
            code = proc.wait(timeout=_REAP_SECONDS)
        except subprocess.TimeoutExpired:
            raise ParserError("reap_timeout") from None
    return code


def _run(fd: int, limits: ParserLimits, deadline: float, records: list[PacketRecord]) -> int:
    proc = _start(fd, limits)
    try:
        size, diagnostic, partial = _read(proc, limits, deadline, records)
        # Do not poll()/wait() away the process group leader before cleanup.
        while not os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
            sleep(min(0.005, _remaining(deadline)))
    finally:
        code = _reap(proc)
    _remaining(deadline)
    if code:
        reason = {2: "input_or_format", 3: "runtime", 125: "launch"}.get(
            code, "signal" if code < 0 else "unexpected_exit")
        if code == 2:
            if diagnostic == b"usage: packet_parser --input FILE\n":
                reason = "argument"
            elif diagnostic == b"invalid input file\n":
                reason = "input"
            elif diagnostic in _FORMAT_ERRORS:
                reason = "format"
        raise ParserError(reason, code)
    if partial:
        raise SchemaError("missing final LF")
    return size


def _metadata(fd: int) -> tuple[int, int, int]:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise ParserError("input")
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _load(path: Path, limits: ParserLimits, deadline: float) -> Capture:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except (OSError, ValueError):
        raise ParserError("input") from None
    if fd < 3:
        # Keep the input distinct from Popen's stdin/stdout/stderr redirections.
        original = fd
        try:
            fd = fcntl.fcntl(original, fcntl.F_DUPFD_CLOEXEC, 3)
        finally:
            os.close(original)
    try:
        before = _metadata(fd)
        _remaining(deadline)
        records: list[PacketRecord] = []
        expected_size = _run(fd, limits, deadline, records)
        if _metadata(fd) != before:
            raise ParserError("input_changed")
        if expected_size != before[0]:
            raise ParserError("size_mismatch")
        batch = Capture(tuple(records))
        _remaining(deadline)
        return batch
    finally:
        os.close(fd)


def load_capture(path: Path, *, limits: ParserLimits) -> Capture:
    """Return a whole capture, or raise a sanitized error without staged records."""
    if not isinstance(path, Path) or type(limits) is not ParserLimits:
        raise ParserError("argument")
    limits.__post_init__()
    deadline = monotonic() + limits.wall_seconds
    # Recreate errors outside the handler so callers cannot follow an exception
    # chain or traceback into staging buffers, file descriptors or raw stderr.
    failure: ParserError | SchemaError
    try:
        return _load(path, limits, deadline)
    except ParserError as exc:
        failure = ParserError(exc.reason, exc.returncode)
    except SchemaError as exc:
        failure = SchemaError(str(exc))
    except OSError:
        failure = ParserError("io")
    except MemoryError:
        failure = ParserError("memory")
    raise failure

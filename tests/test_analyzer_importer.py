"""Synthetic integration, process lifecycle and transactional failure tests."""

import ctypes
from dataclasses import asdict, fields, FrozenInstanceError
import json
import os
from pathlib import Path
import signal
from struct import pack
import subprocess
from time import monotonic, sleep
from typing import Any

import pytest

from analyzer import Capture, ParserError, ParserLimits, SchemaError, load_capture
from analyzer import importer
from scripts.generate_pcap_fixtures import header, record_samples, samples
import test_protocol_parser as s1

ROOT = Path(__file__).resolve().parents[1]
FAKE = ROOT / "tests/helpers/fake_parser.py"
LIMITS = ParserLimits()


@pytest.fixture(scope="module")
def files(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("synthetic")
    for name, data in {**samples(), **record_samples()}.items():
        (base / name).write_bytes(data)
    return base


@pytest.mark.parametrize("name,ts", [
    ("le_ns", 123000456789), ("be_ns", 123000456789),
    ("le_us", 123456789000), ("be_us", 123456789000),
    ("max_ns", 4294967295999999999), ("max_us", 4294967295999999000),
    ("zero_capture", 0), ("at_limit", 0),
])
def test_real_values(files: Path, name: str, ts: int) -> None:
    batch = load_capture(files / name, limits=LIMITS)
    assert len(batch.records) == 1 and batch.records[0].ts_ns == ts
    with pytest.raises(FrozenInstanceError):
        batch.records = ()  # type: ignore[misc]


def test_empty_order_and_paths(tmp_path: Path, files: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for key in ("PARSER_BIN", "PYTHONPATH", "PYTHONHOME", "PATH", "LD_PRELOAD"):
        monkeypatch.setenv(key, "/does-not-exist")
    path = tmp_path / "空 格;$(false) ' --input.pcap"
    path.write_bytes((files / "multiple").read_bytes())
    assert load_capture(files / "empty_capture", limits=LIMITS) == Capture(())
    rows = load_capture(path, limits=ParserLimits(chunk_bytes=1)).records
    assert [(r.packet_id, r.ts_ns, r.parse_status) for r in rows] == [
        (1, 2000000000, "malformed"), (2, 0, "malformed"), (3, 1000001000, "unsupported")]


@pytest.mark.parametrize("order,nano", s1.FORMATS)
def test_all_s1_known_answers(tmp_path: Path, order: str, nano: bool) -> None:
    cases = s1.network_cases() + s1.transport_cases() + s1.review_cases()
    path = tmp_path / "all.pcap"
    for link in sorted({c.link for c in cases}):
        group = [c for c in cases if c.link == link]
        with path.open("wb") as stream:
            stream.write(header(order, 0xA1B23C4D if nano else 0xA1B2C3D4,
                                snaplen=1 << 20, link=link))
            for c in group:
                data = c.wire[:c.capture]
                stream.write(pack(order + "IIII", 1, 42, len(data), len(c.wire)) + data)
        records = load_capture(path, limits=LIMITS).records
        for i, (r, c) in enumerate(zip(records, group, strict=True), 1):
            expected = dict(schema_version=1, packet_id=i, ts_ns=1000000042 if nano else 1000042000,
                            captured_len=len(c.wire[:c.capture]), original_len=len(c.wire),
                            parse_status=c.status)
            expected.update(dict.fromkeys(s1.KEYS))
            expected.update(c.fields)
            actual = asdict(r)
            assert actual == expected, c.name
            assert all(type(v) is type(expected[k]) for k, v in actual.items())


def test_local_over_50_mib(tmp_path: Path) -> None:
    path = tmp_path / "sparse"
    with path.open("wb") as stream:
        stream.write(header(snaplen=1 << 20))
        for i in range(51):
            stream.write(pack("<IIII", i, 0, 1 << 20, 1 << 20))
            stream.seek(1 << 20, os.SEEK_CUR)
        stream.truncate()
    assert path.stat().st_size > 50 << 20
    assert len(load_capture(path, limits=LIMITS).records) == 51


@pytest.mark.parametrize("name", ["h05_empty", "h08_pcapng", "bad_ns", "over_limit",
                                  "late_bad_header", "late_bad_data"])
def test_real_failure(files: Path, name: str) -> None:
    with pytest.raises(ParserError) as err:
        load_capture(files / name, limits=LIMITS)
    assert (err.value.reason, err.value.returncode) == ("format", 2)
    assert err.value.__context__ is None and not hasattr(err.value, "records")


@pytest.mark.parametrize("kind", ["missing", "fifo", "directory"])
def test_input(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "input"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "directory":
        path.mkdir()
    with pytest.raises(ParserError, match="^input$"):
        load_capture(path, limits=LIMITS)


@pytest.mark.parametrize("fault", ["read", "malloc", "close_input", "close_output"])
def test_real_runtime_fault(files: Path, monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    real = subprocess.Popen

    def inject(argv: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        kwargs["env"]["TEST_CLI_FAILURE"] = fault
        return real([ROOT / "build/test_cli_faults", "--input", f"/proc/self/fd/{argv[5]}"],
                    **kwargs)

    monkeypatch.setattr(subprocess, "Popen", inject)
    with pytest.raises(ParserError) as err:
        load_capture(files / "le_us", limits=LIMITS)
    assert (err.value.reason, err.value.returncode) == ("runtime", 3)


@pytest.mark.parametrize("field", fields(ParserLimits), ids=lambda f: f.name)
def test_invalid_limits(field: Any) -> None:
    for invalid in [None, True, False, 0, -1, float("inf"), float("nan"), field.default + 1, "1"]:
        with pytest.raises(ValueError):
            ParserLimits(**{field.name: invalid})
    if field.name != "wall_seconds":
        with pytest.raises(ValueError):
            ParserLimits(**{field.name: 1.0})


def test_minimum_limits() -> None:
    ParserLimits(wall_seconds=0.01, cpu_soft=1, cpu_hard=1, address_bytes=16 << 20,
                 stdout_bytes=1, stderr_bytes=1, line_bytes=1, max_records=1,
                 nofile=8, chunk_bytes=1)
    for kwargs in ({"cpu_soft": 2, "cpu_hard": 1}, {"nofile": 7}, {"address_bytes": (16 << 20)-1}):
        with pytest.raises(ValueError):
            ParserLimits(**kwargs)


def line(i: int = 1) -> bytes:
    row = dict(schema_version=1, packet_id=i, ts_ns=0, captured_len=0, original_len=0,
               parse_status="malformed")
    row.update(dict.fromkeys(s1.KEYS))
    return json.dumps(row).encode() + b"\n"


class Driver:
    """Replace Popen only within a test. No program selection in product APIs."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.root = root
        self.mode = "0"
        self.pids: list[int] = []
        real = subprocess.Popen

        def fake(argv: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
            assert argv[1:4] == ["-I", "-S", "-B"] and not kwargs["shell"]
            assert kwargs["pass_fds"] == (int(argv[5]),)
            proc = real([*argv[:4], FAKE, *argv[4:], self.mode, self.root], **kwargs)
            self.pids.append(proc.pid)
            return proc

        monkeypatch.setattr(subprocess, "Popen", fake)

    def run(self, out: bytes = b"", err: bytes = b"", *, mode: str = "0", count: int = 0,
            **limits: Any) -> Capture:
        self.mode = mode
        (self.root / "stdout").write_bytes(out)
        (self.root / "stderr").write_bytes(err)
        path = self.root / "input"
        path.write_bytes(header() + bytes(16 * count))
        return load_capture(path, limits=ParserLimits(**limits))


@pytest.fixture
def driver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Driver:
    return Driver(tmp_path, monkeypatch)


@pytest.mark.parametrize("key,reason", [
    ("stdout_bytes", "stdout_limit"), ("stderr_bytes", "stderr_limit"),
    ("line_bytes", "line_limit"), ("max_records", "record_limit"),
])
def test_exact_and_one_over(driver: Driver, key: str, reason: str) -> None:
    data = line() + line(2)
    limit = {"stdout_bytes": len(data), "stderr_bytes": 9,
             "line_bytes": len(line()) - 1, "max_records": 2}[key]
    assert len(driver.run(data, b"x"*9, count=2, chunk_bytes=7, **{key: limit}).records) == 2
    with pytest.raises(ParserError, match=f"^{reason}$"):
        driver.run(data, b"x"*9, count=2, chunk_bytes=7, **{key: limit-1})


def test_two_pipes(driver: Driver) -> None:
    data = b"".join(line(i) for i in range(1, 257))
    assert len(driver.run(data, mode="both", count=256, wall_seconds=5).records) == 256


@pytest.mark.parametrize("mode,reason,code", [
    ("2", "input_or_format", 2), ("3", "runtime", 3), ("kill", "signal", -signal.SIGKILL),
    ("77", "unexpected_exit", 77), ("mutate", "input_changed", None),
    ("no_lf", "line_limit", None),
])
def test_late_failure(driver: Driver, mode: str, reason: str, code: int | None) -> None:
    with pytest.raises(ParserError) as err:
        driver.run(line(), b"private-diagnostic", mode=mode, count=1, wall_seconds=3)
    assert (err.value.reason, err.value.returncode) == (reason, code)
    assert "private" not in str(err.value) and err.value.__context__ is None


@pytest.mark.parametrize("bad", [b"\n", b"\xff\n", b"{}\n", line(2).rstrip(),
                                 line(3), line(1), line(2)[:-1] + b"tail\n"])
def test_late_bad_row(driver: Driver, bad: bytes) -> None:
    with pytest.raises(SchemaError) as err:
        driver.run(line() + bad, count=2)
    assert err.value.__context__ is None


@pytest.mark.parametrize("out,count", [(b"", 1), (line(), 2), (line(), 0)])
def test_size(driver: Driver, out: bytes, count: int) -> None:
    with pytest.raises(ParserError, match="size_mismatch"):
        driver.run(out, count=count)


def test_launcher_limits(driver: Driver) -> None:
    assert driver.run(mode="limits") == Capture(())
    with pytest.raises(ParserError, match="launch") as err:
        driver.run(mode="broken")
    assert err.value.returncode == 125


def test_cpu_signal(driver: Driver) -> None:
    with pytest.raises(ParserError, match="signal") as err:
        driver.run(mode="cpu", cpu_soft=1, cpu_hard=2, wall_seconds=6)
    assert err.value.returncode == -signal.SIGXCPU


def test_launch_failure(monkeypatch: pytest.MonkeyPatch, files: Path) -> None:
    monkeypatch.setattr(importer, "_PYTHON", files / "missing")
    with pytest.raises(ParserError, match="launch"):
        load_capture(files / "multiple", limits=LIMITS)


@pytest.mark.parametrize("mode", ["sleep", "closed"])
def test_timeout(driver: Driver, mode: str) -> None:
    start = monotonic()
    with pytest.raises(ParserError, match="timeout"):
        driver.run(line(), count=1, mode=mode, wall_seconds=0.25)
    assert monotonic() - start < 2
    with pytest.raises(ProcessLookupError):
        os.killpg(driver.pids[0], 0)


def test_descendant_holding_pipe(driver: Driver) -> None:
    # Adopt the synthetic orphan in this test only so even PID 1 in a minimal
    # container need not reap it. Restore the test process's previous flag.
    prctl = ctypes.CDLL(None).prctl
    old = ctypes.c_int()
    assert prctl(37, ctypes.byref(old), 0, 0, 0) == 0  # PR_GET_CHILD_SUBREAPER
    assert prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    try:
        with pytest.raises(ParserError, match="timeout"):
            driver.run(mode="orphan", wall_seconds=0.6)
        pid = int((driver.root / "child").read_text())
        until = monotonic() + 1
        while monotonic() < until:
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
                break
            sleep(0.01)
        else:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            pytest.fail("live descendant")
        with pytest.raises(ProcessLookupError):
            os.killpg(driver.pids[0], 0)
    finally:
        assert prctl(36, old.value, 0, 0, 0) == 0


def test_repeated_cleanup(driver: Driver) -> None:
    baseline = len(os.listdir("/proc/self/fd"))
    for _ in range(4):
        assert driver.run() == Capture(())
        with pytest.raises(ParserError):
            driver.run(mode="3")
        with pytest.raises(SchemaError):
            driver.run(b"bad\n")
        with pytest.raises(ParserError):
            driver.run(err=b"abc", stderr_bytes=2)
    assert len(os.listdir("/proc/self/fd")) == baseline
    for pid in driver.pids:
        with pytest.raises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)


def test_closed_stdin(files: Path) -> None:
    # A caller may have closed stdin. Popen redirects fd 0 to DEVNULL.
    import sys
    script = """
from analyzer import load_capture, ParserLimits
from pathlib import Path
import os, sys
os.close(0)
assert len(load_capture(Path(sys.argv[1]), limits=ParserLimits()).records) == 3
"""
    run = subprocess.run([sys.executable, "-c", script, str(files / "multiple")],
                         cwd=ROOT, capture_output=True, timeout=5)
    assert run.returncode == 0, run.stderr


def test_late_error_with_partial_line(driver: Driver) -> None:
    with pytest.raises(ParserError) as err:
        driver.run(line() + b'{"schema_ver', count=2, mode="3")
    assert (err.value.reason, err.value.returncode) == ("runtime", 3)


def test_missing_launcher(files: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importer, "_LAUNCHER", files / "absent")
    with pytest.raises(ParserError, match="launch"):
        load_capture(files / "multiple", limits=LIMITS)


def test_deadline_during_validation(files: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    decode = importer.decode_line
    offset = 0.0

    def delayed(data: bytes, expected_id: int) -> Any:
        nonlocal offset
        row = decode(data, expected_id)
        offset += 31
        return row

    monkeypatch.setattr(importer, "monotonic", lambda: monotonic() + offset)
    monkeypatch.setattr(importer, "decode_line", delayed)
    with pytest.raises(ParserError, match="timeout"):
        load_capture(files / "le_us", limits=LIMITS)


def test_bound_descriptor(files: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    link = tmp_path / "selected"
    link.symlink_to(files / "multiple")
    start = importer._start

    def replace(fd: int, limits: ParserLimits) -> subprocess.Popen[bytes]:
        link.unlink()
        link.symlink_to(files / "empty_capture")
        return start(fd, limits)

    monkeypatch.setattr(importer, "_start", replace)
    assert len(load_capture(link, limits=LIMITS).records) == 3


def test_actual_minimum_resources(files: Path) -> None:
    limits = ParserLimits(nofile=8, address_bytes=16 << 20, cpu_soft=1, cpu_hard=1)
    assert len(load_capture(files / "at_limit", limits=limits).records) == 1


def test_reject_invalid_launcher_values() -> None:
    import sys
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(importer._LAUNCHER),
                             "3", "-1", "-1", "-1", "-1"], capture_output=True, timeout=3)
    assert result.returncode == 125 and result.stdout == result.stderr == b""


@pytest.mark.parametrize("message,reason", [
    (b"usage: packet_parser --input FILE\n", "argument"),
    (b"invalid input file\n", "input"),
    (b"invalid magic\n", "format"),
    (b"invalid magic\nextra", "input_or_format"),
])
def test_code_two_diagnostics(driver: Driver, message: bytes, reason: str) -> None:
    with pytest.raises(ParserError) as err:
        driver.run(err=message, mode="2")
    assert (err.value.reason, err.value.returncode) == (reason, 2)

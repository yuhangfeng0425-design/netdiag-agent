"""End-to-end CLI checks using only locally generated PCAP files."""

import json
import os
from pathlib import Path
from struct import pack
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / os.environ.get("PARSER_BIN", "build/packet_parser")
FAULT_CLI = ROOT / os.environ.get("PARSER_FAULT_BIN", "build/test_cli_faults")
PROTOCOL_KEYS = (
    "src_mac dst_mac ethertype src_ip dst_ip ip_proto ip_id fragment_offset "
    "more_fragments src_port dst_port tcp_seq tcp_ack tcp_flags tcp_payload_len "
    "icmp_type icmp_code"
).split()


@pytest.fixture(scope="session")
def inputs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("cli")
    for options in ([], ["--records"]):
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/generate_pcap_fixtures.py"),
             *options, "--output-dir", str(directory)], check=True, timeout=10,
        )
    return directory


def invoke(*args: str | Path, binary: Path = CLI,
           output: int = subprocess.PIPE) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([str(binary), *args], stdout=output, stderr=subprocess.PIPE,
                          timeout=10, check=False)


def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    assert len(dict(pairs)) == len(pairs)
    return dict(pairs)


def check_lines(data: bytes, expected: list[tuple[int, int, int]],
                ethernet: dict[str, object] | None = None) -> None:
    lines = data.split(b"\n")
    assert lines.pop() == b""
    assert len(lines) == len(expected)
    for packet_id, (line, (ts, cap, orig)) in enumerate(zip(lines, expected), 1):
        row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_keys)
        numeric = {"schema_version": 1, "packet_id": packet_id, "ts_ns": ts,
                   "captured_len": cap, "original_len": orig}
        # Original fixtures use a byte ramp, a sparse zero frame or a literal marker.
        fields: dict[str, object] = dict.fromkeys(PROTOCOL_KEYS)
        if cap < 14:
            status = "malformed" if orig < 14 else "truncated"
        else:
            status = "unsupported"
            fields.update(ethernet or {"dst_mac": "00:01:02:03:04:05",
                                       "src_mac": "06:07:08:09:0a:0b",
                                       "ethertype": 3085})
        assert row == {**numeric, **fields, "parse_status": status}
        assert all(type(row[key]) is int for key in numeric)


def check_error(result: subprocess.CompletedProcess[bytes], code: int,
                diagnostic: bytes) -> None:
    assert result.returncode == code, result.stderr
    assert result.stderr == diagnostic + b"\n"


@pytest.mark.parametrize(("name", "rows"), [
    ("empty_capture", []),
    ("le_us", [(123456789000, 5, 5)]),
    ("be_us", [(123456789000, 5, 5)]),
    ("le_ns", [(123000456789, 5, 5)]),
    ("be_ns", [(123000456789, 5, 5)]),
    ("max_us", [(4294967295999999000, 1, 1)]),
    ("max_ns", [(4294967295999999999, 1, 1)]),
    ("multiple", [(2000000000, 3, 9), (0, 0, 0), (1000001000, 257, 257)]),
    ("snap_equal", [(0, 4, 4294967295)]),
    ("at_limit", [(0, 1048576, 1048576)]),
])
def test_schema(inputs: Path, name: str, rows: list[tuple[int, int, int]]) -> None:
    result = invoke("--input", inputs / f"{name}.pcap")
    assert result.returncode == 0, result.stderr
    assert result.stderr == b""
    check_lines(result.stdout, rows)


@pytest.mark.parametrize("args", [
    [], ["--input"], ["--unknown", "x"], ["--input", ""],
    ["--input", "--input"], ["--input", "x", "--input", "y"],
    ["--input", "x", "extra"],
])
def test_usage(args: list[str]) -> None:
    result = invoke(*args)
    check_error(result, 2, b"usage: packet_parser --input FILE")
    assert result.stdout == b""


@pytest.mark.parametrize("kind", ["missing", "directory", "fifo"])
def test_invalid_path(tmp_path: Path, kind: str) -> None:
    path = tmp_path / kind
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "directory":
        path.mkdir()
    result = invoke("--input", path)
    check_error(result, 2, b"invalid input file")
    assert result.stdout == b""


@pytest.mark.parametrize(("name", "message"), [
    ("h05_empty", b"empty file"),
    ("h06_short_23", b"truncated global header"),
    ("h07_bad_magic", b"invalid magic"),
    ("h08_pcapng", b"unsupported pcapng"),
    ("h09_minor", b"unsupported version"),
    ("h10_zero_snaplen", b"invalid snaplen"),
    ("h11_raw", b"unsupported linktype"),
    ("link_r", b"invalid link reserved bits"),
    ("short_header_15", b"truncated record header"),
    ("short_data", b"truncated record data"),
    ("bad_us", b"invalid timestamp"),
    ("bad_ns", b"invalid timestamp"),
    ("snap_exceeded", b"invalid record lengths"),
    ("original_too_small", b"invalid record lengths"),
    ("over_limit", b"record too large"),
    ("huge", b"record too large"),
])
def test_invalid_format(inputs: Path, name: str, message: bytes) -> None:
    result = invoke("--input", inputs / f"{name}.pcap")
    check_error(result, 2, message)
    assert result.stdout == b""


@pytest.mark.parametrize("part", ["header", "data"])
def test_late_error(inputs: Path, part: str) -> None:
    result = invoke("--input", inputs / f"late_bad_{part}.pcap")
    check_error(result, 2, f"truncated record {part}".encode())
    check_lines(result.stdout, [(2000000000, 3, 9)])


def test_payload_private(inputs: Path, tmp_path: Path) -> None:
    base = (inputs / "empty_capture.pcap").read_bytes()
    marker = b"SYNTHETIC_PRIVATE_BYTES"
    path = tmp_path / "synthetic sample.pcap"
    path.write_bytes(base + pack("<IIII", 1, 0, len(marker), 90) + marker)
    result = invoke("--input", path)
    assert result.returncode == 0 and not result.stderr
    assert marker not in result.stdout
    check_lines(result.stdout, [(1000000000, len(marker), 90)],
                {"dst_mac": "53:59:4e:54:48:45", "src_mac": "54:49:43:5f:50:52",
                 "ethertype": 18774})


def test_local_file_over_upload_limit(inputs: Path, tmp_path: Path) -> None:
    # Sparse payloads keep disk use small while exercising >50 MiB of reads.
    path = tmp_path / "large.pcap"
    size = 1 << 20
    with path.open("wb") as stream:
        stream.write((inputs / "at_limit.pcap").read_bytes()[:24])
        for i in range(51):
            stream.write(pack("<IIII", i, 0, size, size))
            stream.seek(size, os.SEEK_CUR)
        stream.truncate()
    result = invoke("--input", path)
    assert result.returncode == 0 and not result.stderr
    check_lines(result.stdout, [(i * 10**9, size, size) for i in range(51)],
                {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00"})


@pytest.mark.parametrize(("fault", "message"), [
    ("read", b"read error"), ("malloc", b"allocation failed"),
])
def test_runtime_failure(inputs: Path, monkeypatch: pytest.MonkeyPatch,
                         fault: str, message: bytes) -> None:
    monkeypatch.setenv("TEST_CLI_FAILURE", fault)
    result = invoke("--input", inputs / "le_us.pcap", binary=FAULT_CLI)
    check_error(result, 3, message)
    assert result.stdout == b""


@pytest.mark.parametrize("count", [1, 256])
def test_output_full(inputs: Path, tmp_path: Path, count: int) -> None:
    # One line reaches fflush. Many lines force stdio to write during iteration.
    path = tmp_path / "output.pcap"
    path.write_bytes((inputs / "empty_capture.pcap").read_bytes() + bytes(16 * count))
    with open("/dev/full", "wb") as full:
        result = invoke("--input", path, output=full.fileno())
    check_error(result, 3, b"output error")


def test_broken_pipe(inputs: Path) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = invoke("--input", inputs / "multiple.pcap", output=writer)
    finally:
        os.close(writer)
    check_error(result, 3, b"output error")


@pytest.mark.parametrize(("fault", "message"), [
    ("close_input", b"input close error"), ("close_output", b"output error"),
])
def test_close_failure(inputs: Path, monkeypatch: pytest.MonkeyPatch,
                       fault: str, message: bytes) -> None:
    monkeypatch.setenv("TEST_CLI_FAILURE", fault)
    result = invoke("--input", inputs / "le_us.pcap", binary=FAULT_CLI)
    check_error(result, 3, message)
    check_lines(result.stdout, [(123456789000, 5, 5)])

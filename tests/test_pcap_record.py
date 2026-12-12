"""Verify binary reads against literal record metadata and terminal outcomes."""

import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / os.environ.get("RECORD_DRIVER", "build/test_pcap_record")


@pytest.fixture(scope="session")
def records(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("records")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate_pcap_fixtures.py"),
         "--records", "--output-dir", str(directory)],
        check=True, timeout=10,
    )
    return directory


def read(records: Path, name: str, mode: str = "normal") -> list[str]:
    result = subprocess.run(
        [str(DRIVER), str(records / f"{name}.pcap"), mode],
        capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    return result.stdout.splitlines()


@pytest.mark.parametrize(("name", "rows"), [
    ("empty_capture", []),
    ("le_us", ["123456789000 5 5"]),
    ("be_us", ["123456789000 5 5"]),
    ("le_ns", ["123000456789 5 5"]),
    ("be_ns", ["123000456789 5 5"]),
    ("max_us", ["4294967295999999000 1 1"]),
    ("max_ns", ["4294967295999999999 1 1"]),
    ("multiple", ["2000000000 3 9", "0 0 0", "1000001000 257 257"]),
    ("zero_capture", ["0 0 14"]),
    ("snap_equal", ["0 4 4294967295"]),
    ("at_limit", ["0 1048576 1048576"]),
])
def test_records(records: Path, name: str, rows: list[str]) -> None:
    assert read(records, name) == [*rows, "eof"]


@pytest.mark.parametrize(("name", "error"), [
    ("bad_us", "invalid timestamp"),
    ("bad_ns", "invalid timestamp"),
    ("bad_fraction", "invalid timestamp"),
    ("snap_exceeded", "invalid record lengths"),
    ("original_too_small", "invalid record lengths"),
    ("over_limit", "record too large"),
    ("huge", "record too large"),
    ("missing_data", "truncated record data"),
    ("short_data", "truncated record data"),
    *((f"short_header_{n}", "truncated record header") for n in range(1, 16)),
])
def test_invalid(records: Path, name: str, error: str) -> None:
    assert read(records, name) == [error]


@pytest.mark.parametrize("part", ["header", "data"])
def test_late_failure(records: Path, part: str) -> None:
    assert read(records, f"late_bad_{part}") == [
        "2000000000 3 9", f"truncated record {part}"
    ]


@pytest.mark.parametrize("name", ["empty_capture", "short_header_7", "short_data"])
def test_io_failure(records: Path, name: str) -> None:
    assert read(records, name, "io") == ["read error"]


def test_allocation_failure(records: Path) -> None:
    assert read(records, "at_limit", "oom") == ["allocation failed"]

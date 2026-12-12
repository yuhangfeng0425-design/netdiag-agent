"""Integration checks for the C header reader, including Linux stdio errors."""

import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / os.environ.get("HEADER_DRIVER", "build/test_pcap_header")


@pytest.fixture(scope="session")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("headers")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/generate_pcap_fixtures.py"),
         "--output-dir", str(directory)],
        check=True, timeout=10,
    )
    return directory


def read_header(path: Path) -> str:
    result = subprocess.run(
        [str(DRIVER), str(path)], capture_output=True, text=True, timeout=5
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    return result.stdout.strip()


@pytest.mark.parametrize(("name", "expected"), [
    # order, unit, major, minor, snaplen, linktype, FCS known, FCS bytes, offset, next
    ("h01_le_us", "le us 2 4 65535 1 0 0 24 -1"),
    ("h02_be_us", "be us 2 4 65535 1 0 0 24 -1"),
    ("h03_le_ns", "le ns 2 4 65535 1 0 0 24 -1"),
    ("h04_be_ns", "be ns 2 4 65535 1 0 0 24 -1"),
    ("h12_sentinel", "le us 2 4 65535 1 0 0 24 165"),
    ("snap_min", "le us 2 4 1 1 0 0 24 -1"),
    ("snap_over_mib", "be us 2 4 1048577 1 0 0 24 -1"),
    ("snap_max", "le us 2 4 4294967295 1 0 0 24 -1"),
    ("legacy_reserved", "le us 2 4 65535 1 0 0 24 -1"),
    ("fcs_four", "be us 2 4 65535 1 1 4 24 -1"),
    ("fcs_zero", "le us 2 4 65535 1 1 0 24 -1"),
    ("fcs_unknown", "le us 2 4 65535 1 0 0 24 -1"),
    ("fcs_max", "le us 2 4 65535 1 1 30 24 -1"),
])
def test_valid_header(fixtures: Path, name: str, expected: str) -> None:
    assert read_header(fixtures / f"{name}.pcap") == f"ok {expected}"


@pytest.mark.parametrize(("name", "expected"), [
    ("h05_empty", "empty file"),
    *((f"h06_short_{n:02d}", "truncated global header") for n in range(1, 24)),
    ("h07_bad_magic", "invalid magic"),
    ("h08_pcapng", "unsupported pcapng"),
    ("h09_major", "unsupported version"),
    ("h09_minor", "unsupported version"),
    ("h10_zero_snaplen", "invalid snaplen"),
    ("h11_raw", "unsupported linktype"),
    ("link_r", "invalid link reserved bits"),
    ("link_reserved_low", "invalid link reserved bits"),
    ("link_reserved_high", "invalid link reserved bits"),
    ("link_non_eth_fcs", "unsupported linktype"),
])
def test_invalid_header(fixtures: Path, name: str, expected: str) -> None:
    assert read_header(fixtures / f"{name}.pcap") == expected


def test_io_error(fixtures: Path) -> None:
    # On Linux a directory opens read-only but fread fails with EISDIR.
    assert read_header(fixtures) == "read error"

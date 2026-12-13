"""Statistics contracts, known answers and test-side NDJSON rejection."""
from decimal import Decimal
import os
import random
import subprocess

import pytest

from probe_helpers import ROOT
from probe_oracle import accept, summary

DRIVER = ROOT / os.getenv("STATS_DRIVER", "build/test_probe_stats")
FAULTS = ROOT / os.getenv("CLIENT_FAULTS", "build/test_client_faults")
MS = 1_000_000
KNOWN = [10*MS, "F", "T", 30*MS, 20*MS]
TWENTY = [i*MS for i in range(1, 21)]


def stats(values: list[int | str], ms: int) -> dict:
    p = subprocess.run([DRIVER, str(ms), *map(str, values)], capture_output=True, timeout=5)
    assert (p.returncode, p.stderr) == (0, b"")
    expected = summary(values, ms)
    counts = ["attempts", "timeout_ms", "sent_count", "send_errors", "sample_count",
              "timeouts", "jitter_pairs"]
    metrics = ["loss_rate", "rtt_p50_ms", "rtt_p95_ms", "jitter_ms"]
    want = [expected[k] for k in counts] + [int((expected[k] or 0)*MS) for k in metrics]
    assert list(map(int, p.stdout.split())) == want
    return expected


@pytest.mark.parametrize("values", [
    ["F"]*5, ["T"]*3, ["T", "F"], [0], [123], [77, 77], [123, 456],
    KNOWN, TWENTY, TWENTY[::-1], [4, 0, 4, 1], [0, "T", 8, "F", 1],
    [0, 0, 1], [1, 2, 6, 11], [1, "T", 1], ["T", "T", 0],
    list(range(100)), [249999999, 0]*50, ["F"]*100, ["T"]*100,
])
def test_vectors(values: list[int | str]) -> None:
    out = stats(values, 250)
    if values == TWENTY or values == KNOWN:
        assert (out["rtt_p50_ms"], out["rtt_p95_ms"], out["jitter_ms"]) == (
            (10, 19, 1) if values == TWENTY else (20, 30, 15))


def test_extremes() -> None:
    stats([999999999, 0]*12 + [999999999], 1000)


def test_seeded_stats() -> None:
    rng = random.Random(0x534)
    for n in range(1, 101):
        stats([rng.choice(["F", "T", rng.randrange(250*MS)]) for _ in range(n)], 250)


def example(case: str, n: int, code: int = 0) -> bytes:
    result = subprocess.run([FAULTS, "--host", "127.0.0.1", "--port", "42000",
                             "--count", str(n), "--timeout-ms", "200"],
                            env={**os.environ, "CLIENT_SCENARIO": case},
                            capture_output=True, timeout=5)
    assert result.returncode == code and len(result.stderr) <= 4096
    assert result.stderr.startswith(b"trace " if not code else b"output_error\ntrace ")
    return result.stdout


@pytest.mark.parametrize("case,values", [
    ("mixed", KNOWN), ("again", ["F"]*4), ("silent", ["T"]*4),
    ("zero", [0]), ("third", ["T", 0, 0]), ("half", [0, 0, 1]), ("zero", [0]*100),
])
def test_batch(case: str, values: list[int | str]) -> None:
    data = example(case, len(values))
    rows, final = accept(data, len(values), 200)
    assert final == summary(values, 200)
    assert [r["rtt_ms"] for r in rows] == [
        Decimal(v)/MS if isinstance(v, int) else None for v in values]
    if case == "mixed":
        assert data.splitlines()[-1] == (
            b'{"schema_version":1,"type":"summary","link_id":"loopback","attempts":5,'
            b'"timeout_ms":200,"sent_count":4,"send_errors":1,"sample_count":3,"timeouts":1,'
            b'"loss_rate":0.250000,"rtt_p50_ms":20.000000,"rtt_p95_ms":30.000000,'
            b'"jitter_pairs":2,"jitter_ms":15.000000}')
    if case == "third":
        assert final["loss_rate"] == Decimal("0.333333")
    if case == "half":
        assert final["jitter_ms"] == Decimal("0.000001")


@pytest.mark.parametrize("case", ["partial", "close_out"])
def test_discard_failed_output(case: str) -> None:
    data = example(case, 2, 3)
    assert data
    if case == "close_out":
        accept(data, 2, 200)
    with pytest.raises(AssertionError):
        accept(data, 2, 200, 3)


def test_test_oracle_rejects_mutations() -> None:
    data = example("mixed", 5)
    lines = data.splitlines(keepends=True)
    damaged = [data[:-1], data[:-10], b"".join(lines[:-1]), data + lines[-1], data + lines[0],
               data + b"\n", b"\xff" + data, b" "*65536 + data, b" "*512 + data,
               b"".join(lines[1:]), lines[-1] + b"".join(lines[:-1])]
    for old, new in [
        (b'"seq":1', b'"seq":1,"seq":1'), (b'"seq":1', b'"seq":2'),
        (b'"sent":true', b'"sent":1'), (b'"attempts":5', b'"attempts":4'),
        (b'"timeout_ms":200', b'"timeout_ms":200.000000'), (b'"jitter_pairs":2', b'"jitter_pairs":1'),
        (b'"schema_version":1', b'"schema_version":true'), (b'"link_id"', b'"nonce"'),
        (b'"status":"ok"', b'"status":"unknown"'), (b'"received":true', b'"received":false'),
        (b'0.250000', b'0.25'), (b'0.250000', b'0.200000'), (b'0.250000', b'NaN'),
        (b'10.000000', b'Infinity'), (b'10.000000', b'200.000000'),
        (b'15.000000', b'15.000001'), (b'20.000000', b'2e1'), (b'null', b'0.000000'),
    ]:
        assert old in data
        damaged.append(data.replace(old, new, 1))
    for bad in damaged:
        with pytest.raises((AssertionError, ValueError, KeyError)):
            accept(bad, 5, 200)

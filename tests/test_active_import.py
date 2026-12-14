"""Offline T07-01. Make independent v2 samples using the S3 test oracle."""
from dataclasses import FrozenInstanceError
from decimal import Decimal
import json
import re

import pytest

from analyzer.active_import import InvalidMeasurement, validate_v2
from probe_oracle import summary
from test_probe_lab import check_v2

RUN, BATCH = "a" * 32, "b" * 32
MIX = [10_000_000, "F", "T", 30_000_000, 20_000_000]


def batch_bytes(values: list[int | str], ms: int = 200, run: str = RUN,
                batch: str = BATCH) -> bytes:
    identity = dict(schema_version=2, run_id=run, batch_id=batch, link_id="L1")
    records = []
    for seq, v in enumerate(values, 1):
        status = {"F": "send_error", "T": "timeout"}.get(v, "ok")
        rtt = Decimal(v) * Decimal("0.000001") if isinstance(v, int) else None
        records.append(dict(identity, type="probe", seq=seq, status=status, sent=v != "F",
                            received=status == "ok", timeout=v == "T", rtt_ms=rtt))
    records.append(summary(values, ms) | identity)
    lines = [json.dumps(x, default=str, separators=(",", ":")) for x in records]
    return re.sub(rb'"([0-9]+\.[0-9]{6})"', rb'\1', ("\n".join(lines) + "\n").encode())


def read(raw: bytes, n: int = 5, ms: int = 200):
    return validate_v2(raw, RUN, BATCH, "L1", n, ms)


def test_exact_mixed_and_frozen() -> None:
    rows, s = read(batch_bytes(MIX))
    assert (s.sent, s.timeouts, s.send_errors, s.samples, s.loss_millionths) == (4, 1, 1, 3, 250000)
    assert (s.p50_ns, s.p95_ns, s.jitter_ns, s.jitter_pairs) == (20000000, 30000000, 15000000, 2)
    assert type(rows) is tuple and rows[1].rtt_ns is None and rows[2].status == "timeout"
    with pytest.raises(FrozenInstanceError):
        rows[0].seq = 10


@pytest.mark.parametrize("values,ms", [
    (["F"] * 100, 250), (["T"] * 25, 1000), ([0], 1), ([999999999], 1000),
    ([0, "T", 1, "F", 1], 200), (["T", 4, 4], 200), ([1, 2, "T", "T", "T"], 200),
    (list(range(100)), 250), ([0, 149, 149], 1000), (["T"] * 2 + [1] * 4, 100),
])
def test_oracle(values: list[int | str], ms: int) -> None:
    raw = batch_bytes(values, ms)
    states = check_v2(raw, "L1", RUN, BATCH, len(values), ms)
    rows, s = read(raw, len(values), ms)
    assert [row.status for row in rows] == states
    assert (s.p50_ns is None) == (s.samples == 0)
    assert (s.loss_millionths is None) == (s.sent == 0)


@pytest.mark.parametrize("n,ms", [(True, 1), (1, True), (0, 200), (101, 1), (1, 0),
                                   (1, 1001), (100, 251), (26, 1000)])
def test_budget(n: int, ms: int) -> None:
    with pytest.raises(InvalidMeasurement, match="budget"):
        read(b"", n, ms)


@pytest.mark.parametrize("old,new", [
    ('"seq":1', '"seq":1,"s\\u0065q":1'), ('"seq":1', '"seq":true'), ('"seq":1', '"seq":2'),
    ('"seq":1', '"seq":1.000000'), ('"seq":1', '"seq":1,"other":0'),
    ('"seq":1', '"seq":{"n":1}'), ('"seq":1', '"seq":[1]'), ('"seq":1', '"seq":01'),
    ('"schema_version":2', '"schema_version":1'), ('"link_id":"L1"', '"link_id":"L2"'),
    (BATCH, "c"*32), (RUN, "a"*31), ('"received":true', '"received":1'),
    ('"sent":false', '"sent":true'), ('"timeout":true', '"timeout":false'),
    ('"rtt_ms":null', '"rtt_ms":0.000000'), ('"status":"ok"', '"status":"timeout"'),
    ('"timeouts":1', '"timeouts":true'), ('"send_errors":1', '"send_errors":-0'),
    ('"sent_count":4', '"sent_count":3'), ('"sample_count":3', '"sample_count":4'),
    ('"jitter_pairs":2', '"jitter_pairs":3'), ('"timeout_ms":200', '"timeout_ms":201'),
    ('"attempts":5', '"attempts":4'), ('0.250000', '0.200000'), ('20.000000,"rtt_p95', '10.000000,"rtt_p95'),
    ('30.000000,"jitter_pairs', '29.999999,"jitter_pairs'), ('15.000000', '15.000001'),
    ('"type":"summary"', '"type":"probe"'), ('"seq":1,', ''), ('"seq":1', '"seq":1,"seq":1'),
    *(("10.000000", v) for v in ["1e1", "1E+1", "NaN", "Infinity", "-Infinity", "-0.000000",
                                  "10", "10.00000", "10.0000000", "true", "null", "200.000000"]),
])
def test_invalid_fields(old: str, new: str) -> None:
    raw = batch_bytes(MIX)
    assert old.encode() in raw
    with pytest.raises(InvalidMeasurement):
        read(raw.replace(old.encode(), new.encode(), 1))


def test_framing_and_identity() -> None:
    good = batch_bytes(MIX)
    first, rest = good.split(b"\n", 1)
    last = good.splitlines(keepends=True)[-1]
    padded = first[:-1] + b" " * (511 - len(first)) + b"}\n" + rest
    read(padded)
    for bad in [padded.replace(b" ", b"  ", 1), good[:-1], good[:-30], good + last,
                good + b"\n", good[:-len(last)], b"\xef\xbb\xbf" + good, b"x"*65537,
                good.replace(b"ok", b"\xff", 1), good.replace(b"\n", b"\r\n", 1),
                first + b"{}\n" + rest, b"\n" + rest, first + b"\n" + rest.replace(b'"L1"', b'"L2"'),
                good[:-len(last)] + last.replace(BATCH.encode(), RUN.encode())]:
        with pytest.raises(InvalidMeasurement):
            read(bad)
    for run, batch, link in [(RUN.upper(), BATCH, "L1"), (RUN, BATCH, "L4"), (RUN, "0", "L1")]:
        with pytest.raises(InvalidMeasurement):
            validate_v2(good, run, batch, link, 5, 200)


def test_optimized_python_fail_closed() -> None:
    import subprocess
    import sys
    from pathlib import Path

    code = """
import sys
from analyzer.active_import import validate_v2, InvalidMeasurement
raw = sys.stdin.buffer.read()
def check(value):
    return validate_v2(value, 'a'*32, 'b'*32, 'L1', 5, 200)
check(raw)
for bad in [raw[:-1], raw.replace(b'0.250000', b'0.123456'), raw + raw,
            raw.replace(b'"seq":1', b'"seq":true')]:
    try:
        check(bad)
    except InvalidMeasurement:
        continue
    raise SystemExit(3)
"""
    result = subprocess.run([sys.executable, "-O", "-B", "-c", code], input=batch_bytes(MIX),
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=5)
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")

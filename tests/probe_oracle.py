"""Test-only independent batch acceptance and exact decimal oracle."""
from decimal import Decimal, ROUND_HALF_UP
from fractions import Fraction
import json
import math
import re


def unique(items: list[tuple[str, object]]) -> dict[str, object]:
    assert len(dict(items)) == len(items)
    return dict(items)


def number(token: str) -> Decimal:
    assert re.fullmatch(r"[0-9]+\.[0-9]{6}", token)
    return Decimal(token)


def summary(values: list[int | str], ms: int) -> dict:
    samples = [x for x in values if isinstance(x, int)]
    k = len(samples)
    f, losses = values.count("F"), values.count("T")
    sent = len(values) - f
    ordered = sorted(samples)
    variations = [abs(x - y) for x, y in zip(samples, samples[1:])]
    scale = Decimal("0.000001")

    def percentile(p: int) -> Decimal | None:
        if not k:
            return None
        return ordered[math.ceil(Fraction(k * p, 100)) - 1] * scale

    loss = (Decimal(losses) / sent).quantize(scale, ROUND_HALF_UP) if sent else None
    jitter = None
    if variations:
        jitter = (Decimal(sum(variations)) / len(variations)).quantize(Decimal(1), ROUND_HALF_UP)
        jitter *= scale
    return dict(schema_version=1, type="summary", link_id="loopback", attempts=len(values),
                timeout_ms=ms, sent_count=sent, send_errors=f, sample_count=k, timeouts=losses,
                loss_rate=loss, rtt_p50_ms=percentile(50), rtt_p95_ms=percentile(95),
                jitter_pairs=len(variations), jitter_ms=jitter)


def matches(obj: dict, expected: dict) -> None:
    assert obj == expected and all(type(obj[k]) is type(v) for k, v in expected.items())


def accept(data: bytes, count: int, ms: int, returncode: int = 0) -> tuple[list[dict], dict]:
    assert returncode == 0 and 1 <= count <= 100 and 1 <= ms <= 1000
    assert (count - 1) * max(100, ms) + ms <= 25000
    assert len(data) <= 65536 and data.endswith(b"\n")
    lines = data[:-1].split(b"\n")
    assert len(lines) == count + 1
    rows, values = [], []
    for seq, line in enumerate(lines, 1):
        assert 0 < len(line) < 512 and b"\r" not in line
        obj = json.loads(line.decode("utf-8"), object_pairs_hook=unique, parse_float=number,
                         parse_constant=number)
        assert type(obj) is dict
        if seq == count + 1:
            matches(obj, summary(values, ms))
            return rows, obj
        status = obj["status"]
        assert status in ("ok", "timeout", "send_error")
        rtt = obj["rtt_ms"]
        if status == "ok":
            assert type(rtt) is Decimal and 0 <= rtt < ms and rtt.as_tuple().exponent == -6
            assert re.search(rb'"rtt_ms":[0-9]+\.[0-9]{6},', line)
            values.append(int(rtt * 1000000))
        else:
            assert rtt is None
            values.append("T" if status == "timeout" else "F")
        expected = dict(schema_version=1, type="probe", link_id="loopback", seq=seq,
                        sent=status != "send_error", received=status == "ok", rtt_ms=rtt,
                        timeout=status == "timeout", status=status)
        matches(obj, expected)
        rows.append(obj)
    raise AssertionError("missing summary")

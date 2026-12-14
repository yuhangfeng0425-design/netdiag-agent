"""Strict offline validation. Only the live supervisor can publish a window."""
import json
import re

from .active_models import ProbeRow, ProbeSummary
from .schema import _reject_number, _unique


class InvalidMeasurement(ValueError):
    """Fixed diagnostics only. Never include received bytes."""


def require(ok: bool, reason: str) -> None:
    if not ok:
        raise InvalidMeasurement(reason)


def _integer(token: str) -> int:
    require(len(token) <= 4 and token.isascii() and token.isdigit(), "integer")
    return int(token)


def _millionths(token: str) -> tuple[int]:
    # A distinct type prevents 1, true and 0.000001 from comparing equal.
    require(re.fullmatch(r"[0-9]{1,3}\.[0-9]{6}", token) is not None, "fixed")
    return (int(token.replace(".", "")),)


def _line(raw: bytes) -> dict:
    require(0 < len(raw) < 512 and raw.startswith(b"{") and raw.endswith(b"}")
            and raw.count(b"{") == raw.count(b"}") == 1 and b"[" not in raw and b"]" not in raw,
            "line")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_int=_integer,
                          parse_float=_millionths, parse_constant=_reject_number)
    except ValueError:
        raise InvalidMeasurement("json") from None


def _exact(obj: dict, expected: dict) -> None:
    require(obj == expected and all(type(obj[k]) is type(v) for k, v in expected.items()),
            "fields")


def _rounded(total: int, count: int) -> int | None:
    return (2 * total + count) // (2 * count) if count else None


def _summary(rows: tuple[ProbeRow, ...]) -> ProbeSummary:
    # Independent verification of the C summary in ns, never via binary float.
    samples = [r.rtt_ns for r in rows if r.rtt_ns is not None]
    ordered = sorted(samples)
    k = len(samples)
    timeouts = sum(r.status == "timeout" for r in rows)
    sent = k + timeouts
    pairs = max(0, k - 1)
    total = sum(abs(a - b) for a, b in zip(samples, samples[1:]))

    def rank(p: int) -> int | None:
        return ordered[(k * p + 99) // 100 - 1] if k else None

    return ProbeSummary(sent, len(rows) - sent, k, timeouts, _rounded(timeouts * 10**6, sent),
                        rank(50), rank(95), pairs, _rounded(total, pairs))


def validate_v2(raw: bytes, run: str, batch: str, link: str, count: int,
                timeout_ms: int) -> tuple[tuple[ProbeRow, ...], ProbeSummary]:
    """No authority or provenance is attached to this return value."""
    require(type(count) is type(timeout_ms) is int and 1 <= count <= 100
            and 1 <= timeout_ms <= 1000
            and (count - 1) * max(timeout_ms, 100) + timeout_ms <= 25000, "budget")
    require(type(link) is str and link in ("L1", "L2", "L3")
            and all(type(v) is str and re.fullmatch("[0-9a-f]{32}", v) for v in (run, batch)),
            "identity")
    require(type(raw) is bytes and len(raw) <= 65536 and raw.endswith(b"\n")
            and b"\r" not in raw and raw.count(b"\n") == count + 1, "framing")
    identity = dict(schema_version=2, link_id=link, run_id=run, batch_id=batch)
    lines = raw[:-1].split(b"\n")
    rows = []
    for seq, line in enumerate(lines[:-1], 1):
        obj = _line(line)
        status, value = obj.get("status"), obj.get("rtt_ms")
        require(status in ("ok", "timeout", "send_error"), "status")
        if status == "ok":
            require(type(value) is tuple and value[0] < timeout_ms * 10**6, "rtt")
        else:
            require(value is None, "missing_rtt")
        _exact(obj, dict(identity, type="probe", seq=seq, status=status, sent=status != "send_error",
                         received=status == "ok", timeout=status == "timeout", rtt_ms=value))
        rows.append(ProbeRow(seq, status, value[0] if value is not None else None))
    frozen = tuple(rows)
    s = _summary(frozen)

    def fixed(n: int | None) -> tuple[int] | None:
        return None if n is None else (n,)

    _exact(_line(lines[-1]), dict(identity, type="summary", attempts=count, timeout_ms=timeout_ms,
           sent_count=s.sent, send_errors=s.send_errors, sample_count=s.samples, timeouts=s.timeouts,
           loss_rate=fixed(s.loss_millionths), rtt_p50_ms=fixed(s.p50_ns), rtt_p95_ms=fixed(s.p95_ns),
           jitter_pairs=s.jitter_pairs, jitter_ms=fixed(s.jitter_ns)))
    return frozen, s

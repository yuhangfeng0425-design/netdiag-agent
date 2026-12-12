"""Static labels and an independent small-domain union oracle."""

from random import Random

import pytest

from analyzer import SequenceInterval, SequenceTracker, unwrap_seq

MOD = 4294967296


@pytest.mark.parametrize("raw,ref,expected", [
    (0, None, None), (0, 0, 0), (0, MOD-1, MOD), (MOD-1, 0, -1),
    (9, 2*MOD-5, 2*MOD+9), (MOD//2, 0, None), (0, MOD//2, None),
    (2, -3, 2), (MOD//2-1, 0, MOD//2-1),
])
def test_unwrap(raw: int, ref: int | None, expected: int | None) -> None:
    assert unwrap_seq(raw, ref) == expected


@pytest.mark.parametrize("raw", [True, 0.0, -1, MOD])
def test_bad_wire(raw: int) -> None:
    with pytest.raises(ValueError):
        unwrap_seq(raw, 0)


@pytest.mark.parametrize("cap", [0, -1, 100001, True, 1.5])
def test_budget(cap: int) -> None:
    with pytest.raises(ValueError):
        SequenceTracker(cap)


def test_zero_adjacent_and_fill() -> None:
    seen = list(SequenceTracker().track([
        (1, 100, 10), (2, 110, 0), (3, 110, 10), (4, 130, 5),
        (5, 120, 10), (6, 102, 28), (7, 90, 12), (8, 80, 10)]))
    assert [(o.packet_id, o.kind, o.overlap_bytes, o.contiguous_end) for o in seen] == [
        (1, "advance", 0, 110), (3, "advance", 0, 120), (4, "forward_gap", 0, 120),
        (5, "out_of_order_candidate", 0, 135), (6, "full_overlap", 28, 135),
        (7, "partial_overlap", 2, 135), (8, "earlier_than_start", 0, 135)]
    assert seen[3].witnesses == (1, 4)


@pytest.mark.parametrize("jump", [2147483648, 67108865, MOD-67108865])
def test_unsafe_jump_stops(jump: int) -> None:
    results = list(SequenceTracker().track([(1, 0, 4), (2, jump+4, 1), (3, 4, 2)]))
    assert len(results) == 2 and results[-1].kind == "ambiguous_sequence"
    assert results[-1].interval is None and results[-1].witnesses == (1,)


def test_large_unfilled_gap_stops_even_with_small_steps() -> None:
    rows = list(SequenceTracker().track([(1, 0, 1), (2, 60_000_000, 1),
                                         (3, 80_000_000, 1), (4, 2**31, 1)]))
    assert len(rows) == 3 and rows[-1].kind == "ambiguous_sequence"


def test_multiple_wraps_continuous() -> None:
    # Cross 2**32 and 2*2**32, without a sparse jump.
    rows = ((i+1, (MOD-1+i*65535) % MOD, 65535) for i in range(65539))
    for event in SequenceTracker().track(rows):
        assert event.kind == "advance"
    assert event.interval == SequenceInterval(MOD-1+65538*65535, MOD-1+65539*65535)
    assert event.interval.end > 2*MOD


def test_budget_exact_then_over() -> None:
    out = list(SequenceTracker(2).track([(1, 0, 1), (2, 1, 1), (3, 2, 1), (4, 3, 1)]))
    assert [o.kind for o in out] == ["advance", "advance", "segment_limit"]


def test_random_byte_oracle() -> None:
    rng = Random(20261213)
    segments = [(i, rng.randrange(1024), rng.randint(1, 40)) for i in range(1, 1501)]
    seen: set[int] = set()
    for event, (i, start, length) in zip(SequenceTracker().track(segments), segments, strict=True):
        points = set(range(start, start+length))
        assert event.overlap_bytes == len(seen & points)
        if event.overlap_bytes:
            ref, = event.witnesses
            _, prior, size = segments[ref-1]
            assert ref < i and points.intersection(range(prior, prior+size))
        seen.update(points)

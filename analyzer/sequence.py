"""Offline TCP interval coverage, replayed in capture order for one sender."""

from bisect import bisect_left
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum

MOD = 1 << 32
HALF = MOD // 2
MAX_DISTANCE = 1 << 26  # local observation policy, not a TCP window
MAX_SEGMENTS = 100_000


def unwrap_seq(raw: int, reference: int | None) -> int | None:
    """Nearest representative to an unwrapped reference. A half-turn has no sign."""
    if type(raw) is not int or not 0 <= raw < MOD:
        raise ValueError("expected uint32")
    if reference is None:
        return None
    if type(reference) is not int:
        raise TypeError("expected integer reference")
    delta = (raw - reference) % MOD
    if delta == HALF:
        return None
    return reference + (delta if delta < HALF else delta - MOD)


@dataclass(frozen=True, slots=True)
class SequenceInterval:
    start: int
    end: int

    def __post_init__(self) -> None:
        if type(self.start) is not int or type(self.end) is not int or self.end <= self.start:
            raise ValueError("expected a nonempty integer interval")


class Coverage(StrEnum):
    ADVANCE = "advance"
    GAP = "forward_gap"
    EARLIER = "earlier_than_start"
    FILL = "out_of_order_candidate"
    FULL = "full_overlap"
    PARTIAL = "partial_overlap"
    AMBIGUOUS = "ambiguous_sequence"
    LIMIT = "segment_limit"


@dataclass(frozen=True, slots=True)
class Observation:
    packet_id: int
    kind: Coverage
    interval: SequenceInterval | None
    overlap_bytes: int
    witnesses: tuple[int, ...]
    contiguous_end: int | None


class _Coverage:
    """Compressed elementary cells. Each is painted only on first observation."""

    def __init__(self, points: list[int]) -> None:
        self.points = points
        self.size = 1 << (len(points) - 1).bit_length()
        self.length = [0] * (2 * self.size)
        self.first = [0] * (2 * self.size)
        self.successor = list(range(len(points)))  # last endpoint is a sentinel

    def free(self, i: int) -> int:
        while self.successor[i] != i:
            self.successor[i] = self.successor[self.successor[i]]
            i = self.successor[i]
        return i

    def paint(self, span: SequenceInterval, packet_id: int) -> tuple[int, int]:
        """Return prior union length and one real intersecting packet ID."""
        left = bisect_left(self.points, span.start)
        right = bisect_left(self.points, span.end)
        lo, hi = left + self.size, right + self.size
        covered = witness = 0
        while lo < hi:
            if lo & 1:
                covered += self.length[lo]
                witness = witness or self.first[lo]
                lo += 1
            if hi & 1:
                hi -= 1
                covered += self.length[hi]
                witness = witness or self.first[hi]
            lo //= 2
            hi //= 2

        cell = self.free(left)
        while cell < right:
            width = self.points[cell+1] - self.points[cell]
            node = self.size + cell
            while node:
                self.length[node] += width
                self.first[node] = self.first[node] or packet_id
                node //= 2
            self.successor[cell] = self.free(cell + 1)
            cell = self.successor[cell]
        return covered, witness


@dataclass(frozen=True, slots=True)
class SequenceTracker:
    """A bounded batch per direction. Input triples are (packet_id, uint32 seq, length)."""

    capacity: int = MAX_SEGMENTS

    def __post_init__(self) -> None:
        if type(self.capacity) is not int or not 1 <= self.capacity <= MAX_SEGMENTS:
            raise ValueError("invalid segment capacity")

    def track(self, segments: Iterable[tuple[int, int, int]]) -> Iterator[Observation]:
        # Only coordinate geometry is prepared ahead of time. No future packet
        # contributes coverage or a witness until it is visited on replay.
        spans: list[tuple[int, SequenceInterval]] = []
        stop = None
        ref = previous = high_id = None
        for pid, raw, length in segments:
            if type(pid) is not int or pid < 1 or (previous is not None and pid <= previous):
                raise ValueError("packet IDs must increase")
            previous = pid
            if type(length) is not int or not 0 <= length <= 65535:
                raise ValueError("invalid sequence consumption")
            if not length:
                continue
            if len(spans) == self.capacity:
                stop = Coverage.LIMIT, pid
                break
            if type(raw) is not int or not 0 <= raw < MOD:
                raise ValueError("expected uint32")
            start = raw if ref is None else unwrap_seq(raw, ref)
            if start is None or (ref is not None and abs(start - ref) > MAX_DISTANCE):
                stop = Coverage.AMBIGUOUS, pid
                break
            span = SequenceInterval(start, start + length)
            spans.append((pid, span))
            if ref is None or span.end > ref:
                ref, high_id = span.end, pid

        if spans:
            for observation in self._replay(spans):
                yield observation
                if observation.interval is None:
                    return
        if stop:
            kind, pid = stop
            assert high_id is not None
            yield Observation(pid, kind, None, 0, (high_id,), None)

    @staticmethod
    def _replay(spans: list[tuple[int, SequenceInterval]]) -> Iterator[Observation]:
        points = sorted({x for _, span in spans for x in (span.start, span.end)})
        tree = _Coverage(points)
        low_id, initial = spans[0]
        high_id = low_id
        low = high = frontier = initial.start
        origin = bisect_left(points, low)
        for pid, span in spans:
            if span.start - frontier > MAX_DISTANCE:
                yield Observation(pid, Coverage.AMBIGUOUS, None, 0, (high_id,), None)
                return
            prior, witness = tree.paint(span, pid)
            frontier = points[tree.free(origin)]
            if prior:
                kind = Coverage.FULL if prior == span.end - span.start else Coverage.PARTIAL
                ids = (witness,)
            elif span.start > high:
                kind, ids = Coverage.GAP, (high_id,)
            elif span.start < low:
                kind, ids = Coverage.EARLIER, (low_id,)
            elif span.end <= high:
                kind, ids = Coverage.FILL, (low_id, high_id)
            else:
                kind, ids = Coverage.ADVANCE, ()
            if span.start < low:
                low, low_id = span.start, pid
            if span.end > high:
                high, high_id = span.end, pid
            yield Observation(pid, kind, span, prior, ids, frontier)

"""Pure, per-window active UDP decisions. Only LiveSession can attest a live result."""
import base64
from dataclasses import asdict, dataclass, replace
from fractions import Fraction
from hashlib import sha256
from itertools import groupby
import json
import re

from .active_import import InvalidMeasurement, require, validate_v2
from .active_models import Measurement, MeasurementRound, MeasurementWindow, ProbeSummary, Sampling
from .schema import _reject_number, _unique

_LINKS = ("L1", "L2", "L3")
_KEYS = ("p95_ns", "timeouts/sent", "jitter_ns")
_MAX_NS = (1 << 63) - 1


def _uint(n: int, maximum: int = _MAX_NS) -> bool:
    return type(n) is int and 0 <= n <= maximum


@dataclass(frozen=True, slots=True)
class BusinessProfile:
    id: str
    version: int
    max_p95_ns: int
    max_loss_ppm: int
    max_jitter_ns: int

    def __post_init__(self) -> None:
        require(type(self.id) is str and re.fullmatch("[A-Za-z0-9_.-]{1,64}", self.id)
                and _uint(self.version) and self.version > 0 and _uint(self.max_p95_ns)
                and _uint(self.max_loss_ppm, 1_000_000) and _uint(self.max_jitter_ns), "profile")


@dataclass(frozen=True, slots=True)
class WindowPolicy:
    max_age_ns: int = 300_000_000_000
    max_start_skew_ns: int = 250_000_000

    def __post_init__(self) -> None:
        require(_uint(self.max_age_ns) and _uint(self.max_start_skew_ns, 250_000_000), "policy")


DEFAULT_PROFILE = BusinessProfile("realtime-lab", 1, 100_000_000, 10_000, 20_000_000)
DEFAULT_POLICY = WindowPolicy()


@dataclass(frozen=True, slots=True)
class LinkResult:
    link_id: str
    batch_id: str
    state: str
    reasons: tuple[str, ...]
    metrics: ProbeSummary
    evidence_ids: tuple[str, ...]
    raw_sha256: str
    released_ns: int
    finished_ns: int


@dataclass(frozen=True, slots=True)
class Decision:
    source: str
    run_id: str
    window_id: str
    as_of_ns: int
    profile: BusinessProfile
    policy: WindowPolicy
    sampling_sha256: str
    plan_sha256: str
    links: tuple[LinkResult, ...]
    comparison_scope: tuple[str, ...]
    ranks: tuple[tuple[str, ...], ...]
    # One entry per adjacent pair of distinct ranks. Each rank is a tie group.
    first_differences: tuple[str, ...]
    preferred: tuple[str, ...]
    backup: tuple[str, ...]
    reason: str
    strategy: str = "active-lexicographic-v1"
    order: tuple[str, ...] = _KEYS
    limitations: tuple[str, ...] = ("active_udp_only", "same_window_only",
                                    "qualified_only", "experimental_not_sla", "advice_only")


def _classify(s: ProbeSummary, p: BusinessProfile) -> tuple[str, tuple[str, ...]]:
    missing = []
    if s.send_errors:
        missing.append("send_error")
    if not s.sent:
        missing.append("zero_sent")
    elif not s.samples:
        missing.append("all_timeout")
    elif s.samples == 1:
        missing.append("single_sample")
    for name, value in (("p95", s.p95_ns), ("loss", s.loss_millionths), ("jitter", s.jitter_ns)):
        if value is None:
            missing.append("missing_" + name)
    exceeded = []
    if s.p95_ns is not None and s.p95_ns > p.max_p95_ns:
        exceeded.append("p95_exceeded")
    if s.sent and s.timeouts * 1_000_000 > p.max_loss_ppm * s.sent:
        exceeded.append("loss_exceeded")
    if s.jitter_ns is not None and s.jitter_ns > p.max_jitter_ns:
        exceeded.append("jitter_exceeded")
    if missing:
        return "UNKNOWN", tuple(missing + exceeded)
    if exceeded:
        return "UNQUALIFIED", tuple(exceeded)
    return "QUALIFIED", ("within_thresholds",)


def _rank(links: tuple[LinkResult, ...]) -> tuple[tuple[tuple[str, ...], ...], tuple[str, ...]]:
    def key(link: LinkResult) -> tuple:
        s = link.metrics
        return s.p95_ns, Fraction(s.timeouts, s.sent), s.jitter_ns

    qualified = (v for v in links if v.state == "QUALIFIED")
    ranks, differences = [], []
    previous = None
    for current, peers in groupby(sorted(qualified, key=key), key):
        if previous is not None:
            differences.append(next(name for name, a, b in zip(_KEYS, previous, current) if a != b))
        ranks.append(tuple(sorted(v.link_id for v in peers)))
        previous = current
    return tuple(ranks), tuple(differences)


def _check_window(window: MeasurementWindow, releases: tuple[int, ...], as_of_ns: int,
                  policy: WindowPolicy) -> None:
    require(type(window) is MeasurementWindow and type(window.slots) is tuple
            and len(window.slots) == 3 and all(type(m) is Measurement for m in window.slots),
            "incomplete_window")
    require(_uint(as_of_ns) and len(releases) == 3 and all(_uint(t) for t in releases)
            and max(releases) - min(releases) <= policy.max_start_skew_ns, "window_clock")
    first = window.slots[0]
    require(len({m.batch_id for m in window.slots}) == 3, "duplicate_batch")
    require(type(first.sampling) is Sampling and first.sampling.count == 100
            and first.sampling.timeout_ms == 200 and first.sampling.clock == "CLOCK_MONOTONIC"
            and re.fullmatch("[a-f0-9]{64}", first.plan_sha256), "configuration")
    sampling = json.dumps(asdict(first.sampling), sort_keys=True, separators=(",", ":")).encode()
    require(sha256(sampling).hexdigest() == first.sampling_sha256, "sampling_digest")
    for link, m, start in zip(_LINKS, window.slots, releases, strict=True):
        require(m.link_id == link and m.run_id == first.run_id and m.window_id == window.window_id
                and m.sampling == first.sampling and m.sampling_sha256 == first.sampling_sha256
                and m.plan_sha256 == first.plan_sha256 and m.controller_sha256 == first.controller_sha256
                and m.controller_pid == first.controller_pid and m.supervisor_pid == first.supervisor_pid
                and m.ledger_sha256 == first.ledger_sha256, "incomparable")
        end = m.client.finished_ns
        require(_uint(end) and m.client.issued_ns <= start and max(releases) < end
                and 0 <= as_of_ns - end <= policy.max_age_ns, "batch_time")


def _assess(window: MeasurementWindow, releases: tuple[int, ...], as_of_ns: int,
            profile: BusinessProfile, policy: WindowPolicy) -> Decision:
    """No authority here. Live ownership is checked at the receiving boundary."""
    require(type(profile) is BusinessProfile and type(policy) is WindowPolicy, "configuration")
    _check_window(window, releases, as_of_ns, policy)
    observations = []
    for m, start in zip(window.slots, releases, strict=True):
        state, reasons = _classify(m.summary, profile)
        prefix = f"{m.run_id}/{m.window_id}/{m.link_id}/{m.batch_id}/"
        evidence = (prefix + "summary", prefix + "config")
        observations.append(LinkResult(m.link_id, m.batch_id, state, reasons, m.summary, evidence,
                                       m.raw_sha256, start, m.client.finished_ns))
    links = tuple(observations)
    ranks, differences = _rank(links)
    scope = tuple(v.link_id for v in links if v.state == "QUALIFIED")
    states = {v.state for v in links}
    if ranks:
        reason = "partial_unknown" if "UNKNOWN" in states else "ranked"
    elif len(states) > 1:
        reason = "unknown_and_exceeded"
    else:
        reason = "insufficient_evidence" if "UNKNOWN" in states else "all_exceeded"
    first = window.slots[0]
    return Decision("offline", first.run_id, window.window_id, as_of_ns, profile, policy,
                    first.sampling_sha256, first.plan_sha256, links, scope, ranks, differences,
                    ranks[0] if ranks else (), ranks[1] if len(ranks) > 1 else (), reason)


def _context(result: MeasurementRound, window: MeasurementWindow) -> tuple[dict, int]:
    """Use gate releases (not grant issuance) and the original end of this round."""
    require(type(result) is MeasurementRound and type(window) is MeasurementWindow
            and len(result.windows) == 3 and any(window is w for w in result.windows), "window")
    raw = result.journal
    require(type(raw) is bytes and 0 < len(raw) <= 1 << 20 and raw.endswith(b"\n")
            and raw.count(b"\n") == 29 and sha256(raw).hexdigest() == result.journal_sha256,
            "journal")
    events = [json.loads(line, object_pairs_hook=_unique, parse_float=_reject_number,
                         parse_constant=_reject_number) for line in raw[:-1].split(b"\n")]
    bases = [e for e in events if e["event"] == "base"]
    samples = [e for e in events if e["event"] == "sample"]
    require(len(bases) == len(samples) == 3 and events[0]["event"] == "begin"
            and events[-1]["event"] == "end" and len({b["window"] for b in bases}) == 3
            and tuple(b["window"] for b in bases) == tuple(w.window_id for w in result.windows),
            "journal_windows")
    index = next(i for i, w in enumerate(result.windows) if w is window)
    sample = samples[index]
    require(sample["stage"] == bases[index]["stage"] == "ABC"[index]
            and len(window.slots) == 3 and all(type(m) is Measurement for m in window.slots)
            and sample["batches"] == [m.batch_id for m in window.slots]
            and events[0]["run"] == events[-1]["run"] == window.slots[0].run_id
            and all(sample["records"][f"c{i}"]["finished_ns"] == m.client.finished_ns
                    for i, m in enumerate(window.slots, 1)), "journal_binding")
    require(_uint(events[-1]["ns"]) and _uint(sample["ns"])
            and all(m.client.finished_ns <= sample["ns"] for m in window.slots)
            and sample["ns"] <= events[-1]["ns"], "journal_time")
    return sample, events[-1]["ns"]


def _releases(sample: dict) -> tuple[int, ...]:
    return tuple(sample["released"][k] for k in ("c1", "c2", "c3"))


def replay(result: MeasurementRound, window: MeasurementWindow, *,
           profile: BusinessProfile = DEFAULT_PROFILE, policy: WindowPolicy = DEFAULT_POLICY) -> Decision:
    """Offline rules only. Replaying a value never attaches session authority."""
    try:
        sample, end = _context(result, window)
        for m, encoded in zip(window.slots, sample["data"], strict=True):
            require(type(encoded) is str and 0 < len(encoded) <= 87384, "payload")
            raw = base64.b64decode(encoded, validate=True)
            require(sha256(raw).hexdigest() == m.raw_sha256 and
                    validate_v2(raw, m.run_id, m.batch_id, m.link_id, 100, 200) == (m.rows, m.summary),
                    "replay_data")
        return replace(_assess(window, _releases(sample), end, profile, policy), source="replay")
    except InvalidMeasurement:
        raise
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        raise InvalidMeasurement("invalid_archive") from None

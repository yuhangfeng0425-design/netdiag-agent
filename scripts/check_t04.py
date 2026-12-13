"""Replay the deterministic portion of the T04 report using the production CLI."""

from collections import Counter
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from t04_cases import CASES, evaluate


def replay() -> dict:
    with TemporaryDirectory() as tmp:
        cases = [evaluate(c, Path(tmp)) for c in CASES]
    # Include the scenario ID so equal local IDs in separate files cannot match.
    def observations(side: str, key: str) -> Counter:
        return Counter((c["id"], *item) for c in cases for item in c[side][key])

    expected = observations("expected", "signals")
    actual = observations("actual", "signals")
    counts = {}
    kinds = ("out_of_order_candidate", "ambiguous_overlap", "suspected_retransmission",
             "duplicate_observation_candidate", "duplicate_ack_candidate")
    for kind in (*kinds, "all"):
        def total(items: Counter) -> int:
            return sum(n for key, n in items.items() if kind == "all" or key[1] == kind)
        counts[kind] = dict(labelled=total(expected), observed=total(actual),
                            hits=total(expected & actual), false_positives=total(actual - expected),
                            misses=total(expected - actual))

    truth = observations("expected", "rtt_ns")
    measured = observations("actual", "rtt_ns")
    times = {key[:-1]: key[-1] for key in truth}
    errors = [abs(key[-1] - times[key[:-1]]) for key in measured if key[:-1] in times]
    exclusions = Counter()
    unowned = Counter()
    distinct = 0
    for case in cases:
        stats = case["statistics"]
        if stats:
            exclusions.update(stats["rtt_exclusions"])
            unowned.update(reason for _, reason in stats["unowned"])
            distinct += stats["distinct_excluded_ids"]
    return {
        "scenario_status": dict(Counter(c["status"] for c in cases)),
        "signals": counts,
        "rtt": dict(labelled=truth.total(), observed=measured.total(),
                    exact=(truth & measured).total(), matched_pairs=len(errors),
                    max_absolute_error_ns=max(errors, default=None)),
        "unowned_connection_events": dict(unowned),
        "rtt_decisions_excluded": exclusions.total(),
        "rtt_distinct_primary_packet_ids": distinct,
        "rtt_exclusion_reasons": dict(exclusions),
        "scenarios": cases,
    }


def main() -> None:
    observed = replay()
    if sys.argv[1:] == ["--observations"]:
        print(json.dumps(observed, indent=2, ensure_ascii=False))
    elif not sys.argv[1:]:
        report = json.loads((ROOT / "reports/S2_t04.json").read_text(encoding="utf-8"))
        if report["observations"] != json.loads(json.dumps(observed)):
            raise SystemExit("T04 replay differs from report")
        print("T04 replay matches", observed["scenario_status"], observed["signals"]["all"], observed["rtt"])
    else:
        raise SystemExit("usage: check_t04.py [--observations]")
    if any(c["status"] != "PASS" for c in observed["scenarios"]):
        raise SystemExit("T04 label mismatch")


if __name__ == "__main__":
    main()

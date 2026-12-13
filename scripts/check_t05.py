"""T05 evidence checks. Only explicit replay/expiry options use owned loopback."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from probe_helpers import HOST, args, ready
from probe_oracle import accept, unique

# Expected results in sequence order. O is a valid reply, T a timeout, F a send error.
CASES = {
    "I01": (500, "OOOOO"), "I02": (150, "TTT"), "I03": (300, "OOTOOTOOTO"),
    "I04": (400, "TOTO"), "I05-again": (200, "FFFF"), "I05-mixed": (200, "OFTOO"),
    "I06": (300, "OT"), "I07": (500, "O"),
}


def check_batch(case: str, item: dict) -> None:
    ms, pattern = CASES[case]
    assert (item["count"], item["timeout_ms"]) == (len(pattern), ms)
    rows, actual = accept(item["ndjson"].encode(), len(pattern), ms, item["exit"])
    codes = {"ok": "O", "timeout": "T", "send_error": "F"}
    assert "".join(codes[row["status"]] for row in rows) == pattern
    # accept recomputes from the individual rows. Report decimal fields use exact strings.
    assert json.loads(json.dumps(actual, default=str)) == item["recomputed"]
    if case == "I01":
        assert item["server_exit"] == 0 and item["server_rebound"] is True
    elif case in ("I02", "I03", "I04"):
        assert item["requests"] == len(rows) and item["client_rebound"] is True
    elif case.startswith("I05-"):
        audit = item["audit"]
        assert audit["send"] == len(rows) and audit["recv"] == pattern.count("O")
        assert audit["finish"] == audit["close"] == 1
        if case == "I05-mixed":
            assert [r["rtt_ms"] for r in rows] == [10, None, None, 30, 20]
    elif case == "I06":
        assert item["rejected"] == 8
    elif case == "I07":
        assert item["cancelled_exit"] == 3 and item["cancelled_bytes"] == 0
        assert item["client_rebound"] is True


def verify() -> None:
    """Check the recorded T05 observations offline, including both exact decimal batches."""
    path = ROOT / "reports/S3_t05.json"
    assert path.stat().st_size <= 256 * 1024
    report = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    assert (report["schema_version"], report["report_id"], report["requirement"],
            report["test"]) == (1, "S3_t05", "R08", "T05")
    builds = report["runs"]
    assert set(builds) == {"ordinary", "sanitize"}
    for build, run in builds.items():
        assert run["command"] == "make -B test-probe" + ("-sanitize" if build == "sanitize" else "")
        assert run["exit"] == 0 and run["result"] == "PASS"
        cases = run["observations"]
        assert cases.keys() == CASES.keys() | {"I05-late_error"}
        for case in CASES:
            check_batch(case, cases[case])
        hard = cases["I05-late_error"]
        assert (hard["exit"], hard["stdout_bytes"]) == (3, 0)
        audit = hard["audit"]
        assert audit["send"] == 2 and audit["recv"] == audit["close"] == 1 and audit["write"] == 0
        for case in ("I05-again", "I05-mixed", "I05-late_error"):
            assert cases[case] == builds["ordinary"]["observations"][case]
    natural = report["expiry"]
    assert natural["deadline_s"] == 45 and 44 <= natural["elapsed_s"] <= natural["supervisor_s"] == 55
    assert natural["exit"] == natural["stdout_bytes"] == 0 and natural["stop_signal"] is None
    assert all(natural[k] is True for k in ("ready_only", "reaped", "rebound"))
    print("T05 offline checks passed: two builds, 16 batches, 2 aborted runs, server expiry")


def expiry() -> None:
    """Watch the ordinary server without a stop signal. Cleanup never counts as expiry."""
    start = time.monotonic()
    child = subprocess.Popen([ROOT / "build/probe_server", *args()], start_new_session=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        port = ready(child)
        code = child.wait(timeout=max(0, 55 - (time.monotonic() - start)))
        elapsed = time.monotonic() - start
        assert child.stdout and child.stderr
        assert (code, child.stdout.read(4097), child.stderr.read(4097)) == (0, b"", b"")
        assert 44 <= elapsed <= 55, elapsed
    finally:
        try:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=2)
                    raise
        finally:
            for pipe in (child.stdout, child.stderr):
                if pipe:
                    pipe.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
        check.bind((HOST, port))
    print(json.dumps(dict(scenario="I07", deadline_s=45, supervisor_s=55,
                          elapsed_s=round(elapsed, 6), exit=code, stdout_bytes=0,
                          ready_only=True, stop_signal=None, reaped=True, rebound=True)))


def main() -> None:
    if not __debug__:
        raise SystemExit("T05 checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expiry", action="store_true", help="watch 45 s server expiry")
    mode.add_argument("--replay", action="store_true", help="rerun both integration builds")
    opts = parser.parse_args()
    if opts.expiry:
        expiry()
        return
    verify()
    if opts.replay:
        for suffix in ("", "-sanitize"):
            subprocess.run(["make", "-B", "test-probe-integration" + suffix,
                            "PYTHON=" + sys.executable], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()

"""One-shot local receiver. No command, file, endpoint or receipt input API."""
import base64
from dataclasses import asdict, fields, replace
import os
from pathlib import Path
import re
import secrets
import socket
import struct
from threading import Lock
import time

from analyzer import link_quality as quality
from analyzer.active_import import InvalidMeasurement, require, validate_v2
from analyzer.active_models import Measurement, MeasurementWindow, MeasurementRound, ProcessReceipt, Sampling
from scripts import s4_lab as lab, s4_window as matrix

# Reviewed S4.2 artifacts. A rebuild changing these bytes needs a new reviewed binding.
_SAMPLE = Sampling("babf17e902945fffec207b74b5e07b9fe08ee277d68da33b69ab3770ea83c3dc",
                   "ccf4697be35db1b64af9ac5d274435d056a7a34d02fd11a96e524cf34eeee22b")
_BASE = "3f92bc09a3c1b394e62dda4acda9f71fce40fde6d02aa49870be57703178258d"
_PROBE = "f35d308c719d112fdb0ea3181b95605f892d311001ff9a2126d9b015e5f1abd5"
_LIMIT = 16384
_FRAME = 2 << 20
_MATRIX = replace(_SAMPLE, count=100, window="ABC-3s-5s-250ms-35s-2s-44s")


def _hex(s: object, n: int = 64) -> bool:
    return type(s) is str and len(s) == n and re.fullmatch("[0-9a-f]+", s) is not None


def _positive(*values: int) -> bool:
    return all(type(v) is int and 0 < v < 2**64 for v in values)


def _same(a: object, b: object, reason: str) -> None:
    require(lab.canonical(a) == lab.canonical(b), reason)


def controller_source(window: str, batch: str, number: int = 0, ids: tuple = ()) -> bytes:
    """Reconstruct exact fixed deployment bytes. Does not execute or install them."""
    require(_hex(window, 32) and _hex(batch, 32), "binding")
    folder = Path(__file__).parent
    code = (folder / "s4_lab.py").read_bytes()
    probe = (folder / "s4_probe.py").read_bytes()
    require(lab.sha(code) == _BASE and lab.sha(probe) == _PROBE, "baseline")
    hook = probe + b"\n" + (folder / "s4_measure.py").read_bytes()
    call = ("        measure(sys.modules[__name__], sys.modules[__name__], self, book, "
            f"{window!r}, {batch!r}, {_SAMPLE.client_sha256!r}, {_SAMPLE.server_sha256!r})")
    require(type(number) is int and 0 <= number <= 3, "round")
    if number:
        require(type(ids) is tuple and len(ids) == 3 and all(
            type(w) is str and type(b) is tuple and len(b) == 3 for w, b in ids), "ids")
        tokens = [key for w, b in ids for key in (w, *b)]
        require(all(_hex(key, 32) for key in tokens)
                and len(set(tokens + [window, batch])) == 14, "collision")
        hook += b"\n" + (folder / "s4_window.py").read_bytes()
        hashes = (_SAMPLE.client_sha256, _SAMPLE.server_sha256)
        call = ("        matrix(sys.modules[__name__], self, book, d, "
                f"{number}, {ids!r}, {hashes!r})")
        code = code.replace(b"d = budget(SETUP)", b"d = budget(240)")
        code = code.replace(b"d = budget(CLEANUP)",
                            b'd = getattr(self, "_undo_deadline", None) or budget(CLEANUP)')
    else:
        require(not ids, "ids")
        code = code.replace(b"for action in book.plan.actions:", b"for action in book.plan.actions[:10]:")
    code = code.replace(b'blocked, "topology")', b'blocked, "topology")\n' + call.encode())
    return code.replace(b"class Lifecycle:", hook + b"\nclass Lifecycle:")


def _process(obj: dict, ep, proof: list, length: int) -> ProcessReceipt:
    require(type(obj) is dict and set(obj) == {f.name for f in fields(ProcessReceipt)}, "process")
    require(type(proof) is list and len(proof) == 3 and type(proof[1]) is list
            and len(proof[1]) == 2 and _positive(*proof[1], proof[2]), "interface")
    role = ep.role.value
    expected = dict(role=role, address=ep.address, port=ep.port, interface=ep.interface,
                    namespace=proof[1], ifindex=proof[2], stdout_eof=True, stderr_eof=True,
                    returncode=0, stdout_bytes=length if role == "c" else 0,
                    stderr_bytes=0 if role == "c" else len(b"READY 42001\n"))
    require(proof[0] == ep.interface, "device")
    _same({k: obj[k] for k in expected}, expected, "process_status")
    require(_positive(*(obj[k] for k in ("pid", "start_ticks", "issued_ns", "finished_ns",
                                          "stdout_pipe", "stderr_pipe", "gate_device", "gate_inode")))
            and _hex(obj["grant_sha256"]), "process_identity")
    return ProcessReceipt(**(obj | {"namespace": tuple(proof[1])}))


def _check_grant(proc: ProcessReceipt, peer: ProcessReceipt, tag: str, run: str,
                 batch: str, controller: int, boot: str, link: str = "L1", sample: Sampling = _SAMPLE) -> None:
    # Reconstruct the exact S4.2 issuance from the observed identity. The boot
    # identifier is local to this check and is never serialized in the result.
    record = ("ND42v1", tag, proc.role, link, run, batch, sample.count, sample.timeout_ms,
              proc.address, proc.port, peer.address, peer.port, boot, proc.pid, controller,
              proc.start_ticks, *proc.namespace, proc.gate_device, proc.gate_inode,
              proc.issued_ns, proc.issued_ns + 3_000_000_000)
    raw = (" ".join(map(str, record)) + "\n").encode("ascii")
    require(lab.sha(raw) == proc.grant_sha256, "grant_identity")


def _envelope(frame: bytes, window: str, batch: str, supervisor: int,
              controller_hash: str, multi: bool) -> tuple[dict, dict]:
    """Validate contents only. No session state or publishing authority."""
    x = lab.decode(frame, _FRAME if multi else _LIMIT)
    extra = {"journal", "journal_sha256"} if multi else set()
    require(type(x) is dict and set(x) == extra | {
        "supervisor", "controller_pid", "window", "batch", "tag", "files", "run", "ledger",
        "interfaces", "topology", "inspect", "pre", "post", "clean", "creates", "deletes"
    }, "envelope")
    tag = window[:12]
    require(x["window"] == window and x["batch"] == batch and x["tag"] == tag
            and _hex(x["run"], 32) and _hex(x["ledger"]) and x["clean"] is True
            and _positive(x["controller_pid"], x["supervisor"]) and x["supervisor"] == supervisor,
            "session")
    run = x["run"]
    files = x["files"]
    require(type(files) is list and len(files) == 4, "files")
    for entry, name, digest in zip(files, ("s4_lab.py", "s4_plan.py", "probe_lab_client",
                                           "probe_lab_server"),
                                   (controller_hash, lab.PLANNER, _SAMPLE.client_sha256,
                                    _SAMPLE.server_sha256), strict=True):
        require(type(entry) is list and len(entry) == 3 and entry[0] == name
                and _positive(entry[1]) and entry[2] == digest, "program")
    groups = 3 if multi else 1
    _same(x["creates"], [[i, "CONFIRMED", "exit:0"] for i in range(1, groups * 10 + 1)], "creates")
    expected = [[k, True, "exit:0"] for k in ("PAIR", "SERVER_NS", "CLIENT_NS")]
    if multi:
        expected = [[link, *row] for link in ("L3", "L2", "L1") for row in expected]
    _same(x["deletes"], expected, "deletes")
    require(type(x["pre"]) is dict and set(x["pre"]) == {
        "link show", "addr show", "-4 route show table all", "-6 route show table all",
        "-4 rule", "-6 rule"} and all(_hex(v) for v in x["pre"].values())
        and x["pre"] == x["post"], "host")
    terminal = dict(status="clean", run_id=run, phase="done", steps=10*groups, verified=3*groups,
                    issues=[], blocked={}, remaining=[])
    for key in ("topology", "inspect"):
        result = x[key]
        if multi:
            require(type(result) is dict and result.get("eof") == [True, True]
                    and result.get("failure") == "", "outer")
            _same(result["eof"], [True, True], "outer_eof")
            result = {k: v for k, v in result.items() if k not in ("eof", "failure")}
        require(type(result) is dict and set(result) == {"rc", "stdout", "stderr", "elapsed_ns"}
                and type(result["rc"]) is int and result["rc"] == 0 and result["stderr"] == ""
                and _positive(result["elapsed_ns"]) and type(result["stdout"]) is str, key)
    _same(x["inspect"]["stdout"], lab.canonical(dict(terminal, status="inspected",
                                                      observation=[])).decode() + "\n", "inspect")
    return x, terminal


def _validate(frame: bytes, window: str, batch: str, supervisor: int,
              controller_hash: str, opened: int) -> Measurement:
    """Content validation alone cannot authorize a measurement."""
    x, terminal = _envelope(frame, window, batch, supervisor, controller_hash, False)
    tag, run = x["tag"], x["run"]
    parts = x["topology"]["stdout"].encode("ascii").split(b"\n")
    require(len(parts) == 3 and parts[2] == b"" and parts[1] == lab.canonical(terminal), "terminal")
    event = lab.decode(parts[0], 4095)
    require(type(event) is dict and set(event) == {
        "run", "window", "batch", "link", "count", "timeout_ms", "controller", "client",
        "server", "ready", "data", "queue"}, "event")
    fixed = dict(run=run, window=window, batch=batch, link="L1", count=_SAMPLE.count,
                 timeout_ms=_SAMPLE.timeout_ms, controller=x["controller_pid"],
                 ready="READY 42001\n", queue="noqueue")
    _same({k: event[k] for k in fixed}, fixed, "event_binding")
    require(type(event["data"]) is str, "payload")
    raw = base64.b64decode(event["data"], validate=True)
    require(base64.b64encode(raw).decode() == event["data"], "encoding")
    plan = lab.p.plan_topology(tag, lab.CLEAR)
    client, server = lab.endpoints(plan, lab.p.Link.L1)
    require(type(x["interfaces"]) is list and len(x["interfaces"]) == 2, "interfaces")
    c = _process(event["client"], client, x["interfaces"][0], len(raw))
    s = _process(event["server"], server, x["interfaces"][1], len(raw))
    require(len({c.pid, s.pid, supervisor, x["controller_pid"]}) == 4
            and len({c.stdout_pipe, c.stderr_pipe, s.stdout_pipe, s.stderr_pipe}) == 4
            and c.namespace != s.namespace and c.grant_sha256 != s.grant_sha256
            and opened <= s.issued_ns <= c.issued_ns <= c.finished_ns <= s.finished_ns
            <= time.monotonic_ns() and s.finished_ns - s.issued_ns <= 14_000_000_000,
            "lifecycle")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    _check_grant(c, s, tag, run, batch, x["controller_pid"], boot)
    _check_grant(s, c, tag, run, batch, x["controller_pid"], boot)
    rows, summary = validate_v2(raw, run, batch, "L1", _SAMPLE.count, _SAMPLE.timeout_ms)
    sampling = lab.sha(lab.canonical(asdict(_SAMPLE)))
    config = dict(version=1, slots=["L1", None, None], scenario="normal", seed=None,
                  queue="noqueue", sampling=sampling, endpoints=[
                      [ep.address, ep.port, ep.interface] for ep in (client, server)])
    return Measurement(run, window, "L1", batch, _SAMPLE, sampling, lab.sha(lab.canonical(config)),
                       controller_hash, x["controller_pid"], supervisor, x["ledger"], "noqueue",
                       c, s, rows, summary, lab.sha(raw))


def _read_frame(conn: socket.socket, deadline: lab.Deadline, limit: int = _LIMIT) -> tuple[int, bytes]:
    # Linux authenticates the process at connect time. No caller-supplied UID.
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(pid > 1 and uid == gid == 0, "peer")
    buf = bytearray()
    while True:
        conn.settimeout(deadline.left())
        part = conn.recv(min(8192, limit + 9 - len(buf)))
        if not part:
            break
        buf.extend(part)
        require(len(buf) <= limit + 8, "frame_limit")
    require(len(buf) > 8 and buf[:4] == b"ND43"
            and int.from_bytes(buf[4:8], "big") == len(buf) - 8, "frame")
    return pid, bytes(buf[8:])


class LiveSession:
    """Register before fixed installation. A single attempt consumes the receiver."""

    def __init__(self, number: int = 0) -> None:
        require(os.getuid() == os.geteuid() != 0, "user")
        self._owner = os.getpid()
        self._opened = time.monotonic_ns()
        self._deadline = lab.budget(450 if number else 420)
        self._window, self._batch = secrets.token_hex(16), secrets.token_hex(16)
        self._number = number
        self._ids = tuple((secrets.token_hex(16), tuple(secrets.token_hex(16) for _ in range(3)))
                          for _ in range(3)) if number else ()
        self._controller = lab.sha(controller_source(self._window, self._batch, number, self._ids))
        self.receipt = b""
        self._published: MeasurementWindow | MeasurementRound | None = None
        self.__publication: tuple[MeasurementRound, int] | None = None
        self._once = Lock()
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._listener.bind("\0netdiag.s43." + self._window)
            self._listener.listen(1)
        except BaseException:
            self.close()
            raise

    @property
    def binding(self) -> tuple[str, str, str]:
        return self._window, self._batch, self._controller

    @property
    def ids(self) -> tuple:
        return self._ids

    def close(self) -> None:
        self._listener.close()

    def receive(self) -> MeasurementWindow | MeasurementRound:
        require(os.getpid() == self._owner and self._once.acquire(blocking=False), "consumed")
        try:
            self._listener.settimeout(self._deadline.left())
            conn, _ = self._listener.accept()
            with conn:
                pid, frame = (_read_frame(conn, self._deadline, _FRAME) if self._number
                              else _read_frame(conn, self._deadline))
            self.receipt = frame
            args = (frame, self._window, self._batch, pid, self._controller, self._opened)
            if self._number:
                published = _validate_round(*args, self._number, self._ids)
            else:
                published = MeasurementWindow(self._window, (_validate(*args), None, None))
            self._deadline.left()
            if type(published) is MeasurementRound:
                self.__publication = (published, time.monotonic_ns())
            self._published = published
            return self._published
        except InvalidMeasurement:
            raise
        except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, lab.Blocked):
            raise InvalidMeasurement("transport_or_receipt") from None
        finally:
            self.close()

    def owns(self, value: Measurement) -> bool:
        if os.getpid() != self._owner or self._published is None or not isinstance(value, Measurement):
            return False
        windows = (self._published.windows if isinstance(self._published, MeasurementRound)
                   else (self._published,))
        return any(slot is value for window in windows for slot in window.slots)

    def evaluate(self, window: MeasurementWindow, *, as_of_ns: int,
                 profile: quality.BusinessProfile = quality.DEFAULT_PROFILE,
                 policy: quality.WindowPolicy = quality.DEFAULT_POLICY) -> quality.Decision:
        """Only an intact window from this receiver's successful publication."""
        require(type(self) is LiveSession and os.getpid() == self._owner
                and self.__publication is not None, "no_publication")
        result, published_ns = self.__publication
        require(result is self._published and type(window) is MeasurementWindow
                and any(window is w for w in result.windows)
                and all(self.owns(m) for m in window.slots), "foreign_window")
        now = time.monotonic_ns()
        require(type(as_of_ns) is int and published_ns <= as_of_ns <= now, "as_of")
        sample, end = quality._context(result, window)
        decision = quality._assess(window, quality._releases(sample), as_of_ns, profile, policy)
        # An old as_of cannot extend the live lifetime of a published batch.
        require(end <= published_ns and all(now - v.finished_ns <= policy.max_age_ns
                                            for v in decision.links), "expired")
        return replace(decision, source="live")


def _timing(sample: dict, lower: int, upper: int) -> None:
    start, ready, stop, end = (sample[k] for k in ("started", "ready", "stopping", "finished"))
    ns = 1_000_000_000
    require(_positive(start, ready, stop, end) and lower <= start <= ready <= stop <= end <= upper
            and ready-start <= 3*ns and end-stop <= 2*ns and end-start <= 44*ns, "clock")
    records, release = sample["records"], sample["released"]
    roles = {"s1", "s2", "s3", "c1", "c2", "c3"}
    require(type(records) is type(release) is dict and set(records) == set(release) == roles
            and _positive(*release.values()), "release")
    for key, record in records.items():
        issued, finished = record["issued_ns"], record["finished_ns"]
        require(_positive(issued, finished), "time")
        if key.startswith("s"):
            require(start <= issued <= release[key] <= ready and stop <= finished <= end, "server")
        else:
            require(ready <= issued <= release[key] <= start + 5*ns
                    and release[key] <= finished <= min(stop, start + 40*ns, release[key] + 35*ns),
                    "client")
    starts = [release[k] for k in ("c1", "c2", "c3")]
    require(max(starts) - min(starts) <= 250_000_000
            and max(starts) < min(records[k]["finished_ns"] for k in ("c1", "c2", "c3")), "overlap")


def _queue_pair(pair: list, profile: str) -> tuple:
    require(type(pair) is list and len(pair) == 2, "pair")
    matrix.queue_counters(pair[0], "plain")
    return matrix.queue_counters(pair[1], profile)


def _snapshot(queues: list, profiles: tuple) -> list:
    require(type(queues) is list and len(queues) == 3, "queues")
    return [_queue_pair(pair, kind) for pair, kind in zip(queues, profiles, strict=True)]


def _events(raw: bytes, x: dict, number: int, ids: tuple, opened: int, plan) -> list:
    require(0 < len(raw) <= matrix.ROUND_LIMIT and raw.endswith(b"\n")
            and raw.count(b"\n") == 29 and lab.sha(raw) == x["journal_sha256"], "journal")
    lines = iter(raw[:-1].split(b"\n"))
    previous = opened
    now = time.monotonic_ns()

    def take(name: str, keys: tuple = (), **fixed) -> dict:
        nonlocal previous
        line = next(lines)
        row = lab.decode(line, matrix.EVENT_LIMIT - 1)
        expected = dict(event=name, **fixed)
        require(type(row) is dict and set(row) == set(expected) | set(keys) | {"ns"}
                and lab.canonical(row) == line and _positive(row["ns"])
                and previous <= row["ns"] <= now, "event")
        _same({k: row[k] for k in expected}, expected, "event_binding")
        previous = row["ns"]
        return row

    def snapshot(name: str, stage: str, profiles: tuple) -> list:
        values = take(name, ("queues",), stage=stage)["queues"]
        _snapshot(values, profiles)
        return values

    def mutation(action: str, i: int, stage: str, kind: str, left: list, right: list) -> None:
        args = dict(stage=stage, link=f"L{i+1}", device=plan.endpoints[2*i+1].interface, kind=kind)
        for name, pair in ((action, left), (action + "_ok", right)):
            event = take(name, ("queues",), **args)
            _same(event["queues"], pair, "readback")

    first = take("begin", run=x["run"], controller=x["controller_pid"], number=number,
                 seed="unsupported", count=100, timeout_ms=200)["ns"]
    windows = []
    plain = matrix.PROFILES["A"]
    for stage, (window, batches) in zip(matrix.PROFILES, ids, strict=True):
        profiles = matrix.PROFILES[stage]
        base = take("base", ("queues",), stage=stage, window=window)["queues"]
        _snapshot(base, plain)
        changes = [(i, kind) for i, kind in enumerate(profiles) if kind != "plain"]
        # Both mutation receipts must agree with the surrounding inventories.
        added = [take(name, ("queues",), stage=stage, link=f"L{i+1}",
                      device=plan.endpoints[2*i+1].interface, kind=kind)["queues"]
                 for i, kind in changes for name in ("add", "add_ok")]
        before = snapshot("before", stage, profiles)
        _same(added, [pair for i, _ in changes for pair in (base[i], before[i])], "add")
        lower = previous
        sample = take("sample", ("started", "ready", "stopping", "finished", "released",
                                 "records", "data"), stage=stage, batches=batches,
                      ready_lines=[f"READY 4200{i}\n" for i in (1, 2, 3)])
        _timing(sample, lower, previous)
        after = snapshot("after", stage, profiles)
        for i, kind in reversed(changes):
            a, b, drops = _queue_pair(before[i], kind)
            aa, bb, dd = _queue_pair(after[i], kind)
            require(aa >= a and bb >= b and dd >= drops, "counter_reset")
            mutation("del", i, stage, kind, after[i], base[i])
        restored = snapshot("restored", stage, plain)
        _same(restored, base, "restore")
        windows.append(sample)
    last = take("end", run=x["run"])["ns"]
    require(last-first <= 240_000_000_000 and next(lines, None) is None, "duration")
    return windows


def _validate_round(frame: bytes, window: str, batch: str, supervisor: int,
                    controller_hash: str, opened: int, number: int, ids: tuple) -> MeasurementRound:
    """No partial publication. Validate the entire sealed transcript first."""
    x, terminal = _envelope(frame, window, batch, supervisor, controller_hash, True)
    _same(x["topology"]["stdout"], lab.canonical(terminal).decode() + "\n", "terminal")
    require(x["topology"]["elapsed_ns"] <= 360_000_000_000
            and x["inspect"]["elapsed_ns"] <= 45_000_000_000, "outer_time")
    require(type(x["interfaces"]) is list and len(x["interfaces"]) == 6
            and type(x["journal"]) is str, "inventory")
    journal = x["journal"].encode("ascii")
    plan = lab.p.plan_topology(x["tag"], lab.CLEAR)
    for i, link in enumerate(lab.p.Link):
        pair = lab._unpack(x["interfaces"][2*i:2*i+2])
        require(type(pair) is lab.p.Pair, "veth")
        lab.p._pair(pair, lab.endpoints(plan, link), pair.client.namespace, pair.server.namespace)
    samples = _events(journal, x, number, ids, opened, plan)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    sampling = lab.sha(lab.canonical(asdict(_MATRIX)))
    windows, pipes, namespaces = [], set(), set()
    pids = {supervisor, x["controller_pid"]}
    require(len(pids) == 2, "owners")
    for stage, sample, (wid, batches) in zip(matrix.PROFILES, samples, ids, strict=True):
        data = sample["data"]
        require(type(data) is list and len(data) == 3, "links")
        profiles = matrix.PROFILES[stage]
        config = dict(version=2, number=number, run=x["run"], stage=stage, window=wid,
                      profiles=profiles, seed="unsupported", sampling=sampling,
                      options=[matrix.NETEM.get(kind) for kind in profiles], limit=1000, handle="41:",
                      interfaces=x["interfaces"], direction="server-egress",
                      endpoints=[[ep.address, ep.port, ep.interface] for ep in plan.endpoints])
        digest = lab.sha(lab.canonical(config))
        slots = []
        for i, link in enumerate(lab.p.Link):
            batch_id = batches[i]
            require(type(data[i]) is str and 0 < len(data[i]) <= 87384, "payload")
            raw = base64.b64decode(data[i], validate=True)
            require(base64.b64encode(raw).decode() == data[i], "base64")
            client, server = lab.endpoints(plan, link)
            c = _process(sample["records"][f"c{i+1}"], client, x["interfaces"][2*i][:3], len(raw))
            s = _process(sample["records"][f"s{i+1}"], server, x["interfaces"][2*i+1][:3], len(raw))
            for proc, peer in ((c, s), (s, c)):
                tag = lab.sha((batch_id + proc.role).encode("ascii"))[:12]
                _check_grant(proc, peer, tag, x["run"], batch_id, x["controller_pid"], boot,
                             link.name, _MATRIX)
                require(proc.pid not in pids, "pid")
                pids.add(proc.pid)
                namespaces.add(proc.namespace)
                for pipe in (proc.stdout_pipe, proc.stderr_pipe, proc.gate_inode):
                    require(pipe not in pipes, "pipe")
                    pipes.add(pipe)
            rows, summary = validate_v2(raw, x["run"], batch_id, link.name, 100, 200)
            slots.append(Measurement(x["run"], wid, link.name, batch_id, _MATRIX, sampling,
                         digest, controller_hash, x["controller_pid"], supervisor, x["ledger"],
                         profiles[i], c, s, rows, summary, lab.sha(raw)))
        windows.append(MeasurementWindow(wid, tuple(slots)))
    require(len(namespaces) == 6, "namespaces")
    return MeasurementRound(number, tuple(windows), journal, x["journal_sha256"])

"""One-shot local receiver. No command, file, endpoint or receipt input API."""
import base64
from dataclasses import asdict, fields
import os
from pathlib import Path
import re
import secrets
import socket
import struct
from threading import Lock
import time

from analyzer.active_import import InvalidMeasurement, require, validate_v2
from analyzer.active_models import Measurement, MeasurementWindow, ProcessReceipt, Sampling
from scripts import s4_lab as lab

# Reviewed S4.2 artifacts. A rebuild changing these bytes needs a new reviewed binding.
_SAMPLE = Sampling("babf17e902945fffec207b74b5e07b9fe08ee277d68da33b69ab3770ea83c3dc",
                   "ccf4697be35db1b64af9ac5d274435d056a7a34d02fd11a96e524cf34eeee22b")
_BASE = "3f92bc09a3c1b394e62dda4acda9f71fce40fde6d02aa49870be57703178258d"
_PROBE = "d949e6c157a7b1263fd1e360da1d53289acb5af329a14e82666655d877743672"
_LIMIT = 16384


def _hex(s: object, n: int = 64) -> bool:
    return type(s) is str and len(s) == n and re.fullmatch("[0-9a-f]+", s) is not None


def _positive(*values: int) -> bool:
    return all(type(v) is int and 0 < v < 2**64 for v in values)


def _same(a: object, b: object, reason: str) -> None:
    require(lab.canonical(a) == lab.canonical(b), reason)


def controller_source(window: str, batch: str) -> bytes:
    """Reconstruct exact single-link deployment bytes. Does not execute or install them."""
    require(_hex(window, 32) and _hex(batch, 32), "binding")
    folder = Path(__file__).parent
    code = (folder / "s4_lab.py").read_bytes()
    probe = (folder / "s4_probe.py").read_bytes()
    require(lab.sha(code) == _BASE and lab.sha(probe) == _PROBE, "baseline")
    # Only this sealed deployment uses the waitable-owner cleanup callback.
    old = b"stack.callback(_reap, lab, child)"
    require(probe.count(old) == 1, "reap_binding")
    probe = probe.replace(old, b"stack.callback(_abort, lab, child)")
    hook = probe + b"\n" + (folder / "s4_measure.py").read_bytes()
    call = ("        measure(sys.modules[__name__], sys.modules[__name__], self, book, "
            f"{window!r}, {batch!r}, {_SAMPLE.client_sha256!r}, {_SAMPLE.server_sha256!r})")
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
                 batch: str, controller: int, boot: str) -> None:
    # Reconstruct the exact S4.2 issuance from the observed identity. The boot
    # identifier is local to this check and is never serialized in the result.
    record = ("ND42v1", tag, proc.role, "L1", run, batch, _SAMPLE.count, _SAMPLE.timeout_ms,
              proc.address, proc.port, peer.address, peer.port, boot, proc.pid, controller,
              proc.start_ticks, *proc.namespace, proc.gate_device, proc.gate_inode,
              proc.issued_ns, proc.issued_ns + 3_000_000_000)
    raw = (" ".join(map(str, record)) + "\n").encode("ascii")
    require(lab.sha(raw) == proc.grant_sha256, "grant_identity")


def _validate(frame: bytes, window: str, batch: str, supervisor: int,
              controller_hash: str, opened: int) -> Measurement:
    """Validate contents only. No session state or publishing authority."""
    x = lab.decode(frame, _LIMIT)
    require(type(x) is dict and set(x) == {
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
    _same(x["creates"], [[i, "CONFIRMED", "exit:0"] for i in range(1, 11)], "creates")
    _same(x["deletes"], [[k, True, "exit:0"] for k in ("PAIR", "SERVER_NS", "CLIENT_NS")],
          "deletes")
    require(type(x["pre"]) is dict and set(x["pre"]) == {
        "link show", "addr show", "-4 route show table all", "-6 route show table all",
        "-4 rule", "-6 rule"} and all(_hex(v) for v in x["pre"].values())
        and x["pre"] == x["post"], "host")
    terminal = dict(status="clean", run_id=run, phase="done", steps=10, verified=3,
                    issues=[], blocked={}, remaining=[])
    for key in ("topology", "inspect"):
        result = x[key]
        require(type(result) is dict and set(result) == {"rc", "stdout", "stderr", "elapsed_ns"}
                and type(result["rc"]) is int and result["rc"] == 0 and result["stderr"] == ""
                and _positive(result["elapsed_ns"]) and type(result["stdout"]) is str, key)
    _same(x["inspect"]["stdout"], lab.canonical(dict(terminal, status="inspected",
                                                      observation=[])).decode() + "\n", "inspect")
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


def _read_frame(conn: socket.socket, deadline: lab.Deadline) -> tuple[int, bytes]:
    # Linux authenticates the process at connect time. No caller-supplied UID.
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(pid > 1 and uid == gid == 0, "peer")
    buf = bytearray()
    while True:
        conn.settimeout(deadline.left())
        part = conn.recv(min(8192, _LIMIT + 9 - len(buf)))
        if not part:
            break
        buf.extend(part)
        require(len(buf) <= _LIMIT + 8, "frame_limit")
    require(len(buf) > 8 and buf[:4] == b"ND43"
            and int.from_bytes(buf[4:8], "big") == len(buf) - 8, "frame")
    return pid, bytes(buf[8:])


class LiveSession:
    """Register before fixed installation. A single attempt consumes the receiver."""

    def __init__(self) -> None:
        require(os.getuid() == os.geteuid() != 0, "user")
        self._owner = os.getpid()
        self._opened = time.monotonic_ns()
        self._deadline = lab.budget(420)
        self._window, self._batch = secrets.token_hex(16), secrets.token_hex(16)
        self._controller = lab.sha(controller_source(self._window, self._batch))
        self._published: MeasurementWindow | None = None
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

    def close(self) -> None:
        self._listener.close()

    def receive(self) -> MeasurementWindow:
        require(os.getpid() == self._owner and self._once.acquire(blocking=False), "consumed")
        try:
            self._listener.settimeout(self._deadline.left())
            conn, _ = self._listener.accept()
            with conn:
                pid, frame = _read_frame(conn, self._deadline)
            value = _validate(frame, self._window, self._batch, pid, self._controller, self._opened)
            self._deadline.left()
            self._published = MeasurementWindow(self._window, (value, None, None))
            return self._published
        except InvalidMeasurement:
            raise
        except (OSError, ValueError, TypeError, KeyError, RecursionError, lab.Blocked):
            raise InvalidMeasurement("transport_or_receipt") from None
        finally:
            self.close()

    def owns(self, value: Measurement) -> bool:
        return (os.getpid() == self._owner and self._published is not None
                and self._published.slots[0] is value)

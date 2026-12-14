"""S4 topology lifecycle. Only the sealed, isolated CLI may enter Linux mode.

The state machine uses explicit adapters. No probe, shaping, or arbitrary
command mode. All mutation decisions require a new observation and the journal.
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Protocol

PLANNER = "568dabd01aeeecc394b2fabb243044a95334aa6a87d12f170cb49145b70d3cef"
LIMIT = 65536
MAX_BOOK = 131072
SETUP, INSPECT, CLEANUP = 180, 45, 120
IP, TC = "/usr/sbin/ip", "/usr/sbin/tc"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
MODES = ("topology", "inspect", "recover")


class Blocked(Exception):
    """A missing fact is never evidence of absence."""


def need(ok: bool, reason: str = "invalid") -> None:
    if not ok:
        raise Blocked(reason)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def secure(st: os.stat_result, mode: int, directory: bool = False) -> None:
    need(st.st_uid == 0 and st.st_gid == 0 and stat.S_IMODE(st.st_mode) == mode
         and (stat.S_ISDIR(st.st_mode) if directory else
              stat.S_ISREG(st.st_mode) and st.st_nlink == 1), "permissions")


def report(fd: int, payload: bytes) -> bool:
    """One bounded write on startup rejection or after cleanup."""
    if not 0 < len(payload) <= 4096:
        return False
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        try:
            return os.write(fd, payload) == len(payload)
        finally:
            fcntl.fcntl(fd, fcntl.F_SETFL, flags)
    except OSError:
        return False


def check_directory(directory: Path | int) -> None:
    # Inspect names only. Never open a stranded temporary file, even if
    # apparently valid. This also catches FIFOs and dangling symlinks.
    names = set(os.listdir(directory))
    need(".next" not in names, "ledger_residue.next")
    need(names <= {"s4_lab.py", "s4_plan.py", "lock", "ledger"}, "unexpected_residue")


def _deployment() -> tuple[Path, str]:
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
         and sys.executable == "/usr/bin/python3" and os.getuid() == os.geteuid() == 0
         and len(sys.argv) == 2 and sys.argv[1] in MODES, "entry")
    script = Path(__file__)
    folder = script.parent
    need(script.name == "s4_lab.py" and folder.parent == Path("/run")
         and re.fullmatch(r"nd4\.[a-zA-Z0-9]{12}", folder.name) is not None, "installation")
    trusted = os.lstat("/run")
    need(stat.S_ISDIR(trusted.st_mode) and trusted.st_uid == 0 and not trusted.st_mode & 0o022)
    secure(folder.lstat(), 0o700, True)
    check_directory(folder)
    for name in ("s4_lab.py", "s4_plan.py"):
        secure((folder / name).lstat(), 0o400)
    need(sha((folder / "s4_plan.py").read_bytes()) == PLANNER, "planner_hash")
    # The operator checks the controller against an out-of-band digest before
    # execution. Bind subsequent runs to the same bytes via the ledger.
    return folder, sha(script.read_bytes())


if __name__ == "__main__":
    try:
        directory, version = _deployment()
    except (OSError, Blocked) as exc:
        issue = str(exc) if isinstance(exc, Blocked) else "installation"
        report(2, json.dumps(dict(status="blocked", issues=[issue])).encode() + b"\n")
        raise SystemExit(2) from None
    sys.path.insert(0, str(directory))
    import s4_plan as p
    sys.path.pop(0)
else:
    from scripts import s4_plan as p


CLEAR = p.Conflicts((), (), (), ())
PAIR, SERVER, CLIENT = p.Removal.PAIR, p.Removal.SERVER_NS, p.Removal.CLIENT_NS


def canonical(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")


def decode(data: bytes, limit: int = LIMIT) -> object:
    def unique(items: list[tuple[str, object]]) -> dict:
        result = dict(items)
        need(len(items) == len(result), "duplicate_key")
        return result

    def invalid(_: str) -> None:
        raise Blocked("number")

    need(type(data) is bytes and 0 < len(data) <= limit, "length")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=invalid, parse_float=invalid)
    except (ValueError, RecursionError) as exc:
        raise Blocked("json") from exc


@dataclass(frozen=True, slots=True)
class Deadline:
    end: float

    def left(self) -> float:
        left = self.end - time.monotonic()
        need(left > 0, "timeout")
        return left


@dataclass(frozen=True, slots=True)
class Result:
    status: str
    out: bytes = b""
    err: bytes = b""


def supervise(child: subprocess.Popen, deadline: Deadline) -> Result:
    """Only owned new-session children. Keep the group leader waitable until kill."""
    out, err = bytearray(), bytearray()
    failure = ""
    try:
        with selectors.DefaultSelector() as poll:
            for stream, sink in ((child.stdout, out), (child.stderr, err)):
                os.set_blocking(stream.fileno(), False)
                poll.register(stream, selectors.EVENT_READ, sink)
            while poll.get_map():
                for key, _ in poll.select(deadline.left()):
                    deadline.left()
                    sink = key.data
                    try:
                        chunk = os.read(key.fd, min(8192, LIMIT + 1 - len(sink)))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        poll.unregister(key.fd)
                    elif len(chunk) + len(sink) > LIMIT:
                        raise Blocked("stdout_limit" if sink is out else "stderr_limit")
                    else:
                        sink.extend(chunk)
            while not os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                time.sleep(min(0.005, deadline.left()))
            deadline.left()
    except Blocked as exc:
        failure = str(exc)
    except OSError:
        failure = "pipe_error"
    finally:
        # Do not signal a recycled process group after loss of wait ownership.
        try:
            os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            failure = "reap_failed"
        for stream in (child.stdout, child.stderr):
            try:
                stream.close()
            except OSError:
                failure = "pipe_error"
        try:
            code = child.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            return Result("reap_failed")
    return Result(failure or f"exit:{code}", bytes(out), bytes(err))


@dataclass(frozen=True, slots=True)
class Erasure:
    link: p.Link
    target: p.Removal
    result: str
    verified: bool


@dataclass(frozen=True, slots=True)
class Ledger:
    run_id: str
    controller: str
    baseline: str
    journal: p.Journal
    results: tuple[str, ...] = ()
    deletes: tuple[Erasure, ...] = ()
    phase: str = "setup"
    issues: tuple[str, ...] = ()

    @property
    def plan(self) -> p.TopologyPlan:
        return p.plan_topology(self.journal.tag, CLEAR)

    def observed_prefix(self) -> Ledger:
        """Only a durable pre-dispatch cancellation leaves the prefix unchanged."""
        if self.results[-1:] != ("not_dispatched",):
            return self
        last = self.journal.entries[-1]
        need(last.outcome is p.Outcome.INTENT and last.receipt is None, "cancellation")
        return _updated(self, self.journal.entries[:-1], self.results[:-1])

    def pair(self, link: p.Link) -> p.Pair | None:
        for item in reversed(self.journal.entries):
            if item.step.link is link and type(item.receipt) is p.Pair:
                return item.receipt
        return None

    def namespace(self, link: p.Link, role: p.Role) -> p.NamespaceId | None:
        for item in self.journal.entries:
            if item.step == p.Step(link, p.Operation.CREATE_NS, role):
                return item.receipt
        return None

    def targets(self, link: p.Link) -> tuple[p.Removal, ...]:
        return tuple(k for k, identity in ((PAIR, self.pair(link)),
                     (SERVER, self.namespace(link, p.Role.SERVER)),
                     (CLIENT, self.namespace(link, p.Role.CLIENT))) if identity is not None)


def _ns(ns: p.NamespaceId) -> list[int]:
    return [ns.device, ns.inode]


def _proof(identity: p.NamespaceId | p.Pair | None) -> object:
    if identity is None:
        return None
    if type(identity) is p.NamespaceId:
        return _ns(identity)
    return [[v.name, _ns(v.namespace), v.ifindex, v.mac, _ns(v.peer_namespace), v.iflink]
            for v in (identity.client, identity.server)]


def _unpack(value: object) -> p.NamespaceId | p.Pair | None:
    if value is None:
        return None
    need(type(value) is list and len(value) == 2, "receipt")
    if type(value[0]) is int:
        return p.NamespaceId(*value)
    ends = []
    for record in value:
        need(type(record) is list and len(record) == 6, "endpoint")
        name, ns, idx, mac, peer, iflink = record
        ends.append(p.Veth(name, p.NamespaceId(*ns), idx, mac, p.NamespaceId(*peer), iflink))
    return p.Pair(*ends)


def encode(book: Ledger) -> bytes:
    j = book.journal
    entries = [{"seq": i, "step": [e.step.link.name, e.step.operation.name, e.step.role.name],
                "state": e.outcome.name, "proof": _proof(e.receipt), "result": result}
               for i, (e, result) in enumerate(zip(j.entries, book.results, strict=True), 1)]
    deletes = [{"seq": i, "link": d.link.name, "target": d.target.name,
                "result": d.result, "verified": d.verified}
               for i, d in enumerate(book.deletes, 1)]
    obj = dict(schema=1, run_id=book.run_id, tag=j.tag, boot=j.boot_id, host=_ns(j.host),
               planner=PLANNER, controller=book.controller, baseline=book.baseline,
               creates=entries, deletes=deletes, phase=book.phase, issues=book.issues)
    return canonical({"data": obj, "sha256": sha(canonical(obj))})


def _status(value: str) -> bool:
    return type(value) is str and (value in ("pending", "timeout", "stdout_limit",
        "stderr_limit", "spawn_failed", "pipe_error", "reap_failed", "unexpected_output",
        "precondition") or (re.fullmatch(r"exit:-?[0-9]{1,3}", value) is not None
                            and -64 <= int(value[5:]) <= 255 and value == f"exit:{int(value[5:])}"))


def restore(data: bytes, tag: str, controller: str) -> Ledger:
    """Exact canonical round trip rejects extra fields, bool-as-int and mutations."""
    try:
        obj = decode(data, MAX_BOOK)["data"]
        plan = p.plan_topology(tag, CLEAR)
        need(obj["tag"] == tag and obj["controller"] == controller)
        for key, size in (("controller", 64), ("baseline", 64), ("run_id", 32)):
            need(re.fullmatch("[0-9a-f]{%d}" % size, obj[key]) is not None)
        need(obj["phase"] in ("setup", "cleaning", "blocked", "done"))
        need(type(obj["issues"]) is list and len(obj["issues"]) <= 64)
        for issue in obj["issues"]:
            need(re.fullmatch("[A-Za-z0-9_:.-]{1,120}", issue) is not None)
        need(type(obj["creates"]) is list and len(obj["creates"]) <= 30)
        entries, results = [], []
        for action, item in zip(plan.actions, obj["creates"]):
            outcome = p.Outcome[item["state"]]
            result = item["result"]
            need((_status(result) or result == "not_dispatched")
                 and (outcome is p.Outcome.INTENT or result == "exit:0"))
            entries.append(p.Entry(action.step, outcome, _unpack(item["proof"])))
            results.append(result)
        j = p.Journal(tag, obj["boot"], p.NamespaceId(*obj["host"]), tuple(entries))
        # Reuse the accepted planner's journal validation, never its synthetic plan.
        unknown = tuple(p.View(ep.namespace, p.Presence.UNKNOWN, None, (), ()) for ep in plan.endpoints)
        p.plan_rollback(j, p.Snapshot(j.boot_id, j.host, CLEAR, unknown))
        book = Ledger(obj["run_id"], controller, obj["baseline"], j, tuple(results),
                      phase=obj["phase"], issues=tuple(obj["issues"]))
        deletions = obj["deletes"]
        need(type(deletions) is list and len(deletions) <= 64)
        need(book.phase != "setup" or not deletions)
        confirmed = set()
        pending = {e.step.link for e in book.observed_prefix().journal.entries
                   if e.outcome is p.Outcome.INTENT}
        for item in deletions:
            d = Erasure(p.Link[item["link"]], p.Removal[item["target"]],
                        item["result"], item["verified"])
            need(type(d.verified) is bool and _status(d.result))
            remaining = [t for t in book.targets(d.link) if (d.link, t) not in confirmed]
            need(d.link not in pending and remaining and remaining[0] is d.target)
            if d.verified:
                need(d.result not in ("pending", "precondition", "spawn_failed", "reap_failed"))
                confirmed.add((d.link, d.target))
            book = replace(book, deletes=book.deletes + (d,))
        if book.phase == "done":
            need(not pending and all((link, t) in confirmed for link in p.Link for t in book.targets(link)))
        need(encode(book) == data, "noncanonical")
        return book
    except (KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError) as exc:
        raise Blocked("ledger") from exc


class Store:
    """Pinned deployment directory. Never follow symlinks or overwrite an old run."""

    def __init__(self, directory_fd: int, tag: str, controller: str, mode: str):
        need(mode in MODES)
        secure(os.fstat(directory_fd), 0o700, True)
        self.fd, self.tag, self.controller = directory_fd, tag, controller
        self.readonly = mode == "inspect"
        self.first = mode == "topology"
        if self.first:
            check_directory(self.fd)
            need(set(os.listdir(self.fd)) == {"s4_lab.py", "s4_plan.py"}, "directory_conflict")
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR if self.first else os.O_RDONLY
        self.lock = self._open("lock", flags)
        try:
            fcntl.flock(self.lock, (fcntl.LOCK_SH if self.readonly else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            if self.first:
                os.fsync(self.fd)
        except BaseException:
            self.close()
            raise

    def _open(self, name: str, flags: int) -> int:
        need(name in ("lock", "ledger", ".next"))
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     0o600, dir_fd=self.fd)
        try:
            secure(os.fstat(fd), 0o600)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def close(self) -> None:
        os.close(self.lock)

    def load(self) -> Ledger:
        check_directory(self.fd)
        fd = self._open("ledger", os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            book = restore(f.read(MAX_BOOK + 1), self.tag, self.controller)
        check_directory(self.fd)
        return book

    def save(self, book: Ledger) -> None:
        need(not self.readonly, "readonly")
        check_directory(self.fd)
        data = encode(book)
        need(restore(data, self.tag, self.controller) == book)
        secure(os.fstat(self.fd), 0o700, True)
        secure(os.fstat(self.lock), 0o600)
        if not self.first:
            secure(os.stat("ledger", dir_fd=self.fd, follow_symlinks=False), 0o600)
        fd = self._open(".next", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, "wb") as f:
            need(f.write(data) == len(data), "short_write")
            f.flush()
            os.fsync(fd)
        os.replace(".next", "ledger", src_dir_fd=self.fd, dst_dir_fd=self.fd)
        os.fsync(self.fd)
        self.first = False
        need(self.load() == book, "readback")


C, S = p.Role.CLIENT, p.Role.SERVER
OP = p.Operation
ABSENT, PRESENT, UNKNOWN = p.Presence.ABSENT, p.Presence.PRESENT, p.Presence.UNKNOWN


def endpoints(plan: p.TopologyPlan, link: p.Link) -> tuple[p.Endpoint, p.Endpoint]:
    i = (link.value - 1) * 2
    return plan.endpoints[i], plan.endpoints[i + 1]


def mutation_argv(book: Ledger) -> tuple[str, ...]:
    """Pure compiler. Only the controller may dispatch a current durable intent."""
    need(type(book) is Ledger)
    need(restore(encode(book), book.journal.tag, book.controller) == book)
    if book.phase == "cleaning":
        need(bool(book.deletes))
        delete = book.deletes[-1]
        need(delete.result == "pending" and not delete.verified)
        a, b = endpoints(book.plan, delete.link)
        if delete.target is PAIR:
            return IP, "-n", a.namespace, "link", "del", "dev", a.interface, "type", "veth"
        return IP, "netns", "del", (a if delete.target is CLIENT else b).namespace

    need(book.phase == "setup" and book.results and book.results[-1] == "pending")
    step = book.journal.entries[-1].step
    a, b = endpoints(book.plan, step.link)
    ep, other = (a, b) if step.role is C else (b, a)
    prefix = (IP, "-n", ep.namespace)
    op = step.operation
    if op is OP.CREATE_NS:
        return IP, "netns", "add", ep.namespace
    if op is OP.CREATE_PAIR:
        return *prefix, "link", "add", a.interface, "type", "veth", "peer", "name", b.interface
    if op is OP.MOVE_PEER:
        return IP, "-n", a.namespace, "link", "set", b.interface, "netns", b.namespace
    if op is OP.ADD_IPV4:
        return *prefix, "addr", "add", ep.address + "/30", "dev", ep.interface
    if op is OP.SET_UP:
        return *prefix, "link", "set", "dev", ep.interface, "up"
    pair = book.pair(step.link)
    need(op is OP.ADD_NEIGHBOR and pair is not None)
    mac = (pair.server if step.role is C else pair.client).mac
    return *prefix, "neigh", "add", other.address, "lladdr", mac, "nud", "permanent", "dev", ep.interface


class Query(Enum):
    HOST = ("-j", "link", "show")
    DEFAULT4 = ("-4", "-j", "route", "show", "default")
    DEFAULT6 = ("-6", "-j", "route", "show", "default")
    LINKS = ("-j", "-d", "link", "show")
    ADDR = ("-j", "addr", "show")
    ROUTE4 = ("-4", "-j", "route", "show", "table", "all")
    ROUTE6 = ("-6", "-j", "route", "show", "table", "all")
    RULE4 = ("-4", "-j", "rule", "show")
    RULE6 = ("-6", "-j", "rule", "show")
    NEIGH = ("-j", "neigh", "show")
    QUEUES = ("-j", "qdisc", "show")
    IDS = ("netns", "list-id")
    PIDS = ("pids",)
    FORWARD = ("forward",)
    DEVICES = ("devices",)


def query_argv(query: Query, ep: p.Endpoint | None) -> tuple[str, ...]:
    need(type(query) is Query)
    if query in (Query.HOST, Query.DEFAULT4, Query.DEFAULT6):
        need(ep is None)
        return IP, *query.value
    need(type(ep) is p.Endpoint and type(ep.namespace) is str)
    match = re.fullmatch(r"nd4-([a-zA-Z0-9]{12})-[cs][123]", ep.namespace)
    need(match is not None and ep in p.plan_topology(match[1], CLEAR).endpoints)
    if query is Query.PIDS:
        return IP, "netns", "pids", ep.namespace
    if query in (Query.FORWARD, Query.DEVICES):
        files = (("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding")
                 if query is Query.FORWARD else ("/proc/net/dev",))
        return "/usr/bin/nsenter", "--net=/run/netns/" + ep.namespace, "--", "/usr/bin/cat", *files
    return TC if query is Query.QUEUES else IP, "-n", ep.namespace, *query.value


def _run(request: Query | Ledger, ep: p.Endpoint | None, d: Deadline) -> Result:
    if type(request) is Query:
        argv = query_argv(request, ep)
    else:
        need(ep is None)
        argv = mutation_argv(request)
    folder, controller = _deployment()
    if type(request) is Ledger:
        need(request.controller == controller and request.journal.tag == folder.name[4:]
             and sys.argv[1] != "inspect"
             and (request.phase == "cleaning" or sys.argv[1] == "topology"), "scope")
    elif ep is not None:
        need(ep.namespace[4:16] == folder.name[4:], "scope")
    stop = Deadline(min(d.end, time.monotonic() + 5))
    stop.left()
    try:
        child = subprocess.Popen(argv, executable=argv[0], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
                                 cwd="/", start_new_session=True, close_fds=True, env=ENV)
    except OSError:
        return Result("spawn_failed")
    result = supervise(child, stop)
    if type(request) is Ledger and result.status == "exit:0" and (result.out or result.err):
        return Result("unexpected_output")
    return result


def _read(q: Query, ep: p.Endpoint | None, d: Deadline) -> bytes:
    r = _run(q, ep, d)
    need(r.status == "exit:0" and not r.err, q.name + "_" + r.status)
    return r.out


def rows(data: bytes) -> list[dict]:
    items = decode(data)
    need(type(items) is list and all(type(x) is dict for x in items), "inventory")
    return items


def unique_by(items: list[dict], key: str) -> dict[str, dict]:
    result = {item[key]: item for item in items}
    need(len(result) == len(items) and all(type(k) is str for k in result), "duplicate")
    return result


def number(x: int) -> int:
    need(type(x) is int and 0 <= x < 2**31)
    return x


def flags(item: dict) -> set[str]:
    values = item["flags"]
    need(type(values) is list and all(type(x) is str for x in values))
    need(len(values) == len(set(values)))
    return set(values)


def rules(items: list[dict], ipv6: bool) -> None:
    values = set()
    for row in items:
        need(row.keys() <= {"priority", "src", "table", "protocol", "flags"}
             and row["src"] == "all" and row.get("protocol", "kernel") == "kernel"
             and row.get("flags", []) == [], "rule")
        values.add((number(row["priority"]), row["table"]))
    expected = {(0, "local"), (32766, "main")}
    if not ipv6:
        expected.add((32767, "default"))
    need(values == expected and len(items) == len(values), "rules")


def routes(items: list[dict], ep: p.Endpoint, ipv6: bool, configured: bool,
           up: bool, local6: set[str]) -> None:
    net = ipaddress.IPv4Network(ep.subnet)
    seen = set()
    for row in items:
        need(row.keys() <= {"dst", "type", "dev", "protocol", "scope", "prefsrc",
                            "table", "flags", "metric", "pref"}, "route_attributes")
        dev, dst = row["dev"], row["dst"]
        table, kind = row.get("table", "main"), row.get("type", "unicast")
        need(dev == ep.interface and flags(row) <= {"linkdown"} and
             row["protocol"] == "kernel" and (dst, table) not in seen, "route")
        seen.add((dst, table))
        if ipv6:
            need(up and "prefsrc" not in row and (
                (kind, table, dst) in (("multicast", "local", "ff00::/8"),
                                        ("unicast", "main", "fe80::/64")) or
                (kind == "local" and table == "local" and dst in local6)), "ipv6_route")
        else:
            need(configured and row["prefsrc"] == ep.address and
                 (kind, table, dst, row["scope"]) in (
                     ("unicast", "main", ep.subnet, "link"),
                     ("local", "local", ep.address, "host"),
                     ("broadcast", "local", str(net.broadcast_address), "link"),
                     ("broadcast", "local", str(net.network_address), "link")), "ipv4_route")
    if not ipv6 and up:
        need({(ep.subnet, "main"), (ep.address, "local")} <= seen, "direct_route")


def _inventory(ep: p.Endpoint, other: p.Endpoint, count: int, has_pair: bool,
               data: dict[Query, list[dict]], proc: bytes) -> tuple[dict, dict, dict]:
    """Compare names before interpreting peer data. Never log foreign names."""
    prefix = "inventory_" + ep.role.value + "."

    def index(source: Query, key: str) -> dict:
        try:
            return unique_by(data[source], key)
        except (Blocked, KeyError, TypeError) as exc:
            raise Blocked(prefix + source.name + "_invalid") from exc

    links = index(Query.LINKS, "ifname")
    addr = index(Query.ADDR, "ifname")
    queues = index(Query.QUEUES, "dev")
    bad = prefix + "proc_invalid"
    try:
        lines = proc.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise Blocked(bad) from exc
    need(len(lines) >= 2 and lines[0].startswith("Inter-") and "bytes" in lines[1], bad)
    devices = set()
    for line in lines[2:]:
        name, sep, counters = line.partition(":")
        name = name.strip()
        need(bool(name and sep) and len(counters.split()) == 16
             and all(x.isdecimal() for x in counters.split()), bad)
        need(name not in devices, prefix + "proc_duplicate")
        devices.add(name)
    expected = {"lo"}
    if has_pair:
        if count == 3:
            if ep.role is C:
                expected.update((ep.interface, other.interface))
        else:
            expected.add(ep.interface)
    # p/l/a/q = proc, link, addr, qdisc. Missing lo/self/peer = 1/2/4, extra = 8.
    def delta(names: set[str]) -> int:
        missing = expected - names
        return (int("lo" in missing) + 2 * (ep.interface in missing)
                + 4 * (other.interface in missing) + 8 * bool(names - expected))

    # iproute2 omits an inactive noop from tc. Both ip views must attest it.
    inactive = {name for name in links.keys() & addr.keys()
                if all(row.get("qdisc") == "noop" and row.get("operstate") == "DOWN"
                       and "UP" not in flags(row) for row in (links[name], addr[name]))}
    if not (devices == links.keys() == addr.keys() == expected and queues.keys() == expected - inactive):
        diff = "".join(k + str(delta(set(names))) for k, names in
                       (("p", devices), ("l", links), ("a", addr), ("q", queues)))
        raise Blocked(prefix + ("noop_conflict" if queues.keys() & inactive else diff))
    return links, addr, queues


def validate_config(ep: p.Endpoint, other: p.Endpoint, count: int, pair: p.Pair | None,
                    data: dict[Query, list[dict]], proc: bytes) -> None:
    """Exact inventories, including a second view from procfs. lo stays down."""
    inventories = _inventory(ep, other, count, pair is not None, data, proc)
    _validate_tables(ep, other, count, pair, data, inventories)


def _validate_tables(ep: p.Endpoint, other: p.Endpoint, count: int, pair: p.Pair | None,
                     data: dict[Query, list[dict]], inventories: tuple[dict, dict, dict]) -> None:
    links, addr, queues = inventories
    offset = int(ep.role is S)
    moved = pair is not None and pair.client.namespace != pair.server.namespace
    configured = moved and count >= 5 + offset
    up = moved and count >= 7 + offset
    local6 = set()
    for name, row in links.items():
        a, q = addr[name], queues.get(name)
        need(number(row["ifindex"]) == number(a["ifindex"]) and
             flags(row) == flags(a) and not flags(row) & {"PROMISC", "ALLMULTI", "MASTER", "SLAVE"}
             and not row.keys() & {"master", "altname", "altnames", "ifalias", "xdp"}
             and row.get("promiscuity", 0) == 0 and row["qdisc"] == a["qdisc"], "dependency")
        if q is not None:
            need(row["qdisc"] == q["kind"] == "noqueue" and q["root"] is True
                 and q.get("handle") == "0:", "dependency")
        addresses = a["addr_info"]
        need(type(addresses) is list)
        if name == "lo":
            need(row["ifindex"] == 1 and row["link_type"] == "loopback"
                 and "LOOPBACK" in flags(row) and "UP" not in flags(row) and not addresses)
            continue
        need(("UP" in flags(row)) == up and a["address"] == row["address"], "state")
        ipv4 = []
        for value in addresses:
            need("peer" not in value and value.get("label", name) == name)
            if value["family"] == "inet":
                need(value["scope"] == "global")
                ipv4.append((value["local"], number(value["prefixlen"])))
            else:
                local = value["local"]
                need(up and value["family"] == "inet6" and value["scope"] == "link"
                     and number(value["prefixlen"]) == 64 and ipaddress.IPv6Address(local).is_link_local
                     and not value.get("dadfailed") and not local6, "ipv6")
                local6.add(local)
        need(ipv4 == ([(ep.address, 30)] if configured else []), "ipv4")
    for ipv6, rule, route in ((False, Query.RULE4, Query.ROUTE4), (True, Query.RULE6, Query.ROUTE6)):
        rules(data[rule], ipv6)
        routes(data[route], ep, ipv6, configured, up, local6)
    neighbors = data[Query.NEIGH]
    need(len(neighbors) == int(moved and count >= 9 + offset), "neighbors")
    if neighbors:
        item = neighbors[0]
        peer = pair.server if ep.role is C else pair.client
        need(item.keys() <= {"dst", "dev", "lladdr", "state", "flags", "protocol"}
             and item.get("flags", []) == [] and item["state"] == ["PERMANENT"]
             and (item["dst"], item["dev"], item["lladdr"]) ==
             (other.address, ep.interface, peer.mac), "neighbor_identity")


def read_end(row: dict, local: p.NamespaceId, peer: p.NamespaceId,
             peer_name: str, peer_row: dict, mapping: bytes) -> p.Veth:
    index = number(peer_row["ifindex"])
    need(row["linkinfo"]["info_kind"] == "veth" and row["link_type"] == "ether", "device_kind")
    if local != peer:
        nsid = number(row["link_netnsid"])
        names = [line for line in mapping.decode("ascii").splitlines()
                 if line.split(" ", 2)[:2] == ["nsid", str(nsid)]]
        need(names == [f"nsid {nsid} (iproute2 netns name: {peer_name})"]
             and number(row["link_index"]) == index and "link" not in row, "peer_namespace")
    else:
        need("link_netnsid" not in row and ("link" in row or "link_index" in row)
             and row.get("link") in (None, peer_row["ifname"])
             and ("link_index" not in row or number(row["link_index"]) == index)
             and row.get("link", True) is not None, "local_peer")
    return p.Veth(row["ifname"], local, number(row["ifindex"]), row["address"], peer, index)


@dataclass(frozen=True, slots=True)
class Observation:
    snapshot: p.Snapshot
    baseline: str
    # Positive cross-check against procfs, both ns inventories and the host.
    vanished: tuple[p.Pair, ...] = ()
    problems: tuple[str, ...] = ()


def identity(st: os.stat_result) -> p.NamespaceId:
    return p.NamespaceId(st.st_dev, st.st_ino)


def bounded_file(path: str) -> bytes:
    with open(path, "rb") as stream:
        data = stream.read(LIMIT + 1)
    need(0 < len(data) <= LIMIT)
    return data


def directory_names(path: str) -> set[str]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return set()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022, "directory")
    result = set()
    with os.scandir(path) as it:
        for entry in it:
            need(len(result) < 4096 and not entry.is_symlink(), "name_conflict")
            result.add(entry.name)
    return result


@dataclass(frozen=True, slots=True)
class Mount:
    number: int
    path: str
    namespace: p.NamespaceId | None
    fields: tuple[str, ...] = ()


def _shared_pair(rows: list[Mount], mounts: tuple[Mount, ...]) -> bool:
    """Only the two propagation paths observed under the shared /run tmpfs."""
    run = [m for m in mounts if m.path == "/run"]
    parent = [m for m in mounts if m.path == "/run/netns"]
    if len(run) != 1 or len(parent) != 1:
        return False
    a, b = run[0].fields, parent[0].fields
    if not any(tag.startswith("shared:") and tag in b[6:-4] for tag in a[6:-4]):
        return False
    need(len(rows) == 2, "mount_propagation")
    x, y = (m.fields for m in rows)
    # Exactly one optional field (shared group), no slave/master or other tags.
    if not all(len(r) == 11 and re.fullmatch(r"shared:[1-9][0-9]*", r[6]) for r in (a, b, x, y)):
        return False
    return (a[3] == "/" and b[3] == "/netns" and a[8] == "tmpfs"
            and b[1] == a[0] and a[2] == b[2] and a[5:] == b[5:]
            and {x[1], y[1]} == {a[0], b[0]} and x[2:] == y[2:]
            and x[6] != a[6] and x[8:] == ("nsfs", "nsfs", "rw"))


def namespace_mounts() -> tuple[Mount, ...]:
    """Current mount view only. Keep duplicate paths and aliases outside /run/netns."""
    data = bounded_file("/proc/self/mountinfo")
    need(data.endswith(b"\n"), "mount_truncated")
    result = []
    seen = set()
    root = False
    for line in data.decode("ascii", "surrogateescape").splitlines():
        left, sep, right = line.partition(" - ")
        fields, fs = left.split(), right.split()
        need(bool(sep) and len(fields) >= 6 and len(fs) == 3 and
             fields[0].isdecimal() and fields[1].isdecimal() and
             re.fullmatch(r"[0-9]+:[0-9]+", fields[2]) is not None, "mount_format")
        key, source, path = int(fields[0]), fields[3], fields[4]
        need(key > 0 and key not in seen and path.startswith("/"), "mount_format")
        seen.add(key)
        root |= path == "/"
        if path == "/var/run/netns" or path.startswith("/var/run/netns/"):
            raise Blocked("mount_alias")
        if path in ("/run", "/run/netns"):
            need(fs[0] != "nsfs", "mount_parent")
            result.append(Mount(key, path, None, tuple(line.split())))
            continue
        child = path.startswith("/run/netns/")
        if not child and (fs[0] != "nsfs" or not source.startswith("net:")):
            continue
        match = re.fullmatch(r"net:\[([1-9][0-9]*)\]", source)
        need(fs[0] == "nsfs" and match is not None, "mount_type")
        if child:
            need("/" not in path[11:] and "\\" not in path, "mount_nested")
        dev = os.makedev(*map(int, fields[2].split(":")))
        result.append(Mount(key, path, p.NamespaceId(dev, int(match[1])), tuple(line.split())))
    need(root, "mount_incomplete")
    return tuple(result)


def check_mounts(name: str, current: p.NamespaceId | None, original: p.NamespaceId | None,
                 mounts: tuple[Mount, ...]) -> None:
    """A directory miss cannot attest absence of a mounted or aliased namespace."""
    path = "/run/netns/" + name
    rows = [m for m in mounts if m.path == path]
    targets = [m.namespace for m in rows]
    expected = [] if current is None else [current]
    if current is not None and rows and _shared_pair(rows, mounts):
        expected = [current, current]
    need(targets == expected, f"mount_rows{len(targets)}_ids{len(set(targets))}")
    for m in mounts:
        if m.namespace is not None and m.path != path:
            need(m.namespace not in (current, original), "mount_alias")


@dataclass(frozen=True, slots=True)
class Pin:
    fd: int
    namespace: p.NamespaceId


PROC_LIMIT = 100000


def _vanished(path: str) -> bool:
    """Distinguish a gone proc entry from a present but unreadable target."""
    try:
        os.lstat(path)
    except (FileNotFoundError, ProcessLookupError):
        return True
    return False


def _exited_task(task: str) -> bool:
    """A zombie can remain in proc after losing both its netns and FD table."""
    def stamp() -> bytes:
        # comm can contain spaces and closing parentheses. Field 22 is starttime.
        fields = bounded_file(task + "/stat").rpartition(b") ")[2].split()
        need(len(fields) >= 20 and fields[0] == b"Z" and fields[19].isdigit(), "proc_task_state")
        with os.scandir(task + "/fd") as entries:
            need(not any(entries), "proc_task_fds")
        return fields[19]

    first = stamp()
    try:
        os.stat(task + "/ns/net")
    except (FileNotFoundError, ProcessLookupError):
        return first == stamp()
    return False


def holders(pins: dict[str, Pin], d: Deadline) -> set[p.NamespaceId]:
    """Compare visible task/FD metadata only. No readlink parsing or FD opens."""
    held: set[p.NamespaceId] = set()
    budget = PROC_LIMIT
    own = str(os.getpid())  # the controller runs on the single main thread
    internal = {pin.fd: pin.namespace for pin in pins.values()}

    def charge() -> None:
        nonlocal budget
        budget -= 1
        need(budget >= 0, "proc_limit")
        d.left()

    def scan_task(task: str, controller: bool) -> None:
        try:
            held.add(identity(os.stat(task + "/ns/net")))
        except (FileNotFoundError, ProcessLookupError):
            need(_vanished(task) or _exited_task(task), "proc_task_changed")
            return
        # Threads can have different file tables, even within one process.
        with os.scandir(task + "/fd") as descriptors:
            for item in descriptors:
                charge()
                need(item.name.isdecimal(), "proc_fd")
                fd = int(item.name)
                try:
                    observed = identity(os.stat(item.path))
                except (FileNotFoundError, ProcessLookupError):
                    need(_vanished(item.path), "proc_race")
                    continue
                if controller and fd in internal:
                    need(observed == internal[fd] == identity(os.fstat(fd)), "pin_changed")
                    continue
                held.add(observed)

    def scan() -> None:
        with os.scandir("/proc") as processes:
            for process in processes:
                charge()
                if not process.name.isdecimal():
                    continue
                try:
                    with os.scandir(process.path + "/task") as tasks:
                        for task in tasks:
                            charge()
                            need(task.name.isdecimal(), "proc_task")
                            try:
                                scan_task(task.path, process.name == task.name == own)
                            except (FileNotFoundError, ProcessLookupError):
                                need(_vanished(task.path), "proc_race")
                except (FileNotFoundError, ProcessLookupError):
                    need(_vanished(process.path), "proc_race")

    d.left()
    try:
        try:
            scan()
        except Blocked as exc:
            if str(exc) != "proc_race":
                raise
            # One full rescan. Retain all positive sightings and charge the
            # same entry/time budgets. Never accept a partial second pass.
            scan()
        for fd, ns in internal.items():
            need(identity(os.fstat(fd)) == ns, "pin_changed")
    except OSError as exc:
        raise Blocked("proc_incomplete") from exc
    d.left()
    return held


class Linux:
    """Private adapter used by the sealed entry. Never run queries on foreign names."""

    def __init__(self) -> None:
        _deployment()
        self.pins: dict[str, Pin] = {}

    def close(self) -> None:
        while self.pins:
            os.close(self.pins.popitem()[1].fd)

    def _pin(self, name: str) -> p.NamespaceId:
        path = "/run/netns/" + name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            # NS_GET_NSTYPE (nsfs) must identify a network namespace.
            need(fcntl.ioctl(fd, 0xb703) == 0x40000000, "not_netns")
            ns = identity(os.fstat(fd))
            if name in self.pins:
                pin = self.pins[name]
                need(identity(os.fstat(pin.fd)) == pin.namespace == ns, "pin_changed")
            else:
                self.pins[name] = Pin(os.dup(fd), ns)
            return ns
        finally:
            os.close(fd)

    def _host(self, d: Deadline) -> tuple[str, p.NamespaceId, str, list[dict]]:
        boot = bounded_file("/proc/sys/kernel/random/boot_id").decode("ascii").strip()
        host = identity(os.stat("/proc/self/ns/net"))
        links = rows(_read(Query.HOST, None, d))
        by_name = unique_by(links, "ifname")
        need("lo" in by_name and by_name["lo"]["link_type"] == "loopback")
        stable = sorted((name, number(row["ifindex"]), row["link_type"], row.get("address"),
                         sorted(flags(row))) for name, row in by_name.items())
        defaults = [rows(_read(q, None, d)) for q in (Query.DEFAULT4, Query.DEFAULT6)]
        return boot, host, sha(canonical([stable, defaults, sha(bounded_file("/etc/resolv.conf"))])), links

    def start(self, tag: str, d: Deadline) -> tuple[p.Journal, str]:
        boot, host, digest, links = self._host(d)
        run = directory_names("/run/netns")
        config = directory_names("/etc/netns")
        p.plan_topology(tag, p.Conflicts(tuple(run), tuple(config), (), tuple(x["ifname"] for x in links)))
        return p.Journal(tag, boot, host, ()), digest

    def _inspect_link(self, book: Ledger, link: p.Link, names: set[str],
                      held: set[p.NamespaceId], d: Deadline) -> tuple[p.View, ...]:
        a, b = endpoints(book.plan, link)
        ns, data, proc = {}, {}, {}
        for ep in (a, b):
            if ep.namespace not in names:
                continue
            expected = book.namespace(link, ep.role)
            pending = p.Entry(p.Step(link, OP.CREATE_NS, ep.role), p.Outcome.INTENT, None)
            need(expected is not None or (book.journal.entries[-1:] == (pending,)
                 and book.phase == "setup" and book.results[-1] == "exit:0"), "foreign")
            current = self._pin(ep.namespace)
            need(current != book.journal.host and (expected is None or current == expected), "identity")
            need(current not in held and not _read(Query.PIDS, ep, d), "holder")
            ns[ep] = current
            need(_read(Query.FORWARD, ep, d) == b"0\n0\n", "forwarding")
            proc[ep] = _read(Query.DEVICES, ep, d)
            data[ep] = {}
            for q in (Query.LINKS, Query.ADDR, Query.ROUTE4, Query.ROUTE6, Query.RULE4,
                      Query.RULE6, Query.NEIGH, Query.QUEUES):
                raw = _read(q, ep, d)
                try:
                    data[ep][q] = rows(raw)
                except (Blocked, ValueError) as exc:
                    raise Blocked(f"inventory_{ep.role.value}.{q.name}_json") from exc

        count = len(book.results) - 10 * (link.value - 1)
        has_pair = count >= 3 and (book.phase == "setup" or any(
            row.get("ifname") != "lo" for items in data.values() for row in items[Query.LINKS]))
        by_ep = {ep: _inventory(ep, b if ep == a else a, count, has_pair, items, proc[ep])
                 for ep, items in data.items()}
        devices = [(ep, key) for ep, (values, _, _) in by_ep.items() for key in values if key != "lo"]
        pair = None
        if devices:
            location = a if count == 3 else b
            need(len(devices) == 2 and set(devices) == {(a, a.interface), (location, b.interface)}
                 and count >= 3 and a in ns and b in ns, "pair_inventory")
            x, y = by_ep[a][0][a.interface], by_ep[location][0][b.interface]
            pair = p.Pair(
                read_end(x, ns[a], ns[location], location.namespace, y,
                         _read(Query.IDS, a, d) if location == b else b""),
                read_end(y, ns[location], ns[a], a.namespace, x,
                         _read(Query.IDS, b, d) if location == b else b""))
        views = []
        for ep, peer in ((a, b), (b, a)):
            if ep not in ns:
                views.append(p.View(ep.namespace, ABSENT, None, (), ()))
                continue
            _validate_tables(ep, peer, count, pair, data[ep], by_ep[ep])
            need(self._pin(ep.namespace) == ns[ep], "pin_changed")
            ends = () if not pair else tuple(v for v in (pair.client, pair.server) if v.namespace == ns[ep])
            views.append(p.View(ep.namespace, PRESENT, ns[ep], ends, ()))
        return tuple(views)

    def observe(self, book: Ledger, d: Deadline) -> Observation:
        boot, host, digest, links = self._host(d)
        need((boot, host, digest) == (book.journal.boot_id, book.journal.host, book.baseline), "host")
        names = directory_names("/run/netns")
        mounts = namespace_mounts()
        config = directory_names("/etc/netns")
        held = holders(self.pins, d) if names or self.pins or book.results else set()
        owned = {ep.namespace for ep in book.plan.endpoints}
        # Also block bind aliases in the named namespace inventory.
        inventory = {name: identity(os.stat("/run/netns/" + name, follow_symlinks=False))
                     for name in names}
        counts = Counter(inventory.values())
        aliases = {ns for name, ns in inventory.items() if name not in owned or counts[ns] != 1}
        for name, pin in list(self.pins.items()):
            if name not in names:
                need(identity(os.fstat(pin.fd)) == pin.namespace, "pin_changed")
                need(pin.namespace not in held, "residual_holder")
                os.close(self.pins.pop(name).fd)
        views, vanished, problems = [], [], []
        for link in p.Link:
            d.left()
            try:
                need(all(ep.namespace not in config for ep in endpoints(book.plan, link)), "config")
                for ep in endpoints(book.plan, link):
                    check_mounts(ep.namespace, inventory.get(ep.namespace),
                                 book.namespace(link, ep.role), mounts)
                part = self._inspect_link(book, link, names, held, d)
                for ep, view in zip(endpoints(book.plan, link), part, strict=True):
                    original = book.namespace(link, ep.role)
                    need(view.identity == inventory.get(ep.namespace), "mount_identity")
                    need(original not in aliases and original not in held, "holder")
                    if original is not None and original in counts:
                        need(inventory.get(ep.namespace) == original, "renamed")
                need(not any(v.identity in aliases for v in part), "alias")
                pair = book.pair(link)
                if pair and not any(v.interfaces for v in part):
                    # Two separate sources (rtnetlink + proc/net/dev) matched
                    # for both surviving namespaces. Also exclude host escape.
                    need(not any(x.get("address") in (pair.client.mac, pair.server.mac)
                                 for x in links), "host_veth")
                    vanished.append(pair)
            except (Blocked, KeyError, ValueError, TypeError, OSError, IndexError) as exc:
                problems.append(f"{link.name}.{reason(exc)}")
                hazard = (p.Hazard.HOLDER if str(exc) == "holder" else
                          p.Hazard.INCOMPLETE_INSPECTION)
                part = tuple(p.View(ep.namespace, UNKNOWN, None, (), (hazard,))
                             for ep in endpoints(book.plan, link))
            views.extend(part)
        need(names == directory_names("/run/netns") and config == directory_names("/etc/netns")
             and mounts == namespace_mounts(), "inventory_race")
        for name, ns in inventory.items():
            need(identity(os.stat("/run/netns/" + name, follow_symlinks=False)) == ns, "namespace_race")
        if self.pins or book.results:
            late = holders(self.pins, d) - held
            # An unlinked name can still have a visible reference. Check
            # original receipts as well as the identities still in /run.
            for i, ep in enumerate(book.plan.endpoints):
                view = views[i]
                if view.identity in late or book.namespace(ep.link, ep.role) in late:
                    views[i] = replace(view, hazards=(p.Hazard.HOLDER,))
        d.left()
        conflicts = p.Conflicts(tuple(sorted(names - owned)), tuple(sorted(config)), (),
                                tuple(x["ifname"] for x in links))
        return Observation(p.Snapshot(boot, host, conflicts, tuple(views)), digest,
                           tuple(vanished), tuple(problems))

    def mutate(self, book: Ledger, d: Deadline) -> Result:
        return _run(book, None, d)


class Storage(Protocol):
    tag: str
    controller: str

    def save(self, book: Ledger) -> None: ...
    def load(self) -> Ledger: ...


class Adapter(Protocol):
    def start(self, tag: str, d: Deadline) -> tuple[p.Journal, str]: ...
    def observe(self, book: Ledger, d: Deadline) -> Observation: ...
    def mutate(self, book: Ledger, d: Deadline) -> Result: ...
    def close(self) -> None: ...


def assess(book: Ledger, live: Observation) -> p.CleanupPlan:
    """Bind fresh, independent postconditions to exact original receipts (F08)."""
    book = book.observed_prefix()
    j, snap = book.journal, live.snapshot
    need((snap.boot_id, snap.host, live.baseline) == (j.boot_id, j.host, book.baseline), "host")
    # Ignore all planner-format absence hints, even when the pair matches.
    raw = replace(snap, absent_pairs=())
    p.plan_rollback(j, raw)
    by_name = {v.name: v for v in raw.views}
    gone = []
    for link in p.Link:
        a, b = endpoints(book.plan, link)
        va, vb = by_name[a.namespace], by_name[b.namespace]
        pair = book.pair(link)
        mismatch = False
        for target in book.targets(link):
            prev = next((x for x in reversed(book.deletes)
                         if x.link is link and x.target is target), None)
            checked = prev is not None and prev.result not in (
                "pending", "precondition", "spawn_failed", "reap_failed")
            mismatch |= any(x.result == "reap_failed" and x.link is link for x in book.deletes)
            if target is PAIR:
                absent = not (va.interfaces or vb.interfaces)
                if absent and checked and pair in live.vanished:
                    if not prev.verified:
                        # The first pair disappearance must be seen with both
                        # original namespaces present, before deleting either.
                        mismatch |= (va.identity, vb.identity) != (book.namespace(link, C),
                                                                   book.namespace(link, S))
                    gone.append(pair)
                if pair is not None:
                    for v in raw.views:
                        if v.name not in (a.namespace, b.namespace):
                            mismatch |= any(x.mac in (pair.client.mac, pair.server.mac)
                                            for x in v.interfaces)
            else:
                absent = (va if target is CLIENT else vb).presence is ABSENT
            mismatch |= (absent and not checked) or (not absent and prev is not None and prev.verified)
        if mismatch:
            by_name[a.namespace] = replace(va, hazards=tuple(dict.fromkeys(
                va.hazards + (p.Hazard.UNEXPECTED_DEPENDENCY,))))
    return p.plan_rollback(j, replace(raw, views=tuple(by_name.values()), absent_pairs=tuple(gone)))


def _updated(book: Ledger, entries: tuple[p.Entry, ...], results: tuple[str, ...]) -> Ledger:
    return replace(book, journal=replace(book.journal, entries=entries), results=results)


def _receipt(book: Ledger, live: Observation) -> p.NamespaceId | p.Pair:
    """Check the post-action delta before constructing any CONFIRMED entry."""
    j, snap = book.journal, live.snapshot
    entries = j.entries
    need(book.phase == "setup" and not book.deletes and entries
         and len(entries) == len(book.results) and book.results[-1] == "exit:0"
         and entries[-1].outcome is p.Outcome.INTENT, "confirm_intent")
    need(not live.problems and not live.vanished and not snap.absent_pairs
         and (snap.boot_id, snap.host, live.baseline) == (j.boot_id, j.host, book.baseline),
         "confirm_observation")
    need(all(v.presence is not UNKNOWN and not v.hazards for v in snap.views), "confirm_unsafe")
    # Use the planner for structural validation only. An INTENT cannot authorize deletion.
    plan = p.plan_topology(j.tag, snap.conflicts)
    p.plan_rollback(j, snap)
    step = entries[-1].step
    a, b = endpoints(plan, step.link)
    views = {v.name: v for v in snap.views}
    for ep in plan.endpoints:
        view = views[ep.namespace]
        expected = book.namespace(ep.link, ep.role)
        if step.operation is OP.CREATE_NS and ep.link is step.link and ep.role is step.role:
            need(view.presence is PRESENT and view.identity != j.host, "confirm_namespace")
        else:
            need(view.identity == expected, "confirm_identity")
        if ep.link is not step.link or step.operation is OP.CREATE_NS:
            pair = book.pair(ep.link)
            prior = () if not pair else (pair.client if ep.role is C else pair.server,)
            need(view.interfaces == prior, "confirm_dependency")

    left, right = views[a.namespace], views[b.namespace]
    if step.operation is OP.CREATE_NS:
        ns = (left if step.role is C else right).identity
        need(type(ns) is p.NamespaceId, "confirm_namespace")
        return ns

    devices = left.interfaces + right.interfaces
    actual = {v.name: v for v in devices}
    need(len(devices) == 2 and actual.keys() == {a.interface, b.interface}, "confirm_endpoints")
    x, y = actual[a.interface], actual[b.interface]
    server_ns = left.identity if step.operation is OP.CREATE_PAIR else right.identity
    need(x.namespace == y.peer_namespace == left.identity and
         y.namespace == x.peer_namespace == server_ns and x.mac != y.mac and
         (x.iflink, y.iflink) == (y.ifindex, x.ifindex), "confirm_peer")
    receipt = p.Pair(x, y)
    old = book.pair(step.link)
    if step.operation is OP.MOVE_PEER:
        need(old is not None and old.client.ifindex == x.ifindex and
             (old.client.mac, old.server.mac) == (x.mac, y.mac), "confirm_migration")
    elif step.operation is not OP.CREATE_PAIR:
        need(old == receipt, "confirm_configuration")
    return receipt


def confirm(book: Ledger, live: Observation) -> Ledger:
    try:
        receipt = _receipt(book, live)
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Blocked("confirm_invalid_view") from exc
    entries = book.journal.entries
    step = entries[-1].step
    entry = p.Entry(step, p.Outcome.CONFIRMED, receipt)
    updated = _updated(book, entries[:-1] + (entry,), book.results)
    need(not assess(updated, live).blocked, "unconfirmed")
    return updated


def budget(seconds: int) -> Deadline:
    return Deadline(time.monotonic() + seconds)


def reason(exc: Exception) -> str:
    if isinstance(exc, Blocked) and re.fullmatch(r"[A-Za-z0-9_:.-]{1,80}", str(exc)):
        return str(exc)
    return type(exc).__name__


def summary(book: Ledger, plan: p.CleanupPlan, status: str) -> dict:
    return dict(status=status, run_id=book.run_id, phase=book.phase, steps=len(book.results),
                verified=sum(x.verified for x in book.deletes), issues=book.issues[-8:],
                blocked={x.link.name: [c.name for c in x.checks] for x in plan.blocked},
                remaining=[[x.link.name, x.target.name] for x in plan.actions])


class Lifecycle:
    def __init__(self, store: Storage, adapter: Adapter):
        self.store, self.adapter = store, adapter
        self.stopped = 0
        self.cleaning = False
        self.started = False
        self.errors: list[str] = []

    def stop(self, signum: int, frame: object = None) -> None:
        if not self.stopped:
            self.stopped = signum

    def _active(self, d: Deadline) -> None:
        d.left()
        need(not self.stopped, f"signal_{self.stopped}")

    def _observe(self, book: Ledger, d: Deadline) -> Observation:
        d.left()
        live = self.adapter.observe(book, d)
        d.left()
        for issue in live.problems:
            if issue not in self.errors:
                self.errors.append(issue)
        return live

    def _fresh(self, book: Ledger, d: Deadline) -> p.CleanupPlan:
        need(self.store.load() == book, "ledger_changed")
        live = self._observe(book.observed_prefix(), d)
        plan = assess(book, live)
        need(self.store.load() == book, "ledger_changed")
        return plan

    def _before_dispatch(self, prefix: Ledger, pending: Ledger, d: Deadline) -> None:
        """Validate the pre-action world, never the post-action configuration."""
        need(self.store.load() == pending, "ledger_changed")
        try:
            self._active(d)
            step = prefix.plan.actions[len(prefix.results)].step
            intent = p.Entry(step, p.Outcome.INTENT, None)
            need(prefix.phase == "setup" and not prefix.deletes
                 and pending == _updated(prefix, prefix.journal.entries + (intent,),
                                         prefix.results + ("pending",)), "intent")
            # Linux validates addresses, flags and neighbors at the confirmed
            # step count. The planner checks all identities and dependencies.
            live = self._observe(prefix, d)
            guard = assess(prefix, live)
            need(not live.problems and not guard.blocked and not guard.already_absent,
                 "precondition")
            a, b = endpoints(prefix.plan, step.link)
            views = {v.name: v for v in live.snapshot.views}
            left, right = views[a.namespace], views[b.namespace]
            if step.operation is OP.CREATE_NS:
                need((left if step.role is C else right).presence is ABSENT, "occupied")
            elif step.operation is OP.CREATE_PAIR:
                need(left.presence is right.presence is PRESENT
                     and not left.interfaces and not right.interfaces, "pair_site")
            else:
                pair = prefix.pair(step.link)
                need(pair is not None, "pair_missing")
                if step.operation is OP.MOVE_PEER:
                    need(set(left.interfaces) == {pair.client, pair.server}
                         and right.presence is PRESENT and not right.interfaces, "migration_site")
                else:
                    need(left.interfaces == (pair.client,) and right.interfaces == (pair.server,),
                         "configuration_site")
            need(self.store.load() == pending, "ledger_changed")
            self._active(d)
        except Exception:
            # No mutation was called. Retain the original intent, recording
            # this distinction only if the locked ledger still matches.
            need(self.store.load() == pending, "ledger_changed")
            self.store.save(replace(pending, results=prefix.results + ("not_dispatched",)))
            raise

    def _build(self, book: Ledger, d: Deadline) -> None:
        for action in book.plan.actions:
            self._active(d)
            need(not self._fresh(book, d).blocked, "preflight")
            self._active(d)
            item = p.Entry(action.step, p.Outcome.INTENT, None)
            pending = _updated(book, book.journal.entries + (item,), book.results + ("pending",))
            self.store.save(pending)
            self._before_dispatch(book, pending, d)
            # Outside the cancellation handler: any dispatch exception or
            # interruption here leaves an unknown outcome, even on timeout.
            result = self.adapter.mutate(pending, d)
            book = replace(pending, results=book.results + (result.status,))
            self.store.save(book)
            try:
                live = self._observe(book, d)
                need(result.status == "exit:0", result.status)
                need(self.store.load() == book, "ledger_changed")
                book = confirm(book, live)
            except Exception as exc:
                # Cleanup may itself be unable to sample a malformed view.
                # Keep the dispatched INTENT and the first failure durable.
                need(self.store.load() == book, "ledger_changed")
                issues = tuple(dict.fromkeys((*book.issues, *self.errors, reason(exc))))
                self.store.save(replace(book, phase="blocked", issues=issues[-64:]))
                raise
            self.store.save(book)
        self._active(d)
        need(not self._fresh(book, d).blocked, "topology")

    def _erase(self, book: Ledger, action: p.Delete, d: Deadline) -> tuple[Ledger, bool]:
        de = Erasure(action.link, action.target, "pending", False)
        pending = replace(book, deletes=book.deletes + (de,))
        self.store.save(pending)
        # No authorization from the earlier plan alone. A dependency may have
        # appeared during the durable write. Evaluate the original journal again.
        guard = self._fresh(pending, d)
        if action not in guard.actions or any((action.link, t) not in guard.already_absent
                                              for t in action.require_absent):
            result = Result("precondition")
        else:
            d.left()
            result = self.adapter.mutate(pending, d)
        de = replace(de, result=result.status)
        updated = replace(book, deletes=book.deletes + (de,))
        self.store.save(updated)
        post = self._fresh(updated, d)
        if result.status != "exit:0":
            self.errors.append(f"{de.link.name}.{de.target.name}.{result.status}")
        if (de.link, de.target) not in post.already_absent:
            self.errors.append(f"{de.link.name}.{de.target.name}.unverified")
            return updated, False
        updated = replace(book, deletes=book.deletes + (replace(de, verified=True),))
        self.store.save(updated)
        return updated, True

    def _cleanup(self) -> dict:
        need(not self.cleaning, "reentry")
        self.cleaning = True
        d = budget(CLEANUP)
        book = self.store.load()
        plan = self._fresh(book, d)
        if book.phase == "done":
            need(not plan.blocked and not plan.actions, "drift")
            return summary(book, plan, "clean")
        book = replace(book, phase="cleaning", issues=(book.issues + tuple(self.errors))[-64:])
        self.store.save(book)
        skip = set()
        for _ in range(20):  # nine resources plus interrupted receipt reconciliation
            plan = self._fresh(book, d)
            verified = {(x.link, x.target) for x in book.deletes if x.verified}
            missing = [key for key in plan.already_absent if key not in verified and key[0] not in skip]
            if missing:
                key = missing[0]
                i = max(i for i, x in enumerate(book.deletes) if (x.link, x.target) == key)
                deletes = list(book.deletes)
                deletes[i] = replace(deletes[i], verified=True)
                book = replace(book, deletes=tuple(deletes))
                self.store.save(book)
                continue
            action = next((a for a in plan.actions if a.link not in skip), None)
            if action is None:
                break
            book, ok = self._erase(book, action, d)
            if not ok:
                skip.add(action.link)
        plan = self._fresh(book, d)
        for block in plan.blocked:
            self.errors.extend(f"{block.link.name}.{c.name}" for c in block.checks)
        if self.stopped:
            self.errors.append(f"signal_{self.stopped}")
        done = not (skip or plan.actions or plan.blocked)
        book = replace(book, phase="done" if done else "blocked",
                       issues=tuple(dict.fromkeys(book.issues + tuple(self.errors)))[-64:])
        self.store.save(book)
        return summary(book, plan, "blocked" if not done else "failed_clean" if self.errors else "clean")

    def run(self, mode: str) -> dict:
        need(not self.started and mode in MODES, "entry")
        self.started = True
        try:
            if mode == "inspect":
                book = self.store.load()
                plan = self._fresh(book, budget(INSPECT))
                result = summary(book, plan, "blocked" if plan.blocked else "inspected")
                result["observation"] = self.errors[-3:]
                return result
            if mode == "topology":
                d = budget(SETUP)
                j, digest = self.adapter.start(self.store.tag, d)
                book = Ledger(os.urandom(16).hex(), self.store.controller, digest, j)
                self.store.save(book)
                try:
                    self._build(book, d)
                except Exception as exc:
                    if isinstance(exc, Blocked) and str(exc) == "ledger_changed":
                        raise
                    self.errors.append(reason(exc))
            return self._cleanup()
        except Exception as exc:
            return dict(status="blocked", issues=(self.errors + [reason(exc)])[-8:])
        finally:
            self.adapter.close()


def main(folder: Path, controller: str, mode: str) -> int:
    os.umask(0o077)
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        store = Store(fd, folder.name[4:], controller, mode)
        try:
            control = Lifecycle(store, Linux())
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, control.stop)
            result = control.run(mode)
        finally:
            store.close()
    finally:
        os.close(fd)
    delivered = report(1, canonical(result) + b"\n")
    return 0 if delivered and result["status"] in ("clean", "inspected") else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(directory, version, sys.argv[1]))
    except Exception as error:
        report(2, canonical(dict(status="blocked", issues=[reason(error)])) + b"\n")
        raise SystemExit(2) from None

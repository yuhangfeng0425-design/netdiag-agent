"""Fixed A/B/C hook for the sealed controller. No CLI or caller-supplied tc options."""
from contextlib import ExitStack
import base64
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
from types import ModuleType

PROFILES = {"A": ("plain", "plain", "plain"), "B": ("plain", "fixed", "loss"),
            "C": ("plain", "variation", "plain")}
NETEM = {"fixed": ("delay", "50ms"), "loss": ("loss", "random", "10%"),
          "variation": ("delay", "50ms", "15ms")}
EVENT_LIMIT = 320 << 10
ROUND_LIMIT = 1 << 20


def queue_counters(text: str, profile: str) -> tuple[int, int, int]:
    """Check one complete tc -s -d inventory, including drain and extra qdiscs."""
    if type(text) is not str or not 0 < len(text) <= 1024 or not text.isascii():
        raise ValueError("queue_size")
    header = r"qdisc noqueue 0: root"
    if profile != "plain":
        args = " ".join(x for x in NETEM[profile] if x != "random")
        header = r"qdisc netem 41: root"
    header += r"(?: refcnt [1-9][0-9]*)?"
    if profile != "plain":
        header += " limit 1000 " + re.escape(args)
    match = re.fullmatch(header + r" Sent (\d{1,20}) bytes (\d{1,20}) pkt \(dropped (\d{1,20}),"
                         r" overlimits 0 requeues 0\) backlog 0b 0p requeues 0", " ".join(text.split()))
    if not match:
        raise ValueError("queue_inventory")
    return tuple(map(int, match.groups()))


def _tc(lab: ModuleType, ep, d, action: str, profile: str) -> str:
    if action == "show":
        args = ["-s", "-d", "qdisc", "show", "dev", ep.interface]
    else:
        lab.need(action in ("add", "del") and ep.role.value == "s" and
                 any(row[ep.link.value - 1] == profile for row in PROFILES.values())
                 and profile in NETEM, "tc_scope")
        args = ["qdisc", action, "dev", ep.interface, "root", "handle", "41:"]
        if action == "add":
            args.extend(("netem", "limit", "1000", *NETEM[profile]))
    stop = lab.Deadline(min(d.end, time.monotonic() + 5))
    stop.left()
    child = subprocess.Popen([lab.TC, "-n", ep.namespace, *args], cwd="/", env=lab.ENV,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True)
    result = lab.supervise(child, stop)
    lab.need(result.status == "exit:0" and not result.err and
             (action == "show" or not result.out), "tc_" + action + "_" + result.status)
    return result.out.decode("ascii")


def _pair_state(lab: ModuleType, control, book, link, profile: str, d) -> list[str]:
    pair = book.pair(link)
    ends = lab.endpoints(book.plan, link)
    lab.need(control.store.load() == book and pair and not lab.holders(
        control.adapter.pins, d).intersection((pair.client.namespace, pair.server.namespace)), "owner")
    devices, texts = [], []
    for ep, v, kind in zip(ends, (pair.client, pair.server), ("plain", profile), strict=True):
        lab.need(control.adapter._pin(ep.namespace) == v.namespace and
                 not lab._read(lab.Query.PIDS, ep, d), "queue_identity")
        rows = lab.unique_by(lab.rows(lab._read(lab.Query.LINKS, ep, d)), "ifname")
        row = rows[v.name]
        lab.need(set(rows) == {"lo", ep.interface} and "UP" in lab.flags(row)
                 and row["qdisc"] == ("noqueue" if kind == "plain" else "netem")
                 and not row.keys() & {"master", "xdp", "ifalias", "altnames"}, "queue_device")
        devices.append(row)
        text = _tc(lab, ep, d, "show", kind)
        queue_counters(text, kind)
        texts.append(text)
    for i, v in enumerate((pair.client, pair.server)):
        ep = ends[i]
        lab.need(lab.read_end(devices[i], v.namespace, v.peer_namespace, ends[1-i].namespace,
                 devices[1-i], lab._read(lab.Query.IDS, ep, d)) == v
                 and control.adapter._pin(ep.namespace) == v.namespace, "queue_peer")
    return texts


def _three(lab: ModuleType, control, book, batches: tuple, d, book_hashes: tuple) -> dict:
    started = time.monotonic_ns()
    def until(seconds: int):
        return lab.Deadline(min(d.end, started / 1e9 + seconds))

    streams, children, records, released = {}, {}, {}, {}
    links = tuple(lab.p.Link)
    servers = ("s1", "s2", "s3")
    clients = ("c1", "c2", "c3")
    with ExitStack() as stack, selectors.DefaultSelector() as poll:
        def start(link, role: str) -> None:
            client, server = lab.endpoints(book.plan, link)
            pair = book.pair(link)
            key = role + str(link.value)
            batch = batches[link.value - 1]
            if role == "s":
                ep, peer, v, digest = server, client, pair.server, book_hashes[1]
            else:
                ep, peer, v, digest = client, server, pair.client, book_hashes[0]
            child = lab._launch(lab, stack, book, ep, peer, batch, digest, matrix=True)
            children[key] = child
            released[key] = child.released_ns
            records[key] = lab._register(lab, poll, child, ep, v, book, batch, key)
            for stream in ("out", "err"):
                streams[key, stream] = bytearray()

        def alive() -> None:
            lab.need(all(not lab._exited(children[k]) for k in servers)
                     and sum(k.data[0] in servers for k in poll.get_map().values()) == 6,
                     "early_server")

        ready_by = until(3)
        for link in links:
            control._active(ready_by)
            start(link, "s")
        while True:
            control._active(ready_by)
            alive()
            if all(streams[k, "err"] == f"READY 4200{k[1]}\n".encode() for k in servers):
                break
            lab._drain(lab, poll, streams, ready_by)
        ready = time.monotonic_ns()
        for link in links:
            alive()
            control._active(until(5))
            start(link, "c")
        control._active(until(5))
        lab.need(released["c3"] - released["c1"] <= 250_000_000, "skew")
        pending = set(clients)
        while pending:
            alive()
            deadline = lab.Deadline(min(until(40).end, min(released[k] for k in pending) / 1e9 + 35))
            control._active(deadline)
            lab._drain(lab, poll, streams, deadline)
            for key in tuple(pending):
                if all(k.data[0] != key for k in poll.get_map().values()) and lab._exited(children[key]):
                    lab._finish(lab, poll, streams, key, children[key], records[key], deadline)
                    pending.remove(key)
        alive()
        control._active(until(40))
        stopping = time.monotonic_ns()
        stop = lab.Deadline(min(until(44).end, stopping / 1e9 + 2))
        for key in servers:
            lab.need(not lab._exited(children[key]), "early_server")
            os.kill(children[key].pid, signal.SIGTERM)
        while poll.get_map():
            control._active(stop)
            lab._drain(lab, poll, streams, stop)
        for key in servers:
            lab._finish(lab, poll, streams, key, children[key], records[key], stop)
        control._active(stop)
    control._active(until(44))
    return dict(started=started, ready=ready, stopping=stopping, finished=time.monotonic_ns(),
                released=released, records=records, batches=batches,
                ready_lines=[streams[k, "err"].decode("ascii") for k in servers],
                data=[base64.b64encode(streams[k, "out"]).decode("ascii") for k in clients])


def matrix(lab: ModuleType, control, book, d, number: int, ids: tuple, hashes: tuple) -> None:
    folder, version = lab._deployment()
    lab.need(folder.name == "nd4." + book.journal.tag and version == book.controller
             and book.phase == "setup" and not book.deletes and not control.errors
             and book.results == ("exit:0",) * 30 and all(
                 e.outcome is lab.p.Outcome.CONFIRMED for e in book.journal.entries), "prefix")
    path = Path("/run/nd44." + book.journal.tag)
    with path.open("xb", buffering=0) as journal:
        lab.secure(os.fstat(journal.fileno()), 0o600)
        def record(event: str, **fields) -> None:
            line = lab.canonical(dict(event=event, ns=time.monotonic_ns(), **fields)) + b"\n"
            lab.need(len(line) <= EVENT_LIMIT and journal.tell() + len(line) <= ROUND_LIMIT
                     and journal.write(line) == len(line), "journal")
            os.fsync(journal.fileno())

        def baseline(deadline) -> None:
            plan = control._fresh(book, deadline)
            lab.need(not plan.blocked and not plan.already_absent and not control.errors, "baseline")

        def snapshot(profiles: tuple) -> list:
            return [_pair_state(lab, control, book, link, profiles[link.value-1], d)
                    for link in lab.p.Link]

        record("begin", run=book.run_id, number=number, controller=os.getpid(),
               seed="unsupported", count=100, timeout_ms=200)
        for stage, (window, batches) in zip(PROFILES, ids, strict=True):
            profiles = PROFILES[stage]
            control._active(d)
            baseline(d)
            initial = snapshot(PROFILES["A"])
            record("base", stage=stage, window=window, queues=initial)
            rollback = None

            def change(link, profile: str, action: str) -> None:
                nonlocal rollback
                if action == "add":
                    deadline = d
                else:
                    if rollback is None:
                        control._undo_deadline = lab.budget(120)
                        rollback = lab.budget(20)
                    deadline = rollback
                old, new = ("plain", profile) if action == "add" else (profile, "plain")
                ep = lab.endpoints(book.plan, link)[1]
                before = _pair_state(lab, control, book, link, old, deadline)
                fields = dict(stage=stage, link=link.name, device=ep.interface, kind=profile)
                record(action, **fields, queues=before)
                if action == "add":
                    control._active(d)
                _tc(lab, ep, deadline, action, profile)
                if action == "add":
                    stack.callback(change, link, profile, "del")
                after = _pair_state(lab, control, book, link, new, deadline)
                record(action + "_ok", **fields, queues=after)

            with ExitStack() as stack:
                for link in lab.p.Link:
                    profile = profiles[link.value - 1]
                    if profile != "plain":
                        change(link, profile, "add")
                record("before", stage=stage, queues=snapshot(profiles))
                values = _three(lab, control, book, batches, d, hashes)
                record("sample", stage=stage, **values)
                record("after", stage=stage, queues=snapshot(profiles))
            control._undo_deadline = None
            baseline(d)
            record("restored", stage=stage, queues=snapshot(PROFILES["A"]))
            control._active(d)
        record("end", run=book.run_id)

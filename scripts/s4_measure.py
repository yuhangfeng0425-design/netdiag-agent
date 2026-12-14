"""Sealed L1 hook and shared process supervision. No CLI, JSON interpretation of probe output, or external sink."""
import base64
from contextlib import ExitStack
import os
from pathlib import Path
import selectors
import signal
import time
from types import ModuleType

_READY = b"READY 42001\n"


def _abort(lab: ModuleType, child) -> None:
    """ExitStack callback for owned session leaders, including launch failures."""
    if child.returncode is not None:
        return
    # Popen.kill/terminate implicitly poll and can reap a dead leader before
    # its descendants close inherited pipes. Retain ownership through killpg.
    try:
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        result = lab.supervise(child, lab.budget(2))
        lab.need(result.status.startswith("exit:"), "probe_reap")


def _register(lab: ModuleType, poll: selectors.BaseSelector, child, ep, veth, book,
              batch: str, key: str = "") -> dict:
    # Same protected inode still held by the launcher's ExitStack. Cross-check
    # the actual issuance, even when the child has already consumed both FDs.
    role = ep.role.value
    tag = lab.sha((batch + role).encode("ascii"))[:12] if key else book.journal.tag
    path = Path("/run/nd42." + tag) / role
    lab.secure(path.lstat(), 0o400)
    raw = path.read_bytes()
    fields = raw.decode("ascii").split()
    ns = veth.namespace
    lab.need(len(fields) == 22 and fields[:10] == [
        "ND42v1", tag, role, ep.link.name, book.run_id, batch,
        "100" if key else "5", "200", ep.address, str(ep.port)]
        and fields[12:15] == [book.journal.boot_id, str(child.pid), str(os.getpid())]
        and fields[16:18] == [str(ns.device), str(ns.inode)], "registration")
    pipes = []
    for stream, name in ((child.stdout, "out"), (child.stderr, "err")):
        pipes.append(os.fstat(stream.fileno()).st_ino)
        os.set_blocking(stream.fileno(), False)
        poll.register(stream, selectors.EVENT_READ, (key or role, name))
    return dict(role=role, address=ep.address, port=ep.port, interface=veth.name,
                ifindex=veth.ifindex, namespace=[ns.device, ns.inode], pid=child.pid,
                start_ticks=int(fields[15]), grant_sha256=lab.sha(raw), stdout_pipe=pipes[0],
                gate_device=int(fields[18]), gate_inode=int(fields[19]),
                stderr_pipe=pipes[1], issued_ns=int(fields[20]))


def _drain(lab: ModuleType, poll: selectors.BaseSelector, streams: dict, deadline) -> None:
    for key, _ in poll.select(min(0.025, deadline.left())):
        deadline.left()
        role, name = key.data
        dst = streams[role, name]
        limit = 65536 if name == "out" else 4096
        try:
            block = os.read(key.fd, min(8192, limit + 1 - len(dst)))
        except BlockingIOError:
            continue
        if not block:
            poll.unregister(key.fd)
            continue
        lab.need(len(dst) + len(block) <= limit, role + "_" + name + "_limit")
        dst.extend(block)
        if role.startswith("s"):
            ready = _READY if role == "s" else f"READY 4200{role[1]}\n".encode()
            lab.need(name == "err" and ready.startswith(dst), "server_output")
        elif name == "err":
            raise lab.Blocked("client_diagnostic")


def _exited(child) -> bool:
    return bool(os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT))


def _finish(lab: ModuleType, poll: selectors.BaseSelector, streams: dict, role: str,
            child, record: dict, deadline) -> None:
    lab.need(not any(key.data[0] == role for key in poll.get_map().values()), role + "_eof")
    # Keep the leader waitable until both EOFs, then reuse group cleanup and
    # real wait status. Once EOF was observed a second drain must be empty.
    result = lab.supervise(child, deadline)
    lab.need(result.status == "exit:0" and not result.out and not result.err,
             role + "_" + result.status)
    record.update(finished_ns=time.monotonic_ns(), returncode=child.returncode,
                  stdout_bytes=len(streams[role, "out"]), stderr_bytes=len(streams[role, "err"]),
                  stdout_eof=True, stderr_eof=True)


def _collect(lab: ModuleType, probe: ModuleType, control, book, window: str,
             batch: str, client_hash: str, server_hash: str) -> dict:
    link = lab.p.Link.L1
    pair = book.pair(link)
    client, server = lab.endpoints(book.plan, link)
    lab.need(pair and pair.client.name == client.interface and pair.server.name == server.interface
             and book.phase == "setup" and not book.deletes and not control.errors
             and book.results == ("exit:0",) * 10
             and all(e.outcome is lab.p.Outcome.CONFIRMED and e.step.link is link
                     for e in book.journal.entries), "prefix")
    control._active(lab.budget(3))
    deadline = lab.budget(12)
    ready_by = lab.budget(3)
    streams = {(r, k): bytearray() for r in ("c", "s") for k in ("out", "err")}
    with ExitStack() as stack, selectors.DefaultSelector() as poll:
        srv = probe._launch(lab, stack, book, server, client, batch, server_hash)
        s = _register(lab, poll, srv, server, pair.server, book, batch)
        while streams["s", "err"] != _READY:
            control._active(ready_by)
            lab.need(not _exited(srv) and len(poll.get_map()) == 2, "early_server")
            _drain(lab, poll, streams, ready_by)
        control._active(ready_by)
        lab.need(not _exited(srv) and len(poll.get_map()) == 2, "early_server")
        cli = probe._launch(lab, stack, book, client, server, batch, client_hash)
        c = _register(lab, poll, cli, client, pair.client, book, batch)
        while True:
            control._active(deadline)
            lab.need(not _exited(srv) and sum(k.data[0] == "s"
                     for k in poll.get_map().values()) == 2, "early_server")
            if len(poll.get_map()) == 2 and _exited(cli):
                break
            _drain(lab, poll, streams, deadline)
        _finish(lab, poll, streams, "c", cli, c, deadline)
        control._active(deadline)
        lab.need(not _exited(srv), "early_server")
        os.kill(srv.pid, signal.SIGTERM)
        stop = lab.budget(2)
        while poll.get_map():
            control._active(stop)
            _drain(lab, poll, streams, stop)
        _finish(lab, poll, streams, "s", srv, s, stop)
        control._active(stop)
    return dict(run=book.run_id, window=window, batch=batch, link="L1", count=5, timeout_ms=200,
                controller=os.getpid(), client=c, server=s, ready=streams["s", "err"].decode(),
                data=base64.b64encode(streams["c", "out"]).decode("ascii"))


def measure(lab: ModuleType, probe: ModuleType, control, book, window: str, batch: str,
            client_hash: str, server_hash: str) -> None:
    folder, version = lab._deployment()
    lab.need(folder.name == "nd4." + book.journal.tag and version == book.controller,
             "deployment")
    event = _collect(lab, probe, control, book, window, batch, client_hash, server_hash)
    # Re-check both ends (including the noqueue inventory) after probe reaping.
    plan = control._fresh(book, lab.budget(10))
    lab.need(not plan.blocked and not plan.already_absent and not control.errors, "post_probe")
    event["queue"] = "noqueue"
    lab.need(lab.report(1, lab.canonical(event) + b"\n"), "probe_report")


def deliver(window: str, receiver: int, payload: bytes) -> None:
    """Fixed supervisor only, after verified cleanup. No filesystem endpoint."""
    import socket
    import struct

    if os.geteuid() != 0 or not 0 < len(payload) <= 2 << 20:
        raise ValueError("delivery")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(2)
        channel.connect("\0netdiag.s43." + window)
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("3i", credentials) != (receiver, 1000, 1000):
            raise ValueError("receiver")
        channel.sendall(b"ND43" + len(payload).to_bytes(4, "big") + payload)


def watch_controller(lab: ModuleType, child, start: int, work: int, cleanup: int) -> dict:
    """Supervise a sealed controller independently of the final receiver.

    Never infer topology cleanup here. Even a successful exit still needs the
    ledger, a separate inspection, grant revocation and host comparison.
    """
    hard = start / 1e9 + work + cleanup
    streams = [bytearray(), bytearray()]
    failure = ""
    eof = [False, False]
    try:
        with selectors.DefaultSelector() as poll:
            for index, pipe in enumerate((child.stdout, child.stderr)):
                os.set_blocking(pipe.fileno(), False)
                poll.register(pipe, selectors.EVENT_READ, index)
            while True:
                remaining = hard - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                if not poll.get_map() and _exited(child):
                    break
                for key, _ in poll.select(min(remaining, 0.05)):
                    buf = streams[key.data]
                    try:
                        part = os.read(key.fd, min(8192, 65537 - len(buf)))
                    except BlockingIOError:
                        continue
                    if not part:
                        eof[key.data] = True
                        poll.unregister(key.fd)
                    elif len(buf) + len(part) > 65536:
                        raise OverflowError()
                    else:
                        buf.extend(part)
    except BaseException as exc:
        failure = type(exc).__name__
        # TERM only a waitable owner. The controller's signal handler stops
        # dispatch, allowing its finally blocks to undo verified resources.
        try:
            if not _exited(child):
                os.kill(child.pid, signal.SIGTERM)
        except OSError:
            failure = "ownership_lost"
    finally:
        try:
            if failure:
                hard = min(hard, time.monotonic() + cleanup)
            while not _exited(child) and time.monotonic() < hard:
                time.sleep(0.01)
        finally:
            try:
                _abort(lab, child)
            except lab.Blocked:
                failure = "reap_failed"
    return dict(rc=child.returncode, stdout=streams[0].decode("ascii", "replace"),
                stderr=streams[1].decode("ascii", "replace"), eof=eof, failure=failure,
                elapsed_ns=time.monotonic_ns() - start)

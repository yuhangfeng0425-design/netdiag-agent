"""Fixed L1 experiment for the sealed lifecycle deployment. No standalone CLI.

The installer binds the two executable hashes and calls run_l1 at the verified
ten-action prefix. The ledger, private deployment and cleanup stay with s4_lab.
"""
import base64
from contextlib import ExitStack
import os
from pathlib import Path
import resource
import signal
import select
import subprocess
import time
from types import ModuleType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scripts import s4_lab, s4_plan

COUNT, TIMEOUT_MS = 5, 200


def _limits(pid: int) -> None:
    for key, value in ((resource.RLIMIT_CORE, (0, 0)), (resource.RLIMIT_NOFILE, (32, 32)),
                       (resource.RLIMIT_CPU, (10, 15)), (resource.RLIMIT_AS, (256 << 20,) * 2)):
        resource.prlimit(pid, key, value)
        if resource.prlimit(pid, key) != value:
            raise RuntimeError("limits")


# In the sealed deployment both modules share the same isolated namespace.
if __name__ != "__main__":
    from scripts.s4_measure import _abort, _exited


def _remove_directory(lab: ModuleType, folder: Path, original: os.stat_result) -> None:
    current = folder.lstat()
    lab.secure(current, 0o711, True)
    lab.need(os.path.samestat(original, current), "directory_changed")
    folder.rmdir()


def _revoke(lab: ModuleType, path: Path, original: os.stat_result) -> None:
    current = path.lstat()
    lab.secure(current, 0o400)
    lab.need(os.path.samestat(original, current), "grant_changed")
    path.unlink()


def _launch(lab: ModuleType, stack: ExitStack, book: "s4_lab.Ledger",
            ep: "s4_plan.Endpoint", peer: "s4_plan.Endpoint", batch: str,
            binary_hash: str, *, matrix: bool = False) -> subprocess.Popen[bytes]:
    tag, role = book.journal.tag, ep.role.value
    folder = Path("/run/nd42." + tag)
    lab.secure(folder.lstat(), 0o711, True)
    binary = folder / ("probe_lab_server" if role == "s" else "probe_lab_client")
    lab.secure(binary.lstat(), 0o511)
    lab.need(lab.sha(binary.read_bytes()) == binary_hash, "binary_hash")
    ns = book.namespace(ep.link, ep.role)
    net = "/run/netns/" + ep.namespace
    lab.need(ns == lab.identity(os.stat(net, follow_symlinks=False)), "namespace_changed")
    count = COUNT
    if matrix:
        # The C grant verifier expects one file per role under a 12-hex tag.
        # Never overwrite an outstanding grant to launch the next link.
        count = 100
        tag = lab.sha((batch + role).encode("ascii"))[:12]
        folder = Path("/run/nd42." + tag)
        folder.mkdir(0o700)
        folder.chmod(0o711)
        original_dir = folder.lstat()
        lab.secure(original_dir, 0o711, True)
        stack.callback(_remove_directory, lab, folder, original_dir)
    path = folder / role
    with ExitStack() as temp:
        writer = temp.enter_context(os.fdopen(os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb"))
        original = os.fstat(writer.fileno())
        stack.callback(_revoke, lab, path, original)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        temp.callback(os.close, fd)
        lab.need(os.path.samestat(original, os.fstat(fd)), "grant_changed")
        gate, send = os.pipe()
        temp.callback(os.close, gate)
        temp.callback(os.close, send)
        pipe = os.fstat(gate)
        args = ["/usr/bin/nsenter", "--no-fork", "--net=" + net, "--",
                "/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
                "--no-new-privs", str(binary), "--tag", tag,
                "--grant-fd", str(fd), "--gate-fd", str(gate)]
        child = subprocess.Popen(args, cwd="/", env=lab.ENV, start_new_session=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, bufsize=0, pass_fds=(fd, gate))
        stack.callback(_abort, lab, child)
        _limits(child.pid)
        start = int(Path(f"/proc/{child.pid}/stat").read_bytes().rsplit(b")", 1)[1].split()[19])
        issued = time.monotonic_ns()
        fields = ("ND42v1", tag, role, ep.link.name, book.run_id, batch, count, TIMEOUT_MS,
                  ep.address, ep.port, peer.address, peer.port, book.journal.boot_id,
                  child.pid, os.getpid(), start, ns.device, ns.inode, pipe.st_dev, pipe.st_ino,
                  issued, issued + 3_000_000_000)
        record = (" ".join(map(str, fields)) + "\n").encode("ascii")
        lab.need(len(record) <= 512 and writer.write(record) == len(record), "grant_write")
        writer.close()
        lab.need(os.write(send, b"!") == 1, "release")
        child.released_ns = time.monotonic_ns()
    return child


def run_l1(lab: ModuleType, control: "s4_lab.Lifecycle", book: "s4_lab.Ledger",
           client_hash: str, server_hash: str) -> None:
    """One batch only. Return bounded opaque bytes to the experiment operator."""
    directory, version = lab._deployment()
    lab.need(directory.name == "nd4." + book.journal.tag and version == book.controller
             and book.phase == "setup" and not book.deletes and not control.errors
             and book.results == ("exit:0",) * 10 and not control.cleaning, "probe_prefix")
    link = lab.p.Link.L1
    pair = book.pair(link)
    client, server = lab.endpoints(book.plan, link)
    lab.need(pair and pair.client.name == client.interface and pair.server.name == server.interface
             and all(e.outcome is lab.p.Outcome.CONFIRMED and e.step.link is link
                     for e in book.journal.entries), "probe_identity")
    deadline = lab.budget(12)
    control._active(deadline)
    batch = os.urandom(16).hex()
    with ExitStack() as stack:
        srv = _launch(lab, stack, book, server, client, batch, server_hash)
        lab.need(select.select([srv.stderr], [], [], min(3, deadline.left()))[0], "ready_timeout")
        ready = os.read(srv.stderr.fileno(), 128)
        lab.need(ready == b"READY 42001\n" and not _exited(srv), "server_ready")
        control._active(deadline)
        cli = _launch(lab, stack, book, client, server, batch, client_hash)
        result = lab.supervise(cli, deadline)
        lab.need(result.status == "exit:0" and not result.err and 0 < len(result.out) <= 2400,
                 "client_result")
        control._active(deadline)
        lab.need(not _exited(srv), "server_exit")
        os.kill(srv.pid, signal.SIGTERM)
        end = lab.supervise(srv, lab.budget(2))
        lab.need(end.status == "exit:0" and not end.out and not end.err, "server_result")
    event = dict(run_id=book.run_id, batch_id=batch, link_id=link.name, ready=ready.decode(),
                 server_pid=srv.pid, client_pid=cli.pid, client=result.status, server=end.status,
                 stdout_b64=base64.b64encode(result.out).decode("ascii"))
    lab.need(lab.report(1, lab.canonical(event) + b"\n"), "probe_report")

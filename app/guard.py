"""Linux-only isolated guardian. No user-controlled executable or shell."""
import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


# Reserved for refusal before Popen. Never propagate a worker exit code as this.
UNAVAILABLE = 78


def prepare(path: Path) -> bool:
    """Check in the single-threaded guardian itself, before it owns any child."""
    try:
        prctl = ctypes.CDLL(None).prctl
        # Linux SET/GET_CHILD_SUBREAPER and SET/GET_PDEATHSIG.
        # The importer may start a parser in a separate session.
        for setter, getter, value in ((36, 37, 1), (1, 2, signal.SIGTERM)):
            actual = ctypes.c_int()
            if (prctl(setter, value, 0, 0, 0)
                    or prctl(getter, ctypes.byref(actual), 0, 0, 0)
                    or actual.value != value):
                return False
        return not path.read_text(encoding="ascii").strip()
    except (OSError, ValueError, AttributeError):
        return False


def supervise(worker: Path) -> int:
    parent, end = map(int, sys.argv[1:])
    cancelled = False

    def cancel(*_):
        nonlocal cancelled
        cancelled = True

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)
    path = Path(f"/proc/self/task/{os.getpid()}/children")
    if not prepare(path):
        return UNAVAILABLE

    def active() -> bool:
        return not cancelled and os.getppid() == parent and time.monotonic_ns() < end

    if not active():
        return 2
    child = subprocess.Popen([sys.executable, "-I", "-B", "-S", str(worker), str(end), str(os.getpid())],
                             close_fds=True)
    try:
        while active():
            if child.poll() is not None:
                return 0 if child.returncode == 0 else 3
            time.sleep(min(.01, max(0, (end - time.monotonic_ns()) / 1e9)))
        return 2
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=.5)
        # Only direct, unreaped children of this single-threaded guardian.
        until = time.monotonic() + .5
        while ids := path.read_text(encoding="ascii").split():
            if time.monotonic() >= until:
                raise TimeoutError
            for pid in map(int, ids):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, os.WNOHANG)
            time.sleep(.002)


if __name__ == "__main__":
    sys.exit(supervise(ROOT / "app/worker.py"))

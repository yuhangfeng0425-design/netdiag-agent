"""Test-only subprocess, never imported by the analyzer."""

import os
from pathlib import Path
import fcntl
import resource
import runpy
import signal
import sys
import time


def main() -> int:
    launcher, fd, soft, hard, memory, nofile, mode, directory = sys.argv[1:]
    root = Path(directory)
    assert os.getpgrp() == os.getpid()
    assert os.read(0, 1) == b""
    assert "PARSER_BIN" not in os.environ
    if mode in ("limits", "broken", "cpu"):
        # Intercept exec only in this isolated test interpreter. Exercise the
        # actual launcher including setrlimit, without a production override.
        sys.argv = [launcher, fd, soft, hard, memory, nofile]
        if mode == "broken":
            resource.setrlimit(resource.RLIMIT_NOFILE, (8, 8))

        def inspect(path: str, args: list[str], env: dict[str, str]) -> None:
            assert path == str(Path(launcher).parents[1] / "build/packet_parser")
            assert args == [path, "--input", f"/proc/self/fd/{fd}"]
            assert env == {"LC_ALL": "C"}
            assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
            assert resource.getrlimit(resource.RLIMIT_CPU) == (int(soft), int(hard))
            assert resource.getrlimit(resource.RLIMIT_AS) == (int(memory),) * 2
            assert resource.getrlimit(resource.RLIMIT_NOFILE) == (int(nofile),) * 2
            if mode == "cpu":
                signal.signal(signal.SIGXCPU, signal.SIG_DFL)
                while True:
                    pass
            raise SystemExit(0)

        os.execve = inspect
        runpy.run_path(launcher, run_name="__main__")
        return 99
    if mode == "orphan":
        if os.fork():
            os._exit(0)
        (root / "child").write_text(str(os.getpid()))
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(60)
    if mode == "mutate":
        with open(f"/proc/self/fd/{fd}", "r+b") as f:
            f.write(b"x")
            os.utime(f.fileno(), ns=(1, 1))
    if mode == "no_lf":
        os.write(1, b"x" * 4097)
        time.sleep(60)
    if mode == "both":
        fcntl.fcntl(1, fcntl.F_SETPIPE_SZ, 4096)
        fcntl.fcntl(2, fcntl.F_SETPIPE_SZ, 4096)
        lines = (root / "stdout").read_bytes().splitlines(keepends=True)
        for n in range(64):
            os.write(2, b"d" * 1024)
            os.write(1, b"".join(lines[n*4:n*4+4]))
    else:
        for i, name in enumerate(("stdout", "stderr"), 1):
            data = (root / name).read_bytes()
            while data:
                data = data[os.write(i, data):]
    if mode == "sleep":
        time.sleep(60)
    if mode == "closed":
        os.close(1)
        os.close(2)
        time.sleep(60)
    if mode == "kill":
        os.kill(os.getpid(), signal.SIGKILL)
    return int(mode) if mode.isdigit() else 0


if __name__ == "__main__":
    sys.exit(main())

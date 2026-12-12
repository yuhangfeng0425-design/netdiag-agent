"""Private bootstrap. Run isolated, without site initialization, then replace this process."""

import os
import resource
import sys

_PARSER = os.path.join(os.path.dirname(os.path.dirname(__file__)), "build", "packet_parser")


def main() -> int:
    try:
        fd, soft, hard, memory, nofile = map(int, sys.argv[1:])
        # The bootstrap is also fail-closed when called with invalid numbers.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from models import ParserLimits
        ParserLimits(cpu_soft=soft, cpu_hard=hard, address_bytes=memory, nofile=nofile)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (soft, hard))
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
        os.execve(_PARSER, [_PARSER, "--input", f"/proc/self/fd/{fd}"], {"LC_ALL": "C"})
    except (OSError, ValueError, OverflowError):
        return 125  # No fallback to an unrestricted invocation.


if __name__ == "__main__":
    sys.exit(main())

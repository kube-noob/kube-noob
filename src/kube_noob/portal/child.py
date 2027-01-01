"""What the portal starts for each question: it limits itself, and then is the command line (G721)."""

from __future__ import annotations

import contextlib
import resource
import sys


def limit(seconds: int, memory: int, output: int) -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds + 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (output, output))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with contextlib.suppress(ValueError, OSError):  # macOS has no such limit
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))


if __name__ == "__main__":
    limit(*(int(x) for x in sys.argv[1:4]))
    from kube_noob.cli import main

    sys.exit(main(sys.argv[4:]))

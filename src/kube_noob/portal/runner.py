"""Runs the command line for the portal: a child process in an empty folder, with limits, no cluster and no
configuration of its own (G721)."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from kube_noob.errors import KubeNoobError

SECONDS = 120.0
SECONDS_OF_WORK = 120
MEMORY = 3 * 1024**3
MAX_OUTPUT = 16 * 1024 * 1024
AT_ONCE = 2
WAIT = 20.0
_SLOTS = threading.BoundedSemaphore(AT_ONCE)


class RunError(KubeNoobError):
    """It did not run to its end. Never an answer."""

    def __init__(self, message: str, busy: bool = False) -> None:
        super().__init__(message)
        self.busy = busy


@dataclass(frozen=True)
class Ran:
    code: int
    out: str
    err: str


def _environment(home: Path, cache: Path, online: bool) -> dict[str, str]:
    """Nothing of the server's own environment but what Python and a proxy need: no token, no kubeconfig."""
    kept = ("PATH", "LANG", "LC_ALL", "PYTHONPATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "VIRTUAL_ENV", "SYSTEMROOT")
    proxy = ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "REQUESTS_CA_BUNDLE") if online else ()
    env = {k: v for k in (*kept, *proxy) if (v := os.environ.get(k))}
    env |= {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home),
        "XDG_DATA_HOME": str(home),
        "XDG_CACHE_HOME": str(cache),
        "KUBECONFIG": os.devnull,
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
    }
    if not online:
        env["KUBE_NOOB_OFFLINE"] = "1"
    return env


def run(args: list[str], files: Mapping[str, bytes], cache: Path, *, online: bool = False, form: str = "json") -> Ran:
    """``kube-noob --format FORM ARGS`` in a folder that holds only ``files``. Names are the portal's own, never the
    client's. Raises RunError when it is stopped, too long or too much."""
    if not _SLOTS.acquire(timeout=WAIT):
        raise RunError("the portal is busy with other questions: ask again in a moment", busy=True)
    try:
        with tempfile.TemporaryDirectory(prefix="kube-noob-portal-") as tmp:
            work, home = Path(tmp) / "work", Path(tmp) / "home"
            work.mkdir()
            home.mkdir()
            for name, body in files.items():
                if Path(name).name != name or name.startswith("."):
                    raise RunError("a file name of the portal's own is not one")
                (work / name).write_bytes(body)
            out, err = Path(tmp) / "out", Path(tmp) / "err"
            with out.open("wb") as o, err.open("wb") as e:
                limits = [str(SECONDS_OF_WORK), str(MEMORY), str(MAX_OUTPUT * 8)]
                child = subprocess.Popen(  # a fixed program, and every argument is checked by `checks`
                    [sys.executable, "-m", "kube_noob.portal.child", *limits, "--format", form, *args],
                    cwd=work,
                    stdin=subprocess.DEVNULL,
                    stdout=o,
                    stderr=e,
                    env=_environment(home, cache, online),
                    start_new_session=True,
                )
                try:
                    code = child.wait(timeout=SECONDS)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
                    raise RunError(
                        f"it took longer than {SECONDS:g} seconds and was stopped: give it less at once"
                    ) from None
            if out.stat().st_size > MAX_OUTPUT:
                raise RunError("the answer is larger than the portal shows: use the command line for this one")
            if code < 0:
                raise RunError("it ran out of memory or time and was stopped: give it less at once")
            return Ran(code, out.read_text("utf-8", "replace"), err.read_text("utf-8", "replace")[-4000:])
    finally:
        _SLOTS.release()

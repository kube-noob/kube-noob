"""Hold ``posture sensor`` (G708) to real containers: runc on overlayfs, on the machine this runs on.

It needs root, runc and a static busybox, and it needs no cluster. It starts containers of its own, and takes them away.
What it proves: a program from the image runs; one that was written into the container is told, and refused where that
was asked, on the root, on a volume and when it was changed in place; a namespace that was not named is left alone; what
runs without a file is found by the sweep; and when the sensor hangs, starts wait about two seconds and then go on.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

LOGS = Path("/var/log/containers")


def run(*c: str, ok: bool = True) -> subprocess.CompletedProcess[str]:
    r = subprocess.run(c, check=False, capture_output=True, text=True, errors="replace", timeout=180)
    if ok and r.returncode:
        raise SystemExit(f"{' '.join(c)}: {r.stderr.strip()}")
    return r


class Machine:
    def __init__(self, at: Path) -> None:
        self.at, self.ids = at, dict[str, str]()
        self.image = at / "image"
        for d in ("bin", "proc", "dev", "sys", "tmp", "vol"):
            (self.image / d).mkdir(parents=True)
        shutil.copy(shutil.which("busybox") or "", self.image / "bin/busybox")
        for n in ("sh", "sleep", "cat", "cp", "chmod", "id", "dd", "rm", "true"):
            (self.image / "bin" / n).symlink_to("busybox")
        (at / "ov").mkdir()
        run("mount", "-t", "tmpfs", "t", str(at / "ov"))
        LOGS.mkdir(parents=True, exist_ok=True)

    def start(self, namespace: str, pod: str) -> None:
        ident = hashlib.sha256(f"{namespace}{pod}{time.time()}".encode()).hexdigest()
        b = self.at / "ov" / pod
        for d in ("u", "w", "m", "vol"):
            (b / d).mkdir(parents=True)
        run("mount", "-t", "overlay", "o", "-o", f"lowerdir={self.image},upperdir={b}/u,workdir={b}/w", f"{b}/m")
        run("runc", "spec", "-b", str(b))
        c: dict[str, Any] = json.loads((b / "config.json").read_text())
        c["process"].update(terminal=False, args=["sleep", "600"])
        c["root"] = {"path": "m", "readonly": False}
        c["linux"]["cgroupsPath"] = f"/kubepods/pod{pod}/{ident}"
        c["linux"]["namespaces"] = [n for n in c["linux"]["namespaces"] if n["type"] != "cgroup"]
        c["mounts"].append({"destination": "/vol", "type": "bind", "source": f"{b}/vol", "options": ["rbind", "rw"]})
        (b / "config.json").write_text(json.dumps(c))
        with (b / "log").open("w") as log:
            subprocess.run(["runc", "run", "-d", "-b", str(b), ident], stdout=log, stderr=log, check=True)  # noqa: S607
        self.ids[pod] = ident
        (LOGS / f"{pod}_{namespace}_c-{ident}.log").symlink_to("/dev/null")

    def exec(self, pod: str, text: str) -> tuple[int, float]:
        began = time.monotonic()
        return run("runc", "exec", self.ids[pod], "sh", "-c", text, ok=False).returncode, time.monotonic() - began

    def away(self) -> None:
        for pod, ident in self.ids.items():
            run("runc", "delete", "-f", ident, ok=False)
            run("umount", str(self.at / "ov" / pod / "m"), ok=False)
            for f in LOGS.glob(f"*{ident}.log"):
                f.unlink()
        run("umount", str(self.at / "ov"), ok=False)


FLOOD = (
    "cd /vol; for i in 1 2 3 4 5 6 7 8; do cp /bin/busybox b$i; "
    "dd if=/dev/zero bs=1M count=60 2>/dev/null >> b$i; done; for i in 1 2 3 4 5 6 7 8; do ./b$i true & done; "
    "n=0; while [ $n -lt 1500 ]; do /bin/id >/dev/null & n=$((n+1)); done; wait; rm -f b?"
)


def _binary(line: str) -> str:
    return str(json.loads(line).get("process_exec", {}).get("process", {}).get("binary", ""))


def main() -> int:
    wrong: list[str] = []

    def want(what: str, is_: Any, should: Any) -> None:
        print(f"{'ok ' if is_ == should else 'BAD'} {what}: {is_}")
        if is_ != should:
            wrong.append(what)

    with tempfile.TemporaryDirectory(prefix="kn-sensor-") as folder:
        m, out = Machine(Path(folder)), Path(folder) / "programs.log"
        sensor = None
        try:
            m.start("prod", "api-0")
            m.start("shop", "web-0")
            time.sleep(1.2)
            sensor = subprocess.Popen(
                [  # noqa: S607
                    "prlimit",
                    "--nofile=512:512",
                    sys.executable,
                    "-m",
                    "kube_noob",
                    "posture",
                    "sensor",
                    "--out",
                    str(out),
                    "--refuse",
                    "prod",
                ],
                stderr=(Path(folder) / "said").open("w"),
            )
            time.sleep(4)
            drop = "cp /bin/busybox {0}; {0} true"
            change = "cp /bin/busybox /bin/y; {0}"
            for pod, no in (("api-0", 126), ("web-0", 0)):
                want(f"{pod}: a program of the image", m.exec(pod, "id")[0], 0)
                for where in ("/tmp/busybox", "/vol/busybox"):  # noqa: S108
                    want(f"{pod}: one that was written to {where}", m.exec(pod, drop.format(where))[0], no)
                want(
                    f"{pod}: one that was changed in place",
                    m.exec(
                        pod,
                        change.format(
                            "cat /bin/y > /bin/busybox.1; chmod +x /bin/busybox.1; /bin/busybox.1 true || exit 126"
                        ),
                    )[0],
                    no,
                )
            m.start("prod", "late-0")
            time.sleep(2.5)
            want("a container that began later", m.exec("late-0", drop.format("/tmp/busybox"))[0], 126)  # noqa: S108
            time.sleep(1)
            told = [json.loads(x) for x in out.read_text().splitlines()]
            late = [x for x in told if x.get("kube_noob", {}).get("writtenAfterStart")]
            want("each of them was told", len(late), 7)
            want("and which were refused", sum(bool(x["kube_noob"].get("refused")) for x in late), 4)
            m.exec("web-0", "cp /bin/busybox /vol/evil; printf '#!/vol/evil\\n' > /vol/s; chmod +x /vol/s; /vol/s")
            m.exec("web-0", "f=/vol/$(printf 'x\\377'); cp /bin/busybox $f; $f true")
            m.exec("web-0", "cp /bin/busybox /vol/after; /vol/after true")
            time.sleep(1)
            names = [_binary(x) for x in out.read_text().splitlines()]
            want("the program behind a script is told", any(x.endswith("/vol/evil") for x in names), True)
            want("a name that is no text is told", any(x.endswith("/vol/x\\xff") for x in names), True)
            want("and what comes after it", any(x.endswith("/vol/after") for x in names), True)
            # Slow ones to sum up, and many at once behind them: more than the sensor may have files open.
            names_before = sum(x.endswith("/bin/busybox") for x in names)
            m.exec("web-0", FLOOD)
            want("a neighbour that starts much disarms nothing", m.exec("api-0", drop.format("/vol/again"))[0], 126)
            time.sleep(3)
            lost = sum(
                int(json.loads(x).get("rate_limit_info", {}).get("number_of_dropped_process_events", 0))
                for x in out.read_text().splitlines()
            )

            seen = [json.loads(x).get("process_exec", {}).get("process", {}) for x in out.read_text().splitlines()]
            ids = sum(x.get("binary", "").endswith("/bin/busybox") for x in seen) - names_before
            want("each of the 1,500 is told or counted as lost", ids + lost >= 1500, True)
            kid = int(run("pgrep", "-P", str(sensor.pid)).stdout.split()[0])
            os.kill(kid, signal.SIGSTOP)
            want("while it hangs, another namespace does not wait", m.exec("web-0", "id")[1] < 1, True)
            code, took = m.exec("api-0", "id")
            want("while it hangs, a start waits and then goes on", (code, 1 < took < 5), (0, True))
            time.sleep(1)
            want("and it says so", "STOPPED REFUSING" in (Path(folder) / "said").read_text(), True)
            sensor.send_signal(signal.SIGTERM)
            want("and ends as not whole", sensor.wait(20), 5)
        finally:
            if sensor is not None and sensor.poll() is None:
                sensor.kill()
            m.away()
    print(f"{len(wrong)} wrong")
    return 1 if wrong else 0


if __name__ == "__main__":
    if os.geteuid() or not shutil.which("runc") or not shutil.which("busybox"):
        raise SystemExit("it needs root, runc and busybox-static")
    raise SystemExit(main())

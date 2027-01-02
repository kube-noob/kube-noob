#!/usr/bin/env python3
"""Hold `posture lookout --alertmanager` to a real Alertmanager: does somebody get the message (G741)?

An Alertmanager runs in a container and sends what it has to a receiver in this script, as it would to a pager. An
attack is written into the log that lookout follows. Then the Alertmanager is taken away and comes back empty, and at
the end lookout itself is killed. Each time it is asked what the receiver was told.

Usage: python scripts/lookout_alertmanager_test.py --out lookout.json   (needs docker; takes about eight minutes)
"""

# ruff: noqa: S101, S310, S607 -- a test that starts docker and asks the Alertmanager it started
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.test_lookout import EVENTS

Obj = dict[str, Any]
IMAGE = "quay.io/prometheus/alertmanager:v0.28.1"
URL = "http://127.0.0.1:9093"
CONFIG = """route:
  receiver: hook
  group_by: [alertname, incident, level]
  group_wait: 1s
  group_interval: 5s
  repeat_interval: 1h
receivers:
- name: hook
  webhook_configs:
  - url: http://127.0.0.1:9099/
    send_resolved: true
"""
GOT: list[Obj] = []


class Hook(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        GOT.extend(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["alerts"])
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_: Any) -> None:
        pass


def told(status: str, name: str, **labels: str) -> bool:
    want = {"alertname": name, **labels}.items()
    return any(a["status"] == status and want <= a["labels"].items() for a in GOT)


def until(what: Callable[[], bool], seconds: float) -> float | None:
    """How long it took, or nothing."""
    began = time.monotonic()
    while time.monotonic() - began < seconds:
        if what():
            return round(time.monotonic() - began, 1)
        time.sleep(0.5)
    return None


def firing() -> list[str]:
    try:
        with urllib.request.urlopen(f"{URL}/api/v2/alerts", timeout=5) as r:
            return [a["labels"]["alertname"] for a in json.load(r)]
    except OSError:
        return []


def docker(*args: str) -> None:
    subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=180)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    threading.Thread(target=HTTPServer(("127.0.0.1", 9099), Hook).serve_forever, daemon=True).start()
    took: dict[str, float | None] = {}
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "alertmanager.yml"
        config.write_text(CONFIG)
        config.chmod(0o644)
        Path(tmp).chmod(0o755)
        docker("run", "-d", "--name", "kn-am", "--network", "host", "-v",
               f"{config}:/etc/alertmanager/alertmanager.yml:ro",
               "--tmpfs", "/alertmanager:mode=1777", IMAGE)  # fmt: skip
        try:
            ready = ["curl", "-sf", f"{URL}/-/ready"]
            until(lambda: subprocess.run(ready, capture_output=True, check=False).returncode == 0, 60)
            line = [sys.executable, "-m", "kube_noob", "posture", "lookout", "--events", "-", "--learn", "0", "--level",
                    "medium", "--alertmanager", URL, "--alert-label", "cluster=test", "--format", "text"]  # fmt: skip
            out = (Path(tmp) / "out.txt").open("w+")
            watcher = subprocess.Popen(line, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT, text=True)
            assert watcher.stdin is not None
            watcher.stdin.write("\n".join(EVENTS) + "\n")
            watcher.stdin.flush()
            took["an incident reaches the receiver"] = until(
                lambda: told("firing", "KubeNoobIncident", level="high", severity="warning", cluster="test"), 60
            )
            worse = {a["labels"]["incident"] for a in GOT if a["labels"].get("level") == "high"}
            took["what it was before it got worse is over"] = until(
                lambda: all(told("resolved", "KubeNoobIncident", incident=i, level="medium")
                            or not told("firing", "KubeNoobIncident", incident=i, level="medium") for i in worse), 90
            )  # fmt: skip
            took["that it watches is told"] = until(lambda: told("firing", "KubeNoobWatching"), 60)
            docker("stop", "kn-am")
            took["that nobody takes them is in the log"] = until(
                lambda: "NOT DELIVERED" in Path(out.name).read_text(), 90
            )
            docker("start", "kn-am")
            took["an Alertmanager that forgot all is told again"] = until(
                lambda: {"KubeNoobIncident", "KubeNoobWatching"} <= set(firing()), 150
            )
            took["and that is in the log too"] = until(lambda: "again" in Path(out.name).read_text(), 30)
            GOT.clear()
            watcher.kill()
            took["a watcher that was killed is missed"] = until(lambda: told("resolved", "KubeNoobWatching"), 420)
            incident = "KubeNoobIncident" in firing()
            print(Path(out.name).read_text()[-3000:])
        finally:
            subprocess.run(["docker", "rm", "-f", "kn-am"], capture_output=True, check=False)
    Path(a.out).write_text(
        json.dumps({"image": IMAGE, "seconds": took, "incidentStillFires": incident}, indent=1) + "\n"
    )
    print(Path(a.out).read_text())
    wrong = [k for k, v in took.items() if v is None] + ([] if incident else ["the incident ended with the watcher"])
    for w in wrong:
        print(f"::error title=lookout::not seen: {w}")
    print(f"::notice title=lookout::{len(took) - len([w for w in wrong if w in took])} of {len(took)} as said: {took}")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())

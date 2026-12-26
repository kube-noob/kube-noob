#!/usr/bin/env python3
"""Hold ``posture detections --follow`` to the audit log of a real API server, while it is written (G686).

The recorded attacks run again on a throwaway cluster whose API server starts a new file after each megabyte. One
follower reads that file and goes over to each new one, and another reads the same log through a pipe. Then the cluster
is stopped for a while. Afterwards the whole log is read once more, at rest, and what the followers told has to be the
same: every event, every time a rule fires, and none twice.

Usage: python scripts/follow_kind_test.py --image kindest/node:...   (needs kind, kubectl, openssl, Docker and sudo)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import record_attacks as tape
import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, LOG, run

from kube_noob import detections
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
SILENCE = 20
SOON = 10  # seconds from a request to its line
NODE = f"{CLUSTER}-control-plane"


class Followed:
    """A follower that runs, and what it has said."""

    def __init__(self, name: str, words: list[str], source: subprocess.Popen[bytes] | None = None) -> None:
        self.name = name
        self.said: list[Obj] = []
        line = [*words, "--format", "json", "--again", "30", "--silence", str(SILENCE)]
        self.p = subprocess.Popen(line, stdin=source.stdout if source else subprocess.DEVNULL, stdout=subprocess.PIPE)
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self) -> None:
        for line in self.p.stdout or []:
            self.said.append(json.loads(line))

    def of(self, kind: str) -> list[Obj]:
        return [x for x in list(self.said) if x["kind"] == kind]

    def wait(self, kind: str, seconds: float) -> bool:
        end = time.monotonic() + seconds
        while not self.of(kind) and time.monotonic() < end:
            time.sleep(0.2)
        return bool(self.of(kind))


def files(at: Path) -> list[str]:
    """The files of the log, oldest first: the API server puts the time into the name of each that is full."""
    names = run("sudo", "-n", "ls", str(at)).split()
    return sorted(n for n in names if n != "audit.log" and n.startswith("audit-")) + ["audit.log"]


def at_rest(lines: list[bytes]) -> tuple[int, dict[str, int], int]:
    """What the rules say of the same lines when they are read once, without the code that follows."""
    held = detections.rules([("rules.yml", load_documents(detections.own_rules()))], detections._Names({}))[0]
    pairs: dict[tuple[str, str], None] = {}
    blind = 0
    for line in lines:
        event = json.loads(line)
        for r in held:
            said = r.on(detections._Line(event))
            blind += said is None
            if said:
                pairs[r.name, event["auditID"]] = None
    count: dict[str, int] = {}
    for name, _ in pairs:
        count[name] = count.get(name, 0) + 1
    return len(lines), count, blind


def judged(f: Followed, truth: tuple[int, dict[str, int], int], first: set[str]) -> list[str]:
    """What a follower told, held to the log at rest."""
    out = []
    events, fired, blind = truth
    end = f.of("end")
    if not end:
        return [f"{f.name}: it did not say how it ended"]
    counted = {r["rule"]: r["count"] for r in end[0]["fired"]}
    told: dict[str, int] = {}
    for x in f.said:
        if x["kind"] in ("fired", "again"):
            told[x["rule"]] = told.get(x["rule"], 0) + x.get("count", 1)
    slow = sorted((datetime.fromisoformat(x["at"]) - datetime.fromisoformat(x["time"])).total_seconds()
                  for x in f.of("fired"))  # fmt: skip
    print(f"{f.name}: {end[0]['events']} events, {sum(counted.values())} times a rule fired in {len(f.of('fired'))} "
          f"lines and {len(f.of('again'))} that count, at the latest {slow[-1] if slow else 0:.0f} seconds after the "
          f"request; {len(f.of('changed'))} new files", flush=True)  # fmt: skip
    if end[0]["events"] != events:
        out.append(f"{f.name}: {end[0]['events']} events, and the log has {events}")
    if counted != fired:
        out.append(f"{f.name}: it counts {counted}, and at rest it is {fired}")
    if told != fired:
        out.append(f"{f.name}: its lines say {told}, and at rest it is {fired}")
    if missing := first - set(told):
        out.append(f"{f.name}: these never fired, though their attack was made: {sorted(missing)}")
    if sum(r["count"] for r in end[0]["blind"]) != blind:
        out.append(f"{f.name}: {end[0]['blind']} not judged, and at rest it is {blind}")
    if end[0]["unread"] or f.of("unread") or f.of("late"):
        out.append(f"{f.name}: {end[0]['unread']} lines not read, late: {f.of('late')}")
    if slow and slow[-1] > SOON:
        out.append(f"{f.name}: a line came {slow[-1]:.0f} seconds after the request")
    if len(f.of("silent")) != 1 or len(f.of("back")) != 1:
        out.append(f"{f.name}: the cluster stood still once, and it says {f.of('silent')} and {f.of('back')}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="follow-"))
    logs = home / "logs"
    logs.mkdir()
    os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = tape.POLICY
    base.ARGS["map"] += '      audit-log-maxsize: "1"\n'
    base.ARGS["list"] += '    - {name: audit-log-maxsize, value: "1"}\n'
    mount = "readOnly: true}]"
    base.CONFIG = base.CONFIG.replace(
        mount, f"readOnly: true}}, {{hostPath: {logs}, containerPath: {Path(LOG).parent}}}]", 1
    )
    base.CONFIG += "- role: worker\n- role: worker\n"
    problems: list[str] = []
    tail = None
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        run(KUBECTL, "apply", "-f", "-", stdin=tape._yaml(*tape.world()))
        for ns in ("shop", "build"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        lab = tape.Lab(home)
        noob = [sys.executable, "-m", "kube_noob", "posture", "detections", "--follow", "--log"]
        log = logs / "audit.log"
        before = len(files(logs)) - 1
        by_file = Followed("the file", ["sudo", "-n", *noob, str(log)])
        tail = subprocess.Popen([DOCKER, "exec", NODE, "tail", "-n", "0", "-F", LOG], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)  # fmt: skip
        by_pipe = Followed("the pipe", [*noob, "-"], tail)
        for f in (by_file, by_pipe):
            if not f.wait("begin", 60):
                raise RuntimeError(f"{f.name}: it does not begin")
            print(json.dumps(f.of("begin")[0]), flush=True)
        if len(files(logs)) - 1 != before:
            raise RuntimeError("the log went over to a new file while the followers began: run it again")
        stop = threading.Event()
        beside = threading.Thread(target=tape.ordinary, args=(lab, stop, problems))
        beside.start()
        try:
            tape.working_day(lab)
            for one in tape.attacks(lab):
                tape.do(lab, one)
                if after := one.get("after"):
                    time.sleep(2)
                    run(KUBECTL, *after)
                print(f"done {one['id']}", flush=True)
        finally:
            stop.set()
            beside.join(timeout=120)
        time.sleep(5)
        run(DOCKER, "pause", NODE)
        for f in (by_file, by_pipe):
            f.wait("silent", SILENCE + 15)
        run(DOCKER, "unpause", NODE)
        for f in (by_file, by_pipe):
            f.wait("back", 60)
        time.sleep(5)
        # the log stands still from here on, and both have read it to its end
        run(DOCKER, "exec", NODE, "sh", "-c", "mv /etc/kubernetes/manifests/kube-apiserver.yaml /root/ && "
            "while pgrep kube-apiserver > /dev/null; do sleep 1; done")  # fmt: skip
        time.sleep(3)
        run(
            "sudo",
            "-n",
            "pkill",
            "-INT",
            "-f",
            f"^{sys.executable} -m kube_noob posture detections --follow --log {log}",
        )
        by_pipe.p.send_signal(2)
        for f in (by_file, by_pipe):
            f.p.wait(timeout=30)
            f.thread.join(timeout=30)
            if f.p.returncode != 1:
                problems.append(f"{f.name}: it ended with {f.p.returncode}, and rules had fired")
        names = files(logs)
        whole = [run("sudo", "-n", "cat", str(logs / n)).encode() for n in names]
        since = b"".join([whole[before][by_file.of("begin")[0]["from"]:], *whole[before + 1:]])  # fmt: skip
        truth = at_rest([x for x in since.split(b"\n") if x])
        print(f"at rest: {truth[0]} events in {len(names)} files, {truth[1]}", flush=True)
        if len(names) - 1 == before:
            problems.append("the API server began no new file, so nothing was seen of that")
        elif len(by_file.of("changed")) != len(names) - 1 - before:
            problems.append(f"the file: {len(names) - 1 - before} new files, and it says {len(by_file.of('changed'))}")
        rules = {r["id"] for r in _own()}
        problems += judged(by_file, truth, rules)
        # the pipe begins a moment later than the file: it may lack what was written in between, and nothing after it
        ids = {json.loads(x)["auditID"] for x in since.split(b"\n") if x}
        problems += _pipe(by_pipe, truth, rules, ids)
    finally:
        if tail:
            tail.kill()
        with contextlib.suppress(Exception):
            run(DOCKER, "unpause", NODE, check=False)
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    for x in problems:
        print(f"::error title=follow::{x[:900]}")
    return 1 if problems else 0


def _own() -> list[Obj]:
    return [dict(d.data) for d in load_documents(detections.own_rules()) if isinstance(d.data, dict)]


def _pipe(f: Followed, truth: tuple[int, dict[str, int], int], rules: set[str], ids: set[str]) -> list[str]:
    end = f.of("end")
    if not end:
        return [f"{f.name}: it did not say how it ended"]
    short = truth[0] - end[0]["events"]
    out = [f"{f.name}: it tells of {x['auditID']}, which is not in the log" for x in f.of("fired")
           if x["auditID"] not in ids]  # fmt: skip
    if not 0 <= short <= 60:
        out.append(f"{f.name}: {end[0]['events']} events, and the log has {truth[0]}")
    return out + judged(f, (end[0]["events"], truth[1], truth[2]), rules)


if __name__ == "__main__":
    sys.exit(main())

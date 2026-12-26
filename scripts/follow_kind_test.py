#!/usr/bin/env python3
"""Hold ``posture detections --follow`` to the audit log of a real API server, while it is written (G686).

The recorded attacks run again on a throwaway cluster whose API server starts a new file after each megabyte. One
follower reads that file and goes over to each new one, and another reads the same log through a pipe. Then the cluster
is stopped for a while. Afterwards the whole log is read once more, at rest, and what the followers told has to be the
same: every event, every time a rule fires, and none twice. Among them are requests whose sender chose their number or
their body to hide them.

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
SILENCE = 30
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
    names = {n for n in run("sudo", "-n", "ls", str(at)).split() if n.startswith("audit-")}
    return sorted(n for n in names if n.removesuffix(".gz") not in names - {n}) + ["audit.log"]


def depth(line: bytes) -> int:
    """How deep a line goes, counted here and not by the code under test."""
    here = most = 0
    text = quoted = False
    for c in line:
        if quoted:
            quoted = False
        elif text:
            quoted, text = c == 0x5C, c != 0x22
        elif c == 0x22:
            text = True
        elif c in b"{[":
            here += 1
            most = max(most, here)
        elif c in b"}]":
            here -= 1
    return most


def at_rest(lines: list[bytes]) -> Obj:
    """What the rules say of the same lines when they are read once, without the code that follows. A request is told
    from another one by everything that its lines have in common, since the client chooses its auditID."""
    held = detections.rules([("rules.yml", load_documents(detections.own_rules()))], detections._Names({}))[0]
    fired: dict[str, set[str]] = {}
    blind: set[tuple[str, str]] = set()
    unread = 0
    for line in lines:
        event = json.loads(line)
        if event["stage"] == "RequestReceived":
            continue  # it has neither the object nor the answer, and the line that has them follows
        one = json.dumps([event.get(k) for k in ("auditID", "user", "impersonatedUser", "verb", "requestURI",
                                                 "requestReceivedTimestamp")])  # fmt: skip
        if depth(line) > 64:  # nobody reads its object, and it is judged without it
            unread += 1
            event = {**event, "requestObject": None, "annotations": {"audit.k8s.io/truncated": "true"}}
        for r in held:
            said = r.on(detections._Line(event))
            if said:
                fired.setdefault(r.name, set()).add(one)
            elif said is None:
                blind.add((r.name, one))
    return {"events": len(lines), "fired": {k: len(v) for k, v in fired.items()}, "blind": len(blind),
            "unread": unread}  # fmt: skip


def judged(f: Followed, truth: Obj, rules: set[str]) -> list[str]:
    """What a follower told, held to the log at rest."""
    out = []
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
    has = {"events": end[0]["events"], "fired": counted, "blind": sum(r["count"] for r in end[0]["blind"]),
           "unread": end[0]["unread"]}  # fmt: skip
    if has != truth:
        out.append(f"{f.name}: it says {has}, and at rest it is {truth}")
    if told != truth["fired"]:
        out.append(f"{f.name}: its lines say {told}, and at rest it is {truth['fired']}")
    if missing := rules - set(told):
        out.append(f"{f.name}: these never fired, though their attack was made: {sorted(missing)}")
    if odd := [x for k in ("late", "broken", "emptied", "part") for x in f.of(k)]:
        out.append(f"{f.name}: {odd}")
    if slow and slow[-1] > SOON:
        out.append(f"{f.name}: a line came {slow[-1]:.0f} seconds after the request")
    if len(f.of("silent")) != 1 or len(f.of("back")) != 1:
        out.append(f"{f.name}: the cluster stood still once, and it says {f.of('silent')} and {f.of('back')}")
    return out


def tricks(lab: tape.Lab) -> int:
    """What an attacker may choose about his own requests, to hide one of them. How many bodies nobody can read."""
    token = run(KUBECTL, "-n", "build", "create", "token", "ci").strip()
    curl = ["curl", "-sk", "-w", "\\n%{http_code}", "-H", f"Authorization: Bearer {token}"]
    same = ["-H", "Audit-ID: 11111111-2222-3333-4444-555555555555", "-H", "X-Forwarded-For: 10.0.0.1, 10.0.0.2"]
    for n in (1, 2, 3):  # one number for three requests
        got = run(*curl, *same, f"{lab.server}/api/v1/secrets?limit={n}")
        if not got.endswith("200"):
            raise RuntimeError(f"tricks: {got[-300:]}")
    pod = lab.pod("web")
    more = {"name": "x", "image": tape.IMAGE, "command": ["sleep", "1"], "targetContainerName": "web"}
    nested = "[" * 500 + "]" * 500
    body = json.dumps({"spec": {"ephemeralContainers": [more]}, "z": 0}).replace('"z": 0', f'"z": {nested}')
    got = run(*curl, "-X", "PATCH", "-H", "Content-Type: application/strategic-merge-patch+json", "--data-binary", "@-",
              f"{lab.server}/api/v1/namespaces/shop/pods/{pod}/ephemeralcontainers", stdin=body)  # fmt: skip
    print(f"tricks: a body of 500 levels is answered with {got[-3:]}: {got[:200]}", flush=True)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--compress", action="store_true", help="another policy, and the API server packs what is full")
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="follow-"))
    logs = home / "logs"
    logs.mkdir()
    os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = tape.POLICY
    base.ARGS["map"] += '      audit-log-maxsize: "1"\n'
    base.ARGS["list"] += '    - {name: audit-log-maxsize, value: "1"}\n'
    if a.compress:  # and write each request down as it comes, too, as a policy does that says nothing of stages
        base.POLICY = tape.POLICY.replace("omitStages: [RequestReceived]\n", "")
        base.ARGS["map"] += '      audit-log-compress: "true"\n'
        base.ARGS["list"] += '    - {name: audit-log-compress, value: "true"}\n'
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
        if not by_file.wait("begin", 60):
            raise RuntimeError("the file: it does not begin")
        # what goes into the pipe is kept, to hold the follower to that
        kept = home / "piped"
        line = f"{DOCKER} exec {NODE} tail -n 0 -F {LOG} 2> /dev/null | tee {kept}"
        tail = subprocess.Popen(["/bin/sh", "-c", line], stdout=subprocess.PIPE)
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
            tricks(lab)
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
        run(DOCKER, "pause", NODE)  # the log stands still from here on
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
        whole = [run("sudo", "-n", "zcat", "-f", str(logs / n)).encode() for n in names]
        since = b"".join([whole[before][by_file.of("begin")[0]["from"]:], *whole[before + 1:]])  # fmt: skip
        truth = at_rest([x for x in since.split(b"\n") if x])
        print(f"at rest: {truth} in {len(names)} files", flush=True)
        if len(names) - 1 == before:
            problems.append("the API server began no new file, so nothing was seen of that")
        elif len(by_file.of("changed")) != len(names) - 1 - before:
            problems.append(f"the file: {len(names) - 1 - before} new files, and it says {len(by_file.of('changed'))}")
        rules = {r["id"] for r in _own()}
        problems += judged(by_file, truth, rules)
        # The pipe began a moment later, and may not have been given the last lines before the cluster was stopped
        lines, piped = since.split(b"\n")[:-1], kept.read_bytes().split(b"\n")[:-1]
        start = lines.index(piped[0]) if piped and piped[0] in lines else len(lines)
        if start > 60 or lines[start : start + len(piped)] != piped or len(lines) - start - len(piped) > 60:
            problems.append(f"tail gave {len(piped)} lines from {start} of {len(lines)}, and not each one after it")
        problems += judged(by_pipe, at_rest(piped), rules)
        if not truth["unread"]:
            problems.append("the body that nobody can read is not in the log")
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


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Hold ``posture incidents`` to a real Tetragon and the audit log of a real API server (G687).

Five things happen on a throwaway cluster, one beside the other, and each makes alerts of the same rule:

- somebody with a token of a CI account goes into a pod, makes a pod and goes into it, and leaves a Deployment behind;
- an administrator looks at a file in the database's pod;
- a program does by itself what the rule is about, in both of its pods, since it was started;
- a program runs what a request tells it to, and the token that it gives away is used to go into another pod;
- somebody goes into a container on its node, past the API server.

The report has to have these five incidents, each with its own pods and its own way in, and nothing else.

Usage: python scripts/incidents_kind_test.py --image kindest/node:...   (needs kind, kubectl, helm, openssl and Docker)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import record_attacks as tape
import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, run

Obj = dict[str, Any]
CHART = ("tetragon", "--repo", "https://helm.cilium.io", "--version", "1.7.0")
#: Which files are opened, by the hook of Tetragon's own example for that
POLICY = """apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: sensitive-files}
spec:
  kprobes:
  - call: fd_install
    syscall: false
    args: [{index: 0, type: int}, {index: 1, type: file}]
    selectors:
    - matchArgs:
      - {index: 1, operator: Postfix, values: ["/etc/shadow", "/token"]}
"""


def until(what: str, done: Callable[[], bool], seconds: int = 120) -> None:
    end = time.monotonic() + seconds
    while not done():
        if time.monotonic() > end:
            raise RuntimeError(f"{what}: not in {seconds} seconds")
        time.sleep(2)


def exported() -> list[str]:
    out: list[str] = []
    names = run(KUBECTL, "-n", "kube-system", "get", "pods", "-l", "app.kubernetes.io/name=tetragon", "-o", "name")
    for pod in names.split():
        out += run(KUBECTL, "-n", "kube-system", "logs", pod, "-c", "export-stdout", check=False).splitlines()
    return [x for x in out if x.startswith("{")]


def alerts_of(pod: str) -> int:
    held = [json.loads(x) for x in exported() if '"process_kprobe"' in x]
    return sum((o["process_kprobe"]["process"].get("pod") or {}).get("name") == pod for o in held)


def pods(ns: str, app: str) -> list[str]:
    return run(KUBECTL, "-n", ns, "get", "pods", "-l", f"app={app}", "--field-selector=status.phase=Running", "-o",
               "jsonpath={.items[*].metadata.name}").split()  # fmt: skip


def looped(name: str, ns: str, replicas: int) -> Obj:
    out = tape.deployment(name, ns, replicas=replicas)
    box = out["spec"]["template"]["spec"]["containers"][0]
    box.update(command=["sh", "-c", "while true; do cat /etc/shadow > /dev/null; sleep 5; done"], args=[])
    return out


def stories(lab: tape.Lab) -> dict[str, tuple[set[str], str]]:
    """What happens. For each its pods, and how the report has to say that it began."""
    ci = ["--kubeconfig", lab.login("ci", run(KUBECTL, "-n", "build", "create", "token", "ci").strip())]
    web, other = pods("shop", "web")
    db, runner, plain = pods("shop", "db")[0], pods("build", "runner")[0], pods("shop", "plain")[0]
    cat = ["cat", tape.AT]
    run(KUBECTL, *ci, "-n", "shop", "exec", web, "--", "sh", "-c", f"id; {' '.join(cat)}")
    run(KUBECTL, *ci, "-n", "build", "run", "tool", f"--image={tape.IMAGE}", "--command", "--", "sleep", "3600")
    run(KUBECTL, "-n", "build", "wait", "--for=condition=Ready", "pod/tool", "--timeout=60s")
    run(KUBECTL, *ci, "-n", "build", "exec", "tool", "--", "cat", "/etc/shadow")
    run(KUBECTL, "-n", "shop", "exec", db, "--", "cat", "/etc/shadow")
    ip = run(KUBECTL, "-n", "build", "get", "pod", runner, "-o", "jsonpath={.status.podIP}")
    said = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "curl", "-s", "-G", f"http://{ip}:8080/shell",
               "--data-urlencode", f"cmd={' '.join(cat)}")  # fmt: skip
    stolen = lab.login("stolen", json.loads(said)["output"].strip())
    run(KUBECTL, "--kubeconfig", stolen, "-n", "shop", "exec", other, "--", *cat)
    run(KUBECTL, *ci, "create", "-f", "-", stdin=tape._yaml(looped("kept", "build", 1)))
    run(KUBECTL, "-n", "build", "wait", "--for=condition=Available", "deploy/kept", "--timeout=120s")
    node = run(KUBECTL, "-n", "shop", "get", "pod", plain, "-o", "jsonpath={.spec.nodeName}")
    box = run(DOCKER, "exec", node, "crictl", "ps", "-q", "--label", f"io.kubernetes.pod.name={plain}").strip()
    run(DOCKER, "exec", node, "crictl", "exec", box, "cat", "/etc/shadow")
    return {
        "the CI token": ({f"shop/{web}", "build/tool", f"build/{pods('build', 'kept')[0]}"}, "login"),
        "the administrator": ({f"shop/{db}"}, "login"),
        "the program itself": ({f"shop/{p}" for p in pods("shop", "nosy")}, "inside"),
        "the hole in a program": ({f"build/{runner}", f"shop/{other}"}, "inside"),
        "past the API server": ({f"shop/{plain}"}, "entered"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="incidents-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = tape.POLICY
    base.CONFIG += "- role: worker\n- role: worker\n"
    problems: list[str] = []
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        run("helm", "install", "tetragon", *CHART, "-n", "kube-system")
        run(KUBECTL, "-n", "kube-system", "rollout", "status", "ds/tetragon", "--timeout=300s")
        until("the kind TracingPolicy", lambda: "tracingpolicies" in run(KUBECTL, "get", "crd", "-o", "name"))
        run(KUBECTL, "apply", "-f", "-", stdin=POLICY)
        # a pod that is there before the sensor watches says when it does
        run(KUBECTL, "apply", "-f", "-", stdin=tape._yaml(*tape.world(), looped("canary", "default", 3)))
        until("an alert", lambda: any(alerts_of(p) for p in pods("default", "canary")))
        run(KUBECTL, "delete", "deployment", "canary")
        more = [looped("nosy", "shop", 2), tape.deployment("plain", "shop")]
        run(KUBECTL, "apply", "-f", "-", stdin=tape._yaml(*more))
        for ns in ("shop", "build"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        time.sleep(15)  # what comes from here on is no program's beginning
        wanted = stories(tape.Lab(home))
        for each, _ in wanted.values():
            for pod in each:
                until(f"an alert of {pod}", lambda pod=pod: alerts_of(pod.partition("/")[2]) > 0, 60)  # type: ignore[misc]
        alerts, log = home / "alerts.log", home / "audit.log"
        alerts.write_text("\n".join(x for x in exported() if '"namespace":"default"' not in x) + "\n")
        log.write_text("\n".join(tape.log()) + "\n")
        line = [
            sys.executable,
            "-m",
            "kube_noob",
            "posture",
            "incidents",
            "--alerts",
            str(alerts),
            "--audit-log",
            str(log),
        ]
        print(subprocess.run(line, capture_output=True, text=True, timeout=300, check=False).stdout, flush=True)
        p = subprocess.run([*line, "--format", "json"], capture_output=True, text=True, timeout=300, check=False)
        if p.returncode != 1:
            problems.append(f"it ended with {p.returncode}: {p.stderr[-500:]}")
        report = json.loads(p.stdout)
        found = {frozenset(f["objects"]): f for f in report["findings"]}
        for name, (each, way) in wanted.items():
            one = found.pop(frozenset(each), None)
            if one is None:
                problems.append(f"{name}: no incident has just the pods {sorted(each)}")
            elif one["way"] != way:
                problems.append(f"{name}: it began by {one['way']}, and not by {way}")
        problems += [f"more than what happened: {f['title']}, {f['objects']}" for f in found.values()]
        if report["notDetermined"]:
            problems.append(f"not determined: {report['notDetermined']}")
        if low := {f["title"] for f in report["findings"] if f["severity"] == "low"} ^ {
            f["title"] for f in report["findings"] if "shop/nosy" in f["title"]
        }:
            problems.append(f"only what a program does since its start is low: {low}")
        if problems:  # so that somebody can look into it
            print("\n".join(f"T:{x}" for x in alerts.read_text().splitlines() if '"process_kprobe"' in x)[:60_000])
    finally:
        with contextlib.suppress(Exception):
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    for x in problems:
        print(f"::error title=incidents::{x[:900]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

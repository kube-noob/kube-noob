#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of a drain to a real cluster: predict, drain, count the pods no node took (G618).

It makes a kind cluster of its own with three worker nodes, since a drain on one node proves little. Each case puts a
small application on it, asks `kube-noob plan --promise` about draining one node, drains it with kubectl, and then
reads which pods are waiting for a node and whether the Service answers. `kube-noob prove` must say the same. Cases
where the pods do fit are held to that too: a tool that always warns would pass the others.

Usage: python scripts/drain_kind_test.py --image kindest/node:... --out drains.json   (needs kind, kubectl and Docker)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

Obj = dict[str, Any]

IMAGE = "registry.k8s.io/pause:3.10"
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
KIND = shutil.which("kind") or "/usr/local/bin/kind"
KUBE_NOOB = shutil.which("kube-noob") or "/usr/local/bin/kube-noob"
CLUSTER = "kn-drain"
HOST = "kubernetes.io/hostname"
CONFIG = "kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n- role: control-plane\n" + "- role: worker\n" * 3

LABELS = {"app": "web"}
ANTI = {
    "podAntiAffinity": {
        "requiredDuringSchedulingIgnoredDuringExecution": [
            {"topologyKey": HOST, "labelSelector": {"matchLabels": LABELS}}
        ]
    }
}
SPREAD = {
    "maxSkew": 1,
    "topologyKey": HOST,
    "whenUnsatisfiable": "DoNotSchedule",
    "labelSelector": {"matchLabels": LABELS},
}

#: name, how many replicas, how many of them wait for a node after the drain, and whether the drain itself hangs.
CASES = [
    ("drain-fits", 3, 0, False),
    ("drain-anti-affinity", 3, 1, False),
    ("drain-spread", 3, 1, False),
    ("drain-spread-honor", 3, 0, False),
    ("drain-node-selector", 1, 1, False),
    ("drain-taints", 1, 1, False),
    ("drain-no-cpu", 3, 1, False),
    ("drain-copies", 4, 2, False),
    ("drain-local-volume", 1, 1, False),
    ("drain-budget", 2, 1, True),
]


def kubectl(*args: str, check: bool = True, stdin: str | None = None) -> str:
    p = subprocess.run([KUBECTL, *args], capture_output=True, text=True, timeout=300, check=False, input=stdin)
    if check and p.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {p.stderr.strip()}")
    return p.stdout


def items(resource: str, *scope: str) -> list[Obj]:
    return list(json.loads(kubectl("get", resource, *scope, "-o", "json"))["items"])


def workers() -> list[str]:
    return sorted(n["metadata"]["name"] for n in items("nodes") if "worker" in n["metadata"]["name"])


def cpu_free(node: str) -> int:
    """Millicores of a node that nothing has asked for, counted here and not by kube-noob."""

    def milli(v: str) -> int:
        return int(v[:-1]) if v.endswith("m") else int(float(v) * 1000)

    has = next(n for n in items("nodes") if n["metadata"]["name"] == node)["status"]["allocatable"]["cpu"]
    asked = 0
    for p in items("pods", "-A"):
        if p["spec"].get("nodeName") == node:
            for c in p["spec"]["containers"]:
                asked += milli(c.get("resources", {}).get("requests", {}).get("cpu", "0"))
    return milli(has) - asked


def cpu(n: int) -> Obj:
    return {"requests": {"cpu": f"{n}m"}}


def app(name: str, ns: str, replicas: int, target: str) -> list[Obj]:
    """The objects of a case. ``target`` is the node that is drained where the case picks it."""
    container: Obj = {"name": "c", "image": IMAGE}
    spec: Obj = {"terminationGracePeriodSeconds": 0, "containers": [container]}
    kind, extra = "Deployment", {}
    objects: list[Obj] = []
    if name == "drain-fits":
        spec["topologySpreadConstraints"] = [{**SPREAD, "whenUnsatisfiable": "ScheduleAnyway"}]
    elif name == "drain-anti-affinity":
        spec["affinity"] = ANTI
    elif name == "drain-spread":
        spec["topologySpreadConstraints"] = [SPREAD]
    elif name == "drain-spread-honor":
        spec["topologySpreadConstraints"] = [{**SPREAD, "nodeTaintsPolicy": "Honor"}]
    elif name in {"drain-node-selector", "drain-budget"}:
        spec["nodeSelector"] = {HOST: target}
    elif name == "drain-no-cpu":
        # More than half of what the emptiest node has left, so no node takes two.
        container["resources"] = cpu(max(map(cpu_free, workers())) * 6 // 10)
    elif name == "drain-copies":
        # Four small ones that all go to the target first; each of the two other nodes is left room for one.
        container["resources"] = cpu(100)
        there = {"matchExpressions": [{"key": HOST, "operator": "In", "values": [target]}]}
        wish = [{"weight": 100, "preference": there}]
        spec["affinity"] = {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": wish}}
        for i, other in enumerate(w for w in workers() if w != target):
            filler = {
                "nodeSelector": {HOST: other},
                "terminationGracePeriodSeconds": 0,
                "containers": [{"name": "c", "image": IMAGE, "resources": cpu(cpu_free(other) - 150)}],
            }
            meta = {"name": f"filler-{i}", "namespace": ns}
            objects.append({"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": filler})
    elif name == "drain-local-volume":
        kind = "StatefulSet"
        container["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
        claim = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "16Mi"}}}
        extra = {"serviceName": "web", "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": claim}]}
    meta = {"name": "web", "namespace": ns}
    if name == "drain-budget":
        budget = {"maxUnavailable": 1, "selector": {"matchLabels": LABELS}}
        objects.append({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": meta, "spec": budget})
    template = {"metadata": {"labels": LABELS}, "spec": spec}
    workload = {"replicas": replicas, "selector": {"matchLabels": LABELS}, "template": template, **extra}
    service = {"selector": LABELS, "ports": [{"port": 80}]}
    return [
        *objects,
        {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": workload},
        {"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": service},
    ]


def apply(objects: list[Obj]) -> None:
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))


def state(ns: str) -> Obj:
    live = [p for p in items("pods", "-n", ns, "-l", "app=web") if not p["metadata"].get("deletionTimestamp")]

    def ready(p: Obj) -> bool:
        return any(c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions") or [])

    slices = items("endpointslices.discovery.k8s.io", "-n", ns)
    return {
        "on": sorted(p["spec"].get("nodeName") or "" for p in live),
        "ready": sum(map(ready, live)),
        "waiting": sum(1 for p in live if not p["spec"].get("nodeName")),
        "answers": any((e.get("conditions") or {}).get("ready") for s in slices for e in s.get("endpoints") or []),
    }


def settle(ns: str, done: Any, seconds: int, hold: int = 0) -> Obj:
    """Read until ``done`` has been true for ``hold`` seconds, or the time is up."""
    deadline, since = time.monotonic() + seconds, None
    while True:
        now = state(ns)
        if done(now):
            since = since or time.monotonic()
            if time.monotonic() - since >= hold:
                return now
        else:
            since = None
        if time.monotonic() > deadline:
            return now
        time.sleep(2)


def noob(*args: str) -> tuple[int, Obj]:
    line = [KUBE_NOOB, "--cluster-enabled", "--format", "json", *args]
    p = subprocess.run(line, capture_output=True, text=True, timeout=300, check=False)
    if p.returncode not in {0, 1, 5}:
        raise RuntimeError(f"kube-noob {args[0]} exited {p.returncode}: {p.stderr.strip()}")
    return p.returncode, json.loads(p.stdout)


def run_case(name: str, replicas: int, waits: int, hangs: bool) -> list[str]:
    ns, target = name, workers()[0]
    kubectl("create", "namespace", ns)
    objects = app(name, ns, replicas, target)
    first = [o for o in objects if o["kind"] == "Pod"]
    if first:
        apply(first)
        kubectl("wait", "-n", ns, "--for=condition=Ready", "pod", "--all", "--timeout=120s")
    apply(objects)
    before = settle(ns, lambda s: s["ready"] == replicas and s["answers"], 180)
    if before["ready"] != replicas or not before["answers"]:
        raise RuntimeError(f"the application never became ready: {before}")
    if replicas == 1:
        target = before["on"][0]
    here = before["on"].count(target)
    if here != (1 if replicas in {1, 3} else replicas):
        raise RuntimeError(f"the scheduler did not place the pods as this case needs them: {before['on']}")
    if name == "drain-taints":
        for other in workers():
            if other != target:
                kubectl("taint", "node", other, "kn-test=held:NoSchedule")

    command = f"kubectl drain {target} --ignore-daemonsets --delete-emptydir-data"
    code, said = noob("plan", "--promise", command)
    drained = subprocess.run(
        [KUBECTL, *command.split()[1:], f"--timeout={45 if hangs else 120}s"],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    done = replicas - waits
    # A pod that will find a node does so at once, so what still waits after this waits for good.
    after = settle(ns, lambda s: s["waiting"] == waits and s["ready"] == done, 120, hold=15)

    problems = []
    if (after["waiting"], after["ready"]) != (waits, done):
        problems.append(f"{after['waiting']} pods wait and {after['ready']} are ready, expected {waits} and {done}")
    if waits and (code, said["verdict"]) != (1, "deny"):
        problems.append(f"the verdict is {said['verdict']} (exit {code}), expected deny")
    if hangs:
        # Plan counts every pod that no node takes; the budget lets only the first of them go.
        if not any(f"PodDisruptionBudget {ns}/web" in r for r in said["blocks"]):
            problems.append(f"plan does not say that the budget hangs the drain: {said['blocks']}")
        if drained.returncode == 0:
            problems.append("the drain went through, and plan said it hangs")
        return problems
    mine = [r for r in said["strands"] if r.startswith(f"{ns}/")]
    dark = any(r.startswith(f"Service {ns}/web ") for r in said["breaks"])
    if len(mine) != waits:
        problems.append(f"plan says {len(mine)} pods have no node to go to, expected {waits}: {said['strands']}")
    if drained.returncode != 0:
        problems.append(f"the drain failed: {drained.stderr.strip()[-300:]}")
    if dark == after["answers"]:
        problems.append(f"Service web answers: {after['answers']}; plan said it goes dark: {dark}")
    if said["notDetermined"]:
        problems.append(f"not determined: {said['notDetermined']}")
    if not said["promise"]:
        problems.append(f"no promise was made: {said}")
        return problems
    code, proved = noob("prove", said["promise"], "--wait", "120")
    if (code, proved["outcome"]) != (0, "held") or proved["held"].get("stuck", 0) != int(bool(waits)):
        problems.append(f"prove says {proved['outcome']} (exit {code}), {proved['held']}: {proved['why']}")
    return problems


def clean(ns: str) -> None:
    for node in workers():
        kubectl("uncordon", node, check=False)
        kubectl("taint", "node", node, "kn-test-", check=False)
    kubectl("delete", "namespace", ns, "--timeout=120s", check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", action="append", default=[])
    a = parser.parse_args()
    # Its own cluster, kubeconfig and record: nothing of the job's other cluster is touched.
    home = Path(tempfile.mkdtemp(prefix="drain-kind-"))
    os.environ.update(KUBECONFIG=str(home / "kubeconfig"), KUBE_NOOB_DATA_DIR=str(home / "data"))
    create = [KIND, "create", "cluster", "--name", CLUSTER, "--image", a.image, "--wait", "180s", "--config", "-"]
    rows, version = [], "?"
    try:
        subprocess.run(create, input=CONFIG, text=True, check=True, timeout=600)
        kubectl("wait", "--for=condition=Ready", "node", "--all", "--timeout=180s")
        kubectl("wait", "-n", "local-path-storage", "--for=condition=Available", "deploy", "--all", "--timeout=180s")
        version = json.loads(kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
        for name, replicas, waits, hangs in CASES:
            if a.only and name not in a.only:
                continue
            try:
                problems = run_case(name, replicas, waits, hangs)
            except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
                problems = [f"the case did not run: {exc}"]
            clean(name)
            rows.append({"case": name, "correct": not problems, "problems": problems})
            print(f"{'FAIL' if problems else 'ok  '} {name}: {'; '.join(problems) or 'as predicted'}", flush=True)
            for p in problems:
                print(f"::error title=plan {name} on {version}::{p}")
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], check=False, timeout=300)
    right = sum(bool(r["correct"]) for r in rows)
    a.out.write_text(json.dumps({"kubernetes": version, "cases": len(rows), "correct": right, "rows": rows}, indent=2))
    print(f"::notice title=drain accuracy on {version}::{right} of {len(rows)} predictions matched the cluster")
    return 0 if rows and right == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())

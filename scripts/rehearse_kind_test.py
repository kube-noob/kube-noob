#!/usr/bin/env python3
"""Hold `kube-noob rehearse` to a real cluster: ask about the whole pool, then drain every node of it in turn (G633).

It makes a kind cluster of its own with three worker nodes. The applications that should get through run together
while the nodes are drained, brought back and drained one after the other: how many pods wait, which Services go dark
and what is lost is counted at every node, and a watcher reads the Services all the while. Each application that
should stop the rollout then gets a walk of its own, which must stop at the node that was named and not before.

Usage: python scripts/rehearse_kind_test.py --image kindest/node:... --out rehearse.json   (needs kind and Docker)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import drain_kind_test as kind

Obj = dict[str, Any]

CLUSTER = "kn-rehearse"
POOL = "kn-pool=workers"
SOFT = {**kind.SPREAD, "whenUnsatisfiable": "ScheduleAnyway"}

#: name, whether the rollout stops because of it.
CASES = [
    ("rehearse-passes", False),
    ("rehearse-apart", False),
    ("rehearse-in-turn", False),
    ("rehearse-local-volume", False),
    ("rehearse-bare-pod", False),
    ("rehearse-budget-full", True),
    ("rehearse-not-ready", True),
    ("rehearse-unknown-owner", True),
]
GATE = "kube-noob.com/ready"


def objects(name: str) -> list[Obj]:
    box: Obj = {"name": "c", "image": kind.IMAGE}
    spec: Obj = {"terminationGracePeriodSeconds": 0, "containers": [box], "nodeSelector": {"kn-pool": "workers"}}
    meta = {"name": "web", "namespace": name}
    replicas, controller, extra, budget = 3, "Deployment", {}, {"maxUnavailable": 1}
    if name == "rehearse-passes":
        spec["topologySpreadConstraints"] = [SOFT]
    elif name == "rehearse-apart":
        spec["affinity"] = kind.ANTI
    elif name == "rehearse-in-turn":
        replicas, budget = 2, {"minAvailable": 1}
        there = {"matchExpressions": [{"key": kind.HOST, "operator": "In", "values": [kind.workers()[0]]}]}
        wish = [{"weight": 100, "preference": there}]
        spec["affinity"] = {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": wish}}
    elif name == "rehearse-local-volume":
        replicas, controller, budget = 1, "StatefulSet", {}
        box["volumeMounts"] = [{"name": "data", "mountPath": "/data"}]
        claim = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "16Mi"}}}
        extra = {"serviceName": "web", "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": claim}]}
    elif name == "rehearse-budget-full":
        replicas, budget = 1, {"minAvailable": 1}
    elif name == "rehearse-not-ready":
        replicas, budget = 2, {"minAvailable": 1}
        spec["affinity"], spec["readinessGates"] = kind.ANTI, [{"conditionType": GATE}]
    service = {"apiVersion": "v1", "kind": "Service", "metadata": meta,
               "spec": {"selector": kind.LABELS, "ports": [{"port": 80}]}}  # fmt: skip
    template = {"metadata": {"labels": kind.LABELS}, "spec": spec}
    work = {"replicas": replicas, "selector": {"matchLabels": kind.LABELS}, "template": template, **extra}
    main: Obj = {"apiVersion": "apps/v1", "kind": controller, "metadata": meta, "spec": work}
    if name in {"rehearse-bare-pod", "rehearse-unknown-owner"}:
        main = {"apiVersion": "v1", "kind": "Pod", "metadata": {**meta, "labels": kind.LABELS}, "spec": spec}
        budget = {} if name == "rehearse-bare-pod" else budget
    guard = {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": meta,
             "spec": {"selector": {"matchLabels": kind.LABELS}, **budget}}  # fmt: skip
    return [service, main, *([guard] if budget else [])]


def deploy(name: str) -> None:
    kind.kubectl("create", "namespace", name)
    made = objects(name)
    if name == "rehearse-unknown-owner":
        # The disruption controller asks the owner for its scale, and a ConfigMap has none: an operator's own pods.
        kind.kubectl("create", "configmap", "owner", "-n", name)
        uid = kind.kubectl("get", "configmap", "owner", "-n", name, "-o", "jsonpath={.metadata.uid}")
        made[1]["metadata"]["ownerReferences"] = [
            {"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": uid, "controller": True}
        ]
    kind.apply(made)
    want = made[1]["spec"].get("replicas", 1)
    if name == "rehearse-not-ready":
        kind.settle(name, lambda s: len([n for n in s["on"] if n]) == want, 120)
        pods = sorted(kind.items("pods", "-n", name), key=lambda p: p["spec"]["nodeName"])
        # The pod on the later node is the one that is ready, so the walk must get past the other one first.
        patch = {"status": {"conditions": [{"type": GATE, "status": "True"}]}}
        kind.kubectl("patch", "pod", pods[-1]["metadata"]["name"], "-n", name, "--subresource=status",
                     "--type=strategic", "-p", json.dumps(patch))  # fmt: skip
        want = 1
    now = kind.settle(name, lambda s: s["ready"] == want and s["answers"], 180)
    if now["ready"] != want or not now["answers"]:
        raise RuntimeError(f"{name} never became ready: {now}")
    if made[-1]["kind"] == "PodDisruptionBudget":
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status = kind.items("pdb", "-n", name)[0].get("status") or {}
            if status.get("conditions") and (status.get("currentHealthy") == want or name.endswith("owner")):
                return
            time.sleep(1)
        raise RuntimeError(f"the budget of {name} was never worked out: {status}")


class Watcher(threading.Thread):
    """Reads the endpoints of the Services over and over, and keeps the namespaces whose Service had none."""

    def __init__(self, names: list[str]) -> None:
        super().__init__(daemon=True)
        self.names, self.dark, self.over = names, set[str](), threading.Event()

    def run(self) -> None:
        while not self.over.is_set():
            try:
                slices = kind.items("endpointslices.discovery.k8s.io", "-A")
            except (RuntimeError, subprocess.SubprocessError, ValueError):
                continue
            up = {
                s["metadata"]["namespace"]
                for s in slices
                for e in s.get("endpoints") or []
                if (e.get("conditions") or {}).get("ready")
            }
            self.dark |= set(self.names) - up


def drain(node: str, seconds: int) -> tuple[bool, str]:
    words = ["drain", node, "--ignore-daemonsets", "--delete-emptydir-data", "--force", f"--timeout={seconds}s"]
    p = subprocess.run([kind.KUBECTL, *words], capture_output=True, text=True, timeout=seconds + 120, check=False)
    return p.returncode == 0, p.stderr.strip()[-300:]


def mine(rows: list[str], name: str) -> list[str]:
    return [r for r in rows if f"{name}/" in r]


def together(names: list[str]) -> dict[str, list[str]]:
    """The applications that get through, all at once."""
    problems: dict[str, list[str]] = {n: [] for n in names}
    for n in names:
        deploy(n)
    code, said = kind.noob("rehearse", "-l", POOL)
    if said["finishes"] != "yes" or said["never"] or code != 1 or said["notDetermined"]:
        rest = {k: said[k] for k in ("finishes", "never", "notDetermined")}
        problems[names[0]].append(f"rehearse exits {code} and says {rest}")
    rows = {r["node"]: r for r in said["nodes"]}
    watch = Watcher(names)
    watch.start()
    home = {n: kind.state(n)["on"] for n in names}
    for i, node in enumerate(kind.workers()):
        done, why = drain(node, 180)
        if not done:
            problems[names[0]].append(f"the drain of {node} failed, and rehearse said it goes through: {why}")
        time.sleep(12)  # what finds a node has found it by then
        for n in names:
            now, row = kind.state(n), rows[node]
            waits, dark = len(mine(row["waits"], n)), bool(mine(row["dark"], n))
            still = n in {"rehearse-local-volume", "rehearse-bare-pod"}  # these stay where they were until their turn
            if (i == 0 or still) and now["waiting"] != waits:
                problems[n].append(f"with {node} away {now['waiting']} pods wait, and rehearse said {waits}")
            if n == "rehearse-bare-pod":
                lost = bool(mine(row["lost"], n))
                if lost != (node == home[n][0]):
                    problems[n].append(f"the pod ran on {home[n][0]}, and rehearse said of {node}: lost {lost}")
                continue
            if (i == 0 or still) and dark == now["answers"]:
                problems[n].append(f"with {node} away the Service answers: {now['answers']}; rehearse: dark {dark}")
            for always in said["waits"]:
                if f"{n}/" in always["workload"] and node in always["nodes"]:
                    least = always["pods"] - always["room"]
                    if now["waiting"] < least:
                        problems[n].append(f"{now['waiting']} pods wait at {node}, and at least {least} were to")
        kind.kubectl("uncordon", node)
        for n in names:
            if n == "rehearse-bare-pod":
                continue
            back = kind.settle(n, lambda s: s["waiting"] == 0 and s["ready"] == len(s["on"]), 120)
            if back["waiting"]:
                problems[n].append(f"{back['waiting']} pods still wait after {node} came back")
    watch.over.set()
    watch.join(30)
    for n in names:
        gone = n in watch.dark
        meant = bool([r for row in said["nodes"] for r in mine(row["dark"], n)]) or bool(mine(said["interrupted"], n))
        if gone != meant:
            problems[n].append(f"the Service had no endpoint at some time: {gone}, and rehearse said {meant}")
    if not any("rehearse-apart/" in w["workload"] for w in said["waits"]):
        problems["rehearse-apart"].append(f"rehearse does not say that one always waits: {said['waits']}")
    if kind.state("rehearse-bare-pod")["on"]:
        problems["rehearse-bare-pod"].append("the pod without a controller is still there")
    return problems


def stops(name: str) -> list[str]:
    problems = []
    deploy(name)
    code, said = kind.noob("rehearse", "-l", POOL)
    named = sorted({n for f in said["never"] for n in f["nodes"]} | {r["node"] for r in said["nodes"] if r["stops"]})
    if (code, said["finishes"]) != (1, "no") or len(named) != 1:
        return [f"rehearse exits {code}, says {said['finishes']} and names {named}: {said['never']}"]
    for node in kind.workers():
        done, why = drain(node, 40 if node in named else 180)
        kind.kubectl("uncordon", node)
        if done == (node in named):
            problems.append(f"the drain of {node} went through: {done}, and rehearse names {named}: {why}")
        if not done:
            break
        kind.settle(name, lambda s: s["waiting"] == 0, 60)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="rehearse-kind-"))
    os.environ.update(KUBECONFIG=str(home / "kubeconfig"), KUBE_NOOB_DATA_DIR=str(home / "data"))
    create = [kind.KIND, "create", "cluster", "--name", CLUSTER, "--image", a.image, "--wait", "180s", "--config", "-"]
    record: dict[str, list[str]] = {}
    version = "?"
    try:
        subprocess.run(create, input=kind.CONFIG, text=True, check=True, timeout=600)
        kind.kubectl("wait", "--for=condition=Ready", "node", "--all", "--timeout=180s")
        kind.kubectl("wait", "-n", "local-path-storage", "--for=condition=Available", "deploy", "--all",
                     "--timeout=180s")  # fmt: skip
        version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
        for node in kind.workers():
            kind.kubectl("label", "node", node, POOL)
        names = [n for n, stop in CASES if not stop]
        try:
            record.update(together(names))
        except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
            record.update({n: [f"the case did not run: {exc}"] for n in names})
        for n in names:
            kind.kubectl("delete", "namespace", n, "--timeout=120s", check=False)
        for n, stop in CASES:
            if stop:
                try:
                    record[n] = stops(n)
                except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
                    record[n] = [f"the case did not run: {exc}"]
                kind.clean(n)
    finally:
        subprocess.run([kind.KIND, "delete", "cluster", "--name", CLUSTER], check=False, timeout=300)
    for n, problems in record.items():
        print(f"{'FAIL' if problems else 'ok  '} {n}: {'; '.join(problems) or 'as predicted'}", flush=True)
        for p in problems:
            print(f"::error title=rehearse {n} on {version}::{p}")
    right = sum(not p for p in record.values())
    a.out.write_text(json.dumps({"kubernetes": version, "cases": record}, indent=1) + "\n", encoding="utf-8")
    print(f"::notice title=rehearse accuracy on {version}::{right} of {len(CASES)} predictions matched the cluster")
    return 0 if right == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())

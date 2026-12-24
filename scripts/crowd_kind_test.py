#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of pods that are pushed out to a real scheduler (G638).

A deployment of low priority fills a node of the cluster. Each case applies a new workload, and the pods that are gone
afterwards must be those `plan` spoke of, or none where it spoke of none. One case is Grafana's outage of July 2019: the
new workload names no class and gets a default one that is younger than production, and the pods that were pushed out
come back with it.

Usage: python scripts/crowd_kind_test.py --out crowd.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

Obj = dict[str, Any]
IMAGE = "registry.k8s.io/pause:3.10"
#: name, the class the new workload names, its share of the node in tenths, and whether somebody is pushed out
CASES: list[tuple[str, str, int, bool]] = [
    ("crowd-has-room", "kn-high", 1, False),
    ("crowd-lower", "kn-low", 6, False),
    ("crowd-never", "kn-patient", 6, False),
    ("crowd-higher", "kn-high", 6, True),
    ("crowd-default", "", 6, True),
    ("crowd-apart", "kn-high", 1, False),
    ("crowd-spread", "kn-high", 1, False),
]
#: Rules of the new pods, two of them on one node: it has room for both, and may take one.
RULES: dict[str, Obj] = {
    "crowd-apart": {"affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
        {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": {"app": "new"}}}]}}},
    "crowd-spread": {"topologySpreadConstraints": [
        {"maxSkew": 1, "minDomains": 2, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "DoNotSchedule",
         "labelSelector": {"matchLabels": {"app": "new"}}}]},
}  # fmt: skip
CLASSES = {"kn-low": -10, "kn-high": 1000, "kn-patient": 1000}


def free() -> tuple[str, int]:
    """The node with the most CPU that nobody asked for, and how much that is, in thousandths."""

    def milli(v: Any) -> int:
        text = str(v or "0")
        return int(text[:-1]) if text.endswith("m") else int(float(text) * 1000)

    best = ("", 0)
    pods = json.loads(kind.kubectl("get", "pods", "-A", "-o", "json"))["items"]
    for n in json.loads(kind.kubectl("get", "nodes", "-o", "json"))["items"]:
        name, left = n["metadata"]["name"], milli(n["status"]["allocatable"]["cpu"])
        for p in pods:
            if p["spec"].get("nodeName") == name and p["status"]["phase"] not in {"Succeeded", "Failed"}:
                left -= sum(
                    milli((c.get("resources") or {}).get("requests", {}).get("cpu")) for c in p["spec"]["containers"]
                )
        best = max(best, (name, left), key=lambda x: x[1])
    return best


def work(ns: str, name: str, node: str, milli: int, replicas: int, named: str = "") -> Obj:
    box = {"name": "c", "image": IMAGE, "resources": {"requests": {"cpu": f"{milli}m"}}}
    where = {"nodeSelector": {"kubernetes.io/hostname": node}, "tolerations": [{"operator": "Exists"}]}
    spec: Obj = {"terminationGracePeriodSeconds": 0, "containers": [box], **where}
    if named:
        spec["priorityClassName"] = named
    labels = {"app": name}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns},
            "spec": {"replicas": replicas, "selector": {"matchLabels": labels},
                     "template": {"metadata": {"labels": labels}, "spec": spec}}}  # fmt: skip


def running(ns: str, name: str) -> dict[str, int]:
    """uid -> priority of the pods that have a node."""
    held = [
        p for p in kind.items("pods", ns)
        if p["metadata"]["labels"].get("app") == name and p["spec"].get("nodeName")
        and not p["metadata"].get("deletionTimestamp") and p["status"]["phase"] == "Running"
    ]  # fmt: skip
    return {p["metadata"]["uid"]: p["spec"].get("priority", 0) for p in held}


def run_case(name: str, named: str, tenths: int, pushes: bool) -> list[str]:
    ns, problems = f"kn-{name}", []
    kind.kubectl("create", "namespace", ns)
    node, left = free()
    # Two pods take eight tenths of what is free, so a tenth is left for one more and six tenths are not.
    kind.apply([work(ns, "old", node, left * 4 // 10, 2)])
    kind.kubectl("-n", ns, "rollout", "status", "deploy/old", "--timeout=120s")
    before = running(ns, "old")
    default = {"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass", "metadata": {"name": "kn-default"},
               "value": 500, "globalDefault": True}  # fmt: skip
    if name == "crowd-default":
        kind.apply([default])
        time.sleep(2)
    try:
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            path = Path(tmp) / "new.json"
            new = work(ns, "new", node, left * tenths // 10, 1 + (name in RULES), named)
            new["spec"]["template"]["spec"] |= RULES.get(name, {})
            path.write_text(json.dumps(new), encoding="utf-8")
            command = f"kubectl -n {ns} apply -f {path.relative_to(Path.cwd())}"
            code, said = kind.noob("plan", command)
            kind.kubectl(*command.split()[1:])
        time.sleep(20)
        after = running(ns, "old")
        gone = before.keys() - after.keys()
        if bool(gone) != pushes:
            problems.append(f"the case is not what it says: {len(gone)} of the old pods are gone")
        if name in RULES and len(running(ns, "new")) != 1:
            problems.append(f"the case is not what it says: {len(running(ns, 'new'))} of the new pods run")
        if name in RULES and not any("2 new pods and room for 1" in x for x in said["notes"]):
            problems.append(f"one of the new pods waits, and plan says {said['notes']}")
        spoke = [x for x in said["pushes"] if f"{ns}/old" in x]
        if bool(spoke) != bool(gone):
            problems.append(f"{len(gone)} old pods were pushed out, and plan says {said['pushes']} {said['notes']}")
        if (code == 1) != pushes:
            problems.append(f"plan exits {code}: {said['verdict']}")
        again = any("come back with a higher priority" in x for x in said["notes"])
        made = [v for uid, v in all_of(ns, "old").items() if uid not in before]
        if pushes and any(v > 0 for v in made) != again:
            problems.append(f"the pods made again have the priorities {made}, and plan says {said['notes']}")
    finally:
        if name == "crowd-default":
            kind.kubectl("delete", "priorityclass", "kn-default", check=False)
        kind.kubectl("delete", "namespace", ns, "--timeout=120s", check=False)
    return problems


def all_of(ns: str, name: str) -> dict[str, int]:
    held = [p for p in kind.items("pods", ns) if p["metadata"]["labels"].get("app") == name]
    return {
        p["metadata"]["uid"]: p["spec"].get("priority", 0) for p in held if not p["metadata"].get("deletionTimestamp")
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: dict[str, list[str]] = {}
    policy = {"kn-patient": {"preemptionPolicy": "Never"}}
    kind.apply([{"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass", "metadata": {"name": n}, "value": v,
                 **policy.get(n, {})} for n, v in CLASSES.items()])  # fmt: skip
    try:
        for name, named, tenths, pushes in CASES:  # one after another: they share a node
            try:
                record[name] = run_case(name, named, tenths, pushes)
            except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
                record[name] = [f"the case did not run: {exc}"]
    finally:
        kind.kubectl("delete", "priorityclass", *CLASSES, check=False)
    for name, problems in record.items():
        print(f"{'FAIL' if problems else 'ok  '} {name}: {'; '.join(problems) or 'as predicted'}", flush=True)
        for p in problems:
            print(f"::error title=plan {name} on {version}::{p}")
    a.out.write_text(json.dumps({"kubernetes": version, "cases": record}, indent=1) + "\n", encoding="utf-8")
    right = sum(not p for p in record.values())
    print(f"::notice title=preemption accuracy on {version}::{right} of {len(CASES)} predictions matched the scheduler")
    return 0 if right == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())

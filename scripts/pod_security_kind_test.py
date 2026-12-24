#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of Pod Security to a real cluster (G631).

Each case runs three pods, asks `kube-noob plan` about a command, runs the same command and counts the pods that are
left: how many of the old ones, and how many new ones. Where the command itself needs no new pod, the case then loses
one, because that is when it shows.

Usage: python scripts/pod_security_kind_test.py --out pod-security.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

Obj = dict[str, Any]

LEVEL = "pod-security.kubernetes.io/enforce"
STRICT: Obj = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "runAsNonRoot": True,
               "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}}  # fmt: skip
#: name, the kind that runs, the context of its container, the level set on the namespace once it runs, the command
#: after `kubectl` ("apply" applies the files), the context and the level in those files, how many old and new pods are
#: left, and the verdict.
CASES: list[tuple[str, str, Obj, str, str, Obj, str, int, int, str]] = [
    ("pss-label-strict", "Deployment", {}, "", f"label ns {{ns}} {LEVEL}=restricted", {}, "", 2, 0, "deny"),
    ("pss-label-fits", "Deployment", STRICT, "", f"label ns {{ns}} {LEVEL}=restricted", {}, "", 2, 1, "allow"),
    ("pss-restart", "Deployment", {}, "restricted", "rollout restart deploy/web", {}, "", 3, 0, "deny"),
    ("pss-restart-fits", "Deployment", STRICT, "restricted", "rollout restart deploy/web", {}, "", 0, 3, "allow"),
    ("pss-restart-statefulset", "StatefulSet", {}, "restricted", "rollout restart sts/web", {}, "", 2, 0, "deny"),
    ("pss-scale", "Deployment", {}, "restricted", "scale deploy/web --replicas=5", {}, "", 3, 0, "deny"),
    ("pss-apply", "Deployment", {}, "baseline", "apply", {"privileged": True}, "baseline", 3, 0, "deny"),
    ("pss-apply-both", "Deployment", {}, "", "apply", STRICT, "restricted", 0, 3, "allow"),
    ("pss-replicaset", "ReplicaSet", STRICT, "restricted", "apply", {}, "restricted", 2, 0, "deny"),
    ("pss-on-delete", "StatefulSet/OnDelete", STRICT, "restricted", "apply", {}, "restricted", 2, 0, "deny"),
    ("pss-job", "Job", {}, "restricted", "delete pod {pod}", {}, "", 2, 0, "deny"),
    ("pss-job-fits", "Job", STRICT, "restricted", "delete pod {pod}", {}, "", 2, 1, "allow"),
    ("pss-partition", "StatefulSet/3", STRICT, "restricted", "apply 5", {}, "restricted", 3, 0, "deny"),
    ("pss-new-daemonset", "Deployment", STRICT, "restricted", "apply DaemonSet", {}, "restricted", 3, 0, "deny"),
]
#: Those in which nothing asks for a new pod until one is lost.
LOSES = {"pss-label-strict", "pss-label-fits", "pss-replicaset", "pss-on-delete"}


def app(ns: str, what: str, context: Obj, level: str) -> list[Obj]:
    what, _, strategy = what.partition("/")
    name = "agent" if what == "DaemonSet" else "web"
    labels = {"app": name}
    box = {"name": "c", "image": kind.IMAGE, "securityContext": context}
    template = {"metadata": {"labels": labels}, "spec": {"terminationGracePeriodSeconds": 0, "containers": [box]}}
    spec: Obj = {"replicas": 3, "selector": {"matchLabels": labels}, "template": template}
    if what == "DaemonSet":
        del spec["replicas"]
    if what == "Job":
        spec = {"parallelism": 3, "completions": 6, "template": template}
        template["spec"] |= {"restartPolicy": "Never"}
    if what == "StatefulSet":
        spec["serviceName"] = "web"
        if strategy.isdigit():
            spec["updateStrategy"] = {"type": "RollingUpdate", "rollingUpdate": {"partition": int(strategy)}}
        elif strategy:
            spec["updateStrategy"] = {"type": strategy}
    space = {"name": ns, "labels": {LEVEL: level} if level else {}}
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": space},
        {"apiVersion": "batch/v1" if what == "Job" else "apps/v1", "kind": what,
         "metadata": {"name": name, "namespace": ns}, "spec": spec},
    ]  # fmt: skip


def run_case(
    name: str,
    what: str,
    context: Obj,
    level: str,
    line: str,
    then: Obj,
    new_level: str,
    old: int,
    new: int,
    verdict: str,
) -> list[str]:
    ns, problems = f"kn-{name}", []
    kind.apply(app(ns, what, context, "")[:1])
    kind.apply(app(ns, what, context, ""))
    before = kind.settle(ns, lambda s: s["ready"] == 3, 180)
    if before["ready"] != 3:
        return [f"three pods never became ready: {before}"]
    if level:
        kind.apply(app(ns, what, context, level)[:1])
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        path = Path(tmp) / "app.json"
        other = line.partition(" ")[2] if line.startswith("apply") else ""  # another kind, or another size
        filed = app(ns, what if other.isdigit() else other or what, then, new_level)
        if other.isdigit():
            filed[1]["spec"]["replicas"] = int(other)
        files = {"apiVersion": "v1", "kind": "List", "items": filed}
        path.write_text(json.dumps(files), encoding="utf-8")
        words = line.format(ns=ns, pod=sorted(before["uids"].values())[0])
        if line.startswith("apply"):
            words = f"apply -f {path.relative_to(Path.cwd())}"
        command = f"kubectl -n {ns} {words}"
        code, said = kind.noob("plan", command)
        kind.kubectl(*command.split()[1:])
    if name in LOSES:
        kind.kubectl("-n", ns, "delete", "pod", sorted(before["uids"].values())[0])

    def count(s: Obj) -> tuple[int, int]:
        stay = len(set(s["uids"]) & set(before["uids"]))
        return stay, len(s["uids"]) - stay

    after = kind.settle(ns, lambda s: count(s) == (old, new) and s["ready"] == old + new, 240, 25)
    if count(after) != (old, new):
        problems.append(f"old pods and new pods: {count(after)}, and the case expects {(old, new)}")
    if said["verdict"] != verdict or code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        rest = {k: said[k] for k in ("later", "refuses", "ends", "breaks", "notDetermined")}
        problems.append(f"plan says {said['verdict']} (exit {code}), expected {verdict}: {rest}")
    if verdict == "deny" and "Pod Security" not in str([*said["later"], *said["refuses"]]):
        problems.append(f"plan gives another reason: {said['later']} {said['refuses']}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: Obj = {"kubernetes": version, "cases": {}}

    def one(case: tuple[str, str, Obj, str, str, Obj, str, int, int, str]) -> list[str]:
        try:
            return run_case(*case)
        except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]
        finally:
            kind.kubectl("delete", "namespace", f"kn-{case[0]}", "--wait=false", check=False)

    with ThreadPoolExecutor(len(CASES)) as pool:
        for case, problems in zip(CASES, pool.map(one, CASES), strict=True):
            print(f"{'FAIL' if problems else 'ok  '} {case[0]}: {'; '.join(problems) or 'as predicted'}", flush=True)
            for p in problems:
                print(f"::error title=plan {case[0]} on {version}::{p}")
            record["cases"][case[0]] = problems
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    wrong = [n for n, p in record["cases"].items() if p]
    right = f"{len(CASES) - len(wrong)} of {len(CASES)} predictions matched the cluster"
    print(f"::notice title=pod security accuracy on {version}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

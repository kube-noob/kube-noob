#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of `kubectl apply`, `patch` and `set image` to a real cluster (G626).

Each case applies a small application, asks `kube-noob plan --promise` about one more change, makes the change with the
same command and counts what is left: pods, and whether the Service has a ready endpoint. `kube-noob prove` must say the
same. For every file, the object kube-noob expects is compared with what the API server makes of it.

Usage: python scripts/edits_kind_test.py --out edits.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

from kube_noob import change

Obj = dict[str, Any]

OTHER_IMAGE = "registry.k8s.io/pause:3.9"
PATCH = json.dumps({"spec": {"template": {"spec": {"containers": [{"name": "c", "image": OTHER_IMAGE}]}}}})

#: Which of the pods an autoscaler takes away is the ReplicaSet's choice: then only their number is compared.
ANY = -1
#: name, the command after `kubectl` ("" applies the files), how many old pods still run afterwards, how many new ones,
#: whether the Service answers, and the verdict.
CASES: list[tuple[str, str, int, int, bool, str]] = [
    ("edit-nothing", "", 3, 0, True, "allow"),
    ("edit-image", "", 0, 3, True, "allow"),
    ("edit-set-image", f"set image deploy/web c={OTHER_IMAGE}", 0, 3, True, "allow"),
    ("edit-image-quota", "", 3, 0, True, "deny"),
    ("edit-replicas-dropped", "", 1, 0, True, "allow"),
    ("edit-service-selector", "", 3, 0, False, "deny"),
    ("edit-pod-labels", "", 0, 3, False, "deny"),
    ("edit-port-name", "", 0, 3, False, "deny"),
    ("edit-merge-patch", f"patch deploy web --type merge -p '{PATCH}'", 0, 3, False, "deny"),
    ("edit-strategic-patch", f"patch deploy web -p '{PATCH}'", 0, 3, True, "allow"),
    ("edit-labels-and-selector", "", 0, 3, True, "deny"),
    ("edit-order", "", 0, 3, True, "allow"),
    ("edit-written-out", "", 3, 0, True, "allow"),
    ("edit-autoscaler-lower", "", 2, 0, True, "allow"),
    ("edit-autoscaler-fights", "scale deploy/web --replicas=6", ANY, 4, True, "deny"),
]  # fmt: skip


def app(ns: str) -> list[Obj]:
    labels = {"app": "web", "tier": "a"}
    # Each object has its own, so that a case which changes the one leaves the other as it is.
    meta = {"name": "web", "namespace": ns}
    boxes = [{"name": "c", "image": kind.IMAGE, "ports": [{"containerPort": 8080, "name": "http"}]},
             {"name": "log", "image": kind.IMAGE}]  # fmt: skip
    template = {"metadata": {"labels": labels}, "spec": {"terminationGracePeriodSeconds": 0, "containers": boxes}}
    spec = {"replicas": 3, "selector": {"matchLabels": {"app": "web"}}, "template": template}
    front = {"selector": dict(labels), "ports": [{"port": 80, "targetPort": "http"}]}
    return [
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": spec},
        {"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": front},
    ]


def scaler(ns: str, high: int) -> Obj:
    ref = {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}
    meta = {"name": "web", "namespace": ns}
    return {"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler", "metadata": meta,
            "spec": {"minReplicas": 1, "maxReplicas": high, "scaleTargetRef": ref}}  # fmt: skip


def edited(name: str, ns: str) -> list[Obj]:
    """The files of a case: what a person has in the directory when the command is typed."""
    web, service = copy.deepcopy(app(ns))
    template = web["spec"]["template"]
    if name in {"edit-image", "edit-image-quota"}:
        template["spec"]["containers"][0]["image"] = OTHER_IMAGE
    elif name == "edit-replicas-dropped":
        del web["spec"]["replicas"]
    elif name == "edit-service-selector":
        service["spec"]["selector"] = {"app": "wbe"}
    elif name == "edit-pod-labels":
        template["metadata"]["labels"]["tier"] = "b"
    elif name == "edit-labels-and-selector":
        template["metadata"]["labels"]["tier"] = service["spec"]["selector"]["tier"] = "b"
    elif name == "edit-order":
        template["spec"]["containers"].reverse()
    elif name == "edit-written-out":
        template["spec"].update(hostNetwork=False, restartPolicy="Always", dnsPolicy="ClusterFirst", volumes=[])
        template["spec"]["containers"][0].update(imagePullPolicy="IfNotPresent", stdin=False, env=[])
    elif name == "edit-port-name":
        template["spec"]["containers"][0]["ports"][0]["name"] = "web"
    elif name == "edit-autoscaler-lower":
        return [web, service, scaler(ns, 2)]
    return [web, service]


def same_as_the_server(ns: str, path: Path, files: list[Obj]) -> list[str]:
    """The merge kube-noob works out, against a dry run of the real one."""
    out = []
    dry = json.loads(kind.kubectl("apply", "--dry-run=server", "-f", str(path), "-o", "json"))
    real = {o["kind"]: o for o in dry.get("items", [dry])}
    for f in files:
        got = kind.kubectl("get", f["kind"], f["metadata"]["name"], "-n", ns, "-o", "json", "--ignore-not-found")
        if got.strip():
            mine = change.applied(json.loads(got), f)
            if f["kind"] == "Deployment":
                mine["spec"].setdefault("replicas", 1)
            for path_, wants in change.differences(mine["spec"], real[f["kind"]]["spec"]):
                out.append(f"{f['kind']} {'.'.join(map(str, path_))}: the API server makes {wants} of it")
    return out


def run_case(name: str, line: str, old: int, new: int, answers: bool, verdict: str) -> list[str]:
    ns = f"kn-{name}"
    kind.kubectl("create", "namespace", ns)
    if name == "edit-image-quota":
        kind.quota(ns, {"pods": "3"})
    kind.apply(app(ns))
    before = kind.settle(ns, lambda s: s["ready"] == 3 and s["answers"], 180)
    if before["ready"] != 3:
        return [f"the application never became ready: {before}"]
    if name == "edit-autoscaler-fights":
        kind.apply([scaler(ns, 4)])
    problems = []
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        files = edited(name, ns)
        path = Path(tmp) / "app.json"
        path.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": files}), encoding="utf-8")
        words = line or f"apply -f {path.relative_to(Path.cwd())}"
        if not line:
            problems += same_as_the_server(ns, path, files)
        command = f"kubectl -n {ns} {words}"
        code, said = kind.noob("plan", "--promise", command)
        ran = subprocess.run(["/bin/bash", "-c", command], capture_output=True, text=True, timeout=120, check=False)
        if ran.returncode != 0:
            problems.append(f"the command failed: {ran.stderr.strip()[-300:]}")

    def count(s: Obj) -> tuple[int, int, bool]:
        stay = len(set(s["uids"]) & set(before["uids"]))
        return (ANY, len(s["uids"]), reached(ns)) if old == ANY else (stay, len(s["uids"]) - stay, reached(ns))

    def done(s: Obj) -> bool:
        return count(s) == (old, new, answers) and s["ready"] == len(s["uids"])

    after = kind.settle(ns, done, 420, 12)
    seen = count(after)
    if seen != (old, new, answers):
        problems.append(
            f"old pods, new pods and an answering Service: {seen}, and the case expects {(old, new, answers)}"
        )
    if said["verdict"] != verdict or code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        rest = {k: said[k] for k in ("breaks", "ends", "refuses", "fights", "interrupts", "notDetermined")}
        problems.append(f"plan says {said['verdict']} (exit {code}), expected {verdict}: {rest}")
    if (name == "edit-labels-and-selector") != bool(said["interrupts"]):
        problems.append(f"plan says of a gap: {said['interrupts']}")
    dark = any(r.startswith(f"Service {ns}/web loses its last") for r in said["breaks"])
    if dark == answers:
        problems.append(f"the Service answers: {answers}, and plan says it goes dark: {dark}")
    if name == "edit-merge-patch":
        boxes = {len(p["spec"]["containers"]) for p in kind.items("pods", ns)}
        if boxes != {1} or not any("loses its container log" in r for r in said["ends"]):
            problems.append(f"the pods have {boxes} containers, and plan says {said['ends']}")
    if said["promise"]:
        code, proved = kind.noob("prove", said["promise"], "--wait", "180")
        if (code, proved["outcome"]) != (0, "held"):
            problems.append(f"prove says {proved['outcome']} (exit {code}), held {proved['held']}: {proved['why']}")
    elif name not in {"edit-nothing", "edit-written-out", "edit-autoscaler-fights"}:
        problems.append("no promise was made")
    return problems


def reached(ns: str) -> bool:
    """Whether the Service has a ready address with a port to send to."""
    found = [e for e in kind.items("endpoints", ns) if e["metadata"]["name"] == "web"]
    return any(s.get("addresses") and s.get("ports") for e in found for s in e.get("subsets") or [])


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    server = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: Obj = {"kubernetes": server, "cases": {}}

    def one(case: tuple[str, str, int, int, bool, str]) -> list[str]:
        try:
            return run_case(*case)
        except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]
        finally:
            kind.kubectl("delete", "namespace", f"kn-{case[0]}", "--wait=false", check=False)

    with tempfile.TemporaryDirectory() as home, ThreadPoolExecutor(6) as pool:
        os.environ["KUBE_NOOB_DATA_DIR"] = home
        for case, problems in zip(CASES, pool.map(one, CASES), strict=True):
            print(f"{'FAIL' if problems else 'ok  '} {case[0]}: {'; '.join(problems) or 'as predicted'}", flush=True)
            for p in problems:
                print(f"::error title=plan {case[0]} on {server}::{p}")
            record["cases"][case[0]] = problems
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    wrong = [n for n, p in record["cases"].items() if p]
    right = f"{len(CASES) - len(wrong)} of {len(CASES)} predictions matched the cluster"
    print(f"::notice title=edit accuracy on {server}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

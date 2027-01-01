#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of `kubectl apply`, `patch` and `set image` to a real cluster (G626).

Each case applies a small application, asks `kube-noob plan --promise` about one more change, makes the change with the
same command and counts what is left: pods, and whether the Service has a ready endpoint. `kube-noob prove` must say the
same. For every file, the object kube-noob expects is compared with what the API server makes of it.

`STARTS` are changes whose new pods cannot start (G711, G712, G713): for want of a node, or of something the template
names. There the pods that are ready are counted, since the others are made and wait.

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

#: name, what the change puts into the pod, how many old and new pods are ready afterwards, where plan says it, and the
#: verdict. The last three are about what comes later: a pod that is lost, a drain, a claim.
STARTS: list[tuple[str, Obj, int, int, str, str]] = [
    ("start-too-big", {"box": {"resources": {"requests": {"cpu": "1000"}}}}, 3, 0, "strands", "deny"),
    ("start-too-big-one-down", {"box": {"resources": {"requests": {"cpu": "1000"}}}}, 2, 0, "strands", "deny"),
    ("start-no-such-node", {"spec": {"nodeSelector": {"kube-noob.test/none": "x"}}}, 3, 0, "strands", "deny"),
    ("start-config-missing", {"box": {"envFrom": [{"configMapRef": {"name": "gone"}}]}}, 3, 0, "fails", "deny"),
    ("start-key-missing", {"box": {"env": [{"name": "A", "valueFrom": {"configMapKeyRef": {
        "name": "here", "key": "gone"}}}]}}, 3, 0, "fails", "deny"),
    ("start-config-optional", {"box": {"envFrom": [{"configMapRef": {"name": "gone", "optional": True}}]}}, 0, 3, "",
     "allow"),
    ("start-config-there", {"box": {"envFrom": [{"configMapRef": {"name": "here"}}]}}, 0, 3, "", "allow"),
    ("start-volume-missing", {"spec": {"volumes": [{"name": "v", "configMap": {"name": "gone"}}]},
                              "box": {"volumeMounts": [{"name": "v", "mountPath": "/held"}]}}, 3, 0, "fails", "deny"),
    ("start-volume-unused", {"spec": {"volumes": [{"name": "v", "configMap": {"name": "gone"}}]}}, 0, 3, "", "allow"),
    ("start-claim-missing", {"spec": {"volumes": [{"name": "v", "persistentVolumeClaim": {"claimName": "gone"}}]}}, 3,
     0, "fails", "deny"),
    ("start-account-missing", {"spec": {"serviceAccountName": "gone"}}, 3, 0, "refuses", "deny"),
    ("start-class-missing", {"spec": {"priorityClassName": "gone"}}, 3, 0, "refuses", "deny"),
    ("start-secret-missing", {"box": {"envFrom": [{"secretRef": {"name": "gone"}}]}}, 3, 0, "", "not-determined"),
    ("start-key-taken-out", {"box": {"env": [{"name": "A", "valueFrom": {"configMapKeyRef": {
        "name": "here", "key": "a"}}}]}}, 2, 0, "later", "deny"),
    ("start-budget", {}, 3, 0, "traps", "deny"),
    ("start-claim-class", {}, 3, 0, "fails", "deny"),
    ("start-root-asked-not-to-be", {"box": {"securityContext": {"runAsNonRoot": True, "runAsUser": 0}}}, 3, 0, "fails",
     "deny"),
    ("start-not-root", {"box": {"securityContext": {"runAsNonRoot": True, "runAsUser": 65535}}}, 0, 3, "", "allow"),
    ("start-privileged-and-not", {"box": {"securityContext": {"privileged": True, "allowPrivilegeEscalation": False}}},
     3, 0, "blocks", "deny"),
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


def changed(web: Obj, more: Obj) -> Obj:
    out = copy.deepcopy(web)
    spec = out["spec"]["template"]["spec"]
    spec |= more.get("spec", {})
    spec["containers"][0] |= more.get("box", {})
    return out


def start(name: str, ns: str, more: Obj) -> tuple[list[Obj], list[Obj]]:
    """What is there, and the files of the change. tests/test_plan_starts.py asks plan about both without a cluster."""
    web, service = app(ns)
    down = int(name == "start-too-big-one-down")
    web["spec"]["strategy"] = {"rollingUpdate": {"maxUnavailable": down, "maxSurge": 1 - down}}
    config = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "here", "namespace": ns},
              "data": {"a": "1", "b": "2"}}  # fmt: skip
    if name == "start-key-taken-out":
        web = changed(web, more)
        return [config, web, service], [{**config, "data": {"b": "2"}}]
    there = [config, web, service]
    if name == "start-budget":
        meta = {"name": "web", "namespace": ns}
        spec: Obj = {"minAvailable": 3, "selector": {"matchLabels": {"app": "web"}}}
        return there, [{"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": meta, "spec": spec}]
    if name == "start-claim-class":
        meta = {"name": "data", "namespace": ns}
        spec = {"storageClassName": "gone", "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Mi"}}}  # fmt: skip
        return there, [{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": meta, "spec": spec}]
    return there, [changed(web, more)]


def run_start(name: str, more: Obj, old: int, new: int, where: str, verdict: str) -> list[str]:
    ns, problems = f"kn-{name}", []
    kind.kubectl("create", "namespace", ns)
    there, files = start(name, ns, more)
    kind.apply(there)
    before = kind.settle(ns, lambda s: s["ready"] == 3 and s["answers"], 180)
    if before["ready"] != 3:
        return [f"the application never became ready: {before}"]
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        path = Path(tmp) / "app.json"
        path.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": files}), encoding="utf-8")
        command = f"kubectl -n {ns} apply -f {path.relative_to(Path.cwd())}"
        code, said = kind.noob("plan", command)
        try:
            kind.kubectl(*command.split()[1:])
            if where == "blocks":
                problems.append("the API server took it, and plan says that it refuses it")
        except RuntimeError as exc:
            if where != "blocks":
                raise
            if "allowPrivilegeEscalation" not in str(exc):
                problems.append(f"it was refused for another reason: {exc}")
    some_pod = sorted(before["uids"].values())[0]
    if name == "start-key-taken-out":
        kind.kubectl("-n", ns, "delete", "pod", some_pod)
    elif name == "start-budget":
        kind.settle(
            ns, lambda s: bool(kind.items("poddisruptionbudgets", ns)[0].get("status", {}).get("expectedPods")), 60
        )
        body = {"apiVersion": "policy/v1", "kind": "Eviction", "metadata": {"name": some_pod, "namespace": ns}}
        try:
            kind.kubectl("create", "--raw", f"/api/v1/namespaces/{ns}/pods/{some_pod}/eviction", "-f", "-",
                         stdin=json.dumps(body))  # fmt: skip
            problems.append("the pod was evicted, and plan says that the budget lets none go")
        except RuntimeError as exc:
            if "disruption budget" not in str(exc):
                problems.append(f"the eviction failed for another reason: {exc}")

    def count() -> tuple[int, int]:
        live = [p for p in kind.items("pods", ns) if not p["metadata"].get("deletionTimestamp")]
        ready = {p["metadata"]["uid"] for p in live if any(
            c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions", []))}  # fmt: skip
        return len(ready & set(before["uids"])), len(ready - set(before["uids"]))

    kind.settle(ns, lambda s: count() == (old, new), 240, 30)
    if (seen := count()) != (old, new):
        problems.append(f"old and new pods that are ready: {seen}, and the case expects {(old, new)}")
    if name == "start-claim-class" and kind.items("persistentvolumeclaims", ns)[0]["status"]["phase"] != "Pending":
        problems.append("the claim got a volume")
    if said["verdict"] != verdict or (where and not said[where]):
        rest = {k: said[k] for k in ("strands", "fails", "refuses", "later", "traps", "notDetermined")}
        problems.append(
            f"plan says {said['verdict']} (exit {code}), expected {verdict} under {where or 'nothing'}: {rest}"
        )
    less = f"stops with {old} old and 0 new pods"
    if (where in {"strands", "refuses"} or (where == "fails" and name != "start-claim-class")) and not any(
        less in x for x in said[where]
    ):
        problems.append(f"{old} old pods stay, and plan says {said[where]}")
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

    every: list[Any] = [*CASES, *STARTS]

    def one(case: Any) -> list[str]:
        try:
            return (run_start if case in STARTS else run_case)(*case)
        except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]
        finally:
            kind.kubectl("delete", "namespace", f"kn-{case[0]}", "--wait=false", check=False)

    with tempfile.TemporaryDirectory() as home, ThreadPoolExecutor(6) as pool:
        os.environ["KUBE_NOOB_DATA_DIR"] = home
        for case, problems in zip(every, pool.map(one, every), strict=True):
            print(f"{'FAIL' if problems else 'ok  '} {case[0]}: {'; '.join(problems) or 'as predicted'}", flush=True)
            for p in problems:
                print(f"::error title=plan {case[0]} on {server}::{p}")
            record["cases"][case[0]] = problems
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    wrong = [n for n, p in record["cases"].items() if p]
    right = f"{len(every) - len(wrong)} of {len(every)} predictions matched the cluster"
    print(f"::notice title=edit accuracy on {server}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

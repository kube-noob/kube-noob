#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of ResourceQuotas to a real cluster: predict, run, count the pods (G625).

Each case makes a namespace with a small application and a quota, asks `kube-noob plan --promise` about one command,
runs the same command with kubectl and then counts which pods run and whether the Service answers. `kube-noob prove`
must say the same. Half of the cases have room: a tool that always warns would pass the others.

Usage: python scripts/quota_kind_test.py --out quotas.json   (needs kubectl on a disposable cluster)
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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

Obj = dict[str, Any]

IMAGE = "registry.k8s.io/pause:3.10"
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
KUBE_NOOB = shutil.which("kube-noob") or "/usr/local/bin/kube-noob"
RESTART, DELETE = "rollout restart {kind}/web", "delete pod {pod}"
ONE_DOWN = {"strategy": {"rollingUpdate": {"maxSurge": 1, "maxUnavailable": 1}}}
RECREATE = {"strategy": {"type": "Recreate"}}
CPU = {"requests": {"cpu": "10m"}}

#: name, the command, what the quota allows, how many of the old pods still run afterwards, how many new ones do, and
#: more: the fields of the workload, its kind, what a container asks for, or a quota that is cut after the pods run.
CASES: list[tuple[str, str, Obj, int, int, Obj]] = [
    ("quota-scale-fits", "scale deploy/web --replicas=5", {"pods": "5"}, 3, 2, {}),
    ("quota-scale-short", "scale deploy/web --replicas=5", {"pods": "4"}, 3, 1, {}),
    ("quota-scale-cpu", "scale deploy/web --replicas=5", {"requests.cpu": "45m"}, 3, 1, {"resources": CPU}),
    ("quota-scale-other-scope", "scale deploy/web --replicas=5", {"pods": "3"}, 3, 2, {"scopes": ["NotBestEffort"]}),
    ("quota-scale-claims", "scale statefulset/web --replicas=5", {"persistentvolumeclaims": "4"}, 3, 1,
     {"kind": "statefulset", "claims": True}),
    ("quota-restart-stuck", RESTART, {"pods": "3"}, 3, 0, {}),
    ("quota-restart-fits", RESTART, {"pods": "4"}, 0, 3, {}),
    ("quota-restart-one-down", RESTART, {"pods": "3"}, 0, 3, {"spec": ONE_DOWN}),
    ("quota-restart-over", RESTART, {"pods": "9"}, 2, 0, {"spec": ONE_DOWN, "cut": {"pods": "2"}}),
    ("quota-restart-recreate", RESTART, {"pods": "9"}, 0, 1, {"spec": RECREATE, "cut": {"pods": "1"}}),
    ("quota-restart-demands", RESTART, {"pods": "9"}, 0, 0, {"spec": RECREATE, "cut": {"limits.memory": "9Gi"}}),
    ("quota-restart-limit-range", RESTART, {"pods": "9"}, 0, 3,
     {"spec": RECREATE, "cut": {"limits.memory": "9Gi"}, "default": {"memory": "16Mi"}}),
    ("quota-restart-replicasets", RESTART, {"count/replicasets.apps": "1"}, 3, 0, {}),
    ("quota-restart-statefulset", RESTART, {"pods": "9"}, 2, 0, {"kind": "statefulset", "cut": {"pods": "2"}}),
    ("quota-restart-statefulset-full", RESTART, {"pods": "3"}, 0, 3, {"kind": "statefulset"}),
    ("quota-delete-fits", DELETE, {"pods": "3"}, 2, 1, {}),
    ("quota-delete-over", DELETE, {"pods": "9"}, 2, 0, {"cut": {"pods": "2"}}),
]  # fmt: skip


def kubectl(*args: str, check: bool = True, stdin: str | None = None) -> str:
    p = subprocess.run([KUBECTL, *args], capture_output=True, text=True, timeout=300, check=False, input=stdin)
    if check and p.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {p.stderr.strip()}")
    return p.stdout


def items(resource: str, ns: str) -> list[Obj]:
    return list(json.loads(kubectl("get", resource, "-n", ns, "-o", "json"))["items"])


def apply(objects: list[Obj]) -> None:
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))


def app(ns: str, more: Obj) -> list[Obj]:
    labels = {"app": "web"}
    container = {"name": "c", "image": IMAGE, "resources": more.get("resources", {})}
    template = {"metadata": {"labels": labels},
                "spec": {"terminationGracePeriodSeconds": 0, "containers": [container]}}  # fmt: skip
    spec = {"replicas": 3, "selector": {"matchLabels": labels}, "template": template, **more.get("spec", {})}
    kind = "Deployment"
    if more.get("kind") == "statefulset":
        kind, spec["serviceName"] = "StatefulSet", "web"
    if more.get("claims"):
        claim = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}}
        spec["volumeClaimTemplates"] = [{"metadata": {"name": "data"}, "spec": claim}]
    meta = {"name": "web", "namespace": ns}
    return [
        {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": spec},
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta,
            "spec": {"selector": labels, "ports": [{"port": 80}]},
        },
    ]


def quota(ns: str, hard: Obj, scopes: list[str] | None = None) -> None:
    """Make the quota, or change it, and wait until its controller has counted."""
    spec = {"hard": hard, **({"scopes": scopes} if scopes else {})}
    apply([{"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q", "namespace": ns}, "spec": spec}])
    end = time.monotonic() + 60
    while time.monotonic() < end:
        status = items("resourcequotas", ns)[0].get("status", {})
        if set(status.get("hard", {})) == set(hard) == set(status.get("used", {})) and status["hard"] == hard:
            return
        time.sleep(0.5)
    raise RuntimeError(f"the quota in {ns} was never counted")


def state(ns: str) -> Obj:
    pods = [p for p in items("pods", ns) if not p["metadata"].get("deletionTimestamp")]
    slices = items("endpointslices.discovery.k8s.io", ns)
    up = any(e.get("conditions", {}).get("ready") for s in slices for e in s.get("endpoints") or [])
    ready = [p for p in pods if any(c["type"] == "Ready" and c["status"] == "True"
                                    for c in p["status"].get("conditions", []))]  # fmt: skip
    return {"uids": {p["metadata"]["uid"]: p["metadata"]["name"] for p in pods}, "ready": len(ready), "answers": up}


def settle(ns: str, done: Any, seconds: int, hold: float = 0) -> Obj:
    """Read until ``done`` holds for ``hold`` seconds on end, or time is up."""
    end, since = time.monotonic() + seconds, None
    while True:
        now, s = time.monotonic(), state(ns)
        since = (since or now) if done(s) else None
        if (since is not None and now - since >= hold) or now > end:
            return s
        time.sleep(1)


def noob(*args: str) -> tuple[int, Obj]:
    p = subprocess.run([KUBE_NOOB, "--format", "json", "--cluster-enabled", *args],
                       capture_output=True, text=True, timeout=400, check=False)  # fmt: skip
    if not p.stdout.strip():
        raise RuntimeError(f"kube-noob {' '.join(args)}: {p.stderr.strip()}")
    return p.returncode, json.loads(p.stdout)


def run_case(name: str, line: str, hard: Obj, old: int, new: int, more: Obj) -> list[str]:
    ns = f"kn-{name}"
    kubectl("create", "namespace", ns)
    quota(ns, hard, more.get("scopes"))
    apply(app(ns, more))
    before = settle(ns, lambda s: s["ready"] == 3 and s["answers"], 180)
    if before["ready"] != 3:
        return [f"the application never became ready: {before}"]
    if "default" in more:
        limits = [{"type": "Container", "default": more["default"]}]
        meta = {"name": "defaults", "namespace": ns}
        apply([{"apiVersion": "v1", "kind": "LimitRange", "metadata": meta, "spec": {"limits": limits}}])
    if "cut" in more:
        quota(ns, more["cut"])
    pod = sorted(before["uids"].values())[0]
    command = f"kubectl -n {ns} " + line.format(kind=more.get("kind", "deployment"), pod=pod)
    asked = 5 if line.startswith("scale") else 3
    code, said = noob("plan", "--promise", command)
    kubectl(*command.split()[1:])

    def done(s: Obj) -> bool:
        stay = len(set(s["uids"]) & set(before["uids"]))
        return (stay, len(s["uids"]) - stay) == (old, new) and s["ready"] == old + new

    # What is refused is tried again: the number must still be the same after a while. A ReplicaSet tries again after
    # pauses that double each time, up to 1,000 seconds, so a restart that waits for room can still get through long
    # after this stops looking. A change to the ReplicaSet makes its controller try now, and decides nothing else.
    after = settle(ns, done, 240, 12)
    if not done(after):
        kubectl("-n", ns, "annotate", "replicasets", "--all", "kube-noob.test/look=again", "--overwrite")
        after = settle(ns, done, 240, 12)
    stay = len(set(after["uids"]) & set(before["uids"]))
    problems = []
    if (stay, len(after["uids"]) - stay) != (old, new):
        problems.append(
            f"{stay} old and {len(after['uids']) - stay} new pods run, and the case expects {old} and {new}"
        )
    short = old + new < asked or (line == RESTART and old > 0)
    # One that recreates is down for a while even when all goes well.
    wants = "deny" if short or more.get("spec") is RECREATE else "allow"
    if said["verdict"] != wants:
        problems.append(f"plan says {said['verdict']}, expected {wants}: {said['refuses']} {said['notDetermined']}")
    if code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        problems.append(f"exit {code} for {said['verdict']}")
    if bool(said["refuses"]) != short:
        problems.append(f"plan says of the quota: {said['refuses']}")
    dark = any(r.startswith(f"Service {ns}/web") for r in said["breaks"])
    if dark == after["answers"]:
        problems.append(f"the Service answers: {after['answers']}, and plan says it goes dark: {dark}")
    if not said["promise"]:
        return [*problems, "no promise was made"]
    code, proved = noob("prove", said["promise"], "--wait", "180")
    if (code, proved["outcome"]) != (0, "held") or proved["held"].get("short", 0) != int(short):
        problems.append(f"prove says {proved['outcome']} (exit {code}), held {proved['held']}: {proved['why']}")
    return problems


def run_cut() -> list[str]:
    """A quota is cut with the command that was planned, and then a pod is lost."""
    ns, problems = "kn-quota-cut", []
    kubectl("create", "namespace", ns)
    quota(ns, {"pods": "4"})
    apply(app(ns, {}))
    before = settle(ns, lambda s: s["ready"] == 3, 180)
    for allowed, comes_back in (("3", True), ("2", False)):
        patch = json.dumps({"spec": {"hard": {"pods": allowed}}})
        said = noob("plan", f"kubectl -n {ns} patch quota q -p '{patch}'")[1]
        if bool(said["later"]) == comes_back or said["verdict"] != ("allow" if comes_back else "deny"):
            problems.append(f"with {allowed} pods allowed plan says {said['verdict']}: {said['later']}")
        kubectl("-n", ns, "patch", "quota", "q", "-p", patch)
        quota(ns, {"pods": allowed})
        lost = sorted(before["uids"].values())[0]
        kubectl("-n", ns, "delete", "pod", lost)
        wants = 3 if comes_back else 2
        before = settle(ns, lambda s, w=wants: len(s["uids"]) == s["ready"] == w, 90, 12)
        if len(before["uids"]) != wants:
            problems.append(f"with {allowed} pods allowed {len(before['uids'])} run after one was lost")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    server = json.loads(kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: Obj = {"kubernetes": server, "cases": {}}
    runs = [(c[0], lambda c=c: run_case(*c)) for c in CASES] + [("quota-cut", run_cut)]
    with tempfile.TemporaryDirectory() as home:
        os.environ["KUBE_NOOB_DATA_DIR"] = home

        def one(name: str, run: Any) -> list[str]:
            try:
                return list(run())
            except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
                return [f"the case did not run: {exc}"]
            finally:
                kubectl("delete", "namespace", f"kn-{name}", "--wait=false", check=False)

        # Each has a namespace of its own, and most of the time goes into waiting.
        with ThreadPoolExecutor(6) as pool:
            for (name, _), problems in zip(runs, pool.map(lambda r: one(*r), runs), strict=True):
                print(f"{'FAIL' if problems else 'ok  '} {name}: {'; '.join(problems) or 'as predicted'}", flush=True)
                for p in problems:
                    print(f"::error title=plan {name} on {server}::{p}")
                record["cases"][name] = problems
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    wrong = [n for n, p in record["cases"].items() if p]
    right = f"{len(record['cases']) - len(wrong)} of {len(record['cases'])} predictions matched the cluster"
    print(f"::notice title=quota accuracy on {server}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

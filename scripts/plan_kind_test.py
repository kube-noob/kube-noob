#!/usr/bin/env python3
"""Hold `kube-noob plan` to a real cluster: predict, run the command, count what is left (G607).

Each case builds a fresh namespace, waits until it is ready, asks `kube-noob plan` for its prediction, runs the very
same command with kubectl and then reads which pods are gone, which Services answer and whether each volume still
exists. The prediction and the outcome are written side by side to a JSON file, so every run on every Kubernetes
version adds rows to one record of what commands really do. A wrong prediction fails the run; none is dropped.

Usage: python scripts/plan_kind_test.py --out consequences.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

IMAGE = "registry.k8s.io/pause:3.10"
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
KUBE_NOOB = shutil.which("kube-noob") or "/usr/local/bin/kube-noob"
#: What APP runs when it is ready.
PODS, VOLUMES = 5, 2
#: What a scale of `web` from 3 to 1 takes away.
SCALED_AWAY = 2

APP = """
apiVersion: v1
kind: Namespace
metadata: {{name: {ns}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {ns}}}
spec:
  replicas: 3
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{{name: c, image: "{image}"}}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {{name: db, namespace: {ns}}}
spec:
  replicas: 2
  serviceName: db
  selector: {{matchLabels: {{app: db}}}}
  template:
    metadata: {{labels: {{app: db}}}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
      - {{name: c, image: "{image}", volumeMounts: [{{name: data, mountPath: /data}}]}}
  volumeClaimTemplates:
  - metadata: {{name: data}}
    spec: {{accessModes: [ReadWriteOnce], resources: {{requests: {{storage: 16Mi}}}}}}
---
apiVersion: v1
kind: Service
metadata: {{name: web, namespace: {ns}}}
spec: {{selector: {{app: web}}, ports: [{{port: 80}}]}}
---
apiVersion: v1
kind: Service
metadata: {{name: db, namespace: {ns}}}
spec: {{selector: {{app: db}}, ports: [{{port: 80}}], clusterIP: None}}
"""

CASES = [
    ("scale-to-zero", "kubectl -n {ns} scale deploy/web --replicas=0", "deny"),
    ("scale-down", "kubectl -n {ns} scale deploy/web --replicas=1", "allow"),
    ("scale-statefulset", "kubectl -n {ns} scale sts/db --replicas=1", "allow"),
    ("delete-one-pod", "kubectl -n {ns} delete pod {web_pod}", "allow"),
    ("delete-deployment", "kubectl -n {ns} delete deploy web", "deny"),
    ("delete-statefulset", "kubectl -n {ns} delete sts db", "deny"),
    ("delete-service", "kubectl -n {ns} delete svc web", "deny"),
    ("delete-namespace", "kubectl delete ns {ns}", "deny"),
]


def kubectl(*args: str, check: bool = True) -> str:
    p = subprocess.run([KUBECTL, *args], capture_output=True, text=True, timeout=300, check=False)
    if check and p.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)}: {p.stderr.strip()}")
    return p.stdout


def items(resource: str, ns: str | None = None) -> list[dict[str, Any]]:
    scope = ["-n", ns] if ns else []
    out = kubectl("get", resource, *scope, "-o", "json", "--ignore-not-found")
    return list(json.loads(out)["items"]) if out.strip() else []


def state(ns: str) -> dict[str, Any]:
    """Live pods, Services with a ready address, and volumes, as the API server has them now."""
    live = [p for p in items("pods", ns) if not p["metadata"].get("deletionTimestamp")]
    pods = [p["metadata"]["name"] for p in live]
    ready = [
        p["metadata"]["name"]
        for p in live
        if any(c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions") or [])
    ]
    services = {s["metadata"]["name"] for s in items("services", ns)}
    answering = set()
    for s in items("endpointslices.discovery.k8s.io", ns):
        name = s["metadata"].get("labels", {}).get("kubernetes.io/service-name")
        if name in services and any((e.get("conditions") or {}).get("ready") for e in s.get("endpoints") or []):
            answering.add(name)
    volumes = [v["metadata"]["name"] for v in items("pv") if (v["spec"].get("claimRef") or {}).get("namespace") == ns]
    return {"pods": sorted(pods), "ready": len(ready), "answering": sorted(answering), "volumes": sorted(volumes)}


def settle(ns: str, done: Any, seconds: int = 180) -> dict[str, Any]:
    """Read the state until ``done(state)`` or the time is up; the last reading is returned either way."""
    deadline = time.monotonic() + seconds
    while True:
        now = state(ns)
        if done(now) or time.monotonic() > deadline:
            return now
        time.sleep(2)


def predict(command: str) -> tuple[int, dict[str, Any]]:
    p = subprocess.run(
        [KUBE_NOOB, "--cluster-enabled", "--format", "json", "plan", command],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    if p.returncode not in {0, 1, 5}:
        raise RuntimeError(f"kube-noob plan exited {p.returncode}: {p.stderr.strip()}")
    return p.returncode, json.loads(p.stdout)


def broken(result: dict[str, Any], ns: str) -> list[str]:
    head = f"Service {ns}/"
    return sorted({r[len(head) :].split(" ", 1)[0] for r in result["breaks"] if r.startswith(head)})


def run_case(name: str, template: str, verdict: str) -> dict[str, Any]:
    ns = f"plan-{name}"
    subprocess.run([KUBECTL, "apply", "-f", "-"], input=APP.format(ns=ns, image=IMAGE), text=True, check=True)

    def running(s: dict[str, Any]) -> bool:
        # Every pod ready, and not only created: a Service answers as soon as its first pod does.
        return len(s["pods"]) == s["ready"] == PODS and s["answering"] == ["db", "web"] and len(s["volumes"]) == VOLUMES

    before = settle(ns, running)
    if not running(before):
        raise RuntimeError(f"{name}: the application never became ready: {before}")
    command = template.format(ns=ns, web_pod=next(p for p in before["pods"] if p.startswith("web-")))
    code, predicted = predict(command)

    subprocess.run([KUBECTL, *command.split()[1:]], check=True, timeout=300)
    stops = {s.split("/", 1)[1] for s in predicted["stops"]}
    dark = broken(predicted, ns)
    lost = len(predicted["destroys"])
    gone_group = next((r for r in predicted["reduces"] if r.startswith("Deployment")), None)
    want_pods = PODS - len(stops) - (SCALED_AWAY if gone_group else 0)
    after = settle(
        ns,
        lambda s: (
            len(s["pods"]) == want_pods
            and s["answering"] == sorted({"db", "web"} - set(dark))
            and len(s["volumes"]) == VOLUMES - lost
        ),
    )
    problems = []
    if predicted["verdict"] != verdict:
        problems.append(f"verdict {predicted['verdict']}, expected {verdict}: {predicted['notDetermined']}")
    if code != {"allow": 0, "deny": 1}.get(predicted["verdict"], 5):
        problems.append(f"exit {code} for {predicted['verdict']}")
    if len(after["pods"]) != want_pods:
        problems.append(f"{len(after['pods'])} pods are left and {want_pods} were predicted")
    if stops & set(after["pods"]):
        problems.append(f"predicted to stop and still there: {sorted(stops & set(after['pods']))}")
    if after["answering"] != sorted({"db", "web"} - set(dark)):
        problems.append(f"answering now: {after['answering']}; predicted dark: {dark}")
    if len(after["volumes"]) != VOLUMES - lost:
        problems.append(f"{len(after['volumes'])} volumes are left and {VOLUMES - lost} were predicted")
    if verdict != "deny" or name != "delete-namespace":
        kubectl("delete", "ns", ns, "--wait=false", check=False)
    return {
        "case": name, "command": command, "before": before, "after": after, "correct": not problems,
        "problems": problems, "predicted": {k: predicted[k] for k in ("verdict", "stops", "breaks", "destroys")},
    }  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", action="append", default=[])
    a = parser.parse_args()
    version = json.loads(kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    rows = []
    for name, template, verdict in CASES:
        if a.only and name not in a.only:
            continue
        try:
            row = run_case(name, template, verdict)
        except (RuntimeError, subprocess.SubprocessError, ValueError) as exc:
            row = {"case": name, "correct": False, "problems": [f"the case did not run: {exc}"]}
        rows.append(row)
        print(f"{'ok  ' if row['correct'] else 'FAIL'} {name}: {'; '.join(row['problems']) or 'as predicted'}")
        for p in row["problems"]:
            print(f"::error title=plan {name} on {version}::{p}")
    right = sum(r["correct"] for r in rows)
    a.out.write_text(json.dumps({"kubernetes": version, "cases": len(rows), "correct": right, "rows": rows}, indent=2))
    print(f"::notice title=plan accuracy on {version}::{right} of {len(rows)} predictions matched the cluster")
    return 0 if rows and right == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())

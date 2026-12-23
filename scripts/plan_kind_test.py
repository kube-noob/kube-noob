#!/usr/bin/env python3
"""Hold `kube-noob plan` to a real cluster: predict, run the command, count what is left (G607).

Each case builds a fresh namespace, waits until it is ready, asks `kube-noob plan` for its prediction, runs the very
same command with kubectl and then reads which pods are gone, which Services answer and whether each volume still
exists. The prediction and the outcome are written side by side to a JSON file, so every run on every Kubernetes
version adds rows to one record of what commands really do. A wrong prediction fails the run; none is dropped.

Each prediction is also made as a promise and held to the cluster by `kube-noob prove` (G616), which must agree with the
count made here. One more run does harm the promise did not name, and `prove` must call that a miss.

Usage: python scripts/plan_kind_test.py --out consequences.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

IMAGE = "registry.k8s.io/pause:3.10"
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
KUBE_NOOB = shutil.which("kube-noob") or "/usr/local/bin/kube-noob"
#: What APP runs when it is ready.
PODS, VOLUMES, SERVICES = 6, 2, ["db", "one", "web"]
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
apiVersion: apps/v1
kind: Deployment
metadata: {{name: one, namespace: {ns}}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: one}}}}
  template:
    metadata: {{labels: {{app: one}}}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
      - name: c
        image: "registry.k8s.io/e2e-test-images/agnhost:2.53"
        args: [netexec, --http-port=8080]
        readinessProbe: {{httpGet: {{path: /healthz, port: 8080}}, initialDelaySeconds: 8}}
---
apiVersion: v1
kind: Service
metadata: {{name: one, namespace: {ns}}}
spec: {{selector: {{app: one}}, ports: [{{port: 8080}}]}}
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
    ("delete-last-pod", "kubectl -n {ns} delete pod {one_pod}", "deny"),
    ("scale-up", "kubectl -n {ns} scale deploy/web --replicas=5", "allow"),
    ("restart-deployment", "kubectl -n {ns} rollout restart deploy/web", "allow"),
    ("restart-statefulset", "kubectl -n {ns} rollout restart sts/db", "allow"),
    ("delete-deployment", "kubectl -n {ns} delete deploy web", "deny"),
    ("delete-statefulset", "kubectl -n {ns} delete sts db", "deny"),
    ("delete-service", "kubectl -n {ns} delete svc web", "deny"),
    ("delete-namespace", "kubectl delete ns {ns}", "deny"),
]


#: Commands after which every pod with this prefix is a new one, and how many pods a command adds.
TURNOVER = {"delete-last-pod": "one-", "restart-deployment": "web-", "restart-statefulset": "db-"}
ADDED = {"scale-up": 2}
#: Commands after which a workload is back to its ready pods, and after which one is left with a smaller number.
BACK = {"delete-one-pod", *TURNOVER}
UNSCORED = {"delete-last-pod"}
SIZED = {"scale-to-zero", "scale-down", "scale-statefulset"}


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
    uids = {p["metadata"]["name"]: p["metadata"]["uid"] for p in live}
    return {
        "pods": sorted(pods),
        "uids": uids,
        "ready": len(ready),
        "answering": sorted(answering),
        "volumes": sorted(volumes),
    }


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
        [KUBE_NOOB, "--cluster-enabled", "--format", "json", "plan", "--promise", command],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    if p.returncode not in {0, 1, 5}:
        raise RuntimeError(f"kube-noob plan exited {p.returncode}: {p.stderr.strip()}")
    return p.returncode, json.loads(p.stdout)


def proving(promise: str, seconds: int) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [KUBE_NOOB, "--cluster-enabled", "--format", "json", "prove", promise, "--wait", str(seconds)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip


def proved_by(p: subprocess.Popen[str], seconds: int) -> tuple[int, dict[str, Any]]:
    out, err = p.communicate(timeout=seconds + 120)
    if p.returncode not in {0, 1, 5}:
        raise RuntimeError(f"kube-noob prove exited {p.returncode}: {err.strip()}")
    return p.returncode, json.loads(out)


def prove(promise: str, seconds: int) -> tuple[int, dict[str, Any]]:
    return proved_by(proving(promise, seconds), seconds)


def broken(result: dict[str, Any], ns: str, how: str = "breaks") -> list[str]:
    """The Services the prediction says end up dark (``breaks``) or are dark for a while (``interrupts``)."""
    head = f"Service {ns}/"
    return sorted({r[len(head) :].split(" ", 1)[0] for r in result[how] if r.startswith(head)})


def run_case(name: str, template: str, verdict: str) -> dict[str, Any]:
    ns = f"plan-{name}"
    subprocess.run([KUBECTL, "apply", "-f", "-"], input=APP.format(ns=ns, image=IMAGE), text=True, check=True)

    def running(s: dict[str, Any]) -> bool:
        # Every pod ready, and not only created: a Service answers as soon as its first pod does.
        return len(s["pods"]) == s["ready"] == PODS and s["answering"] == SERVICES and len(s["volumes"]) == VOLUMES

    before = settle(ns, running)
    if not running(before):
        raise RuntimeError(f"{name}: the application never became ready: {before}")
    pod = {k: next(p for p in before["pods"] if p.startswith(k + "-")) for k in ("web", "one")}
    command = template.format(ns=ns, web_pod=pod["web"], one_pod=pod["one"])
    code, predicted = predict(command)

    dark, gaps = broken(predicted, ns), broken(predicted, ns, "interrupts")
    left = sorted(set(SERVICES) - set(dark))
    stops = {s.split("/", 1)[1] for s in predicted["stops"]}
    lost = len(predicted["destroys"])
    gone_group = next((r for r in predicted["reduces"] if r.startswith("Deployment")), None)
    want_pods = PODS - len(stops) - (SCALED_AWAY if gone_group else 0) + ADDED.get(name, 0)
    old = {uid for pod_name, uid in before["uids"].items() if pod_name.startswith(TURNOVER.get(name, "/"))}
    seen_dark: set[str] = set()

    def done(s: dict[str, Any]) -> bool:
        seen_dark.update(set(SERVICES) - set(s["answering"]))
        return (
            len(s["pods"]) == want_pods
            and s["answering"] == left
            and len(s["volumes"]) == VOLUMES - lost
            and not old & set(s["uids"].values())
            and (not left or s["ready"] == want_pods)
        )

    subprocess.run([KUBECTL, *command.split()[1:]], check=True, timeout=300)
    # Started while the change is under way, as a person would: it must wait, and not call that a miss.
    watching = proving(predicted["promise"], 240) if predicted["promise"] else None
    after = settle(ns, done)
    problems = []
    if predicted["verdict"] != verdict:
        problems.append(f"verdict {predicted['verdict']}, expected {verdict}: {predicted['notDetermined']}")
    if code != {"allow": 0, "deny": 1}.get(predicted["verdict"], 5):
        problems.append(f"exit {code} for {predicted['verdict']}")
    if len(after["pods"]) != want_pods:
        problems.append(f"{len(after['pods'])} pods are left and {want_pods} were predicted")
    if stops & set(after["pods"]):
        problems.append(f"predicted to stop and still there: {sorted(stops & set(after['pods']))}")
    if old & set(after["uids"].values()):
        problems.append("a pod that should have been replaced is still the old one")
    if after["answering"] != left:
        problems.append(f"answering now: {after['answering']}; predicted dark: {dark}")
    if seen_dark != {*dark, *gaps}:
        problems.append(f"dark at some moment: {sorted(seen_dark)}; predicted: {sorted({*dark, *gaps})}")
    if len(after["volumes"]) != VOLUMES - lost:
        problems.append(f"{len(after['volumes'])} volumes are left and {VOLUMES - lost} were predicted")
    if watching is None:
        problems.append("no promise was made")
    else:
        code, proved = proved_by(watching, 240)
        if (code, proved["outcome"]) != (0, "held"):
            problems.append(f"prove says {proved['outcome']} (exit {code}): {proved['why']}")
        # What it says it looked up must be what this script counted for itself.
        counted = {
            "stops": len(stops), "dark": len(dark), "keeps": len(left), "lost": lost,
            "replaced": len(old) or int(name in BACK), "back": int(name in BACK), "sized": int(name in SIZED),
        }  # fmt: skip
        looked = {k: proved["held"].get(k, 0) for k in counted}
        if looked != counted:
            problems.append(f"prove looked up {looked}, and there is {counted} to look up")
    if verdict != "deny" or name != "delete-namespace":
        kubectl("delete", "ns", ns, "--wait=false", check=False)
    return {
        "case": name, "command": command, "before": before, "after": after, "correct": not problems,
        "problems": problems, "predicted": {k: predicted[k] for k in ("verdict", "stops", "breaks", "destroys")},
    }  # fmt: skip


def run_miss() -> list[str]:
    """What `prove` must not call held: a command that did not run yet, harm that was not promised, and promised harm
    that did not come."""
    problems = []
    ns = "plan-prove-miss"
    subprocess.run([KUBECTL, "apply", "-f", "-"], input=APP.format(ns=ns, image=IMAGE), text=True, check=True)
    before = settle(ns, lambda s: len(s["pods"]) == s["ready"] == PODS and s["answering"] == SERVICES)
    if before["answering"] != SERVICES:
        return [f"the application never became ready: {before}"]
    _, promised = predict(f"kubectl -n {ns} scale deploy/web --replicas=1")
    code, early = prove(promised["promise"], 3)
    if (code, early["outcome"]) != (5, "not-settled") or "does not ask for 1 pods" not in early["why"][0]:
        problems.append(f"before the command ran, prove says {early['outcome']} (exit {code}): {early['why']}")
    kubectl("-n", ns, "scale", "deploy/web", "--replicas=1")
    kubectl("-n", ns, "scale", "deploy/one", "--replicas=0")
    code, late = prove(promised["promise"], 180)
    if (code, late["outcome"]) != (1, "wrong") or len(late["why"]) != 1 or f"Service {ns}/one " not in late["why"][0]:
        problems.append(f"after harm it had not promised, prove says {late['outcome']} (exit {code}): {late['why']}")

    # The Service is given another pod to send to, so it does not go dark as promised.
    _, dark = predict(f"kubectl -n {ns} scale deploy/web --replicas=0")
    kubectl("-n", ns, "scale", "deploy/web", "--replicas=0")
    kubectl("-n", ns, "patch", "service", "web", "-p", '{"spec":{"selector":{"app":"db"}}}')
    code, kept = prove(dark["promise"], 180)
    if (code, kept["outcome"]) != (1, "wrong") or not any("was to go dark and answers" in w for w in kept["why"]):
        problems.append(f"after promised harm that did not come, prove says {kept['outcome']} (exit {code})")

    with tempfile.TemporaryDirectory() as tmp:
        case = Path(tmp) / "case.yaml"
        subprocess.run([KUBE_NOOB, "prove", promised["promise"], "--case", str(case)], check=True, timeout=60)
        text = case.read_text(encoding="utf-8")
        node = items("nodes")[0]["metadata"]["name"]
        held = (ns, node, "web", "one", "db", "app", "data")
        if leaks := [n for n in held if re.search(rf"(?<![A-Za-z]){re.escape(n)}(?![A-Za-z])", text)]:
            problems.append(f"the case holds names of the cluster it came from: {leaks}")
        line = text.split("--complete '", 1)[1].split("'", 1)[0]
        again = subprocess.run(
            [KUBE_NOOB, "--format", "json", "plan", "-f", str(case), "--complete", line],
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        replayed = json.loads(again.stdout)
        if any(len(replayed[k]) != len(promised[k]) for k in ("stops", "breaks", "reduces", "destroys")):
            problems.append(f"the case gives another answer than the promise: {again.stdout[:400]}")
    p = subprocess.run(
        [KUBE_NOOB, "--format", "json", "prove", "--record"], capture_output=True, text=True, check=False
    )
    score = json.loads(p.stdout)
    # Every case above was scored, unless plan's answer rests on a gap, which no later reading shows.
    want = {"held": len(CASES) - len(UNSCORED), "scored": len(CASES) - len(UNSCORED) + 2, "notSettled": 0}
    got = {"held": score["held"], "scored": score["scored"], "notSettled": len(score["notSettled"])}
    if p.returncode != 0 or got != want or len(score["misses"]) != 2:
        problems.append(f"the record says {got} with {len(score['misses'])} misses, expected {want} with 2")
    kubectl("delete", "ns", ns, "--wait=false", check=False)
    return problems


def hooking(which: str, event: str, command: str, use: str) -> subprocess.Popen[str]:
    """`kube-noob hook before|after` for one agent call, given the JSON the agent sends."""
    call = {"hook_event_name": event, "tool_name": "Bash", "session_id": "ci", "tool_use_id": use, "cwd": "/"}
    p = subprocess.Popen(
        [KUBE_NOOB, "hook", which, "--cluster-enabled"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env={**os.environ, "KUBE_NOOB_DEBUG": "1"},
    )  # fmt: skip
    if p.stdin is not None:
        p.stdin.write(json.dumps({**call, "tool_input": {"command": command}}))
        p.stdin.close()
        p.stdin = None  # so that communicate() does not flush it again
    return p


def answer(p: subprocess.Popen[str]) -> str:
    out, err = p.communicate(timeout=600)
    if p.returncode != 0 or err.strip():
        raise RuntimeError(f"a hook exited {p.returncode}: {err.strip()}")
    return out


def before(line: str, use: str) -> list[str]:
    said = answer(hooking("before", "PreToolUse", line, use))
    return [f"before {line!r} it says {said[:200]}"] if said else []


def run_hooks() -> list[str]:
    """The two hooks around an agent's commands (G617): silent when the prediction held, and words when it did not."""
    ns, problems = "plan-hooks", []
    os.environ["KUBE_NOOB_DATA_DIR"] = tempfile.mkdtemp(prefix="plan-hooks-")
    subprocess.run([KUBECTL, "apply", "-f", "-"], input=APP.format(ns=ns, image=IMAGE), text=True, check=True)
    settle(ns, lambda s: len(s["pods"]) == s["ready"] == PODS and s["answering"] == SERVICES)
    restart = f"kubectl -n {ns} rollout restart deploy/web"
    problems += before(restart, "a")
    kubectl(*restart.split()[1:])
    if said := answer(hooking("after", "PostToolUse", restart, "a")):
        problems.append(f"after a restart that went as predicted, it says {said[:300]}")

    # Harm nobody predicted, beside a command that would have done it and was stopped: that one explains nothing.
    shrink, stopped = f"kubectl -n {ns} scale deploy/web --replicas=1", f"kubectl -n {ns} scale deploy/one --replicas=0"
    problems += before(shrink, "b") + before(stopped, "never")
    kubectl(*shrink.split()[1:])
    kubectl(*stopped.split()[1:])
    said = answer(hooking("after", "PostToolUse", shrink, "b"))
    if f"Service {ns}/one answered before" not in said:
        problems.append(f"after harm nobody predicted, the agent is told {said[:300]!r}")

    # Two changes at once, each watched while the other is: each effect was foreseen by one of them.
    pair = {"c": f"kubectl -n {ns} scale deploy/web --replicas=0", "d": f"kubectl -n {ns} scale sts/db --replicas=0"}
    watching = []
    for use, line in pair.items():
        problems += before(line, use)
        kubectl(*line.split()[1:])
        watching.append((line, hooking("after", "PostToolUse", line, use)))
        settle(ns, lambda s, n={"c": "web", "d": "db"}[use]: n not in s["answering"])
    for line, p in watching:
        if said := answer(p):
            problems.append(f"two changes at once, and after {line!r} the agent is told {said[:300]}")
    out = subprocess.run(
        [KUBE_NOOB, "--format", "json", "prove", "--record"], capture_output=True, text=True, check=True
    )
    score = json.loads(out.stdout)
    # The restart and the last change held, the harm is a miss, and the first of the two is held or not settled.
    got = (len(score["misses"]), score["agentCommandsNeverChecked"], score["held"] + len(score["notSettled"]))
    if got != (1, 1, 3) or score["held"] < 2:
        problems.append(f"the record of the hooks says {score}")
    kubectl("delete", "ns", ns, "--wait=false", check=False)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", action="append", default=[])
    a = parser.parse_args()
    # A record of its own, so that what it reads back at the end is what this run wrote.
    os.environ["KUBE_NOOB_DATA_DIR"] = tempfile.mkdtemp(prefix="plan-kind-")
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
    missed: list[str] = []
    if not a.only:
        try:
            missed = run_miss()
        except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
            missed = [f"it did not run: {exc}"]
        print(f"prove on harm that was not promised: {'; '.join(missed) or 'a miss, as it should be'}")
        for p in missed:
            print(f"::error title=prove on {version}::{p}")
        try:
            silent = run_hooks()
        except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
            silent = [f"it did not run: {exc}"]
        print(f"hooks around an agent's commands: {'; '.join(silent) or 'as they should be'}")
        for p in silent:
            print(f"::error title=hooks on {version}::{p}")
        missed += silent
    right = sum(r["correct"] for r in rows)
    a.out.write_text(json.dumps({"kubernetes": version, "cases": len(rows), "correct": right, "rows": rows}, indent=2))
    print(f"::notice title=plan accuracy on {version}::{right} of {len(rows)} predictions matched the cluster")
    return 0 if rows and right == len(rows) and not missed else 1


if __name__ == "__main__":
    sys.exit(main())

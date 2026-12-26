#!/usr/bin/env python3
"""Hold `kube-noob policy ready` to a real API server, its audit log and what happens after the switch (G673).

Two policies audit. An old Deployment breaks the first, and nothing breaks the second, until somebody tries. What the
command says is held to the cluster: it switches both on, one with the command that was printed, and looks what stops.

Usage: python scripts/ready_kind_test.py --image kindest/node:...   (needs kind, kubectl and Docker)
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from unseen_kind_test import CLUSTER, DOCKER, IMAGE, KIND, KUBECTL, LOG, cluster, run

from kube_noob import policy_ready
from kube_noob.generate import policies
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
KINDS = "validatingadmissionpolicies,validatingadmissionpolicybindings,namespaces,deployments.apps,statefulsets.apps,"
KINDS += "daemonsets.apps,replicasets.apps,jobs.batch,cronjobs.batch,replicationcontrollers,pods"
OLD, QUIET = "kube-noob-kn-s001", "kube-noob-kn-s010"
ANNOTATION = "validation.policy.admission.k8s.io/validation_failure"
WEEK = 25  # seconds: what a week is for is held by the unit tests


def deployment(name: str, privileged: bool = False, path: str = "") -> Obj:
    labels = {"app": name}
    box = {"name": "a", "image": IMAGE, "securityContext": {"privileged": privileged}}
    pod: Obj = {"terminationGracePeriodSeconds": 0, "containers": [box]}
    if path:
        pod["volumes"] = [{"name": "v", "hostPath": {"path": path}}]
    spec = {
        "replicas": 1,
        "selector": {"matchLabels": labels},
        "template": {"metadata": {"labels": labels}, "spec": pod},
    }
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": "shop"},
        "spec": spec,
    }


def apply(*objects: Obj, dry: bool = False) -> tuple[bool, str]:
    body = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)})
    words = [KUBECTL, "apply", "-f", "-", *(["--dry-run=server"] if dry else [])]
    p = subprocess.run(words, input=body, capture_output=True, text=True, timeout=120, check=False)
    return p.returncode == 0, p.stdout + p.stderr


def ask(home: Path) -> dict[str, Obj]:
    export = run(KUBECTL, "get", KINDS, "-A", "-o", "json", "--show-managed-fields")
    log = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG)
    (home / "export.json").write_text(export, encoding="utf-8")
    seen = policy_ready.read_log(log.split("\n"))
    r = policy_ready.report([("export.json", load_documents(export))], seen, WEEK, every=True, complete=True)
    print(policy_ready.text(r), flush=True)
    found = {f["policy"]: f for f in r["findings"]}
    return {b["policy"]: {**b, "finding": found.get(b["policy"])} for b in r["bindings"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="ready-kind-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    policy_ready._DAY = timedelta(seconds=1)
    problems = []

    def expect(what: str, ok: bool, detail: object = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else detail}", flush=True)
        problems.extend([] if ok else [f"{what}: {detail}"])

    def settled(what: str, test: Any, seconds: int = 90) -> bool:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if test():
                return True
            time.sleep(2)
        return False

    def pods(app: str) -> int:
        held = json.loads(run(KUBECTL, "-n", "shop", "get", "pods", "-l", f"app={app}", "-o", "json"))["items"]
        return sum(not p["metadata"].get("deletionTimestamp") for p in held)

    def label(name: str) -> bool:
        words = [KUBECTL, "-n", "shop", "label", "--overwrite", f"deploy/{name}", f"t=t{time.time_ns()}"]
        return subprocess.run(words, capture_output=True, timeout=60, check=False).returncode == 0

    try:
        cluster(home, a.image)
        run(KUBECTL, "create", "namespace", "shop")
        expect("the workloads are made", *apply(deployment("old", privileged=True), deployment("fine")))
        run(KUBECTL, "-n", "shop", "rollout", "status", "deploy/old", "--timeout=180s")
        checks = policies.checks_for("kubernetes")
        docs = [d for r in ("KN-S001", "KN-S010") for d in policies.documents(checks[r], "vap", "audit", "kubernetes")]
        expect("the policies are taken", *apply(*docs))
        early = ask(home)
        expect("too early", early[QUIET]["state"] == "not determined", early[QUIET])
        time.sleep(WEEK + 5)
        expect("a write", label("fine"))
        time.sleep(3)
        got = ask(home)
        expect("nothing breaks the second", got[QUIET]["state"] == "ready", got[QUIET])
        old = got[OLD]["finding"] or {}
        expect("the old one breaks the first", old.get("made") == ["Deployment shop/old"], got[OLD])

        expect("somebody tries", *apply(deployment("late", path="/var/log")))
        time.sleep(3)
        tried = (ask(home)[QUIET]["finding"] or {}).get("tried") or []
        expect("it is in the log", any("create deployments shop/late by" in t for t in tried), tried)
        run(KUBECTL, "-n", "shop", "delete", "deploy/late", "--wait=true")
        time.sleep(WEEK + 8)
        expect("a write", label("fine"))
        time.sleep(3)
        got = ask(home)
        expect("quiet again", got[QUIET]["state"] == "ready", got[QUIET])

        # One request that breaks both policies: 1.33 writes only the first of them, 1.37 writes both.
        expect("both at once", *apply(deployment("two", privileged=True, path="/var/log")))
        time.sleep(3)
        lines = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG).split("\n")
        held = [json.loads(x) for x in lines if '"name":"two"' in x and '"verb":"create"' in x]
        notes = [e["annotations"].get(ANNOTATION, "") for e in held if e.get("annotations")]
        rows = [r for n in notes if n for r in json.loads(n)]
        print(f"the log names {len(rows)} of the two policies")
        expect("the log names a policy", rows, notes)
        said = ask(home)
        named = {b["policy"] for b in said.values() if (b["finding"] or {}).get("tried")}
        expect("those that the log names were tried", named >= {r["policy"] for r in rows}, (named, rows))
        expect("neither is called ready", "ready" not in (said[QUIET]["state"], said[OLD]["state"]), said)
        run(KUBECTL, "-n", "shop", "delete", "deploy/two", "--wait=true")

        # What it printed, word for word. The switch itself is a change of the binding.
        words = shlex.split(got[QUIET]["next"])
        run(KUBECTL, *words[1:])
        run(KUBECTL, *[w.replace(QUIET, OLD) for w in words[1:]])
        refused = settled("refuses", lambda: not apply(deployment("late", path="/var/log"), dry=True)[0])
        expect("the second refuses now", refused)
        expect("the first refuses now", settled("refuses", lambda: not label("old")))
        expect("what was fine can be changed", label("fine"))
        run(KUBECTL, "-n", "shop", "delete", "pods", "--all", "--wait=true")
        expect("the pod of the fine one is back", settled("pod", lambda: pods("fine") == 1))
        expect("the pod of the old one is not", not settled("pod", lambda: pods("old") > 0, 30))
        after = ask(home)
        expect("both refuse already", {b["state"] for b in after.values()} == {"refuses already"}, after)
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], capture_output=True, check=False, timeout=180)
    for p in problems:
        print(f"::error title=policy ready::{p[:900]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

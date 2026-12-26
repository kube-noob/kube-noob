#!/usr/bin/env python3
"""Hold `kube-noob vuln rollback` to what `kubectl rollout undo` really does (G671).

It rolls a Deployment, a StatefulSet and a DaemonSet from an old public image to a newer one on a kind cluster, scans
both with Trivy, and writes down which holes come back. Then it takes each back, and scans what runs by its digest. At
the end a rollout hangs.

Usage: python scripts/rollback_kind_test.py   (needs kubectl with a cluster, and trivy)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from typing import Any

from kube_noob.vuln import reports, rollback
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
SPACE, ECR = "kn-rollback", "public.ecr.aws/docker/library"
OLD, MIDDLE, NEW = f"{ECR}/python:3.12.1-alpine", f"{ECR}/redis:7.2-alpine", f"{ECR}/python:3.12-alpine"
KINDS = {"Deployment": "deploy", "StatefulSet": "sts", "DaemonSet": "ds"}


def run(*words: str, stdin: str | None = None) -> str:
    tool = shutil.which(words[0]) or words[0]
    p = subprocess.run([tool, *words[1:]], capture_output=True, text=True, timeout=400, check=False, input=stdin)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(words)[:200]}: {p.stderr.strip()[-800:]}")
    return p.stdout


def workload(kind: str, image: str) -> Obj:
    labels = {"app": kind.lower()}
    box = {"name": "c", "image": image, "command": ["sleep", "3600"]}
    pod = {"metadata": {"labels": labels}, "spec": {"terminationGracePeriodSeconds": 0, "containers": [box]}}
    spec: Obj = {"selector": {"matchLabels": labels}, "template": pod}
    if kind == "StatefulSet":
        spec["serviceName"] = "none"
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": "web", "namespace": SPACE}, "spec": spec}


def scan(image: str) -> str:
    return run("trivy", "image", "-q", "--scanners", "vuln", "--list-all-pkgs", "-f", "json", image)


def found(text: str) -> tuple[set[str], set[tuple[str, str]]]:
    """The holes and the packages of a Trivy report, read without kube-noob."""
    rows = json.loads(text).get("Results") or []
    holes = {v["VulnerabilityID"] for r in rows for v in r.get("Vulnerabilities") or []}
    return holes, {(p["Name"], p.get("Version", "")) for r in rows for p in r.get("Packages") or []}


def roll(image: str) -> None:
    items = [workload(k, image) for k in KINDS]
    run("kubectl", "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    for short in KINDS.values():
        run("kubectl", "-n", SPACE, "rollout", "status", f"{short}/web", "--timeout=300s")


def main() -> int:
    run("kubectl", "create", "namespace", SPACE)
    for image in (MIDDLE, OLD, NEW):
        roll(image)
    texts = {i: scan(i) for i in (MIDDLE, OLD, NEW)}
    export = run("kubectl", "get", "deploy,rs,sts,ds,controllerrevisions,pods,nodes", "-n", SPACE, "-o", "json")
    held = [(i, reports.parse(t, i, 200)) for i, t in texts.items()]
    told = rollback.report([("export.json", load_documents(export))], held, rollback.Asked(True, True))
    print(rollback.text(told))
    problems = []
    by_kind = {f["kind"]: f for f in told["findings"]}
    today, _ = found(texts[NEW])
    for kind, short in KINDS.items():
        run("kubectl", "-n", SPACE, "rollout", "undo", f"{short}/web")
        run("kubectl", "-n", SPACE, "rollout", "status", f"{short}/web", "--timeout=300s")
        shown = json.loads(run("kubectl", "-n", SPACE, "get", "pods", "-l", f"app={kind.lower()}", "-o", "json"))
        ids = {p["status"]["containerStatuses"][0]["imageID"] for p in shown["items"]
               if not p["metadata"].get("deletionTimestamp")}  # fmt: skip
        if len(ids) != 1:
            problems.append(f"{kind}: {sorted(ids)} run after it was taken back")
            continue
        want = found(scan(ids.pop()))[0] - today
        got = {x.partition(" ")[0] for x in (by_kind.get(kind) or {"holes": []})["holes"]}
        print(f"{'ok  ' if got == want else 'FAIL'} {kind}: {len(got)} holes were told, {len(want)} came back")
        if got != want or not want:
            problems.append(f"{kind}: only told {sorted(got - want)[:5]}, only there {sorted(want - got)[:5]}")
    # A rollout that hangs: the version that serves is the earlier one, and nothing of it comes back.
    run("kubectl", "-n", SPACE, "set", "image", "deploy/web", f"c={ECR}/python:no-such-tag")
    time.sleep(10)
    export = run("kubectl", "get", "deploy,rs,pods,nodes", "-n", SPACE, "-o", "json")
    told = rollback.report([("export.json", load_documents(export))], held, rollback.Asked(True, True))
    said = json.dumps(told["findings"])
    print(f"a rollout that hangs: {rollback.text(told)}")
    if "`kubectl rollout undo` of" in said or OLD in said:
        problems.append(f"a rollout that hangs: {said[:300]}")
    for p in problems:
        print(f"::error title=vuln rollback::{p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

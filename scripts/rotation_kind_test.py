#!/usr/bin/env python3
"""Hold what `kube-noob credentials rotate` says to what containers really have after a Secret was changed (G739).

Each workload gets the Secret in one way. The Secret is changed, two minutes go by, and each container is asked what it
has: its variables as the kernel keeps them, and its files. That is held against the answer. Then the steps of the
answer are run as they are written, and it is asked again: it has to say yes, and every container has to have the new
one. One more pod is started in the moment of the change, and what it got is printed and judged by nobody.

Usage: python scripts/rotation_kind_test.py --out rotation.json   (needs kubectl on a disposable cluster)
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

from quota_kind_test import kubectl

Obj = dict[str, Any]
NS = "kn-rotate"
IMAGE = "public.ecr.aws/docker/library/busybox:1.37.0"
VOLUME = {"volumes": [{"name": "v", "secret": {"secretName": "db"}}]}
PROJECTED = {"volumes": [{"name": "v", "projected": {"sources": [{"secret": {"name": "db"}}]}}]}
VARIABLE = {"env": [{"name": "password", "valueFrom": {"secretKeyRef": {"name": "db", "key": "password"}}}]}
READS_ENV = "tr '\\0' '\\n' < /proc/1/environ | sed -n 's/^password=//p'"


def box(**more: Any) -> Obj:
    # The shell stays the first process, and ends when it is asked to.
    run = ["sh", "-c", "trap 'exit 1' TERM; while :; do sleep 1; done"]
    return {"name": "c", "image": IMAGE, "command": run, **more}


def workload(name: str, spec: Obj, kind: str = "Deployment") -> Obj:
    labels = {"app": name}
    body: Obj = {"replicas": 1, "selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels},
                 "spec": {"terminationGracePeriodSeconds": 1, **spec}}}  # fmt: skip
    if kind == "StatefulSet":
        body["serviceName"] = name
    if kind == "DaemonSet":
        del body["replicas"]
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": NS}, "spec": body}


def mount(**more: Any) -> Obj:
    return {"volumeMounts": [{"name": "v", "mountPath": "/etc/db", **more}]}


#: name -> the workload, how to ask it what it has, and what it has after the change: old, or the new one in its file
CASES: dict[str, tuple[Obj, str, str]] = {
    "variable": (workload("variable", {"containers": [box(**VARIABLE)]}), READS_ENV, "old"),
    "variables": (workload("variables", {"containers": [box(envFrom=[{"secretRef": {"name": "db"}}])]}, "StatefulSet"),
                  READS_ENV, "old"),
    "file": (workload("file", {"containers": [box(**mount())], **VOLUME}), "cat /etc/db/password", "ask"),
    "projected": (workload("projected", {"containers": [box(**mount())], **PROJECTED}), "cat /etc/db/password", "ask"),
    "subpath": (workload("subpath", {"containers": [box(**mount(mountPath="/etc/one", subPath="password"))], **VOLUME},
                         "DaemonSet"), "cat /etc/one", "old"),
    "made": (workload("made", {
        "initContainers": [{"name": "i", "image": IMAGE, "command": ["sh", "-c", "cat /etc/db/password > /work/conf"],
                            "volumeMounts": [{"name": "v", "mountPath": "/etc/db"},
                                             {"name": "w", "mountPath": "/work"}]}],
        "containers": [box(volumeMounts=[{"name": "w", "mountPath": "/work"}])],
        "volumes": [*VOLUME["volumes"], {"name": "w", "emptyDir": {}}]}), "cat /work/conf", "old"),
    "again-variable": (workload("again-variable", {"containers": [box(**VARIABLE)]}), READS_ENV, "new"),
    "again-subpath": (workload("again-subpath", {"containers": [box(**mount(mountPath="/etc/one", subPath="password"))],
                                                 **VOLUME}), "cat /etc/one", "new"),
}  # fmt: skip
ALL = "deploy,sts,ds,rs,cronjob,job,pod,sa,ingress"


def apply(*objects: Obj) -> None:
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)}))


def secret(value: str) -> None:
    given = f"--from-literal=password={value}"
    made = kubectl("create", "secret", "generic", "db", "-n", NS, given, "--dry-run=client", "-o", "json")
    kubectl("apply", "--server-side", "-f", "-", stdin=made)


def settled(names: list[str]) -> None:
    for n in names:
        kind = CASES[n][0]["kind"].lower()
        kubectl("rollout", "status", f"{kind}/{n}", "-n", NS, "--timeout=180s")
    # A pod that is going still has what it had.
    for _ in range(60):
        pods = json.loads(kubectl("get", "pods", "-n", NS, "-o", "json"))["items"]
        if not any(p["metadata"].get("deletionTimestamp") for p in pods):
            return
        time.sleep(1)


def has(name: str) -> str:
    pod = kubectl("get", "pods", "-n", NS, "-l", f"app={name}", "-o", "jsonpath={.items[0].metadata.name}").strip()
    return kubectl("exec", "-n", NS, pod, "-c", "c", "--", "sh", "-c", CASES[name][1]).strip()


def asked(*more: str) -> tuple[int, Obj]:
    """The command as the documentation gives it, with what kubectl exports."""
    with tempfile.TemporaryDirectory() as tmp:
        at = Path(tmp) / "all.yaml"
        at.write_text(kubectl("get", ALL, "-n", NS, "-o", "yaml"))
        held = Path(tmp) / "secret.json"
        held.write_text(kubectl("get", "secret", "db", "-n", NS, "--show-managed-fields", "-o", "json"))
        line = [sys.executable, "-m", "kube_noob", "--format", "json", "credentials", "rotate", f"{NS}/db"]
        line += ["-f", str(at), "-f", str(held), *more]
        done = subprocess.run(line, capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1, 5):
        raise SystemExit(f"::error title=rotation::{done.returncode} {done.stderr[-800:]}")
    return done.returncode, json.loads(done.stdout)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    wrong: list[str] = []
    kubectl("create", "namespace", NS)
    secret("one")
    apply(*(c[0] for c in CASES.values()))
    settled(list(CASES))
    code, r = asked("--before")
    plan = {x["workload"].rpartition("/")[2]: x for x in r["workloads"]}
    if code != 0 or set(plan) != set(CASES) or not all(x["restart"] for x in plan.values()):
        wrong.append(f"before: exit {code}, {sorted(plan)}")
    time.sleep(3)
    racer = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "racer", "namespace": NS},
             "spec": {"terminationGracePeriodSeconds": 1, "containers": [box(**VARIABLE)]}}  # fmt: skip
    apply(racer)
    secret("two")
    code, r = asked()
    if code != 1:
        wrong.append(f"at once: exit {code}")
    time.sleep(125)
    for n in ("again-variable", "again-subpath"):  # the container is started again, and the pod stays
        pod = kubectl("get", "pods", "-n", NS, "-l", f"app={n}", "-o", "jsonpath={.items[0].metadata.name}").strip()
        kubectl("exec", "-n", NS, pod, "--", "sh", "-c", "kill -TERM 1", check=False)
    time.sleep(15)
    code, r = asked()
    rows = {x["workload"].rpartition("/")[2]: x for x in r["workloads"]}
    out: Obj = {"cases": {}, "racer": None}
    for n, (_, _, want) in CASES.items():
        said, real = rows[n]["has"], has(n)
        ok = said == want and real == ("one" if want == "old" else "two")
        out["cases"][n] = {"said": said, "has": real, "right": ok}
        if not ok:
            wrong.append(f"{n}: said {said}, expected {want}, and it has {real!r}")
    out["racer"] = {
        "said": rows["racer"]["has"],
        "has": kubectl("exec", "-n", NS, "racer", "--", "sh", "-c", READS_ENV).strip(),
    }
    if code != 1 or r["mayBeRevoked"] != "no":
        wrong.append(f"after the change: exit {code}, {r['mayBeRevoked']}")
    kubectl("delete", "pod", "racer", "-n", NS)
    for n, x in rows.items():
        if n in CASES and x["has"] in ("old", "ask"):
            kubectl(*x["restart"].split()[1:])
    settled(list(CASES))
    code, r = asked()
    left = {n: has(n) for n in CASES}
    if code != 0 or r["mayBeRevoked"] != "yes" or set(left.values()) != {"two"}:
        wrong.append(f"after the steps: exit {code}, {r['mayBeRevoked']} {r['notDetermined']}, {left}")
    Path(a.out).write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))
    for w in wrong:
        print(f"::error title=rotation::{w}")
    print(f"::notice title=rotation::{sum(c['right'] for c in out['cases'].values())} of {len(CASES)} as said")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())

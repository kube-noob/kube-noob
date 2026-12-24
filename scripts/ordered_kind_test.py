#!/usr/bin/env python3
"""Hold what `kube-noob plan` says of a StatefulSet with a broken pod to a real cluster (G630).

Each case makes a StatefulSet one of whose pods cannot start, asks `kube-noob plan` about a change, makes the change
with the same command and looks after a minute which pods are still the same ones. The first case then does what plan
advises, and the broken pod must come back with the new template.

Usage: python scripts/ordered_kind_test.py --out ordered.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind

Obj = dict[str, Any]

IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.47"
#: name, how the pods are managed, the command after `kubectl` ("" applies the fixed file), which pods stay the same
#: ones, and the verdict. Pod 1 is broken. With OrderedReady there is no pod 2, because the controller waits for 1.
CASES: list[tuple[str, str, str, list[int], str]] = [
    ("ordered-fix", "OrderedReady", "", [0, 1], "deny"),
    ("ordered-restart", "OrderedReady", "rollout restart sts/db", [0, 1], "deny"),
    ("ordered-scale-up", "OrderedReady", "scale sts/db --replicas=5", [0, 1], "deny"),
    ("ordered-scale-down", "OrderedReady", "scale sts/db --replicas=1", [0], "allow"),
    ("ordered-parallel", "Parallel", "", [], "not-determined"),
]


def app(ns: str, policy: str, fixed: bool) -> list[Obj]:
    meta, labels = {"name": "db", "namespace": ns}, {"app": "db"}
    script = "exec /agnhost netexec" if fixed else "case $HOSTNAME in db-1) exit 1;; esac; exec /agnhost netexec"
    box = {"name": "c", "image": IMAGE, "command": ["sh", "-c", script],
           "readinessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 1}}  # fmt: skip
    template = {"metadata": {"labels": labels}, "spec": {"terminationGracePeriodSeconds": 0, "containers": [box]}}
    spec = {"replicas": 3, "serviceName": "db", "podManagementPolicy": policy, "selector": {"matchLabels": labels},
            "template": template}  # fmt: skip
    front = {"clusterIP": "None", "selector": labels, "ports": [{"port": 8080}]}
    return [{"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": front},
            {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": meta, "spec": spec}]  # fmt: skip


def pods(ns: str) -> dict[int, str]:
    held = [p for p in kind.items("pods", ns) if not p["metadata"].get("deletionTimestamp")]
    return {int(p["metadata"]["name"].rsplit("-", 1)[1]): p["metadata"]["uid"] for p in held}


def crashing(ns: str) -> bool:
    for p in kind.items("pods", ns):
        if p["metadata"]["name"] == "db-1":
            states = [c.get("state") or {} for c in p["status"].get("containerStatuses") or []]
            return any((s.get("waiting") or {}).get("reason") == "CrashLoopBackOff" for s in states)
    return False


def until(what: Any, seconds: int) -> bool:
    end = time.monotonic() + seconds
    while not what():
        if time.monotonic() > end:
            return False
        time.sleep(1)
    return True


def run_case(name: str, policy: str, line: str, stay: list[int], verdict: str, version: tuple[int, int]) -> list[str]:
    ns, problems = f"kn-{name}", []
    kind.kubectl("create", "namespace", ns)
    kind.apply(app(ns, policy, fixed=False))
    there = {0, 1} if policy == "OrderedReady" else {0, 1, 2}
    if not until(lambda: set(pods(ns)) == there and crashing(ns), 240):
        return [f"the broken StatefulSet never looked as it should: {pods(ns)}"]
    before = pods(ns)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        path = Path(tmp) / "db.json"
        files = {"apiVersion": "v1", "kind": "List", "items": app(ns, policy, fixed=True)}
        path.write_text(json.dumps(files), encoding="utf-8")
        command = f"kubectl -n {ns} {line or f'apply -f {path.relative_to(Path.cwd())}'}"
        for _ in range(20):  # between two crashes it runs for a moment, and then nothing says yet that it is broken
            code, said = kind.noob("plan", command)
            if said["verdict"] == verdict:
                break
            time.sleep(3)
        kind.kubectl(*command.split()[1:])
    time.sleep(60)
    after = pods(ns)
    same = sorted(n for n, uid in after.items() if before.get(n) == uid)
    if policy == "Parallel":  # it waits in 1.35.0 to 1.35.3 and not in others, and plan says so instead of choosing
        stay = [0, 1, 2] if version[0] == 35 and version[1] < 4 else []
    if same != stay or (policy == "OrderedReady" and set(after) != set(stay)):
        problems.append(f"after a minute the pods {same} of {sorted(after)} are the same ones, expected {stay}")
    if said["verdict"] != verdict or code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        rest = {k: said[k] for k in ("blocks", "breaks", "interrupts", "notDetermined")}
        problems.append(f"plan says {said['verdict']} (exit {code}), expected {verdict}: {rest}")
    if verdict == "deny" and not any(f"pod {ns}/db-1 is not ready" in b for b in said["blocks"]):
        problems.append(f"plan does not name the pod: {said['blocks']}")
    if name == "ordered-fix":
        kind.kubectl("-n", ns, "delete", "pod", "db-1")
        kind.kubectl("-n", ns, "rollout", "status", "sts/db", "--timeout=180s")
        if set(pods(ns)) != {0, 1, 2}:
            problems.append(f"the advice did not get it going: {pods(ns)}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    found = re.match(r"v1\.(\d+)\.(\d+)", version)
    release = (int(found[1]), int(found[2])) if found else (0, 0)
    record: Obj = {"kubernetes": version, "cases": {}}

    def one(case: tuple[str, str, str, list[int], str]) -> list[str]:
        try:
            return run_case(*case, release)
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
    print(f"::notice title=ordered accuracy on {version}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

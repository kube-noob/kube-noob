#!/usr/bin/env python3
"""Hold what `kube-noob plan` says `kubectl apply` takes back to a real cluster (G632).

Each case applies a file, changes the object in the cluster with another command, asks `kube-noob plan` about applying
the file again and applies it. A field plan names has to have the value of the file afterwards and another one before,
and one it does not name has to stay as somebody left it.

Usage: python scripts/takes_back_kind_test.py --out takes-back.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import copy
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

BOX = ("spec", "template", "spec", "containers", 0)
PROBE = {"spec": {"template": {"spec": {"containers": [{"name": "c", "readinessProbe": None}]}}}}
SIDECAR = {"spec": {"template": {"spec": {"containers": [{"name": "mesh", "image": kind.IMAGE}]}}}}
#: name, what somebody does after the first apply, a change of the file besides ("" is none), the field, how plan names
#: it ("" when it must not), the manager it must name, whether the field is the file's again then, and the verdict.
CASES: list[tuple[str, str, str, tuple[str | int, ...], str, str, bool, str]] = [
    ("back-memory", "set resources deploy/web -c c --limits=memory=128Mi", "", (*BOX, "resources", "limits", "memory"),
     "containers[c].resources.limits.memory goes back from 128Mi to 64Mi", "kubectl-set", True, "deny"),
    ("back-image", "set image deploy/web c=registry.k8s.io/pause:3.9", "", (*BOX, "image"),
     "containers[c].image goes back", "kubectl-set", True, "deny"),
    ("back-probe", f"patch deploy web -p '{json.dumps(PROBE)}'", "", (*BOX, "terminationMessagePath"),
     "readinessProbe was taken out", "", True, "deny"),
    ("back-annotation", "annotate deploy web note=b --overwrite", "", ("metadata", "annotations", "note"),
     "metadata.annotations.note goes back", "kubectl-annotate", True, "deny"),
    ("back-sidecar", f"patch deploy web -p '{json.dumps(SIDECAR)}'", "", ("spec", "template", "spec", "containers", 1),
     "", "", False, "allow"),
    ("back-label", "label deploy web team=x", "", ("metadata", "labels", "team"), "", "", False, "allow"),
    ("back-nothing", "", "", (*BOX, "image"), "", "", False, "allow"),
    ("back-other-field", "scale deploy/web --replicas=3", "note", ("spec", "replicas"),
     "spec.replicas goes back from 3 to 2", "kubectl", True, "deny"),
]  # fmt: skip


def app(ns: str, note: str = "a") -> Obj:
    box = {"name": "c", "image": kind.IMAGE, "resources": {"limits": {"memory": "64Mi"}},
           "readinessProbe": {"exec": {"command": ["/pause", "-v"]}}}  # fmt: skip
    template = {"metadata": {"labels": {"app": "web"}},
                "spec": {"terminationGracePeriodSeconds": 0, "containers": [box]}}  # fmt: skip
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": ns, "annotations": {"note": note}},
            "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "web"}}, "template": template}}  # fmt: skip


def at(o: Any, path: tuple[str | int, ...]) -> Any:
    for step in path:
        try:
            o = o[step]
        except (LookupError, TypeError):
            return None
    return o


def run_case(
    name: str,
    hand: str,
    edit: str,
    path: tuple[str | int, ...],
    says: str,
    who: str,
    back: bool,
    verdict: str,
) -> list[str]:
    import shlex

    ns, problems = f"kn-{name}", []
    kind.kubectl("create", "namespace", ns)

    def live() -> Obj:
        found: Obj = json.loads(kind.kubectl("-n", ns, "get", "deploy", "web", "-o", "json"))
        return found

    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        file = Path(tmp) / "app.json"
        file.write_text(json.dumps(app(ns)), encoding="utf-8")
        kind.kubectl("apply", "-f", str(file))
        first = live()
        if hand:
            kind.kubectl("-n", ns, *shlex.split(hand))
        kind.kubectl("-n", ns, "rollout", "status", "deploy/web", "--timeout=180s")
        kind.settle(ns, lambda s: len(s["uids"]) == s["ready"] == (3 if "replicas=3" in hand else 2), 120)
        touched = live()
        if edit:
            file.write_text(json.dumps(app(ns, "c")), encoding="utf-8")
        command = f"kubectl -n {ns} apply -f {file.relative_to(Path.cwd())}"
        code, said = kind.noob("plan", command)
        kind.kubectl(*command.split()[1:])
        after = live()
    rows = said["undoes"]
    if says and not any(says in r and who in r for r in rows):
        problems.append(f"plan does not say {says!r} by {who!r}: {rows}")
    if not says and rows:
        problems.append(f"plan says that something is taken back: {rows}")
    if name == "back-probe":
        if "readinessProbe" in at(touched, BOX) or "readinessProbe" not in at(after, BOX):
            problems.append("the probe was not taken out, or did not come back")
    elif hand:
        if at(first, path) == at(touched, path):
            problems.append(f"the change by hand changed nothing: {at(touched, path)}")
        if at(after, path) != at(first if back else touched, path):
            problems.append(f"the field is {at(after, path)} afterwards")
    if said["verdict"] != verdict or code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        rest = {k: said[k] for k in ("undoes", "reduces", "breaks", "ends", "notDetermined")}
        problems.append(f"plan says {said['verdict']} (exit {code}), expected {verdict}: {rest}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    record: Obj = {"kubernetes": version, "cases": {}}

    def one(case: tuple[str, str, str, tuple[str | int, ...], str, str, bool, str]) -> list[str]:
        try:
            return run_case(*copy.deepcopy(case))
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
    print(f"::notice title=take back accuracy on {version}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

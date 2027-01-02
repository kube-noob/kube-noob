#!/usr/bin/env python3
"""Hold what `kube-noob plan 'helm upgrade …'` says to real releases on a real cluster (G735).

Each case installs a small chart, sometimes changes something by hand, asks plan about an upgrade with both manifests as
the documentation says, and then runs the upgrade. Compared are: whether Helm takes it, which objects are deleted, whose
pods are replaced, whether the Service still answers, and for every object that stays the fields plan expects with the
ones the cluster has afterwards.

Usage: python scripts/helm_upgrade_kind_test.py --out helm.json   (needs kubectl and helm on a disposable cluster)
"""

from __future__ import annotations

import argparse
import copy
import json
import shutil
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
HELM = shutil.which("helm") or "/usr/local/bin/helm"
OTHER = "registry.k8s.io/pause:3.9"
#: The chart is its values: what a case puts under `objects` is what the chart makes.
TEMPLATE = "{{- range .Values.objects }}\n---\n{{ toYaml . }}\n{{- end }}\n"


def web(name: str = "web", image: str = kind.IMAGE, n: int = 2, **spec: Any) -> Obj:
    labels = {"app": "web"}
    box = {"name": "c", "image": image, "ports": [{"containerPort": 8080, "name": "http"}]}
    pod = {"terminationGracePeriodSeconds": 0, "containers": [box]}
    body = {"replicas": n, "selector": {"matchLabels": {**labels, "v": name}},
            "template": {"metadata": {"labels": {**labels, "v": name}}, "spec": pod}, **spec}  # fmt: skip
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name}, "spec": body}


def service(name: str = "web", **selector: str) -> Obj:
    spec = {"selector": selector or {"app": "web"}, "ports": [{"port": 80, "targetPort": "http"}]}
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name}, "spec": spec}


def config(name: str, **notes: str) -> Obj:
    meta = {"name": name, **({"annotations": notes} if notes else {})}
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": {"a": "1"}}


def boxed(o: Obj, **more: Any) -> Obj:
    out = copy.deepcopy(o)
    out["spec"]["template"]["spec"]["containers"][0] |= more
    return out


def podded(o: Obj, **more: Any) -> Obj:
    out = copy.deepcopy(o)
    out["spec"]["template"]["spec"] |= more
    return out


WEB, SVC = web(), service()
KEEP = {"helm.sh/resource-policy": "keep"}
ENV = {"env": [{"name": "A", "value": "1"}]}
#: name, what the chart makes at first, what it makes then, and what somebody does by hand in between ({ns} is filled)
CASES: list[tuple[str, list[Obj], list[Obj], str]] = [
    ("same", [WEB, SVC], [WEB, SVC], ""),
    ("image", [WEB, SVC], [web(image=OTHER), SVC], ""),
    ("fewer", [WEB, SVC], [web(n=1), SVC], ""),
    ("to-zero", [WEB, SVC], [web(n=0), SVC], ""),
    ("service-gone", [WEB, SVC], [WEB], ""),
    ("workload-gone", [WEB, SVC], [SVC], ""),
    ("second-gone", [WEB, web("side"), SVC], [WEB, SVC], ""),
    ("renamed", [WEB, service(v="web", app="web")], [web("web2"), service(v="web", app="web")], ""),
    ("selector", [WEB, SVC], [WEB, service(app="wbe")], ""),
    ("env-gone", [boxed(WEB, **ENV), SVC], [WEB, SVC], ""),
    ("env-by-hand", [WEB, SVC], [WEB, SVC], "set env deploy/web B=2"),
    ("env-by-hand-and-image", [WEB, SVC], [web(image=OTHER), SVC], "set env deploy/web B=2"),
    ("keep", [WEB, SVC, config("held", **KEEP)], [WEB, SVC], ""),
    ("new-service", [WEB, SVC], [WEB, SVC, service("more")], ""),
    ("taken-by-nobody", [WEB, SVC], [WEB, SVC, service("more")], "create service clusterip more --tcp=80"),
    ("grace", [WEB, SVC], [podded(WEB, terminationGracePeriodSeconds=1), SVC], ""),
    ("immutable", [WEB, SVC], [web(selector={"matchLabels": {"app": "web"}}), SVC], ""),
    ("scaled-by-hand-and-image", [WEB, SVC], [web(image=OTHER), SVC], "scale deploy/web --replicas=3"),
]


def helm(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    done = subprocess.run([HELM, *args], capture_output=True, text=True, timeout=300, check=False)
    if check and done.returncode:
        raise RuntimeError(f"helm {' '.join(args)}: {done.stderr.strip()[-400:]}")
    return done


def there(ns: str, objects: list[Obj]) -> dict[str, Obj]:
    out = {}
    for o in objects:
        got = kind.kubectl("get", o["kind"], o["metadata"]["name"], "-n", ns, "-o", "json", "--ignore-not-found")
        if got.strip():
            held = json.loads(got)
            if not held["metadata"].get("deletionTimestamp"):
                out[f"{o['kind']} {ns}/{o['metadata']['name']}"] = held
    return out


def templates(ns: str) -> dict[str, str]:
    """The pod template each Deployment rolled out last, by the name of its newest ReplicaSet."""
    return {
        d["metadata"]["name"]: d["metadata"].get("annotations", {}).get("deployment.kubernetes.io/revision", "")
        for d in kind.items("deployments", ns)
    }


def answers(ns: str) -> bool:
    found = [e for e in kind.items("endpoints", ns) if e["metadata"]["name"] == "web"]
    return any(s.get("addresses") and s.get("ports") for e in found for s in e.get("subsets") or [])


def expected(live: dict[str, Obj], old: list[Obj], new: list[Obj], ns: str) -> dict[str, Obj]:
    """Each object that stays, as plan's merge makes it."""
    was = {f"{o['kind']} {ns}/{o['metadata']['name']}": o for o in old}
    out = {}
    for o in new:
        who = f"{o['kind']} {ns}/{o['metadata']['name']}"
        if who in live and who in was and "spec" in o:
            held = copy.deepcopy(live[who])
            held["metadata"].setdefault("annotations", {})[change.LAST] = json.dumps(was[who])
            out[who] = change.applied(held, o)
    return out


def run_case(name: str, old: list[Obj], new: list[Obj], by_hand: str) -> list[str]:
    ns, problems = f"kn-helm-{name}", []
    kind.kubectl("create", "namespace", ns)
    with tempfile.TemporaryDirectory() as tmp:
        chart = Path(tmp) / "chart"
        (chart / "templates").mkdir(parents=True)
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: web\nversion: 1.0.0\n")
        (chart / "templates/all.yaml").write_text(TEMPLATE)
        values = []
        for i, objects in enumerate((old, new)):
            values.append(Path(tmp) / f"v{i}.yaml")
            values[i].write_text(json.dumps({"objects": objects}))
        helm("install", "web", str(chart), "-n", ns, "-f", str(values[0]), "--wait", "--timeout", "120s")
        if by_hand:
            kind.kubectl("-n", ns, *by_hand.split())
            kind.kubectl("-n", ns, "rollout", "status", "deploy/web", "--timeout=120s")
        kind.settle(ns, lambda _s: answers(ns), 60)
        now, then = Path(tmp) / "now.yaml", Path(tmp) / "new.yaml"
        now.write_text(helm("get", "manifest", "web", "-n", ns).stdout)
        then.write_text(helm("template", "web", str(chart), "-n", ns, "--is-upgrade", "-f", str(values[1])).stdout)
        line = f"helm upgrade web ./chart -n {ns} -f v1.yaml"
        code, said = kind.noob("plan", line, "--current", str(now), "--rendered", str(then))
        live, revisions, could = there(ns, old), templates(ns), answers(ns)
        ran = helm("upgrade", "web", str(chart), "-n", ns, "-f", str(values[1]), check=False)

    failed, refused = ran.returncode != 0, bool(said["blocks"])
    if failed != refused:
        problems.append(
            f"Helm {'refuses' if failed else 'takes'} it ({ran.stderr.strip()[-200:]}), plan: {said['blocks']}"
        )
    if failed:
        return problems
    for o in new:
        if o["kind"] == "Deployment":
            kind.kubectl(
                "-n", ns, "rollout", "status", f"deploy/{o['metadata']['name']}", "--timeout=120s", check=False
            )
    kind.settle(ns, lambda _s: set(there(ns, old)) >= {k for k in live if k not in said["deletes"]}, 20)
    after = there(ns, old)
    if set(live) - set(after) != set(said["deletes"]):
        problems.append(f"gone: {sorted(set(live) - set(after))}, plan: {said['deletes']}")
    rolled = {k for k, v in templates(ns).items() if k in revisions and v != revisions[k]}
    told = {k for k in revisions if any(x.startswith(f"Deployment {ns}/{k}") for x in said["replaces"])}
    if rolled != told:
        problems.append(f"rolled out: {sorted(rolled)}, plan: {said['replaces']}")
    for who, mine in expected(live, old, new, ns).items():
        for path, wants in change.differences(mine["spec"], after[who]["spec"]):
            problems.append(f"{who} {'.'.join(map(str, path))}: the cluster has {wants}")
    dark = could and not answers(ns)
    if dark and said["verdict"] == "allow":
        problems.append("the Service no longer answers, and plan allowed it")
    if said["verdict"] == "not-determined":
        problems.append(f"plan did not decide: {said['notDetermined']}")
    if code != {"allow": 0, "deny": 1}.get(said["verdict"], 5):
        problems.append(f"{said['verdict']} with exit {code}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, help="where the results go, as JSON")
    a = parser.parse_args()
    server = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    client = helm("version", "--short").stdout.strip()

    def one(case: tuple[str, list[Obj], list[Obj], str]) -> list[str]:
        try:
            return run_case(*case)
        except (RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]
        finally:
            kind.kubectl("delete", "namespace", f"kn-helm-{case[0]}", "--wait=false", check=False)

    record: Obj = {"kubernetes": server, "helm": client, "cases": {}}
    with ThreadPoolExecutor(6) as pool:
        for case, problems in zip(CASES, pool.map(one, CASES), strict=True):
            print(f"{'FAIL' if problems else 'ok  '} {case[0]}: {'; '.join(problems) or 'as predicted'}", flush=True)
            for p in problems:
                print(f"::error title=helm upgrade {case[0]} ({client}, {server})::{p}")
            record["cases"][case[0]] = problems
    Path(a.out).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    wrong = [n for n, p in record["cases"].items() if p]
    right = f"{len(CASES) - len(wrong)} of {len(CASES)} upgrades went as predicted"
    print(f"::notice title=helm upgrade with {client} on {server}::{right}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

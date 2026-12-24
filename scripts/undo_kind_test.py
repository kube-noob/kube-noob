#!/usr/bin/env python3
"""Hold `kube-noob undo` to a real cluster (G637).

Each case makes some objects, keeps what a command takes to undo (`plan --keep-undo`), runs the command, lets somebody
else change something in some of them, and runs the script that `undo` prints. Afterwards each object must be what it
was before the command, with the other change still in it. Two scripts are run after somebody came in between, and the
API server must refuse them.

Usage: python scripts/undo_kind_test.py --out undo.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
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
SHELL = shutil.which("sh") or "/bin/sh"
RBAC = "rbac.authorization.k8s.io"
IMAGE, OTHER = "registry.k8s.io/pause:3.10", "registry.k8s.io/pause:3.9"
LEVEL = "pod-security.kubernetes.io/enforce"
#: name, the command ("" applies the changed files), what somebody else does after it, what undo says, and what the
#: other change leaves behind: a path of the Deployment and its value.
CASES: list[tuple[str, str, str, str, tuple[str, Any] | None]] = [
    ("undo-scale", "scale deploy/web --replicas=0", "", "ready", None),
    ("undo-image", "set image deploy/web c=" + OTHER, "", "ready", None),
    ("undo-apply", "", "", "ready", None),
    ("undo-sidecar", "patch deploy/web --type=merge -p @DROP@", "", "ready", None),
    ("undo-delete", "delete deploy/web svc/web rolebinding/web", "", "ready", None),
    ("undo-made", "apply -f @NEW@", "", "ready", None),
    ("undo-label", f"label ns @NS@ {LEVEL}=restricted --overwrite", "label ns @NS@ team=a", "ready", None),
    ("undo-other-field", "set image deploy/web c=" + OTHER, "scale deploy/web --replicas=3", "ready", ("replicas", 3)),
    ("undo-same-field", "scale deploy/web --replicas=0", "scale deploy/web --replicas=1", "conflict", ("replicas", 1)),
    ("undo-in-between", "scale deploy/web --replicas=0", "", "ready", ("replicas", 4)),
    ("undo-in-between-made", "apply -f @NEW@", "", "ready", None),
]


def objects(ns: str, changed: bool = False) -> list[Obj]:
    def made(api: str, what: str, name: str, **rest: Any) -> Obj:
        return {"apiVersion": api, "kind": what, "metadata": {"name": name, "namespace": ns}, **rest}

    env = [{"name": "MODE", "value": "b" if changed else "a"}, *([{"name": "MORE", "value": "1"}] if changed else [])]
    boxes = [{"name": "c", "image": OTHER if changed else IMAGE, "env": env}, {"name": "side", "image": IMAGE}]
    template = {
        "metadata": {"labels": {"app": "web"}},
        "spec": {"terminationGracePeriodSeconds": 0, "containers": boxes},
    }
    spec = {"replicas": 1 if changed else 2, "selector": {"matchLabels": {"app": "web"}}, "template": template}
    port = {"port": 80, "targetPort": 8080 if changed else 80}
    role = {"apiGroup": RBAC, "kind": "ClusterRole", "name": "view"}
    who = [{"kind": "User", "name": n} for n in (("bob", "eve") if changed else ("bob",))]
    return [
        made("apps/v1", "Deployment", "web", spec=spec),
        made("v1", "Service", "web", spec={"selector": {"app": "web"}, "ports": [port]}),
        made(f"{RBAC}/v1", "RoleBinding", "web", roleRef=role, subjects=who),
    ]


def new(ns: str) -> list[Obj]:
    policy = {"podSelector": {}, "policyTypes": ["Ingress"]}
    return [
        {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "new", "namespace": ns},
         "spec": policy},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "new", "namespace": ns},
         "spec": {"selector": {"app": "web"}, "ports": [{"port": 81}]}},
    ]  # fmt: skip


def state(ns: str) -> Obj:
    """What a person can see of the objects, without what the server counts and dates."""
    out: Obj = {"labels": json.loads(kind.kubectl("get", "ns", ns, "-o", "json"))["metadata"]["labels"]}
    for resource in ("deployments", "services", "rolebindings", "networkpolicies"):
        for o in kind.items(resource, ns):
            keys = ("spec", "subjects", "roleRef")
            out[f"{resource}/{o['metadata']['name']}"] = {k: o[k] for k in keys if k in o}
    return out


def tool(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Each case has a data directory of its own, since the last kept change is the one that is undone."""
    env = {**os.environ, "KUBE_NOOB_DATA_DIR": str(home)}
    command = [kind.KUBE_NOOB, "--cluster-enabled", *args]
    return subprocess.run(command, capture_output=True, text=True, timeout=300, check=False, env=env)


def run_case(name: str, line: str, other: str, says: str, left: tuple[str, Any] | None) -> list[str]:
    ns, problems = f"kn-{name}", []
    kind.kubectl("create", "namespace", ns)
    kind.apply(objects(ns))
    kind.kubectl("-n", ns, "rollout", "status", "deploy/web", "--timeout=180s")
    before = state(ns)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        home = Path(tmp)
        changed, made = home / "changed.json", home / "new.json"
        changed.write_text(
            json.dumps({"apiVersion": "v1", "kind": "List", "items": objects(ns, True)}), encoding="utf-8"
        )
        made.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": new(ns)}), encoding="utf-8")
        drop = json.dumps({"spec": {"template": {"spec": {"containers": objects(ns)[0]["spec"]["template"]["spec"]
                                                          ["containers"][:1]}}}}, separators=(",", ":"))  # fmt: skip
        filled = (line or f"apply -f {changed.relative_to(Path.cwd())}").replace("@NS@", ns)
        words = [w.replace("@NEW@", str(made.relative_to(Path.cwd()))).replace("@DROP@", drop) for w in filled.split()]
        change = ["kubectl", "-n", ns, *words]
        kept = tool(home, "plan", "--keep-undo", shlex.join(change))
        if "what it takes to undo it is kept" not in kept.stdout:
            return [f"nothing was kept: {kept.stderr.strip()[:400]}"]
        kind.kubectl(*change[1:])
        if state(ns) == before:
            problems.append("the command changed nothing, so this shows nothing")
        if other:
            kind.kubectl("-n", ns, *other.replace("@NS@", ns).split())
        time.sleep(3)
        done = tool(home, "undo", "--script")
        verdict = json.loads(tool(home, "--format", "json", "undo").stdout or "{}").get("verdict")
        if verdict != says:
            problems.append(f"undo says {verdict}, expected {says}: {done.stderr.strip()[:500]}")
        between = name.startswith("undo-in-between")
        if name == "undo-in-between":
            kind.kubectl("-n", ns, "scale", "deploy/web", "--replicas=4")
        elif between:
            kind.kubectl("-n", ns, "label", "netpol/new", "svc/new", "seen=yes")
        if done.stdout:
            script = home / "undo.sh"
            script.write_text(done.stdout, encoding="utf-8")
            env = {**os.environ, "PATH": f"{Path(kind.KUBECTL).parent}:{os.environ['PATH']}"}
            ran = subprocess.run(
                [SHELL, str(script)], capture_output=True, text=True, timeout=300, check=False, env=env
            )
            if (ran.returncode != 0) != between:
                said = (ran.stderr or ran.stdout).strip()[:400]
                problems.append(f"the script ended with {ran.returncode}, which is {'too kind' if between else said}")
        if name == "undo-other-field" and "replicas" in done.stderr:
            problems.append("it speaks of the number of replicas, which the command did not change")
    want = json.loads(json.dumps(before))
    after = state(ns)
    if left is not None:
        want["deployments/web"]["spec"][left[0]] = left[1]
    if name == "undo-label":
        want["labels"]["team"] = "a"
    if name == "undo-in-between-made":
        if not {"networkpolicies/new", "services/new"} <= set(after):
            problems.append("something that was changed in between is gone")
        after = {k: v for k, v in after.items() if not k.endswith("/new")}
    if after != want:
        off = {k: (want.get(k), after.get(k)) for k in {*want, *after} if want.get(k) != after.get(k)}
        problems.append(f"it is not as before: {json.dumps(off)[:900]}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    a = parser.parse_args()
    version = json.loads(kind.kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]

    def one(row: tuple[str, str, str, str, tuple[str, Any] | None]) -> list[str]:
        try:
            return run_case(*row)
        except (OSError, RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
            return [f"the case did not run: {exc}"]
        finally:
            kind.kubectl("delete", "namespace", f"kn-{row[0]}", "--wait=false", check=False)

    with ThreadPoolExecutor(4) as pool:
        record = dict(zip([c[0] for c in CASES], pool.map(one, CASES), strict=True))
    for name, problems in record.items():
        print(f"{'FAIL' if problems else 'ok  '} {name}: {'; '.join(problems) or 'as it was before'}", flush=True)
        for p in problems:
            print(f"::error title=undo {name} on {version}::{p}")
    a.out.write_text(json.dumps({"kubernetes": version, "cases": record}, indent=1) + "\n", encoding="utf-8")
    right = sum(not p for p in record.values())
    print(f"::notice title=undo on {version}::{right} of {len(CASES)} changes were put back, and nobody else's")
    return 0 if right == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())

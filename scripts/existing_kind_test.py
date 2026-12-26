#!/usr/bin/env python3
"""What `policy generate --spare-existing` lets an old workload do, on a real API server (G672).

A Deployment that breaks two rules runs before the policies are there. Then they block, first without the option and
then with it, and each change is tried for real: a label, a scale, a restart, a Pod that is deleted. What adds something
that breaks a rule has to be refused in both.

Usage: python scripts/existing_kind_test.py --engine vap|kyverno
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

Obj = dict[str, Any]
SPACE, IMAGE = "kn-existing", "registry.k8s.io/pause:3.10"
RULES = ("KN-S001", "KN-S010", "KN-S016", "KN-S015", "KN-S026", "KN-N008")


def kubectl(*words: str, stdin: Obj | None = None) -> tuple[bool, str]:
    text = json.dumps(stdin) if stdin is not None else None
    tool = shutil.which("kubectl") or "kubectl"
    p = subprocess.run([tool, *words], capture_output=True, text=True, timeout=300, check=False, input=text)
    return p.returncode == 0, p.stdout + p.stderr


def must(*words: str, stdin: Obj | None = None) -> str:
    ok, text = kubectl(*words, stdin=stdin)
    if not ok:
        raise RuntimeError(f"{' '.join(words)[:200]}: {text[-800:]}")
    return text


def deployment(name: str, *more: Obj, volumes: tuple[str, ...] = ("/var/log",)) -> Obj:
    first: Obj = {"name": "a", "image": IMAGE, "securityContext": {"privileged": True}}
    held = [{"name": f"v{n}", "hostPath": {"path": p}} for n, p in enumerate(volumes)]
    pod = {"terminationGracePeriodSeconds": 0, "containers": [first, *more], "volumes": held}
    spec = {
        "selector": {"matchLabels": {"app": name}},
        "template": {"metadata": {"labels": {"app": name}}, "spec": pod},
    }
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": SPACE}, "spec": spec}


def binding(*users: str, label: str = "") -> Obj:
    group = "rbac.authorization.k8s.io"
    return {"apiVersion": f"{group}/v1", "kind": "ClusterRoleBinding",
            "metadata": {"name": SPACE, "labels": {"team": label}},
            "roleRef": {"apiGroup": group, "kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"apiGroup": group, "kind": "User", "name": u} for u in users]}  # fmt: skip


def refused(obj: Obj) -> bool:
    ok, text = kubectl("apply", "--dry-run=server", "-f", "-", stdin=obj)
    if not ok and "[KN-" not in text:
        raise RuntimeError(f"refused by something else: {text[-600:]}")
    return not ok


def wait(what: str, test: Any, seconds: int = 120) -> bool:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if test():
            return True
        time.sleep(2)
    print(f"      gave up waiting: {what}")
    return False


def pods() -> list[str]:
    held = json.loads(must("-n", SPACE, "get", "pods", "-l", "app=old", "-o", "json"))["items"]
    return [p["metadata"]["name"] for p in held if not p["metadata"].get("deletionTimestamp")]


def policies(engine: str, spare: bool, out: Path) -> None:
    words = [shutil.which("kube-noob") or "kube-noob", "policy", "generate", "--engine", engine, "--mode", "enforce"]
    words += ["-o", str(out), *(w for r in RULES for w in ("--rule", r)), *(["--spare-existing"] if spare else [])]
    subprocess.run(words, check=True, capture_output=True, text=True, timeout=120)
    must("apply", "-f", str(out))
    # Each policy starts to work in its own time.
    new = deployment("new")
    only_volume = deployment("new")
    del only_volume["spec"]["template"]["spec"]["containers"][0]["securityContext"]
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "r", "namespace": SPACE},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}  # fmt: skip
    strange = binding("zoe")
    strange["metadata"]["name"] = f"{SPACE}-new"
    written, open_ = settings(LINE), service("192.0.2.9")
    written["metadata"]["name"] = open_["metadata"]["name"] = "new"
    for obj in (new, only_volume, role, strange, written, open_):
        if not wait(f"{obj['kind']} refused", lambda o=obj: refused(o)):
            raise RuntimeError(f"a new {obj['kind']} that breaks a rule is let through")


def tries() -> dict[str, bool]:
    """Whether each change of what was there goes through."""
    out = {}
    out["a label"] = kubectl("-n", SPACE, "label", "--overwrite", "deploy/old", f"team=t{time.time_ns()}")[0]
    before = len(pods())
    out["a scale"] = kubectl("-n", SPACE, "patch", "deploy/old", "-p", json.dumps({"spec": {"replicas": before + 1}}))[
        0
    ]
    if out["a scale"]:
        out["its new pod"] = wait("one pod more", lambda: len(pods()) == before + 1, 40)
    gone = pods()[0]
    count = len(pods())
    must("-n", SPACE, "delete", "pod", gone, "--wait=true")
    out["a pod made again"] = wait("the pod is back", lambda: len(pods()) == count, 40)
    out["a restart"] = (
        kubectl("-n", SPACE, "rollout", "restart", "deploy/old")[0]
        and kubectl("-n", SPACE, "rollout", "status", "deploy/old", "--timeout=60s")[0]
    )
    fine = {"name": "b", "image": IMAGE}
    out["a container that is fine"] = not refused(deployment("old", fine))
    out["a privileged container more"] = not refused(
        deployment("old", fine | {"securityContext": {"privileged": True}})
    )
    out["another path of the host"] = not refused(deployment("old", volumes=("/var/log", "/etc")))
    out["a label on the binding"] = not refused(binding("ann", label="x"))
    out["a user more in the binding"] = not refused(binding("ann", "bob"))
    out["a user less in the binding"] = not refused(binding(label="x"))
    out["a harmless key in the settings"] = not refused(settings(LINE, mode="b"))
    out["a credential in a key that was fine"] = not refused(settings(LINE, mode="db.password=hunter2"))
    out["another port of the Service"] = not refused(service("192.0.2.9", port=81))
    out["an external IP more"] = not refused(service("192.0.2.9", "192.0.2.10"))
    return out


LINE = "db.password=hunter1"


def settings(old: str, mode: str = "a") -> Obj:
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "settings", "namespace": SPACE},
            "data": {"app.properties": old, "mode": mode}}  # fmt: skip


def service(*ips: str, port: int = 80) -> Obj:
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "web", "namespace": SPACE},
            "spec": {"selector": {"app": "old"}, "ports": [{"port": port}], "externalIPs": list(ips)}}  # fmt: skip


NEW = {
    "a credential in a key that was fine",
    "an external IP more",
    "a privileged container more",
    "another path of the host",
    "a user more in the binding",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", choices=("vap", "kyverno"), required=True)
    engine = parser.parse_args().engine
    must("create", "namespace", SPACE)
    must("apply", "-f", "-", stdin=deployment("old"))
    for obj in (binding("ann"), settings(LINE), service("192.0.2.9")):
        must("apply", "-f", "-", stdin=obj)
    must("-n", SPACE, "rollout", "status", "deploy/old", "--timeout=180s")
    problems = []
    out = Path(tempfile.mkdtemp(prefix="existing-")) / "policies.yaml"
    for spare in (False, True):
        policies(engine, spare, out)
        got = tries()
        print(f"--spare-existing: {spare}")
        for what, through in got.items():
            want = spare and what not in NEW
            print(f"  {'ok  ' if through == want else 'FAIL'} {what}: {'let through' if through else 'refused'}")
            if through != want:
                problems.append(f"spare={spare}: {what} was {'let through' if through else 'refused'}")
        must("delete", "-f", str(out), "--wait=true")
        wait("the policies are gone", lambda: not refused(deployment("new")))
        wait("all pods are back", lambda: len(pods()) >= 1, 300)
    # Whatever runs on this cluster next would find a workload that breaks rules on purpose.
    must("delete", "clusterrolebinding", SPACE)
    must("delete", "namespace", SPACE, "--wait=true", "--timeout=240s")
    for p in problems:
        print(f"::error title=policy generate --spare-existing ({engine})::{p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

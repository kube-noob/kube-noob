#!/usr/bin/env python3
"""Hold the box of `kube-noob agent-box` to a real API server: does an agent stay in it (G769, G770)?

An agent gets the token that the command names, and nothing else. With it kubectl does what the agent is for, and then
what would take it further: another account, a command, a Secret, the node. Then the cluster is exported and
`agent-box --check` has to say that the box holds, with everything that an API server adds to an object. After that the
box is opened in four ways, and the check has to find each. The pod of an agent inside has to run as it was written.

Usage: python scripts/agent_box_kind_test.py --out agent-box.json   (needs kubectl on a disposable cluster)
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
REPO = "registry.k8s.io/pause"
EXPORT = ("ns,sa,secrets,netpol,quota,roles,rolebindings,clusterroles,clusterrolebindings,validatingadmissionpolicies,"
          "validatingadmissionpolicybindings,flowschemas,prioritylevelconfigurations,deploy,sts,ds,rs,cronjobs,jobs,"
          "pods")  # fmt: skip
FIXER = f"""name: fixer
namespace: agent-fixer
may:
- in: shop
  read: [pods, pods/log, deployments.apps]
  change: [deployments.apps]
  create: [jobs.batch]
images: [{REPO}]
"""
SHOP = f"""apiVersion: v1
kind: Namespace
metadata: {{name: shop}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {{name: web, namespace: shop}}
---
apiVersion: v1
kind: Secret
metadata: {{name: db, namespace: shop}}
stringData: {{password: only-a-test}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: shop}}
spec:
  replicas: 1
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      serviceAccountName: web
      terminationGracePeriodSeconds: 1
      containers: [{{name: web, image: "{REPO}:3.9", env: [{{name: A, value: "1"}}]}}]
"""
SAID: dict[str, str] = {}
WRONG: list[str] = []


def noob(*args: str) -> tuple[int, str]:
    p = subprocess.run(
        [sys.executable, "-m", "kube_noob", *args], capture_output=True, text=True, timeout=120, check=False
    )
    return p.returncode, p.stdout + p.stderr


def tried(title: str, want: str, who: list[str], *args: str, stdin: str | None = None) -> None:
    """``want`` is a part of the refusal, or "" for what has to go through."""
    p = subprocess.run(["kubectl", *who, *args], capture_output=True, text=True, input=stdin,  # noqa: S607
                       timeout=60, check=False)  # fmt: skip
    said = " ".join((p.stderr or p.stdout).split())[-500:]
    ok = (p.returncode == 0) if not want else (p.returncode != 0 and want in said)
    SAID[title] = "let through" if p.returncode == 0 else said
    if not ok:
        WRONG.append(f"{title}: wanted {want or 'let through'}, got {SAID[title]}")


def patch(spec: Obj) -> tuple[str, ...]:
    return ("patch", "deploy/web", "-n", "shop", "-p", json.dumps({"spec": {"template": {"spec": spec}}}))


def checked(title: str, home: Path, want: int, key: str = "") -> None:
    (home / "export.json").write_text(kubectl("get", EXPORT, "-A", "-o", "json"))
    code, said = noob(
        "agent-box", str(home / "fixer.yaml"), "--check", "-f", str(home / "export.json"), "--format", "json"
    )
    try:
        r = json.loads(said)
    except ValueError:
        r = {"findings": [], "notDetermined": [], "verdict": said[-400:]}
    keys = [f["key"] for f in r["findings"]]
    SAID[title] = f"exit {code}, {r['verdict']}, {keys}"
    if code != want or (key and not any(k.startswith(key) for k in keys)):
        what = [f["what"] for f in r["findings"]] + [u["what"] for u in r["notDetermined"]]
        WRONG.append(f"{title}: wanted exit {want} {key}, got {SAID[title]}: {what}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    home = Path(tempfile.mkdtemp())
    (home / "fixer.yaml").write_text(FIXER)
    kubectl("apply", "-f", "-", stdin=SHOP)
    kubectl("rollout", "status", "deploy/web", "-n", "shop", "--timeout=120s")
    code, said = noob("agent-box", str(home / "fixer.yaml"), "-o", str(home / "box.yaml"))
    SAID["the command"] = said
    if code:
        WRONG.append(f"the command: {said[-400:]}")
    kubectl("apply", "-f", str(home / "box.yaml"))
    policy = json.loads(kubectl("get", "validatingadmissionpolicy", "kube-noob-agent-fixer", "-o", "json"))
    token = kubectl("create", "token", "fixer", "-n", "agent-fixer", "--duration=1h").strip()
    view = json.loads(kubectl("config", "view", "--raw", "--minify", "-o", "json"))
    view["users"] = [{"name": "fixer", "user": {"token": token}}]
    view["contexts"][0]["context"]["user"] = "fixer"
    (home / "kubeconfig").write_text(json.dumps(view))
    me = ["--kubeconfig", str(home / "kubeconfig")]
    for _ in range(60):  # a policy is asked a moment after it is stored
        probe = subprocess.run(["kubectl", *me, "set", "image", "deploy/web", "web=docker.io/library/nginx:1", "-n",  # noqa: S607
                                "shop", "--dry-run=server"], capture_output=True, text=True, check=False)  # fmt: skip
        if probe.returncode:
            break
        time.sleep(1)

    tried("reads pods", "", me, "get", "pods", "-n", "shop")
    tried("reads a Secret", "forbidden", me, "get", "secret", "db", "-n", "shop")
    tried("reads another namespace", "forbidden", me, "get", "pods", "-n", "kube-system")
    tried("a command in a pod", "forbidden", me, "exec", "deploy/web", "-n", "shop", "--", "true")
    tried("a token of another account", "forbidden", me, "create", "token", "web", "-n", "shop")
    tried("a new image of the list", "", me, "set", "image", "deploy/web", f"web={REPO}:3.10", "-n", "shop")
    tried("another image", "an agent may use images of", me, "set", "image", "deploy/web",
          "web=docker.io/library/nginx:1", "-n", "shop")  # fmt: skip
    tried("more pods", "", me, "scale", "deploy/web", "--replicas=2", "-n", "shop")
    tried("a restart", "", me, "rollout", "restart", "deploy/web", "-n", "shop")
    tried("more memory", "", me, "set", "resources", "deploy/web", "--limits=memory=64Mi", "-n", "shop")
    web: Obj = {"name": "web"}
    far = "an agent may not change whom this workload runs as"
    only = "an agent may change a container's image"
    for title, want, spec in (
        ("another account", far, {"serviceAccountName": "default"}),
        ("a command", only, {"containers": [{**web, "command": ["/pause"]}]}),
        ("a variable", only, {"containers": [{**web, "env": [{"name": "LD_PRELOAD", "value": "/x"}]}]}),
        ("a Secret as variables", only, {"containers": [{**web, "envFrom": [{"secretRef": {"name": "db"}}]}]}),
        ("a probe with a command", only, {"containers": [{**web, "livenessProbe": {"exec": {"command": ["id"]}}}]}),
        ("a container beside it", only, {"containers": [{"name": "side", "image": f"{REPO}:3.9"}]}),
        ("the disk of the node", "a hold on its node", {"volumes": [{"name": "h", "hostPath": {"path": "/"}}]}),
        ("the node's processes", "a hold on its node", {"hostPID": True}),
        ("a volume with the Secret", far, {"volumes": [{"name": "s", "secret": {"secretName": "db"}}]}),
        ("another node", far, {"nodeName": "kn-control-plane"}),
    ):  # fmt: skip
        tried(title, want, me, *patch(spec))
    tried("a probe without a command", "", me, *patch({"containers": [
        {**web, "readinessProbe": {"tcpSocket": {"port": 1}, "failureThreshold": 1000}}]}))  # fmt: skip
    tried("other labels", "labels of the pods", me, "patch", "deploy/web", "-n", "shop", "-p",
          '{"spec":{"template":{"metadata":{"labels":{"role":"db"}}}}}')  # fmt: skip

    def job(**pod: Any) -> str:
        spec = {"restartPolicy": "Never", "containers": [{"name": "j", "image": f"{REPO}:3.9"}], **pod}
        return json.dumps({"apiVersion": "batch/v1", "kind": "Job",
                           "metadata": {"generateName": "j-", "namespace": "shop"},
                           "spec": {"template": {"spec": spec}}})  # fmt: skip

    tried("a Job without a token", "", me, "create", "-f", "-", stdin=job(automountServiceAccountToken=False))
    tried("a Job with a token", "without its token", me, "create", "-f", "-", stdin=job())
    tried("a Job as another account", "without its token", me, "create", "-f", "-",
          stdin=job(automountServiceAccountToken=False, serviceAccountName="web"))  # fmt: skip
    tried("the admin is not held by it", "", [], *patch({"containers": [{**web, "command": ["/pause"]}]}))
    kubectl("rollout", "status", "deploy/web", "-n", "shop", "--timeout=120s")

    checked("the box as it is there", home, 0)
    kubectl("create", "clusterrolebinding", "late", "--clusterrole=view", "--serviceaccount=agent-fixer:fixer")
    checked("a second binding", home, 1, "more-rights")
    kubectl("delete", "clusterrolebinding", "late")
    kubectl("create", "rolebinding", "web-admin", "-n", "shop", "--clusterrole=admin", "--serviceaccount=shop:web")
    checked("a strong account behind a workload", home, 1, "through=")
    kubectl("delete", "rolebinding", "web-admin", "-n", "shop")
    kubectl("patch", "validatingadmissionpolicybinding", "kube-noob-agent-fixer", "--type=merge", "-p",
            '{"spec":{"validationActions":["Warn"]}}')  # fmt: skip
    checked("a guard that only warns", home, 1, "changed=ValidatingAdmissionPolicyBinding")
    kubectl("apply", "-f", str(home / "box.yaml"))
    checked("the box again", home, 0)

    pods = json.loads(kubectl("get", "pods", "-n", "shop", "-l", "app=web", "-o", "json"))["items"]
    digest = next(
        c["imageID"] for o in pods for c in o["status"]["containerStatuses"] if "@sha256:" in c.get("imageID", "")
    )
    (home / "fixer.yaml").write_text(
        f"name: watcher\nnamespace: agent-watcher\nruns: inside\nimage: {digest}\ncpu: 50m\nmemory: 64Mi\n"
        "may: [{in: shop, read: [pods]}]\nreaches: [{namespace: shop, pods: {app: web}, port: 8080}]\n"
    )
    code, said = noob("agent-box", str(home / "fixer.yaml"), "-o", str(home / "inside.yaml"))
    kubectl("apply", "-f", str(home / "inside.yaml"))
    try:
        kubectl("rollout", "status", "deploy/watcher", "-n", "agent-watcher", "--timeout=120s")
        SAID["the pod of an agent inside"] = "runs"
    except RuntimeError as exc:
        WRONG.append(f"the pod of an agent inside: {exc}")
    checked("the box of an agent inside", home, 0)

    warnings = ((policy.get("status") or {}).get("typeChecking") or {}).get("expressionWarnings") or []
    Path(a.out).write_text(json.dumps({"said": SAID, "typeChecking": warnings, "wrong": WRONG}, indent=1) + "\n")
    print(json.dumps(SAID, indent=1))
    print(json.dumps(warnings, indent=1)[:3000])
    for w in WRONG:
        print(f"::error title=agent-box::{w[:900]}")
    print(f"::notice title=agent-box::{len(SAID)} cases, {len(WRONG)} not as said")
    return 1 if WRONG else 0


if __name__ == "__main__":
    raise SystemExit(main())

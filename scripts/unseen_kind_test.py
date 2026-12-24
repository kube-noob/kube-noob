#!/usr/bin/env python3
"""Hold `kube-noob hook unseen` to a real audit log (G627): run commands with and without the hooks, and ask it which.

It makes a kind cluster whose API server writes an audit log, and an account for the agent. Each command runs as that
account. Around some the two hooks run as a coding agent would run them, around the others nothing does.

Usage: python scripts/unseen_kind_test.py --image kindest/node:...   (needs kind, kubectl and Docker)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

Obj = dict[str, Any]

KIND = shutil.which("kind") or "/usr/local/bin/kind"
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
DOCKER = shutil.which("docker") or "/usr/bin/docker"
KUBE_NOOB = shutil.which("kube-noob") or "/usr/local/bin/kube-noob"
CLUSTER, ACCOUNT = "kn-audit", "system:serviceaccount:agents:coder"
IMAGE = "registry.k8s.io/pause:3.10"
LOG = "/var/log/kubernetes/audit.log"
APART = 4  # seconds between two commands: more than the clocks are allowed to be apart, on both sides

POLICY = """apiVersion: audit.k8s.io/v1
kind: Policy
rules: [{level: Metadata}]
"""
#: kubeadm took a map of arguments up to v1beta3 and takes a list from v1beta4, and which one kind writes goes by the
#: Kubernetes version.
ARGS = {
    "map": "    extraArgs:\n      audit-log-path: LOG\n      audit-policy-file: /etc/kubernetes/policies/audit.yaml\n",
    "list": "    extraArgs:\n    - {name: audit-log-path, value: LOG}\n"
    "    - {name: audit-policy-file, value: /etc/kubernetes/policies/audit.yaml}\n",
}
CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  extraMounts: [{hostPath: POLICY, containerPath: /etc/kubernetes/policies/audit.yaml, readOnly: true}]
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
ARGS      extraVolumes:
      - {name: policies, hostPath: /etc/kubernetes/policies, mountPath: /etc/kubernetes/policies, readOnly: true,
         pathType: DirectoryOrCreate}
      - {name: logs, hostPath: /var/log/kubernetes, mountPath: /var/log/kubernetes, readOnly: false,
         pathType: DirectoryOrCreate}
"""


def run(*args: str, stdin: str | None = None, check: bool = True, cwd: Path | None = None) -> str:
    p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=400, check=False, cwd=cwd)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)[:200]}: {(p.stderr or p.stdout).strip()[-600:]}")
    return p.stdout


def cluster(home: Path, image: str) -> None:
    (home / "audit.yaml").write_text(POLICY, encoding="utf-8")
    why = ""
    for shape, args in ARGS.items():
        indented = "".join(f"  {line}\n" for line in args.replace("LOG", LOG).splitlines())
        config = CONFIG.replace("ARGS", indented).replace("POLICY", str(home / "audit.yaml"))
        try:
            run(KIND, "create", "cluster", "--name", CLUSTER, "--image", image, "--wait", "180s", "--config", "-",
                stdin=config)  # fmt: skip
            if run(DOCKER, "exec", f"{CLUSTER}-control-plane", "head", "-c", "20", LOG, check=False):
                return
            why = "the API server writes no audit log"
        except RuntimeError as exc:
            why = str(exc)
        print(f"with the arguments as a {shape}: {why}", flush=True)
        run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    raise RuntimeError(f"no cluster with an audit log: {why}")


def hooked(command: str, use: str, cwd: Path) -> None:
    """What a coding agent does: the hook before, the command, the hook after in the background."""
    time.sleep(APART)
    call = {"session_id": "s", "tool_name": "Bash", "tool_use_id": use, "cwd": str(cwd),
            "tool_input": {"command": command}}  # fmt: skip
    noob = [KUBE_NOOB, "--cluster-enabled", "hook"]
    run(*noob, "before", stdin=json.dumps({**call, "hook_event_name": "PreToolUse"}), cwd=cwd)
    run("/bin/bash", "-c", command, cwd=cwd)
    end = json.dumps({**call, "hook_event_name": "PostToolUse"})
    # It writes down the end first, and may then watch for half an hour.
    with contextlib.suppress(subprocess.TimeoutExpired):
        subprocess.run([*noob, "after"], input=end, text=True, stdout=subprocess.DEVNULL, timeout=6, check=False)


def ask(home: Path, *more: str) -> tuple[int, Obj]:
    time.sleep(3)
    log = home / "audit.log"
    log.write_text(run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG), encoding="utf-8")
    line = [KUBE_NOOB, "--format", "json", "hook", "unseen", "--audit-log", str(log), "--skew", "1", *more]
    p = subprocess.run(line, capture_output=True, text=True, timeout=300, check=False)
    if p.returncode not in {0, 1, 5}:
        raise RuntimeError(f"hook unseen exited {p.returncode}: {p.stderr.strip()}")
    return p.returncode, json.loads(p.stdout)


def app(replicas: int) -> str:
    labels = {"app": "web"}
    meta = {"name": "web", "namespace": "shop"}
    pod = {"terminationGracePeriodSeconds": 0, "containers": [{"name": "c", "image": IMAGE}]}
    template = {"metadata": {"labels": labels}, "spec": pod}
    spec = {"replicas": replicas, "selector": {"matchLabels": labels}, "template": template}
    front = {"selector": labels, "ports": [{"port": 80}]}
    items = [
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": spec},
        {"apiVersion": "v1", "kind": "Service", "metadata": meta, "spec": front},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": {"a": str(replicas)}},
    ]  # fmt: skip
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="unseen-kind-"))
    os.environ.update(KUBECONFIG=str(home / "admin"), KUBE_NOOB_DATA_DIR=str(home / "data"))
    problems = []
    try:
        cluster(home, a.image)
        for line in (
            "create namespace shop",
            "create namespace agents",
            "-n agents create serviceaccount coder",
            "-n shop create rolebinding coder --clusterrole=admin --serviceaccount=agents:coder",
        ):
            run(KUBECTL, *line.split())
        run(KUBECTL, "apply", "-f", "-", stdin=app(3))
        run(KUBECTL, "-n", "shop", "rollout", "status", "deploy/web", "--timeout=180s")
        token = run(KUBECTL, "-n", "agents", "create", "token", "coder", "--duration=2h").strip()
        shutil.copy(home / "admin", home / "agent")
        os.environ["KUBECONFIG"] = str(home / "agent")
        run(KUBECTL, "config", "set-credentials", "agent", f"--token={token}")
        run(KUBECTL, "config", "set-context", "--current", "--user=agent", "--namespace=shop")
        if (who := run(KUBECTL, "auth", "whoami", "-o", "jsonpath={.status.userInfo.username}")) != ACCOUNT:
            raise RuntimeError(f"the commands run as {who}")

        work = home / "work"
        work.mkdir()
        (work / "app.json").write_text(app(2), encoding="utf-8")
        script = (
            "import subprocess\nsubprocess.run(['kubectl', 'annotate', 'deploy', 'web', 'by=script'], check=True)\n"
        )
        (work / "change.py").write_text(script, encoding="utf-8")
        hooked("kubectl scale deploy/web --replicas=4", "1", work)
        hooked("kubectl apply -f app.json", "2", work)
        hooked("kubectl set image deploy/web c=registry.k8s.io/pause:3.9", "3", work)
        hooked("kubectl delete service web", "4", work)
        code, said = ask(home)
        if (code, said["verdict"], said["account"]) != (0, "all-seen", ACCOUNT) or said["counts"]["seen"] < 5:
            problems.append(f"every change was made by a command with the hooks, and it says {said}")

        time.sleep(APART)
        run(KUBECTL, "delete", "configmap", "web")  # another terminal, with the same account
        hooked("python3 change.py", "5", work)
        hooked("kubectl label deploy web a=b", "6", work)
        run(KUBECTL, "delete", "node", "none", check=False)  # not allowed
        code, said = ask(home, "--account", ACCOUNT)
        got = {k: [r["what"] for r in said[k]] for k in ("unseen", "inside", "refused")}
        want = {"unseen": ["delete configmaps shop/web"], "inside": ["patch deployments shop/web"],
                "refused": ["delete nodes none"]}  # fmt: skip
        if code != 1 or got != want or said["counts"]["kind"] != 1:
            problems.append(f"exit {code}, {got}, counts {said['counts']}; expected {want} and one by its tool")
    except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
        problems.append(f"it did not run: {exc}")
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], check=False, timeout=300)
    for p in problems:
        print(f"::error title=hook unseen::{p}")
    print("FAIL" if problems else "ok: what the hooks saw, and what they did not, is what was done")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

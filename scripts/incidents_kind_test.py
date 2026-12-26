#!/usr/bin/env python3
"""wip: what Tetragon writes of four stories"""
from __future__ import annotations
import argparse, contextlib, json, os, sys, tempfile, time, threading
from pathlib import Path
import record_attacks as tape
import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, LOG, run

POLICY = """apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: sensitive-files}
spec:
  kprobes:
  - call: security_file_permission
    syscall: false
    return: true
    args: [{index: 0, type: file}, {index: 1, type: int}]
    returnArg: {index: 0, type: int}
    returnArgAction: Post
    selectors:
    - matchArgs:
      - {index: 0, operator: Postfix, values: ["/etc/shadow", "/token"]}
      - {index: 1, operator: Equal, values: ["4"]}
"""
AT = tape.AT

def main() -> int:
    p = argparse.ArgumentParser(); p.add_argument("--image", required=True); a = p.parse_args()
    home = Path(tempfile.mkdtemp(prefix="incidents-")); os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = tape.POLICY; base.CONFIG += "- role: worker\n- role: worker\n"
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        run("helm", "install", "tetragon", "tetragon", "--repo", "https://helm.cilium.io", "--version", "1.7.0", "-n", "kube-system",
            "--set", "tetragon.hostProcPath=/proc", "--set", "tetragon.exportAllowList=")
        print(run(KUBECTL, "-n", "kube-system", "rollout", "status", "ds/tetragon", "--timeout=300s", check=False))
        for _ in range(30):
            with contextlib.suppress(RuntimeError):
                run(KUBECTL, "apply", "-f", "-", stdin=POLICY); break
            time.sleep(3)
        run(KUBECTL, "apply", "-f", "-", stdin=tape._yaml(*tape.world()))
        nosy = tape.deployment("nosy", "shop", replicas=2)
        nosy["spec"]["template"]["spec"]["containers"][0].update(command=["sh", "-c", "while true; do cat /etc/shadow > /dev/null; sleep 7; done"], args=[])
        run(KUBECTL, "apply", "-f", "-", stdin=tape._yaml(nosy))
        for ns in ("shop", "build"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        lab = tape.Lab(home); time.sleep(15)
        ci = lab.login("ci", run(KUBECTL, "-n", "build", "create", "token", "ci", "--duration=6h").strip())
        web, db, runner = lab.pod("web"), lab.pod("db"), lab.pod("runner", "build")
        me = ["--kubeconfig", ci]
        # A: with a token of ci: into web, reads its token; makes a pod, and reads in that
        run(KUBECTL, *me, "-n", "shop", "exec", web, "--", "sh", "-c", f"id; cat {AT}")
        time.sleep(3)
        run(KUBECTL, *me, "-n", "build", "run", "tool", f"--image={tape.IMAGE}", "--command", "--", "sleep", "3600")
        run(KUBECTL, *me, "-n", "build", "wait", "--for=condition=Ready", "pod/tool", "--timeout=60s")
        run(KUBECTL, *me, "-n", "build", "exec", "tool", "--", "cat", "/etc/shadow")
        time.sleep(3)
        # B: the admin looks at the database
        run(KUBECTL, "-n", "shop", "exec", db, "--", "cat", "/etc/shadow")
        time.sleep(3)
        # D: a hole in the program of runner: it runs what a request says
        ip = run(KUBECTL, "-n", "build", "get", "pod", runner, "-o", "jsonpath={.status.podIP}")
        out = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "curl", "-s", "-G", f"http://{ip}:8080/shell", "--data-urlencode", f"cmd=cat {AT}")
        token = json.loads(out)["output"].strip()
        stolen = lab.login("stolen", token)
        run(KUBECTL, "--kubeconfig", stolen, "-n", "shop", "exec", [x for x in run(KUBECTL, "-n", "shop", "get", "pods", "-l", "app=web", "-o", "jsonpath={.items[*].metadata.name}").split() if x != web][0], "--", "cat", AT)
        time.sleep(12)
        print(run(KUBECTL, "get", "pods", "-A", "-o", "wide"))
        n = {}
        for pod in run(KUBECTL, "-n", "kube-system", "get", "pods", "-l", "app.kubernetes.io/name=tetragon", "-o", "name").split():
            for x in run(KUBECTL, "-n", "kube-system", "logs", pod, "-c", "export-stdout", check=False).splitlines():
                if not x.startswith("{"):
                    print("X:" + x[:300]); continue
                o = json.loads(x); kind = next((k for k in o if k.startswith("process_")), "?")
                pro = (o.get(kind) or {}).get("process") or {}
                ns = (pro.get("pod") or {}).get("namespace", "")
                if ns in ("shop", "build") and kind != "process_exit":
                    n[kind, pro.get("binary")] = n.get((kind, pro.get("binary")), 0) + 1
                    if n[kind, pro.get("binary")] < 25:
                        print("T:" + x)
        print(n)
        for x in tape.log():
            e = json.loads(x)
            if (e.get("objectRef") or {}).get("resource") == "pods" and e["verb"] in ("get", "create") and e["objectRef"].get("namespace") in ("shop", "build") and ("subresource" not in e["objectRef"] or e["objectRef"]["subresource"] == "exec"):
                if not e["user"]["username"].startswith(("system:kube", "system:node")): print("A:" + x)
    finally:
        with contextlib.suppress(Exception):
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    return 0

if __name__ == "__main__":
    sys.exit(main())

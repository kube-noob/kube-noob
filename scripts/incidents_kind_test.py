#!/usr/bin/env python3
"""Look at what Falco writes on a kind cluster."""
from __future__ import annotations
import argparse, contextlib, json, os, subprocess, sys, tempfile, time
from pathlib import Path
import record_attacks as tape
import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, LOG, run

def falco(image: str) -> str:
    config = "json_output: true\njson_include_output_property: true\nstdout_output: {enabled: true}\nsyslog_output: {enabled: false}\n"
    mounts = {"run-containerd": "/run/containerd", "proc": "/proc", "etc": "/etc", "dev": "/dev", "sys": "/sys/module"}
    spec = {"hostNetwork": False, "tolerations": [{"operator": "Exists"}], "containers": [{
        "name": "falco", "image": image, "securityContext": {"privileged": True},
        "args": ["/usr/bin/falco", "-o", "json_output=true", "-o", "engine.kind=modern_ebpf", "-o", "stdout_output.enabled=true", "-o", "buffered_outputs=false", "-o", "syslog_output.enabled=false", "-U"],
        "env": [{"name": "HOST_ROOT", "value": "/host"}, {"name": "FALCO_HOSTNAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}}],
        "volumeMounts": [{"name": k, "mountPath": f"/host{v}"} for k, v in mounts.items()]}],
        "volumes": [{"name": k, "hostPath": {"path": v}} for k, v in mounts.items()]}
    ds = {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": "falco", "namespace": "falco"}, "spec": {
        "selector": {"matchLabels": {"app": "falco"}}, "template": {"metadata": {"labels": {"app": "falco"}}, "spec": spec}}}
    return tape._yaml(tape.obj("v1", "Namespace", "falco"), ds)

def main() -> int:
    p = argparse.ArgumentParser(); p.add_argument("--image", required=True); p.add_argument("--falco", required=True); a = p.parse_args()
    home = Path(tempfile.mkdtemp(prefix="incidents-")); os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = tape.POLICY; base.CONFIG += "- role: worker\n- role: worker\n"
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        run(KUBECTL, "apply", "-f", "-", stdin=tape._yaml(*tape.world()))
        for ns in ("shop", "build"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        run(KUBECTL, "apply", "-f", "-", stdin=falco(a.falco))
        print(run(KUBECTL, "-n", "falco", "rollout", "status", "ds/falco", "--timeout=240s", check=False))
        time.sleep(20)
        lab = tape.Lab(home)
        for one in tape.attacks(lab):
            if one["id"] in ("shell-in-a-pod", "pod-with-the-node", "container-added-to-a-pod"):
                tape.do(lab, one); print("done", one["id"])
        web = lab.pod("web")
        for words in (["cat", "/etc/shadow"], ["sh", "-c", "cat /var/run/secrets/kubernetes.io/serviceaccount/token | wc -c"]):
            print(run(KUBECTL, "-n", "shop", "exec", web, "--", *words, check=False)[:100])
        subprocess.run(["script", "-qec", f"{KUBECTL} -n shop exec -it {web} -- sh -c 'id; ls /'", "/dev/null"], timeout=60, check=False)
        time.sleep(40)
        print(run(KUBECTL, "-n", "falco", "get", "pods", "-o", "wide"))
        print(run(KUBECTL, "-n", "falco", "describe", "pods")[-6000:])
        print(run(DOCKER, "exec", f"{CLUSTER}-worker", "crictl", "inspecti", "docker.io/falcosecurity/falco:0.44.0", check=False)[:1500])
        run(KUBECTL, "-n", "shop", "exec", web, "--", "cat", "/etc/shadow", check=False)
        time.sleep(5)
        for pod in run(KUBECTL, "-n", "falco", "get", "pods", "-o", "name").split():
            old = run(KUBECTL, "-n", "falco", "logs", "-p", pod, check=False)
            print("== before", pod); print("\n".join(x[:1500] for x in old.splitlines()[-60:]))
            text = run(KUBECTL, "-n", "falco", "logs", pod, check=False)
            print("==", pod)
            for x in text.splitlines()[:400]:
                print("F:" + x[:1800])
        print(run(DOCKER, "exec", f"{CLUSTER}-worker", "crictl", "images", "--digests", check=False))
        for x in tape.log():
            e = json.loads(x)
            if e["verb"] in ("get", "create") and (e.get("objectRef") or {}).get("subresource") == "exec":
                print("A:" + x[:1500])
    finally:
        with contextlib.suppress(Exception):
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    return 0

if __name__ == "__main__":
    sys.exit(main())

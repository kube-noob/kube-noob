"""Hold `kube-noob posture placement` to a real cluster (G656).

Usage (in CI, on a kind cluster of one control-plane node and three workers): python scripts/placement_test.py

It makes what the command warns of and looks whether it is so: a node that labels itself with its own credentials and
gets the pod of another, a pod beside the control plane, a pod from a file on a node, and a sandbox that is none.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any

from kube_noob import placement
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
IMAGE = "mirror.gcr.io/library/busybox:1.36"
KINDS = "nodes,pods,deployments,daemonsets,statefulsets,services,runtimeclasses"
CP = "node-role.kubernetes.io/control-plane"
BAD: list[str] = []


def run(*args: str, check: bool = True, stdin: str | None = None) -> str:
    done = subprocess.run([shutil.which(args[0]) or args[0], *args[1:]], input=stdin, capture_output=True, text=True,
                          timeout=300, check=False)  # fmt: skip
    if check and done.returncode:
        raise SystemExit(f"::error title=placement setup::{' '.join(args)[:200]}: {done.stderr[-800:]}")
    return done.stdout if check else f"{done.returncode} {done.stdout}{done.stderr}"


def expect(title: str, ok: bool, detail: object) -> None:
    if not ok:
        BAD.append(title)
    print(f"::{'notice' if ok else 'error'} title=placement {title}::{'ok' if ok else 'FAIL'} {str(detail)[:900]}")


def ask(containerd: str | None = None) -> tuple[set[str], set[str], Obj]:
    files = [("export", load_documents(run("kubectl", "get", KINDS, "-A", "-o", "yaml")))]
    r = placement.report(placement.Sources(files, containerd=("dump", containerd) if containerd else None))
    return ({f["acceptAs"].partition("@")[0] for f in r["findings"]},
            {u["acceptAs"].partition("@")[0] for u in r["notDetermined"]}, r)  # fmt: skip


def make(o: Obj, check: bool = True) -> str:
    return run("kubectl", "apply", "-f", "-", stdin=json.dumps(o), check=check)


def deployment(name: str, **spec: Any) -> Obj:
    body = {"containers": [{"name": "c", "image": IMAGE, "command": ["sleep", "86400"]}],
            "terminationGracePeriodSeconds": 0, **spec}  # fmt: skip
    held = {"selector": {"matchLabels": {"a": name}}, "template": {"metadata": {"labels": {"a": name}}, "spec": body}}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": "default"},
        "spec": held,
    }


def pods(name: str) -> list[Obj]:
    held = json.loads(run("kubectl", "get", "pods", "-l", f"a={name}", "-o", "json"))["items"]
    return [p for p in held if not p["metadata"].get("deletionTimestamp")]


def until(what: Callable[[], Any], seconds: int = 120) -> Any:
    end = time.monotonic() + seconds
    while not (got := what()) and time.monotonic() < end:
        time.sleep(2)
    return got


def where(name: str) -> str:
    """The node the pod of a deployment runs on."""

    def running() -> str:
        return next((p["spec"]["nodeName"] for p in pods(name) if p["status"].get("phase") == "Running"), "")

    return str(until(running) or "nowhere")


def main() -> None:
    names = run("kubectl", "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}").split()
    control = next(n for n in names if "control-plane" in n)
    first, second, own = (n for n in names if n != control)

    def itself(node: str, label: str) -> str:
        """A node puts a label on its own object, as its kubelet does, or as whoever holds the node."""
        return run("docker", "exec", node, "kubectl", "--kubeconfig", "/etc/kubernetes/kubelet.conf", "label", "node",
                   node, label, "--overwrite", check=False)  # fmt: skip

    found, open_, r = ask()
    print(r["findings"], r["notes"])
    kinds = {"control-plane:Deployment/local-path-storage/local-path-provisioner"}
    expect("a cluster as kind makes it", not open_ and found == kinds, f"{found} {open_}")

    for label in (
        "team", "example.com/team", "kubernetes.io/team", "x.kubernetes.io/team", "x.k8s.io/team", "k8s.io/team",
        "node-role.kubernetes.io/infra", "node-restriction.kubernetes.io/team", "a.node-restriction.kubernetes.io/team",
        "node.kubernetes.io/team", "a.node.kubernetes.io/team", "kubelet.kubernetes.io/team", "kubernetes.io/hostname",
        "topology.kubernetes.io/zone", "topology.kubernetes.io/other", "beta.kubernetes.io/instance-type",
        "node.openshift.io/os", "notkubernetes.io/team",
    ):  # fmt: skip
        said = itself(first, f"{label}=kn")
        taken = said.startswith("0 ")
        if not taken and "not allowed" not in said:
            raise SystemExit(f"::error title=placement setup::{label}: {said[-400:]}")
        expect(f"label {label}", placement.forgeable(label) == taken, f"the API server took it: {taken}")
        if taken:
            itself(first, f"kubernetes.io/hostname={first}" if label.endswith("/hostname") else f"{label}-")

    run("kubectl", "taint", "node", own, "team=pay:NoSchedule")
    for label, may in (("team", True), ("node-restriction.kubernetes.io/team", False)):
        name = "pay-by-label" if may else "pay-kept"
        run("kubectl", "label", "node", own, f"{label}=pay")
        make(deployment(name, nodeSelector={label: "pay"}, tolerations=[{"key": "team", "operator": "Exists"}]))
        expect(f"{name} is on its own node", (at := where(name)) == own, at)
        found, _, r = ask()
        chooses = any("choose their nodes by a label" in n and name in n for n in r["notes"])
        detail = str([f["detail"] for f in r["findings"] if f["acceptAs"].startswith("label:")])
        expect(
            f"{name}, what it says",
            (f"label:Deployment/default/{name}" in found) == may and not chooses,
            f"{found} {detail}",
        )
        itself(first, f"{label}=pay")
        run("kubectl", "cordon", own)
        run("kubectl", "delete", "pod", "-l", f"a={name}", "--wait=true")
        if may:
            expect(f"{name} went to the node that labelled itself", (at := where(name)) == first, at)
        else:
            time.sleep(20)
            held = [p["spec"].get("nodeName") for p in pods(name)]
            expect(f"{name} went nowhere else", held == [None], held)
        run("kubectl", "uncordon", own)
        run("kubectl", "delete", "deployment", name)
        itself(first, f"{label}-")

    anywhere = [{"operator": "Exists"}]
    make(deployment("beside", nodeSelector={CP: ""}, tolerations=anywhere))
    make(deployment("named", nodeName=control))
    make(deployment("plain"))
    for name in ("beside", "named"):
        expect(f"{name} runs beside the control plane", (at := where(name)) == control, at)
    found, _, _ = ask()
    expect("what may run on control-plane nodes", {f"control-plane:Deployment/default/{n}" for n in ("beside", "named")}
           <= found and "control-plane:Deployment/default/plain" not in found, found)  # fmt: skip

    file: Obj = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "miner", "namespace": "default"},
            "spec": {"containers": [{"name": "c", "image": IMAGE, "command": ["sleep", "86400"]}]}}  # fmt: skip
    run("docker", "exec", "-i", second, "sh", "-c", "mkdir -p /etc/kubernetes/manifests && cat > "
        "/etc/kubernetes/manifests/miner.yaml", stdin=json.dumps(file))  # fmt: skip
    until(lambda: run("kubectl", "get", "pod", f"miner-{second}", check=False).startswith("0 "))
    found, _, _ = ask()
    expect("a pod from a file on a node", "static:default/miner" in found, found)

    def runtime_class(name: str, handler: str) -> Obj:
        return {"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass", "metadata": {"name": name}, "handler": handler}

    make(runtime_class("gvisor", "test-handler"))
    make(runtime_class("kata", "nowhere"))
    make(deployment("sandboxed", runtimeClassName="gvisor"))
    make(deployment("unstarted", runtimeClassName="kata"))
    dump = run("docker", "exec", second, "containerd", "config", "dump")
    kernel = run("docker", "exec", second, "uname", "-r").strip()
    at = where("sandboxed")
    inside = run("kubectl", "exec", "deployment/sandboxed", "--", "uname", "-r").strip()
    found, open_, _ = ask(dump)
    expect("a sandbox that is none", "class:gvisor:ordinary" in found and inside == kernel, f"{at}: {inside} {found}")
    _, without, _ = ask()
    expect("without the runtime's configuration it is open", "class:gvisor:starts" in without, without)
    events = until(lambda: "no runtime for" in run("kubectl", "get", "events", "-o", "yaml", check=False), 60)
    reports = "runtimeHandlers" in run("kubectl", "get", "nodes", "-o", "yaml")
    want = {"class:kata:unknown-handler"} | ({"class:kata:handler"} if reports else set())
    expect("a handler no node has", want <= found and bool(events), f"nodes name their handlers: {reports}; {found}")
    refused = make({**file, "metadata": {"name": "x", "namespace": "default"},
                    "spec": {**file["spec"], "runtimeClassName": "absent"}}, check=False)  # fmt: skip
    expect("a class that is not there", 'RuntimeClass "absent" not found' in refused, refused[-300:])


if __name__ == "__main__":
    main()
    sys.exit(1 if BAD else 0)

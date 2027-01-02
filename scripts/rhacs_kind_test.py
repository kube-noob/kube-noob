#!/usr/bin/env python3
"""Hold what `rhacs enforce` writes, and what `rhacs runtime` reads, to a real cluster (G692, G728, G731).

On a throwaway cluster with Tetragon:

- **Admission policies.** Each policy of RHACS that can be carried over, and one for each criterion that they do not
  use, is bound with `Warn`. Made-up workloads are created with `--dry-run=server`. The warnings have to name the
  policies that `kube_noob.rhacs_engine` calls violated, and no other. What the API server finds wrong with the types of
  an expression is an error here.
- **Tracing policies.** Each one that can be written has to be taken by Tetragon. With `--action Deny` a program that a
  policy is about is killed in a pod, by a link, by its name and by its path, and is not killed in a namespace that the
  policy spares or on the node, and another program goes on.
- **Events.** The same policies without a kill, and one on files: Tetragon's export goes into `rhacs runtime`, which has
  to name what was done, in which workload, and nothing that was not.

Usage: python scripts/rhacs_kind_test.py --image kindest/node:...   (needs kind, kubectl, helm and Docker)
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import random
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import incidents_kind_test as sensor
import record_attacks as tape
import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, run

from kube_noob import rhacs_enforce, rhacs_image, rhacs_kill, rhacs_objects, rhacs_run
from kube_noob import rhacs_engine as eng

Obj = dict[str, Any]
R = random.Random(1)  # noqa: S311
SPARED = "openshift-machine-config-operator"
#: Criteria that no policy of RHACS's own asks for, or asks for in one way
MORE: dict[str, list[str]] = {
    "Container CPU Request": ["<= 0.1", "0"], "Container Memory Limit": ["> 100", "0"],
    "Liveness Probe Defined": ["false"], "Readiness Probe Defined": ["true"], "Seccomp Profile Type": ["UNCONFINED"],
    "AppArmor Profile": ["unconfined"], "Add Capabilities": ["NET_ADMIN"], "Environment Variable": ["RAW=PASS.*=.*"],
    "Image Registry": ["quay\\.io"], "Image Remote": ["library/.*"], "Image Tag": ["latest"],
    "Volume Type": ["hostpath"],
    "Volume Source": ["/etc.*"], "Volume Destination": ["/data"], "Service Account": ["robot"], "Replicas": ["> 2"],
    "Runtime Class": ["gvisor"], "Required Label": ["owner=.+"], "Disallowed Annotation": ["old=.*"],
    "Host Network": ["true"], "Container Name": ["side.*"], "Writable Mounted Volume": ["true"],
}  # fmt: skip


def policy(name: str, stage: str, sections: list[dict[str, list[str]]]) -> Obj:
    return {
        "id": name, "name": name, "policyVersion": "1.1", "severity": "LOW_SEVERITY", "categories": ["x"],
        "lifecycleStages": [stage], "eventSource": "DEPLOYMENT_EVENT" if stage == "RUNTIME" else "NOT_APPLICABLE",
        "policySections": [{"policyGroups": [{"fieldName": f, "values": [{"value": v} for v in vs]}
                                             for f, vs in s.items()]} for s in sections],
    }  # fmt: skip


def some(**of: list[Any]) -> Obj:
    return {k: R.choice(v) for k, v in of.items() if R.random() < 0.5}


def workload(n: int) -> Obj:
    """A workload that the API server takes."""
    boxes = []
    images = ["nginx", "nginx:1.27", "quay.io/a/b:latest", "redis:7", "nginx@sha256:" + "a" * 64, "ghcr.io/x/y:v1"]
    for i in range(R.choice([1, 1, 2])):
        box: Obj = {"name": f"{R.choice(['app', 'side'])}{i}", "image": R.choice(images)}
        context = some(privileged=[True, False], readOnlyRootFilesystem=[True, False], runAsUser=[0, 1000])
        if R.random() < 0.5:
            context["capabilities"] = some(add=[["NET_ADMIN"], ["SYS_ADMIN"], ["all"]], drop=[["ALL"], ["NET_RAW"]])
        if not context.get("privileged") and "SYS_ADMIN" not in str(context) and R.random() < 0.3:
            context["allowPrivilegeEscalation"] = False
        if R.random() < 0.3:
            context["seccompProfile"] = {"type": R.choice(["Unconfined", "RuntimeDefault"])}
        box |= {"securityContext": context} if context else {}
        asks = some(cpu=["100m", "0.5", 1, "2"], memory=["64Mi", "128M", "1Gi"])
        most = {k: "3Gi" if k == "memory" else 3 for k in asks}
        box["resources"] = R.choice([{}, {"requests": asks}, {"requests": asks, "limits": most}])
        box |= some(livenessProbe=[{"tcpSocket": {"port": 80}}, {"httpGet": {"path": "/", "port": "http"}}],
                    readinessProbe=[{"exec": {"command": ["true"]}}],
                    ports=[[{"containerPort": 22}], [{"containerPort": 80, "name": "http"}]],
                    env=[[{"name": "PASSWORD", "value": "x"}], [{"name": "A", "valueFrom": {"fieldRef": {
                        "fieldPath": "metadata.name"}}}]])  # fmt: skip
        boxes.append(box)
    sources: list[Obj] = [{"hostPath": {"path": p}} for p in ("/", "/etc", "/var/run/docker.sock", "/sys")]
    volumes = [{"name": "v0", **R.choice([*sources, {"emptyDir": {}}, {"configMap": {"name": "c"}}])}]
    if R.random() < 0.6:
        boxes[0]["volumeMounts"] = [{"name": "v0", "mountPath": R.choice(["/data", "/host"]), **some(readOnly=[True])}]
    spec = {"containers": boxes, "volumes": volumes,
            **some(hostPID=[True], hostIPC=[True], hostNetwork=[True], serviceAccountName=["robot"],
                   automountServiceAccountToken=[True, False], runtimeClassName=["gvisor"])}  # fmt: skip
    if spec.get("hostNetwork"):
        for box in boxes:
            for port in box.get("ports", []):
                port["hostPort"] = port["containerPort"]
        del boxes[1:]  # Two containers of one pod cannot have the same port of the node
    meta = {"name": f"w{n}", "namespace": R.choice(["shop", "default", "kube-system"]),
            **some(labels=[{"owner": "me"}, {"app": "x"}], annotations=[{"old": "1"}, {"owner": "a@b.c"}])}  # fmt: skip
    kind = R.choice(["Deployment", "DaemonSet", "Job", "CronJob", "Pod"])
    if kind == "Pod":
        return {"apiVersion": "v1", "kind": kind, "metadata": meta, "spec": spec}
    template = {"metadata": {"labels": {"app": "x"}}, "spec": spec}
    if kind in ("Job", "CronJob"):
        spec["restartPolicy"] = "Never"
        job = {"template": template}
        held = job if kind == "Job" else {"schedule": "0 0 * * *", "jobTemplate": {"spec": job}}
        return {"apiVersion": "batch/v1", "kind": kind, "metadata": meta, "spec": held}
    held = {"selector": {"matchLabels": {"app": "x"}}, "template": template}
    if kind == "Deployment":
        held |= some(replicas=[1, 3])
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": held}


def report(name: str, severity: str) -> str:
    """Trivy's report of an image with one hole that has a fix."""
    hole = {"VulnerabilityID": "CVE-2026-1", "PkgName": "a", "InstalledVersion": "1", "FixedVersion": "2", "Severity":
            severity}  # fmt: skip
    return json.dumps({
        "SchemaVersion": 2, "ArtifactName": name, "ArtifactType": "container_image",
        "CreatedAt": "2027-01-01T00:00:00Z",
        "Metadata": {"OS": {"Family": "debian", "Name": "12"}, "RepoTags": [name],
                     "RepoDigests": ["nginx@sha256:" + "a" * 64]},
        "Results": [{"Class": "os-pkgs", "Packages": [{"Name": "a", "Version": "1"}], "Vulnerabilities": [hole]}],
    })  # fmt: skip


def apply(*items: Obj) -> None:
    run(KUBECTL, "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": list(items)}))


def dry(o: Obj) -> tuple[Obj | None, set[str], str]:
    """The object as the API server has it, and the policies that warned."""
    import subprocess

    p = subprocess.run([KUBECTL, "create", "--dry-run=server", "-o", "json", "-f", "-"], input=json.dumps(o),
                       capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    said = set(re.findall(r"ValidatingAdmissionPolicy '(rhacs-[^']+)'", p.stderr))
    return (json.loads(p.stdout) if p.returncode == 0 else None), said, p.stderr


def admission(rounds: int) -> list[str]:
    now = dt.datetime.now(dt.UTC)
    raw = [*rhacs_run.bundled(), *(policy(f"more {f} {v}", "DEPLOY", [{f: [v]}]) for f, vs in MORE.items() for v in vs)]
    raw.append(policy("more scanned", "DEPLOY", [{"Fixed By": [".*"], "Severity": [">= IMPORTANT"]}]))
    held = [p for p in rhacs_run.read_policies(raw, every=True).held if "DEPLOY" in p.stages]
    facts = [rhacs_image.read(report("nginx:1.27", "HIGH"), "r", now)]
    done, left = rhacs_enforce.compile_all(held, action="Warn", facts=facts, spare=True)
    print(f"{len(done)} admission policies, {len(left)} not carried", flush=True)
    by = {p.name: p for p in held}
    problems, asked, warned = [], 0, 0
    objects = [workload(n) for n in range(rounds)]
    for at in range(0, len(done), 12):  # The API server cuts warnings off past 4096 letters
        part = done[at : at + 12]
        documents = [d for c in part for d in c.documents]
        apply(*documents)
        probe = policy_probe(part[-1], by[part[-1].policy], objects)
        end = time.monotonic() + 60
        while probe and time.monotonic() < end and part[-1].name not in dry(probe)[1]:
            time.sleep(1)
        time.sleep(3)
        for o in objects:
            made, said, error = dry(o)
            if made is None:
                if "not found" not in error and at == 0:
                    problems.append(f"a workload of this test was not taken: {error[-300:]}")
                continue
            made.pop("status", None)
            world = rhacs_objects.world([made])
            [w] = world.workloads
            for k in w.held["Containers"]:
                k["Image"] |= image_of(k["Image"], facts)
            want = set()
            for c in part if w.namespace != "kube-system" else ():  # Left alone, as Central leaves it
                p = by[c.policy]
                about = eng.applies(p, world.place(w), now)[0]
                if about and eng.decide(p, w.held, complete=True).word == eng.YES:
                    want.add(c.name)
            asked += len(part)
            warned += len(said)
            for name in sorted(want ^ said):
                word = "says nothing" if name in want else "warns"
                problems.append(
                    f"{name}: the API server {word}, and the engine does not agree: {json.dumps(made)[:700]}"
                )
        for c in part:
            status = (
                json.loads(run(KUBECTL, "get", "validatingadmissionpolicy", c.name, "-o", "json")).get("status") or {}
            )
            for x in (status.get("typeChecking") or {}).get("expressionWarnings") or []:
                problems.append(f"{c.name}: the API server on {x.get('fieldRef')}: {x.get('warning')[:400]}")
        run(KUBECTL, "delete", "--wait=false", "-f", "-", stdin=json.dumps(
            {"apiVersion": "v1", "kind": "List", "items": documents}))  # fmt: skip
        if len(problems) > 20:
            break
    print(f"asked {asked} times, warned {warned} times, {len(problems)} problems", flush=True)
    if not warned or warned * 2 > asked:
        problems.append("the workloads of this test do not tell the policies apart")
    return problems


def policy_probe(c: rhacs_enforce.Compiled, p: eng.Policy, objects: list[Obj]) -> Obj | None:
    """A workload that violates the policy, to know when the API server asks it."""
    for o in objects:
        w = rhacs_objects.world([o]).workloads[0]
        if w.namespace != "kube-system" and eng.decide(p, w.held, complete=True).word == eng.YES:
            return o
    return None


def image_of(image: Obj, facts: list[rhacs_image.Facts]) -> Obj:
    named = {"Id": image["Id"], "Name": image["Name"]}
    fit = [f for f in facts if (named["Id"] in f.digests if named["Id"] else named["Name"] in f.names)]
    return rhacs_image.of(fit[0], named) if fit else {}


def shell(ns: str, app: str, command: str) -> tuple[int, str]:
    import subprocess

    pod = sensor.pods(ns, app)[0]
    p = subprocess.run([KUBECTL, "-n", ns, "exec", pod, "--", "sh", "-c", command], capture_output=True, text=True,
                       timeout=60, check=False)  # fmt: skip
    return p.returncode, (p.stdout + p.stderr).strip()[-300:]


def loaded(names: set[str]) -> dict[str, str]:
    """The state of each tracing policy, by the agent's own word."""
    pod = run(KUBECTL, "-n", "kube-system", "get", "pods", "-l", "app.kubernetes.io/name=tetragon", "-o",
              "jsonpath={.items[0].metadata.name}")  # fmt: skip
    said = json.loads(run(KUBECTL, "-n", "kube-system", "exec", pod, "-c", "tetragon", "--", "tetra", "tracingpolicy",
                          "list", "-o", "json"))  # fmt: skip
    return {x["name"]: f"{x.get('state', '')} {x.get('error', '')}".strip()
            for x in said.get("policies", []) if x["name"] in names}  # fmt: skip


def tracing(action: str, more: list[Obj], only: tuple[str, ...] = ()) -> tuple[list[Obj], list[str]]:
    raw = [*rhacs_run.bundled(), *more]
    held = [p for p in rhacs_run.read_policies(raw, only=only, every=True).held if rhacs_kill.is_runtime(p)]
    done, left = rhacs_kill.compile_all(held, action=action, partly=True)
    documents = [d for c in done for d in c.documents]
    names = {d["metadata"]["name"] for d in documents}
    print(f"{len(done)} tracing policies, {len(left)} not carried", flush=True)
    apply(*documents)
    with contextlib.suppress(RuntimeError):
        sensor.until("the tracing policies", lambda: len(loaded(names)) == len(names) and not any(
            "LOADING" in x for x in loaded(names).values()), 120)  # fmt: skip
    got = loaded(names)
    bad = [f"Tetragon does not have {n}" for n in sorted(names - set(got))]
    bad += [f"Tetragon refuses {n}: {x[:500]}" for n, x in sorted(got.items()) if "ENABLED" not in x]
    return documents, bad


def kernel(home: Path) -> list[str]:
    problems = []
    documents, bad = tracing("Deny", [])
    problems += bad
    # One alone for what follows: others are about the same programs, and spare nobody
    run(KUBECTL, "delete", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": documents}))
    documents, bad = tracing("Deny", [], ("Linux User Add Execution",))
    problems += bad
    time.sleep(5)
    for how, command, killed in (
        ("by a link and its path", "/usr/sbin/adduser -h", True),
        ("by its name in the path", "adduser -h", True),
        ("in its own folder", "cd /usr/sbin && ./adduser -h", True),
        ("another program", "id", False),
        ("another program with the word in it", "echo adduser", False),
        (
            "a script that begins with another program",
            "printf '#!/bin/sh\\nexit 7\\n' > /tmp/s; chmod +x /tmp/s; /tmp/s",
            False,
        ),
    ):
        code, said = shell("shop", "box", f"{command}; echo ended $?")
        if ("ended 137" in said) is not killed:
            problems.append(f"{how}: `{command}` in a pod gave {code} {said!r}, killed was to be {killed}")
    code, said = shell(SPARED, "box", "adduser -h; echo ended $?")
    if "ended 137" in said:
        problems.append(f"a program was killed in {SPARED}, which the policy spares")
    node = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "sh", "-c", "useradd --help > /dev/null; echo ended $?")
    if "ended 137" in node:
        problems.append("a program of the node was killed")
    run(KUBECTL, "delete", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": documents}))

    files = policy("files", "RUNTIME", [{"File Path": ["/etc/passwd", "/root/**"]}])
    _, bad = tracing("Audit", [files])
    problems += bad
    time.sleep(5)
    what = {
        "write": "echo '#' >> /etc/passwd", "read": "cat /etc/group > /dev/null", "mode": "chmod 644 /etc/passwd",
        "create": "mkdir -p /root/a; echo x > /root/a/made", "rename": "mv /root/a/made /root/a/moved",
        "remove": "rm /root/a/moved", "host": "echo '#' >> /node/passwd", "program": "adduser -h",
    }  # fmt: skip
    for name, command in what.items():
        code, said = shell("shop", "box", command)
        print(f"{name}: {code} {said!r}", flush=True)
    time.sleep(10)
    lines = sensor.exported()
    events = home / "events.log"
    events.write_text("\n".join(lines) + "\n")
    ps = rhacs_run.read_policies([*rhacs_run.bundled(), files], only=["files", "Linux User Add*", "Linux Group Add*"],
                                 every=True)  # fmt: skip
    objects = json.loads(run(KUBECTL, "get", "deploy,pod,replicaset", "-A", "-o", "json"))["items"]
    got = rhacs_run.runtime(ps, objects, lines, None, complete=True)
    seen = {(x["policy"], x["about"], x.get("did", ""), x.get("file", "")) for x in got["results"]
            if x["result"] == "violated"}  # fmt: skip
    print("\n".join(map(str, sorted(seen))), flush=True)
    about = "Deployment/box in shop"
    want = {
        ("files", about, "OPEN", "/etc/passwd"), ("files", about, "PERMISSION_CHANGE", "/etc/passwd"),
        ("files", about, "CREATE", "/root/a/made"), ("files", about, "RENAME", "/root/a/made to /root/a/moved"),
        ("files", about, "UNLINK", "/root/a/moved"), ("files", about, "OPEN", "/node/passwd"),
        ("Linux User Add Execution", about, "", ""),
    }  # fmt: skip
    # The policy spares one workload of that namespace, and this is another: the kernel let it run, and it is told
    want.add(("Linux User Add Execution", f"Deployment/box in {SPARED}", "", ""))
    problems += [f"`rhacs runtime` does not tell of {x}" for x in sorted(want - seen)]
    problems += [
        f"`rhacs runtime` tells of {x}" for x in sorted(seen - want) if x[1] != about or x[0].startswith("Linux Group")
    ]
    if problems:
        print("\n".join(x for x in lines if '"process_kprobe"' in x)[:60_000], flush=True)
    return problems


def boxes() -> list[Obj]:
    made = []
    for ns in ("shop", SPARED):
        o = tape.deployment("box", ns)
        spec = o["spec"]["template"]["spec"]
        spec["containers"][0]["volumeMounts"] = [{"name": "etc", "mountPath": "/node"}]
        # A folder of the node that is the pod's to write in, called as the policy on files has it
        spec["volumes"] = [{"name": "etc", "hostPath": {"path": "/etc", "type": "Directory"}}]
        made.append(o)
    return made


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--rounds", type=int, default=60)
    parser.add_argument("--seed", type=int, default=1)
    a = parser.parse_args()
    R.seed(a.seed)
    home = Path(tempfile.mkdtemp(prefix="rhacs-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    problems: list[str] = []
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        apply(*({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in ("shop", SPARED)))
        apply({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "robot", "namespace": "shop"}},
              {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "robot", "namespace": "default"}},
              {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "robot", "namespace": "kube-system"}},
              {"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass", "metadata": {"name": "gvisor"}, "handler":
               "runsc"})  # fmt: skip
        problems += admission(a.rounds)
        run("helm", "install", "tetragon", *sensor.CHART, "-n", "kube-system")
        run(KUBECTL, "-n", "kube-system", "rollout", "status", "ds/tetragon", "--timeout=300s")
        sensor.until("the kind TracingPolicy", lambda: "tracingpolicies" in run(KUBECTL, "get", "crd", "-o", "name"))
        apply(*boxes())
        for ns in ("shop", SPARED):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        problems += kernel(home)
    finally:
        with contextlib.suppress(Exception):
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    for x in problems[:30]:
        print(f"::error title=rhacs::{x[:900]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

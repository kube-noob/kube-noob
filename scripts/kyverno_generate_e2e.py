#!/usr/bin/env python3
"""Hold `kube-noob policy materialize` and `policy cleanup` to a real API server, end to end (G658).

`scripts/kyverno_generate_parity.py` asks Kyverno's command line, which creates in a client that takes everything
and has no cluster. This asks the API server itself, through the commands as a user runs them:

- every file `-o` writes is created with `kubectl create` and must be taken as it is;
- `--check` over the files written says present and exits 0, and over the triggers alone says missing and exits 1;
- the same objects read back from the API server (with all it adds to them) are present, from files and with
  `--cluster-enabled`; a ConfigMap, whose data the read of a cluster masks, is not determined there (exit 5);
- a rule added to a default-deny, a changed quota, a changed label on a copy and a deleted resource are, read from
  the cluster: with additions, drifted, drifted and missing, each with exit 1;
- a namespace that is being deleted, a rule name that is no label value and a kind in `data` that is not
  `generate.kind` are Kyverno's error (exit 1), and the API server refuses each of them when it is tried;
- `policy cleanup --cluster-enabled` reads the label `cleanup.kyverno.io/ttl` on the objects it reads and says of
  the others that they were not read (exit 5), and `--no-ttl` leaves the label out of it.

Everything it creates is named `gen-e2e-*` and is deleted at the end, whatever happened. It writes to the cluster
with kubectl only; kube-noob itself reads.

Usage:
  KUBECONFIG=<a cluster to scribble in> python scripts/kyverno_generate_e2e.py --kubectl kubectl
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

RUN = "gen-e2e"
A, B, SRC, TERM = f"{RUN}-a", f"{RUN}-b", f"{RUN}-src", f"{RUN}-term"

TRIGGERS = f"""\
apiVersion: v1
kind: Namespace
metadata: {{name: {A}, labels: {{{RUN}: "on"}}, annotations: {{build: "08", flag: "y", version: "1e3"}}}}
---
apiVersion: v1
kind: Namespace
metadata: {{name: {B}, labels: {{{RUN}: "on"}}, annotations: {{build: "0o17", flag: "NO", version: "1_0"}}}}
"""
SOURCE = f"""\
apiVersion: v1
kind: ServiceAccount
metadata: {{name: base, namespace: {SRC}, labels: {{tier: copied}}}}
"""
MATCH = f"match: {{any: [{{resources: {{kinds: [Namespace], selector: {{matchLabels: {{{RUN}: 'on'}}}}}}}}]}}"
OPEN = f"""\
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {{name: {RUN}-open}}
spec:
  rules:
  - name: default-deny
    {MATCH}
    generate:
      apiVersion: networking.k8s.io/v1
      kind: NetworkPolicy
      name: default-deny
      namespace: "{{{{request.object.metadata.name}}}}"
      synchronize: true
      data:
        spec: {{podSelector: {{}}, policyTypes: [Ingress, Egress]}}
  - name: quota
    {MATCH}
    generate:
      apiVersion: v1
      kind: ResourceQuota
      name: quota
      namespace: "{{{{request.object.metadata.name}}}}"
      synchronize: true
      data:
        spec: {{hard: {{cpu: 1000m, memory: 1024Mi, pods: "10"}}}}
  - name: binding
    {MATCH}
    generate:
      apiVersion: rbac.authorization.k8s.io/v1
      kind: RoleBinding
      name: viewers
      namespace: "{{{{request.object.metadata.name}}}}"
      synchronize: true
      data:
        roleRef: {{kind: ClusterRole, name: view, apiGroup: rbac.authorization.k8s.io}}
        subjects: [{{kind: Group, name: "team-{{{{request.object.metadata.name}}}}"}}]
  - name: account
    {MATCH}
    generate:
      apiVersion: v1
      kind: ServiceAccount
      name: base
      namespace: "{{{{request.object.metadata.name}}}}"
      synchronize: true
      clone: {{namespace: {SRC}, name: base}}
"""
MAPS = f"""\
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {{name: {RUN}-maps}}
spec:
  rules:
  - name: settings
    {MATCH}
    generate:
      apiVersion: v1
      kind: ConfigMap
      name: settings
      namespace: "{{{{request.object.metadata.name}}}}"
      synchronize: true
      data:
        data: "{{{{request.object.metadata.annotations}}}}"
"""
REFUSED = f"""\
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {{name: {RUN}-refused}}
spec:
  rules:
  - name: add quota (team)
    match: {{any: [{{resources: {{kinds: [Namespace], names: [{A}]}}}}]}}
    generate:
      {{apiVersion: v1, kind: ConfigMap, name: named, namespace: {A}, data: {{data: {{k: v}}}}}}
  - name: wrong-kind
    match: {{any: [{{resources: {{kinds: [Namespace], names: [{A}]}}}}]}}
    generate:
      apiVersion: v1
      kind: ConfigMap
      name: svc
      namespace: {A}
      data: {{kind: Service, spec: {{ports: [{{port: 80}}]}}}}
  - name: terminating
    match: {{any: [{{resources: {{kinds: [Namespace], names: [{TERM}]}}}}]}}
    generate:
      {{apiVersion: v1, kind: ServiceAccount, name: late, namespace: {TERM}, data: {{}}}}
"""
SWEEP = f"""\
apiVersion: kyverno.io/v2
kind: CleanupPolicy
metadata: {{name: sweep, namespace: {A}}}
spec:
  schedule: "* * * * *"
  match: {{any: [{{resources: {{kinds: [ServiceAccount]}}}}]}}
  conditions: {{all: [{{key: "{{{{ target.metadata.name }}}}", operator: Equals, value: nobody}}]}}
"""


MASKS = f"""\
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {{name: {RUN}-masks}}
spec:
  rules:
  - name: one-argument
    match: {{any: [{{resources: {{kinds: [Deployment], namespaces: [{A}]}}}}]}}
    generate:
      apiVersion: v1
      kind: ConfigMap
      name: argument
      namespace: {A}
      data:
        data: {{v: "{{{{ request.object.spec.template.spec.containers[0].args[0] }}}}"}}
  - name: whole-containers
    match: {{any: [{{resources: {{kinds: [Deployment], namespaces: [{A}]}}}}]}}
    generate:
      apiVersion: v1
      kind: ConfigMap
      name: containers
      namespace: {A}
      data:
        data: {{v: "{{{{ to_string(request.object.spec.template.spec.containers) }}}}"}}
  - name: the-image
    match: {{any: [{{resources: {{kinds: [Deployment], namespaces: [{A}]}}}}]}}
    generate:
      apiVersion: v1
      kind: ConfigMap
      name: image
      namespace: {A}
      data:
        data: {{v: "{{{{ request.object.spec.template.spec.containers[0].image }}}}"}}
"""
WORKLOAD = f"""\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {A}}}
spec:
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      containers:
      - name: c
        image: nginx:1.27
        args: ["--password=gen-e2e-planted-argument"]
        env: [{{name: DB_PASSWORD, value: gen-e2e-planted-variable}}, {{name: PLAIN, value: visible}}]
"""


class Run:
    def __init__(self, kubectl: str, work: Path) -> None:
        self.kubectl, self.work = kubectl, work
        self.passed = 0
        self.failed: list[str] = []

    def k(self, *args: str, text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        run = subprocess.run([self.kubectl, *args], input=text, capture_output=True, text=True, timeout=120,
                             check=False)  # fmt: skip
        if check and run.returncode != 0:
            raise SystemExit(f"kubectl {' '.join(args)}: {run.stderr.strip()[:400]}")
        return run

    def noob(self, *args: str) -> tuple[int, dict[str, Any], str]:
        """The command as a user runs it: exit code, the JSON it prints, and what it said beside."""
        run = subprocess.run([sys.executable, "-m", "kube_noob.cli", "--format", "json", "policy", *args],
                             capture_output=True, text=True, timeout=300, check=False, cwd=self.work)  # fmt: skip
        try:
            said = json.loads(run.stdout)
        except ValueError:
            said = {}
        return run.returncode, said, run.stdout[-300:] + run.stderr[-600:]

    def hold(self, what: str, ok: bool, shown: object = "") -> None:
        if ok:
            self.passed += 1
            print(f"ok      {what}")
        else:
            self.failed.append(what)
            print(f"FAILED  {what}: {str(shown)[:900]}")

    def states(self, said: dict[str, Any]) -> dict[str, str]:
        return {f"{r['kind']}/{r['namespace']}/{r['name']}": r["state"] for r in said.get("resources", [])}

    def clean(self) -> None:
        for space in (A, B, SRC, TERM):
            for kind in ("deployment", "networkpolicy", "resourcequota", "rolebinding", "serviceaccount", "configmap"):
                self.k("delete", kind, "--all", "-n", space, "--ignore-not-found", "--wait=false", check=False)
            self.k("delete", "namespace", space, "--ignore-not-found", "--wait=false", check=False)
            # Where no controller ends a namespace (an API server alone), its finalizer is taken off here.
            got = self.k("get", "namespace", space, "-o", "json", check=False)
            if got.returncode == 0:
                held = json.loads(got.stdout)
                held["spec"]["finalizers"] = []
                self.k("replace", "--raw", f"/api/v1/namespaces/{space}/finalize", "-f", "-", text=json.dumps(held),
                       check=False)  # fmt: skip


def scenario(run: Run) -> None:
    work = run.work
    for name, text in (("r.yaml", TRIGGERS), ("open.yaml", OPEN), ("maps.yaml", MAPS), ("refused.yaml", REFUSED),
                       ("sweep.yaml", SWEEP), ("src.yaml", SOURCE)):  # fmt: skip
        (work / name).write_text(text, encoding="utf-8")
    (work / "both").mkdir()
    for name in ("open.yaml", "maps.yaml"):
        (work / "both" / name).write_text((work / name).read_text(encoding="utf-8"), encoding="utf-8")
    run.k("create", "-f", str(work / "r.yaml"))
    for space in (SRC, TERM):
        run.k("create", "namespace", space)
    run.k("create", "-f", str(work / "src.yaml"))
    # The triggers as the API server holds them, and the source of the copy: the files of the first half.
    stored = run.k("get", "namespace", A, B, "-o", "yaml").stdout
    (work / "stored.yaml").write_text(stored, encoding="utf-8")
    source = run.k("get", "serviceaccount", "base", "-n", SRC, "-o", "yaml").stdout
    (work / "source.yaml").write_text(source, encoding="utf-8")

    # 1. From files: what -o writes is what the API server takes.
    code, said, more = run.noob("materialize", "-p", "both", "-f", "stored.yaml", "-f", "source.yaml", "-o", "out")
    run.hold("files: ten resources are generated, exit 0", code == 0 and said["summary"]["objects"] == 10, more)
    files = sorted(str(p) for p in (work / "out").rglob("*.yaml"))
    run.hold("files: -o writes ten files", len(files) == 10, files)
    code, said, more = run.noob("materialize", "-p", "both", "-f", "stored.yaml", "-f", "source.yaml", "--check")
    run.hold("files: with the triggers alone all ten are missing, exit 1",
             code == 1 and said["summary"]["missing"] == 10, more)  # fmt: skip
    code, said, more = run.noob("materialize", "-p", "both", "-f", "stored.yaml", "-f", "source.yaml", "-f", "out",
                                "--check")  # fmt: skip
    run.hold("files: with the files written all ten are present, exit 0",
             code == 0 and said["summary"]["present"] == 10, more)  # fmt: skip
    refused = [f for f in files if run.k("create", "-f", f, check=False).returncode != 0]
    run.hold("the API server takes every file written, as it is", not refused, refused)
    for space, texts in ((A, {"build": "08", "flag": "y", "version": "1e3"}),
                               (B, {"build": "0o17", "flag": "NO", "version": "1_0"})):  # fmt: skip
        held = json.loads(run.k("get", "configmap", "settings", "-n", space, "-o", "json").stdout)["data"]
        run.hold(f"the ConfigMap in {space} holds the texts of the trigger, not numbers or truth values",
                 held == texts, held)  # fmt: skip

    # 2. What the API server made of them, read back as files: nothing it added counts as an addition.
    kinds = "networkpolicy,resourcequota,rolebinding,serviceaccount,configmap"
    back = "".join(run.k("get", kinds, "-n", space, "-o", "yaml").stdout + "---\n" for space in (A, B))
    (work / "back.yaml").write_text(back, encoding="utf-8")
    code, said, more = run.noob("materialize", "-p", "both", "-f", "stored.yaml", "-f", "source.yaml", "-f",
                                "back.yaml", "--check")  # fmt: skip
    run.hold("files of what the API server holds: all ten present, exit 0",
             code == 0 and said["summary"]["present"] == 10, (run.states(said), more))  # fmt: skip

    # 3. Read from the cluster.
    code, said, more = run.noob("--cluster-enabled", "materialize", "-p", "open.yaml", "--check")
    run.hold("cluster: the eight that are no ConfigMap are present, exit 0",
             code == 0 and said["summary"]["present"] == 8, (run.states(said), more))  # fmt: skip
    code, said, more = run.noob("--cluster-enabled", "materialize", "-p", "maps.yaml", "--check")
    states = run.states(said)
    run.hold("cluster: a ConfigMap is there and not compared: not determined, exit 5",
             code == 5 and set(states.values()) == {"notDetermined"} and len(states) == 2, (states, more))  # fmt: skip

    # 4. Four changes, each of which Kyverno's synchronize would have undone.
    run.k("patch", "networkpolicy", "default-deny", "-n", A, "--type=merge", "-p", '{"spec":{"ingress":[{}]}}')
    run.k("patch", "resourcequota", "quota", "-n", B, "--type=merge", "-p", '{"spec":{"hard":{"pods":"11"}}}')
    run.k("label", "serviceaccount", "base", "-n", B, "tier=changed", "--overwrite")
    run.k("delete", "rolebinding", "viewers", "-n", A)
    code, said, more = run.noob("--cluster-enabled", "materialize", "-p", "open.yaml", "--check")
    states = run.states(said)
    wanted = {f"NetworkPolicy/{A}/default-deny": "additions", f"ResourceQuota/{B}/quota": "drifted",
              f"ServiceAccount/{B}/base": "drifted", f"RoleBinding/{A}/viewers": "missing"}  # fmt: skip
    for name, state in wanted.items():
        run.hold(f"cluster: {name} is {state}", states.get(name) == state, states.get(name))
    others = {n: s for n, s in states.items() if n not in wanted}
    run.hold("cluster: the other four are still present, and the exit is 1",
             code == 1 and len(others) == 4 and set(others.values()) == {"present"}, (others, code, more))  # fmt: skip

    # 5. What the API server would not take is Kyverno's error, and the API server is asked too.
    run.k("delete", "namespace", TERM, "--wait=false")
    code, said, more = run.noob("--cluster-enabled", "materialize", "-p", "refused.yaml")
    reasons = {t["rule"]: (t["outcome"], t["reason"]) for t in said.get("triggers", [])}
    run.hold(
        "cluster: three rules whose resource the API server refuses are errors, exit 1",
        code == 1 and len(reasons) == 3 and {o for o, _ in reasons.values()} == {"error"},
        (reasons, more),
    )
    label = {"apiVersion": "v1", "kind": "ConfigMap",
             "metadata": {"name": "named", "namespace": A,
                          "labels": {"generate.kyverno.io/rule-name": "add quota (team)"}}}  # fmt: skip
    wrong = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc", "namespace": A},
             "spec": {"ports": [{"port": 80}]}}  # fmt: skip
    late = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "late", "namespace": TERM}}
    said_no = [
        run.k("create", "-f", "-", text=json.dumps(label), check=False).returncode != 0,
        run.k("create", "--raw", f"/api/v1/namespaces/{A}/configmaps", "-f", "-", text=json.dumps(wrong),
              check=False).returncode != 0,
        run.k("create", "-f", "-", text=json.dumps(late), check=False).returncode != 0,
    ]  # fmt: skip
    run.hold("the API server refuses each of the three", all(said_no), said_no)

    # 6. Cleanup: the label is read on what the policies read, and the rest is said not to be read.
    run.k("label", "serviceaccount", "base", "-n", A, "cleanup.kyverno.io/ttl=1s")
    code, said, more = run.noob("--cluster-enabled", "cleanup", "-p", "sweep.yaml")
    outcomes = {(o["object"], o["outcome"]) for o in said.get("objects", [])}
    run.hold("cleanup, cluster: the ServiceAccount past its ttl would be deleted",
             (f"ServiceAccount/{A}/base", "delete") in outcomes, (outcomes, more))  # fmt: skip
    run.hold("cleanup, cluster: kinds that were not read for the label are not determined, exit 5",
             code == 5 and said["summary"]["notDetermined"] >= 1, (said.get("summary"), more))  # fmt: skip
    code, said, more = run.noob("--cluster-enabled", "cleanup", "-p", "sweep.yaml", "--no-ttl")
    run.hold("cleanup, cluster, --no-ttl: the policy alone, nothing to delete, exit 0",
             code == 0 and said["summary"]["wouldDelete"] == 0, (said.get("summary"), more))  # fmt: skip
    still = run.k("get", "serviceaccount", "base", "-n", A, "-o", "name", check=False)
    run.hold("cleanup deleted nothing", still.returncode == 0, still.stderr)

    # 7. What the read of a cluster masks is no value: the rule that reads it is not determined.
    (work / "masks.yaml").write_text(MASKS, encoding="utf-8")
    run.k("create", "-f", "-", text=WORKLOAD)
    code, said, more = run.noob("--cluster-enabled", "materialize", "-p", "masks.yaml")
    by_rule = {t["rule"]: t["outcome"] for t in said.get("triggers", [])}
    run.hold("cluster: a masked argument, and a list with a masked value inside, are not determined, exit 5",
             code == 5 and by_rule == {"one-argument": "refused", "whole-containers": "refused",
                                       "the-image": "generated"}, (by_rule, more))  # fmt: skip
    told = json.dumps(said) + more
    run.hold("cluster: no mask and no masked value is written out",
             "planted" not in told and "***" not in json.dumps(said.get("resources", "")), told[-600:])  # fmt: skip


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--kubectl", default="kubectl")
    args = ap.parse_args()
    if not os.environ.get("KUBECONFIG"):
        ap.error("set KUBECONFIG to the cluster to try this in: it creates and deletes namespaces named gen-e2e-*")
    with tempfile.TemporaryDirectory() as tmp:
        run = Run(args.kubectl, Path(tmp))
        run.clean()
        try:
            scenario(run)
        finally:
            run.clean()
    print(f"{run.passed} held, {len(run.failed)} failed")
    if run.failed or not run.passed:
        print("FAILED")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

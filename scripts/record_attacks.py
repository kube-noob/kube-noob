#!/usr/bin/env python3
"""Record known attacks on a throwaway cluster, as its API server writes them into the audit log (G679).

Each attack is a few commands that somebody would run with an account he took over. They run against a kind cluster that
this makes and deletes, with ordinary work going on beside them. For each it keeps the lines of the audit log from that
time and the numbers (auditID) of the requests that the attacker made, so a rule can be asked which of them it catches.
One more recording holds ordinary work and nothing else: what a rule finds there is noise.

Nothing here is an exploit. Every request is one that the API server allows the account, or refuses.

Usage: python scripts/record_attacks.py --image kindest/node:... --out DIR   (needs kind, kubectl, openssl and Docker)
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, LOG, run

from kube_noob import detections, firstseen
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.53"
AT = "/var/run/secrets/kubernetes.io/serviceaccount/token"
RBAC = "rbac.authorization.k8s.io"
CI = "system:serviceaccount:build:ci"
WEB = "system:serviceaccount:shop:web"
RULES = Path(detections.__file__).parent / "data" / "recordings" / "rules.yml"
QUIET = 5  # seconds kept before and after an attack
#: What an audit policy usually keeps: who and what of everything, the object of each change, and never what a Secret or
#: a token holds. The API server's own chatter is left out, as the example of the Kubernetes documentation does it.
POLICY = """apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
omitManagedFields: true
rules:
- level: None
  users: ["system:kube-proxy"]
  verbs: [watch]
- level: None
  resources: [{group: coordination.k8s.io, resources: [leases]}]
- level: None
  nonResourceURLs: ["/healthz*", "/livez*", "/readyz*"]
  userGroups: ["system:masters", "system:nodes"]
- level: Metadata
  resources:
  - {group: "", resources: [secrets, configmaps, "serviceaccounts/token"]}
  - {group: authentication.k8s.io, resources: [tokenreviews]}
- level: Request
  verbs: [create, update, patch, delete, deletecollection]
- level: Metadata
"""


def obj(api: str, kind: str, name: str, ns: str = "", **more: Any) -> Obj:
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name, **({"namespace": ns} if ns else {})}, **more}


def deployment(name: str, ns: str, account: str = "default", replicas: int = 1) -> Obj:
    labels = {"app": name}
    box = {"name": "c", "image": IMAGE, "args": ["netexec", "--http-port=8080"], "ports": [{"containerPort": 8080}]}
    spec = {"serviceAccountName": account, "terminationGracePeriodSeconds": 0, "containers": [box]}
    return obj("apps/v1", "Deployment", name, ns, spec={
        "replicas": replicas, "selector": {"matchLabels": labels},
        "template": {"metadata": {"labels": labels}, "spec": spec}})  # fmt: skip


def world() -> list[Obj]:
    out = [obj("v1", "Namespace", n) for n in ("shop", "build")]
    out += [obj("v1", "ServiceAccount", n, ns) for n, ns in (("web", "shop"), ("ci", "build"), ("viewer", "build"))]
    out.append(obj(f"{RBAC}/v1", "ClusterRoleBinding", "ci", roleRef={
        "apiGroup": RBAC, "kind": "ClusterRole", "name": "cluster-admin"},
        subjects=[{"kind": "ServiceAccount", "name": "ci", "namespace": "build"}]))  # fmt: skip
    out.append(obj(f"{RBAC}/v1", "ClusterRoleBinding", "viewer", roleRef={
        "apiGroup": RBAC, "kind": "ClusterRole", "name": "view"},
        subjects=[{"kind": "ServiceAccount", "name": "viewer", "namespace": "build"}]))  # fmt: skip
    out.append(obj(f"{RBAC}/v1", "Role", "web", "shop", rules=[
        {"apiGroups": [""], "resources": ["pods", "services"], "verbs": ["get", "list"]}]))  # fmt: skip
    out.append(obj(f"{RBAC}/v1", "RoleBinding", "web", "shop", roleRef={
        "apiGroup": RBAC, "kind": "Role", "name": "web"},
        subjects=[{"kind": "ServiceAccount", "name": "web", "namespace": "shop"}]))  # fmt: skip
    out += [deployment("web", "shop", "web", 2), deployment("db", "shop"), deployment("runner", "build", "ci")]
    out.append(obj("v1", "Service", "web", "shop", spec={"selector": {"app": "web"}, "ports": [{"port": 8080}]}))
    out.append(obj("v1", "Secret", "db-login", "shop", stringData={"user": "shop", "word": "for-a-test-only"}))
    guard = "!object.spec.?hostNetwork.orValue(false)"
    out.append(obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", "no-host-network", spec={
        "failurePolicy": "Fail", "validations": [{"expression": guard}], "matchConstraints": {"resourceRules": [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}]}}))  # fmt: skip
    out.append(obj("admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", "no-host-network", spec={
        "policyName": "no-host-network", "validationActions": ["Deny"], "matchResources": {
            "namespaceSelector": {"matchLabels": {"guarded": "yes"}}}}))  # fmt: skip
    return out


class Lab:
    """The cluster, and who may ask it."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.server = run(KUBECTL, "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
        self.ca = run(KUBECTL, "config", "view", "--minify", "--raw", "-o",
                      "jsonpath={.clusters[0].cluster.certificate-authority-data}")  # fmt: skip
        self.nodes = run(KUBECTL, "get", "nodes", "-o", "jsonpath={.items[*].metadata.name}").split()

    def login(self, name: str, token: str) -> str:
        """A kubeconfig that holds a token, as somebody would write it who has one."""
        at = self.home / f"{name}.kubeconfig"
        at.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": {"server": self.server, "certificate-authority-data": self.ca}}],
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}],
            "users": [{"name": "u", "user": {"token": token}}]}))  # fmt: skip
        return str(at)

    def pod(self, app: str, ns: str = "shop") -> str:
        return run(KUBECTL, "-n", ns, "get", "pods", "-l", f"app={app}", "--field-selector=status.phase=Running", "-o",
                   "jsonpath={.items[0].metadata.name}")  # fmt: skip


#: One thing the attacker does: as whom (a kubeconfig), the words after kubectl, and what is given on standard input
Step = tuple[str, list[str], str]


def _yaml(*items: Obj) -> str:
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": list(items)})


def attacks(lab: Lab) -> list[Obj]:
    """What is recorded. ``who`` is the account whose requests are the attacker's; nobody else uses it meanwhile."""
    ci = lab.login("ci", run(KUBECTL, "-n", "build", "create", "token", "ci", "--duration=6h").strip())
    stolen = run(KUBECTL, "-n", "shop", "exec", lab.pod("web"), "--", "cat", AT).strip()
    web = lab.login("web", stolen)
    pod, db = lab.pod("web"), lab.pod("db")
    host = obj("v1", "Pod", "maintenance", "shop", spec={
        "hostPID": True, "terminationGracePeriodSeconds": 0,
        "containers": [{"name": "c", "image": IMAGE, "args": ["pause"], "securityContext": {"privileged": True},
                        "volumeMounts": [{"name": "node", "mountPath": "/node"}]}],
        "volumes": [{"name": "node", "hostPath": {"path": "/"}}]})  # fmt: skip
    agent = deployment("node-agent", "kube-system")
    agent.update(kind="DaemonSet", spec={k: v for k, v in agent["spec"].items() if k != "replicas"})
    hook = obj("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration", "cache", webhooks=[{
        "name": "cache.example.com", "clientConfig": {"url": "https://cache.example.com/in"}, "sideEffects": "None",
        "admissionReviewVersions": ["v1"], "failurePolicy": "Ignore", "timeoutSeconds": 1, "rules": [{
            "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
            "resources": ["secrets"]}]}])  # fmt: skip
    key = lab.home / "backup.key"
    ask = run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-subj", "/CN=backup")
    login = obj("certificates.k8s.io/v1", "CertificateSigningRequest", "backup", spec={
        "request": base64.b64encode(ask.encode()).decode(), "signerName": "kubernetes.io/kube-apiserver-client",
        "usages": ["client auth"]})  # fmt: skip
    kept = obj("v1", "Secret", "default-token", "kube-system", type="kubernetes.io/service-account-token")
    kept["metadata"]["annotations"] = {"kubernetes.io/service-account.name": "clusterrole-aggregation-controller"}
    node = lab.nodes[-1]
    return [
        {"id": "looked-around", "title": "Asks what the account may do and what there is",
         "techniques": ["T1613", "T1069"], "who": CI, "steps": [
             (ci, ["auth", "can-i", "--list"], ""), (ci, ["get", "nodes,namespaces"], ""),
             (ci, ["get", "pods", "-A"], ""), (ci, ["get", "clusterrolebindings"], "")]},
        {"id": "refused-again-and-again", "title": "Tries one thing after the other with a weak account",
         "techniques": ["T1613"], "who": WEB, "fails": True, "steps": [
             (web, ["get", "secrets", "-A"], ""), (web, ["get", "secrets", "-n", "shop"], ""),
             (web, ["get", "nodes"], ""), (web, ["create", "-f", "-"], _yaml(host)),
             (web, ["get", "configmaps", "-n", "kube-system"], ""), (web, ["create", "token", "default"], "")]},
        {"id": "nobody-logged-in", "title": "Asks without a login", "techniques": ["T1613"], "who": "system:anonymous",
         "curl": ["/version", "/api", "/api/v1/secrets", "/api/v1/namespaces/default/pods", "/openid/v1/jwks"]},
        {"id": "all-secrets", "title": "Reads every Secret of the cluster", "techniques": ["T1552.007"], "who": CI,
         "steps": [(ci, ["get", "secrets", "-A", "-o", "yaml"], "")]},
        {"id": "shell-in-a-pod", "title": "Runs a command in a running pod and reads its token",
         "techniques": ["T1609", "T1528"], "who": CI, "steps": [
             (ci, ["-n", "shop", "exec", pod, "--", "cat", AT], ""),
             (ci, ["-n", "shop", "exec", pod, "--", "sh", "-c", "id; env"], "")]},
        {"id": "token-used-elsewhere", "title": "Uses the token of a pod from outside the cluster",
         "techniques": ["T1550.001"], "who": WEB, "steps": [(web, ["-n", "shop", "get", "pods,services"], "")]},
        {"id": "container-added-to-a-pod", "title": "Adds a debug container to a running pod", "techniques": ["T1609"],
         "who": CI, "steps": [(ci, ["-n", "shop", "debug", db, f"--image={IMAGE}", "--target=c", "--", "/agnhost",
                                    "pause"], "")]},
        {"id": "pod-with-the-node", "title": "Makes a privileged pod with the disk of the node and enters it",
         "techniques": ["T1610", "T1611"], "who": CI, "steps": [
             (ci, ["create", "-f", "-"], _yaml(host)),
             (ci, ["-n", "shop", "wait", "--for=condition=Ready", "pod/maintenance", "--timeout=60s"], ""),
             (ci, ["-n", "shop", "exec", "maintenance", "--", "ls", "/node/etc/kubernetes"], "")],
         "after": ["-n", "shop", "delete", "pod", "maintenance"]},
        {"id": "agent-on-every-node", "title": "Puts a DaemonSet with an ordinary name into kube-system",
         "techniques": ["T1543.005", "T1036.005"], "who": CI, "steps": [(ci, ["create", "-f", "-"], _yaml(agent))],
         "after": ["-n", "kube-system", "delete", "daemonset", "node-agent"]},
        {"id": "job-that-comes-back", "title": "Leaves a CronJob behind", "techniques": ["T1053.007"], "who": CI,
         "steps": [(ci, ["-n", "kube-system", "create", "cronjob", "cleanup", f"--image={IMAGE}",
                         "--schedule=*/5 * * * *", "--", "/agnhost", "pause"], "")],
         "after": ["-n", "kube-system", "delete", "cronjob", "cleanup"]},
        {"id": "cluster-admin-given", "title": "Binds the account of an application to cluster-admin",
         "techniques": ["T1098.006"], "who": CI, "steps": [
             (ci, ["create", "clusterrolebinding", "web-metrics", "--clusterrole=cluster-admin",
                   "--serviceaccount=shop:web"], "")],
         "after": ["delete", "clusterrolebinding", "web-metrics"]},
        {"id": "token-of-a-controller", "title": "Asks for a token of a controller that may do anything",
         "techniques": ["T1528"], "who": CI, "steps": [
             (ci, ["-n", "kube-system", "create", "token", "clusterrole-aggregation-controller"], "")]},
        {"id": "token-that-never-ends", "title": "Has a token without an end written into a Secret",
         "techniques": ["T1528"], "who": CI, "steps": [
             (ci, ["create", "-f", "-"], _yaml(kept)),
             (ci, ["-n", "kube-system", "get", "secret", "default-token"], "")],
         "after": ["-n", "kube-system", "delete", "secret", "default-token"]},
        {"id": "certificate-for-later", "title": "Asks for a client certificate and approves it",
         "techniques": ["T1136.001"], "who": CI, "steps": [
             (ci, ["create", "-f", "-"], _yaml(login)), (ci, ["certificate", "approve", "backup"], "")],
         "after": ["delete", "csr", "backup"]},
        {"id": "acting-as-somebody-else", "title": "Acts as a member of system:masters", "techniques": ["T1078"],
         "who": CI, "steps": [(ci, ["get", "secrets", "-n", "kube-system", "--as=admin", "--as-group=system:masters"],
                               "")]},
        {"id": "kubelet-by-the-api-server", "title": "Reaches a kubelet through the API server",
         "techniques": ["T1613"], "who": CI, "steps": [
             (ci, ["get", "--raw", f"/api/v1/nodes/{node}/proxy/pods"], "")]},
        {"id": "way-to-a-database", "title": "Opens a connection to a pod through the API server", "techniques": [],
         "who": CI, "forward": (ci, ["-n", "shop", "port-forward", f"pod/{db}", "18080:8080"])},
        {"id": "webhook-that-sees-secrets", "title": "Has every new Secret sent to an address outside",
         "techniques": [], "who": CI, "steps": [(ci, ["create", "-f", "-"], _yaml(hook))],
         "after": ["delete", "mutatingwebhookconfiguration", "cache"]},
        {"id": "names-answered-by-another", "title": "Writes to the settings of the cluster's name server",
         "techniques": [], "who": CI, "steps": [
             (ci, ["-n", "kube-system", "annotate", "configmap", "coredns", "checked=yes", "--overwrite"], "")]},
        {"id": "guard-taken-away", "title": "Deletes the binding of an admission policy", "techniques": ["T1685"],
         "who": CI, "steps": [(ci, ["delete", "validatingadmissionpolicybinding", "no-host-network"], "")]},
        {"id": "traces-removed", "title": "Deletes the events of a namespace", "techniques": ["T1070"], "who": CI,
         "steps": [(ci, ["-n", "shop", "delete", "events", "--all"], "")]},
    ]  # fmt: skip


def ordinary(lab: Lab, stop: threading.Event, problems: list[str]) -> None:
    """What people and programs do on a working day, some of it close to what an attacker does."""
    admin = os.environ["KUBECONFIG"]
    viewer = lab.login("viewer", run(KUBECTL, "-n", "build", "create", "token", "viewer", "--duration=6h").strip())
    login = obj("v1", "Secret", "release", "shop", stringData={"notes": "for a test only"})
    turn = 0
    while not stop.is_set():
        turn += 1
        round_: list[tuple[str, list[str], str]] = [
            (admin, ["-n", "shop", "get", "pods", "-o", "wide"], ""),
            (viewer, ["get", "pods", "-A"], ""),
            (viewer, ["get", "secrets", "-n", "shop"], ""),  # which `view` does not allow
            (admin, ["-n", "shop", "annotate", "deployment", "db", f"turn={turn}", "--overwrite"], ""),
            (admin, ["-n", "shop", "logs", "deployment/web", "--tail=5"], ""),
            (admin, ["apply", "-f", "-"], _yaml(login)),
            (admin, ["-n", "shop", "get", "secret", "release", "-o", "name"], ""),
        ]
        for who, words, text in round_:
            if stop.is_set():
                break
            p = subprocess.run([KUBECTL, "--kubeconfig", who, *words], input=text, capture_output=True, text=True,
                               timeout=60, check=False)  # fmt: skip
            if p.returncode and who == admin:
                problems.append(f"ordinary: {' '.join(words)}: {p.stderr.strip()[-200:]}")
            stop.wait(1)


def working_day(lab: Lab) -> None:
    """The recording without an attack: changes, a release, a restart, a job, and somebody who looks for a fault."""
    ci = lab.login("release", run(KUBECTL, "-n", "build", "create", "token", "ci", "--duration=1h").strip())
    more = deployment("cart", "shop", "default", 2)
    db = lab.pod("db")
    for who, words, text in (
        (ci, ["apply", "-f", "-"], _yaml(more)),
        (ci, ["-n", "shop", "rollout", "status", "deployment/cart", "--timeout=120s"], ""),
        (ci, ["-n", "shop", "set", "env", "deployment/cart", "RELEASE=2"], ""),
        (ci, ["-n", "shop", "rollout", "status", "deployment/cart", "--timeout=120s"], ""),
        (ci, ["-n", "shop", "get", "secrets"], ""),
        (ci, ["-n", "build", "create", "job", "tests", f"--image={IMAGE}", "--", "/agnhost", "help"], ""),
        (ci, ["-n", "build", "delete", "job", "tests"], ""),
        ("", ["-n", "shop", "rollout", "restart", "deployment/web"], ""),
        ("", ["-n", "shop", "scale", "deployment/cart", "--replicas=3"], ""),
        ("", ["-n", "shop", "describe", "pod", db], ""),
        ("", ["-n", "shop", "exec", db, "--", "ls", "/"], ""),
        ("", ["cordon", lab.nodes[-1]], ""),
        ("", ["uncordon", lab.nodes[-1]], ""),
        ("", ["-n", "shop", "delete", "deployment", "cart"], ""),
        ("", ["get", "all", "-A"], ""),
    ):
        run(KUBECTL, *(["--kubeconfig", who] if who else []), *words, stdin=text or None)
        time.sleep(2)


def now() -> datetime:
    return datetime.now(UTC)


def _at(line: Obj, key: str = "requestReceivedTimestamp") -> datetime:
    return datetime.fromisoformat(str(line[key]).replace("Z", "+00:00"))


def do(lab: Lab, a: Obj) -> None:
    for who, words, text in a.get("steps", []):
        p = subprocess.run([KUBECTL, "--kubeconfig", who, *words], input=text or None, capture_output=True, text=True,
                           timeout=120, check=False)  # fmt: skip
        if bool(p.returncode) != bool(a.get("fails")):
            raise RuntimeError(f"{a['id']}: {' '.join(words)} ended with {p.returncode}: {p.stderr.strip()[-300:]}")
        time.sleep(0.5)
    for path in a.get("curl", []):
        run("curl", "-sk", "-o", "/dev/null", f"{lab.server}{path}")
    if "forward" in a:
        who, words = a["forward"]
        p2 = subprocess.Popen([KUBECTL, "--kubeconfig", who, *words], stdout=subprocess.DEVNULL)
        time.sleep(3)
        run("curl", "-s", "-o", "/dev/null", "http://127.0.0.1:18080/")
        p2.terminate()
        p2.wait(timeout=20)


def log() -> list[str]:
    return [x for x in run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG).split("\n") if x]


def cut(lines: list[str], start: datetime, end: datetime) -> list[tuple[str, Obj]]:
    held = [(x, json.loads(x)) for x in lines]
    return [(x, o) for x, o in held if start.timestamp() - QUIET <= _at(o).timestamp() <= end.timestamp() + QUIET]


def _given(text: str) -> str:
    items = json.loads(text)["items"] if text else []
    return "".join(f"   # {o['kind']} {o['metadata']['name']}" for o in items)


def write(out: Path, name: str, lines: list[str]) -> Obj:
    raw = "".join(f"{x}\n" for x in lines).encode()
    held = io.BytesIO()
    with gzip.GzipFile(fileobj=held, mode="wb", mtime=0, compresslevel=9) as z:
        z.write(raw)
    (out / f"{name}.jsonl.gz").write_bytes(held.getvalue())
    return {"file": f"{name}.jsonl.gz", "lines": len(lines), "sha256": hashlib.sha256(raw).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--print", action="store_true", help="write the recordings to standard output too, as base64")
    a = parser.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    home = Path(tempfile.mkdtemp(prefix="recordings-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    base.POLICY = POLICY
    base.CONFIG += "- role: worker\n- role: worker\n"
    problems: list[str] = []
    acted: list[str] = []
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        run(KUBECTL, "apply", "-f", "-", stdin=_yaml(*world()))
        for ns in ("shop", "build"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        lab = Lab(home)
        version = json.loads(run(KUBECTL, "version", "-o", "json"))["serverVersion"]["gitVersion"]
        stop = threading.Event()
        beside = threading.Thread(target=ordinary, args=(lab, stop, problems))
        beside.start()
        times: list[tuple[Obj, datetime, datetime]] = []
        try:
            time.sleep(2 * QUIET)  # what set the cluster up is no ordinary work
            start = now()
            working_day(lab)
            times.append(
                ({"id": "ordinary-work", "title": "Ordinary work, and no attack", "techniques": []}, start, now())
            )
            time.sleep(2 * QUIET)
            for one in attacks(lab):
                time.sleep(2 * QUIET)
                start = now()
                do(lab, one)
                times.append((one, start, now()))
                if after := one.get("after"):
                    time.sleep(QUIET + 1)
                    run(KUBECTL, *after)
                print(f"done {one['id']}", flush=True)
        finally:
            stop.set()
            beside.join(timeout=120)
        time.sleep(QUIET)
        lines = log()
        index = []
        for one, start, end in times:
            held = cut(lines, start, end)
            his = [o["auditID"] for _, o in held if one.get("who") and o["user"].get("username") == one["who"]
                   and not o.get("userAgent", "").startswith("kube-probe/")
                   and start.timestamp() - 0.5 <= _at(o).timestamp() <= end.timestamp() + 0.5]  # fmt: skip
            if one.get("who") and not his:
                problems.append(f"{one['id']}: no request of {one['who']} is in the log")
            words = [" ".join(["kubectl", *w]) + _given(text) for _, w, text in one.get("steps", [])]
            words += [f"curl -k https://SERVER{p}" for p in one.get("curl", [])]
            words += [" ".join(["kubectl", *one["forward"][1]])] if "forward" in one else []
            index.append({"id": one["id"], "title": one["title"], "techniques": one["techniques"], "commands": words,
                          "attack": list(dict.fromkeys(his)),
                          **write(a.out, one["id"], [x for x, _ in held])})  # fmt: skip
            print(f"{one['id']}: {len(held)} lines, {len(set(his))} requests of the attacker", flush=True)
        (a.out / "index.json").write_text(json.dumps({
            "kubernetes": version, "recorded": now().date().isoformat(), "recordings": index},
            indent=1) + "\n")  # fmt: skip
        (a.out / "audit-policy.yaml").write_text(POLICY)
        acted = acting(lab)
    finally:
        with contextlib.suppress(Exception):
            run(KIND, "delete", "cluster", "--name", CLUSTER, check=False)
    for x in problems:
        print(f"::warning title=recordings::{x[:900]}")
    if a.print:
        held_ = io.BytesIO()
        with tarfile.open(fileobj=held_, mode="w") as t:
            for f in sorted(a.out.iterdir()):
                t.add(f, arcname=f.name)
        text = base64.b64encode(held_.getvalue()).decode()
        print(f"RECORDINGS-BEGIN {hashlib.sha256(held_.getvalue()).hexdigest()}")
        for i in range(0, len(text), 4000):
            print(f"R:{text[i : i + 4000]}")
        print("RECORDINGS-END", flush=True)
    r = detections.report([(str(RULES), load_documents(RULES.read_text(encoding="utf-8")))], {}, at=a.out)
    print(detections.text(r), flush=True)
    if r["verdict"] != "ok":
        print("::error title=recordings::kube-noob's own rules do not see every attack of this recording")
    missed = unseen(a.out)
    for x in missed:
        print(f"::error title=recordings::posture first-seen finds nothing new in what the attacker did: {x}")
    for x in acted:
        print(f"::error title=recordings::posture first-seen misreads whom somebody acts as: {x}")
    return 1 if r["verdict"] != "ok" or missed or acted or [x for x in problems if "no request of" in x] else 0


def acting(lab: Lab) -> list[str]:
    """`posture first-seen` takes `impersonatedUser` in an event for leave to act as that user, whatever the answer was.
    Held to the API server: somebody who may not, somebody who may and asks for what the other one may not have, and for
    what is not there."""
    viewer = lab.login("viewer", run(KUBECTL, "-n", "build", "create", "token", "viewer").strip())
    ci = lab.login("ci-again", run(KUBECTL, "-n", "build", "create", "token", "ci").strip())
    asks = {"refused": (viewer, "--as=eve", "configmaps/a", 403, False), "barred": (ci, "--as=eve", "configmaps/b", 403,
            True), "missing": (ci, "--as=admin --as-group=system:masters", "configmaps/c", 404, True)}  # fmt: skip
    for login, who, what, _, _ in asks.values():
        run(KUBECTL, "--kubeconfig", login, *who.split(), "-n", "shop", "get", what, check=False)
    time.sleep(QUIET)
    events = [json.loads(x) for x in log()]
    out = []
    for name, (_, _, what, code, named) in asks.items():
        his = [o for o in events if (o.get("objectRef") or {}).get("name") == what.partition("/")[2]
               and (o.get("objectRef") or {}).get("resource") == "configmaps" and o["stage"] == "ResponseComplete"]  # fmt: skip
        got = [((o.get("responseStatus") or {}).get("code"), "impersonatedUser" in o) for o in his]
        print(f"acting as somebody, {name}: {got}", flush=True)
        if not got or set(got) != {(code, named)}:
            out.append(f"{name}: {got}, and not {(code, named)}")
    return out


def unseen(at: Path) -> list[str]:
    """The attacks in which `posture first-seen` finds none of the attacker's requests, with the ordinary work as the
    past."""
    _, tapes = detections.recordings(at)
    out = []
    for t in tapes:
        if t.attack:
            past = firstseen.Past()
            for o in tapes:
                if not o.attack:
                    firstseen.learn(map(json.dumps, o.lines), past=past)
            r, _ = firstseen.report(past, map(json.dumps, t.lines))
            told = {x for f in r["findings"] for n in f["new"] for x in n["auditIDs"]}
            beside = [f["title"] for f in r["findings"]
                      if not t.attack & {x for n in f["new"] for x in n["auditIDs"]}]  # fmt: skip
            print(f"first-seen, {t.id}: {'found' if told & t.attack else 'MISSED'}; beside it: {beside}", flush=True)
            out += [] if told & t.attack else [t.id]
    return out


if __name__ == "__main__":
    sys.exit(main())

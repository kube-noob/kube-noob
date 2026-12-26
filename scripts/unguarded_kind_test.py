#!/usr/bin/env python3
"""Hold `kube-noob posture unguarded` to a real API server (G678).

The command writes the requests that somebody on an attack path would make, and says what the cluster's guards do with
each. This makes a cluster with guards that have the usual gaps, asks the command about its export, and then sends every
one of those requests to the API server, as the account that would make it and without changing anything
(``dryRun=All``). What the command calls refused has to be refused, by a guard and not by the rights, and what it calls
open or only reported has to be let in.

Usage: python scripts/unguarded_kind_test.py --image kindest/node:...   (needs kind, kubectl and Docker)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from kube_noob import unguarded, vap
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
KIND, KUBECTL = "kind", "kubectl"
CLUSTER = "kn-unguarded"
IMAGE = "registry.k8s.io/pause:3.10"
KINDS = (
    "namespaces,nodes,pods,deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,services,serviceaccounts,roles,"
    "clusterroles,rolebindings,clusterrolebindings,validatingadmissionpolicies,validatingadmissionpolicybindings,"
    "validatingwebhookconfigurations,mutatingwebhookconfigurations"
)
CONFIG = "kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes:\n- role: control-plane\n- role: worker\n"
RBAC, ADMISSION = "rbac.authorization.k8s.io", "admissionregistration.k8s.io"
PSA = "pod-security.kubernetes.io/"
SPACES: dict[str, dict[str, str]] = {
    "strict": {f"{PSA}enforce": "restricted"},
    "base": {f"{PSA}enforce": "baseline", f"{PSA}warn": "restricted"},
    "warned": {f"{PSA}warn": "baseline"},
    "gaps": {"guard": "gaps"},
    "full": {"guard": "full"},
    "bare": {},
}


def run(*args: str, stdin: str | None = None) -> str:
    p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=400, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)[:200]}: {(p.stderr or p.stdout).strip()[-900:]}")
    return p.stdout


def rule(verbs: str, resources: str, group: str = "") -> Obj:
    return {"apiGroups": [group], "resources": resources.split(), "verbs": verbs.split()}


#: account -> (the rules it has, the namespaces it has them in, or none for the whole cluster)
ACCOUNTS: dict[str, tuple[list[Obj], list[str]]] = {
    "maker": ([rule("create", "pods")], ["strict", "base", "warned", "gaps", "full", "bare"]),
    "strict-maker": ([rule("create", "pods")], ["strict"]),
    "full-maker": ([rule("create", "pods")], ["full"]),
    "gaps-maker": ([rule("create", "pods")], ["gaps"]),
    "deployer": ([rule("create", "deployments", "apps")], ["full"]),
    "changer": ([rule("get patch update", "deployments", "apps")], ["strict", "gaps"]),
    "runner": ([rule("create get", "pods/exec")], ["strict", "full"]),
    "relay": ([rule("create get", "pods/portforward")], ["full"]),
    "adder": ([rule("patch update", "pods/ephemeralcontainers")], ["strict"]),
    "attacher": ([rule("create", "pods/attach")], ["full"]),
    "caller": ([rule("get", "services/proxy pods/proxy")], ["shop"]),
    "imager": ([rule("get patch update", "pods")], ["bare"]),
    "unguard": ([rule("delete", "validatingadmissionpolicybindings", ADMISSION)], []),
    "unhook": ([rule("delete", "validatingwebhookconfigurations", ADMISSION)], []),
    "raiser": ([rule("update escalate", "clusterroles", RBAC)], []),
    "bare-adder": ([rule("patch update", "pods/ephemeralcontainers")], ["bare"]),
    "binder": ([rule("create", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC)], []),
    "tied-binder": ([rule("create", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC)], []),
    "tied-raiser": ([rule("update escalate", "clusterroles", RBAC)], []),
    "joiner": ([rule("update", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC)], []),
    "minter": ([rule("create", "serviceaccounts/token")], ["bare"]),
    "volumes": ([rule("create", "persistentvolumes")], []),
    "hooks": ([rule("create", "mutatingwebhookconfigurations", ADMISSION)], []),
    "kubelet": ([rule("get", "nodes/proxy")], []),
    "reader": ([rule("get list", "secrets")], []),
}


def policy(name: str, resources: list[str], expression: str, *, group: str = "", space: Obj | None = None,
           operations: tuple[str, ...] = ("CREATE", "UPDATE"), skip: str = "",
           warn: bool = False) -> list[Obj]:  # fmt: skip
    spec: Obj = {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": [{
        "apiGroups": [group], "apiVersions": ["*"], "operations": list(operations), "resources": resources}]},
        "validations": [{"expression": expression, "message": name}]}  # fmt: skip
    if skip:
        spec["matchConditions"] = [{"name": "skip", "expression": skip}]
    bound: Obj = {"policyName": name, "validationActions": ["Warn"] if warn else ["Deny"]}
    if space:
        bound["matchResources"] = {"namespaceSelector": {"matchLabels": space}}
    api = f"{ADMISSION}/v1"
    return [{"apiVersion": api, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name}, "spec": spec},
            {"apiVersion": api, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": name},
             "spec": bound}]  # fmt: skip


def by_label(made: list[Obj]) -> list[Obj]:
    selector = {"matchExpressions": [{"key": "emergency", "operator": "DoesNotExist"}]}
    made[0]["spec"]["matchConstraints"]["objectSelector"] = selector
    return made


def guards() -> list[Obj]:
    first, last = (f"object.spec.?{x}Containers.orValue([])" for x in ("init", "ephemeral"))
    every = f"object.spec.containers + {first} + {last}"
    pods = ["pods", "pods/ephemeralcontainers"]
    free = "!c.?securityContext.?privileged.orValue(false)"
    small = "size(c.?securityContext.?capabilities.?add.orValue([])) == 0"
    paths = "!object.spec.?volumes.orValue([]).exists(v, has(v.hostPath))"
    host = " && ".join(f"!object.spec.?{x}.orValue(false)" for x in ("hostPID", "hostNetwork", "hostIPC"))
    people = "!request.userInfo.username.startsWith('system:serviceaccount:kube-system:')"
    tied = "request.userInfo.username.startsWith('system:serviceaccount:shop:tied-')"
    full, gaps = {"guard": "full"}, {"guard": "gaps"}
    return [
        # It looks at the containers and forgets those that run first.
        *policy("gaps-privileged", ["pods"], f"object.spec.containers.all(c, {free})", space=gaps),
        *policy("gaps-paths", ["pods"], paths, space=gaps),
        *policy("gaps-capabilities", ["pods"], f"object.spec.containers.all(c, {small})", space=gaps),
        *policy("full-privileged", pods, f"({every}).all(c, {free})", space=full),
        *policy("full-capabilities", pods, f"({every}).all(c, {small})", space=full),
        *policy("gaps-host", ["pods"], host, space=gaps),
        *policy("full-host", pods, host, space=full),
        # It leaves out the controllers of the cluster, and so all that a Deployment makes.
        *policy("full-paths", ["pods"], paths, space=full, skip=people),
        *policy("no-shell", ["pods/exec"], "'kube-noob' in object.command", operations=("CONNECT",), space=full),
        *policy("no-admin", ["clusterrolebindings"], "object.roleRef.name != 'cluster-admin'", group=RBAC),
        *policy("volumes", ["persistentvolumes"], "!has(object.spec.hostPath) && !has(object.spec.local)", warn=True),
        # It knows the terminal, the address and the star, and not the other form of each.
        *policy("no-tty", ["pods/exec"], "!object.?tty.orValue(false)", operations=("CONNECT",),
                space=SPACES["strict"]),
        *policy("no-address", ["mutatingwebhookconfigurations"], "object.webhooks.all(w, !has(w.clientConfig.url))",
                group=ADMISSION),
        *policy("tied-binding", ["clusterrolebindings"], "object.roleRef.name == 'view'", group=RBAC, skip=tied),
        *policy("tied-role", ["clusterroles"], "object.rules.all(r, size(r.resources) == 1)",
                group=RBAC, skip=tied),
        # It selects by a label, and what is sent to open a terminal has none.
        *by_label(policy("no-terminal", ["pods/attach"], "false", operations=("CONNECT",))),
        *policy("no-stars", ["clusterroles"], "!object.rules.exists(r, '*' in r.verbs)", group=RBAC),
        *policy("keep-hooks", ["validatingwebhookconfigurations"], "false", group=ADMISSION, operations=("DELETE",)),
        {"apiVersion": f"{ADMISSION}/v1", "kind": "ValidatingWebhookConfiguration", "metadata": {"name": "nothing"},
         "webhooks": [{"name": "nothing.example.com", "clientConfig": {"url": "https://nothing.example.com"},
                       "sideEffects": "None", "admissionReviewVersions": ["v1"], "failurePolicy": "Fail", "rules": [{
                           "apiGroups": [ADMISSION], "apiVersions": ["*"], "operations": ["*"],
                           "resources": ["*"]}]}]},
        *policy("no-kubelet", ["nodes/proxy"], "false", operations=("CONNECT",)),
    ]  # fmt: skip


def world() -> list[Obj]:
    out: list[Obj] = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in ("shop", *SPACES)]
    for name, (rules, spaces) in ACCOUNTS.items():
        labels = {"app": name}
        me = [{"kind": "ServiceAccount", "name": name, "namespace": "shop"}]
        out.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": "shop"}})
        out.append({"apiVersion": f"{RBAC}/v1", "kind": "ClusterRole", "metadata": {"name": name}, "rules": rules})
        ref = {"apiGroup": RBAC, "kind": "ClusterRole", "name": name}
        for s in spaces:
            out.append({"apiVersion": f"{RBAC}/v1", "kind": "RoleBinding", "metadata": {"name": name, "namespace": s},
                        "roleRef": ref, "subjects": me})  # fmt: skip
        if not spaces:
            out.append({"apiVersion": f"{RBAC}/v1", "kind": "ClusterRoleBinding", "metadata": {"name": name},
                        "roleRef": ref, "subjects": me})  # fmt: skip
        out.append(deployment(name, "shop", name))
        out.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": "shop"}, "spec": {
            "type": "NodePort", "selector": labels, "ports": [{"port": 80}]}})  # fmt: skip
    out += [deployment("app", s, "default") for s in SPACES]
    old = deployment("old", "shop", "default")
    old["spec"]["template"]["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    front = {"type": "NodePort", "selector": {"app": "old"}, "ports": [{"port": 80}]}
    out.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "old", "namespace": "shop"}, "spec": front})
    return [*out, old]


def deployment(name: str, space: str, account: str) -> Obj:
    """One that Pod Security lets in at every level."""
    labels = {"app": name}
    box = {"name": "c", "image": IMAGE, "securityContext": {"allowPrivilegeEscalation": False,
                                                          "capabilities": {"drop": ["ALL"]}}}  # fmt: skip
    pod = {
        "serviceAccountName": account,
        "terminationGracePeriodSeconds": 0,
        "containers": [box],
        "securityContext": {"runAsNonRoot": True, "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}},
    }
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": space}, "spec": {
        "selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels}, "spec": pod}}}  # fmt: skip


class Server:
    """The API server, asked as somebody else."""

    def __init__(self, home: Path) -> None:
        held = json.loads(run(KUBECTL, "config", "view", "--raw", "--minify", "-o", "json"))
        user, cluster = held["users"][0]["user"], held["clusters"][0]["cluster"]
        self.url = cluster["server"]
        names = {}
        for key, text in (("ca", cluster["certificate-authority-data"]), ("cert", user["client-certificate-data"]),
                          ("key", user["client-key-data"])):  # fmt: skip
            names[key] = home / f"{key}.pem"
            names[key].write_bytes(base64.b64decode(text))
        self.context = ssl.create_default_context(cafile=str(names["ca"]))
        self.context.load_cert_chain(names["cert"], names["key"])

    def send(self, req: vap.Request) -> tuple[bool | None, str]:
        """Whether a request is let in, or None when something else than a guard decided, and what was said."""
        method, path, body = where(req)
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        asker = req.user or {}
        r = urllib.request.Request(self.url + path, method=method, headers=headers,  # noqa: S310
                                   data=None if body is None else json.dumps(body).encode())  # fmt: skip
        if str(asker.get("username", "")).startswith("system:serviceaccount:"):
            # urllib keeps one header of a name; the API server adds the groups of an account by itself.
            r.add_header("Impersonate-User", asker["username"])
        try:
            with urllib.request.urlopen(r, context=self.context, timeout=60) as answer:  # noqa: S310
                return True, f"{answer.status}"
        except urllib.error.HTTPError as exc:
            said, exc_code = exc.read().decode("utf-8", "replace"), exc.code
        try:
            message = str(json.loads(said).get("message", ""))
        except ValueError:
            message = said
        if "pgrade" in message:  # a stream is asked for with an upgrade, which comes after the guards
            return True, message
        if "denied request" in message or "violates PodSecurity" in message:
            return False, message
        if req.subresource == "proxy" and exc_code >= 500:  # it was passed on, and nothing listens there
            return True, message
        return None, message


def where(req: vap.Request) -> tuple[str, str, Obj | None]:
    """Method, path and body of a request."""
    o, about = req.object or {}, req.about
    group, version, resource, namespaced, _ = vap.resource_of(about)
    meta = vap.meta(about)
    path = f"/apis/{group}/{version}" if group else f"/api/{version}"
    path += f"/namespaces/{meta.get('namespace')}" if namespaced else ""
    path += f"/{resource}"
    if req.operation == "CONNECT":
        path += f"/{meta['name']}/{req.subresource}"
        if req.subresource == "proxy":
            return "GET", f"{path}/{o.get('path', '')}", None
        words = [("command", c) for c in o.get("command", [])] + [("ports", str(p)) for p in o.get("ports", [])]
        words += [(k, "true") for k in ("stdin", "stdout", "tty") if o.get(k)]
        return "POST", f"{path}?{urllib.parse.urlencode(words)}", None
    if req.operation == "DELETE":
        return "DELETE", f"{path}/{meta['name']}?dryRun=All", None
    if req.operation == "UPDATE":
        sub = f"/{req.subresource}" if req.subresource else ""
        fresh = {**o, "metadata": {k: v for k, v in vap.meta(o).items() if k != "resourceVersion"}}
        return "PUT", f"{path}/{meta['name']}{sub}?dryRun=All", fresh
    if req.subresource:
        return "POST", f"{path}/{meta['name']}/{req.subresource}?dryRun=All", o
    return "POST", f"{path}?dryRun=All", o


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="unguarded-kind-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    problems: list[str] = []

    def expect(what: str, ok: bool, detail: object = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else str(detail)[:1500]}", flush=True)
        problems.extend([] if ok else [f"{what}: {detail}"])

    try:
        run(KIND, "create", "cluster", "--name", CLUSTER, "--image", a.image, "--wait", "180s", "--config", "-",
            stdin=CONFIG)  # fmt: skip
        body = json.dumps({"apiVersion": "v1", "kind": "List", "items": world()})
        run(KUBECTL, "apply", "-f", "-", stdin=body)
        for s in ("shop", *SPACES):
            run(KUBECTL, "-n", s, "wait", "--for=condition=Available", "deploy", "--all", "--timeout=300s")
        # The guards come after what runs, as they do in most clusters.
        run(KUBECTL, "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": guards()}))
        labels = {**SPACES, "shop": {f"{PSA}enforce": "baseline"}}
        for s, held in labels.items():
            for k, v in held.items():
                run(KUBECTL, "label", "--overwrite", "namespace", s, f"{k}={v}")
        time.sleep(20)  # the API server takes a few seconds to follow a new policy
        export = run(KUBECTL, "get", KINDS, "-A", "-o", "json")
        files = [("export.json", load_documents(export))]
        r = unguarded.report(files)
        print(unguarded.text(r), flush=True)
        found = {f["objects"][0]: {m["does"]: m for m in f["ways"]} for f in r["findings"]}
        for name, state, where_ in (
            ("maker", "open", ["bare", "gaps"]), ("maker", "only-reported", ["warned"]),
            ("gaps-maker", "open", ["gaps"]), ("deployer", "open", ["full"]),
            ("changer", "open", ["gaps"]), ("runner", "open", None), ("relay", "open", None),
            ("adder", "open", None), ("attacher", "open", None), ("caller", "open", None), ("imager", "open", None),
            ("unguard", "never-asked", None), ("bare-adder", "open", None), ("minter", "open", None),
            ("volumes", "only-reported", None),
            ("binder", "open", None), ("raiser", "open", None), ("joiner", "open", None),
            ("hooks", "open", None), ("reader", "never-asked", None),
        ):  # fmt: skip
            ways = found.get(f"Deployment/shop/{name}", {})
            got = [m for m in ways.values() if m["state"] == state]
            expect(f"{name} has a way that is {state}", bool(got), ways)
            if where_ is not None:
                spaces = sorted(s for m in got for s in m["namespaces"].get(state, []))
                expect(f"{name}: in {where_}", spaces == where_, spaces)
        for name in ("strict-maker", "full-maker", "tied-binder", "tied-raiser", "unhook", "kubelet"):
            expect(f"{name} is stopped", f"Deployment/shop/{name}" not in found, found.get(f"Deployment/shop/{name}"))
        old = found.get("Deployment/shop/old", {})
        expect("the old one runs on", [m["state"] for m in old.values()] == ["refused-but-running"], old)
        server = Server(home)
        tried, *_ = unguarded.moves(files, keep=True)
        counts: Counter[str] = Counter()
        said: dict[str, int] = {}
        for req, says in tried.tried or []:
            key = json.dumps([where(req), req.user], sort_keys=True, default=str)
            space = req.namespace if req.namespace is not None else {}
            here = tried.guards.spaces.get(vap.meta(space).get("name", ""), {})
            if says.state == unguarded.UNKNOWN or key in said or here != space:  # one that is not so in the cluster
                counts["not asked"] += 1
                continue
            said[key] = 1
            let_in, message = server.send(req)
            want = says.state != unguarded.REFUSED
            who = (req.user or {}).get("username")
            line = f"{req.operation} {where(req)[1]} as {who}: {says.state} by {says.by}, the server: {message[:400]}"
            counts["differs" if let_in is None or let_in != want else "the same"] += 1
            if let_in is None or let_in != want:
                print(f"DIFFERS {line}\n  {json.dumps(req.object)[:1200]}", flush=True)
        print(f"requests: {dict(counts)}", flush=True)
        expect("the API server does with each request what the command says", not counts["differs"], dict(counts))
        expect("and there are enough of them", counts["the same"] > 100, dict(counts))
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], capture_output=True, check=False, timeout=180)
    for x in problems:
        print(f"::error title=posture unguarded::{x[:900]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

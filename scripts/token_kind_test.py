#!/usr/bin/env python3
"""Hold `kube-noob posture tokens` to a real API server and its audit log (G677).

A program in a Pod uses its token. The same token is then used from outside the cluster, from another Pod, and from a
Pod on the host's network of the same node. A token is made by hand, one by a program that may make them, and one is
the old kind, kept in a Secret. The command has to tell each from the other, by the log and the export alone.

Usage: python scripts/token_kind_test.py --image kindest/node:...   (needs kind, kubectl, curl and Docker)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import unseen_kind_test as base
from unseen_kind_test import CLUSTER, DOCKER, KIND, KUBECTL, LOG, run

from kube_noob import tokens
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.53"
AT = "/var/run/secrets/kubernetes.io/serviceaccount/token"
KINDS = (
    "nodes,pods,replicasets.apps,deployments.apps,serviceaccounts,clusterroles,roles,clusterrolebindings,rolebindings"
)
URL = "https://kubernetes.default.svc/api/v1/namespaces/shop/pods"


def pod(name: str, account: str, node: int, ns: str = "shop", **spec: Any) -> Obj:
    spec["nodeSelector"] = {"kubernetes.io/hostname": f"{CLUSTER}-worker{node if node > 1 else ''}"}
    box = {"name": "c", "image": IMAGE, "args": ["pause"]}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns}, "spec": {
        "serviceAccountName": account, "terminationGracePeriodSeconds": 0, "containers": [box], **spec}}  # fmt: skip


def world() -> list[Obj]:
    spaces = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in ("shop", "other")]
    accounts = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": n, "namespace": ns}}
                for n, ns in (("web", "shop"), ("reader", "shop"), ("maker", "shop"), ("thief", "other"))]  # fmt: skip
    may = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "r", "namespace": "shop"},
           "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]},
                     {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}]}  # fmt: skip
    gives = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {
        "name": "r", "namespace": "shop"}, "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "r"},
        "subjects": [{"kind": "ServiceAccount", "name": n, "namespace": "shop"}
                     for n in ("web", "reader", "maker")]}  # fmt: skip
    old = {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token", "metadata": {
        "name": "old", "namespace": "shop",
        "annotations": {"kubernetes.io/service-account.name": "reader"}}}  # fmt: skip
    return [*spaces, *accounts, may, gives, old, pod("web", "web", 1), pod("maker", "maker", 2), pod("quiet", "web", 2),
            pod("thief", "thief", 2, "other"),
            pod("host", "thief", 2, "other", hostNetwork=True, dnsPolicy="ClusterFirstWithHostNet")]  # fmt: skip


def inside(ns: str, name: str, *words: str) -> str:
    return run(KUBECTL, "-n", ns, "exec", name, "--", *words)


def curl(token: str, url: str = URL) -> list[str]:
    return ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"Authorization: Bearer {token}", url]


def ask(home: Path, without: str = "") -> Obj:
    """What the command says of the cluster as it is, and of its log without the lines that hold a word."""
    export = run(KUBECTL, "get", KINDS, "-A", "-o", "json")
    (home / "export.json").write_text(export, encoding="utf-8")
    lines = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG).split("\n")
    trail = tokens.read_log(x for x in lines if not without or without not in x)
    r = tokens.report([("export.json", load_documents(export))], trail, every=True)
    print(tokens.text(r), flush=True)
    return r


def as_a_kubelet(home: Path, node: str, uid: str, server: str) -> list[str]:
    """What somebody does who took the credential of a node: ask for the token of a Pod on it."""
    pem = home / "kubelet.pem"
    pem.write_text(run(DOCKER, "exec", node, "cat", "/var/lib/kubelet/pki/kubelet-client-current.pem"))
    spec = {"boundObjectRef": {"kind": "Pod", "apiVersion": "v1", "name": "quiet", "uid": uid}}
    body = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": spec}
    return ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--cert", str(pem), "-X", "POST",
            "-H", "Content-Type: application/json", "-d", json.dumps(body),
            f"{server}/api/v1/namespaces/shop/serviceaccounts/web/token"]  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="token-kind-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    problems: list[str] = []

    def expect(what: str, ok: bool, detail: object = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else detail}", flush=True)
        problems.extend([] if ok else [f"{what}: {detail}"])

    base.CONFIG += "- role: worker\n- role: worker\n"
    try:
        base.cluster(home, a.image)
        run(KUBECTL, "wait", "--for=condition=Ready", "nodes", "--all", "--timeout=180s")
        body = json.dumps({"apiVersion": "v1", "kind": "List", "items": world()})
        run(KUBECTL, "apply", "-f", "-", stdin=body)
        for ns in ("shop", "other"):
            run(KUBECTL, "-n", ns, "wait", "--for=condition=Ready", "pods", "--all", "--timeout=240s")
        server = run(KUBECTL, "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
        outside = f"{server}/api/v1/namespaces/shop/pods"
        stolen = inside("shop", "web", "cat", AT)
        for name in ("web", "quiet"):
            own = f'curl -sk -o /dev/null -w "%{{http_code}}" -H "Authorization: Bearer $(cat {AT})" {URL}'
            said = inside("shop", name, "sh", "-c", own)
            expect(f"{name} asks with its own token", said == "200", said)
        time.sleep(3)
        r = ask(home)
        expect("nothing is found while each token is where it belongs", r["verdict"] == "ok", r)
        r = ask(home, without='"subresource":"token"')  # as if each token had been made before the log begins
        said = [x["what"] for x in r["notDetermined"]]
        expect("a log that begins later", len(said) == 1 and "no token being made" in said[0] and not r["findings"], r)
        made = run(KUBECTL, "-n", "shop", "create", "token", "reader").strip()
        kept = run(KUBECTL, "-n", "shop", "get", "secret", "old", "-o", "go-template={{.data.token | base64decode}}")
        request = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {}}
        url = "https://kubernetes.default.svc/api/v1/namespaces/shop/serviceaccounts/reader/token"
        there, uid = run(KUBECTL, "-n", "shop", "get", "pod", "quiet", "-o",
                         "jsonpath={.spec.nodeName} {.metadata.uid}").split()  # fmt: skip
        for what, words, code in (
            ("its own Pod", [KUBECTL, "-n", "shop", "exec", "web", "--", *curl(stolen)], "200"),
            ("from outside", curl(stolen, outside), "200"),
            ("from another Pod", [KUBECTL, "-n", "other", "exec", "thief", "--", *curl(stolen)], "200"),
            ("from the host's network", [KUBECTL, "-n", "other", "exec", "host", "--", *curl(stolen)], "200"),
            ("made by hand", curl(made, outside), "200"),
            ("the old kind", curl(kept, outside), "200"),
            ("a program makes one", [KUBECTL, "-n", "shop", "exec", "maker", "--", "sh", "-c",
                f"curl -sk -X POST -H 'Content-Type: application/json' -H \"Authorization: Bearer $(cat {AT})\" "
                f"-d '{json.dumps(request)}' -o /dev/null -w '%{{http_code}}' {url}"], "201"),
            ("with a kubelet's credential", as_a_kubelet(home, there, uid, server), "201"),
        ):  # fmt: skip
            got = run(*words)
            expect(f"it can be done: {what}", got == code, got)
        time.sleep(3)
        r = ask(home)
        found = r["findings"]
        gate = run(DOCKER, "network", "inspect", "kind", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}").split()
        outer = next(x for x in gate if ":" not in x)
        where = json.loads(run(KUBECTL, "-n", "other", "get", "pod", "host", "-o", "json"))
        web = next((f for f in found if f["objects"] == ["Pod shop/web"]), None)
        expect("the stolen token is found, and from outside", web is not None and outer in web["title"], r["findings"])
        expect("and from the other node", web is not None and where["status"]["hostIP"] in web["title"], web)
        # kindnet hides a Pod behind its node, so the Pod there and the one on the host's network come as one.
        expect("twice, by two Pods", web is not None and f"2 from {where['status']['hostIP']}" in web["detail"], web)
        hand = [f for f in found if f["id"] == "made-by-hand"]
        says = " ".join(f["title"] for f in hand)
        expect("who made a token by hand", "kubernetes-admin made" in says and "shop:maker made" in says, says)
        old = [f for f in found if f["id"] == "old-token"]
        expect("the token of the old kind, by its Secret", len(old) == 1 and "Secret shop/old" in old[0]["title"], old)
        expect("each of them once", len(hand) == 2, says)
        node = next((f for f in found if f["objects"] == [f"Node {there}"]), None)
        expect("the kubelet's credential from outside", node is not None and outer in node["title"], r["findings"])
        rest = [f["title"] for f in found if f not in (web, node, *hand, *old)]
        expect("and nobody else is accused", not rest, rest)
        run(KUBECTL, "-n", "shop", "delete", "pod", "web", "--wait=true")
        r = ask(home)
        web = next((f for f in r["findings"] if f["objects"] == ["Pod shop/web"]), None)
        host = where["status"]["hostIP"]
        expect("a Pod that is gone, and its token on another node", web is not None and host in web["title"], r)
        said = [x["what"] for x in r["notDetermined"] if "shop/web" in x["what"]]
        expect("and what is not known of it", len(said) == 1 and outer in said[0], r["notDetermined"])
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], capture_output=True, check=False, timeout=180)
    for x in problems:
        print(f"::error title=posture tokens::{x[:900]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

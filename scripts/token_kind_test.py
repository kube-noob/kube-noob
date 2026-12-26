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

Obj = dict[str, Any]
IMAGE = "registry.k8s.io/e2e-test-images/agnhost:2.53"
AT = "/var/run/secrets/kubernetes.io/serviceaccount/token"
URL = "https://kubernetes.default.svc/api/v1/namespaces/shop/pods"


def pod(name: str, account: str, ns: str = "shop", **spec: Any) -> Obj:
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
    return [*spaces, *accounts, may, gives, old, pod("web", "web"), pod("maker", "maker"), pod("quiet", "web"),
            pod("thief", "thief", "other"),
            pod("host", "thief", "other", hostNetwork=True, dnsPolicy="ClusterFirstWithHostNet")]  # fmt: skip


def inside(ns: str, name: str, *words: str) -> str:
    return run(KUBECTL, "-n", ns, "exec", name, "--", *words)


def curl(token: str, url: str = URL) -> list[str]:
    return ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"Authorization: Bearer {token}", url]


def shape(item: Obj) -> str:
    """What an event says of the credential, without its value."""
    user, ref = item.get("user") or {}, item.get("objectRef") or {}
    extra = {k: v if "credential" not in k else [str(x)[:12] for x in v] for k, v in (user.get("extra") or {}).items()}
    notes = {k: str(v)[:60] for k, v in (item.get("annotations") or {}).items() if "authorization" not in k}
    return json.dumps({"verb": item["verb"], "what": f"{ref.get('resource')}/{ref.get('subresource')}",
                       "of": f"{ref.get('namespace')}/{ref.get('name')}", "user": user.get("username"), "extra": extra,
                       "notes": notes, "from": item.get("sourceIPs"), "agent": item.get("userAgent"),
                       "code": (item.get("responseStatus") or {}).get("code")})  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="token-kind-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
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
        made = run(KUBECTL, "-n", "shop", "create", "token", "reader").strip()
        kept = run(KUBECTL, "-n", "shop", "get", "secret", "old", "-o", "go-template={{.data.token | base64decode}}")
        ask = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {}}
        url = "https://kubernetes.default.svc/api/v1/namespaces/shop/serviceaccounts/reader/token"
        for what, words in {
            "by its own Pod": [KUBECTL, "-n", "shop", "exec", "web", "--", *curl(stolen)],
            "from outside": curl(stolen, outside),
            "from another Pod": [KUBECTL, "-n", "other", "exec", "thief", "--", *curl(stolen)],
            "from the host's network": [KUBECTL, "-n", "other", "exec", "host", "--", *curl(stolen)],
            "made by hand": curl(made, outside),
            "the old kind": curl(kept, outside),
            "a program makes one": [KUBECTL, "-n", "shop", "exec", "maker", "--", "sh", "-c",
                f"curl -sk -X POST -H 'Content-Type: application/json' -H \"Authorization: Bearer $(cat {AT})\" "
                f"-d '{json.dumps(ask)}' -o /dev/null -w '%{{http_code}}' {url}"],
        }.items():  # fmt: skip
            print(f"{what}: {run(*words)}", flush=True)
        time.sleep(3)
        print(run(KUBECTL, "get", "pods", "-A", "-o", "wide"))
        print(run(KUBECTL, "get", "nodes", "-o", "wide"))
        seen = set()
        for line in run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG).split("\n"):
            if not line.strip():
                continue
            item = json.loads(line)
            ref = item.get("objectRef") or {}
            who = str((item.get("user") or {}).get("username"))
            if ref.get("subresource") == "token" or "serviceaccount:shop" in who or "serviceaccount:other" in who:
                if (text := shape(item)) not in seen:
                    print(text)
                seen.add(text)
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], capture_output=True, check=False, timeout=180)
    return 0


if __name__ == "__main__":
    sys.exit(main())

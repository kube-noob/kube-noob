#!/usr/bin/env python3
"""Hold `kube-noob posture accounts` to a real API server and its audit log (G642).

It gives rights to an account that does not exist, and takes them as somebody who may only edit the namespace. It runs
three workloads with a token: one asks the API server, one shares its account and does not, one has an account of its
own and does not. Then it reads the export and the log.

Usage: python scripts/accounts_kind_test.py --image kindest/node:...   (needs kind, kubectl and Docker)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from unseen_kind_test import CLUSTER, DOCKER, IMAGE, KIND, KUBECTL, LOG, cluster, run

from kube_noob import accounts
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
ASKS = "registry.k8s.io/e2e-test-images/agnhost:2.53"
AT = "/var/run/secrets/kubernetes.io/serviceaccount"
CALL = (
    f'curl -sk -H "Authorization: Bearer $(cat {AT}/token)" https://kubernetes.default.svc/api/v1/namespaces/shop/pods'
)
KINDS = "serviceaccounts,namespaces,nodes,pods,replicasets.apps,deployments.apps,roles,rolebindings,clusterroles,"
KINDS += "clusterrolebindings"


def deployment(name: str, account: str, container: Obj) -> Obj:
    labels = {"app": name}
    pod = {
        "serviceAccountName": account,
        "terminationGracePeriodSeconds": 0,
        "containers": [{"name": "c", **container}],
    }
    template = {"metadata": {"labels": labels}, "spec": pod}
    spec = {"replicas": 1, "selector": {"matchLabels": labels}, "template": template}
    meta = {"name": name, "namespace": "shop"}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": spec}


def ask(home: Path, whole: bool = True) -> Obj:
    export = run(KUBECTL, "get", KINDS, "-A", "-o", "json")
    log = run(DOCKER, "exec", f"{CLUSTER}-control-plane", "cat", LOG)
    (home / "export.json").write_text(export, encoding="utf-8")
    held = accounts.read_log(log.split("\n"))
    return accounts.report([("export.json", load_documents(export))], held, every_api_server=whole)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--image", required=True)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="accounts-kind-"))
    os.environ["KUBECONFIG"] = str(home / "admin")
    # This cluster lives for minutes. What a day and an hour are for is held by the unit tests.
    accounts._LEAST = timedelta(0)
    problems = []

    def expect(what: str, ok: bool, detail: object = "") -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {what} {'' if ok else detail}", flush=True)
        problems.extend([] if ok else [f"{what}: {detail}"])

    try:
        cluster(home, a.image)
        fresh = ask(home)
        waiting = [f["title"] for f in fresh["findings"] if f["id"] == "rights-waiting"]
        expect("a new cluster has no rights that wait", not waiting, waiting)
        for line in (
            "create namespace shop",
            "-n shop create serviceaccount asker",
            "-n shop create serviceaccount quiet",
            "-n shop create rolebinding asker --clusterrole=view --serviceaccount=shop:asker",
            "-n shop create rolebinding quiet --clusterrole=view --serviceaccount=shop:quiet",
            "-n shop create rolebinding dev --clusterrole=edit --user=dev",
            "create clusterrolebinding left-behind --clusterrole=cluster-admin --serviceaccount=shop:gone",
        ):
            run(KUBECTL, *line.split())
        shell = {"image": ASKS, "command": ["/bin/sh", "-c", f"until {CALL}; do sleep 1; done; sleep 3600"]}
        items = [
            deployment("asks", "asker", shell),
            deployment("shares", "asker", {"image": IMAGE}),
            deployment("quiet", "quiet", {"image": IMAGE}),
        ]
        run(KUBECTL, "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
        for d in items:
            run(KUBECTL, "-n", "shop", "rollout", "status", f"deploy/{d['metadata']['name']}", "--timeout=240s")
        for _ in range(30):
            if '"containers"' in run(KUBECTL, "-n", "shop", "logs", "deploy/asks", check=False):
                break
            time.sleep(2)
        else:
            raise RuntimeError("the pod that asks got no answer: " + run(KUBECTL, "-n", "shop", "logs", "deploy/asks"))
        time.sleep(3)

        r = ask(home)
        found = {f["acceptAs"]: f for f in r["findings"]}
        gone = next((f for k, f in found.items() if k.startswith("waiting=shop/gone@")), {})
        expect("rights wait for shop/gone", gone.get("severity") == "high", sorted(found))
        unused = {k.rpartition("@")[0] for k in found if k.startswith("unused=") and "/shop/" in k}
        want = {"unused=Deployment/shop/shares@shop/asker", "unused=Deployment/shop/quiet@shop/quiet"}
        expect("the two that did not ask are named, and the one that did is not", unused == want, sorted(unused))
        one = ask(home, whole=False)
        expect(
            "without a word on every API server no token is called unused",
            not [f for f in one["findings"] if f["id"] == "token-unused"],
            one["findings"],
        )

        # Whoever may edit the namespace takes what waits there.
        before = run(KUBECTL, "auth", "can-i", "delete", "nodes", "--as=dev", check=False).strip()
        run(KUBECTL, "-n", "shop", "create", "serviceaccount", "gone", "--as=dev")
        token = run(KUBECTL, "-n", "shop", "create", "token", "gone", "--as=dev").strip()
        print(f"::add-mask::{token}")
        server = run(KUBECTL, "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
        bare = [KUBECTL, "--kubeconfig", "/dev/null", "--server", server, "--insecure-skip-tls-verify"]
        after = run(*bare, f"--token={token}", "auth", "can-i", "delete", "nodes", check=False).strip()
        expect("somebody who may edit shop gets the cluster by it", (before, after) == ("no", "yes"), (before, after))
        left = [f["acceptAs"] for f in ask(home)["findings"] if f["id"] == "rights-waiting"]
        expect("and then nothing waits any more", not left, left)
    except (RuntimeError, subprocess.SubprocessError, ValueError, LookupError) as exc:
        problems.append(f"it did not run: {exc}")
    finally:
        subprocess.run([KIND, "delete", "cluster", "--name", CLUSTER], check=False, timeout=300)
    for p in problems:
        print(f"::error title=posture accounts::{p}")
    print("FAIL" if problems else "ok: what waits can be taken, and the tokens called unused were not used")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

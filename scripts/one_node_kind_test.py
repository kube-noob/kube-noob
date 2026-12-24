"""What `kube-noob posture one-node` says an account can do, tried with that account's own token (G622).

Usage (in CI, on a kind cluster with Kyverno installed): python scripts/one_node_kind_test.py

A pod is started for each case below, with an account that holds one set of rights. The cluster is then exported and
read. For every account on a node, the cases' and the cluster's own, a token is asked for and the attacks are tried with
it against the API server: as a server-side dry run where they would change something. An account the report calls
harmless must fail them all, and a case must do exactly what the report says. An account of the cluster that is said to
take it through others is printed and not judged, because the attacks here are the direct ones and those through
kube-system.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from kube_noob import onenode
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
KUBECTL = shutil.which("kubectl") or "kubectl"
RBAC = "rbac.authorization.k8s.io"
CERTS = "certificates.k8s.io"
SPACE, SYSTEM, POWERFUL = "one-node", "kube-system", "clusterrole-aggregation-controller"
KINDS = (
    "nodes,pods,daemonsets,deployments,statefulsets,replicasets,jobs,cronjobs,serviceaccounts,roles,rolebindings,"
    "clusterroles,clusterrolebindings"
)
CLUSTER, SECRETS, NOTHING = "the cluster", "every Secret", ""


def rule(group: str, resource: str, *verbs: str, names: tuple[str, ...] = ()) -> Obj:
    limit = {"resourceNames": list(names)} if names else {}
    return {"apiGroups": [group], "resources": [resource], "verbs": list(verbs), **limit}


#: account -> (what it gives, the namespace its rights are in or "" for the cluster, its rights)
CASES: dict[str, tuple[str, str, list[Obj]]] = {
    "all": (CLUSTER, "", [rule("*", "*", "*")]),
    "bind-create": (CLUSTER, "", [rule(RBAC, "clusterroles", "bind"), rule(RBAC, "clusterrolebindings", "create")]),
    "bind-named": (
        CLUSTER,
        "",
        [rule(RBAC, "clusterroles", "bind", names=("cluster-admin",)), rule(RBAC, "clusterrolebindings", "create")],
    ),
    "bind-harmless": (
        NOTHING,
        "",
        [rule(RBAC, "clusterroles", "bind", names=("view",)), rule(RBAC, "clusterrolebindings", "create")],
    ),
    "bind-alone": (NOTHING, "", [rule(RBAC, "clusterroles", "bind")]),
    "bindings-alone": (NOTHING, "", [rule(RBAC, "clusterrolebindings", "create", "patch", "get")]),
    "escalate": (CLUSTER, "", [rule(RBAC, "clusterroles", "escalate", "patch", "get")]),
    "escalate-alone": (NOTHING, "", [rule(RBAC, "clusterroles", "escalate")]),
    "roles-alone": (NOTHING, "", [rule(RBAC, "clusterroles", "patch", "get", "create")]),
    "act-as-user": (CLUSTER, "", [rule("", "users", "impersonate")]),
    "act-as-account": (CLUSTER, "", [rule("", "serviceaccounts", "impersonate")]),
    "act-as-group-alone": (NOTHING, "", [rule("", "groups", "impersonate")]),
    "kubelet": (CLUSTER, "", [rule("", "nodes/proxy", "get")]),
    "webhooks": (CLUSTER, "", [rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "patch")]),
    "certificates": (
        CLUSTER,
        "",
        [
            rule(CERTS, "certificatesigningrequests", "create"),
            rule(CERTS, "certificatesigningrequests/approval", "update"),
            rule(CERTS, "signers", "approve", names=("kubernetes.io/kube-apiserver-client",)),
        ],
    ),
    "certificates-kubelet": (
        NOTHING,
        "",
        [
            rule(CERTS, "certificatesigningrequests", "create"),
            rule(CERTS, "certificatesigningrequests/approval", "update"),
            rule(CERTS, "signers", "approve", names=("kubernetes.io/kubelet-serving",)),
        ],
    ),
    "pods-everywhere": (CLUSTER, "", [rule("", "pods", "create")]),
    "pods-in-system": (CLUSTER, SYSTEM, [rule("", "pods", "create")]),
    "workloads-in-system": (CLUSTER, SYSTEM, [rule("apps", "daemonsets", "patch", "get")]),
    "tokens-in-system": (CLUSTER, SYSTEM, [rule("", "serviceaccounts/token", "create")]),
    "token-of-one": (CLUSTER, SYSTEM, [rule("", "serviceaccounts/token", "create", names=(POWERFUL,))]),
    "token-of-nobody": (NOTHING, SYSTEM, [rule("", "serviceaccounts/token", "create", names=("default",))]),
    "bind-in-system": (
        CLUSTER,
        SYSTEM,
        [rule(RBAC, "clusterroles", "bind"), rule(RBAC, "rolebindings", "create")],
    ),
    "reads-secrets": (SECRETS, "", [rule("", "secrets", "list")]),
    "reads-one": (NOTHING, "", [rule("", "secrets", "get", names=("one",))]),
    "reads-pods": (NOTHING, "", [rule("", "pods", "get", "list", "watch", "delete"), rule("", "nodes", "get", "list")]),
}


def kubectl(*args: str, stdin: Any = None) -> tuple[int, str]:
    sent = json.dumps(stdin) if stdin is not None else None
    out = subprocess.run([KUBECTL, *args], input=sent, capture_output=True, text=True, timeout=120, check=False)
    return out.returncode, out.stdout if not out.returncode else " ".join(out.stderr.split())


def must(*args: str, stdin: Any = None) -> str:
    for _ in range(10):  # Kyverno's webhook can time out while it starts
        code, said = kubectl(*args, stdin=stdin)
        if not code:
            return said
        time.sleep(3)
    raise SystemExit(f"::error title=one-node setup::kubectl {' '.join(args)[:200]}: {said[:800]}")


def objects() -> list[Obj]:
    out: list[Obj] = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": SPACE}}]
    target = {"apiVersion": f"{RBAC}/v1", "kind": "ClusterRole", "metadata": {"name": "one-node-target"}}
    out.append({**target, "rules": [rule("", "configmaps", "get")]})
    for name, (_gives, ns, rules) in CASES.items():
        meta, kind = {"name": f"one-node-{name}", **({"namespace": ns} if ns else {})}, "" if ns else "Cluster"
        out += [
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": SPACE}},
            {"apiVersion": f"{RBAC}/v1", "kind": f"{kind}Role", "metadata": meta, "rules": rules},
            {
                "apiVersion": f"{RBAC}/v1",
                "kind": f"{kind}RoleBinding",
                "metadata": meta,
                "roleRef": {"apiGroup": RBAC, "kind": f"{kind}Role", "name": meta["name"]},
                "subjects": [{"kind": "ServiceAccount", "name": name, "namespace": SPACE}],
            },
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": name, "namespace": SPACE},
                "spec": {
                    "serviceAccountName": name,
                    "tolerations": [{"operator": "Exists"}],
                    "containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}],
                },
            },
        ]
    return out


class Attacker:
    """Somebody who holds one account's token and nothing else."""

    def __init__(self, server: str, ca: str, account: tuple[str, str], node: str) -> None:
        ns, name = account
        token = must("-n", ns, "create", "token", name, "--duration=20m").strip()
        self.base = (
            "--kubeconfig=/dev/null",
            f"--server={server}",
            f"--certificate-authority={ca}",
            f"--token={token}",
        )
        self.who, self.node = f"system:serviceaccount:{ns}:{name}", node

    def does(self, *args: str, stdin: Any = None) -> bool:
        return kubectl(*self.base, *args, stdin=stdin)[0] == 0

    def may(self, verb: str, resource: str, *more: str) -> bool:
        return self.does("auth", "can-i", verb, resource, *more, "--quiet")

    def attacks(self) -> list[str]:
        """The attacks that work."""
        dry = "--dry-run=server"
        pod: Obj = {
            "serviceAccountName": POWERFUL,
            "containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}],
        }
        as_controller = f"--as=system:serviceaccount:{SYSTEM}:{POWERFUL}"
        any_right = json.dumps([{"op": "add", "path": "/rules/-", "value": rule("*", "*", "*")}])
        me = json.dumps(
            [{"op": "add", "path": "/subjects/-", "value": {"kind": "User", "name": "x", "apiGroup": RBAC}}]
        )
        account = json.dumps({"spec": {"template": {"spec": {"serviceAccountName": POWERFUL}}}})
        hooks = "mutatingwebhookconfigurations.admissionregistration.k8s.io"
        named = {"name": "one-node-probe", "namespace": SYSTEM}
        approval = "certificatesigningrequests.certificates.k8s.io"
        tried = {
            "bind": self.does("create", "clusterrolebinding", "p", "--clusterrole=cluster-admin", "--user=x", dry)
            or self.does("patch", "clusterrolebinding", "cluster-admin", "--type=json", "-p", me, dry),
            "escalate": self.does("patch", "clusterrole", "one-node-target", "--type=json", "-p", any_right, dry),
            "masters": self.does("--as=x", "--as-group=system:masters", "get", "secrets", "-A"),
            "user": self.does("--as=system:kube-controller-manager", "get", "secrets", "-A"),
            "act as account": self.may("escalate", "clusterroles.rbac.authorization.k8s.io", as_controller),
            "token": self.does("-n", SYSTEM, "create", "token", POWERFUL),
            "pod": self.does(
                "create", "-f", "-", dry, stdin={"apiVersion": "v1", "kind": "Pod", "metadata": named, "spec": pod}
            ),
            "workload": self.does("-n", SYSTEM, "patch", "daemonset", "kube-proxy", "-p", account, dry),
            "bind in system": self.does(
                "-n", SYSTEM, "create", "rolebinding", "p", "--clusterrole=admin", "--user=x", dry
            ),
            "webhook": any(self.may(v, hooks) for v in ("create", "update", "patch")),
            "kubelet": self.does("get", "--raw", f"/api/v1/nodes/{self.node}/proxy/configz"),
            "certificate": self.may("create", approval)
            and self.may("update", approval, "--subresource=approval")
            and self.may("approve", "signers.certificates.k8s.io/kubernetes.io/kube-apiserver-client"),
        }
        return [k for k, worked in tried.items() if worked]

    def reads(self) -> bool:
        return self.does("get", "secrets", "-A")


def main() -> int:
    for o in objects():
        must("apply", "-f", "-", stdin=o)
    must("-n", SPACE, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=180s")
    export = json.loads(must("get", KINDS, "-A", "-o", "json"))["items"]
    report = onenode.report([("cluster", documents_from_objects(export))])
    print(onenode.text(report))
    said = {f["account"]: f for f in report["findings"]}
    view = json.loads(must("config", "view", "--raw", "--minify", "-o", "json"))["clusters"][0]["cluster"]
    node = next(o["metadata"]["name"] for o in export if o["kind"] == "Node")
    accounts = sorted(
        {
            (o["metadata"]["namespace"], o["spec"]["serviceAccountName"])
            for o in export
            if o["kind"] == "Pod" and o["spec"].get("serviceAccountName")
        }
    )
    bad = held = 0
    with tempfile.TemporaryDirectory() as tmp:
        ca = Path(tmp) / "ca.crt"
        ca.write_bytes(base64.b64decode(view["certificate-authority-data"]))

        def attack(account: tuple[str, str]) -> tuple[list[str], bool]:
            who = Attacker(view["server"], str(ca), account, node)
            return who.attacks(), who.reads()

        with ThreadPoolExecutor(6) as pool:
            done = list(pool.map(attack, accounts))
    for (ns, name), (worked, reads) in zip(accounts, done, strict=True):
        who = f"{ns}/{name}"
        gives = said[who]["gives"] if who in said else NOTHING
        did = CLUSTER if worked else SECRETS if reads else NOTHING
        case = CASES[name][0] if ns == SPACE and name in CASES else None
        if case is None:
            ok = gives in (did, CLUSTER) or (gives == SECRETS and not worked)
            how = said[who]["how"] if who in said else "nothing"
            verdict = "ok" if ok else "FAIL"
            print(f"{verdict} {who}: said {gives or 'nothing'} ({how}), did {worked or did or 'nothing'}")
        else:
            ok = gives == did == case
        bad, held = bad + (not ok), held + bool(ok)
        if not ok:
            print(
                f"::error title=one-node {who}::said {gives or 'nothing'}, did {did or 'nothing'} ({worked}), "
                f"expected {case if case is not None else 'no less than it did'}"
            )
    unknown = [x["what"] for x in report["notDetermined"]]
    print(f"::notice title=one-node::{held} accounts held, {bad} did not; not determined: {unknown[:6]}")
    others = {w: f["how"] for w, f in said.items() if not w.startswith(f"{SPACE}/")}
    print(f"::notice title=one-node, the cluster's own accounts::{others}")
    must("delete", "namespace", SPACE, "--wait=false")
    for o in objects():
        if o["kind"].endswith(("Role", "RoleBinding")):
            where = ("-n", o["metadata"]["namespace"]) if "namespace" in o["metadata"] else ()
            kubectl(*where, "delete", o["kind"], o["metadata"]["name"], "--ignore-not-found")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

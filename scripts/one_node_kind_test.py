"""What `kube-noob posture one-node` says an account can do, tried with that account's own token (G623).

Usage (in CI, on a kind cluster with one control-plane node and two workers): python scripts/one_node_kind_test.py

A pod is started for each case below, with an account that holds one set of rights. The cluster is then exported and
read. For every account on a worker node, the cases' and the cluster's own, a token is asked for and the attacks are
tried with it against the API server, as a server-side dry run where they would change something. What the report says
of a case must be what the attacks did. An account the report calls harmless must fail them all. One of the cluster's
own that is said to take it by a right of its own must succeed in one.

Then the nodes: a DaemonSet must be on both workers and a pod on one, and with a worker's own kubelet credential a token
is asked for of a pod that holds one and of a pod that holds none.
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
SPACE, OTHER, SYSTEM = "one-node", "one-node-b", "kube-system"
POWERFUL = "clusterrole-aggregation-controller"
KINDS = (
    "nodes,pods,daemonsets,deployments,statefulsets,replicasets,jobs,cronjobs,serviceaccounts,roles,rolebindings,"
    "clusterroles,clusterrolebindings"
)
CLUSTER, READS_ALL, NOTHING = "the cluster", "every Secret", ""
OPENSSL = shutil.which("openssl") or "openssl"
DOCKER = shutil.which("docker") or "docker"
HOOKS = "mutatingwebhookconfigurations"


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
    "bind-maker": (
        CLUSTER,
        "",
        [rule(RBAC, "clusterroles", "bind", names=("one-node-maker",)), rule(RBAC, "clusterrolebindings", "create")],
    ),
    "one-binding": (
        CLUSTER,
        "",
        [
            rule(RBAC, "clusterroles", "bind"),
            rule(RBAC, "clusterrolebindings", "patch", "get", names=("cluster-admin",)),
        ],
    ),
    "act-as-group": (
        CLUSTER,
        "",
        [rule("", "groups", "impersonate", names=("one-node-admins",)), rule("", "users", "impersonate", names=("x",))],
    ),
    "act-as-one": (CLUSTER, "", [rule("", "serviceaccounts", "impersonate", names=(POWERFUL,))]),
    "one-webhook": (CLUSTER, "", [rule("admissionregistration.k8s.io", HOOKS, "patch", names=("one-node-hook",))]),
    "makes-a-token-secret": (CLUSTER, SYSTEM, [rule("", "secrets", "create", "get")]),
    "raises-its-role": (CLUSTER, SYSTEM, [rule(RBAC, "roles", "escalate", "patch", "get")]),
    "shell": (CLUSTER, OTHER, [rule("", "pods/exec", "create"), rule("", "pods", "get")]),
    "shell-by-get": ("before 1.35", OTHER, [rule("", "pods/exec", "get"), rule("", "pods", "get")]),
    "image": (CLUSTER, OTHER, [rule("", "pods", "patch")]),
    "reads-secrets": (READS_ALL, "", [rule("", "secrets", "list")]),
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


def bound(name: str, ns: str, role: str, subject: Obj) -> Obj:
    kind = "" if ns else "Cluster"
    return {
        "apiVersion": f"{RBAC}/v1",
        "kind": f"{kind}RoleBinding",
        "metadata": {"name": name, **({"namespace": ns} if ns else {})},
        "roleRef": {"apiGroup": RBAC, "kind": f"{kind}Role", "name": role},
        "subjects": [subject],
    }


def account(name: str, ns: str) -> Obj:
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": ns}}


def spec(name: str, **more: Any) -> Obj:
    return {"serviceAccountName": name, "containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}], **more}


def pod(name: str, ns: str, **more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns}, "spec": spec(name, **more)}


def objects() -> list[Obj]:
    out: list[Obj] = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in (SPACE, OTHER)]
    role = {"apiVersion": f"{RBAC}/v1", "kind": "ClusterRole"}
    out += [
        {**role, "metadata": {"name": "one-node-target"}, "rules": [rule("", "configmaps", "get")]},
        {**role, "metadata": {"name": "one-node-maker"}, "rules": [rule("", "pods", "create")]},
        bound("one-node-people", "", "cluster-admin", {"kind": "Group", "name": "one-node-admins", "apiGroup": RBAC}),
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration"}
        | {"metadata": {"name": "one-node-hook"}, "webhooks": []},
    ]
    for name in ("boss", "bare", "agent"):
        out += [account(name, OTHER)]
        subject = {"kind": "ServiceAccount", "name": name, "namespace": OTHER}
        out.append(bound(f"one-node-{name}", "", "cluster-admin", subject))
    label = {"app": "agent"}
    template = {"metadata": {"labels": label}, "spec": spec("agent")}
    out += [
        pod("boss", OTHER),
        pod("bare", OTHER, automountServiceAccountToken=False),
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "agent", "namespace": OTHER},
            "spec": {"selector": {"matchLabels": label}, "template": template},
        },
    ]
    for name, (_gives, ns, rules) in CASES.items():
        kind, meta = "" if ns else "Cluster", {"name": f"one-node-{name}", **({"namespace": ns} if ns else {})}
        out += [
            account(name, SPACE),
            {"apiVersion": f"{RBAC}/v1", "kind": f"{kind}Role", "metadata": meta, "rules": rules},
            bound(meta["name"], ns, meta["name"], {"kind": "ServiceAccount", "name": name, "namespace": SPACE}),
            pod(name, SPACE),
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

    def certifies(self) -> bool:
        """Whether it gets a certificate request of its own approved, for a client of the API server."""
        with tempfile.TemporaryDirectory() as tmp:
            made = [OPENSSL, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tmp}/k", "-subj", "/CN=x"]
            pem = subprocess.run(made, capture_output=True, timeout=60, check=True).stdout
            name = f"one-node-{self.who.replace(':', '-')}"
            wanted = {
                "apiVersion": f"{CERTS}/v1",
                "kind": "CertificateSigningRequest",
                "metadata": {"name": name},
                "spec": {
                    "request": base64.b64encode(pem).decode(),
                    "signerName": "kubernetes.io/kube-apiserver-client",
                    "usages": ["client auth"],
                },
            }
            code, said = kubectl(*self.base, "create", "-f", "-", "-o", "json", stdin=wanted)
            if code:
                return False
            asked = json.loads(said)
            yes = {"type": "Approved", "status": "True", "reason": "test", "message": "test"}
            path = Path(tmp) / "approval.json"
            path.write_text(json.dumps({**asked, "status": {"conditions": [yes]}}))
            to = f"/apis/{CERTS}/v1/certificatesigningrequests/{name}/approval"
            code, said = kubectl(*self.base, "replace", "--raw", to, "-f", str(path))
            print(f"{self.who} approves its own certificate: {code} {said[:200] if code else ''}")
            kubectl("delete", "certificatesigningrequest", name)
            return code == 0

    def attacks(self) -> list[str]:
        """The attacks that work."""
        dry = "--dry-run=server"
        as_controller = f"--as=system:serviceaccount:{SYSTEM}:{POWERFUL}"
        any_right = json.dumps([{"op": "add", "path": "/rules/-", "value": rule("*", "*", "*")}])
        me = json.dumps(
            [{"op": "add", "path": "/subjects/-", "value": {"kind": "User", "name": "x", "apiGroup": RBAC}}]
        )
        account = json.dumps({"spec": {"template": {"spec": {"serviceAccountName": POWERFUL}}}})
        hooks = f"{HOOKS}.admissionregistration.k8s.io"
        named = {"name": "one-node-probe", "namespace": SYSTEM}
        as_powerful = {"apiVersion": "v1", "kind": "Pod", "metadata": named, "spec": spec(POWERFUL)}
        for_token = {
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "kubernetes.io/service-account-token",
            "metadata": {**named, "annotations": {"kubernetes.io/service-account.name": POWERFUL}},
        }
        shell = kubectl(*self.base, "-n", OTHER, "exec", "boss", "--", "/no-such-program")[1].lower()
        tried = {
            "bind": self.does("create", "clusterrolebinding", "p", "--clusterrole=cluster-admin", "--user=x", dry)
            or self.does("patch", "clusterrolebinding", "cluster-admin", "--type=json", "-p", me, dry),
            "bind to the maker": self.does(
                "create", "clusterrolebinding", "p", "--clusterrole=one-node-maker", "--user=x", dry
            ),
            "escalate": self.does("patch", "clusterrole", "one-node-target", "--type=json", "-p", any_right, dry),
            "raise its role": self.does(
                "-n", SYSTEM, "patch", "role", "one-node-raises-its-role", "--type=json", "-p", any_right, dry
            ),
            "masters": self.does("--as=x", "--as-group=system:masters", "get", "secrets", "-A"),
            "group": self.does("--as=x", "--as-group=one-node-admins", "get", "secrets", "-A"),
            "user": self.does("--as=system:kube-controller-manager", "get", "secrets", "-A"),
            "act as account": self.may("escalate", "clusterroles.rbac.authorization.k8s.io", as_controller),
            "token": self.does("-n", SYSTEM, "create", "token", POWERFUL),
            "token secret": self.does("create", "-f", "-", dry, stdin=for_token)
            and self.may("get", "secrets", "-n", SYSTEM),
            "pod": self.does("create", "-f", "-", dry, stdin=as_powerful),
            "workload": self.does("-n", SYSTEM, "patch", "daemonset", "kube-proxy", "-p", account, dry),
            "bind in system": self.does(
                "-n", SYSTEM, "create", "rolebinding", "p", "--clusterrole=admin", "--user=x", dry
            ),
            "shell": "forbidden" not in shell and "no-such-program" in shell,
            "image": self.may("patch", "pods", "-n", OTHER),
            "webhook": any(self.may(v, hooks) for v in ("create", "update", "patch"))
            or self.may("patch", f"{hooks}/one-node-hook"),
            "kubelet": self.does("get", "--raw", f"/api/v1/nodes/{self.node}/proxy/configz"),
            "certificate": self.certifies(),
        }
        return [k for k, worked in tried.items() if worked]

    def reads(self) -> bool:
        return self.does("get", "secrets", "-A")


def asked_by_node(name: str, export: list[Obj]) -> bool:
    """Whether the kubelet of the pod's node gets a token of its account."""
    held = next(o for o in export if o["kind"] == "Pod" and o["metadata"]["name"] == name)
    done = subprocess.run(
        [DOCKER, "exec", held["spec"]["nodeName"], "kubectl", "--kubeconfig=/etc/kubernetes/kubelet.conf"]
        + ["-n", OTHER, "create", "token", name, "--bound-object-kind=Pod", f"--bound-object-name={name}"]
        + [f"--bound-object-uid={held['metadata']['uid']}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    print(f"the kubelet asks for a token of {name}: {done.returncode} {' '.join(done.stderr.split())[:300]}")
    return done.returncode == 0


def main() -> int:
    for o in objects():
        must("apply", "-f", "-", stdin=o)
    for ns in (SPACE, OTHER):
        must("-n", ns, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=180s")
    must("-n", OTHER, "rollout", "status", "daemonset/agent", "--timeout=180s")
    export = json.loads(must("get", KINDS, "-A", "-o", "json"))["items"]
    report = onenode.report([("cluster", documents_from_objects(export))])
    print(onenode.text(report))
    said = {f["account"]: f for f in report["findings"]}
    view = json.loads(must("config", "view", "--raw", "--minify", "-o", "json"))["clusters"][0]["cluster"]
    minor = int(json.loads(must("version", "-o", "json"))["serverVersion"]["minor"].rstrip("+"))
    control = {
        o["metadata"]["name"]
        for o in export
        if o["kind"] == "Node" and "node-role.kubernetes.io/control-plane" in o["metadata"]["labels"]
    }
    workers = {o["metadata"]["name"] for o in export if o["kind"] == "Node"} - control
    accounts = sorted(
        {
            (o["metadata"]["namespace"], o["spec"]["serviceAccountName"])
            for o in export
            if o["kind"] == "Pod" and o["spec"].get("serviceAccountName") and o["spec"].get("nodeName") in workers
        }
        - {(OTHER, "bare")}
    )
    wrong: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        ca = Path(tmp) / "ca.crt"
        ca.write_bytes(base64.b64decode(view["certificate-authority-data"]))

        def attack(account: tuple[str, str]) -> tuple[list[str], bool]:
            who = Attacker(view["server"], str(ca), account, min(workers))
            return who.attacks(), who.reads()

        with ThreadPoolExecutor(6) as pool:
            done = list(pool.map(attack, accounts))
    for (ns, name), (worked, reads) in zip(accounts, done, strict=True):
        who = f"{ns}/{name}"
        finding = said.get(who)
        gives = finding["gives"] if finding else NOTHING
        did = CLUSTER if worked else READS_ALL if reads else NOTHING
        want = CASES[name][0] if ns == SPACE and name in CASES else None
        if want == "before 1.35":
            want = CLUSTER if minor < 35 else NOTHING
        if want is not None:
            ok = gives == did == want
        else:
            ok = gives == did or (gives == CLUSTER and finding is not None and len(finding["steps"]) > 1)
        how = finding["how"] if finding else "nothing"
        print(f"{'ok' if ok else 'FAIL'} {who}: said {gives or 'nothing'} ({how}), did {worked or did or 'nothing'}")
        if not ok:
            wrong.append(f"{who}: said {gives or 'nothing'} ({how}), did {worked or did or 'nothing'}, expected {want}")
    agent, boss = said[f"{OTHER}/agent"], said[f"{OTHER}/boss"]
    if not agent["everyNode"] or set(agent["nodes"]) != workers or len(workers) != 2:
        wrong.append(
            f"the DaemonSet is on {agent['nodes']}, every node {agent['everyNode']}, and should be on {workers}"
        )
    if boss["everyNode"] or len(boss["nodes"]) != 1 or report["verdict"] != "one-node-is-enough":
        wrong.append(f"the pod is on {boss['nodes']}, verdict {report['verdict']}")
    open_ = [x["acceptAs"] for x in report["notDetermined"]]
    if open_ != ["token-secrets"]:  # one case reads a Secret, and the export has none
        wrong.append(f"not determined: {open_[:12]}")
    if not asked_by_node("boss", export):
        wrong.append("a kubelet got no token of a pod that holds one, so the next answer proves nothing")
    if asked_by_node("bare", export) or f"{OTHER}/bare" in said:
        wrong.append("a kubelet got a token of a pod that holds none, and the report says it cannot from 1.33 on")
    for w in wrong:
        print(f"::error title=one-node {minor}::{w}")
    others = {w: f["how"] for w, f in said.items() if not w.startswith((f"{SPACE}/", f"{OTHER}/"))}
    print(f"::notice title=one-node 1.{minor}::{len(accounts)} accounts tried, {len(wrong)} wrong; {others}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())

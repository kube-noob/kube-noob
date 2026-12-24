"""`kube-noob posture one-node` (G622): what somebody who takes one node gets, and by which rights."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from kube_noob import onenode
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects, load_documents
from tests import bounds

Obj = dict[str, Any]
RBAC = "rbac.authorization.k8s.io"
ALL = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]


def rule(group: str, resource: str, *verbs: str, names: Any = ()) -> Obj:
    return {
        "apiGroups": [group],
        "resources": [resource],
        "verbs": list(verbs),
        **({"resourceNames": list(names)} if names else {}),
    }


def account(name: str, ns: str = "app", **more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": ns}, **more}


def bound(who: str, rules: Any, ns: str = "", of: str = "app") -> list[Obj]:
    """A role with ``rules`` for the account ``who``, in one namespace or ("") in the cluster."""
    role, meta = f"r-{who}-{ns}", {"namespace": ns} if ns else {}
    kind = "" if ns else "Cluster"
    return [
        {"apiVersion": f"{RBAC}/v1", "kind": f"{kind}Role", "metadata": {"name": role, **meta}, "rules": rules},
        {
            "apiVersion": f"{RBAC}/v1",
            "kind": f"{kind}RoleBinding",
            "metadata": {"name": role, **meta},
            "roleRef": {"apiGroup": RBAC, "kind": f"{kind}Role", "name": role},
            "subjects": [{"kind": "ServiceAccount", "name": who, "namespace": of}],
        },
    ]


def node(name: str, control: bool = False) -> Obj:
    labels = {"node-role.kubernetes.io/control-plane": ""} if control else {}
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name, "labels": labels}}


def pod(name: str, sa: str, on: str, ns: str = "app", owner: Any = None, token: bool = True, **more: Any) -> Obj:
    """A pod as the cluster shows it: its token is a volume the API server added."""
    volume = {"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}
    held: Obj = {"volumeMounts": [{"name": "t", "mountPath": "/var/run/x"}]} if token else {}
    spec = {"serviceAccountName": sa, "nodeName": on, "containers": [{"name": "c", "image": "x", **held}]}
    refs = [{"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "controller": True}] if owner else []
    meta = {"name": name, "namespace": ns, "ownerReferences": refs}
    spec = {**spec, **({"volumes": [volume]} if token else {})}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec, "status": {"phase": "Running"}, **more}


def workload(kind: str, name: str, sa: str, ns: str = "app", **spec: Any) -> Obj:
    template = {"metadata": {"labels": {"a": name}}, "spec": {"serviceAccountName": sa, **spec.pop("pod", {})}}
    template["spec"]["containers"] = [{"name": "c", "image": "x"}]
    body = {"selector": {"matchLabels": {"a": name}}, "template": template, **spec}
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": ns}, "spec": body}


#: Every cluster has some bindings: with these the RBAC in the files is not simply missing.
SOME = [*bound("other", [rule("", "configmaps", "get")]), *bound("other", [rule("", "configmaps", "get")], ns="app")]
#: The control plane's own account that may add any right to a role, as every cluster binds it.
AGGREGATOR = [
    account("clusterrole-aggregation-controller", "kube-system"),
    *bound(
        "clusterrole-aggregation-controller",
        [rule(RBAC, "clusterroles", "escalate", "get", "list", "patch", "update", "watch")],
        of="kube-system",
    ),
]


def ask(*objects: Obj, accept: Any = ()) -> Obj:
    docs = documents_from_objects([*objects, *SOME])
    return onenode.report([("x.yaml", docs)], accept)


def one(rules: Any, ns: str = "", *more: Obj) -> Obj:
    """What a Deployment's account ``a`` with these rights gives."""
    return ask(account("a"), workload("Deployment", "w", "a"), *bound("a", rules, ns), *AGGREGATOR, *more)


def gives(r: Obj) -> dict[str, str]:
    return {f["account"]: f["gives"] for f in r["findings"]}


CRB, CR = "clusterrolebindings", "clusterroles"
CSR = "certificates.k8s.io"


@pytest.mark.parametrize(
    ("rules", "said"),
    [
        (ALL, "anything"),
        ([rule(RBAC, CR, "bind"), rule(RBAC, CRB, "create")], "cluster-admin"),
        ([rule(RBAC, CR, "bind"), rule(RBAC, CRB, "patch")], "cluster-admin"),
        ([rule(RBAC, CR, "bind", names=["cluster-admin"]), rule(RBAC, CRB, "create")], "ClusterRole/cluster-admin"),
        ([rule(RBAC, CR, "escalate", "update")], "any right to a ClusterRole"),
        ([rule("", "users", "impersonate")], "any user"),
        ([rule("", "groups", "impersonate"), rule("", "users", "impersonate", names=["x"])], "system:masters"),
        ([rule("", "nodes/proxy", "get")], "kubelets"),
        ([rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "update")], "rewrite every new pod"),
        (
            [rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "patch", names=["mine"])],
            "MutatingWebhookConfiguration mine",
        ),
        (
            [
                rule(CSR, "certificatesigningrequests", "create"),
                rule(CSR, "certificatesigningrequests/approval", "update"),
                rule(CSR, "signers", "approve", names=["kubernetes.io/kube-apiserver-client"]),
            ],
            "certificate",
        ),
        ([rule("", "pods", "create")], "becomes kube-system/clusterrole-aggregation-controller"),
        ([rule("apps", "daemonsets", "patch")], "change daemonsets in every namespace"),
        ([rule("", "serviceaccounts/token", "create")], "token of any ServiceAccount in every namespace"),
        ([rule("", "serviceaccounts", "impersonate")], "act as any ServiceAccount in every namespace"),
        ([rule(RBAC, CR, "bind"), rule(RBAC, "rolebindings", "create")], "any right in every namespace"),
    ],
)
def test_a_right_that_takes_the_cluster(rules: Any, said: str) -> None:
    r = one(rules)
    assert gives(r) == {"app/a": "the cluster"} and said in r["findings"][0]["how"], r["findings"]
    assert onenode.exit_code(r) == 1 and r["verdict"] == "one-node-is-enough"
    assert all(s["evidence"] for s in r["findings"][0]["steps"])


@pytest.mark.parametrize(
    "rules",
    [
        [rule(RBAC, CR, "bind")],
        [rule(RBAC, CRB, "create")],
        [rule(RBAC, CR, "bind", names=["r-other-"]), rule(RBAC, CRB, "create")],
        [rule(RBAC, CR, "escalate")],
        [rule(RBAC, CR, "update")],
        [rule("", "groups", "impersonate")],
        [rule("", "groups", "impersonate", names=["devs"]), rule("", "users", "impersonate", names=["x"])],
        [rule("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "get", "list")],
        [rule(CSR, "certificatesigningrequests", "create")],
        [
            rule(CSR, "certificatesigningrequests", "create"),
            rule(CSR, "certificatesigningrequests/approval", "update"),
            rule(CSR, "signers", "approve", names=["kubernetes.io/kubelet-serving"]),
        ],
        [rule("metrics.k8s.io", "pods", "create"), rule("", "pods", "get", "list", "delete")],
        [rule("", "pods", "create", names=["mine"])],
        [rule("", "nodes", "get", "patch"), rule("", "configmaps", "*")],
        [{"nonResourceURLs": ["*"], "verbs": ["*"]}],
    ],
)
def test_a_right_that_takes_nothing_by_itself(rules: Any) -> None:
    r = one(rules)
    assert r["findings"] == [] and r["verdict"] == "ok" and onenode.exit_code(r) == 0, r


def test_every_secret_is_not_the_cluster() -> None:
    r = one([rule("", "secrets", "list")])
    assert gives(r) == {"app/a": "every Secret"} and r["verdict"] == "one-node-reads-every-secret"
    assert onenode.exit_code(r) == 1 and r["nodesThatGiveTheCluster"] == 0
    token = {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/service-account-token",
        "metadata": {
            "name": "old",
            "namespace": "kube-system",
            "annotations": {"kubernetes.io/service-account.name": "clusterrole-aggregation-controller"},
        },
    }
    r = one([rule("", "secrets", "list")], "", token)
    assert gives(r) == {"app/a": "the cluster"} and "Secret kube-system/old, a token" in r["findings"][0]["how"]


def test_a_right_in_one_namespace_is_followed() -> None:
    create = [rule("", "pods", "create")]
    assert one(create, "app")["findings"] == [], "nobody in app has more"
    r = one(create, "kube-system")
    assert gives(r) == {"app/a": "the cluster"} and len(r["findings"][0]["steps"]) == 2
    # through two accounts, each in its own namespace
    r = one(create, "mid", account("m", "mid"), *bound("m", create, "kube-system", of="mid"))
    assert [s["account"] for s in r["findings"][0]["steps"]] == [
        "app/a",
        "mid/m",
        "kube-system/clusterrole-aggregation-controller",
    ]


def test_running_pods_give_only_the_accounts_that_run() -> None:
    execs = [rule("", "pods/exec", "create")]
    assert one(execs, "kube-system")["findings"] == [], "no pod runs as the controller"
    there = pod("p", "clusterrole-aggregation-controller", "n1", "kube-system")
    r = ask(account("a"), pod("w", "a", "n1"), *bound("a", execs, "kube-system"), *AGGREGATOR, there)
    assert "app/a" in gives(r)


def test_an_account_that_does_not_exist_is_nobody() -> None:
    dangling = AGGREGATOR[1:]
    objects = [account("a"), workload("Deployment", "w", "a"), *bound("a", [rule("", "pods", "create")], "kube-system")]
    assert ask(*objects, *dangling, account("default", "kube-system"))["findings"] == []
    assert ask(*objects, *dangling)["findings"], "no account of that namespace is in the files, so it may exist"


def test_which_nodes() -> None:
    nodes = [node("c1", control=True), node("n1"), node("n2"), node("n3")]
    ds = workload("DaemonSet", "agent", "a")
    rest = [pod(f"q{i}", "default", f"n{i}") for i in (1, 2, 3)]
    pods = [pod(f"p{i}", "a", n, owner=("DaemonSet", "agent")) for i, n in enumerate(("c1", "n1", "n2", "n3"))]
    base = [account("a"), account("default"), *bound("a", ALL), *nodes, ds, *rest]
    r = ask(*base, *pods)
    [f] = r["findings"]
    assert f["everyNode"] and f["nodes"] == ["n1", "n2", "n3"] and f["workloads"] == ["DaemonSet/app/agent"]
    assert "takes any one node takes the cluster" in onenode.text(r) and "own Deployment" in f["fix"]
    r = ask(*base, *pods[:2])
    assert not r["findings"][0]["everyNode"] and r["findings"][0]["where"] == "on 1 of 3 nodes"
    assert "1 of 3 nodes give the cluster" in onenode.text(r)
    r = ask(*base, pods[0])
    assert r["findings"] == [] and r["verdict"] == "ok", "a control-plane node is the cluster already"


def test_files_without_pods() -> None:
    ds = workload("DaemonSet", "agent", "a")
    r = ask(account("a"), *bound("a", ALL), ds)
    assert r["findings"][0]["everyNode"] and "on every node" in r["findings"][0]["where"]
    ds["spec"]["template"]["spec"]["nodeSelector"] = {"gpu": "yes"}
    assert not ask(account("a"), *bound("a", ALL), ds)["findings"][0]["everyNode"]
    ds["spec"]["template"]["spec"]["nodeSelector"] = {"node-role.kubernetes.io/control-plane": ""}
    assert ask(account("a"), *bound("a", ALL), ds)["findings"] == []
    assert ask(account("a"), *bound("a", ALL), workload("Deployment", "w", "a", replicas=0))["findings"] == []


def test_a_pod_that_holds_no_token() -> None:
    held = [account("a"), *bound("a", ALL)]
    assert ask(*held, pod("p", "a", "n1", token=False))["findings"] == [], "a running pod shows what was mounted"
    off = workload("Deployment", "w", "a", pod={"automountServiceAccountToken": False})
    assert ask(*held, off)["findings"] == []
    done = pod("p", "a", "n1")
    done["status"]["phase"] = "Succeeded"
    assert ask(*held, done, pod("q", "default", "n1"))["findings"] == []
    vault = pod("p", "a", "n1")
    vault["spec"]["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["audience"] = "vault"
    r = ask(*held, vault)
    assert r["findings"] == [] and "another audience" in str(r["notes"])


def test_the_group_every_node_is_in() -> None:
    r = ask(account("a"), workload("Deployment", "w", "a"), *AGGREGATOR)
    assert r["findings"] == []
    grant = {
        "apiVersion": f"{RBAC}/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "old"},
        "roleRef": {"apiGroup": RBAC, "kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "Group", "name": "system:nodes"}],
    }
    r = ask(account("a"), workload("Deployment", "w", "a"), grant)
    assert gives(r) == {"group system:nodes": "the cluster"} and r["findings"][0]["everyNode"]
    assert "Delete the binding" in r["findings"][0]["fix"]


def test_a_role_that_is_not_in_the_files() -> None:
    objects = [account("a"), workload("Deployment", "w", "a"), bound("a", ALL)[1]]
    r = ask(*objects)
    key = "app/a:ClusterRole/r-a-"
    assert onenode.exit_code(r) == 5 and [x["acceptAs"] for x in r["notDetermined"]] == [key]
    r = ask(*objects, accept=[key])
    assert onenode.exit_code(r) == 0 and r["acceptedUndetermined"]


def test_an_aggregated_role_read_from_a_cluster_is_whole() -> None:
    role, binding = bound("a", [rule("", "pods", "get")])
    role["aggregationRule"] = {"clusterRoleSelectors": [{"matchLabels": {"x": "y"}}]}
    objects = [account("a"), workload("Deployment", "w", "a"), binding]
    assert onenode.exit_code(ask(*objects, role)) == 5
    role["metadata"]["uid"] = "1"
    assert onenode.exit_code(ask(*objects, role)) == 0


def test_what_is_missing_is_said() -> None:
    def alone(*objects: Obj) -> str:
        docs = load_documents("\n---\n".join(json.dumps(o) for o in objects))
        r = onenode.report([("x", docs)])
        assert onenode.exit_code(r) == 5
        return str(r["notDetermined"])

    assert "no ClusterRoleBinding" in alone(workload("Deployment", "w", "a"))
    assert "no RoleBinding" in alone(workload("Deployment", "w", "a"), *SOME[:2])
    assert "no pod and no workload" in alone(*SOME)
    assert "no pod of node n2" in alone(*SOME, node("n1"), node("n2"), pod("p", "default", "n1"))
    nowhere = workload("Deployment", "w", "a")
    del nowhere["metadata"]["namespace"]
    assert "has no namespace" in alone(*SOME, nowhere)


def test_an_account_somebody_accepts(tmp_path: Path, capsys: Any) -> None:
    export = tmp_path / "e.json"
    items = [account("a"), workload("DaemonSet", "w\x1b[31m", "a"), *bound("a", ALL), *SOME]
    export.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    assert main(["posture", "one-node", "-f", str(export)]) == 1
    said = capsys.readouterr().out
    assert "HIGH app/a gives the cluster" in said and "--accept app/a" in said and "\x1b" not in said
    assert main(["posture", "one-node", "-f", str(export), "--accept", "app/a"]) == 0
    assert "kept app/a" in capsys.readouterr().out
    assert main(["posture", "one-node", "-f", str(export), "--accept", "app/a", "--accept", "app/b"]) == 5
    capsys.readouterr()
    assert main(["posture", "one-node", "-f", str(export), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["account"] == "app/a"


BOSS = [account("boss", "ops"), *bound("boss", ALL, of="ops")]
SYSTEM = "kube-system"


def on(rules: Any, ns: str = "", *more: Obj, version: str = "v1.34.1") -> Obj:
    """What the account ``a`` of a running pod gives, on a cluster of one worker."""
    here = node("n1")
    here["status"] = {"nodeInfo": {"kubeletVersion": version}}
    return ask(account("a"), here, pod("w", "a", "n1"), *bound("a", rules, ns), *AGGREGATOR, *more)


def questions(r: Obj) -> list[str]:
    return [x["acceptAs"] for x in r["notDetermined"]]


@pytest.mark.parametrize(
    ("rules", "ns", "said"),
    [
        # a role it may bind is followed like its own
        ([rule(RBAC, CR, "bind", names=["maker"]), rule(RBAC, CRB, "create")], "", "ClusterRole/maker"),
        ([rule(RBAC, CR, "bind", names=["maker"]), rule(RBAC, "rolebindings", "create")], SYSTEM, "ClusterRole/maker"),
        ([rule(RBAC, "roles", "bind"), rule(RBAC, "rolebindings", "create")], "", "Role/kube-system/all"),
        # writing one existing binding is enough
        ([rule(RBAC, CR, "bind"), rule(RBAC, CRB, "patch", names=["r-boss-"])], "", "ClusterRole/r-boss-"),
        # a name in a right over the cluster is that name in every namespace
        ([rule("", "serviceaccounts/token", "create", names=["boss"])], "", "a token of ops/boss"),
        ([rule("", "serviceaccounts", "impersonate", names=["boss"])], "", "act as ops/boss"),
        ([rule("", "users", "impersonate", names=["root"])], "", "act as user root"),
        (
            [rule("", "groups", "impersonate", names=["admins"]), rule("", "users", "impersonate", names=["x"])],
            "",
            "act as group admins",
        ),
        (
            [rule("", "groups", "impersonate", names=["system:masters"]), rule("", "serviceaccounts", "impersonate")],
            "",
            "",
        ),
        ([rule("", "secrets", "create", "get")], SYSTEM, "make a token Secret"),
        ([rule("", "pods/exec", "create")], "ops", "run commands in running pods in ops"),
        ([rule("", "pods/exec", "create", names=["b"])], "ops", "pod ops/b"),
        ([rule("", "pods", "patch")], "ops", "change the image"),
        ([rule("", "pods/exec", "get")], "ops", "get is enough before Kubernetes 1.35"),
        ([rule("apps", "deployments", "patch", names=["d"])], SYSTEM, "Deployment kube-system/d"),
        ([rule(RBAC, "roles", "escalate", "update")], SYSTEM, "add any right to Role/kube-system"),
        (
            [
                rule(CSR, "certificatesigningrequests", "create"),
                rule(CSR, "certificatesigningrequests/approval", "update"),
                rule(CSR, "signers", "approve", names=["kubernetes.io/kube-apiserver-client-kubelet"]),
            ],
            "",
            "certificate of any node",
        ),
    ],
)
def test_a_right_that_is_followed(rules: Any, ns: str, said: str) -> None:
    maker = {"apiVersion": f"{RBAC}/v1", "kind": "ClusterRole", "metadata": {"name": "maker"}}
    whole = {"apiVersion": f"{RBAC}/v1", "kind": "Role", "metadata": {"name": "all", "namespace": SYSTEM}}
    outside = {
        "apiVersion": f"{RBAC}/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "people"},
        "roleRef": {"apiGroup": RBAC, "kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "User", "name": "root"}, {"kind": "Group", "name": "admins"}],
    }
    r = on(
        rules,
        ns,
        *BOSS,
        pod("b", "boss", "n1", "ops"),
        {**maker, "rules": [rule("", "pods", "create")]},
        {**whole, "rules": ALL},
        outside,
        workload("Deployment", "d", "default", SYSTEM),
    )
    f = next(f for f in r["findings"] if f["account"] == "app/a")
    assert f["gives"] == "the cluster" and said in f["how"], f["how"]


def test_a_role_it_may_bind_that_is_not_in_the_files() -> None:
    for ns, kind in (("", CRB), (SYSTEM, "rolebindings")):
        r = on([rule(RBAC, CR, "bind", names=["ghost"]), rule(RBAC, kind, "create")], ns)
        assert onenode.exit_code(r) == 5 and questions(r) == ["app/a:ClusterRole/ghost"]


def test_pods_that_do_not_run_or_hold_no_token_give_nothing() -> None:
    execs = [rule("", "pods/exec", "create")]
    done = pod("b", "boss", "n1", "ops")
    done["status"]["phase"] = "Succeeded"
    for there in (
        workload("Deployment", "b", "boss", "ops", replicas=0),
        done,
        pod("b", "boss", "n1", "ops", token=False),
    ):
        assert "app/a" not in gives(on(execs, "ops", *BOSS, there))


def test_a_shell_by_get_depends_on_the_version() -> None:
    gets, there = [rule("", "pods/exec", "get")], [*BOSS, pod("b", "boss", "n1", "ops")]
    assert "app/a" in gives(on(gets, "ops", *there, version="v1.34.0"))
    assert "app/a" not in gives(on(gets, "ops", *there, version="v1.35.0"))
    r = on(gets, "ops", *there, version="")
    assert "app/a" not in gives(r) and "exec-by-get" in questions(r)


def test_a_token_only_the_node_can_ask_for() -> None:
    there = [*BOSS, pod("b", "boss", "n1", "ops", token=False)]
    r = on([], "", *there, version="v1.32.9")
    assert gives(r) == {"ops/boss": "the cluster"} and "its node can ask" in r["findings"][0]["where"]
    assert on([], "", *there, version="v1.33.0")["verdict"] == "ok"
    r = on([], "", *there, version="")
    assert r["findings"] == [] and questions(r) == ["tokens-a-node-can-ask-for"]


def test_a_secret_that_may_be_a_token() -> None:
    reads = [rule("", "secrets", "get", "list")]
    r = on(reads, SYSTEM)
    assert onenode.exit_code(r) == 5 and questions(r) == ["token-secrets"] and "kubectl get secrets" in onenode.text(r)
    assert on(reads, "app")["verdict"] == "ok", "no account of app takes anything"
    plain = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "s", "namespace": SYSTEM}}
    assert questions(on(reads, SYSTEM, plain)) == ["token-secrets"], "one Secret is not all of them"


def test_a_pod_whose_account_is_not_in_the_files() -> None:
    boss = [account("default", "ops"), BOSS[1], BOSS[2], pod("b", "boss", "n1", "ops")]
    assert "app/a" in gives(on([rule("", "pods", "create")], "ops", *boss))


def test_a_token_no_container_mounts_is_on_the_node() -> None:
    held = pod("p", "boss", "n1", "ops")
    del held["spec"]["containers"][0]["volumeMounts"]
    assert gives(on([], "", *BOSS, held)) == {"ops/boss": "the cluster"}
    held["spec"]["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["audience"] = (
        "https://kubernetes.default.svc"
    )
    assert gives(on([], "", *BOSS, held)) == {"ops/boss": "the cluster"}


def test_a_node_that_is_bound_by_name() -> None:
    grant = bound("x", ALL)
    grant[1]["subjects"] = [{"kind": "User", "name": "system:node:n1"}]
    r = on([], "", *grant)
    assert gives(r) == {"user system:node:n1": "the cluster"} and r["findings"][0]["nodes"] == ["n1"]


def test_a_cluster_of_control_plane_nodes_only() -> None:
    ds = workload(
        "DaemonSet", "agent", "boss", "ops", pod={"nodeSelector": {"node-role.kubernetes.io/control-plane": ""}}
    )
    r = ask(node("c1", control=True), *BOSS, ds, pod("q", "default", "c1"))
    assert "ops/boss" in gives(r) and "all of them are counted" in str(r["notes"])


@pytest.mark.parametrize("text", ["[]", '[{"kind": "ClusterRole"}]', '{"items": []}', '"words"', '{"kind": 3}'])
def test_a_document_that_is_no_object(text: str) -> None:
    good = json.dumps({"apiVersion": "v1", "kind": "List", "items": [workload("Deployment", "w", "a"), *SOME]})
    r = onenode.report([("good", load_documents(good)), ("bad", load_documents(text))])
    if text == "[]":
        assert onenode.exit_code(r) in (0, 5)
    else:
        assert onenode.exit_code(r) == 5 and questions(r)[0].startswith("unread:bad:")


def test_each_object_that_cannot_be_read_is_accepted_by_itself() -> None:
    bad = [{**bound(n, ALL)[1], "subjects": "x"} for n in "pq"]
    r = on([], "", *bad)
    assert questions(r) == ["unread:ClusterRoleBinding/r-p-", "unread:ClusterRoleBinding/r-q-"], questions(r)
    assert onenode.exit_code(on([], "", *bad)) == 5
    odd = pod("p", "a", "n1")
    odd["status"]["phase"] = ["Running"]
    assert onenode.exit_code(on([], "", odd)) == 0
    held = {"apiVersion": "v1", "kind": "ReplicationController", "metadata": {"name": "rc", "namespace": "app"}}
    spec = workload("Deployment", "w", "a")["spec"]
    r = ask(account("a"), workload("Deployment", "v", "a"), {**held, "spec": spec})
    assert questions(r) == ["unread:ReplicationController/app/rc"]


def test_the_fix_and_the_count_fit_the_workload() -> None:
    nodes = [node("n1"), node("n2")]
    pods = [pod(f"p{n}", "boss", f"n{n}", "ops", owner=("ReplicaSet", "rs")) for n in (1, 2)]
    [f] = ask(*BOSS, *nodes, *pods)["findings"]
    assert f["everyNode"] and "own Deployment" not in f["fix"]
    r = ask(*BOSS, workload("Deployment", "w", "boss", "ops"))
    assert r["nodesThatGiveTheCluster"] is None and onenode.exit_code(r) == 1
    r = ask(*BOSS, workload("Deployment", "w", "boss", "ops"), accept=["ops/boss"])
    assert "that you did not accept" in onenode.text(r)


def test_a_secret_of_another_namespace_settles_nothing() -> None:
    elsewhere = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "s", "namespace": "app"}}
    assert questions(on([rule("", "secrets", "get", "list")], SYSTEM, elsewhere)) == ["token-secrets"]


@pytest.mark.parametrize("subjects", [[{"kind": "Group", "name": "system:nodes"}, "garbage"], "x"])
def test_a_binding_that_cannot_be_read_is_always_said(subjects: Any) -> None:
    here = node("n1")
    here["status"] = {"nodeInfo": {"kubeletVersion": "v1.33.1"}}
    grant = {**bound("x", ALL)[1], "subjects": subjects}
    r = ask(here, pod("w", "a", "n1", token=False), grant, bound("x", ALL)[0])
    assert questions(r) == ["unread:ClusterRoleBinding/r-x-"]
    assert gives(r) == ({"group system:nodes": "the cluster"} if isinstance(subjects, list) else {})


def test_a_template_without_a_token_is_asked_about_too() -> None:
    off = workload("Deployment", "w", "boss", "ops", pod={"automountServiceAccountToken": False})
    assert questions(ask(*BOSS, off)) == ["tokens-a-node-can-ask-for"]
    here = node("n1")
    here["status"] = {"nodeInfo": {"kubeletVersion": "v1.31.0"}}
    assert gives(ask(*BOSS, off, here)) == {"ops/boss": "the cluster"}


def test_roles_with_a_colon_are_accepted_one_by_one() -> None:
    roles = [{**bound("a", "x")[0], "metadata": {"name": f"system:{n}"}} for n in "pq"]
    ties = [bound("a", [])[1] | {"metadata": {"name": n}} for n in "pq"]
    for tie, held in zip(ties, roles, strict=True):
        tie["roleRef"] = {**tie["roleRef"], "name": held["metadata"]["name"]}
    r = on([], "", *roles, *ties)
    assert {"app/a:ClusterRole/system:p", "app/a:ClusterRole/system:q"} <= set(questions(r))


def test_versions_that_do_not_agree_settle_nothing() -> None:
    virtual = node("n9")
    virtual["status"] = {"nodeInfo": {"kubeletVersion": "v1.35.0-vk-azure-aci-1.6.2"}}
    there = [*BOSS, pod("b", "boss", "n1", "ops"), virtual, pod("v", "default", "n9")]
    r = on([rule("", "pods/exec", "get")], "ops", *there)
    assert "exec-by-get" in questions(r) and "app/a" not in gives(r)


def test_an_account_a_binding_waits_for() -> None:
    makes = [rule("", "serviceaccounts", "create"), rule("", "pods", "create")]
    waiting = [account("default", "ops"), *BOSS[1:]]
    r = on(makes, "ops", *waiting)
    assert gives(r) == {"app/a": "the cluster"} and "may create ServiceAccount ops/boss" in r["findings"][0]["how"]
    assert on(makes[1:], "ops", *waiting)["findings"] == []


def test_a_namespace_known_only_by_a_binding_has_a_default_account() -> None:
    grant = bound("x", ALL)
    grant[1]["subjects"] = [{"kind": "Group", "name": "system:serviceaccounts:far"}]
    assert "app/a" in gives(on([rule("", "pods", "create")], "far", *grant))


def test_a_workload_of_another_kind_is_said_unless_its_pods_are_there() -> None:
    held = {"apiVersion": "v1", "kind": "ReplicationController", "metadata": {"name": "rc", "namespace": "ops"}}
    held["spec"] = workload("Deployment", "w", "boss")["spec"]
    assert questions(on([], "", *BOSS, held)) == ["unread:ReplicationController/ops/rc"]
    theirs = pod("rc-1", "default", "n1", "ops", owner=("ReplicationController", "rc"))
    assert on([], "", *BOSS, held, theirs)["verdict"] == "ok"


@pytest.mark.parametrize("ns", ["User", "Group"])
def test_a_namespace_that_reads_like_a_kind(ns: str) -> None:
    r = on([], "", pod("p", "y", "n1", ns), account("y", ns), *bound("y", ALL, of=ns))
    assert onenode.exit_code(r) == 5 and "no cluster can have" in str(r["notDetermined"])


def test_a_name_is_accepted_as_it_is_printed() -> None:
    odd = [workload("Deployment", "w", "a\nb"), *bound("a\nb", ALL)]
    printed = ask(*odd)["findings"][0]["account"]
    assert "\n" not in printed and ask(*odd, accept=[printed])["verdict"] == "ok"


def test_bindings_in_many_namespaces() -> None:
    objects = []
    for n in range(300):
        role, binding = bound(f"g{n}", [rule("", "pods", "get")], f"ns{n}")
        binding["subjects"] = [{"kind": "Group", "name": "system:serviceaccounts"}]
        objects += [role, binding, pod("p", f"a{n}", "n1", f"ns{n}")]
    with bounds.bounded(bounds.LINEAR, honest_seconds=1.0, guards="300 accounts, a binding in 300 namespaces"):
        assert ask(*objects)["verdict"] == "ok"


def test_a_whole_cluster_in_one_file(tmp_path: Path, capsys: Any) -> None:
    objects = [*AGGREGATOR, *SOME]
    for n in range(400):
        objects += [account(f"a{n}", f"ns{n}"), workload("Deployment", "w", f"a{n}", f"ns{n}")]
        objects += bound(f"a{n}", [rule("", "pods", "create")], f"ns{(n + 1) % 400}", of=f"ns{n}")
    export = tmp_path / "e.json"
    export.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))
    start = time.monotonic()
    assert main(["posture", "one-node", "-f", str(export)]) == 0 and time.monotonic() - start < 60
    many = [node(f"n{n}") for n in range(20_001)]
    export.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": many}))
    assert main(["posture", "one-node", "-f", str(export)]) == 4 and "posture one-node" in capsys.readouterr().err

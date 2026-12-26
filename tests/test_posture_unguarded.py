"""`posture unguarded` (G678): what the guards of a cluster do with the next request on each attack path.

scripts/unguarded_kind_test.py sends the same requests to a real API server (1.33 and 1.37)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, unguarded
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
RBAC, ADMISSION = "rbac.authorization.k8s.io", "admissionregistration.k8s.io"
PSA = "pod-security.kubernetes.io/"


def space(name: str, **levels: str) -> Obj:
    labels = {f"{PSA}{k}": v for k, v in levels.items()}
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}


def account(name: str, ns: str = "shop") -> Obj:
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": ns}}


def rule(verbs: str, resources: str, group: str = "", **more: Any) -> Obj:
    return {"apiGroups": [group], "resources": resources.split(), "verbs": verbs.split(), **more}


def rights(*rules: Obj, who: str = "web", at: str = "", role: str = "r", of: str = "shop") -> list[Obj]:
    """A ClusterRole, bound to an account in one namespace or everywhere."""
    api = f"{RBAC}/v1"
    kind = "RoleBinding" if at else "ClusterRoleBinding"
    about = {"name": f"{role}-{at or 'all'}", **({"namespace": at} if at else {})}
    return [{"apiVersion": api, "kind": "ClusterRole", "metadata": {"name": role}, "rules": list(rules)},
            {"apiVersion": api, "kind": kind, "metadata": about,
             "roleRef": {"apiGroup": RBAC, "kind": "ClusterRole", "name": role},
             "subjects": [{"kind": "ServiceAccount", "name": who, "namespace": of}]}]  # fmt: skip


def pod(name: str, ns: str = "shop", **box: Any) -> Obj:
    held = {"name": "c", "image": "registry.example/app@sha256:" + "1" * 64, **box}
    about = {"name": name, "namespace": ns, "labels": {"app": name}}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": about,
            "spec": {"serviceAccountName": "default", "containers": [held]},
            "status": {"phase": "Running"}}  # fmt: skip


def web(ready: int = 1, **box: Any) -> list[Obj]:
    """What can be reached from outside."""
    labels = {"app": "web"}
    held = {"name": "c", "image": "registry.example/app:1", **box}
    template = {"metadata": {"labels": labels}, "spec": {"serviceAccountName": "web", "containers": [held]}}
    front = {"type": "LoadBalancer", "selector": labels, "ports": [{"port": 80}]}
    about = {"name": "web", "namespace": "shop"}
    return [{"apiVersion": "v1", "kind": "Service", "metadata": about, "spec": front},
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": about, "status": {"readyReplicas": ready},
             "spec": {"selector": {"matchLabels": labels}, "template": template}},
            space("shop"), account("web")]  # fmt: skip


def policy(name: str, expression: str, resources: str = "pods", group: str = "", actions: tuple[str, ...] = ("Deny",),
           operations: tuple[str, ...] = ("CREATE", "UPDATE"), skip: str = "") -> list[Obj]:  # fmt: skip
    spec: Obj = {"failurePolicy": "Fail", "validations": [{"expression": expression}], "matchConstraints": {
        "resourceRules": [{"apiGroups": [group], "apiVersions": ["*"], "operations": list(operations),
                           "resources": resources.split()}]}}  # fmt: skip
    if skip:
        spec["matchConditions"] = [{"name": "skip", "expression": skip}]
    api, kind = f"{ADMISSION}/v1", "ValidatingAdmissionPolicy"
    return [{"apiVersion": api, "kind": kind, "metadata": {"name": name}, "spec": spec},
            {"apiVersion": api, "kind": f"{kind}Binding", "metadata": {"name": name},
             "spec": {"policyName": name, "validationActions": list(actions)}}]  # fmt: skip


#: A guard that has nothing to say about any of this, so that the files are not without one
OTHER = policy("other", "true", "configmaps")
MAKE = rule("create", "pods")


def ask(*objects: Any, **more: Any) -> Obj:
    items: list[Obj] = []
    todo = list(objects)
    while todo:
        x = todo.pop(0)
        todo[:0] = x if isinstance(x, list) else []
        items += [] if isinstance(x, list) else [x]
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": [*OTHER, *items]})
    return unguarded.report([("e.json", load_documents(text))], **more)


def ways(r: Obj) -> dict[str, tuple[str, str]]:
    return {m["does"]: (m["state"], " | ".join(m["said"])) for f in r["findings"] for m in f["ways"]}


def the(r: Obj) -> tuple[str, str]:
    held = list(ways(r).values())
    assert len(held) == 1, r
    return held[0]


def closed(r: Obj) -> str:
    assert r["verdict"] == "ok" and unguarded.exit_code(r) == 0 and not r["findings"], r
    return " | ".join(x["what"] for x in r["refused"])


def dark(r: Obj) -> str:
    assert r["verdict"] == "not-determined" and unguarded.exit_code(r) == 5 and not r["findings"], r
    return " | ".join(x["what"] for x in r["notDetermined"])


# ------------------------------------------------------------------------------------------------- the pod itself


def test_a_workload_that_a_guard_would_refuse_and_that_runs() -> None:
    bad = {"securityContext": {"privileged": True}}
    state, said = the(ask(web(**bad)))
    assert state == "open" and said == "its pod is let in"
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web(**bad)]
    r = ask(strict)
    state, said = the(r)
    assert state == "refused-but-running" and "Pod Security (enforce baseline)" in said and "runs on" in said
    assert r["findings"][0]["id"] == "from-before-the-guard" and r["verdict"] == "at-risk"
    gone = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web(ready=0, **bad)]
    assert "its pod refused by Pod Security (enforce baseline)" in closed(ask(gone))
    told = [o if o["kind"] != "Namespace" else space("shop", warn="baseline") for o in web(**bad)]
    r = ask(told)
    assert the(r)[0] == "only-reported" and r["findings"][0]["id"] == "only-reported"
    assert "Pod Security (warn baseline)" in the(r)[1] and "policy ready" in r["findings"][0]["fix"]


def test_a_pod_of_an_operator_is_not_known() -> None:
    ray = {"apiVersion": "ray.io/v1", "kind": "RayCluster", "metadata": {"name": "r", "namespace": "shop"}, "spec": {
        "headGroupSpec": {"serviceType": "LoadBalancer", "template": {"spec": {"containers": [
            {"name": "h", "image": "i", "securityContext": {"privileged": True}}]}}}}}  # fmt: skip
    assert "made by an operator" in dark(ask(space("shop"), ray))


# ------------------------------------------------------------------------------------------------- making a pod


def test_whoever_may_make_a_pod() -> None:
    r = ask(web(), rights(MAKE, at="shop"))
    state, said = the(r)
    assert state == "open" and said == "a pod with a privileged container is let in"
    assert r["findings"][0]["severity"] == "medium" and "Deployment/shop/web, reached by internet" in str(r)
    assert ask(web(), rights(MAKE, at="shop"), accepted=[r["findings"][0]["acceptAs"]])["verdict"] == "ok"
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web()]
    said = closed(ask(strict, rights(MAKE, at="shop")))
    assert "all 8 pods that were tried refused by Pod Security (enforce baseline) of namespace shop" in said


def test_a_guard_that_forgets_the_containers_that_run_first() -> None:
    plain = policy("no-privileged", "object.spec.containers.all(c, !c.?securityContext.?privileged.orValue(false))")
    rest = policy("no-paths", "!has(object.spec.volumes)") + policy(
        "no-capabilities", "object.spec.containers.all(c, size(c.?securityContext.?capabilities.?add.orValue([])) == 0)"
    )
    state, said = the(ask(web(), rights(MAKE, at="shop"), plain, rest))
    assert state == "open" and "a pod with a privileged init container is let in" in said
    # One danger is not all of them.
    everywhere = "(object.spec.containers + object.spec.?initContainers.orValue([]))"
    full = policy("no-privileged", f"{everywhere}.all(c, !c.?securityContext.?privileged.orValue(false))")
    state, said = the(ask(web(), rights(MAKE, at="shop"), full))
    assert "the node's root directory as a volume" in said
    caps = policy("no-caps", f"{everywhere}.all(c, size(c.?securityContext.?capabilities.?add.orValue([])) == 0)")
    said = closed(ask(web(), rights(MAKE, at="shop"), full, rest[:2], caps))
    for name in ("no-privileged", "no-paths", "no-caps"):
        assert f"ValidatingAdmissionPolicy {name}" in said


def test_a_guard_that_leaves_the_controllers_out() -> None:
    skip = "!request.userInfo.username.startsWith('system:serviceaccount:kube-system:')"
    none = policy("no-pods-of-that-kind", "false", skip=skip)
    make = rights(rule("create", "pods"), rule("create", "deployments", "apps"), at="shop")
    state, said = the(ask(web(), make, none))
    # Even an ordinary pod is refused when it is made alone, so only the way through the Deployment is open.
    assert state == "open" and "a pod with a privileged container, through a Deployment is let in" in said
    assert "refuses the harmless pods too" in dark(ask(web(), rights(MAKE, at="shop"), policy("shut", "false")))


def test_a_guard_that_refuses_for_something_else_is_none() -> None:
    owner = policy("owner", "has(object.metadata.labels) && 'owner' in object.metadata.labels")
    assert "refuses the harmless pods too" in dark(ask(web(), rights(MAKE, at="shop"), owner))
    runs = pod("shop-app")
    runs["metadata"]["labels"]["owner"] = "us"  # somebody who looks at what runs there knows how to get in
    state, said = the(ask(web(), rights(MAKE, at="shop"), owner, runs))
    assert state == "open" and "a privileged container" in said


def test_a_guard_that_only_warns() -> None:
    warns = policy("no-privileged", "false", actions=("Warn",))
    state, said = the(ask(web(), rights(MAKE, at="shop"), warns))
    assert state == "open"  # it warns of the harmless pod as well, so it says nothing of the danger
    everywhere = "(object.spec.containers + object.spec.?initContainers.orValue([]))"
    danger = (f"!has(object.spec.volumes) && {everywhere}.all(c, !c.?securityContext.?privileged.orValue(false) && "
              "size(c.?securityContext.?capabilities.?add.orValue([])) == 0)")  # fmt: skip
    state, said = the(ask(web(), rights(MAKE, at="shop"), policy("danger", danger, actions=("Audit",))))
    assert state == "only-reported" and "only reported by ValidatingAdmissionPolicy danger" in said
    assert "ValidatingAdmissionPolicy danger" in closed(ask(web(), rights(MAKE, at="shop"), policy("danger", danger)))


def test_an_ordinary_pod_that_runs_as_a_strong_account() -> None:
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="restricted") for o in web()]
    boss = [account("boss"), *rights(rule("*", "*", "*"), who="boss", role="all")]
    state, said = the(ask(strict, rights(MAKE, at="shop"), boss))
    assert state == "open" and "an ordinary pod that runs as shop/boss, which may do anything in the cluster" in said
    no = policy("no-boss", "object.spec.serviceAccountName != 'boss'")
    assert "ValidatingAdmissionPolicy no-boss" in closed(ask(strict, rights(MAKE, at="shop"), boss, no))
    lister = [account("boss"), *rights(rule("get list", "secrets"), who="boss", role="all")]
    assert "Pod Security" in closed(ask(strict, rights(MAKE, at="shop"), lister))


def test_whoever_may_only_change_a_workload() -> None:
    change = rights(rule("get patch", "deployments", "apps"), at="shop")
    state, said = the(ask(web(), change))
    assert state == "open" and "a privileged container, by changing Deployment web is let in" in said
    empty = [space("empty"), *rights(rule("patch", "deployments", "apps"), at="empty")]
    assert "none of that kind is in the files" in dark(ask(web(), empty))


def test_a_right_in_every_namespace() -> None:
    spaces = [space(f"s{i}", enforce="baseline") for i in range(3)]
    r = ask(web(), spaces, rights(MAKE))
    m = r["findings"][0]["ways"][0]
    assert m["state"] == "open" and m["namespaces"] == ["shop"] and m["said"][0].startswith("in shop: ")
    many = [space(f"s{i}") for i in range(9)]
    m = ask(web(), many, rights(MAKE))["findings"][0]["ways"][0]
    assert len(m["namespaces"]) == 10 and m["said"][-1] == "and in 7 more namespaces"
    no = [o for o in web() if o["kind"] != "Namespace"]
    assert "no namespace is in the files" in dark(ask(no, rights(MAKE)))


# ------------------------------------------------------------------------------------------------- the other rights


@pytest.mark.parametrize(("rules", "resources", "expression", "said"), [
    ([rule("create", "pods/exec")], "pods/exec", "false", "a command in pod shop/app"),
    ([rule("get", "pods/portforward")], "pods/portforward", "false", "a connection to pod shop/app"),
    ([rule("create", "serviceaccounts/token")], "serviceaccounts/token", "false", "a token of shop/web"),
    ([rule("get", "nodes/proxy")], "nodes/proxy", "false", "the kubelet of node n1"),
    ([rule("patch", "pods/ephemeralcontainers")], "pods/ephemeralcontainers",
     "object.spec.ephemeralContainers.all(c, !c.securityContext.privileged)", "a privileged container in pod shop/app"),
    ([rule("create", "persistentvolumes")], "persistentvolumes", "!has(object.spec.hostPath)", "root directory"),
])  # fmt: skip
def test_the_use_of_a_right(rules: list[Obj], resources: str, expression: str, said: str) -> None:
    node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}}
    held = [web(), pod("app"), node, rights(*rules)]
    state, told = the(ask(held))
    assert state == "open" and said in told and told.endswith("is let in")
    every = ("CREATE", "UPDATE", "CONNECT")
    guard = policy("guard", expression, resources, operations=every)
    assert "refused by ValidatingAdmissionPolicy guard" in closed(ask(held, guard))
    warns = policy("guard", expression, resources, operations=every, actions=("Warn",))
    assert the(ask(held, warns))[0] == "only-reported"


def test_a_binding_and_a_webhook() -> None:
    bind = rights(rule("create", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC))
    state, said = the(ask(web(), bind))
    assert state == "open" and "a binding of itself to cluster-admin" in said
    guard = policy("no-admin", "object.roleRef.name != 'cluster-admin'", "clusterrolebindings", RBAC)
    assert "no-admin" in closed(ask(web(), bind, guard))
    raise_ = rights(rule("update escalate", "clusterroles", RBAC))
    assert "every right for its own ClusterRole/r" in the(ask(web(), raise_))[1]
    guard = policy("no-stars", "object.rules.all(r, !('*' in r.verbs))", "clusterroles", RBAC)
    assert "no-stars" in closed(ask(web(), raise_, guard))
    hooks = rights(rule("create", "mutatingwebhookconfigurations", ADMISSION))
    assert "a webhook that is sent everything" in the(ask(web(), hooks))[1]
    guard = policy("no-hooks", "false", "mutatingwebhookconfigurations", ADMISSION)
    assert "no-hooks" in closed(ask(web(), hooks, guard))


@pytest.mark.parametrize(("rules", "why"), [
    ([rule("get", "secrets")], "no guard is asked about a read"),
    ([rule("*", "*", "*")], "it may take the guards away first"),
    ([rule("impersonate", "users")], "acting as somebody else is never asked about at admission"),
])  # fmt: skip
def test_what_no_guard_ever_sees(rules: list[Obj], why: str) -> None:
    r = ask(web(), rights(*rules), policy("all", "false", "*", "*", operations=("*",)))
    state, said = the(r)
    assert state == "never-asked" and why in said and r["findings"][0]["severity"] == "high"
    assert r["findings"][0]["fix"].startswith("No guard helps here. Take the right away")


# ------------------------------------------------------------------------------------------------- the other guards


def kyverno(action: str = "Enforce", name: str = "no-privileged") -> Obj:
    small = {"=(securityContext)": {"=(privileged)": "false", "=(capabilities)": {"X(add)": "null"}}}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name}, "spec": {
        "validationFailureAction": action, "background": True, "rules": [{
            "name": "check", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]}, "validate": {
                "message": "no", "pattern": {"spec": {
                    "=(volumes)": [{"X(hostPath)": "null"}],
                                                      "=(initContainers)": [small],
                    "containers": [small]}}}}]}}  # fmt: skip


def hook(name: str = "kyverno-resource-validating-webhook-cfg", resources: str = "pods", **more: Any) -> Obj:
    labels = {"webhook.kyverno.io/managed-by": "kyverno"} if name.startswith("kyverno") else {}
    return {"apiVersion": f"{ADMISSION}/v1", "kind": "ValidatingWebhookConfiguration",
            "metadata": {"name": name, "labels": labels}, "webhooks": [{
                "name": f"{name}.example.com", "failurePolicy": "Fail", "sideEffects": "None",
                "admissionReviewVersions": ["v1"], "clientConfig": {"service": {"namespace": "k", "name": "s"}},
                "rules": [{"apiGroups": ["*"], "apiVersions": ["*"], "operations": ["*"],
                           "resources": resources.split()}], **more}]}  # fmt: skip


def test_kyverno_is_asked_where_its_webhook_is() -> None:
    make = [web(), rights(MAKE, at="shop")]
    assert "Kyverno's no-privileged / check" in closed(ask(make, kyverno(), hook()))
    r = ask(make, kyverno("Audit"), hook())
    assert the(r)[0] == "only-reported" and "Kyverno's no-privileged / check" in the(r)[1]
    assert "whether Kyverno's webhook is asked is not in the files" in dark(ask(make, kyverno()))
    out = hook(namespaceSelector={"matchExpressions": [
        {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["shop"]}]})  # fmt: skip
    assert the(ask(make, kyverno(), out))[0] == "open"
    system = [web(), space("kube-system"), rights(MAKE, at="kube-system")]
    assert "Kyverno leaves namespace kube-system out" in dark(ask(system, kyverno(), hook()))
    out = {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "x", "namespace": "k"},
           "spec": {"exceptions": [{"policyName": "no-privileged", "ruleNames": ["check"]}]}}  # fmt: skip
    assert "a PolicyException takes something out" in dark(ask(make, kyverno(), hook(), out))


def test_a_webhook_that_nobody_can_read() -> None:
    make = [web(), rights(MAKE, at="shop")]
    said = dark(ask(make, hook("vault")))
    assert "ValidatingWebhookConfiguration vault" in said and "what it refuses is not in the files" in said
    assert the(ask(make, hook("vault", "services")))[0] == "open"  # it is not asked about pods
    constraint = {
        "apiVersion": "constraints.gatekeeper.sh/v1beta1",
        "kind": "K8sPSPPrivileged",
        "metadata": {"name": "p"},
        "spec": {"match": {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}]}},
    }
    gate = hook("gatekeeper-validating-webhook-configuration", "*")
    assert "Gatekeeper's K8sPSPPrivileged p may refuse it" in dark(ask(make, constraint, gate))
    constraint["spec"]["enforcementAction"] = "warn"
    assert the(ask(make, constraint, gate))[0] == "open"
    assert "what it refuses is not in the files" in dark(ask(make, gate))


def test_openshift_has_a_guard_of_its_own() -> None:
    version = {"apiVersion": "config.openshift.io/v1", "kind": "ClusterVersion", "metadata": {"name": "version"}}
    assert "security context constraints" in dark(ask(web(), rights(MAKE, at="shop"), version))


# ------------------------------------------------------------------------------------------------- the answer


def test_nothing_on_the_path_and_nothing_in_the_files() -> None:
    assert closed(ask(web())) == ""
    r = unguarded.report([("e.json", load_documents(json.dumps({"kind": "List", "apiVersion": "v1", "items": web()})))])
    assert "no admission policy and no webhook is in the files" in dark(r)
    key = r["notDetermined"][0]["acceptAs"]
    text = json.dumps({"kind": "List", "apiVersion": "v1", "items": web()})
    assert unguarded.report([("e.json", load_documents(text))], [key])["verdict"] == "ok"
    assert "nothing here is accepted as x" in dark(ask(web(), accepted=["x"]))


def test_what_is_accepted_holds_the_ways() -> None:
    r = ask(web(), rights(MAKE, at="shop"))
    key = [r["findings"][0]["acceptAs"]]
    more = rights(rule("get", "secrets"), at="shop", role="s")
    assert ask(web(), rights(MAKE, at="shop"), more, accepted=key)["verdict"] == "at-risk"


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    items = [*OTHER, *web(), *rights(MAKE, at="shop"), *rights(rule("get", "secrets"), at="shop", role="s")]
    (tmp_path / "e.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    assert cli.main(["posture", "unguarded", "-f", str(tmp_path / "e.json")]) == 1
    said = capsys.readouterr().out
    assert "kube-noob posture unguarded: at-risk" in said and "1 open, 1 never-asked" in said
    assert "  OPEN: create or change workloads (run as any ServiceAccount of the namespace) in shop" in said
    cli.main(["--format", "json", "posture", "unguarded", "-f", str(tmp_path / "e.json")])
    assert json.loads(capsys.readouterr().out)["ways"]["open"] == 1


@pytest.mark.parametrize("strange", [
    {"spec": 5}, {"spec": {"containers": 5}}, {"spec": {"containers": [5]}}, {"metadata": {"name": "app", "labels": 5}},
    {"spec": {"containers": [{"name": "c", "securityContext": 5}], "volumes": 7, "initContainers": "x"}}, {"status": 5},
])  # fmt: skip
def test_strange_pods_are_no_crash(strange: Obj) -> None:
    every = [rule("create", "pods pods/exec"), rule("patch", "pods/ephemeralcontainers")]
    ask(web(), rights(*every), {**pod("app"), **strange})

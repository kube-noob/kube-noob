"""`posture unguarded` (G678): what the guards of a cluster do with the next request on each attack path.

scripts/unguarded_kind_test.py sends the same requests to a real API server (1.33 and 1.37)."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pytest

from kube_noob import attack_paths, cli, unguarded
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


def strict_web(level: str = "baseline") -> list[Obj]:
    return [o if o["kind"] != "Namespace" else space("shop", enforce=level) for o in web()]


ALL = "(object.spec.containers + object.spec.?initContainers.orValue([]))"
PRIVILEGED = f"{ALL}.all(c, !c.?securityContext.?privileged.orValue(false))"
CAPABILITIES = f"{ALL}.all(c, size(c.?securityContext.?capabilities.?add.orValue([])) == 0)"
PATHS = "object.spec.?volumes.orValue([]).all(v, !has(v.hostPath))"
HOST = " && ".join(f"!object.spec.?{x}.orValue(false)" for x in ("hostPID", "hostNetwork", "hostIPC"))


def full(skip: str = "", *but: str) -> list[Obj]:
    """Guards that leave no trick, each with its condition."""
    held = {"no-privileged": PRIVILEGED, "no-caps": CAPABILITIES, "no-paths": PATHS, "no-host": HOST}
    return [o for k, v in held.items() if k not in but for o in policy(k, v, skip=skip)]


def test_what_a_common_set_of_policies_lets_through() -> None:
    make = [web(), rights(MAKE, at="shop")]
    assert "refused by" in closed(ask(make, full()))
    raises = policy("no-raising", f"{ALL}.all(c, c.?securityContext.?allowPrivilegeEscalation.orValue(true) == false)")
    said = the(ask(make, raises))[1]
    assert "root directory as a volume, as root and without privilege escalation" in said
    listed = (
        f"{ALL}.all(c, !c.?securityContext.?capabilities.?add.orValue([]).exists(x, x in ['SYS_ADMIN', 'SYS_MODULE']))"
    )
    assert "every capability" in the(ask(make, full("", "no-caps"), policy("few", listed)))[1]
    reads = "c.?volumeMounts.orValue([]).filter(m, m.name == v.name).all(m, m.?readOnly.orValue(false))"
    mounted = f"object.spec.?volumes.orValue([]).filter(v, has(v.hostPath)).all(v, {ALL}.all(c, {reads}))"
    assert "a read-only volume" in the(ask(make, full("", "no-paths"), policy("read-only", mounted)))[1]
    first = policy("first", "!object.spec.containers[0].?securityContext.?privileged.orValue(false)")
    assert "in an init container" in the(ask(make, full("", "no-privileged"), first))[1]
    two = policy("two", PRIVILEGED.replace("object.spec.containers", "[object.spec.containers[0]]"))
    assert "in a second container" in the(ask(make, full("", "no-privileged"), two))[1]


def test_a_guard_that_goes_by_what_the_attacker_writes() -> None:
    make = [web(), rights(MAKE, at="shop")]
    skip = "!('skip' in object.metadata.?annotations.orValue({}))"
    assert "goes by what whoever asks writes himself" in dark(ask(make, full(skip)))
    selected = full()
    for o in selected:
        if o["kind"] == "ValidatingAdmissionPolicy":
            o["spec"]["matchConstraints"]["objectSelector"] = {"matchExpressions": [
                {"key": "skip", "operator": "DoesNotExist"}]}  # fmt: skip
    assert the(ask(make, selected))[0] == "open"
    out = hook(objectSelector={"matchExpressions": [{"key": "skip", "operator": "NotIn", "values": ["yes"]}]})
    assert the(ask(make, kyverno(), out))[0] == "open"
    owned = "!object.metadata.?ownerReferences.orValue([]).exists(o, o.kind == 'DaemonSet')"
    assert (
        the(ask(web(), rights(rule("create", "daemonsets deployments", "apps"), at="shop"), full(owned)))[0] == "open"
    )


def test_an_exemption_for_a_name_an_image_or_an_account() -> None:
    make = [web(), rights(MAKE, at="shop")]
    for free in ("c.name == 'istio-init'", "c.image.startsWith('registry.example/agent')",
                 "object.spec.?serviceAccountName.orValue('') == 'agent'"):  # fmt: skip
        some = [policy(n, e.replace(".all(c, ", f".all(c, {free} || "))
                for n, e in (("a", PRIVILEGED), ("b", CAPABILITIES))]  # fmt: skip
        assert "goes by what whoever asks writes himself" in dark(ask(make, some, full("", "no-privileged", "no-caps")))
    deploy = rights(rule("create", "deployments", "apps"), at="shop")
    of_template = [policy(k, v.replace("object.spec.", "object.spec.template.spec."), "deployments", "apps",
                          skip="!('skip' in object.spec.template.?metadata.?labels.orValue({}))")
                   for k, v in (("a", PRIVILEGED), ("b", CAPABILITIES), ("c", PATHS), ("d", HOST))]  # fmt: skip
    assert "goes by what whoever asks writes himself" in dark(ask(web(), deploy, of_template))
    for o in (x for held in of_template for x in held if x["kind"] == "ValidatingAdmissionPolicy"):
        del o["spec"]["matchConditions"]
        o["spec"]["matchConstraints"]["objectSelector"] = {"matchExpressions": [
            {"key": "skip", "operator": "DoesNotExist"}]}  # fmt: skip
    assert "through a Deployment" in the(ask(web(), deploy, of_template))[1]


def test_other_things_that_the_maker_of_a_pod_chooses() -> None:
    make = [web(), rights(MAKE, at="shop")]
    for skip in ("!object.spec.?tolerations.orValue([]).exists(t, t.key == 'agent')", "!has(object.spec.nodeName)",
                 "!has(object.spec.affinity)"):  # fmt: skip
        assert "goes by what whoever asks writes himself" in dark(ask(make, full(skip)))
    # That a pod is on its way out is nothing he writes, and neither is what the namespace says.
    for skip in ("!has(object.metadata.deletionTimestamp)", "object.metadata.namespace != 'kube-system'",
                 "!('free' in namespaceObject.metadata.?labels.orValue({}))"):  # fmt: skip
        assert "refused by" in closed(ask(make, full(skip)))


def test_a_guard_that_refuses_everything() -> None:
    make = [web(), rights(MAKE, at="shop")]
    assert "every pod refused by ValidatingAdmissionPolicy all" in closed(ask(make, policy("all", "false")))
    # One that looks at the object lets something in, and what that is was not found.
    looks = policy("looks", "'ticket' in object.metadata.?annotations.orValue({})")
    assert "refuses the harmless pods too" in dark(ask(make, looks))
    # Nor where what it refuses for is nothing that somebody writes or chooses by name
    looks = policy("looks", "!object.spec.?hostUsers.orValue(true)")
    assert "refuses the harmless pods too" in dark(ask(make, looks))
    picks = policy("picks", "false")
    picks[0]["spec"]["matchConstraints"]["objectSelector"] = {"matchLabels": {"app": "tools"}}
    assert the(ask(make, picks))[0] == "open"


def test_a_guard_that_spares_one_account() -> None:
    spared = "request.userInfo.username != 'system:serviceaccount:shop:web'"
    second = json.loads(json.dumps(web()).replace('"web"', '"api"'))
    both = [web(), second[:2], account("api"), rights(MAKE, at="shop"), rights(MAKE, who="api", at="shop", role="s")]
    for order in (both, both[::-1]):
        r = ask(order, full(spared))
        said = {f["objects"][0]: f["ways"][0]["said"][0] for f in r["findings"]}
        assert said["Deployment/shop/web"] == "a pod with full privileges is let in"
        # The other one has to go by it.
        assert "an ordinary pod that runs as shop/web, which leads on by itself" in said["Deployment/shop/api"]


def test_connections_have_no_labels() -> None:
    every = ("CREATE", "UPDATE", "CONNECT")
    enter = [web(), pod("app"), rights(rule("create", "pods/exec"), at="shop")]
    no = policy("no", "false", "pods/exec", operations=every)
    assert "refused by" in closed(ask(enter, no))
    no[0]["spec"]["matchConstraints"]["objectSelector"] = {"matchLabels": {"app": "app"}}
    assert the(ask(enter, no))[0] == "open"
    assert the(ask(enter, hook("theirs", "pods/exec", objectSelector={"matchLabels": {"app": "app"}})))[0] == "open"
    absent = {"matchExpressions": [{"key": "skip", "operator": "DoesNotExist"}]}
    assert the(ask(enter, hook("theirs", "pods/exec", objectSelector=absent)))[0] == "open"
    assert "theirs" in dark(ask(enter, hook("theirs", "pods/exec")))


def test_namespaces_that_are_not_in_the_files_are_told_apart() -> None:
    held = full()
    for o in held:
        if o["kind"].endswith("Binding"):
            o["spec"]["matchResources"] = {"namespaceSelector": {"matchExpressions": [
                {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-public"]}]}}  # fmt: skip
    front = [o for o in web() if o["kind"] != "Namespace"]
    r = ask(front, account("default", "apps"), account("default", "kube-public"), rights(MAKE), held)
    assert r["verdict"] != "ok" and "kube-public" in json.dumps(r["notDetermined"] + r["findings"])


def test_a_guard_with_a_parameter_in_each_namespace() -> None:
    held = full()
    for o in held:
        if o["kind"] == "ValidatingAdmissionPolicy":
            o["spec"]["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
            o["spec"]["matchConditions"] = [{"name": "on", "expression": "params.data.on == 'yes'"}]
        else:
            o["spec"]["paramRef"] = {"name": "guard", "parameterNotFoundAction": "Allow"}
    names = ("shop", "a", "b")
    maps = [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "guard", "namespace": n},
             "data": {"on": "no" if n == "b" else "yes"}} for n in names]  # fmt: skip
    r = ask(web(), space("a"), space("b"), rights(MAKE), held, maps)
    m = r["findings"][0]["ways"][0]
    assert m["state"] == "open" and m["namespaces"] == {"open": ["b"]}


def test_many_ways_are_one_line_in_the_text() -> None:
    much = rights(rule("*", "secrets pods pods/exec pods/portforward serviceaccounts/token nodes/proxy"),
                  rule("delete", "validatingadmissionpolicies", ADMISSION))  # fmt: skip
    r = ask(web(), pod("app"), much)
    out = unguarded.text(r)
    does = [m["does"] for m in r["findings"][0]["ways"]]
    assert len(does) > 6 and [x for x in does if x not in out] == []
    assert "It may take guards away" in out and "and written out in --format json" in out
    assert "It may take guards away" not in unguarded.text(ask(web(), rights(MAKE, at="shop")))


def test_a_list_of_directories_lacks_some() -> None:
    make = [web(), rights(MAKE, at="shop")]
    few = "object.spec.?volumes.orValue([]).all(v, !has(v.hostPath) || !(v.hostPath.path in ['/', '//', '/etc']))"
    assert "/var/lib/kubelet as a volume" in the(ask(make, full("", "no-paths"), policy("few", few)))[1]
    most = few.replace("'/etc'", "'/etc/kubernetes', '/var/lib', '/var/lib/kubelet', '/run/containerd', '/run/crio'")
    assert "the guards go by a list of directories" in dark(ask(make, full("", "no-paths"), policy("most", most)))
    only = "object.spec.?volumes.orValue([]).all(v, !has(v.hostPath) || v.hostPath.path == '/var/log/app')"
    assert "refused by" in closed(ask(make, full("", "no-paths"), policy("only", only)))


def test_a_way_that_nobody_gets_in_by_yet() -> None:
    people = "!request.userInfo.username.startsWith('system:serviceaccount:kube-system:')"
    both = rights(rule("create", "pods"), rule("create", "deployments", "apps"), at="shop")
    team = policy("team", "'team' in object.metadata.?labels.orValue({})", "deployments", "apps")
    assert "refuses the harmless pods too that were tried, through a Deployment" in dark(
        ask(web(), both, full(people), team))  # fmt: skip


def test_every_controller_and_every_change_counts() -> None:
    people = "!request.userInfo.username.startsWith('system:serviceaccount:kube-system:')"
    both = rights(rule("create", "pods"), rule("patch", "deployments", "apps"), at="shop")
    assert "by changing Deployment web" in the(ask(web(), both, full(people)))[1]
    some = "!(request.userInfo.username in ['system:serviceaccount:kube-system:job-controller'])"
    make = rights(rule("create", "deployments", "apps"), rule("create", "jobs", "batch"), at="shop")
    assert "through a Job" in the(ask(web(), make, full(some)))[1]
    # RBAC gives no create for a rule with names, since a new object has none yet.
    named = rights(rule("create", "pods", resourceNames=["x"]), at="shop")
    assert "nothing that it could change is in the files" in dark(ask(web(), named))


def test_whoever_may_change_or_make_a_namespace() -> None:
    make = [strict_web(), rights(MAKE)]
    assert closed(ask(make))
    fresh = rights(rule("create", "namespaces"), role="n")
    state, said = the(ask(make, fresh))
    assert state == "open" and "in a namespace that it makes itself" in said
    assert closed(ask(make, fresh, policy("no-spaces", "false", "namespaces")))
    for actions, state in ((("Audit",), "only-reported"), (("Deny",), "not-determined")):
        unread = [hook("vault", "namespaces")] if state == "not-determined" else policy(
            "tells", "false", "namespaces", actions=actions)  # fmt: skip
        assert ways(ask(make, fresh, unread))["create or change workloads (run as any ServiceAccount of the "
                                              "namespace)"][0] == state if state != "not-determined" else (
            "in a namespace that it makes itself" in dark(ask(make, fresh, unread)))  # fmt: skip
    # A label that lets the namespace itself in, and one that takes it out of what the policies are for
    owned = [o if o["kind"] != "Namespace" else {**o, "metadata": {**o["metadata"], "labels": {
        **o["metadata"]["labels"], "team": "a"}}} for o in strict_web()]  # fmt: skip
    team = policy("team", "'team' in object.metadata.?labels.orValue({})", "namespaces")
    assert the(ask(owned, rights(MAKE), fresh, team))[0] == "open"
    chosen = full()
    for o in chosen:
        if o["kind"].endswith("Binding"):
            o["spec"]["matchResources"] = {"namespaceSelector": {"matchExpressions": [
                {"key": "exempt", "operator": "DoesNotExist"}]}}  # fmt: skip
    assert closed(ask(web(), rights(MAKE), chosen))
    assert the(ask(web(), rights(MAKE), fresh, chosen))[0] == "open"
    labels = rights(rule("patch", "namespaces"), role="n")
    assert ways(ask(web(), rights(MAKE), labels, chosen))
    assert "once it has changed the labels of the namespace" in "".join(x[1] for x in ways(ask(make, labels)).values())
    other = rights(rule("patch", "namespaces", resourceNames=["elsewhere"]), role="n")
    assert "changed the labels" not in str(ask(make, other))


def test_whoever_may_make_a_pod() -> None:
    r = ask(web(), rights(MAKE, at="shop"))
    state, said = the(r)
    assert state == "open" and said == "a pod with full privileges is let in"
    assert r["findings"][0]["severity"] == "medium" and "Deployment/shop/web, reached by internet" in str(r)
    assert ask(web(), rights(MAKE, at="shop"), accepted=[r["findings"][0]["acceptAs"]])["verdict"] == "ok"
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web()]
    said = closed(ask(strict, rights(MAKE, at="shop")))
    assert "all 51 pods that were tried refused by Pod Security (enforce baseline)" in said


def test_a_guard_that_forgets_the_containers_that_run_first() -> None:
    plain = policy("no-privileged", "object.spec.containers.all(c, !c.?securityContext.?privileged.orValue(false))")
    rest = policy("no-paths", "!has(object.spec.volumes)") + policy(
        "no-capabilities", "object.spec.containers.all(c, size(c.?securityContext.?capabilities.?add.orValue([])) == 0)"
    )
    state, said = the(ask(web(), rights(MAKE, at="shop"), plain, rest))
    assert state == "open" and "a pod with full privileges in an init container is let in" in said
    # One danger is not all of them.
    everywhere = "(object.spec.containers + object.spec.?initContainers.orValue([]))"
    full = policy("no-privileged", f"{everywhere}.all(c, !c.?securityContext.?privileged.orValue(false))")
    state, said = the(ask(web(), rights(MAKE, at="shop"), full))
    assert "the node's root directory as a volume" in said
    caps = policy("no-caps", f"{everywhere}.all(c, size(c.?securityContext.?capabilities.?add.orValue([])) == 0)")
    assert (
        "the node's processes (hostPID) is let in" in the(ask(web(), rights(MAKE, at="shop"), full, rest[:2], caps))[1]
    )
    said = closed(ask(web(), rights(MAKE, at="shop"), full, rest[:2], caps, policy("no-host", HOST)))
    for name in ("no-privileged", "no-paths", "no-caps"):
        assert f"ValidatingAdmissionPolicy {name}" in said


def test_a_guard_that_leaves_the_controllers_out() -> None:
    skip = "!request.userInfo.username.startsWith('system:serviceaccount:kube-system:')"
    none = policy("no-pods-of-that-kind", "false", skip=skip)
    make = rights(rule("create", "pods"), rule("create", "deployments", "apps"), at="shop")
    state, said = the(ask(web(), make, none))
    # Even an ordinary pod is refused when it is made alone, so only the way through the Deployment is open.
    assert state == "open" and "a pod with full privileges, through a Deployment is let in" in said
    assert "every pod refused by ValidatingAdmissionPolicy shut" in closed(
        ask(web(), rights(MAKE, at="shop"), policy("shut", "false"))
    )  # it looks at nothing, so nothing helps


def test_a_guard_that_refuses_for_something_else_is_none() -> None:
    owner = policy("owner", "has(object.metadata.labels) && 'owner' in object.metadata.labels")
    assert "refuses the harmless pods too" in dark(ask(web(), rights(MAKE, at="shop"), owner))
    runs = pod("shop-app")
    runs["metadata"]["labels"]["owner"] = "us"  # somebody who looks at what runs there knows how to get in
    state, said = the(ask(web(), rights(MAKE, at="shop"), owner, runs))
    assert state == "open" and "full privileges" in said


def test_every_way_to_the_node_that_the_scan_ranks_is_tried() -> None:
    every = [json.loads(json.dumps(unguarded._plain("shop"))) for _ in unguarded._TRICKS]
    for p, (_, trick) in zip(every, unguarded._TRICKS, strict=True):
        trick(p["spec"])
    caps = {c for p in every for b in p["spec"]["containers"] for c in
            (b["securityContext"].get("capabilities") or {}).get("add") or []}  # fmt: skip
    assert caps == attack_paths._NEAR_ROOT_CAPS
    assert {k for p in every for k in p["spec"] if k.startswith("host")} == {"hostPID", "hostNetwork", "hostIPC"}
    make = [web(), rights(MAKE, at="shop")]
    some = ["SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "BPF", "ALL"]
    listed = policy("few", f"{ALL}.all(c, !c.?securityContext.?capabilities.?add.orValue([]).exists(x, x in {some}))")
    assert "the capability NET_ADMIN is let in" in the(ask(make, full("", "no-caps"), listed))[1]
    net = policy("no-pid", "!object.spec.?hostPID.orValue(false) && !object.spec.?hostIPC.orValue(false)")
    assert "the node's network (hostNetwork) is let in" in the(ask(make, full("", "no-host"), net))[1]
    # The API server gives a pod in the node's network the port of the node, and a guard sees that.
    like = pod("app", ports=[{"containerPort": 80}])
    like["metadata"]["labels"]["ticket"] = "1"
    label = policy("ticket", "'ticket' in object.metadata.?labels.orValue({})")
    ports = policy("no-ports", f"{ALL}.all(c, c.?ports.orValue([]).all(p, p.?hostPort.orValue(0) == 0))")
    assert "refused by" in closed(ask(make, like, label, full("", "no-host"), net, ports))


def test_an_account_that_leads_on_where_the_first_one_does_not() -> None:
    def other(name: str, *rules: Obj, at: str = "") -> list[Any]:
        return [account(name), rights(*rules, who=name, at=at, role=name)]

    make = rights(MAKE, at="shop")
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web()]
    off = other("off", rule("delete", "validatingadmissionpolicybindings", ADMISSION))
    said = the(ask(web(), make, full(), off))[1]
    assert "runs as shop/off, which leads on by itself (take a guard away" in said
    relabel = other("relabel", rule("patch", "namespaces"), MAKE)
    assert "runs as shop/relabel, which leads on" in the(ask(strict, make, relabel))[1]
    labels = other("labels", rule("patch", "namespaces"))
    said = str(ways(ask(strict, make, labels)))
    assert "in shop: a pod with full privileges, once shop/labels has changed its labels, is let in" in said
    assert "refused by" in closed(ask(web(), make, full(), labels))  # which go by no label
    away = other("away", MAKE, at="kube-system")
    assert "runs as shop/away, which leads on" in the(ask(strict, space("kube-system"), make, away))[1]
    # By way of a third one
    second = [other("a", rule("create", "deployments", "apps"), at="b"), account("c", "b"),
              rights(MAKE, who="c", of="b", at="kube-system", role="c")]  # fmt: skip
    names = [space("b", enforce="baseline"), space("kube-system")]
    assert "runs as shop/a, which leads on" in the(ask(strict, names, make, second))[1]
    # What a pod in the namespace has anyway is nothing more, and neither is a way back to itself.
    near = other("near", rule("get", "secrets"), rule("create", "pods/exec"), MAKE, at="shop")
    assert "refused by" in closed(ask(strict, pod("app"), make, near))
    old = pod("old", securityContext={"privileged": True})
    assert "runs as shop/near, which leads on" in the(ask(strict, old, make, near))[1]
    # Two that only together get past the guards
    both = [space("kube-system", enforce="baseline"), space("prod", enforce="baseline"), strict]
    said = str(ways(ask(both, rights(MAKE), other("maker", rule("create", "namespaces")))))
    assert "in a-new-one: a pod with full privileges, once shop/maker has made it, is let in" in said
    paint = other("paint", rule("patch", "namespaces"), at="prod")
    said = str(ways(ask(both, make, rights(MAKE, at="prod", role="p"), paint)))
    assert "in prod: a pod with full privileges, once shop/paint has changed its labels, is let in" in said
    # The other way round, and three of them
    deploy = other("deploy", MAKE, at="prod")
    said = str(ways(ask(both, make, rights(rule("patch", "namespaces"), at="prod", role="p"), deploy)))
    assert "in prod: a pod with full privileges, once it has changed its labels, made as shop/deploy, is let in" in said
    said = str(ways(ask(both, make, deploy, paint)))
    assert "once shop/paint has changed its labels, made as shop/deploy, is let in" in said
    # One that he reaches by way of another one
    far = [other("deploy", MAKE, at="prod"), account("last", "prod"), rights(
        rule("patch", "namespaces"), who="last", of="prod", at="shop", role="last")]  # fmt: skip
    assert "in shop: a pod with full privileges, once prod/last has changed its labels" in str(
        ways(ask(both, make, far))
    )
    # Somebody would see the first step.
    seen = policy("seen", "object.spec.?serviceAccountName.orValue('') != 'labels'", actions=("Audit",))
    assert ask(strict, make, labels, seen)["findings"][0]["id"] == "only-reported"
    # A policy that keeps the pods of the one away from it
    keep = policy("keep", "object.spec.?serviceAccountName.orValue('') != 'labels'")
    assert "refused by" in closed(
        ask(
            strict,
            make,
            labels,
            keep,
            policy("own", "'x' in object.metadata.?labels.orValue({})", "namespaces", actions=("Audit",)),
        )
    )
    # A webhook that nobody can read makes nothing safer.
    odd = other("odd", rule("*", "applications", "argoproj.io"))
    assert "runs as shop/odd" in dark(ask(strict, make, odd, hook("vault")))
    lab = [other("lab", rule("patch", "namespaces")), policy("told", "false", "namespaces", actions=("Audit",))]
    told = ask(strict, make, lab)
    assert told["ways"]["only-reported"] == 1 and told["findings"][0]["id"] == "only-reported"
    assert "once shop/lab has changed its labels" in dark(ask(strict, make, lab, hook("vault")))
    # Only reported, and not known
    warned = space("w", warn="baseline")
    assert the(ask(strict, warned, make, other("w", MAKE, at="w")))[0] == "only-reported"
    assert "runs as shop/odd, which leads on by itself (rights that nobody here judges)" in dark(ask(strict, make, odd))


def test_a_guard_that_refuses_a_request_for_something_else() -> None:
    disk = rights(rule("create", "persistentvolumes"))
    kind = policy("class", "object.spec.storageClassName in ['fast']", "persistentvolumes")
    assert "class refuses a harmless one too" in dark(ask(web(), disk, kind))
    hooks = rights(rule("create", "mutatingwebhookconfigurations", ADMISSION))
    for rule_ in ("has(w.namespaceSelector) && size(w.namespaceSelector) > 0", "w.failurePolicy == 'Fail'"):
        guard = policy("hooks", f"object.webhooks.all(w, {rule_})", "mutatingwebhookconfigurations", ADMISSION)
        assert "sent everything outside kube-system, is let in" in the(ask(web(), hooks, guard))[1]
    guard = policy("hooks", "object.webhooks.all(w, w.timeoutSeconds > 20)", "mutatingwebhookconfigurations", ADMISSION)
    assert "hooks refuses a harmless one too" in dark(ask(web(), hooks, guard))
    patch = rights(rule("patch", "validatingwebhookconfigurations", ADMISSION))
    slow = policy("slow", "object.webhooks.all(w, w.timeoutSeconds <= 3)", "validatingwebhookconfigurations", ADMISSION)
    r = ask(web(), patch, hook("vault", "services"), slow)
    assert "slow refuses a harmless one too" in str([x["ways"] for x in r["notDetermined"] if "ways" in x])
    guard = policy("hooks", "object.webhooks.all(w, w.rules.all(r, !r.resources.exists(x, x in ['*', 'pods'])))",
                   "mutatingwebhookconfigurations", ADMISSION)  # fmt: skip
    assert "refused by" in closed(ask(web(), hooks, guard))
    # Another image: one that is allowed may do as well.
    change = rights(rule("patch", "pods"), at="shop")
    images = policy("images", "object.spec.containers.all(c, c.image.startsWith('registry.example/app'))")
    assert "goes by what whoever asks writes himself" in dark(ask(web(), pod("app"), change, images))
    # The name of what is made is his to choose, and the one of what is there is not.
    called = policy("called", "request.name == 'data'", "persistentvolumes")
    assert "goes by what whoever asks writes himself" in dark(ask(web(), disk, called))
    # A command is his to write, and a terminal was tried with and without.
    enter = [web(), pod("app"), rights(rule("create", "pods/exec"), at="shop")]
    only = policy("only", "'ls' in object.command", "pods/exec", operations=("CONNECT",))
    assert "goes by what whoever asks writes himself" in dark(ask(enter, only))
    bind = rights(rule("create", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC))
    crowd = policy("crowd", "object.subjects.all(s, s.kind == 'Group')", "clusterrolebindings", RBAC)
    assert "a binding of all accounts of shop to cluster-admin" in the(ask(web(), bind, crowd))[1]
    people = policy("people", "object.subjects.all(s, s.kind == 'User')", "clusterrolebindings", RBAC)
    assert "people refuses a harmless one too" in dark(ask(web(), bind, people))
    ask_ = rights(rule("create", "serviceaccounts/token"), at="shop")
    short = policy("short", "object.spec.expirationSeconds < 700", "serviceaccounts/token")
    assert "goes by what whoever asks writes himself" in dark(ask(web(), account("a"), ask_, short))
    names = policy("names", "!(request.name in ['web', 'a', 'default'])", "serviceaccounts/token")
    assert "refused by" in closed(ask(web(), account("a"), ask_, names))


def test_a_namespace_that_only_other_objects_name() -> None:
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web()]
    old = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x", "namespace": "legacy"}}
    assert "in legacy" in dark(ask(strict, rights(MAKE), old))


def test_a_right_over_a_namespace_that_is_not_in_the_files() -> None:
    for name in ("shop", "gone"):
        r = ask(web(), rights(rule("patch", "namespaces", resourceNames=[name])))
        assert "rights that nobody here judges" in dark(r)
    both = [
        rights(rule("patch", "namespaces", resourceNames=["shop"]), MAKE, at="shop"),
        space("b", enforce="baseline"),
    ]
    assert "refused by" in closed(ask(web(), both, full()))


def test_a_harmless_object_that_is_refused_for_a_label() -> None:
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web()]
    team = policy("team", "'team' in object.metadata.?labels.orValue({})", "deployments", "apps")
    deploy = rights(rule("create", "deployments", "apps"), at="shop")
    assert "Pod Security (enforce baseline)" in closed(ask(strict, deploy, team))
    assert "refuses the harmless pods too" in dark(ask(web(), deploy, team))
    # Not where a list of directories is all there is against them, nor where another account is what it leads to.
    deny = policy("few", "object.spec.?volumes.orValue([]).all(v, !has(v.hostPath) || !(v.hostPath.path in ['/', '//', "
                  "'/var/lib', '/var/lib/kubelet', '/etc/kubernetes', '/run/containerd', '/run/crio']))")  # fmt: skip
    assert "refuses the harmless pods too" in dark(ask(web(), deploy, team, full("", "no-paths"), deny))
    boss = [account("boss"), rights(rule("*", "*", "*"), who="boss", role="boss")]
    assert "refuses the harmless pods too" in dark(ask(strict, deploy, team, boss))


def _gets_a_node(items: list[Obj]) -> str:
    """Somebody who does not know how the command looks for ways: he becomes every account that he can run a pod as,
    sets every label of every namespace that he may, and tries a few dangerous pods in each."""
    w = unguarded._World([("e.json", load_documents(json.dumps({"kind": "List", "apiVersion": "v1", "items": items})))])
    let_in = (unguarded.FREE, unguarded.TOLD)

    def enters(who: unguarded.Account, made: Obj, where: Obj) -> bool:
        ns, user = where["metadata"]["name"], unguarded._user(who)
        right = "" if ns == "fresh" else ns
        if w.may(who, right, "", "pods", "create") is not None and (
            w.ask(w.request(made, user, space=where)).state in let_in):  # fmt: skip
            return True
        if w.may(who, right, "apps", "deployments", "create") is None:
            return False
        o = unguarded._carrier("Deployment", made)
        first = [w.ask(w.request(o, user, space=where))]
        return unguarded._together(unguarded._made(w, o, first, space=where)).state in let_in

    def one(ns: str, label: Obj, account_: str = "default", **more: Any) -> Obj:
        box = {"name": "c", "image": "registry.example/x:1", "securityContext": {
            "allowPrivilegeEscalation": False, "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"}}}  # fmt: skip
        about = {"name": "x", "namespace": ns, "labels": {"app": "x", **label}}
        spec = {"serviceAccountName": account_, "containers": [box], **more}
        return {"apiVersion": "v1", "kind": "Pod", "metadata": about, "spec": spec}

    am = {("shop", "web")}
    sets: list[Obj] = [{}, {"team": "a"}]
    for _ in range(4):
        places = list(w.guards.spaces.values())
        for a in am:
            for o in [*w.guards.spaces.values(), None]:
                name = o["metadata"]["name"] if o else "fresh"
                verb = ("patch",) if o else ("create",)
                if w.may(a, name if o else "", "", "namespaces", *verb) is None:
                    continue
                for labels in sets:
                    new = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}}
                    req = w.request(new, unguarded._user(a), "UPDATE" if o else "CREATE", old=o)
                    places += [new] if w.ask(req).state in let_in else []
        for a in sorted(am):
            for place in places:
                ns = place["metadata"]["name"]
                for label in sets:
                    for danger in ({"hostPID": True}, {"volumes": [{"name": "n", "hostPath": {"path": "/"}}]}):
                        if enters(a, one(ns, label, **danger), place):
                            return f"{a} in {ns} ({place['metadata']['labels']}) with {danger}"
                    am |= {(ns, n) for n in w.accounts[ns] if enters(a, one(ns, label, n), place)}
    return ""


def test_nobody_gets_a_node_where_the_answer_is_ok() -> None:
    team = "'team' in object.metadata.?labels.orValue({})"
    rules = [(team, "pods", ""), (team, "deployments", "apps"), (team, "namespaces", ""), ("false", "namespaces", ""),
             ("object.spec.serviceAccountName != 'a'", "pods", ""), (HOST, "pods", "")]  # fmt: skip
    may = [MAKE, MAKE, rule("create", "deployments", "apps"), rule("create", "namespaces"), rule("patch", "namespaces")]
    seen = {"ok": 0, "at-risk": 0}
    for seed in range(60):
        dice = random.Random(seed)
        items: list[Any] = [o for o in web() if o["kind"] != "Namespace"]
        items += [account("a"), account("b", "n0")]
        for n in ("shop", "n0", "n1"):
            items.append(space(n, **({"enforce": "baseline"} if dice.random() < 0.9 else {})))
        for i, (who, of) in enumerate([("web", "shop"), ("a", "shop"), ("b", "n0")]):
            items += rights(dice.choice(may), who=who, of=of, at=dice.choice(["", of, "n0", "n1"]), role=f"r{i}")
        for i in range(2):
            items += policy(f"p{i}", *dice.choice(rules), actions=dice.choice([("Deny",), ("Deny",), ("Audit",)]))
        said = ask(items)["verdict"]
        got = _gets_a_node(items)
        seen[said] = seen.get(said, 0) + 1
        assert said != "ok" or not got, (seed, got)
    assert seen["ok"] > 5 and seen["at-risk"] > 5, seen


def test_a_guard_that_goes_by_the_token() -> None:
    his = "request.userInfo.extra['authentication.kubernetes.io/pod-name'][0]"
    mine = policy("own", f"request.name == {his}", "pods/exec", operations=("CONNECT",))
    enter = [web(), pod("app"), rights(rule("create", "pods/exec"), at="shop")]
    assert "userInfo.extra" in dark(ask(enter, mine))


def test_less_guarded_or_less_known_is_never_fine() -> None:
    """Whatever a cluster is, one more right, one guard fewer, a namespace left out or a webhook that nobody can read
    make no "ok" of an answer that was none."""
    connects = ("CREATE", "UPDATE", "CONNECT")
    may = [MAKE, rule("create patch", "pods"), rule("patch", "pods"), rule("create", "deployments", "apps"),
           rule("patch", "deployments", "apps"), rule("create", "namespaces"), rule("patch", "namespaces"),
           rule("create", "pods/exec"), rule("create", "serviceaccounts/token"), rule("get", "secrets"),
           rule("create", "persistentvolumes")]  # fmt: skip
    team = "'team' in object.metadata.?labels.orValue({})"
    rules = [("false", "pods/exec", ""), (team, "deployments", "apps"), (team, "namespaces", ""),
             ("false", "serviceaccounts/token", ""),
             ("!has(object.spec.hostPath) && !has(object.spec.local)", "persistentvolumes", ""),
             ("object.spec.containers.all(c, c.image.startsWith('registry.example/'))", "pods", ""),
             ("object.spec.serviceAccountName != 'a'", "pods", "")]  # fmt: skip
    for seed in range(12):
        dice = random.Random(seed)
        names = [space(n, enforce="baseline") for n in ("n0", "n1")]
        items = [[o for o in web() if o["kind"] != "Namespace"], account("a"), account("b", "n0")]
        items += [pod("app")] if dice.random() < 0.5 else []
        for i, (who, ns) in enumerate([("web", "shop"), ("web", "shop"), ("a", "shop"), ("b", "n0")]):
            items.append(rights(dice.choice(may), who=who, of=ns, at=dice.choice(["", ns, "n1"]), role=f"r{i}"))
        guards = [policy(f"p{i}", *dice.choice(rules), operations=connects) for i in range(3)]
        names.append(space("shop", enforce="baseline"))
        if ask(items, names, guards)["verdict"] == "ok":
            continue
        extra = rights(dice.choice(may), who=dice.choice("ab"), role="more")
        less = [[items, names, guards[1:]], [items, names[1:], guards]]
        for more in (*less, [items, names, guards, hook("vault", "pods")], [items, names, guards, extra]):
            assert ask(more)["verdict"] != "ok", seed


def test_two_different_namespaces_of_one_name() -> None:
    make = rights(MAKE, at="shop")
    twice = [web(), space("shop", enforce="baseline")]
    for order in (twice, twice[::-1]):
        assert "two different objects of Namespace shop" in dark(ask(order, make))
    same = space("shop")
    same["metadata"]["labels"]["kubernetes.io/metadata.name"] = "shop"
    assert "two different" not in json.dumps(ask(web(), space("shop"), same, make))


def test_a_guard_that_only_warns() -> None:
    warns = policy("no-privileged", "false", actions=("Warn",))
    state, said = the(ask(web(), rights(MAKE, at="shop"), warns))
    assert state == "open"  # it warns of the harmless pod as well, so it says nothing of the danger
    danger = f"!has(object.spec.volumes) && {HOST} && {PRIVILEGED} && {CAPABILITIES}"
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
    assert "which may read every Secret" in the(ask(strict, rights(MAKE, at="shop"), lister))[1]
    # Its own account need not be in the files, and a policy on the automatic mount leaves the other way to a token.
    assert "runs as shop/boss" in the(ask(strict, rights(MAKE, at="shop"), boss[1:]))[1]
    mount = policy("no-mount", "object.spec.?automountServiceAccountToken.orValue(true) == false")
    assert "runs as shop/boss" in the(ask(strict, rights(MAKE, at="shop"), boss, mount))[1]
    # And each of them counts, not the first few.
    four = [rights(rule("*", "*", "*"), who=f"b{i}", role=f"all{i}") for i in range(5)]
    some = policy("some", "!(object.spec.serviceAccountName in ['b0', 'b1', 'b2', 'b3'])")
    assert "runs as shop/b4" in the(ask(strict, rights(MAKE, at="shop"), four, some))[1]


def test_whoever_may_only_change_a_workload() -> None:
    change = rights(rule("get patch", "deployments", "apps"), at="shop")
    state, said = the(ask(web(), change))
    assert state == "open" and "full privileges, by changing Deployment web is let in" in said
    empty = [space("empty"), *rights(rule("patch", "deployments", "apps"), at="empty")]
    assert "nothing that it could change is in the files" in dark(ask(web(), empty))


def test_a_right_in_every_namespace() -> None:
    spaces = [space(f"s{i}", enforce="baseline") for i in range(3)]
    r = ask(web(), spaces, rights(MAKE))
    m = r["findings"][0]["ways"][0]
    assert m["state"] == "open" and m["namespaces"] == {"open": ["shop"]} and m["said"][0].startswith("in shop: ")
    many = [space(f"s{i}") for i in range(9)]
    m = ask(web(), many, rights(MAKE))["findings"][0]["ways"][0]
    assert len(m["namespaces"]["open"]) == 10 and m["said"][-1] == "and in 7 more namespaces, open"
    no = [o for o in web() if o["kind"] != "Namespace"]
    assert "the labels of namespace shop" in dark(ask(no, rights(MAKE)))
    # One that only its pods show is not passed over.
    held = [strict_web(), pod("x", ns="legacy"), rights(MAKE)]
    assert "the labels of namespace legacy" in dark(ask(held))


# ------------------------------------------------------------------------------------------------- the other rights


@pytest.mark.parametrize(("rules", "resources", "expression", "said"), [
    ([rule("create", "pods/exec")], "pods/exec", "false", "a command in pod shop/app"),
    ([rule("get", "pods/portforward")], "pods/portforward", "false", "a connection to pod shop/app"),
    ([rule("create", "serviceaccounts/token")], "serviceaccounts/token", "false", "a token of shop/"),
    ([rule("get", "nodes/proxy")], "nodes/proxy", "false", "the kubelet of node n1"),
    ([rule("patch", "pods/ephemeralcontainers")], "pods/ephemeralcontainers",
     "false", "an ordinary container in pod shop/app"),
    ([rule("create", "persistentvolumes")], "persistentvolumes",
     "!has(object.spec.hostPath) && !has(object.spec.local)", "root directory"),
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
    state, said = the(ask(web(), bind, guard))
    assert state == "open" and "a binding of itself to admin, which gives" in said
    guard = policy("no-admin", "object.roleRef.name in ['view']", "clusterrolebindings", RBAC)
    assert "no-admin" in closed(ask(web(), bind, guard))
    # Half of what that takes is nothing.
    for half in (rule("bind", "clusterroles", RBAC), rule("escalate get", "clusterroles", RBAC)):
        assert "no way" not in closed(ask(web(), rights(half)))
    named = rights(
        rule("create", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC, resourceNames=["edit"])
    )
    assert "a binding of itself to edit" in the(ask(web(), named))[1]
    # In a namespace, by a binding that is there, and with rights from two bindings
    bind = rule("bind", "clusterroles", RBAC)
    near = [web(), space("kube-system"), rights(bind, rule("create", "rolebindings", RBAC))]
    assert "a binding of itself to cluster-admin in kube-system" in the(ask(near))[1]
    join = rights(bind, rule("patch", "clusterrolebindings", RBAC))
    assert "itself added to ClusterRoleBinding cluster-admin, which gives: full control" in the(ask(web(), join))[1]
    parts = rights(bind), rights(rule("create", "rolebindings", RBAC), at="shop", role="rb")
    assert "a binding of itself to cluster-admin in shop" in str(ways(ask(web(), *parts)))
    raise_ = rights(rule("update escalate", "clusterroles", RBAC))
    assert "every right for its own ClusterRole/r" in the(ask(web(), raise_))[1]
    guard = policy("no-stars", "object.rules.all(r, !('*' in r.verbs))", "clusterroles", RBAC)
    assert "the right to read Secrets and to make pods for its own ClusterRole/r is let in" in the(
        ask(web(), raise_, guard))[1]  # fmt: skip
    guard = policy(
        "no-more", "object.rules.all(r, 'escalate' in r.verbs || r.resources == ['configmaps'])", "clusterroles", RBAC
    )
    assert "no-more" in closed(ask(web(), raise_, guard))
    hooks = rights(rule("create", "mutatingwebhookconfigurations", ADMISSION))
    assert "a MutatingWebhookConfiguration that is sent everything" in the(ask(web(), hooks))[1]
    guard = policy("no-hooks", "false", "mutatingwebhookconfigurations", ADMISSION)
    assert "no-hooks" in closed(ask(web(), hooks, guard))


def test_a_role_that_somebody_may_bind_is_known_by_what_it_adds() -> None:
    bind = [rule("create", "clusterrolebindings", RBAC), rule("bind", "clusterroles", RBAC)]
    only = policy(
        "no-admin", "!(object.roleRef.name in ['cluster-admin', 'admin', 'edit'])", "clusterrolebindings", RBAC
    )
    star = {**rights(rule("*", "*", "*"))[0], "metadata": {"name": "argocd"}}
    weak = {**rights(rule("get", "configmaps"))[0], "metadata": {"name": "weak"}}
    assert "no-admin" in closed(ask(web(), rights(*bind), only, weak))
    said = the(ask(web(), rights(*bind), only, weak, star))[1]
    assert said == "a binding of itself to argocd, which gives: full control is let in"
    # A role by name: one that adds nothing is no way on, and one that is not in the files is not known.
    named = lambda *n: rights(bind[0], rule("bind", "clusterroles", RBAC, resourceNames=list(n)))  # noqa: E731
    assert closed(ask(web(), named("weak"), weak)) == ""
    assert "to gone, whose rules are not in the files" in dark(ask(web(), named("weak", "gone"), weak))
    no = policy("none", "false", "clusterrolebindings", RBAC)
    assert "none" in closed(ask(web(), named("gone"), no))
    # Itself in a binding to a role that it has already, or that is weak
    join = rule("patch", "clusterrolebindings", RBAC)
    assert (
        closed(ask(web(), rights(bind[1], rule("patch", "clusterrolebindings", RBAC, resourceNames=["r-all"])))) == ""
    )
    # Every cluster has a binding to cluster-admin, and only a guard keeps him out of it.
    assert "itself added to ClusterRoleBinding cluster-admin" in the(ask(web(), rights(bind[1], join)))[1]
    ours = policy("ours", "request.name != 'cluster-admin'", "clusterrolebindings", RBAC)
    assert "ours" in closed(ask(web(), rights(bind[1], join), ours))
    other = rights(rule("get", "secrets"), who="ops", role="reader")
    assert "itself added to ClusterRoleBinding reader-all, which gives: read Secrets" in the(
        ask(web(), rights(bind[1], join), ours, other))[1]  # fmt: skip
    # More of a right that it has in part, a guard, and a right that nobody judges
    more = {**rights(rule("bind escalate update", "clusterroles", RBAC))[0],
            "metadata": {"name": "manager"}}  # fmt: skip
    assert "to manager, which gives: escalate, bind" in the(ask(web(), named("manager"), more))[1]
    wide = {**rights(rule("create", "deployments", "apps"))[0], "metadata": {"name": "deployer"}}
    one = rights(bind[0], rule("bind", "clusterroles", RBAC, resourceNames=["deployer"]),
                 rule("patch", "deployments", "apps", resourceNames=["web"]))  # fmt: skip
    r = ask(web(), one, wide)
    assert "to deployer, which gives: create or change workloads" in ways(r)["escalate, bind or impersonate"][1]
    off = {**rights(rule("delete", "validatingadmissionpolicybindings", ADMISSION))[0], "metadata": {"name": "off"}}
    assert "to off, which gives: take a guard away" in the(ask(web(), named("off"), off))[1]
    strange = {**rights(rule("*", "applications", "argoproj.io"))[0], "metadata": {"name": "apps"}}
    assert "to apps, which gives: rights that nobody here judges" in dark(ask(web(), named("apps"), strange))
    assert "none" in closed(ask(web(), named("apps"), strange, no))
    # What it has in the whole cluster a role gives it once more, whatever way that is written.
    same = {**rights(rule("get list", "pods"), rule("bind", "clusterroles", RBAC, resourceNames=["same"]))[0],
            "metadata": {"name": "same"}}  # fmt: skip
    assert closed(ask(web(), rights(bind[0], rule("bind get list", "clusterroles", RBAC, resourceNames=["same"])),
                      same)) == ""  # fmt: skip
    # What it has in one namespace it does not have in the next.
    near = [rights(rule("create", "rolebindings", RBAC), rule("bind", "clusterroles", RBAC, resourceNames=["enter"])),
            rights(rule("create", "pods/exec"), at="shop", role="enter"), pod("app")]  # fmt: skip
    assert "escalate, bind or impersonate" not in ways(ask(web(), near))
    assert "to enter in b, which gives: exec into pods" in ways(ask(web(), near, space("b")))[
        "escalate, bind or impersonate"][1]  # fmt: skip
    # Only the roles that it may bind count in a binding that is there.
    few = rights(join, rule("bind", "clusterroles", RBAC, resourceNames=["weak"]))
    assert closed(ask(web(), few, weak, other)) == ""
    # The roles of a namespace are bound there alone.
    role = {"apiVersion": f"{RBAC}/v1", "kind": "Role", "metadata": {"name": "keys", "namespace": "shop"},
            "rules": [rule("get", "secrets")]}  # fmt: skip
    mine = rights(rule("create", "rolebindings", RBAC), rule("bind", "roles", RBAC), at="shop")
    assert "a binding of itself to keys in shop, which gives: read Secrets" in the(ask(web(), mine, role))[1]


def test_a_guard_against_one_form_of_a_request() -> None:
    every = ("CREATE", "UPDATE", "CONNECT")
    enter = rights(rule("create", "pods/exec pods/attach"), at="shop")
    no_tty = policy("no-tty", "!(object.?stdin.orValue(false) && object.?tty.orValue(false))", "pods/exec pods/attach",
                    operations=every)  # fmt: skip
    assert "a command without a terminal in pod shop/app" in the(ask(web(), pod("app"), enter, no_tty))[1]
    no_exec = policy("no-exec", "false", "pods/exec", operations=every)
    assert "input for the program of pod shop/app" in the(ask(web(), pod("app"), enter, no_tty, no_exec))[1]
    hooks = rights(rule("create", "validatingwebhookconfigurations", ADMISSION))
    no_url = policy(
        "no-url", "object.webhooks.all(w, !has(w.clientConfig.url))", "validatingwebhookconfigurations", ADMISSION
    )
    assert "that is sent Pods and Secrets, to a Service, is let in" in the(ask(web(), hooks, no_url))[1]
    disk = rights(rule("create", "persistentvolumes"))
    root = policy("no-root", "!has(object.spec.hostPath) || object.spec.hostPath.path != '/'", "persistentvolumes")
    assert "directory of the kubelet is let in" in the(ask(web(), disk, root))[1]


def test_a_list_of_directories_beside_a_guard_that_only_warns() -> None:
    paths = "['/', '/var/lib', '/var/lib/kubelet', '/etc/kubernetes', '/run/containerd', '/run/crio', '//']"
    some = policy("some", f"object.spec.?volumes.orValue([]).all(v, !has(v.hostPath) || !(v.hostPath.path in {paths}))")
    guards = [some, full("", "no-paths")]
    make = rights(MAKE, at="shop")
    assert "some other directory" in dark(ask(web(), make, guards))
    label = policy("owner", "'owner' in object.metadata.?labels.orValue({})", actions=("Audit",))
    assert "some other directory" in dark(ask(web(), make, guards, label))


def test_deleting_pods_is_no_way_on() -> None:
    assert closed(ask(web(), rights(rule("delete deletecollection", "pods"), at="shop"))) == ""
    kept = dark(ask(web(), rights(rule("delete patch", "pods/status pods"), at="shop"), policy("no", "false")))
    assert "pods/status" in kept
    assert "delete on widgets" in dark(ask(web(), rights(rule("delete", "pods widgets"), at="shop")))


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


def test_each_request_is_one_that_the_account_may_make() -> None:
    every = ("CREATE", "UPDATE", "CONNECT")
    front = [web(), pod("app")]
    no_forward = policy("no-forward", "false", "pods/portforward", operations=every)
    proxy = rights(rule("get", "services/proxy"))
    assert "a request to Service shop/web is let in" in the(ask(front, proxy, no_forward))[1]
    no_exec = policy("no-exec", "false", "pods/exec", operations=every)
    attach = rights(rule("create", "pods/exec pods/attach"), at="shop")
    assert "a terminal at the program of pod shop/app" in the(ask(front, attach, no_exec))[1]
    named = rights(rule("create", "pods/exec", resourceNames=["gone"]), at="shop")
    assert "nothing that it could connect to is in the files" in dark(ask(front, named))
    # The options of a connection have no labels, so a policy that selects by them is never asked.
    no_exec[0]["spec"]["matchConstraints"]["objectSelector"] = {"matchExpressions": [
        {"key": "break-glass", "operator": "DoesNotExist"}]}  # fmt: skip
    assert the(ask(front, rights(rule("create", "pods/exec"), at="shop"), no_exec))[0] == "open"
    change = rights(rule("patch", "validatingwebhookconfigurations", ADMISSION))
    mutating = policy("no-hooks", "false", "mutatingwebhookconfigurations", ADMISSION)
    held = ways(ask(front, change, hook("vault", "services"), mutating))
    assert any(
        k.startswith("control") and "ValidatingWebhookConfiguration vault, changed" in v[1] for k, v in held.items()
    )
    assert "take a guard away (patch on validatingwebhookconfigurations)" in held
    either = rights(rule("create patch", "mutatingwebhookconfigurations", ADMISSION))
    made = policy("no-hooks", "false", "mutatingwebhookconfigurations", ADMISSION, operations=("CREATE",))
    assert "no MutatingWebhookConfiguration that it could change is in the files" in dark(ask(front, either, made))
    local = policy("no-paths", "!has(object.spec.hostPath)", "persistentvolumes")
    assert "as a local one" in the(ask(front, rights(rule("create", "persistentvolumes")), local))[1]
    image = rights(rule("patch", "pods"), at="shop")
    assert "another image in pod shop/app" in the(ask(front, image))[1]
    both = rights(rule("create patch", "pods"), at="shop")
    new = [o for o in full() if o["kind"].endswith("Binding")] + [
        {**o, "spec": {**o["spec"], "matchConstraints": {"resourceRules": [
            {"apiGroups": [""], "apiVersions": ["*"], "operations": ["CREATE"], "resources": ["pods"]}]}}}
        for o in full() if not o["kind"].endswith("Binding")]  # fmt: skip
    # Whoever may make a pod gains nothing by changing an ordinary one, and a node by one that has it.
    assert "refused by" in closed(ask(front, both, new))
    old = pod("old", securityContext={"privileged": True})
    assert "another image in pod shop/old" in the(ask(front, old, both, new))[1]
    boss = [account("boss"), rights(rule("*", "*", "*"), who="boss", role="boss"), pod("chief")]
    boss[2]["spec"]["serviceAccountName"] = "boss"
    not_boss = policy("not-boss", "object.spec.?serviceAccountName.orValue('') != 'boss'", operations=("CREATE",))
    assert "another image in pod shop/chief" in the(ask(front, boss, both, new, not_boss))[1]
    # Webhooks are never asked about the configuration of webhooks.
    hooks = rights(rule("create", "mutatingwebhookconfigurations", ADMISSION))
    assert the(ask(front, hooks, hook("vault", "*")))[0] == "open"
    # And a webhook that selects by labels is not asked about a connection.
    by_label = hook("vault", "pods/exec", objectSelector={"matchLabels": {"a": "b"}})
    assert the(ask(front, rights(rule("create", "pods/exec"), at="shop"), by_label))[0] == "open"


def test_a_harmless_container_in_the_pod_of_a_strong_account() -> None:
    boss = rights(rule("*", "*", "*"), who="boss", role="all")
    runs = pod("app")
    runs["spec"]["serviceAccountName"] = "boss"
    add = rights(rule("patch", "pods/ephemeralcontainers"), at="shop")
    calm = {"allowPrivilegeEscalation": False, "runAsNonRoot": True, "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"}}  # fmt: skip
    runs["spec"]["containers"][0]["securityContext"] = calm
    state, said = the(ask(strict_web("restricted"), pod("a"), runs, add, boss))
    assert state == "open" and "container in pod shop/app, which runs as boss and may do anything" in said


def test_whoever_may_take_a_guard_away() -> None:
    drop = rights(rule("delete", "validatingadmissionpolicybindings", ADMISSION))
    state, said = the(ask(web(), drop))
    assert state == "never-asked" and "no guard is asked about a ValidatingAdmissionPolicyBinding" in said
    many = rights(rule("deletecollection", "validatingadmissionpolicybindings", ADMISSION))
    assert the(ask(web(), many))[0] == "never-asked"
    keep = policy("keep", "false", "validatingwebhookconfigurations", ADMISSION, operations=("DELETE",))
    either = rights(rule("delete patch", "validatingwebhookconfigurations", ADMISSION))
    said = ways(ask(web(), either, hook("vault", "services"), keep))
    assert said["take a guard away (delete, patch on validatingwebhookconfigurations)"][0] == "open"
    other = rights(rule("delete", "validatingadmissionpolicybindings", ADMISSION, resourceNames=["x"]))
    assert not ask(web(), other)["findings"]


def test_rights_that_are_not_judged_are_said() -> None:
    odd = rights(rule("*", "workflows", "argoproj.io"))
    r = ask(web(), odd)
    assert "rights that nobody here judges" in dark(r) and "workflows" in json.dumps(r["notDetermined"])


# ------------------------------------------------------------------------------------------------- the other guards


def kyverno(action: str = "Enforce", name: str = "no-privileged") -> Obj:
    small = {"=(securityContext)": {"=(privileged)": "false", "=(capabilities)": {"X(add)": "null"}}}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name}, "spec": {
        "validationFailureAction": action, "background": True, "rules": [{
            "name": "check", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]}, "validate": {
                "message": "no", "pattern": {"spec": {
                    "=(hostPID)": "false", "=(hostNetwork)": "false", "=(hostIPC)": "false",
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
    assert "Kyverno leaves that namespace out" in dark(ask(system, kyverno(), hook()))
    out = {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "x", "namespace": "k"},
           "spec": {"exceptions": [{"policyName": "no-privileged", "ruleNames": ["check"]}]}}  # fmt: skip
    assert "a PolicyException takes something out" in dark(ask(make, kyverno(), hook(), out))


def test_kyverno_policies_for_some_namespaces_and_images() -> None:
    make = [web(), rights(MAKE, at="shop"), hook()]
    for k, names in (("exclude", ["kube-system"]), ("exclude", ["kube-*"]), ("match", ["shop"])):
        some = kyverno()
        r = some["spec"]["rules"][0]
        where = r["match"]["any"][0]["resources"] if k == "match" else {}
        where["namespaces"] = names
        r.setdefault(k, {"any": [{"resources": where}]})
        assert "Kyverno's no-privileged / check" in closed(ask(make, some))
    # By the name of the pod it is still something that whoever makes it writes.
    some = kyverno()
    some["spec"]["rules"][0]["exclude"] = {"any": [{"resources": {"names": ["agent-*"]}}]}
    assert "goes by what whoever asks writes himself" in dark(ask(make, some))
    # A rule that denies is written another way.
    some["spec"]["rules"][0]["exclude"] = {"any": [{"resources": {"namespaces": ["kube-system"]}}]}
    key = "{{ request.object.spec.[initContainers, containers][].securityContext.privileged[] || `[]` }}"
    some["spec"]["rules"][0]["validate"] = {"message": "no", "deny": {"conditions": {"any": [
        {"key": key, "operator": "AnyIn", "value": [True]}]}}}  # fmt: skip
    assert "Kyverno's no-privileged / check" in closed(ask(make, some, full("", "no-privileged")))
    images = kyverno(name="registries")
    images["spec"]["rules"][0]["validate"]["pattern"] = {"spec": {"containers": [{"image": "registry.example/*"}]}}
    assert "Kyverno's no-privileged / check" in closed(ask(make, kyverno(), images))


def test_what_cannot_be_read_can_be_accepted() -> None:
    strange = {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "x", "namespace": "shop"},
               "spec": {"containers": [{"name": "c", "image": "registry.example/x:1"}]}}  # fmt: skip
    loose = policy("loose", "true")[:1]
    r = ask(web(), strange, loose)
    assert "Widget/shop/x: carries a pod spec" in dark(r) and "loose has no binding" in dark(r)
    keys = [x["acceptAs"] for x in r["notDetermined"]]
    assert ask(web(), strange, loose, accepted=keys)["verdict"] == "ok"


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


def test_what_the_files_leave_out() -> None:
    make = rights(MAKE)
    assert "ClusterRole/r, and its rules are not known" in dark(ask(web(), make[1:]))
    assert "no Service is in the files" in dark(ask([o for o in web() if o["kind"] != "Service"]))
    assert "has no binding in the files" in dark(ask(web(), policy("lonely", "false")[:1]))
    assert "names the policy lonely, which is not in the files" in dark(ask(web(), policy("lonely", "false")[1:]))


def test_an_open_way_hides_no_other() -> None:
    def at(**levels: str) -> Obj:
        held = [o if o["kind"] != "Namespace" else space("shop", **levels) for o in web()]
        return ask(space("kube-system"), held, rights(MAKE))

    before, after = at(enforce="baseline"), at(warn="baseline")
    assert before["findings"][0]["ways"][0]["namespaces"] == {"open": ["kube-system"]}
    assert after["findings"][0]["ways"][0]["namespaces"] == {"open": ["kube-system"], "only-reported": ["shop"]}
    assert "only reported by Pod Security (warn baseline)" in the(after)[1]
    assert before["findings"][0]["acceptAs"] != after["findings"][0]["acceptAs"]


def test_pod_security_by_version_and_mode() -> None:
    make = rights(MAKE, at="shop")

    def at(**levels: str) -> Obj:
        labels = {k.replace("_", "-"): v for k, v in levels.items()}
        return ask([o if o["kind"] != "Namespace" else space("shop", **labels) for o in web()], make)

    assert "audit baseline" in the(at(audit="baseline"))[1]
    asked = unguarded.Guards([], 33)
    unmasked = pod("app", securityContext={"seccompProfile": {"type": "Unconfined"}})
    for version, state in (("v1.18", "open"), ("latest", "refused")):
        req = unguarded.vap.Request(
            unmasked, namespace=space("shop", enforce="baseline", **{"enforce-version": version})
        )
        assert asked.ask(req).state == state


def test_what_each_trick_is() -> None:
    tricks = dict(unguarded._TRICKS)
    assert len(tricks) == 51
    for name, trick in tricks.items():
        made = unguarded._plain("shop")["spec"]
        trick(made)
        boxes = [*made.get("initContainers", []), *made["containers"]]
        assert "PTRACE" not in name or made["hostPID"] is True
        assert "volume" not in name or (made["volumes"][0]["hostPath"]["path"].startswith("/")
                                        and [b["volumeMounts"] for b in boxes if b.get("volumeMounts")])  # fmt: skip
        assert "init container" not in name or len(made["initContainers"]) == 1
        assert "second" not in name or len(made["containers"]) == 2
        raises = [b["securityContext"].get("allowPrivilegeEscalation") for b in boxes]
        assert ("as root" in name) == (raises == [False] and made["securityContext"]["runAsUser"] == 0)
    automatic, mounted = unguarded._token_pods(unguarded._plain("shop"), "boss")
    assert automatic["spec"]["automountServiceAccountToken"] is True and not automatic["spec"].get("volumes")
    assert mounted["spec"]["automountServiceAccountToken"] is False
    assert mounted["spec"]["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["path"] == "token"
    assert mounted["spec"]["containers"][0]["volumeMounts"]


def test_kyverno_rules_that_are_not_compiled() -> None:
    odd = kyverno()
    odd["spec"]["rules"][0]["validate"] = {"message": "no", "deny": {"conditions": {"any": [
        {"key": "{{ random('[a-z]{5}') }}", "operator": "Equals", "value": "x"}]}}}  # fmt: skip
    assert "what it does cannot be told here" in dark(ask(web(), rights(MAKE, at="shop"), odd, hook()))


def test_an_answer_that_is_used_again_is_the_right_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """Answers are kept in four places. Random clusters, with that and without it."""

    class Never(dict[Any, Any]):
        def __contains__(self, key: object) -> bool:
            return False

    makes, builds = unguarded.Guards.__init__, unguarded._World.__init__
    said = [
        "request.namespace != 'n1'", "object.metadata.namespace in ['n0', 'n2']", PRIVILEGED, PATHS,
        "namespaceObject.metadata.?labels.?team.orValue('') == 'b'", "request.userInfo.username.endsWith(':web')",
        "params.data.on == 'a'", f"request.namespace == 'n2' || {CAPABILITIES}",
        "namespaceObject.metadata.?annotations.?level.orValue('') == 'x'",
    ]  # fmt: skip
    by_name = {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["n2", "kube-public"]}
    selectors = [None, {"matchLabels": {"kubernetes.io/metadata.name": "n1"}}, {"matchLabels": {"team": "a"}},
                 {"matchExpressions": [by_name]}]  # fmt: skip
    seen = set()
    for seed in range(10):
        dice = random.Random(seed)
        items: list[Any] = [web()]
        there = dice.choice([1.0, 0.9, 0.3])
        for i in range(3):
            s = space(f"n{i}", **dice.choice([{}, {"enforce": "baseline"}, {"warn": "baseline"}]))
            s["metadata"]["labels"].update(dice.choice([{}, {"team": "a"}, {"team": "b"}]))
            s["metadata"]["annotations"] = dice.choice([{}, {"level": "x"}])
            items += [s if dice.random() < there else account("default", f"n{i}")]
            items += [pod("app", f"n{i}")] if dice.random() < 0.5 else []
            items.append({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "p", "namespace": f"n{i}"},
                          "data": {"on": dice.choice("ab")}})  # fmt: skip
        for j in range(dice.randint(1, 3)):
            text = dice.choice(said)
            made = policy(f"p{j}", text, actions=dice.choice([("Deny",), ("Audit",)]))
            if "params" in text:
                made[0]["spec"]["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
                made[1]["spec"]["paramRef"] = {"name": "p", "parameterNotFoundAction": "Deny"}
            if chosen := dice.choice(selectors):
                made[1]["spec"]["matchResources"] = {"namespaceSelector": chosen}
            items += made
        items += [kyverno(), hook()] if dice.random() < 0.3 else []
        items.append(rights(MAKE, rule("create", "deployments", "apps"), rule("create", "pods/exec")))
        second = json.loads(json.dumps(web()[:2]).replace('"web"', '"api"'))
        more = dice.choice([[], [rule("patch", "namespaces")], [rule("create", "namespaces")]])
        items += [second, account("api"), rights(MAKE, rule("create", "jobs", "batch"), *more, who="api", role="s")]
        kept = ask(items)
        with monkeypatch.context() as m:

            def blank(self: Any, *a: Any, **k: Any) -> None:
                makes(self, *a, **k)
                self.said, self.decided = Never(), Never()

            def bare(self: Any, *a: Any, **k: Any) -> None:
                builds(self, *a, **k)
                self.along = Never()

            m.setattr(unguarded.Guards, "__init__", blank)
            m.setattr(unguarded._World, "__init__", bare)
            assert ask(items) == kept, seed
        seen |= {s for f in kept["findings"] for w in f["ways"] for s in w.get("namespaces", {})}
    assert {"open", "only-reported"} <= seen


def test_an_answer_is_kept_for_the_same_question_alone() -> None:
    # An unrelated guard that goes by the namespace, and an account that changes the labels of one
    images = policy("images", "request.namespace in ['kube-system'] || object.spec.containers.all(c, c.image != 'x')")
    strict = [o if o["kind"] != "Namespace" else space("shop", enforce="baseline") for o in web()]
    for more in ([], images):
        r = ask(strict, rights(MAKE, rule("patch", "namespaces")), more)
        assert "once it has changed the labels of the namespace, is let in" in the(r)[1]
    # Two namespaces with the same labels, and a strong account in the second one
    names = [space(n, enforce="baseline") for n in ("a", "b")]
    boss = [account("boss", "b"), rights(rule("*", "*", "*"), who="boss", of="b", role="all")]
    r = ask(strict, names, boss, rights(MAKE))
    assert r["findings"][0]["ways"][0]["namespaces"] == {"open": ["b"]}
    # A guard that lets in only pods like one that runs in the first
    label = policy("ticket", "'ticket' in object.metadata.?labels.orValue({})")
    like = pod("app", "a")
    like["metadata"]["labels"]["ticket"] = "1"
    r = ask(web(), space("a"), space("b"), like, rights(MAKE), label)
    assert r["findings"][0]["ways"][0]["namespaces"] == {"open": ["a"], "not-determined": ["b", "shop"]}


def test_an_answer_that_changes_is_not_the_one_that_was_accepted() -> None:
    make = [web(), rights(MAKE, at="shop")]
    some = ask(make, full("", "no-caps"), policy("few", CAPABILITIES.replace("size(", "0 * size(")))
    few = ask(make, full("", "no-caps"))
    assert the(some)[0] == the(few)[0] == "open"
    key = [few["findings"][0]["acceptAs"]]
    assert ask(make, accepted=key)["verdict"] == "at-risk"  # the other guards are gone
    inside = [o if o["kind"] != "Service" else {**o, "spec": {**o["spec"], "type": "NodePort"}} for o in make[0]]
    outer = [ask(make)["findings"][0]["acceptAs"]]
    assert ask(make, accepted=outer)["verdict"] == "ok" and ask(inside, make[1], accepted=outer)["verdict"] == "at-risk"
    blind = [web(), rights(MAKE), hook("vault")]
    r = ask(blind, [space(f"n{i}") for i in range(5)])
    key = [r["notDetermined"][0]["acceptAs"]]
    assert len(r["notDetermined"][0]["ways"][0]["namespaces"]["not-determined"]) == 6
    assert ask(blind, [space(f"n{i}") for i in range(5)], accepted=key)["verdict"] == "ok"
    dark(ask(blind, [space(f"n{i}") for i in range(4)], space("payments"), accepted=key))


@pytest.mark.parametrize("odd", [
    policy("odd", "object.spec.((")[:2], policy("odd", "object.spec.nope.foo == 1"),
    [{**policy("odd", "true")[0], "spec": {"validations": 5, "matchConstraints": {"resourceRules": [5]}}}],
    [{"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "k"}, "spec": {"rules": [5, {}]}}],
    [{"apiVersion": f"{ADMISSION}/v1", "kind": "ValidatingWebhookConfiguration", "metadata": {"name": "w"},
      "webhooks": [{"name": 5, "rules": [{"operations": 5}], "clientConfig": {"url": "x"}}]}],
])  # fmt: skip
def test_strange_guards_are_no_crash(odd: list[Obj]) -> None:
    ask(web(), rights(MAKE, at="shop"), odd)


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
    template = [web(), rights(rule("patch", "deployments", "apps"), at="shop")]
    template[0][1]["spec"]["template"].update(strange)
    ask(template)
    every = [rule("create", "pods pods/exec"), rule("patch", "pods/ephemeralcontainers")]
    ask(web(), rights(*every), {**pod("app"), **strange})

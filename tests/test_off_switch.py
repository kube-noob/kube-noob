"""`kube-noob posture off-switch` (G623): who can switch the security tools off, and by which right."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import offswitch
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects
from tests import bounds
from tests.test_one_node import ALL, RBAC, SOME, account, bound, node, pod, rule, workload

Obj = dict[str, Any]
HOOK = "admissionregistration.k8s.io"


def image(o: Obj, name: str, *maps: str) -> Obj:
    """The workload as one that runs this image and mounts these ConfigMaps."""
    spec = o["spec"]["template"]["spec"]
    spec["containers"] = [
        {"name": "c", "image": name, "volumeMounts": [{"name": m, "mountPath": f"/{m}"} for m in maps]}
    ]
    spec["volumes"] = [{"name": m, "configMap": {"name": m}} for m in maps]
    return o


def named(api: str, kind: str, name: str, ns: str = "", **more: Any) -> Obj:
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name, **({"namespace": ns} if ns else {})}, **more}


FALCO = [
    account("falco", "falco"),
    image(workload("DaemonSet", "falco", "falco", "falco"), "docker.io/falcosecurity/falco:0.43.0", "rules"),
]
KYVERNO = [
    account("admission", "kyverno"),
    image(workload("Deployment", "admission", "admission", "kyverno"), "ghcr.io/kyverno/kyverno:v1.19.0"),
    named("policies.kyverno.io/v1", "ValidatingPolicy", "no-root", spec={}),
    named(
        f"{HOOK}/v1",
        "ValidatingWebhookConfiguration",
        "kyverno-hook",
        webhooks=[{"clientConfig": {"service": {"namespace": "kyverno", "name": "svc"}}}],
    ),
    named(f"{HOOK}/v1", "ValidatingWebhookConfiguration", "other-hook", webhooks=[]),
]
SHIELDED = named("v1", "Namespace", "shop")
SHIELDED["metadata"]["labels"] = {"pod-security.kubernetes.io/enforce": "restricted"}
TOOLS = [*FALCO, *KYVERNO, SHIELDED, named("v1", "ConfigMap", "kube-root-ca.crt", "kyverno")]


def ask(*objects: Obj, accept: Any = ()) -> Obj:
    return offswitch.report([("x", documents_from_objects([*objects, *SOME]))], accept)


def on(rules: Any, ns: str = "", *more: Obj) -> Obj:
    """What the account ``a`` of a running pod can switch off."""
    here = node("n1")
    here["status"] = {"nodeInfo": {"kubeletVersion": "v1.34.1"}}
    return ask(account("a"), here, pod("w", "a", "n1"), *bound("a", rules, ns), *TOOLS, *more)


def off(r: Obj) -> dict[str, list[str]]:
    return {f["account"]: f["tools"] for f in r["findings"]}


@pytest.mark.parametrize(
    ("rules", "ns", "tools", "said"),
    [
        ([rule("apps", "daemonsets", "delete")], "falco", ["Falco"], "DaemonSet falco/falco"),
        ([rule("apps", "daemonsets", "patch", names=["falco"])], "falco", ["Falco"], "DaemonSet falco/falco"),
        ([rule("apps", "daemonsets", "deletecollection")], "", ["Falco"], "DaemonSet falco/falco"),
        ([rule("", "configmaps", "update")], "falco", ["Falco"], "ConfigMap falco/rules"),
        ([rule("", "namespaces", "delete")], "", ["Falco", "Kyverno"], "Namespace falco"),
        ([rule("", "namespaces", "patch")], "", ["Pod Security"], "the label on Namespace shop"),
        ([rule("apps", "deployments/scale", "patch")], "kyverno", ["Kyverno"], "scale Deployment kyverno/admission"),
        ([rule("policies.kyverno.io", "validatingpolicies", "delete")], "", ["Kyverno"], "ValidatingPolicy no-root"),
        ([rule(HOOK, "validatingwebhookconfigurations", "delete")], "", ["Kyverno"], "kyverno-hook"),
    ],
)
def test_a_right_that_switches_a_tool_off(rules: Any, ns: str, tools: list[str], said: str) -> None:
    r = on(rules, ns)
    assert off(r) == {"app/a": tools} and offswitch.exit_code(r) == 1, r["findings"]
    assert said in r["findings"][0]["ways"][0]["how"] and "r-a-" in r["findings"][0]["ways"][0]["evidence"][0]


@pytest.mark.parametrize(
    ("rules", "ns"),
    [
        ([rule("apps", "daemonsets", "get", "list", "watch", "create")], "falco"),
        ([rule("apps", "daemonsets", "delete")], "app"),
        ([rule("apps", "daemonsets", "delete", names=["other"])], "falco"),
        ([rule("apps", "daemonsets", "deletecollection", names=["falco"])], "falco"),
        ([rule("apps", "daemonsets/status", "patch")], ""),
        ([rule("", "configmaps", "update", names=["other"])], "falco"),
        ([rule(HOOK, "validatingwebhookconfigurations", "delete", names=["other-hook"])], ""),
        ([rule("policies.kyverno.io", "validatingpolicies", "get")], ""),
        ([rule("", "namespaces", "delete", names=["shop"])], ""),
    ],
)
def test_a_right_that_switches_nothing_off(rules: Any, ns: str) -> None:
    r = on(rules, ns)
    assert r["findings"] == [] and r["verdict"] == "ok" and offswitch.exit_code(r) == 0, r


def test_a_right_that_leads_to_one() -> None:
    boss = [account("boss", "ops"), *bound("boss", [rule("apps", "daemonsets", "delete")], "falco", of="ops")]
    r = on([rule("", "pods", "create")], "ops", *boss)
    assert off(r) == {"app/a": ["Falco"], "ops/boss": ["Falco"]}
    [way] = r["findings"][0]["ways"]
    assert "so it becomes ops/boss, which may change or delete DaemonSet falco/falco" in way["how"]
    assert len(way["evidence"]) == 2 and "HIGH app/a can switch off Falco" in offswitch.text(r)
    r = on(ALL)
    assert (
        off(r) == {"app/a": ["Falco", "Kyverno", "Pod Security"]} and "anything" in r["findings"][0]["ways"][0]["how"]
    )


def tied(kind: str, name: str, role: str, ns: str = "") -> Obj:
    meta = {"name": f"t-{name}", **({"namespace": ns} if ns else {})}
    ref = {"apiGroup": RBAC, "kind": "ClusterRole", "name": role}
    subject = {"kind": kind, "name": name, "apiGroup": RBAC}
    kind = "RoleBinding" if ns else "ClusterRoleBinding"
    return {"apiVersion": f"{RBAC}/v1", "kind": kind, "metadata": meta, "roleRef": ref, "subjects": [subject]}


def test_people() -> None:
    editor = named(f"{RBAC}/v1", "ClusterRole", "editor", rules=[rule("apps", "daemonsets", "*")])
    r = on([], "", editor, tied("Group", "admins", "cluster-admin"), tied("Group", "devs", "editor", "falco"))
    assert off(r) == {"group devs": ["Falco"]} and r["findings"][0]["severity"] == "medium"
    assert "group admins administer the whole cluster" in str(r["notes"])
    r = on([], "", editor, tied("Group", "system:authenticated", "editor"))
    assert "group system:authenticated" in off(r) and "app/a" in off(r), "everybody has it"


def test_those_who_have_to_are_not_counted() -> None:
    rules = [rule("apps", "daemonsets", "*"), rule(HOOK, "validatingwebhookconfigurations", "*")]
    own = bound("admission", rules[1:], of="kyverno")
    system = bound("daemon-set-controller", rules, of="kube-system")
    for o in system:
        o["metadata"]["name"] = "system:controller:daemon-set-controller"
    system[1]["roleRef"]["name"] = system[0]["metadata"]["name"]
    r = on(
        [],
        "",
        *own,
        account("daemon-set-controller", "kube-system"),
        *system,
        tied("User", "system:kube-scheduler", "r-a-"),
    )
    assert r["findings"] == [] and r["verdict"] == "ok"
    assert "kyverno/admission" in str(r["notes"]) and "daemon-set-controller are the control plane" in str(r["notes"])


def killer(name: str = "killer", *rules: Obj) -> Obj:
    return named(f"{RBAC}/v1", "ClusterRole", name, rules=list(rules) or [rule("apps", "daemonsets", "delete")])


def test_only_those_are() -> None:
    r = on([], "", *bound("admission", [rule("apps", "daemonsets", "delete")], of="kyverno"))
    assert off(r) == {"kyverno/admission": ["Falco"]}, "one tool's account switches another off"
    r = on([], "", account("ci", "falco"), pod("p", "ci", "n1", "falco"), *bound("ci", ALL, of="falco"))
    assert off(r) == {"falco/ci": ["Falco", "Kyverno", "Pod Security"]}, "beside a tool is not part of it"
    parts = image(workload("Deployment", "reports", "reports", "kyverno"), "ghcr.io/kyverno/reports-controller:v1.19")
    hooks = bound("reports", [rule(HOOK, "validatingwebhookconfigurations", "delete")], of="kyverno")
    assert on([], "", account("reports", "kyverno"), parts, *hooks)["findings"] == []


@pytest.mark.parametrize(
    ("kind", "name"),
    [("Group", "system:bootstrappers:kubeadm:default-node-token"), ("User", "system:kube-ci"), ("Group", "mesh")],
)
def test_a_name_that_only_reads_like_the_control_plane(kind: str, name: str) -> None:
    assert off(on([], "", killer(), tied(kind, name, "killer"))) == {f"{kind.lower()} {name}": ["Falco"]}


def test_a_controller_with_one_more_binding_is_judged() -> None:
    more = bound("job-controller", [rule("apps", "daemonsets", "delete")], of="kube-system")
    usual = bound("job-controller", [rule("batch", "jobs", "get")], of="kube-system")
    for o, name in ((more, "system:extra"), (usual, "system:controller:job-controller")):
        o[0]["metadata"]["name"] = o[1]["metadata"]["name"] = o[1]["roleRef"]["name"] = name
    assert "kube-system/job-controller" in off(on([], "", account("job-controller", "kube-system"), *more, *usual))


def test_a_way_to_the_cluster_is_not_an_administrator() -> None:
    mesh = killer("mesh", rule(HOOK, "mutatingwebhookconfigurations", "patch", names=["istio"]))
    r = on([], "", mesh, tied("Group", "mesh-team", "mesh"))
    assert off(r) == {"group mesh-team": ["Falco", "Kyverno", "Pod Security"]}


def test_an_account_bound_as_a_user() -> None:
    r = on([], "", killer(), tied("User", "system:serviceaccount:ops:deployer", "killer"))
    assert off(r) == {"ops/deployer": ["Falco"]}


def test_nobody_is_not_everybody() -> None:
    quiet = killer("quiet", rule("", "configmaps", "get"))
    everybody, anonymous = tied("Group", "system:authenticated", "killer"), tied("User", "system:anonymous", "quiet")
    r = on([], "", killer(), quiet, everybody, anonymous)
    assert "user system:anonymous" not in off(r) and "group system:authenticated" in off(r)


@pytest.mark.parametrize(("ns", "verb", "tool"), [("shop", "patch", "Pod Security"), ("falco", "delete", "Falco")])
def test_a_right_over_a_namespace_from_inside_it(ns: str, verb: str, tool: str) -> None:
    assert off(on([rule("", "namespaces", verb)], ns)) == {"app/a": [tool]}


@pytest.mark.parametrize(
    ("rules", "ns", "said"),
    [
        ([rule("apiextensions.k8s.io", "customresourcedefinitions", "delete")], "", "policies.policies.kyverno.io"),
        ([rule("policies.kyverno.io", "imagevalidatingpolicies", "delete")], "", "ImageValidatingPolicy signed"),
        ([rule("", "services", "delete")], "kyverno", "Service kyverno/svc"),
        ([rule("", "configmaps", "update")], "kyverno", "ConfigMap kyverno/filters"),
        ([rule("", "secrets", "update")], "kyverno", "Secret kyverno/tls"),
        ([rule("project.openshift.io", "projects", "delete")], "kyverno", "Namespace kyverno"),
    ],
)
def test_the_other_things_a_tool_stops_with(rules: Any, ns: str, said: str) -> None:
    engine = json.loads(json.dumps(KYVERNO[1]))
    container = engine["spec"]["template"]["spec"]["containers"][0]
    container["env"] = [{"name": "INIT_CONFIG", "value": "filters"}]
    container["envFrom"] = [{"secretRef": {"name": "tls"}}]
    engine["metadata"]["name"] = "second"
    more = [engine, named("v1", "ConfigMap", "filters", "kyverno")]
    more.append(named("policies.kyverno.io/v1", "ImageValidatingPolicy", "signed", spec={}))
    r = on(rules, ns, *more)
    assert off(r) == {"app/a": ["Kyverno"]} and said in r["findings"][0]["ways"][0]["how"], r["findings"]


def test_a_gatekeeper() -> None:
    engine = image(workload("Deployment", "gk", "gk", "gatekeeper-system"), "openpolicyagent/gatekeeper:v3.20.0")
    constraint = named("constraints.gatekeeper.sh/v1beta1", "K8sRequiredLabels", "owner", spec={})
    hook = named(f"{HOOK}/v1", "ValidatingWebhookConfiguration", "gatekeeper-validating-webhook-configuration")
    hook["webhooks"] = [{"clientConfig": {"url": "https://gk.gatekeeper-system.svc:443/v1/admit"}}]
    held = [account("gk", "gatekeeper-system"), engine, constraint, hook]
    for rules in (
        [rule("templates.gatekeeper.sh", "constrainttemplates", "delete", names=["k8srequiredlabels"])],
        [rule("constraints.gatekeeper.sh", "*", "patch")],
        [rule(HOOK, "validatingwebhookconfigurations", "delete", names=[hook["metadata"]["name"]])],
    ):
        assert off(on(rules, "", *held)) == {"app/a": ["Gatekeeper"]}
    proxy = image(workload("Deployment", "web", "a", "app"), "quay.io/gogatekeeper/gatekeeper:2.9.0")
    r = on([rule("apps", "daemonsets", "delete")], "falco", proxy)
    assert off(r) == {"app/a": ["Falco"]} and "Gatekeeper" not in str(r["tools"])


def test_a_webhook_beside_a_sensor_is_not_the_sensors() -> None:
    sensor = image(workload("DaemonSet", "tetragon", "tetragon", "kube-system"), "quay.io/cilium/tetragon:v1.6.0")
    hook = named(f"{HOOK}/v1", "ValidatingWebhookConfiguration", "vpc-hook")
    hook["webhooks"] = [{"clientConfig": {"service": {"namespace": "kube-system", "name": "vpc"}}}]
    held = [account("tetragon", "kube-system"), sensor, hook]
    hooks = [rule(HOOK, "validatingwebhookconfigurations", "delete", names=["vpc-hook"])]
    assert on(hooks, "", *held)["findings"] == []
    assert on([rule("", "namespaces", "delete", names=["kube-system"])], "", *held)["findings"] == []


@pytest.mark.parametrize(
    ("kind", "name"),
    [("Group", "system:unauthenticated"), ("User", "system:anonymous"), ("Group", "system:serviceaccounts")],
)
def test_nobody_in_particular_administers_a_cluster(kind: str, name: str) -> None:
    r = on([], "", tied(kind, name, "cluster-admin"))
    assert off(r)[f"{kind.lower()} {name}"] == ["Falco", "Kyverno", "Pod Security"]
    assert next(f for f in r["findings"] if f["account"].endswith(name))["severity"] == "high"


def test_an_image_that_is_called_like_the_tool_exempts_nobody() -> None:
    fake = image(workload("Deployment", "web", "a", "app"), "registry.local/team/kyverno:1")
    r = on([rule("policies.kyverno.io", "validatingpolicies", "delete")], "", fake)
    assert off(r) == {"app/a": ["Kyverno"]}
    fake = image(workload("DaemonSet", "web", "a", "app"), "team/falco:1")
    assert off(on([rule("apps", "daemonsets", "delete")], "falco", fake)) == {"app/a": ["Falco"]}


def test_a_sensors_own_account() -> None:
    r = on([], "", *bound("falco", [rule("*", "*", "*")], "falco", of="falco"))
    assert r["findings"] == [] and "falco/falco belong to a tool" in str(r["notes"])


def test_an_unknown_role_of_a_tool_is_said_when_somebody_can_become_it() -> None:
    held = [*KYVERNO, SHIELDED, named("v1", "ConfigMap", "c", "kyverno"), bound("admission", [], of="kyverno")[1]]
    makes = bound("a", [rule("", "pods", "create")], "kyverno")
    only = [x for x in held if x is not SHIELDED] + [named("v1", "Namespace", "app")]
    r = ask(account("a"), pod("w", "a", "n1"), *makes, *only)
    assert [x["acceptAs"] for x in r["notDetermined"]] == ["kyverno/admission:ClusterRole/r-admission-"]
    assert offswitch.exit_code(ask(account("a"), pod("w", "a", "n1"), *only)) == 0, "nobody can become it"


def test_a_long_way_takes_no_longer_for_each_account() -> None:
    objects = [account("end", "n240"), *bound("end", [rule("apps", "daemonsets", "delete")], "falco", of="n240")]
    for n in range(240):
        objects += [account(f"a{n}", f"n{n}")]
        objects += bound(f"a{n}", [rule("", "pods", "create")], f"n{n + 1}", of=f"n{n}")
    with bounds.bounded(bounds.LINEAR, honest_seconds=0.3, guards="240 namespaces, each a step to the next"):
        r = ask(*objects, *TOOLS)
    assert len(r["findings"]) == 241, "each can become the last one, and that one can delete Falco"
    assert max(len(f["ways"][0]["evidence"]) for f in r["findings"]) == 241


def test_what_was_not_exported_is_asked_for() -> None:
    def keys(*objects: Obj) -> set[str]:
        return {x["acceptAs"] for x in ask(*objects)["notDetermined"]}

    assert {"policies:Kyverno", "webhook:Kyverno", "no-Namespace"} <= keys(*KYVERNO[:2])
    assert "engine:Kyverno" in keys(KYVERNO[2]) and "configmaps:kyverno" in keys(*KYVERNO)
    trace = named("cilium.io/v1alpha1", "TracingPolicy", "t", spec={})
    sensor = image(workload("DaemonSet", "tetragon", "tetragon", "kube-system"), "quay.io/cilium/tetragon:v1.6.0")
    assert "policies:Tetragon" in keys(sensor) and "engine:Tetragon" in keys(trace)
    mutating = {**KYVERNO[3], "kind": "MutatingWebhookConfiguration"}
    assert "webhook:Kyverno" in keys(*KYVERNO[:3], mutating), "the one that validates is another object"
    assert keys(*TOOLS) == set()


def test_the_evidence_is_the_rule_that_names_it() -> None:
    kills = [rule("apps", "daemonsets", "delete", names=[n]) for n in ("other", "falco")]
    assert "rules[1]" in on(kills, "falco")["findings"][0]["ways"][0]["evidence"][0]


def test_many_accounts_with_one_right() -> None:
    objects = []
    for n in range(300):
        objects += [account(f"a{n}", "big"), *bound(f"a{n}", [rule("", "pods", "create")], "big", of="big")]
    with bounds.bounded(bounds.LINEAR, honest_seconds=0.1, guards="300 accounts that can become each other"):
        assert ask(*objects, *TOOLS)["findings"] == []


def test_what_is_not_settled() -> None:
    r = ask(account("a"), workload("Deployment", "w", "a"))
    assert offswitch.exit_code(r) == 5 and "no security tool" in str(r["notDetermined"])
    r = on([], "", bound("x", ALL, of="app")[1], account("x"))
    assert offswitch.exit_code(r) == 5 and [x["acceptAs"] for x in r["notDetermined"]] == ["app/x:ClusterRole/r-x-"]
    r = on([rule("", "secrets", "get")], "ops", account("boss", "ops"), *bound("boss", ALL, of="ops"))
    assert "token-secrets" in str(r["notDetermined"]) and "app/a" not in off(r)


def test_it_is_accepted_as_it_is_printed(tmp_path: Path, capsys: Any) -> None:
    export = tmp_path / "e.json"
    items = [
        account("a"),
        pod("w", "a", "n1"),
        *bound("a", [rule("apps", "daemonsets", "delete")], "falco"),
        *TOOLS,
        *SOME,
    ]
    export.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    assert main(["posture", "off-switch", "-f", str(export)]) == 1
    said = capsys.readouterr().out
    assert "found Falco, which stops with" in said and "--accept app/a" in said
    assert main(["posture", "off-switch", "-f", str(export), "--accept", "app/a"]) == 0
    assert "kept app/a" in capsys.readouterr().out
    assert main(["posture", "off-switch", "-f", str(export), "--accept", "app/b"]) == 1
    capsys.readouterr()
    assert main(["posture", "off-switch", "-f", str(export), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["tools"] == ["Falco"]

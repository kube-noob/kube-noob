"""`kube-noob posture off-switch` (G623): who can switch the security tools off, and by which right."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import offswitch
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects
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
TOOLS = [*FALCO, *KYVERNO, SHIELDED]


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
    own = bound("admission", rules, of="kyverno")
    system = bound("daemon-set-controller", rules, of="kube-system")
    for o in system:
        o["metadata"]["name"] = "system:controller:daemon-set-controller"
    system[1]["roleRef"]["name"] = system[0]["metadata"]["name"]
    r = on(
        [], "", *own, account("daemon-set-controller", "kube-system"), *system, tied("User", "system:kube-x", "r-a-")
    )
    assert r["findings"] == [] and r["verdict"] == "ok"
    assert "kyverno/admission" in str(r["notes"]) and "daemon-set-controller are the control plane" in str(r["notes"])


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

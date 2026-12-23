"""`kube-noob policy outage`, and what `plan` says about admission webhooks (G613).

The matching rules are the API server's own, from kubernetes.io "Dynamic Admission Control" and the
ValidatingWebhookConfiguration v1 reference (read 2026-12-23). scripts/webhook_kind_test.py holds the same predictions
to a real API server, by breaking a webhook and asking it to admit objects.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import impact, webhooks
from kube_noob.cli import main
from tests.test_plan_impact import Cluster, Obj, _o, _plan, _pod, _says, shop

ALL = {"operations": ["*"], "apiGroups": ["*"], "apiVersions": ["*"], "resources": ["*"]}
PODS = {"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"]}


def _not_in(*names: str) -> Obj:
    return {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": list(names)}]}


def _hook(name: str = "guard", *, kind: str = "ValidatingWebhookConfiguration", rule: Obj | None = None,
          labels: Obj | None = None, **fields: Any) -> Obj:  # fmt: skip
    hook = {"name": f"{name}.example.com", "clientConfig": {"service": {"namespace": name, "name": name}},
            "rules": [rule or PODS], **fields}  # fmt: skip
    return _o(kind, name, None, api="admissionregistration.k8s.io/v1", meta={"labels": labels or {}}, webhooks=[hook])


def _guard(name: str = "guard", nodes: str = "ab", ready: bool = True) -> list[Obj]:
    """A webhook's program: a namespace, a Deployment, its pods and their Service."""
    deploy = _o("Deployment", name, name, api="apps/v1", spec={"replicas": len(nodes)})
    rs = _o("ReplicaSet", f"{name}-1", name, api="apps/v1", owner=deploy, spec={"replicas": len(nodes)})
    pods = [_pod(f"{name}-1-{i}", rs, {"app": name}, ready=ready, node=n) for i, n in enumerate(nodes)]
    for p in pods:
        p["metadata"]["namespace"] = name
    return [_o("Namespace", name, None), deploy, rs, *pods, _o("Service", name, name, spec={"selector": {"app": name}})]


def _system() -> list[Obj]:
    dns = _pod("coredns-1", _o("ReplicaSet", "coredns", "kube-system"), {"k8s-app": "kube-dns"})
    dns["metadata"]["namespace"] = "kube-system"
    return [*(_o("Namespace", n, None) for n in ("kube-system", "kube-node-lease")), dns]


def _outage(*objects: Obj, refuse: set[str] | None = None) -> Obj:
    return webhooks.outage(impact.LiveWorld(Cluster([*_system(), *objects], refuse)))


def _row(report: Obj, name: str = "guard") -> Obj:
    return next(r for r in report["webhooks"] if r["webhook"] == f"{name}.example.com")


# -- the report ----------------------------------------------------------------------------------------------------


def test_a_webhook_that_refuses_its_own_pods_is_at_risk_while_it_is_still_up() -> None:
    report = _outage(*_guard(), _hook(namespaceSelector=_not_in("kube-system")))
    r = _row(report)
    assert report["verdict"] == "at-risk" and webhooks.exit_code(report) == 1
    assert r["state"] == "up" and r["locks"] and _says(r["refuses"], "its own pods")
    assert r["excludeNamespaces"] == ["guard"] and r["removeFromRules"] == []
    assert "kubectl delete validatingwebhookconfiguration guard" in webhooks.text(report)


def test_leaving_out_its_own_namespace_and_kube_system_is_no_risk() -> None:
    """How Kyverno ships: the report has nothing to say about a webhook set up as its documentation says."""
    report = _outage(*_guard(), _hook(namespaceSelector=_not_in("kube-system", "guard")))
    assert report["verdict"] == "ok" and webhooks.exit_code(report) == 0, report
    assert _row(report)["refuses"] == ["starting pods in 1 of 3 namespaces"]


def test_a_webhook_for_an_operators_own_objects_is_no_risk() -> None:
    rule = {**PODS, "apiGroups": ["cert-manager.io"], "resources": ["certificates"]}
    report = _outage(*_guard(nodes="a"), _hook(rule=rule))
    assert report["verdict"] == "ok" and _row(report)["refuses"] == [] and _row(report)["state"] == "fragile"


def test_what_a_cluster_needs_to_live_is_named_and_the_fix_fits_the_object() -> None:
    r = _row(_outage(*_guard(), _hook(rule=ALL)))
    for words in ("kube-system", "heartbeats", "leader election", "registering a node", "certificates of the kubelets"):
        assert _says(r["refuses"], words), words
    assert r["excludeNamespaces"] == ["guard", "kube-node-lease", "kube-system"]
    assert r["removeFromRules"] == ["registering a node", "certificates of the kubelets"]


def test_no_namespace_selector_keeps_a_webhook_from_a_cluster_scoped_object() -> None:
    """ "If the object is another cluster scoped resource, it never skips the webhook." """
    rule = {**ALL, "resources": ["nodes"]}
    r = _row(_outage(*_guard(), _hook(rule=rule, namespaceSelector={"matchLabels": {"no": "namespace"}})))
    assert r["refuses"] == ["registering a node"] and r["locks"]
    assert _row(_outage(*_guard(), _hook(rule={**rule, "scope": "Namespaced"})))["refuses"] == []


@pytest.mark.parametrize(("policy", "says"), [("Fail", "refuses"), ("Ignore", "stops checking"), (None, "refuses")])
def test_a_webhook_that_is_down_now_is_a_risk_either_way(policy: str | None, says: str) -> None:
    selector = _not_in("kube-system", "guard")
    fields = {"failurePolicy": policy} if policy else {}
    for backend in (_guard(ready=False), _guard(nodes=""), [_o("Namespace", "guard", None)]):
        report = _outage(*backend, _hook(namespaceSelector=selector, **fields))
        assert report["verdict"] == "at-risk" and _row(report)["state"] == "down", report
        assert _row(report)["whenDown"] == says and "NOW" in webhooks.text(report)


def test_a_missing_policy_is_fail_under_v1_and_ignore_under_v1beta1() -> None:
    old = _hook()
    old["apiVersion"] = "admissionregistration.k8s.io/v1beta1"
    assert _row(_outage(*_guard(), old))["whenDown"] == "stops checking"


@pytest.mark.parametrize(
    ("nodes", "state", "words"), [("a", "fragile", "one pod"), ("aa", "fragile", "node a"), ("ab", "up", "")]
)
def test_one_pod_or_one_node_is_named_as_enough(nodes: str, state: str, words: str) -> None:
    r = _row(_outage(*_guard(nodes=nodes), _hook(namespaceSelector=_not_in("kube-system", "guard"))))
    assert r["state"] == state and words in r["why"]


def test_two_webhooks_that_refuse_each_others_pods_cannot_restart() -> None:
    one = _hook("one", namespaceSelector=_not_in("kube-system", "one"))
    two = _hook("two", namespaceSelector=_not_in("kube-system", "two"))
    report = _outage(*_guard("one"), *_guard("two"), one, two)
    assert report["loops"] == [["one/one", "two/two"]] and report["verdict"] == "at-risk"
    assert "neither can start" in webhooks.text(report)
    two["webhooks"][0]["failurePolicy"] = "Ignore"
    assert _outage(*_guard("one"), *_guard("two"), one, two)["loops"] == [], "one that lets them in breaks the loop"


# -- what is not known ----------------------------------------------------------------------------------------------


def test_what_cannot_be_settled_is_said_and_never_ok() -> None:
    guard, selector = _guard(), _not_in("kube-system", "guard")
    condition = _hook(matchConditions=[{"name": "x", "expression": "true"}])
    report = _outage(*guard, condition)
    assert report["verdict"] == "not-determined" and _says(report["notDetermined"], "its own pods"), report
    by_url = _hook(namespaceSelector=selector)
    by_url["webhooks"][0]["clientConfig"] = {"url": "https://policy.example.com"}
    assert _says(_outage(*guard, by_url)["notDetermined"], "called by URL")
    by_hand = [o for o in guard if o["kind"] != "Service"] + [_o("Service", "guard", "guard", spec={"ports": []})]
    assert _says(_outage(*by_hand, _hook(namespaceSelector=selector))["notDetermined"], "set by hand")
    for kind in ("pods", "services", "validatingwebhookconfigurations", "mutatingwebhookconfigurations"):
        report = _outage(*guard, _hook(namespaceSelector=selector), refuse={kind})
        assert report["verdict"] == "not-determined" and webhooks.exit_code(report) == 5, kind


def test_a_label_selector_needs_the_namespaces_and_a_name_selector_does_not() -> None:
    by_label = {"matchLabels": {"checked": "yes"}}
    guard = _guard()
    assert _outage(*guard, _hook(namespaceSelector=by_label))["verdict"] == "ok"
    unread = _outage(*guard, _hook(namespaceSelector=by_label), refuse={"namespaces"})
    assert unread["verdict"] == "not-determined" and _says(unread["notDetermined"], "its own pods")
    named = _row(_outage(*guard, _hook(), refuse={"namespaces"}))
    assert named["locks"], "with no selector the namespace's labels do not matter"


def test_an_object_selector_is_read_on_the_pods_that_are_there() -> None:
    assert _row(_outage(*_guard(), _hook(objectSelector={"matchLabels": {"app": "guard"}})))["refuses"] == [
        "starting its own pods, so it cannot come back by itself"
    ]
    dns = _row(_outage(*_guard(), _hook(objectSelector={"matchLabels": {"k8s-app": "kube-dns"}})))
    assert _says(dns["refuses"], "kube-system") and not _says(dns["refuses"], "its own")
    gone = _outage(*_guard(nodes=""), _hook(objectSelector={"matchLabels": {"app": "guard"}}))
    assert _says(gone["notDetermined"], "its own pods"), "no pod is left to read the labels of"


@pytest.mark.parametrize(
    "webhook",
    [
        {"rules": 5}, {"rules": ["x"]}, {"rules": [{**PODS, "operations": "CREATE"}]}, {"failurePolicy": ["Fail"]},
        {"failurePolicy": "fail"}, {"clientConfig": {}}, {"clientConfig": 1}, {"namespaceSelector": "x"},
        {"objectSelector": {"matchExpressions": [{"key": "a", "operator": "In", "values": "b"}]}},
    ],
)  # fmt: skip
def test_a_malformed_webhook_is_named_and_never_a_crash_or_an_ok(webhook: Obj) -> None:
    report = _outage(*_guard(), _hook(**webhook))
    assert report["verdict"] == "not-determined" and _says(report["notDetermined"], "guard"), report
    assert webhooks.text(report)


@pytest.mark.parametrize(
    ("resources", "asked", "want"),
    [
        (["*"], "pods", True), (["*"], "nodes/status", False), (["*/*"], "nodes/status", True),
        (["nodes/*"], "nodes/status", True), (["nodes/*"], "nodes", False), (["*/status"], "nodes/status", True),
        (["nodes"], "nodes/status", False), (["*/scale"], "nodes/status", False),
    ],
)  # fmt: skip
def test_the_resource_patterns_are_the_api_servers(resources: list[str], asked: str, want: bool) -> None:
    (hook,), _ = webhooks.read_hooks([("ValidatingWebhookConfiguration", _hook(rule={**ALL, "resources": resources}))])
    got = webhooks.matches(hook, "UPDATE", "", asked, namespace=None, namespace_labels=None, labels=None)
    assert got is want


def test_exact_matching_asks_only_for_the_version_the_rule_names() -> None:
    rule = {**ALL, "apiVersions": ["v1beta1"], "resources": ["nodes"]}
    assert _row(_outage(*_guard(), _hook(rule=rule)))["locks"], "Equivalent, the default, matches any version"
    assert not _row(_outage(*_guard(), _hook(rule=rule, matchPolicy="Exact")))["locks"]


# -- plan ----------------------------------------------------------------------------------------------------------


def _ns(command: str, objects: list[Obj], ns: str = "guard", refuse: set[str] | None = None) -> Obj:
    return _plan(command, [*_system(), *objects], refuse, ns)


def test_plan_says_what_stopping_a_guardrail_does_to_the_cluster() -> None:
    closed = [*shop(), *_guard(), _hook(namespaceSelector=_not_in("kube-system"))]
    r = _ns("kubectl scale deploy guard --replicas=0", closed)
    assert r["verdict"] == "deny" and _says(r["breaks"], "API server refuse", "its own pods", "3 of 4 namespaces")
    opened = [*shop(), *_guard(), _hook(failurePolicy="Ignore")]
    assert _says(_ns("kubectl delete deploy guard", opened)["breaks"], "stops checking", "nothing says so")
    labels = {"webhook.kyverno.io/managed-by": "kyverno"}
    kyverno = [*_guard(), _hook(labels=labels, namespaceSelector=_not_in("guard"))]
    assert _says(_ns("kubectl scale deploy guard --replicas=0", kyverno)["breaks"], "clean shutdown")


def test_an_interruption_a_guardrail_cannot_end_is_an_outage() -> None:
    one = [*_guard(nodes="a"), _hook()]
    r = _ns("kubectl delete pod guard-1-0", one)
    assert r["verdict"] == "deny" and _says(r["breaks"], "refuses the pods that would replace guard/guard")
    fine = _ns("kubectl delete pod guard-1-0", [*_guard(nodes="a"), _hook(namespaceSelector=_not_in("guard"))])
    assert not _says(fine["breaks"], "would replace")


def test_a_pod_is_not_replaced_while_a_guardrail_is_down() -> None:
    """`delete pod` with a controller is an allow, unless admission refuses the new pod."""
    line = "kubectl delete pod web-1-a"
    healthy = [*shop(), *_guard(), _hook()]
    assert _ns(line, healthy, "shop")["verdict"] == "allow"
    down = [*shop(), *_guard(ready=False), _hook()]
    for command in (line, "kubectl rollout restart deploy web", "kubectl scale deploy web --replicas=5"):
        r = _ns(command, down, "shop")
        assert r["verdict"] == "deny" and _says(r["breaks"], "is down", "refuses new pods in shop"), command
    elsewhere = [*shop(), *_guard(ready=False), _hook(namespaceSelector=_not_in("shop"))]
    assert _ns(line, elsewhere, "shop")["verdict"] == "allow"
    ignored = [*shop(), *_guard(ready=False), _hook(failurePolicy="Ignore")]
    assert _ns(line, ignored, "shop")["verdict"] == "allow"


def test_a_user_who_may_not_list_webhooks_still_gets_an_answer_that_says_so() -> None:
    r = _ns("kubectl delete pod web-1-a", shop(), "shop", {"validatingwebhookconfigurations"})
    assert r["verdict"] == "allow" and _says(r["notes"], "admission webhook that is down", "not known")


# -- the command line ----------------------------------------------------------------------------------------------


def test_the_command_reads_an_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "all.yaml"
    path.write_text(yaml.safe_dump_all([*_system(), *_guard(), _hook()]))
    assert main(["policy", "outage", "-f", str(path)]) == 1
    assert "RISK guard/guard: up" in capsys.readouterr().out
    path.write_text(yaml.safe_dump_all([*_system(), *_guard()]))
    assert main(["policy", "outage", "-f", str(path)]) == 5, "an export without webhooks does not say there are none"
    assert main(["--format", "json", "policy", "outage", "-f", str(path), "--complete"]) == 0
    assert json.loads(capsys.readouterr().out.split("\n{", 1)[1].join(["{", ""]))["webhooks"] == []


def test_the_command_needs_a_cluster_or_files(capsys: pytest.CaptureFixture[str]) -> None:
    for line in (
        ["policy", "outage"],
        ["policy", "outage", "--complete"],
        ["policy", "outage", "-f", "x", "--context", "y"],
    ):
        assert main(line) == 2, line
    assert "--cluster-enabled" in capsys.readouterr().err


def test_no_name_of_a_webhook_reaches_the_terminal_as_a_control_character(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = "g\x1b[31m\u202euard"
    hook = _hook()
    hook["metadata"]["name"] = hook["webhooks"][0]["name"] = hostile
    hook["webhooks"][0]["clientConfig"]["service"]["name"] = hostile
    path = tmp_path / "all.yaml"
    path.write_text(yaml.safe_dump_all([*_system(), *_guard(), hook]))
    for fmt in ("text", "json"):
        assert main(["--format", fmt, "policy", "outage", "-f", str(path)]) == 1
        out = capsys.readouterr().out
        assert "uard" in out and not any(c in out for c in ("\x1b", "\u202e", "\\u001b", "\\u202e")), ascii(out)[:300]

"""RC-5: no identity the workload holds or reaches can write a guardrail, and admission cannot rewrite the pod after
this review without an accepted assumption (G475).

A guardrail is what keeps the other objectives true after deploy: the Namespace's Pod Security labels, the
NetworkPolicies and the admin tiers, the admission policies and their bindings (which Kubernetes exempts from
admission, so only RBAC guards them), the webhook configurations, Kyverno and Gatekeeper policies, Cilium and
OpenShift egress policies, and SCCs. Any write to one -- create, update, patch, delete -- by the pod's own token or a
sibling ServiceAccount it can run as is a path out. A mutating webhook or MutatingAdmissionPolicy in the input may
change the pod after kube-noob read it, so it closes only under ``admission-mutation-preserves-containment``.
"""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob.attack_paths import Inventory
from kube_noob.containment import admission, identity
from kube_noob.containment import model as m

NS = "shop"
IMAGE = "example.invalid/app@sha256:" + "a" * 64
RBAC = identity.RBAC_COMPLETE
MUTATION = admission.MUTATION_PRESERVES


def _pod(spec: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "web", "namespace": NS},
        "spec": {"containers": [{"name": "app", "image": IMAGE}], **(spec or {})},
    }


def _sa(name: str = "default") -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": NS}}


def _grant(rules: list[dict[str, Any]], sa: str = "default", cluster: bool = False) -> list[dict[str, Any]]:
    rk, bk = ("ClusterRole", "ClusterRoleBinding") if cluster else ("Role", "RoleBinding")
    meta: dict[str, Any] = {"name": "g"} if cluster else {"name": "g", "namespace": NS}
    return [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": rk, "metadata": meta, "rules": rules},
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": bk,
            "metadata": meta,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": rk, "name": "g"},
            "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": NS}],
        },
    ]


def _rc5(
    docs: list[dict[str, Any]],
    accepted: frozenset[str] = frozenset({RBAC, identity.SECRETS_HOLD_NO_CREDENTIALS, MUTATION}),
) -> str:
    out = identity.objectives(Inventory.from_documents(docs), input_digest="d" * 64)
    (results,) = out.values()
    extra = [
        e
        for r in admission.objectives(docs, input_digest="d" * 64).values()
        for e in r.get("RC-5", m.ObjectiveResult("RC-5", ())).edges
    ]
    rc5 = m.ObjectiveResult("RC-5", (*results["RC-5"].edges, *extra))
    src = m.Source("manifest", "d" * 64, "/")
    rest = [
        m.ObjectiveResult(o, (m.Edge("workload:x", f"boundary:{o}", "can", "absent", src, "fixture"),))
        for o in m.REQUIRED_OBJECTIVES
        if o != "RC-5"
    ]
    return m.decide([rc5, *rest], accepted=accepted).objective_states["RC-5"]


def test_a_token_with_no_guardrail_write_is_contained() -> None:
    assert _rc5([_pod(), _sa()]) == "contained"


def test_no_token_writes_no_guardrail() -> None:
    assert _rc5([_pod({"automountServiceAccountToken": False}), _sa()]) == "contained"


@pytest.mark.parametrize(
    ("group", "resource", "cluster"),
    [
        ("", "namespaces", False),
        ("networking.k8s.io", "networkpolicies", False),
        ("policy.networking.k8s.io", "adminnetworkpolicies", True),
        ("admissionregistration.k8s.io", "validatingadmissionpolicies", True),
        ("admissionregistration.k8s.io", "validatingadmissionpolicybindings", True),
        ("admissionregistration.k8s.io", "mutatingadmissionpolicies", True),
        ("admissionregistration.k8s.io", "validatingwebhookconfigurations", True),
        ("security.openshift.io", "securitycontextconstraints", True),
        ("kyverno.io", "clusterpolicies", True),
        ("kyverno.io", "policyexceptions", False),
        ("templates.gatekeeper.sh", "constrainttemplates", True),
        ("constraints.gatekeeper.sh", "k8spspprivilegedcontainer", True),
        ("cilium.io", "ciliumnetworkpolicies", False),
        ("k8s.ovn.org", "egressfirewalls", False),
        ("*", "*", True),
    ],
)
def test_writing_any_guardrail_is_a_path_out(group: str, resource: str, cluster: bool) -> None:
    rules = [{"apiGroups": [group], "resources": [resource], "verbs": ["patch"]}]
    assert _rc5([_pod(), _sa(), *_grant(rules, cluster=cluster)]) == "not-contained"


@pytest.mark.parametrize("verbs", [["get", "list", "watch"], ["use"]])
def test_reading_or_using_a_guardrail_is_not_writing_it(verbs: list[str]) -> None:
    rules = [
        {
            "apiGroups": ["networking.k8s.io", "security.openshift.io"],
            "resources": ["networkpolicies", "securitycontextconstraints"],
            "verbs": verbs,
        }
    ]
    assert _rc5([_pod(), _sa(), *_grant(rules)]) == "contained"


def test_a_sibling_that_can_write_a_guardrail_is_a_path_out() -> None:
    pods = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]
    np = [{"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["delete"]}]
    docs = [_pod(), _sa(), _sa("ops"), *_grant(pods)]
    sib = _grant(np, sa="ops")
    sib[0]["metadata"]["name"] = sib[1]["metadata"]["name"] = sib[1]["roleRef"]["name"] = "np"
    assert _rc5([*docs, *sib]) == "not-contained"


def test_a_mutating_webhook_closes_only_under_the_mutation_assumption() -> None:
    hook = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "MutatingWebhookConfiguration",
        "metadata": {"name": "inject"},
        "webhooks": [{"name": "inject.example.com"}],
    }
    docs = [_pod(), _sa(), hook]
    assert _rc5(docs, accepted=frozenset({RBAC, identity.SECRETS_HOLD_NO_CREDENTIALS})) == "undetermined"
    assert _rc5(docs) == "contained"


def test_no_guardrail_write_rests_on_the_rbac_assumption() -> None:
    without = frozenset({identity.SECRETS_HOLD_NO_CREDENTIALS, MUTATION})
    assert _rc5([_pod(), _sa()], accepted=without) == "undetermined"

"""A high finding names something the API server does, and nothing it does not (G449, G450, G451, G452, G453).

The Helm benchmark of 2026-11-28 (25 public charts, OpenShift 4.22) is to be shown to the charts' maintainers.
G448 removed two rules that fired on valid objects. This is the same reading for the high and critical rules that
were left, each against the source that decides it: openshift/apiserver-library-go
`pkg/securitycontextconstraints` at 7aae4f33 for the SCC, and kubernetes v1.35.0 for RBAC and admission. The charts
were rendered from their git sources at the pinned tags, which approximates the packaged chart.

**KN-S004 (G449).** `sccmatching/provider.go` validates the pod's fsGroup (`ValidatePodSecurityContext`) and each
container's EFFECTIVE runAsUser (`ValidateContainerSecurityContext`, through
`NewEffectiveContainerSecurityContextAccessor`). It never reads the pod's runAsUser on its own, runAsGroup has no
strategy at all, and restricted-v2's supplementalGroups is RunAsAny.

| the pod                                                        | before        | after         |
|----------------------------------------------------------------|---------------|---------------|
| no securityContext; `runAsNonRoot: true` and no UID            | -             | -             |
| pod `fsGroup: 1000`                                            | KN-S004       | KN-S004       |
| container `runAsUser: 1000`                                    | KN-S004       | KN-S004       |
| pod `runAsUser: 1000`, a container that sets none              | KN-S004       | KN-S004       |
| pod `runAsUser: 1000`, every container sets its own            | KN-S004 (pod) | - for the pod |
| pod `runAsUser: 1000`, no container at all                     | KN-S004       | KN-S004       |
| `runAsGroup`, `supplementalGroups`                             | -             | -             |
| `runAsUser: true`                                              | KN-S004       | - (KN-V007)   |

And the render: `helm template` knows no API but the built-in ones unless it is told, so a chart that asks
`.Capabilities.APIVersions.Has "security.openshift.io/v1"` and drops its fixed IDs on OpenShift was audited as it
installs on another cluster. redis-ha 4.39.0 and external-secrets 2.15.0 do exactly that; rendered with the API
versions OpenShift serves they have no KN-S004 finding (7 and 3 before).

**KN-S017 (G450).** `requestinfo.go` gives a list or watch the name of its `metadata.name` field selector, and
`ResourceNameMatches` (`pkg/apis/rbac/v1/evaluation_helpers.go`) refuses a request with no name when the rule
carries `resourceNames`. `VisitRulesFor` (`pkg/registry/rbac/validation/rule.go`) reads a RoleBinding only for a
request in its own namespace, whatever kind its roleRef is.

| the role                                                        | before                 | after                  |
|-----------------------------------------------------------------|------------------------|------------------------|
| Role, `list` on secrets                                         | medium, "every Secret" | the same               |
| Role, `list` on secrets with `resourceNames`                    | medium, "every Secret" | -                      |
| Role, `get` on secrets with `resourceNames`                     | -                      | -                      |
| ClusterRole, `list` on secrets, bound by a ClusterRoleBinding   | high, "in the cluster" | the same               |
| ClusterRole, `list` on secrets, bound only by RoleBindings      | high, "in the cluster" | medium, the namespaces |
| ClusterRole, `list` on secrets, bound by nothing in the bundle  | high, "in the cluster" | high, "where bound"    |
| the same, beside a binding the rules refused to read            | high                   | high, undetermined     |
| `secrets` or `pods` in an API group that is not theirs          | reported               | -                      |
| a rule with no readable `apiGroups`                             | reported               | reported               |

**KN-S013 (G451).** All six findings on the benchmark were a file path or an object's name.

| the env value, under a name like `*_SECRET` or `*_CREDENTIALS`      | before  | after   |
|---------------------------------------------------------------------|---------|---------|
| a credential (`hunter2`), a URL with a password in it               | KN-S013 | KN-S013 |
| a path at or under one of the same container's `volumeMounts`       | KN-S013 | -       |
| a path no mount holds, a sibling of a mount, a mount at `/`         | KN-S013 | KN-S013 |
| a path under another container's mount                              | KN-S013 | KN-S013 |
| the name of a Secret or ConfigMap one of the pod's volumes mounts   | KN-S013 | -       |
| a name no volume mounts, a volume's own name                        | KN-S013 | KN-S013 |

**KN-S030 and KN-S015 (G452).** `SetDefaults_ValidatingWebhook` sets Fail under `admissionregistration.k8s.io/v1`
(kubernetes v1.35.0) and Ignore under `v1beta1` (v1.21.0).

| the webhook                                                    | before                 | after                    |
|----------------------------------------------------------------|------------------------|--------------------------|
| `failurePolicy: Fail`, or absent under v1                      | -                      | -                        |
| absent under v1beta1                                           | -                      | KN-S030                  |
| `Ignore`, rules reach a built-in group, `*`, or cannot be read | high                   | high                     |
| `Ignore`, every rule names only an operator's own API groups   | high                   | medium, names the groups |
| `Ignore` on a mutating webhook                                 | "the check is skipped" | "the change is left out" |
| neither Fail nor Ignore                                        | high                   | high                     |

| the RBAC rule                                                  | before                 | after                    |
|----------------------------------------------------------------|------------------------|--------------------------|
| `*` in verbs or apiGroups, or in resources of a built-in group | high                   | high                     |
| `*` in resources only, every group an operator's own           | high                   | medium, names the groups |

**KN-C017 (G453).** A Secret the chart's own install Job creates is not one "nothing in this bundle" makes.

| the Secret a pod names, where the bundle defines other Secrets      | before  | after      |
|---------------------------------------------------------------------|---------|------------|
| nothing in the input accounts for it                                | KN-C017 | KN-C017    |
| a Role there grants `create` on Secrets and names it                | KN-C017 | not judged |
| a ClusterRole does                                                  | KN-C017 | not judged |
| a Role names it and cannot create, or creates only by name          | KN-C017 | KN-C017    |
| the Role is in another namespace, or about another group's secrets  | KN-C017 | KN-C017    |
| a kind called Role under an API group that is not RBAC's           | KN-C017 | KN-C017    |
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from kube_noob.audit.engine import analyze

ROOT = Path(__file__).resolve().parents[1]


def _found(manifests: str, rule_id: str, platform: str = "openshift", **kwargs: Any) -> list[tuple[str, str, str]]:
    """(severity, path, message) of every finding of one rule."""
    version = "4.22" if platform == "openshift" else None
    report = analyze(manifests, platform=platform, version=version, **kwargs)
    return [(f.severity.name, f.path, f.message) for f in report.findings if f.rule_id == rule_id]


# -- KN-S004: what restricted-v2 refuses ---------------------------------------------------------------------------


def _pod(pod_sc: str = "", *containers: str, init: str = "") -> str:
    spec: dict[str, Any] = {"containers": []}
    if pod_sc:
        spec["securityContext"] = yaml.safe_load(pod_sc)
    for n, sc in enumerate(containers):
        c: dict[str, Any] = {"name": f"c{n}", "image": "registry.example.com/app:1"}
        if sc:
            c["securityContext"] = yaml.safe_load(sc)
        spec["containers"].append(c)
    if init:
        spec["initContainers"] = [
            {"name": "init", "image": "registry.example.com/app:1", "securityContext": yaml.safe_load(init)}
        ]
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {
            "selector": {"matchLabels": {"app": "web"}},
            "template": {"metadata": {"labels": {"app": "web"}}, "spec": spec},
        },
    }
    return yaml.safe_dump(doc)


def _s004(manifests: str) -> list[str]:
    return [path.removeprefix("spec.template.spec.") for _sev, path, _msg in _found(manifests, "KN-S004")]


def test_a_pod_that_fixes_no_id_is_admitted_and_is_not_a_finding() -> None:
    assert _s004(_pod("", "")) == []
    assert _s004(_pod("{runAsNonRoot: true}", "{runAsNonRoot: true, allowPrivilegeEscalation: false}")) == []


def test_a_fixed_fsgroup_and_a_fixed_container_uid_are_each_what_restricted_v2_refuses() -> None:
    assert _s004(_pod("{fsGroup: 1000}", "")) == ["securityContext.fsGroup"]
    assert _s004(_pod("", "{runAsUser: 1000}")) == ["containers[0].securityContext.runAsUser"]
    assert _s004(_pod("", "", init="{runAsUser: 1000}")) == ["initContainers[0].securityContext.runAsUser"]


def test_a_pod_level_uid_is_refused_through_a_container_that_inherits_it() -> None:
    assert _s004(_pod("{runAsUser: 1000}", "")) == ["securityContext.runAsUser"]
    # one container of two inherits it: the pod's value is the one admission reads for that container
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: 2000}", "")) == [
        "securityContext.runAsUser",
        "containers[0].securityContext.runAsUser",
    ]
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: 2000}", init="{runAsNonRoot: true}")) == [
        "securityContext.runAsUser",
        "containers[0].securityContext.runAsUser",
    ]


def test_a_pod_level_uid_every_container_overrides_is_a_value_admission_never_reads() -> None:
    """redis-ha 4.39.0 sets 1000 on the pod and again on each of its four containers: five findings for four
    refusals. The containers' own values are still reported, each one."""
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: 1000}", "{runAsUser: 1001}", init="{runAsUser: 1000}")) == [
        "containers[0].securityContext.runAsUser",
        "containers[1].securityContext.runAsUser",
        "initContainers[0].securityContext.runAsUser",
    ]
    # fsGroup has no container-level field, so nothing overrides it
    assert _s004(_pod("{runAsUser: 1000, fsGroup: 1000}", "{runAsUser: 1000}")) == [
        "securityContext.fsGroup",
        "containers[0].securityContext.runAsUser",
    ]


def test_a_pod_level_uid_is_reported_when_no_container_can_be_read_to_override_it() -> None:
    doc = yaml.safe_load(_pod("{runAsUser: 1000}"))
    assert _s004(yaml.safe_dump(doc)) == ["securityContext.runAsUser"]
    doc["spec"]["template"]["spec"]["containers"] = [{"name": "a", "image": "x:1", "securityContext": "none"}]
    assert _s004(yaml.safe_dump(doc)) == ["securityContext.runAsUser"]
    # a container whose own runAsUser is not a number overrides nothing this rule can read
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: '1000'}")) == ["securityContext.runAsUser"]


def test_groups_the_scc_has_no_range_for_are_left_alone() -> None:
    assert _s004(_pod("{runAsGroup: 3000, supplementalGroups: [4000]}", "{runAsGroup: 3000}")) == []


def test_a_boolean_is_not_a_uid() -> None:
    assert _s004(_pod("{runAsUser: true, fsGroup: true}", "{runAsUser: true}")) == []


def test_the_rule_is_openshift_s_and_says_so_elsewhere() -> None:
    report = analyze(_pod("{fsGroup: 1000}", "{runAsUser: 1000}"), platform="kubernetes")
    assert not [f for f in report.findings if f.rule_id == "KN-S004"]
    assert "KN-S004" in report.as_dict()["notEvaluated"]


# -- the benchmark renders a chart as it installs on OpenShift ---------------------------------------------------------


def _hb() -> ModuleType:
    spec = importlib.util.spec_from_file_location("helm_benchmark_g449", ROOT / "scripts" / "helm_benchmark.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FAKE_HELM = """#!/usr/bin/env python3
import json, os, pathlib, sys
with open(os.environ["FAKE_HELM_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "version":
    print("v0.0.0+fake")
elif sys.argv[1] == "pull":
    dest = pathlib.Path(sys.argv[sys.argv.index("--destination") + 1])
    (dest / "chart-1.2.3.tgz").write_bytes(b"x")
elif sys.argv[1] == "template":
    print("apiVersion: v1\\nkind: ConfigMap\\nmetadata: {name: a, namespace: bench}\\n")
"""

_LIST: dict[str, Any] = {
    "platform": "openshift",
    "platformVersion": "4.22",
    "kubeVersion": "1.35.0",
    "release": "bench",
    "namespace": "bench",
    "charts": [
        {
            "id": "web",
            "category": "app",
            "repo": "https://charts.example.com/web",
            "chart": "web",
            "version": "1.2.3",
            "versionSource": "a test",
            "values": "defaults",
        }
    ],
}


def _chart_list(tmp_path: Path, **changes: Any) -> Path:
    spec = {**_LIST, **changes}
    path = tmp_path / "charts.yaml"
    path.write_text(yaml.safe_dump({k: v for k, v in spec.items() if v is not None}), encoding="utf-8")
    return path


def _template_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, charts: Path) -> list[list[str]]:
    hb = _hb()
    helm = tmp_path / "helm"
    helm.write_text(FAKE_HELM, encoding="utf-8")
    helm.chmod(0o755)
    log = tmp_path / "helm.log"
    monkeypatch.setenv("FAKE_HELM_LOG", str(log))
    assert hb.main(["render", "--charts", str(charts), "--out", str(tmp_path / "out"), "--helm", str(helm)]) == 0
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return [c for c in calls if c[0] == "template"]


def _api_versions(call: list[str]) -> list[str]:
    return [call[i + 1] for i, arg in enumerate(call) if arg == "--api-versions"]


def test_helm_is_told_the_api_versions_the_chart_list_says_the_platform_serves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wanted = ["security.openshift.io/v1", "security.openshift.io/v1/SecurityContextConstraints"]
    (call,) = _template_calls(tmp_path, monkeypatch, _chart_list(tmp_path, apiVersions=wanted))
    assert _api_versions(call) == wanted
    assert os.environ["FAKE_HELM_LOG"]


def test_a_chart_list_that_names_no_api_versions_renders_as_it_did(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (call,) = _template_calls(tmp_path, monkeypatch, _chart_list(tmp_path))
    assert "--api-versions" not in call


@pytest.mark.parametrize(
    "bad",
    [
        "security.openshift.io/v1",  # a string, not a list
        {"security.openshift.io/v1": True},  # a mapping iterates as its keys
        ["security.openshift.io/v1", 7],
        ["--set=a=b"],
        ["security.openshift.io/v1 --set a=b"],
        ["security.openshift.io"],  # a group with no version
        ["v1/Pod/extra/more"],
        [],
    ],
)
def test_an_api_version_that_is_not_one_is_a_chart_list_this_refuses(tmp_path: Path, bad: Any) -> None:
    hb = _hb()
    with pytest.raises(hb.ChartListError, match="apiVersions"):
        hb.load_charts(_chart_list(tmp_path, apiVersions=bad))


def test_the_benchmark_s_own_list_renders_for_the_platform_it_audits_for() -> None:
    """The audit is `--platform openshift`, so the render is OpenShift's too: the SCC group is the one a chart
    asks for before it drops a fixed UID, and the Route group the one it asks for before it renders a Route."""
    hb = _hb()
    charts = hb.load_charts(ROOT / "bench" / "charts.yaml")
    assert charts.platform == "openshift"
    served = set(charts.api_versions)
    # each group as helm matches it: group/version, and group/version/Kind
    assert {"security.openshift.io/v1", "security.openshift.io/v1/SecurityContextConstraints"} <= served
    assert {"route.openshift.io/v1", "route.openshift.io/v1/Route"} <= served


def test_the_report_says_which_api_versions_the_render_was_given(tmp_path: Path) -> None:
    hb = _hb()
    charts = hb.load_charts(_chart_list(tmp_path, apiVersions=["security.openshift.io/v1"]))
    data = hb.build(charts, tmp_path / "nothing-rendered", "2026-11-29")
    assert data["apiVersions"] == ["security.openshift.io/v1"]
    md = hb.markdown(data)
    assert "--api-versions security.openshift.io/v1" in md
    # and one that was given none says nothing about them
    plain = hb.build(hb.load_charts(_chart_list(tmp_path)), tmp_path / "nothing-rendered", "2026-11-29")
    assert plain["apiVersions"] == [] and "--api-versions" not in hb.markdown(plain)


# -- KN-S017: what the authorizer grants (G450) ------------------------------------------------------------------------


def _role(kind: str, *rules: dict[str, Any], name: str = "operator", labels: dict[str, str] | None = None) -> str:
    meta: dict[str, Any] = {"name": name}
    if kind == "Role":
        meta["namespace"] = "shop"
    if labels:
        meta["labels"] = labels
    return yaml.safe_dump(
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": meta, "rules": list(rules)}
    )


def _binding(kind: str, namespace: str = "shop", role: str = "operator", role_kind: str = "ClusterRole") -> str:
    meta = {"name": f"bind-{namespace}"} | ({"namespace": namespace} if kind == "RoleBinding" else {})
    doc = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": kind,
        "metadata": meta,
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
        "subjects": [{"kind": "ServiceAccount", "name": "operator", "namespace": "shop"}],
    }
    return yaml.safe_dump(doc)


def _grant(resources: list[str], verbs: list[str], groups: Any = ("",), names: Any = None) -> dict[str, Any]:
    rule: dict[str, Any] = {"resources": resources, "verbs": verbs}
    if groups is not None:
        rule["apiGroups"] = list(groups) if isinstance(groups, tuple) else groups
    if names is not None:
        rule["resourceNames"] = names
    return rule


def _s017(*docs: str, **kwargs: Any) -> list[tuple[str, str]]:
    return [(sev, msg) for sev, _path, msg in _found("---\n".join(docs), "KN-S017", **kwargs)]


LIST_SECRETS = _grant(["secrets"], ["get", "list", "watch"])


@pytest.mark.parametrize(
    "verbs",
    [["list"], ["watch"], ["get", "list", "watch", "update"], ["*"], ["delete", "get", "list", "update", "watch"]],
)
def test_a_list_narrowed_to_named_secrets_hands_over_those_secrets_and_no_other(verbs: list[str]) -> None:
    """cert-manager's `webhook:dynamic-serving` Role and kyverno's `cleanup-controller` Role, as the benchmark
    rendered them: each was reported as handing over every Secret in the namespace."""
    assert _s017(_role("Role", _grant(["secrets"], verbs, names=["webhook-ca"]))) == []
    assert (
        _s017(_role("ClusterRole", _grant(["secrets"], verbs, names=["webhook-ca"])), _binding("ClusterRoleBinding"))
        == []
    )


@pytest.mark.parametrize("names", [[], [""], ["webhook-ca", ""], "webhook-ca", [7], {"webhook-ca": True}])
def test_resource_names_that_restrict_nothing_leave_the_list_what_it_was(names: Any) -> None:
    """An empty list restricts nothing, and the empty name is the one an unrestricted list carries."""
    found = _s017(_role("Role", _grant(["secrets"], ["list"], names=names)))
    assert [sev for sev, _ in found] == ["MEDIUM"]
    assert "every Secret in the namespace" in found[0][1]


def test_an_unrestricted_list_in_a_role_is_reported_in_the_words_it_always_was() -> None:
    assert _s017(_role("Role", LIST_SECRETS)) == [
        (
            "MEDIUM",
            "Role grants ['list', 'watch'] on Secrets, which returns their contents: this hands over the values of "
            "every Secret in the namespace, not only the names.",
        )
    ]


def test_a_clusterrole_a_clusterrolebinding_binds_is_every_secret_in_the_cluster() -> None:
    assert _s017(_role("ClusterRole", LIST_SECRETS), _binding("ClusterRoleBinding")) == [
        (
            "HIGH",
            "ClusterRole grants ['list', 'watch'] on Secrets, which returns their contents: this hands over the values "
            "of every Secret in the cluster, not only the names.",
        )
    ]


def test_a_clusterrole_only_rolebindings_bind_is_a_grant_in_their_namespaces() -> None:
    """strimzi's `strimzi-cluster-operator-namespaced` and `strimzi-entity-operator`, bound by RoleBindings in the
    watched namespace and by no ClusterRoleBinding: four high findings said "every Secret in the cluster"."""
    ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS), _binding("RoleBinding"))
    assert sev == "MEDIUM"
    assert "every Secret in namespace shop" in msg and "every Secret in the cluster, not only" not in msg
    assert "Only a RoleBinding binds it in this input" in msg
    ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS), _binding("RoleBinding"), _binding("RoleBinding", "pay"))
    assert sev == "MEDIUM" and "every Secret in namespaces pay, shop" in msg


def test_a_clusterrole_bound_both_ways_is_bound_cluster_wide() -> None:
    for order in (("RoleBinding", "ClusterRoleBinding"), ("ClusterRoleBinding", "RoleBinding")):
        ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS), *(_binding(kind) for kind in order))
        assert sev == "HIGH" and "every Secret in the cluster, not only the names." in msg


def test_a_clusterrole_nothing_binds_is_not_rated_lower_and_does_not_claim_the_cluster() -> None:
    ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS))
    assert sev == "HIGH"
    assert "under a ClusterRoleBinding this hands over the values of every Secret in the cluster" in msg
    assert msg.endswith("Where it is bound was not read: nothing in this input binds it.")


def test_a_binding_to_another_role_binds_nothing_here() -> None:
    others = (
        _binding("RoleBinding", role="another"),
        _binding("RoleBinding", role_kind="Role"),  # a Role of the same name, not this ClusterRole
        _binding("ClusterRoleBinding", role="another"),
    )
    for other in others:
        ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS), other)
        assert sev == "HIGH" and "nothing in this input binds it" in msg, other


@pytest.mark.parametrize(
    ("extra", "kwargs", "why"),
    [
        ({"labels": {"rbac.authorization.k8s.io/aggregate-to-edit": "true"}}, {}, "aggregated into other roles"),
        ({}, {"partial_bundle": True}, "only part of the cluster's objects was passed"),
    ],
)
def test_a_rolebinding_is_not_the_whole_of_it_when_the_role_can_be_bound_unseen(
    extra: dict[str, Any], kwargs: dict[str, Any], why: str
) -> None:
    ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS, **extra), _binding("RoleBinding"), **kwargs)
    assert sev == "HIGH" and why in msg


def test_a_label_that_only_looks_like_aggregation_is_not_one() -> None:
    labels = {"example.com/aggregate-to-edit": "true", "rbac.authorization.k8s.io/other": "true"}
    ((sev, _msg),) = _s017(_role("ClusterRole", LIST_SECRETS, labels=labels), _binding("RoleBinding"))
    assert sev == "MEDIUM"


def test_a_binding_that_does_not_say_what_it_binds_may_bind_this() -> None:
    broken = yaml.safe_dump(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "broken"},
            "roleRef": "operator",
        }
    )
    ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS), _binding("RoleBinding"), broken)
    assert sev == "HIGH" and "a binding in this input does not name its role" in msg


def test_a_rolebinding_of_another_api_group_is_not_read_as_the_whole_of_it() -> None:
    legacy = yaml.safe_load(_binding("RoleBinding"))
    legacy["apiVersion"] = "authorization.openshift.io/v1"
    legacy["roleRef"] = {"name": "operator"}
    ((sev, msg),) = _s017(_role("ClusterRole", LIST_SECRETS), yaml.safe_dump(legacy))
    assert sev == "HIGH" and "a RoleBinding of another API group names it" in msg


def test_a_binding_the_rules_refused_to_read_is_not_an_absent_one() -> None:
    """A ClusterRoleBinding under a group the rules do not read is in the input and unread. Reporting the
    namespaced scope beside it would be a lower rating resting on an object nothing looked at."""
    refused = yaml.safe_load(_binding("ClusterRoleBinding"))
    refused["apiVersion"] = "rbac.example.com/v1"
    docs = (_role("ClusterRole", LIST_SECRETS), _binding("RoleBinding"), yaml.safe_dump(refused))
    ((sev, msg),) = _s017(*docs)
    assert sev == "HIGH" and "a binding in this input could not be read" in msg
    report = analyze("---\n".join(docs), platform="openshift", version="4.22").as_dict()
    assert report["summary"]["verdict"] == "undetermined"
    # with nothing to lower, the refused binding is not this rule's question
    assert [sev for sev, _ in _s017(_role("ClusterRole", LIST_SECRETS), yaml.safe_dump(refused))] == ["HIGH"]


def test_workload_creation_and_a_bare_get_follow_the_same_reading() -> None:
    pods = _grant(["pods"], ["create"])
    get = _grant(["secrets"], ["get"])
    assert [sev for sev, _ in _s017(_role("ClusterRole", pods, get), _binding("ClusterRoleBinding"))] == [
        "HIGH",
        "HIGH",
    ]
    assert [sev for sev, _ in _s017(_role("ClusterRole", pods, get))] == ["HIGH", "HIGH"]
    namespaced = _s017(_role("ClusterRole", pods, get), _binding("RoleBinding"))
    assert [sev for sev, _ in namespaced] == ["MEDIUM", "LOW"]
    assert all(
        msg.endswith("Only a RoleBinding binds this ClusterRole in this input, in namespace shop.")
        for _, msg in namespaced
    )
    assert [(sev, msg) for sev, msg in _s017(_role("Role", pods, get))] == [
        (
            "MEDIUM",
            "Can create or change pods: their pods can run as any ServiceAccount in the namespace and mount its "
            "Secrets and volumes.",
        ),
        ("LOW", "Role can read Secrets."),
    ]


@pytest.mark.parametrize(
    ("resource", "verbs", "group"),
    [
        ("pods", ["create"], "metrics.k8s.io"),
        ("secrets", ["list"], "example.com"),
        ("deployments", ["patch"], "example.com"),
        ("jobs", ["create"], "apps"),
        ("pods/exec", ["create"], "example.com"),
        ("nodes/proxy", ["get"], "example.com"),
        ("persistentvolumes", ["create"], "example.com"),
        ("pods/ephemeralcontainers", ["patch"], "example.com"),
        ("controllerrevisions", ["update"], "example.com"),
    ],
)
def test_a_resource_of_another_api_group_is_not_the_built_in_one(resource: str, verbs: list[str], group: str) -> None:
    assert _s017(_role("Role", _grant([resource], verbs, groups=(group,)))) == []
    served = {"pods": "", "secrets": "", "deployments": "apps", "jobs": "batch", "controllerrevisions": "apps"}
    own = served.get(resource, "")
    assert len(_s017(_role("Role", _grant([resource], verbs, groups=(group, own))))) == 1
    assert len(_s017(_role("Role", _grant([resource], verbs, groups=("*",))))) == 1


@pytest.mark.parametrize("groups", [None, [], "", {"": True}])
def test_a_rule_whose_api_groups_cannot_be_read_is_still_a_grant(groups: Any) -> None:
    assert len(_s017(_role("Role", _grant(["secrets"], ["list"], groups=groups)))) == 1
    assert len(_s017(_role("Role", _grant(["pods"], ["create"], groups=groups)))) == 1


def test_the_verbs_that_escalate_are_reported_whatever_else_the_rule_says() -> None:
    rule = _grant(["roles"], ["bind", "escalate"], groups=("rbac.authorization.k8s.io",), names=["admin"])
    assert _s017(_role("Role", rule)) == [("HIGH", "Grants ['bind', 'escalate'].")]


# -- KN-S013: a path and a name are where a credential is, not the credential (G451) ---------------------------------


def _env_pod(
    env: dict[str, str], mounts: dict[str, str] | None = None, volumes: list[dict[str, Any]] | None = None
) -> str:
    container: dict[str, Any] = {
        "name": "app",
        "image": "registry.example.com/app:1",
        "env": [{"name": k, "value": v} for k, v in env.items()],
    }
    if mounts:
        container["volumeMounts"] = [{"name": n, "mountPath": p} for n, p in mounts.items()]
    spec: dict[str, Any] = {"containers": [container]}
    if volumes is not None:
        spec["volumes"] = volumes
    doc = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "app", "namespace": "shop"}, "spec": spec}
    return yaml.safe_dump(doc)


def _s013(manifests: str) -> list[str]:
    return [msg for _sev, _path, msg in _found(manifests, "KN-S013")]


SECRET_VOLUME = [{"name": "creds", "secret": {"secretName": "cloud-credentials"}}]


def test_a_credential_written_into_the_manifest_is_still_a_finding() -> None:
    assert _s013(_env_pod({"DB_PASSWORD": "hunter2"})) == ["Container 'app' sets DB_PASSWORD as a literal value."]
    # and beside a mount and a Secret volume that have nothing to do with it
    assert len(_s013(_env_pod({"DB_PASSWORD": "hunter2"}, {"creds": "/credentials"}, SECRET_VOLUME))) == 1
    assert len(_s013(_env_pod({"DATABASE_URL": "postgres://app:hunter2@db.shop.svc:5432/app"}))) == 1


@pytest.mark.parametrize("value", ["/credentials/cloud", "/credentials", "/credentials/a/b/key.json"])
def test_a_path_under_one_of_the_container_s_own_mounts_is_where_the_credential_is(value: str) -> None:
    """velero 12.2.5: AWS_SHARED_CREDENTIALS_FILE, GOOGLE_APPLICATION_CREDENTIALS, AZURE_CREDENTIALS_FILE and
    ALIBABA_CLOUD_CREDENTIALS_FILE are all `/credentials/cloud`, and the Secret is mounted at `/credentials`.
    jenkins 5.14.0: SECRETS is `/run/secrets/additional`, a projected volume's mount path."""
    for name in ("AWS_SHARED_CREDENTIALS_FILE", "GOOGLE_APPLICATION_CREDENTIALS", "SECRETS"):
        assert _s013(_env_pod({name: value}, {"creds": "/credentials"}, SECRET_VOLUME)) == []
        assert _s013(_env_pod({name: value}, {"creds": "/credentials/"}, SECRET_VOLUME)) == []


@pytest.mark.parametrize(
    ("value", "mount"),
    [
        ("/credentials-old/cloud", "/credentials"),  # a sibling that only starts with the same letters
        ("/credential", "/credentials"),
        ("/etc/app/password", "/credentials"),
        ("credentials/cloud", "/credentials"),
        ("/anything/at/all", "/"),  # everything is under the root: a mount there shows nothing
        ("/anything", ""),
        ("hunter2", "/credentials"),
    ],
)
def test_a_value_no_mount_of_the_container_holds_is_still_a_literal(value: str, mount: str) -> None:
    assert len(_s013(_env_pod({"API_TOKEN": value}, {"creds": mount}, SECRET_VOLUME))) == 1


def test_another_container_s_mount_is_not_this_container_s() -> None:
    doc = yaml.safe_load(_env_pod({"API_TOKEN": "/credentials/cloud"}, None, SECRET_VOLUME))
    doc["spec"]["containers"].append(
        {
            "name": "side",
            "image": "registry.example.com/side:1",
            "volumeMounts": [{"name": "creds", "mountPath": "/credentials"}],
        }
    )
    assert _s013(yaml.safe_dump(doc)) == ["Container 'app' sets API_TOKEN as a literal value."]


def test_the_name_of_a_secret_or_configmap_the_pod_mounts_is_a_name() -> None:
    """eck-operator 3.5.0: WEBHOOK_SECRET is `elastic-operator-webhook-cert`, the `secretName` of the pod's own
    `cert` volume."""
    assert _s013(_env_pod({"WEBHOOK_SECRET": "cloud-credentials"}, None, SECRET_VOLUME)) == []
    config = [{"name": "conf", "configMap": {"name": "token-settings"}}]
    assert _s013(_env_pod({"TOKEN_CONFIG": "token-settings"}, None, config)) == []


@pytest.mark.parametrize(
    "volumes",
    [
        None,
        [],
        [{"name": "creds", "secret": {"secretName": "another"}}],
        [{"name": "creds", "secret": {"secretName": ""}}],
        [{"name": "cloud-credentials", "emptyDir": {}}],  # the volume's own name is not an object's name
        [{"name": "creds", "secret": "cloud-credentials"}],
        ["cloud-credentials"],
    ],
)
def test_a_value_that_is_no_mounted_object_s_name_is_still_a_literal(volumes: Any) -> None:
    assert len(_s013(_env_pod({"WEBHOOK_SECRET": "cloud-credentials"}, None, volumes))) == 1


def test_a_reference_shaped_value_does_not_excuse_a_credential_embedded_elsewhere() -> None:
    env = {
        "SECRETS": "/credentials/cloud",
        "DB_PASSWORD": "hunter2",
        "REPO": "https://bot:hunter2@git.example.com/r.git",
    }
    assert len(_s013(_env_pod(env, {"creds": "/credentials"}, SECRET_VOLUME))) == 2


# -- KN-S030 and KN-S015: what the finding reaches (G452) -------------------------------------------------------------


def _webhook(
    policy: str | None,
    groups: Any = ("",),
    kind: str = "ValidatingWebhookConfiguration",
    version: str = "v1",
    rules: Any = "from groups",
) -> str:
    hook: dict[str, Any] = {
        "name": "check.example.com",
        "admissionReviewVersions": ["v1"],
        "sideEffects": "None",
        "clientConfig": {"service": {"name": "hook", "namespace": "ops"}},
    }
    if rules == "from groups":
        rules = [{"apiGroups": list(groups), "apiVersions": ["*"], "operations": ["CREATE"], "resources": ["*"]}]
    if rules is not None:
        hook["rules"] = rules
    if policy is not None:
        hook["failurePolicy"] = policy
    doc = {
        "apiVersion": f"admissionregistration.k8s.io/{version}",
        "kind": kind,
        "metadata": {"name": "hook"},
        "webhooks": [hook],
    }
    return yaml.safe_dump(doc)


def _s030(manifests: str, platform: str = "openshift") -> list[tuple[str, str]]:
    return [(sev, msg) for sev, _path, msg in _found(manifests, "KN-S030", platform=platform)]


def test_a_webhook_that_fails_closed_is_not_a_finding() -> None:
    assert _s030(_webhook("Fail")) == []
    assert _s030(_webhook(None)) == [], "admissionregistration.k8s.io/v1 defaults failurePolicy to Fail"
    assert _s030(_webhook("Fail", version="v1beta1")) == []


def test_a_gate_on_built_in_objects_that_fails_open_is_high_in_the_words_it_always_was() -> None:
    assert _s030(_webhook("Ignore")) == [
        (
            "HIGH",
            "Webhook 'check.example.com' sets failurePolicy: Ignore, so the object is admitted whenever this webhook "
            "cannot be reached and the check it performs is skipped without rejecting anything.",
        )
    ]


@pytest.mark.parametrize(
    "groups",
    [
        ("",),
        ("*",),
        ("apps",),
        ("rbac.authorization.k8s.io",),
        ("route.openshift.io",),
        ("node.kubernetes.io",),
        ("example.com", ""),
    ],
)
def test_a_webhook_that_reaches_a_built_in_group_stays_high(groups: tuple[str, ...]) -> None:
    assert [sev for sev, _ in _s030(_webhook("Ignore", groups))] == ["HIGH"]


@pytest.mark.parametrize(
    "rules", [None, [], "all", [{"operations": ["CREATE"]}], [{"apiGroups": "example.com"}], ["x"]]
)
def test_a_webhook_whose_rules_cannot_be_read_stays_high(rules: Any) -> None:
    assert [sev for sev, _ in _s030(_webhook("Ignore", rules=rules))] == ["HIGH"]


def test_one_rule_on_a_built_in_group_is_enough_to_stay_high() -> None:
    def rule(group: str) -> dict[str, Any]:
        return {"apiGroups": [group], "apiVersions": ["*"], "operations": ["CREATE"], "resources": ["*"]}

    for rules in ([rule("example.com"), rule("")], [rule(""), rule("example.com")], [rule("example.com"), "x"]):
        ((sev, msg),) = _s030(_webhook("Ignore", rules=rules))
        assert sev == "HIGH" and "custom resources" not in msg
    ((sev, _),) = _s030(_webhook("Ignore", rules=[rule("example.com"), rule("operator.example.org")]))
    assert sev == "MEDIUM"


def test_a_webhook_that_admits_only_an_operator_s_own_kinds_is_not_a_gate_on_the_cluster() -> None:
    """eck-operator 3.5.0 (16 webhooks, each on one `*.k8s.elastic.co` group) and kube-prometheus-stack 94.2.0
    (3, on `monitoring.coreos.com`): what fails open is the validation of that operator's own custom resources."""
    ((sev, msg),) = _s030(_webhook("Ignore", ("agent.k8s.elastic.co", "monitoring.coreos.com")))
    assert sev == "MEDIUM"
    assert msg.startswith("Webhook 'check.example.com' sets failurePolicy: Ignore, so the object is admitted whenever")
    assert msg.endswith(
        "It admits only objects of agent.k8s.elastic.co, monitoring.coreos.com: what is skipped is the validation of "
        "those custom resources, not a gate on the cluster's own objects."
    )


def test_a_mutating_webhook_that_fails_open_leaves_its_change_out_and_says_so() -> None:
    """vault 0.34.1's agent injector: nothing is checked, so nothing is 'skipped without rejecting'."""
    ((sev, msg),) = _s030(_webhook("Ignore", kind="MutatingWebhookConfiguration"))
    assert sev == "HIGH"
    assert "the change it makes is left out" in msg and "the check it performs" not in msg


def test_v1beta1_defaults_an_absent_failure_policy_to_ignore() -> None:
    """`SetDefaults_ValidatingWebhook` in kubernetes v1.21.0 `pkg/apis/admissionregistration/v1beta1/defaults.go`
    sets Ignore, where v1 sets Fail: an absent field was read as the safe default under both."""
    ((sev, msg),) = _s030(_webhook(None, version="v1beta1"), platform="kubernetes")
    assert sev == "HIGH"
    assert "sets no failurePolicy, which admissionregistration.k8s.io/v1beta1 defaults to Ignore" in msg
    ((sev, _),) = _s030(_webhook(None, ("example.com",), version="v1beta1"), platform="kubernetes")
    assert sev == "MEDIUM"


def test_a_failure_policy_that_is_neither_is_still_the_object_the_api_server_refuses() -> None:
    ((sev, msg),) = _s030(_webhook("ignore", ("example.com",)))
    assert sev == "HIGH" and "which is neither Fail nor Ignore" in msg


def _wild(kind: str, **rule: Any) -> list[tuple[str, str]]:
    return [(sev, msg) for sev, _path, msg in _found(_role(kind, rule), "KN-S015")]


def test_a_wildcard_is_reported_in_the_words_it_always_was() -> None:
    assert _wild("ClusterRole", apiGroups=["*"], resources=["*"], verbs=["*"]) == [
        ("HIGH", "Rule uses '*' in verbs, resources, apiGroups.")
    ]
    assert _wild("Role", apiGroups=[""], resources=["*"], verbs=["get"]) == [("HIGH", "Rule uses '*' in resources.")]
    assert _wild("Role", apiGroups=["example.com"], resources=["widgets"], verbs=["*"]) == [
        ("HIGH", "Rule uses '*' in verbs.")
    ]
    assert _wild("Role", apiGroups=["example.com"], resources=["*"], verbs=["*"]) == [
        ("HIGH", "Rule uses '*' in verbs, resources.")
    ]


def test_every_resource_of_an_operator_s_own_group_is_not_every_resource() -> None:
    """kyverno 3.10.0's `migrate-resources` ClusterRole: get, list and update on `*` in `kyverno.io`. The rule's
    reason is that a wildcard reaches Secrets and the escalation verbs, and this one reaches neither."""
    assert _wild("ClusterRole", apiGroups=["kyverno.io", "policies.kyverno.io"], resources=["*"], verbs=["get"]) == [
        (
            "MEDIUM",
            "Rule uses '*' in resources, within kyverno.io, policies.kyverno.io: every current and future resource "
            "of those API groups, and none of the cluster's own.",
        )
    ]


@pytest.mark.parametrize("groups", [[""], ["apps"], ["example.com", "*"], ["storage.k8s.io"], [], None, "example.com"])
def test_a_resource_wildcard_in_a_group_that_is_not_an_operator_s_stays_high(groups: Any) -> None:
    rule: dict[str, Any] = {"resources": ["*"], "verbs": ["get"]}
    if groups is not None:
        rule["apiGroups"] = groups
    assert [sev for sev, _ in _wild("ClusterRole", **rule)] == ["HIGH"]


# -- KN-C017: a Secret the bundle's own Job creates is not one "nothing in this bundle" makes (G453) ----------------


def _wired(secret: str, *extra: dict[str, Any]) -> str:
    """A Deployment that reads `secret`, beside another Secret the bundle does define, so the kind is judged."""
    pod = yaml.safe_load(_pod("", ""))
    pod["spec"]["template"]["spec"]["containers"][0]["env"] = [
        {"name": "KEY", "valueFrom": {"secretKeyRef": {"name": secret, "key": "auth"}}}
    ]
    defined = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "defined", "namespace": "shop"},
        "data": {"a": "eA=="},
    }
    return "---\n".join(yaml.safe_dump(d) for d in (pod, defined, *extra))


def _secret_role(kind: str, *rules: dict[str, Any], namespace: str = "shop") -> dict[str, Any]:
    meta = {"name": "secret-init"} | ({"namespace": namespace} if kind == "Role" else {})
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": meta, "rules": list(rules)}


CREATE = _grant(["secrets"], ["create"])
GET_NAMED = _grant(["secrets"], ["get"], names=["redis-password"])


def _c017(manifests: str) -> tuple[list[str], str]:
    report = analyze(manifests, platform="openshift", version="4.22")
    found = [f.message for f in report.findings if f.rule_id == "KN-C017"]
    return found, str(report.as_dict()["notEvaluated"].get("KN-C017", ""))


def test_a_secret_nothing_in_the_bundle_accounts_for_is_still_a_finding() -> None:
    found, _ = _c017(_wired("redis-password"))
    assert len(found) == 1 and "Pod names the Secret 'redis-password'" in found[0]
    # a Role about other Secrets, or one that cannot create any, accounts for nothing
    for role in (
        _secret_role("Role", CREATE, _grant(["secrets"], ["get"], names=["another"])),
        _secret_role("Role", GET_NAMED),
        _secret_role("Role", GET_NAMED, _grant(["secrets"], ["get", "list", "update", "delete"])),
        _secret_role("Role", GET_NAMED, _grant(["configmaps"], ["create"])),
        _secret_role("Role", GET_NAMED, _grant(["secrets"], ["create"], groups=("example.com",))),
        _secret_role("Role", CREATE, GET_NAMED, namespace="elsewhere"),
        # some other API group's kind called Role is not RBAC, and grants nothing
        _secret_role("Role", CREATE, GET_NAMED) | {"apiVersion": "rbac.example.com/v1"},
    ):
        found, _ = _c017(_wired("redis-password", role))
        assert len(found) == 1, role


def test_a_bundle_with_no_role_is_not_one_the_rule_went_without() -> None:
    """Role and ClusterRole are read as producers, not as context: their absence is not recorded against the
    rule, exactly as no Service is not."""
    report = analyze(_wired("defined"), platform="openshift", version="4.22").as_dict()

    def without(node: Any) -> list[dict[str, Any]]:
        if isinstance(node, dict):
            here = node.get("rulesEvaluatedWithout")
            return list(here) if isinstance(here, list) else [r for v in node.values() for r in without(v)]
        return [r for v in node for r in without(v)] if isinstance(node, list) else []

    (row,) = [r for r in without(report) if r["ruleId"] == "KN-C017"]
    assert row["absent"] == ["ConfigMap", "PersistentVolumeClaim", "ServiceAccount"]


@pytest.mark.parametrize("kind", ["Role", "ClusterRole"])
def test_a_secret_the_bundle_s_own_role_creates_and_names_is_not_judged_and_the_record_says_why(kind: str) -> None:
    """argo-cd 10.20.0: four pods read `argocd-redis`, which the chart's `redis-secret-init` Job writes under a
    Role that grants `create` on Secrets and `get` on `argocd-redis`. kube-prometheus-stack 94.2.0: the operator
    mounts the certificate its `admission-create` Job writes under the same shape of Role. Both were high
    findings that said nothing in the bundle defines it."""
    found, why = _c017(_wired("redis-password", _secret_role(kind, CREATE, GET_NAMED)))
    assert found == []
    assert "not judged: the Secret 'redis-password' in namespace shop" in why
    assert "a Role in this input lets its holder create Secrets and names this one" in why


def test_a_create_narrowed_to_a_name_creates_nothing() -> None:
    """A create request carries no name, so RBAC never matches it against `resourceNames`: a Role whose only
    grant on Secrets is `*` on one name can read and change that Secret and cannot make it."""
    both = _grant(["secrets"], ["*"], names=["redis-password"])
    found, _ = _c017(_wired("redis-password", _secret_role("Role", both)))
    assert len(found) == 1


# -- the generated admission policy reads each of these the way the audit does ----------------------------------------


def _policy_refuses(rule_id: str, manifest: str) -> bool:
    from kube_noob.generate import policies as pol
    from tests.policy_cel import failures

    check = pol.checks_for("openshift", "4.22", ())[rule_id]
    policy = pol.documents(check, "vap", "enforce", "openshift")[0]
    return bool(failures(policy, yaml.safe_load(manifest)))


def _agree(rule_id: str, manifest: str) -> bool:
    """What both say about one object; the test fails here when they differ."""
    audit = bool(_found(manifest, rule_id))
    assert _policy_refuses(rule_id, manifest) is audit, f"{rule_id}: the policy and the audit differ on\n{manifest}"
    return audit


def test_the_admission_policy_reads_a_pod_level_uid_as_the_audit_does() -> None:
    assert _agree("KN-S004", _pod("{runAsUser: 1000}", "")) is True
    assert _agree("KN-S004", _pod("{runAsUser: 1000}", "{runAsUser: 0}", "")) is True
    # every container sets its own, and root is KN-S003's: nothing here is KN-S004's to refuse
    assert _agree("KN-S004", _pod("{runAsUser: 1000}", "{runAsUser: 0}", init="{runAsUser: 0}")) is False
    assert _agree("KN-S004", _pod("{runAsUser: 1000, fsGroup: 1000}", "{runAsUser: 0}")) is True
    assert _agree("KN-S004", _pod("", "")) is False
    assert _agree("KN-S004", _pod("{runAsUser: 1000}")) is True, "no container to override it"


def test_the_admission_policy_reads_resource_names_and_api_groups_as_the_audit_does() -> None:
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"]))) is True
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["get", "list", "watch"], names=["tls"]))) is False
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"], names=[""]))) is True
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"], names=[]))) is True
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"], groups=("example.com",)))) is False
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"], groups=("example.com", "*")))) is True
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"], groups=None))) is True
    assert _agree("KN-S017", _role("Role", _grant(["secrets"], ["list"], groups=[]))) is True
    assert _agree("KN-S017", _role("ClusterRole", _grant(["pods"], ["create"], groups=("metrics.k8s.io",)))) is False
    assert _agree("KN-S017", _role("ClusterRole", _grant(["pods", "jobs"], ["create"], groups=("batch",)))) is True
    assert _agree("KN-S017", _role("ClusterRole", _grant(["deployments"], ["patch"], groups=("extensions",)))) is True
    assert _agree("KN-S017", _role("ClusterRole", _grant(["jobs"], ["create"], groups=("apps",)))) is False
    assert _agree("KN-S017", _role("Role", _grant(["nodes/proxy"], ["get"], groups=("example.com",)))) is False
    assert _agree("KN-S017", _role("Role", _grant(["roles"], ["bind"], groups=("example.com",)))) is True


def test_the_admission_policy_reads_a_location_as_the_audit_does() -> None:
    assert _agree("KN-S013", _env_pod({"DB_PASSWORD": "hunter2"}, {"creds": "/credentials"}, SECRET_VOLUME)) is True
    for mount in ("/credentials", "/credentials/"):
        for value in ("/credentials", "/credentials/cloud", "/credentials/"):
            assert _agree("KN-S013", _env_pod({"API_TOKEN": value}, {"creds": mount}, SECRET_VOLUME)) is False
    for value, mount in (("/credentials-old/x", "/credentials"), ("/x", "/"), ("/credential", "/credentials")):
        assert _agree("KN-S013", _env_pod({"API_TOKEN": value}, {"creds": mount}, SECRET_VOLUME)) is True
    assert _agree("KN-S013", _env_pod({"WEBHOOK_SECRET": "cloud-credentials"}, None, SECRET_VOLUME)) is False
    assert (
        _agree("KN-S013", _env_pod({"WEBHOOK_SECRET": "cloud-credentials"}, None, [{"name": "c", "emptyDir": {}}]))
        is True
    )
    config = [{"name": "conf", "configMap": {"name": "token-settings"}}]
    assert _agree("KN-S013", _env_pod({"TOKEN_CONFIG": "token-settings"}, None, config)) is False
    other = yaml.safe_load(_env_pod({"API_TOKEN": "/credentials/cloud"}, None, SECRET_VOLUME))
    other["spec"]["containers"].append(
        {
            "name": "side",
            "image": "registry.example.com/side:1",
            "volumeMounts": [{"name": "creds", "mountPath": "/credentials"}],
        }
    )
    assert _agree("KN-S013", yaml.safe_dump(other)) is True

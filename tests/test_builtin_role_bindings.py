"""A binding is judged by the rules it grants, wherever those rules are written down (G534).

KN-S017 read only the roles in its input, and KN-S016 matched only `cluster-admin`. So a ClusterRoleBinding to the
built-in `edit` or `admin` ClusterRole -- which read every Secret and run pods as any ServiceAccount of a namespace
-- was allowed by `verify` and passed `gate --fail-on low`, while a custom ClusterRole with fewer rights was denied.
Posture's grant model (`kube_noob.grants`) already ranked that binding as dangerous; the audit now reads the same
tables. Two more grants passed the same way: `create` on `serviceaccounts/token` (a token for any ServiceAccount,
so every right any of them holds) and an aggregated ClusterRole whose selector matches every ClusterRole
(`clusterRoleSelectors: [{}]`), which aggregates cluster-admin's rules.

| the input                                                      | before           | after                          |
|----------------------------------------------------------------|------------------|--------------------------------|
| ClusterRoleBinding to `view`                                    | allow, gate 0    | allow, gate 0 (KN-S017 clean)  |
| ClusterRoleBinding to `edit` or `admin`                         | allow, gate 0    | deny, gate 1, high             |
| RoleBinding to `edit`                                           | allow, gate 0    | medium, judged in its namespace|
| no binding                                                      | KN-S017 not run  | KN-S017 not run                |
| binding to a harmless ClusterRole in the input                  | clean            | clean                          |
| binding to `edit` beside an input ClusterRole named `edit`      | allow, gate 0    | the documented rules too       |
| the same, the input's `edit` opting out of reconciliation       | allow, gate 0    | its own rules only             |
| binding to a role neither in the input nor built in             | KN-S017 not run  | KN-S017 not evaluated, named   |
| ClusterRole with `create` on `serviceaccounts/token`, bound     | clean            | high                           |
| aggregated ClusterRole selecting every ClusterRole            | not evaluated    | critical, bound cluster-wide   |
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import attack_paths as ap
from kube_noob.audit.engine import analyze, build_context
from kube_noob.audit.model import Severity
from kube_noob.audit.rules import RULES
from kube_noob.cli import main
from kube_noob.generate import policies as pol
from kube_noob.grants import BUILTIN_CLUSTER_ROLES, BUILTIN_ROLES
from kube_noob.yamlio import load_documents
from tests.policy_cel import failures

RBAC = "rbac.authorization.k8s.io/v1"
AUTOUPDATE = "rbac.authorization.kubernetes.io/autoupdate"


def _binding(kind: str, role: str, role_kind: str = "ClusterRole", namespace: str = "build") -> dict[str, Any]:
    meta: dict[str, Any] = {"name": f"ci-{role}"}
    if kind == "RoleBinding":
        meta["namespace"] = namespace
    return {
        "apiVersion": RBAC,
        "kind": kind,
        "metadata": meta,
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role_kind, "name": role},
        "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": namespace}],
    }


def _cluster_role(name: str, *rules: dict[str, Any], **extra: Any) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name}
    if "annotations" in extra:
        meta["annotations"] = extra.pop("annotations")
    return {"apiVersion": RBAC, "kind": "ClusterRole", "metadata": meta, "rules": list(rules), **extra}


def _text(*docs: dict[str, Any]) -> str:
    return yaml.safe_dump_all(list(docs), sort_keys=False)


def _report(*docs: dict[str, Any]) -> Any:
    return analyze(_text(*docs), platform="kubernetes")


def _s017(*docs: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [(f.severity.name, f.resource, f.message) for f in _report(*docs).findings if f.rule_id == "KN-S017"]


CONFIGMAPS = {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
TOKENS = {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}


def _run(tmp_path: Path, command: str, *docs: dict[str, Any]) -> int:
    f = tmp_path / "in.yaml"
    f.write_text(_text(*docs), encoding="utf-8")
    args = ["verify", "-f", str(f)] if command == "verify" else ["gate", "-f", str(f), "--fail-on", "low"]
    return main([*args, "--format", "json"])


# -- the reproduction -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["edit", "admin"])
def test_a_cluster_wide_binding_to_edit_or_admin_is_judged_by_their_documented_rules(role: str) -> None:
    found = _s017(_binding("ClusterRoleBinding", role))
    assert found, "a ClusterRoleBinding to a built-in role that reads every Secret passed"
    assert {resource for _sev, resource, _msg in found} == {f"ClusterRoleBinding/ci-{role}"}
    assert ("HIGH", f"ClusterRoleBinding/ci-{role}") in {(sev, res) for sev, res, _ in found}
    secrets = [msg for _sev, _res, msg in found if "on Secrets" in msg]
    assert len(secrets) == 1
    assert f"built-in ClusterRole '{role}'" in secrets[0]
    assert "every Secret in the cluster" in secrets[0]


@pytest.mark.parametrize("role", ["edit", "admin"])
def test_the_reproduction_is_denied_by_verify_and_fails_the_gate(tmp_path: Path, role: str) -> None:
    assert _run(tmp_path, "verify", _binding("ClusterRoleBinding", role)) == 1
    assert _run(tmp_path, "gate", _binding("ClusterRoleBinding", role)) == 1


def test_a_binding_to_view_stays_allowed(tmp_path: Path) -> None:
    """`view` cannot read Secrets: no finding, and KN-S017 says it looked (evaluated, clean)."""
    report = _report(_binding("ClusterRoleBinding", "view"))
    assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
    assert "KN-S017" in report.evaluated_rules
    assert _run(tmp_path, "verify", _binding("ClusterRoleBinding", "view")) == 0
    assert _run(tmp_path, "gate", _binding("ClusterRoleBinding", "view")) == 0


def test_the_built_in_roles_that_grant_nothing_dangerous_stay_clean() -> None:
    """The two every aggregated API server binds (G276) are built in too, and read as what they grant."""
    reader = _binding("RoleBinding", "extension-apiserver-authentication-reader", "Role", "kube-system")
    for doc in (_binding("ClusterRoleBinding", "system:auth-delegator"), reader):
        report = _report(doc)
        assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
        assert "KN-S017" in report.evaluated_rules


def test_a_rolebinding_to_edit_is_judged_in_its_namespace_not_the_cluster() -> None:
    """A RoleBinding grants a ClusterRole's rules in its own namespace only (`VisitRulesFor`, G450)."""
    found = _s017(_binding("RoleBinding", "edit"))
    assert found
    assert {sev for sev, _res, _msg in found} == {"MEDIUM"}
    assert all("in the cluster" not in msg for _sev, _res, msg in found)
    assert any("every Secret in the namespace" in msg for _sev, _res, msg in found)
    assert {res for _sev, res, _msg in found} == {"RoleBinding/build/ci-edit"}


def test_a_rolebinding_to_a_role_named_edit_is_not_the_built_in_clusterrole() -> None:
    """roleRef kind Role names a Role of the binding's namespace; there is no built-in Role called edit."""
    report = _report(_binding("RoleBinding", "edit", "Role"))
    assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
    assert "KN-S017" not in report.evaluated_rules


# -- the other shapes ------------------------------------------------------------------------------------------------


def test_no_binding_and_no_role_is_not_a_kn_s017_verdict() -> None:
    report = _report({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "ci", "namespace": "build"}})
    assert "KN-S017" not in report.evaluated_rules
    assert "KN-S017" in report.not_evaluated


def test_a_binding_to_a_harmless_role_in_the_input_is_clean() -> None:
    report = _report(_cluster_role("reader", CONFIGMAPS), _binding("ClusterRoleBinding", "reader"))
    assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
    assert "KN-S017" in report.evaluated_rules


@pytest.mark.parametrize("role_first", [True, False])
def test_an_input_clusterrole_named_edit_does_not_replace_the_documented_rules(role_first: bool) -> None:
    """The API server reconciles the default roles at every start and adds back any rule they are missing, unless
    the role sets rbac.authorization.kubernetes.io/autoupdate: "false"
    (https://kubernetes.io/docs/reference/access-authn-authz/rbac/#auto-reconciliation). An `edit` in the input
    with fewer rules is not what the cluster holds, so it does not make the binding pass."""
    role, binding = _cluster_role("edit", CONFIGMAPS), _binding("ClusterRoleBinding", "edit")
    found = _s017(*((role, binding) if role_first else (binding, role)))
    on_binding = [(sev, msg) for sev, res, msg in found if res == "ClusterRoleBinding/ci-edit"]
    assert ("HIGH" in {sev for sev, _ in on_binding}) and on_binding
    assert all(AUTOUPDATE in msg for _sev, msg in on_binding)
    assert not [res for _sev, res, _msg in found if res == "ClusterRole/edit"]


@pytest.mark.parametrize("value", ["false", "False"])
def test_an_input_edit_that_opts_out_of_reconciliation_is_judged_as_itself(value: str) -> None:
    role = _cluster_role("edit", CONFIGMAPS, annotations={AUTOUPDATE: value})
    report = _report(role, _binding("ClusterRoleBinding", "edit"))
    if value == "false":
        assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
        assert "KN-S017" in report.evaluated_rules
    else:
        # The reconciler compares the annotation to the string "false" exactly; anything else does not opt out.
        assert any(f.rule_id == "KN-S017" for f in report.findings)
    risky = _cluster_role("edit", {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]})
    risky["metadata"]["annotations"] = {AUTOUPDATE: "false"}
    found = _s017(risky, _binding("ClusterRoleBinding", "edit"))
    assert {res for _sev, res, _msg in found} == {"ClusterRole/edit"}


def test_a_binding_to_a_role_neither_in_the_input_nor_built_in_is_never_clean() -> None:
    alone = _report(_binding("ClusterRoleBinding", "mystery"))
    assert "KN-S017" not in alone.evaluated_rules
    assert "neither in this input nor a built-in one" in alone.not_evaluated["KN-S017"]
    # Beside a role the rule judged clean, the rule is still not evaluated: one unknown grant is not a pass.
    beside = _report(
        _cluster_role("reader", CONFIGMAPS),
        _binding("ClusterRoleBinding", "reader"),
        _binding("ClusterRoleBinding", "mystery"),
    )
    assert [f for f in beside.findings if f.rule_id == "KN-S017"] == []
    assert "KN-S017" not in beside.evaluated_rules
    # Beside a finding, the finding stands and the gap is the note on a partly evaluated rule.
    partly = _report(_binding("ClusterRoleBinding", "edit"), _binding("ClusterRoleBinding", "mystery"))
    assert any(f.rule_id == "KN-S017" for f in partly.findings)
    assert "neither in this input nor a built-in one" in partly.partly_evaluated["KN-S017"]


def test_a_binding_whose_role_ref_cannot_be_read_is_never_clean() -> None:
    broken = _binding("ClusterRoleBinding", "edit")
    broken["roleRef"] = "edit"
    report = _report(_cluster_role("reader", CONFIGMAPS), broken)
    assert "KN-S017" not in report.evaluated_rules


def test_a_legacy_openshift_binding_to_edit_is_judged_too() -> None:
    """An authorization.openshift.io binding names its role with no kind; no namespace means a ClusterRole."""
    legacy = {
        "apiVersion": "authorization.openshift.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "ci-edit"},
        "roleRef": {"name": "edit"},
        "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "build"}],
    }
    report = analyze(_text(legacy), platform="openshift", version="4.22")
    assert any(f.rule_id == "KN-S017" and f.severity == Severity.HIGH for f in report.findings)
    # A namespace in a legacy roleRef means a Role of that namespace, and there is no built-in Role called edit.
    as_role = legacy | {"kind": "RoleBinding", "metadata": {"name": "ci-edit", "namespace": "build"}}
    as_role["roleRef"] = {"name": "edit", "namespace": "build"}
    report = analyze(_text(as_role), platform="openshift", version="4.22")
    assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
    assert "KN-S017" not in report.evaluated_rules


# -- serviceaccounts/token -------------------------------------------------------------------------------------------


def test_cluster_wide_create_on_serviceaccounts_token_is_a_high_finding(tmp_path: Path) -> None:
    docs = (_cluster_role("tokens", TOKENS), _binding("ClusterRoleBinding", "tokens"))
    found = _s017(*docs)
    assert [(sev, res) for sev, res, _ in found] == [("HIGH", "ClusterRole/tokens")]
    assert "serviceaccounts/token" in found[0][2]
    assert _run(tmp_path, "gate", *docs) == 1
    assert _run(tmp_path, "verify", *docs) == 1


def test_token_minting_neighbours() -> None:
    star = dict(TOKENS, verbs=["*"])
    assert [sev for sev, _r, _m in _s017(_cluster_role("t", star), _binding("ClusterRoleBinding", "t"))] == ["HIGH"]
    # Only RoleBindings bind it: the ServiceAccounts of those namespaces, not the cluster's.
    assert [sev for sev, _r, _m in _s017(_cluster_role("t", TOKENS), _binding("RoleBinding", "t"))] == ["MEDIUM"]
    # Confined to the ServiceAccounts it names: still their rights, so still a finding, and not every one.
    named = dict(TOKENS, resourceNames=["deployer"])
    ((sev, _r, msg),) = _s017(_cluster_role("t", named), _binding("ClusterRoleBinding", "t"))
    assert sev == "MEDIUM" and "names" in msg
    # A read of a token request, or the token subresource of another API group, mints nothing.
    assert _s017(_cluster_role("t", dict(TOKENS, verbs=["get"])), _binding("ClusterRoleBinding", "t")) == []
    other = dict(TOKENS, apiGroups=["example.com"])
    assert _s017(_cluster_role("t", other), _binding("ClusterRoleBinding", "t")) == []


# -- aggregation that selects everything ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "selector",
    [
        {},
        {"matchLabels": {}},
        {"matchExpressions": []},
        {"matchLabels": {"kubernetes.io/bootstrapping": "rbac-defaults"}},
        {"matchExpressions": [{"key": "example.com/x", "operator": "DoesNotExist"}]},
    ],
)
def test_an_aggregation_rule_that_selects_cluster_admin_is_a_finding(selector: dict[str, Any]) -> None:
    role = _cluster_role(
        "everything", aggregationRule={"clusterRoleSelectors": [{"matchLabels": {"a": "b"}}, selector]}
    )
    found = _s017(role, _binding("ClusterRoleBinding", "everything"))
    assert [(sev, res) for sev, res, _m in found] == [("CRITICAL", "ClusterRole/everything")]
    assert "cluster-admin" in found[0][2]
    unbound = _s017(role)
    assert [sev for sev, _r, _m in unbound] == ["HIGH"]


def test_an_aggregation_rule_that_selects_by_its_own_label_is_not_one() -> None:
    selector = {"matchLabels": {"rbac.example.com/aggregate-to-monitoring": "true"}}
    role = _cluster_role("monitoring", aggregationRule={"clusterRoleSelectors": [selector]})
    report = _report(role, _binding("ClusterRoleBinding", "monitoring"))
    assert [f for f in report.findings if f.rule_id == "KN-S017"] == []
    assert "KN-S017" not in report.evaluated_rules  # aggregated: its grants are elsewhere, as before


def test_aggregating_everything_fails_the_gate(tmp_path: Path) -> None:
    role = _cluster_role("everything", aggregationRule={"clusterRoleSelectors": [{}]})
    assert _run(tmp_path, "gate", role, _binding("ClusterRoleBinding", "everything")) == 1


# -- parity with posture and with the admission policy ---------------------------------------------------------------


def _random_rbac(rng: random.Random) -> list[dict[str, Any]]:
    resources = (["secrets"], ["pods/exec"], ["pods"], ["deployments"], ["configmaps"], ["serviceaccounts/token"])
    verbs = (["get"], ["list"], ["create"], ["*"], ["get", "list", "watch"], ["patch"])
    docs: list[dict[str, Any]] = []
    for i in range(rng.choice((1, 2))):
        role = rng.choice(("edit", "admin", "view", "cluster-admin", "system:auth-delegator", f"custom-{i}"))
        kind = rng.choice(("ClusterRoleBinding", "RoleBinding"))
        if role.startswith("custom") or rng.random() < 0.2:
            rule = {"apiGroups": rng.choice(([""], ["apps"], ["*"])), "resources": rng.choice(resources)}
            rule["verbs"] = rng.choice(verbs)
            docs.append(_cluster_role(role, rule))
        binding = _binding(kind, role)
        binding["metadata"]["name"] = f"b-{i}"
        docs.append(binding)
    return docs


def test_what_posture_ranks_cluster_wide_is_never_a_clean_audit() -> None:
    """Posture's grant model and the audit read one set of tables now; a grant posture ranks as a cluster-wide
    capability of the ServiceAccount is, for the same input, a finding or a rule that did not reach a verdict."""
    rng = random.Random(534)
    ranked = 0
    for _ in range(400):
        docs = _random_rbac(rng)
        inv = ap.Inventory.from_documents(docs)
        grants, _gaps = ap.grants_of(inv, "build", "ci")
        caps = [c for c in ap._api_capabilities(inv, grants, [], account=("build", "ci")) if c.scope == "cluster"]
        if not caps:
            continue
        ranked += 1
        report = _report(*docs)
        rbac = [f for f in report.findings if f.rule_id in {"KN-S015", "KN-S016", "KN-S017"}]
        assert rbac or "KN-S017" not in report.evaluated_rules, (caps[0].name, docs)
    assert ranked > 50


def test_posture_ranks_the_reproduction_as_the_audit_now_does() -> None:
    inv = ap.Inventory.from_documents([_binding("ClusterRoleBinding", "edit")])
    grants, _gaps = ap.grants_of(inv, "build", "ci")
    caps = {c.name for c in ap._api_capabilities(inv, grants, [], account=("build", "ci")) if c.scope == "cluster"}
    assert any(c.startswith("read Secrets") for c in caps) and any("workloads" in c for c in caps)


def test_no_built_in_role_grants_what_kn_s017_reports() -> None:
    """The admission policy names the built-in ClusterRoles a binding may not refer to; a built-in namespaced Role
    with a finding would need the same, and there is none."""
    for (ns, name), _rules in BUILTIN_ROLES.items():
        assert _s017(_binding("RoleBinding", name, "Role", ns)) == []
    risky = {name for name in BUILTIN_CLUSTER_ROLES if _s017(_binding("ClusterRoleBinding", name))}
    assert risky == {"edit", "admin"}


@pytest.mark.parametrize(
    "doc",
    [
        _binding("ClusterRoleBinding", "edit"),
        _binding("ClusterRoleBinding", "admin"),
        _binding("RoleBinding", "edit"),
        _binding("ClusterRoleBinding", "view"),
        _binding("RoleBinding", "edit", "Role"),
        _binding("ClusterRoleBinding", "mystery"),
        _cluster_role("tokens", TOKENS),
        _cluster_role("tokens", dict(TOKENS, verbs=["get"])),
        _cluster_role("everything", aggregationRule={"clusterRoleSelectors": [{}]}),
        _cluster_role("everything", aggregationRule={"clusterRoleSelectors": [{"matchLabels": {}}]}),
        _cluster_role(
            "everything",
            aggregationRule={
                "clusterRoleSelectors": [{"matchExpressions": [{"key": "x", "operator": "DoesNotExist"}]}]
            },
        ),
        _cluster_role(
            "everything",
            aggregationRule={
                "clusterRoleSelectors": [
                    {"matchExpressions": [{"key": "kubernetes.io/bootstrapping", "operator": "In", "values": ["x"]}]}
                ]
            },
        ),
        _cluster_role("mon", aggregationRule={"clusterRoleSelectors": [{"matchLabels": {"a": "b"}}]}),
    ],
)
def test_the_admission_policy_refuses_what_the_audit_reports(doc: dict[str, Any]) -> None:
    check = pol.checks_for("kubernetes", None, ())["KN-S017"]
    assert doc["kind"] in check.kinds
    policy = pol.documents(check, "vap", "enforce", "kubernetes")[0]
    ctx = build_context(load_documents(_text(doc)), "kubernetes", None, False, None, ())
    rule = RULES["KN-S017"]
    assert rule.check is not None
    flagged = any(f.severity >= Severity.LOW for f in rule.check(ctx, rule))
    assert bool(failures(policy, doc)) == flagged

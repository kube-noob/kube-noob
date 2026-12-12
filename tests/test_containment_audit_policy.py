"""The audit policy that wrote the log decides what the log can show (G490).

fable1: a policy that mutes `pods/exec` writes the same quiet log as a cluster where nobody ran a command, and the
report said contained. Given the policy, each request the verdict relies on the log to show is put to it, for any user
and namespace; a rule that leaves one unwritten, for anybody, makes the report undetermined and is named. Matching
follows k8s.io/apiserver/pkg/audit/policy/checker.go: first match wins, no match is not written, `res/*` matches the
resource and its subresources, `*/sub` any resource's subresource.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, auditpolicy, profile, runtime
from kube_noob.errors import ConfigError
from tests.containment_as_read import as_read
from tests.test_containment_runtime import BASE, OPENING, QUIET, T0, _dep

Doc = dict[str, Any]
CATCH_ALL = {"level": "Metadata"}


def _policy(*rules: Doc, **top: Any) -> auditpolicy.Policy:
    return auditpolicy.parse({"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": list(rules), **top})


def _run(policy: auditpolicy.Policy | None) -> Doc:
    log = runtime.read([json.dumps(OPENING), json.dumps(QUIET)], since=T0)
    if policy is not None:
        log.blind = auditpolicy.blind(policy)
    return as_read(
        [_dep(), *BASE], profile.Profile(frozenset(profile.KNOWN_ASSUMPTIONS)), input_digest="d" * 64, log=log
    )


def test_the_negative_control_a_policy_that_writes_everything_leaves_a_quiet_log_quiet() -> None:
    assert auditpolicy.blind(_policy(CATCH_ALL)) == []
    report = _run(_policy(CATCH_ALL))
    assert report["verdict"] == "contained"
    assert report["runtime"]["policy"] == {"given": True, "unwritten": 0}


def test_the_usual_noise_rules_mute_nothing_the_verdict_relies_on() -> None:
    """The rules published policies start with: kube-proxy's watches, nodes reading themselves, health URLs, and events.
    None of them touches a request the verdict needs."""
    noise = [
        {
            "level": "None",
            "users": ["system:kube-proxy"],
            "verbs": ["watch"],
            "resources": [{"group": "", "resources": ["endpoints", "services", "services/status"]}],
        },
        {
            "level": "None",
            "userGroups": ["system:nodes"],
            "verbs": ["get"],
            "resources": [{"group": "", "resources": ["nodes", "nodes/status"]}],
        },
        {"level": "None", "nonResourceURLs": ["/healthz*", "/version", "/swagger*"]},
        {"level": "None", "resources": [{"group": "", "resources": ["events"]}]},
        {"level": "Metadata", "omitStages": ["RequestReceived"]},
    ]
    assert auditpolicy.blind(_policy(*noise)) == []


@pytest.mark.parametrize(
    ("rule", "muted"),
    [
        ({"level": "None", "resources": [{"group": "", "resources": ["pods/exec"]}]}, "pods/exec"),
        ({"level": "None", "resources": [{"group": "", "resources": ["*/exec"]}]}, "pods/exec"),
        ({"level": "None", "resources": [{"group": "", "resources": ["pods/*"]}]}, "pods/exec"),
        ({"level": "None", "resources": [{"group": "*", "resources": ["*"]}], "verbs": ["get"]}, "pods/exec"),
        ({"level": "None", "users": ["mallory"], "resources": [{"group": "", "resources": ["pods/exec"]}]}, "mallory"),
        ({"level": "None", "namespaces": ["shop"]}, "namespaces shop"),
        ({"level": "None", "resources": [{"group": "", "resources": ["nodes/proxy"]}]}, "nodes/proxy"),
        ({"level": "Metadata", "omitStages": ["RequestReceived", "ResponseStarted", "ResponseComplete"]}, "rule 0"),
    ],
)
def test_a_rule_that_mutes_a_request_the_verdict_relies_on_takes_it_away(rule: Doc, muted: str) -> None:
    gaps = auditpolicy.blind(_policy(rule, CATCH_ALL))
    assert any(muted in g for g in gaps), gaps
    report = _run(_policy(rule, CATCH_ALL))
    assert report["verdict"] == "undetermined"
    assert any("audit policy does not write" in r for r in report["runtime"]["reasons"])


def test_a_request_no_rule_matches_is_not_written() -> None:
    only_rbac = {"level": "Metadata", "resources": [{"group": "rbac.authorization.k8s.io"}]}
    gaps = auditpolicy.blind(_policy(only_rbac))
    assert any("pods/exec" in g and "no rule matches" in g for g in gaps)
    assert not any("RoleBinding" in g for g in gaps)


def test_a_rule_for_some_users_does_not_decide_for_everybody() -> None:
    """A Metadata rule for one user, then nothing: everybody else is not written."""
    gaps = auditpolicy.blind(_policy({"level": "Metadata", "users": ["jane"]}))
    assert any("no rule matches" in g for g in gaps)


def test_a_policy_level_stage_omission_counts_with_the_rules() -> None:
    gaps = auditpolicy.blind(
        _policy(
            {"level": "Metadata", "omitStages": ["ResponseStarted"]}, omitStages=["RequestReceived", "ResponseComplete"]
        )
    )
    assert gaps


def test_without_a_policy_the_report_says_the_log_may_be_blind() -> None:
    report = _run(None)
    assert report["runtime"]["policy"]["given"] is False
    assert any("--audit-policy" in line for line in assess.render_text(report))


@pytest.mark.parametrize(
    "doc",
    [
        {"kind": "Policy", "apiVersion": "v1", "rules": []},
        {"kind": "Policy", "apiVersion": "audit.k8s.io/v1"},
        {"kind": "Policy", "apiVersion": "audit.k8s.io/v1", "rules": [{"level": "Loud"}]},
        {"kind": "Policy", "apiVersion": "audit.k8s.io/v1", "rules": [{"level": "None", "users": "jane"}]},
        {"kind": "Policy", "apiVersion": "audit.k8s.io/v1", "rules": [{"level": "None", "resources": ["pods"]}]},
        [],
    ],
)
def test_a_policy_that_is_not_one_is_refused(doc: Any) -> None:
    with pytest.raises(ConfigError):
        auditpolicy.parse(doc)


def test_the_command_and_the_mcp_tool_read_the_policy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    manifests = yaml.safe_dump_all([_dep(), *BASE])
    prof = yaml.safe_dump(
        {
            "apiVersion": profile.API_VERSION,
            "kind": profile.KIND,
            "spec": {"acceptedAssumptions": sorted(profile.KNOWN_ASSUMPTIONS)},
        }
    )
    log = "\n".join(json.dumps(e) for e in (OPENING, QUIET)) + "\n"
    policy = yaml.safe_dump(
        {
            "apiVersion": "audit.k8s.io/v1",
            "kind": "Policy",
            "rules": [{"level": "None", "resources": [{"group": "", "resources": ["pods/exec"]}]}, CATCH_ALL],
        }
    )
    for name, text in (("m.yaml", manifests), ("p.yaml", prof), ("a.log", log), ("pol.yaml", policy)):
        (tmp_path / name).write_text(text)
    argv = [
        "--format",
        "json",
        "posture",
        "contain",
        "-f",
        str(tmp_path / "m.yaml"),
        "--profile",
        str(tmp_path / "p.yaml"),
        "--audit-log",
        str(tmp_path / "a.log"),
        "--collected-at",
        T0,
    ]
    code = main([*argv, "--audit-policy", str(tmp_path / "pol.yaml")])
    from_cli = json.loads(capsys.readouterr().out)
    tool = Toolkit(Settings()).containment_assess(
        ContainmentIn(manifests=manifests, profile=prof, audit_log=log, collected_at=T0, audit_policy=policy)
    )
    assert code == 5 == tool["exitCode"]
    assert from_cli["runtime"]["reasons"] == tool["runtime"]["reasons"]
    with pytest.raises(ConfigError):
        Toolkit(Settings()).containment_assess(ContainmentIn(manifests=manifests, audit_policy=policy))


def test_a_policy_that_mutes_certificate_approvals_or_apiservices_is_named() -> None:
    rules = [
        {"level": "None", "resources": [{"group": "certificates.k8s.io"}]},
        {"level": "None", "resources": [{"group": "apiregistration.k8s.io", "resources": ["apiservices"]}]},
        CATCH_ALL,
    ]
    gaps = auditpolicy.blind(_policy(*rules))
    assert any("certificate approved" in g for g in gaps) and any("APIService" in g for g in gaps)


# -- red team rt6 ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        {"level": "None", "resources": [{"group": "apps", "resources": ["daemonsets"]}]},
        {"level": "None", "resources": [{"group": "batch", "resources": ["jobs"]}]},
        {"level": "None", "resources": [{"group": "rbac.authorization.k8s.io", "resources": ["roles"]}]},
        {"level": "None", "resources": [{"group": "cilium.io"}]},
        {"level": "None", "resources": [{"group": "", "resources": ["namespaces"]}]},
        {"level": "None", "resources": [{"group": "", "resources": ["serviceaccounts"]}], "verbs": ["patch"]},
        {"level": "None", "resources": [{"group": "", "resources": ["pods"]}], "verbs": ["patch"]},
        {"level": "None", "userGroups": ["system:serviceaccounts"], "verbs": ["list", "watch"]},
        {
            "level": "Metadata",
            "omitStages": ["ResponseComplete"],
            "resources": [{"group": "networking.k8s.io", "resources": ["networkpolicies"]}],
        },
    ],
)
def test_every_write_the_reader_acts_on_is_asked_about(rule: Doc) -> None:
    """rt6 F1, F2: thirteen writes the reader acts on were never put to the policy, and a policy that writes a write
    only at RequestReceived (which the reader drops for writes) read as complete."""
    assert auditpolicy.blind(_policy(rule, CATCH_ALL)), rule


@pytest.mark.parametrize(
    "rule",
    [
        {"level": "None", "namespaces": [""], "resources": [{"group": "apps"}]},
        {
            "level": "None",
            "resources": [{"group": "", "resources": ["pods"], "resourceNames": ["x"]}],
            "verbs": ["create"],
        },
        {"level": "None", "resources": [{"group": "", "resources": ["configmaps"], "resourceNames": ["leader"]}]},
        {"level": "None", "resources": [{"group": "coordination.k8s.io", "resources": ["leases"]}]},
    ],
)
def test_the_negative_control_rules_upstream_never_matches_or_that_touch_no_path(rule: Doc) -> None:
    """rt6 F7: no namespaced request has the empty namespace; a create names no object; a leader-election object
    and leases carry no path out."""
    assert auditpolicy.blind(_policy(rule, CATCH_ALL)) == []


def test_a_group_written_as_null_is_the_core_group() -> None:
    policy = _policy({"level": "None", "resources": [{"group": None, "resources": ["pods/exec"]}]}, CATCH_ALL)
    assert any("pods/exec" in g for g in auditpolicy.blind(policy))

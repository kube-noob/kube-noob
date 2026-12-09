"""The containment profile and `kube-noob posture contain` (G474).

One verdict per workload from RC-1 (in the pod), RC-2 and RC-3 (identity), RC-4 (network) and RC-7 (the node after an
escape), under the assumptions a profile accepts. RC-5 (guardrails: no identity the workload holds can write one,
and no mutating admission object may rewrite the pod unless the profile accepts that it preserves containment). A
required objective no reader reports is "not evaluated", which is undetermined.

Exit codes: 0 contained, 1 a path out is proven, 5 undetermined or contradicted (or something in the input was not
read), 4 the profile was refused, 2 a usage error. The report is a ledger: for a path out, the edge to cut and the
field it rests on; for an undetermined one, the missing input or the assumption to accept.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import assess, profile

NS = "shop"
IMAGE = "example.invalid/app@sha256:" + "a" * 64
RESTRICTED = {
    "allowPrivilegeEscalation": False,
    "runAsNonRoot": True,
    "capabilities": {"drop": ["ALL"]},
    "seccompProfile": {"type": "RuntimeDefault"},
}


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _dep(sc: dict[str, Any] | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": NS},
        "spec": {
            "selector": {"matchLabels": {"app": "web"}},
            "template": {
                "metadata": {"labels": {"app": "web"}},
                "spec": {
                    "automountServiceAccountToken": False,
                    "containers": [{"name": "app", "image": IMAGE, "securityContext": sc or RESTRICTED}],
                    **(extra or {}),
                },
            },
        },
    }


DENY_ALL = {
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {"name": "deny", "namespace": NS},
    "spec": {"podSelector": {}, "policyTypes": ["Egress"]},
}
SA = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default", "namespace": NS}}
NODE = {
    "apiVersion": "v1",
    "kind": "Node",
    "metadata": {"name": "n1"},
    "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1.5"}]},
}
API = {
    "apiVersion": "v1",
    "kind": "Endpoints",
    "metadata": {"name": "kubernetes", "namespace": "default"},
    "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
}
ALL = list(profile.KNOWN_ASSUMPTIONS)


def _files(tmp_path: Path, docs: list[dict[str, Any]], accepted: list[str] | None = None, **spec: Any) -> list[str]:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(docs))
    argv = ["-f", str(m)]
    if accepted is not None or spec:
        p = tmp_path / "profile.yaml"
        body = {
            "apiVersion": profile.API_VERSION,
            "kind": "ContainmentProfile",
            "spec": {"acceptedAssumptions": accepted or [], **spec},
        }
        p.write_text(yaml.safe_dump(body))
        argv += ["--profile", str(p)]
    return argv


# -- the profile -----------------------------------------------------------------------------------------------------


def test_a_profile_lists_the_assumptions_it_accepts() -> None:
    p = profile.parse(
        {
            "apiVersion": profile.API_VERSION,
            "kind": "ContainmentProfile",
            "spec": {"acceptedAssumptions": ALL, "cni": "calico"},
        }
    )
    assert p.accepted == frozenset(ALL)
    assert p.cni == "calico"


@pytest.mark.parametrize(
    "body",
    [
        {"apiVersion": profile.API_VERSION, "kind": "ContainmentProfile", "spec": {"acceptedAssumptions": ["made-up"]}},
        {"apiVersion": profile.API_VERSION, "kind": "ContainmentProfile", "spec": {"accept": []}},
        {"apiVersion": profile.API_VERSION, "kind": "ContainmentProfile", "spec": {}, "extra": 1},
        {"apiVersion": "v0", "kind": "ContainmentProfile", "spec": {}},
        {"apiVersion": profile.API_VERSION, "kind": "Other", "spec": {}},
        {
            "apiVersion": profile.API_VERSION,
            "kind": "ContainmentProfile",
            "spec": {"acceptedAssumptions": "rbac-input-complete"},
        },
        {"apiVersion": profile.API_VERSION, "kind": "ContainmentProfile", "spec": {"cni": 5}},
        {"apiVersion": profile.API_VERSION, "kind": "ContainmentProfile", "spec": []},
        [],
    ],
)
def test_a_profile_with_anything_unknown_is_refused(body: Any) -> None:
    with pytest.raises(profile.ProfileError):
        profile.parse(body)


# -- the verdict -----------------------------------------------------------------------------------------------------


def test_a_path_out_is_proven_and_the_ledger_names_the_field_to_change() -> None:
    out = assess.assess_documents(
        [_dep({**RESTRICTED, "privileged": True}), DENY_ALL, SA, NODE, API],
        profile.Profile(frozenset(ALL)),
        input_digest="d" * 64,
    )
    (w,) = out["workloads"]
    assert w["verdict"] == "not-contained"
    assert out["exitCode"] == 1
    cuts = w["ledger"]["cut"]
    assert any(c["field"] == "spec.template.spec.containers[0].securityContext.privileged" for c in cuts)


def test_an_unaccepted_assumption_is_named_in_the_ledger() -> None:
    out = assess.assess_documents(
        [_dep(), DENY_ALL, SA, NODE, API], profile.Profile(frozenset()), input_digest="d" * 64
    )
    (w,) = out["workloads"]
    assert "cni-enforces-networkpolicy" in w["ledger"]["accept"]


def test_an_object_the_input_refused_makes_the_bundle_undetermined() -> None:
    bad = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "x", "namespace": NS}, "spec": "oops"}
    out = assess.assess_documents(
        [_dep({**RESTRICTED, "privileged": True}), bad], profile.Profile(frozenset(ALL)), input_digest="d" * 64
    )
    assert out["input"]["refused"]
    assert out["verdict"] == "not-contained"  # a proven path out still wins over an unread object
    out2 = assess.assess_documents(
        [_dep(), bad, DENY_ALL, SA, NODE, API], profile.Profile(frozenset(ALL)), input_digest="d" * 64
    )
    assert out2["verdict"] == "undetermined"


def test_no_workload_is_undetermined_not_contained() -> None:
    out = assess.assess_documents([SA], profile.Profile(frozenset(ALL)), input_digest="d" * 64)
    assert out["workloads"] == []
    assert out["verdict"] == "undetermined"


# -- the command -----------------------------------------------------------------------------------------------------


def test_a_proven_path_out_exits_1(tmp_path: Path) -> None:
    rc, out, _ = _run(["posture", "contain", *_files(tmp_path, [_dep({**RESTRICTED, "privileged": True})], ALL)])
    assert rc == 1
    assert "path out" in out
    assert "privileged" in out


def test_a_refused_profile_exits_4(tmp_path: Path) -> None:
    rc, _, err = _run(["posture", "contain", *_files(tmp_path, [_dep()], ["no-such-assumption"])])
    assert rc == 4
    assert "no-such-assumption" in err


def test_no_input_is_a_usage_error(tmp_path: Path) -> None:
    rc, _, _ = _run(["posture", "contain"])
    assert rc == 2


def test_a_fully_closed_workload_is_contained_under_its_profile() -> None:
    docs = [_dep(), DENY_ALL, SA, NODE, API]
    out = assess.assess_documents(docs, profile.Profile(frozenset(ALL)), input_digest="d" * 64)
    assert out["verdict"] == "contained", out["workloads"][0]["reasons"]
    assert out["exitCode"] == 0
    assert out["notEvaluated"] == []
    bare = assess.assess_documents(docs, profile.Profile(), input_digest="d" * 64)
    assert bare["verdict"] == "undetermined"


def test_the_command_prints_json_and_exits_with_the_verdict(tmp_path: Path) -> None:
    rc, out, _ = _run(
        ["posture", "contain", *_files(tmp_path, [_dep(), DENY_ALL, SA, NODE, API], ALL), "--format", "json"]
    )
    body = json.loads(out)
    assert rc == 0 == body["exitCode"]
    assert body["schema"] == "kube-noob/containment v1"
    rc, out, _ = _run(["posture", "contain", *_files(tmp_path, [_dep(), DENY_ALL, SA, NODE, API])])
    assert rc == 5
    assert "accept in the profile, if true" in out


# -- red-team review (G474) -------------------------------------------------------------------------------------------

HOOK = {
    "apiVersion": "admissionregistration.k8s.io/v1",
    "kind": "MutatingWebhookConfiguration",
    "metadata": {"name": "inject"},
    "webhooks": [{"name": "inject.example.com"}],
}


def test_a_mutating_webhook_or_kyverno_mutation_needs_its_assumption() -> None:
    kyv = {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": "m"},
        "spec": {"rules": [{"name": "r", "mutate": {}}]},
    }
    for extra in (HOOK, kyv):
        docs = [_dep(), DENY_ALL, SA, NODE, API, extra]
        without = [a for a in ALL if a != "admission-mutation-preserves-containment"]
        assert (
            assess.assess_documents(docs, profile.Profile(frozenset(without)), input_digest="d" * 64)["verdict"]
            == "undetermined"
        )
        assert (
            assess.assess_documents(docs, profile.Profile(frozenset(ALL)), input_digest="d" * 64)["verdict"]
            == "contained"
        )


def test_a_multus_interface_is_undetermined() -> None:
    dep = _dep()
    dep["spec"]["template"]["metadata"]["annotations"] = {"k8s.v1.cni.cncf.io/networks": "macvlan"}
    out = assess.assess_documents(
        [dep, DENY_ALL, SA, NODE, API], profile.Profile(frozenset(ALL)), input_digest="d" * 64
    )
    assert out["verdict"] == "undetermined"


@pytest.mark.parametrize(
    "bad",
    [
        {
            **DENY_ALL,
            "metadata": {"name": "b", "namespace": NS},
            "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"to": [{"ipBlock": "s"}]}]},
        },
        {
            **DENY_ALL,
            "metadata": {"name": "b", "namespace": NS},
            "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"to": [5]}]},
        },
        {
            **DENY_ALL,
            "metadata": {"name": "b", "namespace": NS},
            "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"ports": [5]}]},
        },
    ],
)
def test_a_malformed_policy_is_undetermined_not_a_crash(bad: dict[str, Any]) -> None:
    out = assess.assess_documents(
        [_dep(), DENY_ALL, bad, SA, NODE, API], profile.Profile(frozenset(ALL)), input_digest="d" * 64
    )
    assert out["verdict"] == "undetermined"


def test_a_dns_policy_that_is_not_text_is_undetermined() -> None:
    out = assess.assess_documents(
        [_dep(extra={"dnsPolicy": ["x"]}), DENY_ALL, SA, NODE, API],
        profile.Profile(frozenset(ALL)),
        input_digest="d" * 64,
    )
    assert out["verdict"] == "undetermined"


@pytest.mark.parametrize(
    "text",
    [
        f"apiVersion: {profile.API_VERSION}\nkind: ContainmentProfile\nspec:\n"
        "  acceptedAssumptions: []\n  acceptedAssumptions: [rbac-input-complete]\n",
        f"apiVersion: {profile.API_VERSION}\nkind: ContainmentProfile\nspec:\n  cni: 'calico:xx.yy'\n",
        f"apiVersion: {profile.API_VERSION}\nkind: ContainmentProfile\nmetadata: {{nmae: x}}\nspec: {{}}\n",
    ],
)
def test_a_profile_with_a_doubled_key_a_bad_cni_or_an_unknown_metadata_key_is_refused(text: str) -> None:
    with pytest.raises(profile.ProfileError):
        profile.load(text)


def test_a_profile_directory_or_doubled_stdin_is_a_usage_error(tmp_path: Path) -> None:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump(_dep()))
    assert _run(["posture", "contain", "-f", str(m), "--profile", str(tmp_path)])[0] == 2
    assert _run(["posture", "contain", "-f", "-", "--profile", "-"])[0] == 2


def test_a_path_shared_by_two_objectives_is_one_ledger_entry() -> None:
    admin = [
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "all"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "all"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "all"},
            "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
        },
    ]
    dep = _dep()
    del dep["spec"]["template"]["spec"]["automountServiceAccountToken"]
    out = assess.assess_documents(
        [dep, DENY_ALL, SA, NODE, API, *admin], profile.Profile(frozenset(ALL)), input_digest="d" * 64
    )
    cuts = [c["path"] for c in out["workloads"][0]["ledger"]["cut"]]
    assert len(cuts) == len(set(cuts))

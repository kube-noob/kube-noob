"""Pod Security Standards `baseline`: SELinux, AppArmor, Windows HostProcess and sysctls (KN-S042..KN-S045, G599).

A Pod with `seLinuxOptions.type: spc_t`, `appArmorProfile: Unconfined` and the sysctl `kernel.msgmax` passed
`gate --fail-on low` with exit 0, had no audit finding and was allowed by `verify`, while `posture contain` on the
same file reported three paths out of the pod. No audit rule read those fields. These tests hold the audit to the
published baseline values, hold a value it cannot read to undetermined rather than to a pass, and hold every path
out `posture contain` reports for these four fields to an audit finding or an undetermined rule.
"""

from __future__ import annotations

import copy
import itertools
import random
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.attack_paths import Inventory
from kube_noob.audit import pss
from kube_noob.audit.engine import analyze
from kube_noob.audit.model import Report, Severity
from kube_noob.containment import inpod

IMAGE = "registry.example.com/app@sha256:" + "0123456789abcdef" * 4
AA = pss.APPARMOR_ANNOTATION
SELINUX, APPARMOR, HOSTPROCESS, SYSCTLS = "KN-S042", "KN-S043", "KN-S044", "KN-S045"
FAMILY_RULES = (SELINUX, APPARMOR, HOSTPROCESS, SYSCTLS)


def _pod(
    psc: dict[str, Any] | None = None,
    csc: dict[str, Any] | None = None,
    ann: dict[str, Any] | None = None,
    **spec: Any,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": "p", "namespace": "app"}
    if ann:
        meta["annotations"] = ann
    body: dict[str, Any] = {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}, **(psc or {})},
        "containers": [
            {
                "name": "c",
                "image": IMAGE,
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                    **(csc or {}),
                },
                "resources": {
                    "requests": {"cpu": "10m", "memory": "16Mi"},
                    "limits": {"cpu": "100m", "memory": "64Mi"},
                },
            }
        ],
        **spec,
    }
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": body}


NETPOL = {
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {"name": "deny", "namespace": "app"},
    "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
}

THE_REPORTED_POD = _pod(
    {
        "seLinuxOptions": {"type": "spc_t"},
        "appArmorProfile": {"type": "Unconfined"},
        "sysctls": [{"name": "kernel.msgmax", "value": "65536"}],
    }
)


def _audit(*docs: dict[str, Any], version: str | None = None) -> Report:
    return analyze(yaml.safe_dump_all(list(docs), sort_keys=False), "kubernetes", version)


def _hits(report: Report, rule_id: str) -> list[str]:
    return [f.path for f in report.findings if f.rule_id == rule_id]


def _undetermined(report: Report, rule_id: str) -> bool:
    return rule_id in report.not_evaluated or rule_id in report.partly_evaluated


# --- the reported pod -------------------------------------------------------------------------------------------


def test_the_reported_pod_is_no_longer_a_passed_gate(tmp_path: Any, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "fp.yaml"
    path.write_text(yaml.safe_dump_all([THE_REPORTED_POD, NETPOL], sort_keys=False), encoding="utf-8")
    assert cli.main(["gate", "-f", str(path), "--fail-on", "low"]) == 1
    assert "gate passed" not in capsys.readouterr().out
    assert cli.main(["verify", "-f", str(path)]) == 1
    report = _audit(THE_REPORTED_POD, NETPOL)
    assert _hits(report, SELINUX) == ["spec.securityContext.seLinuxOptions.type"]
    assert _hits(report, APPARMOR) == ["spec.securityContext.appArmorProfile.type"]
    assert _hits(report, SYSCTLS) == ["spec.securityContext.sysctls[0]"]


def test_the_baseline_rules_are_high_and_hostprocess_is_critical_like_privileged() -> None:
    from kube_noob.audit.rules import RULES

    assert [RULES[r].severity for r in FAMILY_RULES] == [
        Severity.HIGH,
        Severity.HIGH,
        Severity.CRITICAL,
        Severity.HIGH,
    ]
    assert RULES[HOSTPROCESS].severity == RULES["KN-S001"].severity


# --- SELinux ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["container_t", "container_init_t", "container_kvm_t", "container_engine_t", ""])
def test_an_selinux_type_baseline_allows_is_not_a_finding(kind: str) -> None:
    report = _audit(_pod({"seLinuxOptions": {"type": kind}}, {"seLinuxOptions": {"type": kind}}))
    assert _hits(report, SELINUX) == [] and not _undetermined(report, SELINUX)


def test_a_level_alone_is_allowed_by_baseline() -> None:
    report = _audit(_pod({"seLinuxOptions": {"level": "s0:c1,c2"}}))
    assert _hits(report, SELINUX) == [] and not _undetermined(report, SELINUX)


def test_spc_t_a_user_or_a_role_is_a_finding_at_every_level() -> None:
    pod = _pod(
        {"seLinuxOptions": {"type": "spc_t"}},
        {"seLinuxOptions": {"user": "system_u", "role": "system_r"}},
        initContainers=[{"name": "i", "image": IMAGE, "securityContext": {"seLinuxOptions": {"type": "unconfined_t"}}}],
        ephemeralContainers=[{"name": "e", "image": IMAGE, "securityContext": {"seLinuxOptions": {"type": "spc_t"}}}],
    )
    assert sorted(_hits(_audit(pod), SELINUX)) == [
        "spec.containers[0].securityContext.seLinuxOptions.role",
        "spec.containers[0].securityContext.seLinuxOptions.user",
        "spec.ephemeralContainers[0].securityContext.seLinuxOptions.type",
        "spec.initContainers[0].securityContext.seLinuxOptions.type",
        "spec.securityContext.seLinuxOptions.type",
    ]


def test_a_pod_level_spc_t_every_container_overrides_is_still_a_finding_as_admission_reads_it() -> None:
    # Pod Security admission checks the pod-level field on its own: a container added later (kubectl debug) runs
    # with it. `posture contain` reads effective values and reports no path here; the audit is the stricter side.
    pod = _pod({"seLinuxOptions": {"type": "spc_t"}}, {"seLinuxOptions": {"type": "container_t"}})
    assert _hits(_audit(pod), SELINUX) == ["spec.securityContext.seLinuxOptions.type"]


def test_container_engine_t_is_baseline_only_from_1_31() -> None:
    pod = _pod({"seLinuxOptions": {"type": "container_engine_t"}})
    assert _hits(_audit(pod, version="1.30"), SELINUX) == ["spec.securityContext.seLinuxOptions.type"]
    assert _hits(_audit(pod, version="1.31"), SELINUX) == []


# --- AppArmor --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["RuntimeDefault", "Localhost"])
def test_a_confined_apparmor_profile_is_not_a_finding(kind: str) -> None:
    report = _audit(_pod({"appArmorProfile": {"type": kind}}, {"appArmorProfile": {"type": kind}}))
    assert _hits(report, APPARMOR) == [] and not _undetermined(report, APPARMOR)


def test_unconfined_apparmor_is_a_finding_in_the_field_and_in_the_annotation() -> None:
    pod = _pod(
        {"appArmorProfile": {"type": "Unconfined"}},
        {"appArmorProfile": {"type": "RuntimeDefault"}},
        ann={f"{AA}c": "unconfined", f"{AA}other": "runtime/default"},
    )
    assert sorted(_hits(_audit(pod), APPARMOR)) == [
        f"metadata.annotations.{AA}c",
        "spec.securityContext.appArmorProfile.type",
    ]


@pytest.mark.parametrize("value", ["runtime/default", "localhost/k8s-app", ""])
def test_an_annotation_baseline_allows_is_not_a_finding(value: str) -> None:
    report = _audit(_pod(ann={f"{AA}c": value}))
    assert _hits(report, APPARMOR) == [] and not _undetermined(report, APPARMOR)


def test_the_annotation_on_a_deployment_template_is_read() -> None:
    pod = _pod()
    deploy = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "d", "namespace": "app"},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"a": "b"}},
            "template": {
                "metadata": {"labels": {"a": "b"}, "annotations": {f"{AA}c": "unconfined"}},
                "spec": pod["spec"],
            },
        },
    }
    assert _hits(_audit(deploy), APPARMOR) == [f"spec.template.metadata.annotations.{AA}c"]


@pytest.mark.parametrize(
    ("psc", "ann"),
    [({"appArmorProfile": {"type": "Foo"}}, None), ({"appArmorProfile": "Unconfined"}, None), (None, {f"{AA}c": "x"})],
)
def test_an_apparmor_value_the_api_would_refuse_is_undetermined_not_clean(psc: Any, ann: Any) -> None:
    report = _audit(_pod(psc, ann=ann))
    assert _hits(report, APPARMOR) == []
    assert _undetermined(report, APPARMOR)
    assert report.undetermined() is not None


# --- HostProcess -----------------------------------------------------------------------------------------------


def test_hostprocess_true_is_a_finding_at_pod_and_container_level() -> None:
    pod = _pod({"windowsOptions": {"hostProcess": True}}, {"windowsOptions": {"hostProcess": True}})
    assert sorted(_hits(_audit(pod), HOSTPROCESS)) == [
        "spec.containers[0].securityContext.windowsOptions.hostProcess",
        "spec.securityContext.windowsOptions.hostProcess",
    ]


def test_hostprocess_false_or_unset_is_not_a_finding() -> None:
    for pod in (_pod({"windowsOptions": {"hostProcess": False}}), _pod(csc={"windowsOptions": {"runAsUserName": "x"}})):
        report = _audit(pod)
        assert _hits(report, HOSTPROCESS) == [] and not _undetermined(report, HOSTPROCESS)


def test_a_hostprocess_that_is_not_a_boolean_is_undetermined() -> None:
    report = _audit(_pod(csc={"windowsOptions": {"hostProcess": "yes"}}))
    assert _hits(report, HOSTPROCESS) == [] and _undetermined(report, HOSTPROCESS)


# --- sysctls ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(pss.SAFE_SYSCTLS))
def test_every_safe_sysctl_is_not_a_finding(name: str) -> None:
    report = _audit(_pod({"sysctls": [{"name": name, "value": "1"}]}))
    assert _hits(report, SYSCTLS) == [] and not _undetermined(report, SYSCTLS)


@pytest.mark.parametrize("name", ["kernel.msgmax", "net.core.somaxconn", "kernel.shm_rmid_forced.x", "KERNEL.SHMMAX"])
def test_a_sysctl_outside_the_safe_set_is_a_finding(name: str) -> None:
    pod = _pod({"sysctls": [{"name": "net.ipv4.tcp_syncookies", "value": "1"}, {"name": name, "value": "1"}]})
    assert _hits(_audit(pod), SYSCTLS) == ["spec.securityContext.sysctls[1]"]


def test_the_newer_safe_sysctls_are_findings_before_the_version_that_added_them() -> None:
    pod = _pod({"sysctls": [{"name": "net.ipv4.ip_local_reserved_ports", "value": "1"}]})
    assert _hits(_audit(pod, version="1.26"), SYSCTLS) == ["spec.securityContext.sysctls[0]"]
    assert _hits(_audit(pod, version="1.27"), SYSCTLS) == []
    keep = _pod({"sysctls": [{"name": "net.ipv4.tcp_keepalive_time", "value": "1"}]})
    assert _hits(_audit(keep, version="1.28"), SYSCTLS) == ["spec.securityContext.sysctls[0]"]
    assert _hits(_audit(keep, version="1.29"), SYSCTLS) == []


@pytest.mark.parametrize(
    "value",
    ["kernel.msgmax=1", ["kernel.msgmax"], [{"name": 5, "value": "1"}], [{"value": "1"}], {"name": "kernel.msgmax"}],
)
def test_sysctls_the_rules_cannot_read_are_undetermined_not_skipped(value: Any) -> None:
    report = _audit(_pod({"sysctls": value}))
    assert _hits(report, SYSCTLS) == []
    assert _undetermined(report, SYSCTLS)
    # KN-S022 read the same list and skipped a list or an entry it could not read, which counted as clean. A
    # name that is not text it can still search for '+' and '=', so that answer stands.
    if not isinstance(value, list) or not all(isinstance(e, dict) for e in value):
        assert _undetermined(report, "KN-S022")
    assert report.undetermined() is not None


def test_a_malformed_entry_does_not_hide_an_unsafe_one_beside_it() -> None:
    report = _audit(_pod({"sysctls": ["junk", {"name": "kernel.msgmax", "value": "1"}]}))
    assert _hits(report, SYSCTLS) == ["spec.securityContext.sysctls[1]"]
    assert report.undetermined() is not None


# --- the audit and `posture contain` agree --------------------------------------------------------------------

#: Values for each field family, on both sides of baseline, absent, unrelated and malformed.
_SELINUX = (None, {"type": "container_t"}, {"type": "spc_t"}, {"level": "s0:c1"}, {"user": "u"}, {"type": 5}, "x")
_APPARMOR = (None, {"type": "RuntimeDefault"}, {"type": "Localhost"}, {"type": "Unconfined"}, {"type": "Foo"}, [])
_ANNOTATION = (None, "runtime/default", "localhost/p", "unconfined", "bogus", 7)
_HOSTPROCESS = (None, {}, {"hostProcess": False}, {"hostProcess": True}, {"hostProcess": "yes"})
_SYSCTLS = (
    None,
    [],
    [{"name": "net.ipv4.tcp_syncookies", "value": "1"}],
    [{"name": "kernel.msgmax", "value": "1"}],
    [{"name": 5}],
    ["kernel.msgmax"],
    "kernel.msgmax=1",
)
#: How each family's path out is named by `posture contain`'s RC-1 reader.
_FAMILY_OF_PATH = {"SELinux": SELINUX, "AppArmor": APPARMOR, "HostProcess": HOSTPROCESS, "sysctl": SYSCTLS}


def _random_pod(rng: random.Random) -> dict[str, Any]:
    def sc() -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, values in (("seLinuxOptions", _SELINUX), ("appArmorProfile", _APPARMOR)):
            v = rng.choice(values)
            if v is not None:
                out[key] = copy.deepcopy(v)
        hp = rng.choice(_HOSTPROCESS)
        if hp is not None:
            out["windowsOptions"] = copy.deepcopy(hp)
        return out

    psc = sc()
    sysctls = rng.choice(_SYSCTLS)
    if sysctls is not None:
        psc["sysctls"] = copy.deepcopy(sysctls)
    ann = {f"{AA}c": v for v in [rng.choice(_ANNOTATION)] if v is not None}
    extra: dict[str, Any] = {}
    if rng.random() < 0.3:
        extra["initContainers"] = [{"name": "i", "image": IMAGE, "securityContext": sc()}]
    return _pod(psc, sc(), ann or None, **extra)


def _families_out(pod: dict[str, Any]) -> set[str]:
    """The rules whose field family `posture contain` reports a path out for, or cannot decide, on this pod."""
    (results,) = inpod.objectives(Inventory.from_documents([pod]), input_digest="d" * 64).values()
    out: set[str] = set()
    for edge in results["RC-1"].edges:
        if edge.state not in ("holds", "undetermined"):
            continue
        for word, rule_id in _FAMILY_OF_PATH.items():
            if word.lower() in edge.dst.lower():
                out.add(rule_id)
    return out


def test_every_path_out_posture_contain_reports_for_these_fields_is_an_audit_finding_or_undetermined() -> None:
    rng = random.Random(599)
    pods = [_random_pod(rng) for _ in range(400)]
    # Every single-field variant as well, so no value is left to chance.
    for key, values in (("seLinuxOptions", _SELINUX), ("appArmorProfile", _APPARMOR), ("windowsOptions", _HOSTPROCESS)):
        for v, where in itertools.product(values, ("pod", "container")):
            if v is not None:
                pods.append(_pod({key: v}) if where == "pod" else _pod(csc={key: v}))
    pods += [_pod({"sysctls": v}) for v in _SYSCTLS if v is not None]
    pods += [_pod(ann={f"{AA}c": v}) for v in _ANNOTATION if v is not None]
    misses: list[str] = []
    seen = dict.fromkeys(FAMILY_RULES, 0)
    for pod in pods:
        report = _audit(pod)
        for rule_id in _families_out(pod):
            seen[rule_id] += 1
            if not (_hits(report, rule_id) or _undetermined(report, rule_id)):
                misses.append(f"{rule_id}: {pod['metadata'].get('annotations')} {pod['spec']}")
    assert not misses, "\n".join(misses[:5])
    assert all(seen.values()), seen


def test_the_audit_and_posture_contain_read_one_judgement() -> None:
    # One table of allowed values, not two copies that can drift apart.
    assert inpod.SAFE_SYSCTLS is pss.SAFE_SYSCTLS
    assert inpod.SAFE_SELINUX_TYPES is pss.SAFE_SELINUX_TYPES

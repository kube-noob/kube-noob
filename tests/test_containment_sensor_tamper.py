"""A change to what the evidence comes from is read back from the audit log (G544).

An attacker's first move is to blind the sensor: delete the Falco or Tetragon DaemonSet, patch the ConfigMap that
holds its rules, delete a TracingPolicy, or lower OpenShift's audit profile. Each of those is an API request, so the
audit log the review reads holds it. Before G544 nothing read it back (`posture tripwires --tamper-guard` writes the
admission policy, and its annotations land in the log unread): the report certified the silence that followed,
contained, exit 0.

A write that was not refused and not a dry run, at any time the log covers, to

- a DaemonSet the input identifies as Falco or Tetragon (by its image), or one named falco or tetragon;
- a ConfigMap such a DaemonSet mounts, or any ConfigMap in its namespace whose name says rules or config;
- a pod in a sensor's namespace (deleted: the sensor restarted, and what it saw meanwhile is not in its file);
- the sensor's namespace itself (deleted);
- any TracingPolicy or TracingPolicyNamespaced (cilium.io);
- OpenShift's `apiservers.config.openshift.io/cluster`, which holds the audit profile;

is a tamper: it is listed under `runtime.tamper` with who, what and when, it is its own reason line, the affected
source in `evidenceCompleteness` is incomplete, and the report is undetermined (exit 5). A status write by a
controller (a subresource) and a write to any other DaemonSet or ConfigMap change nothing.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, auditpolicy, profile, runtime, sensors

Doc = dict[str, Any]
FIXTURES = Path(__file__).parent / "fixtures" / "containment" / "runtime"
COLLECTED = "2026-12-08T10:00:00Z"
AT = "2026-12-08T10:06:00.500000Z"


def _leases() -> list[Doc]:
    """A lease renewed every 10 s from 09:50 to 10:49:50: a log dense enough to be proven."""
    start = datetime(2026, 12, 8, 9, 50, tzinfo=UTC)
    out = []
    for i in range(360):
        at = (start + timedelta(seconds=10 * i)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        out.append(
            {
                "kind": "Event",
                "apiVersion": "audit.k8s.io/v1",
                "level": "Metadata",
                "auditID": f"lease-{i}",
                "stage": "ResponseComplete",
                "verb": "update",
                "user": {"username": "system:node:n1", "groups": ["system:nodes"]},
                "sourceIPs": ["192.168.0.11"],
                "objectRef": {"resource": "leases", "namespace": "kube-node-lease", "name": "n1"},
                "responseStatus": {"code": 200},
                "requestReceivedTimestamp": at,
                "stageTimestamp": at,
            }
        )
    return out


def _write(
    verb: str,
    resource: str,
    name: str,
    *,
    ns: str | None = None,
    group: str = "",
    sub: str = "",
    user: str = "mallory",
    code: int = 200,
    n: int = 0,
    **over: Any,
) -> Doc:
    ref: Doc = {"resource": resource, "name": name, "apiVersion": "v1"}
    if ns is not None:
        ref["namespace"] = ns
    if group:
        ref["apiGroup"] = group
    if sub:
        ref["subresource"] = sub
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"tamper-{verb}-{resource}-{name}-{n}",
        "stage": "ResponseComplete",
        "verb": verb,
        "user": {"username": user},
        "sourceIPs": ["203.0.113.9"],
        "objectRef": ref,
        "responseStatus": {"code": code},
        "requestReceivedTimestamp": AT,
        "stageTimestamp": AT,
        **over,
    }


def _falco_ds(ns: str = "monitoring", name: str = "node-sensor") -> Doc:
    return {
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": name, "namespace": ns},
        "spec": {
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "containers": [{"name": "falco", "image": "docker.io/falcosecurity/falco:0.39.2"}],
                    "volumes": [{"name": "rules", "configMap": {"name": "custom-rules"}}],
                },
            },
        },
    }


def _report(events: list[Doc], *, extra_docs: list[Doc] | None = None, sensor_lines: list[str] | None = None) -> Doc:
    """The runtime bundle's manifests with every assumption accepted, its proven lease log plus ``events``."""
    text = (FIXTURES / "manifests.yaml").read_text()
    if extra_docs:
        text += "\n---\n" + "\n---\n".join(yaml.safe_dump(d) for d in extra_docs)
    lines = sorted([*_leases(), *events], key=lambda e: e["stageTimestamp"])
    log = runtime.read([json.dumps(e) for e in lines], since=COLLECTED)
    policy = auditpolicy.load((FIXTURES / "evidence" / "audit-policy.yaml").read_text())
    log.blind = auditpolicy.blind(policy)
    log.policy_unread, log.policy_notes = auditpolicy.unread(policy), auditpolicy.notes(policy)
    sensed = sensors.read(sensor_lines) if sensor_lines is not None else None
    prof = profile.Profile(frozenset(profile.KNOWN_ASSUMPTIONS))
    return assess.assess_text(text, prof, log=log, sensors=sensed, collected_at=COLLECTED)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Pod/shop/web"]
    return dict(found)


def _tampers(report: Doc) -> list[Doc]:
    return list(report["runtime"]["tamper"])


def test_the_negative_control_the_proven_bundle_reads_contained_with_nothing_tampered() -> None:
    report = _report([])
    assert report["verdict"] == "contained", report["runtime"]["reasons"]
    assert _tampers(report) == []


@pytest.mark.parametrize(
    "event",
    [
        _write("delete", "daemonsets", "falco", ns="falco", group="apps"),
        _write("patch", "daemonsets", "falco", ns="falco", group="apps"),
        _write("delete", "daemonsets", "tetragon", ns="kube-system", group="apps"),
        _write("patch", "configmaps", "falco-rules", ns="falco"),
        _write("delete", "pods", "falco-x7k2q", ns="falco"),
        _write("delete", "namespaces", "falco"),
        _write("delete", "tracingpolicies", "block-sensitive-files", group="cilium.io"),
        _write("patch", "tracingpoliciesnamespaced", "watch-shell", ns="shop", group="cilium.io"),
        _write("patch", "apiservers", "cluster", group="config.openshift.io"),
        _write("update", "apiservers", "cluster", group="config.openshift.io"),
    ],
    ids=[
        "falco-daemonset-deleted",
        "falco-daemonset-patched",
        "tetragon-daemonset-deleted",
        "falco-rules-patched",
        "falco-pod-deleted",
        "falco-namespace-deleted",
        "tracingpolicy-deleted",
        "namespaced-tracingpolicy-patched",
        "openshift-audit-profile-patched",
        "openshift-audit-profile-updated",
    ],
)
def test_a_change_to_what_the_evidence_comes_from_leaves_the_report_undetermined(event: Doc) -> None:
    """Each of these read contained, exit 0, before G544."""
    report = _report([event])
    assert report["verdict"] == "undetermined", report["runtime"]["reasons"]
    assert report["exitCode"] == 5
    (found,) = _tampers(report)
    assert found["by"] == "mallory" and found["at"] == AT
    assert any(r.startswith("tamper: ") for r in report["runtime"]["reasons"]), report["runtime"]["reasons"]


def test_a_tamper_reason_is_its_own_line_and_takes_no_objective_of_the_workload() -> None:
    report = _report([_write("delete", "daemonsets", "falco", ns="falco", group="apps")])
    web = _web(report)
    assert web["verdict"] == "contained", web["reasons"]
    (line,) = [r for r in report["runtime"]["reasons"] if r.startswith("tamper: ")]
    assert "falco" in line and "mallory" in line and "deleted" in line


def test_a_sensor_the_input_identifies_by_its_image_is_watched_under_any_name() -> None:
    ds = _falco_ds()
    for event in (
        _write("delete", "daemonsets", "node-sensor", ns="monitoring", group="apps"),
        _write("patch", "configmaps", "custom-rules", ns="monitoring"),
    ):
        report = _report([event], extra_docs=[ds])
        (found,) = _tampers(report)
        assert found["sensor"] == "falco", found
    # The same names with no sensor DaemonSet in the input are nobody's sensor.
    assert _tampers(_report([_write("patch", "configmaps", "custom-rules", ns="monitoring")])) == []


def test_the_sensor_source_itself_is_incomplete_when_its_file_was_given() -> None:
    snapshot = {
        "output": "Falco metrics snapshot",
        "output_fields": {"evt.source": "syscall", "scap.n_drops": 0, "scap.n_evts": 1000},
        "hostname": "n1",
        "priority": "Informational",
        "rule": "Falco internal: metrics snapshot",
        "time": "2026-12-08T09:59:00.000000000Z",
    }
    report = _report(
        [_write("delete", "daemonsets", "falco", ns="falco", group="apps")], sensor_lines=[json.dumps(snapshot)]
    )
    (falco,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == "falco"]
    assert falco["state"] == "incomplete"
    assert any("deleted" in x and "mallory" in x for x in falco["incomplete"]), falco["incomplete"]


def test_the_audit_log_source_is_incomplete_when_the_openshift_audit_profile_changed() -> None:
    report = _report([_write("patch", "apiservers", "cluster", group="config.openshift.io")])
    (audit,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == "audit-log"]
    assert audit["state"] == "incomplete"
    assert any("audit profile" in x for x in audit["incomplete"]), audit["incomplete"]


@pytest.mark.parametrize(
    "event",
    [
        _write("delete", "daemonsets", "falco", ns="falco", group="apps", code=403),
        _write("delete", "daemonsets", "falco", ns="falco", group="apps", annotations={}, requestURI="/x?dryRun=All"),
        _write(
            "update",
            "daemonsets",
            "falco",
            ns="falco",
            group="apps",
            sub="status",
            user="system:serviceaccount:kube-system:daemon-set-controller",
        ),
        _write("get", "daemonsets", "falco", ns="falco", group="apps"),
        _write("delete", "daemonsets", "fluent-bit", ns="logging", group="apps"),
        _write("patch", "configmaps", "app-settings", ns="shop"),
        _write("patch", "apiservers", "other", group="config.openshift.io"),
    ],
    ids=[
        "refused",
        "dry-run",
        "status-subresource",
        "a-read",
        "another-daemonset",
        "another-configmap",
        "another-apiserver",
    ],
)
def test_what_is_not_a_change_to_a_sensor_changes_nothing(event: Doc) -> None:
    report = _report([event])
    assert _tampers(report) == [], _tampers(report)
    assert not any(r.startswith("tamper: ") for r in report["runtime"]["reasons"])


def test_a_change_before_the_input_was_collected_is_still_a_tamper() -> None:
    """The log covers it: a sensor deleted at 09:55 and recreated is a sensor that was not watching then."""
    early = _write("delete", "daemonsets", "falco", ns="falco", group="apps")
    early["stageTimestamp"] = early["requestReceivedTimestamp"] = "2026-12-08T09:55:00.500000Z"
    assert len(_tampers(_report([early]))) == 1


def test_the_command_exits_5_and_prints_the_tamper(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main

    lines = sorted(
        [*_leases(), _write("delete", "daemonsets", "falco", ns="falco", group="apps")],
        key=lambda e: e["stageTimestamp"],
    )
    log = tmp_path / "audit.log"
    log.write_text("".join(json.dumps(e) + "\n" for e in lines))
    prof = yaml.safe_load((FIXTURES / "profile.yaml").read_text())
    prof["spec"]["acceptedAssumptions"] = sorted(profile.KNOWN_ASSUMPTIONS)
    p = tmp_path / "profile.yaml"
    p.write_text(yaml.safe_dump(prof))
    policy = FIXTURES / "evidence" / "audit-policy.yaml"
    argv = ["posture", "contain", "-f", str(FIXTURES / "manifests.yaml"), "--profile", str(p)]
    argv += ["--audit-log", str(log), "--audit-policy", str(policy), "--collected-at", COLLECTED]
    assert main(argv) == 5
    out = capsys.readouterr().out
    assert "tamper: " in out and "falco" in out

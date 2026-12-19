"""Three runtime controls written as files a person reviews and applies (G540). kube-noob applies nothing.

- **Node persistence** (`posture tripwires`): a write from a reviewed pod to where the node runs code at boot or on a
  schedule -- static pod manifests, systemd units, cron, an SSH authorized_keys, /etc/ld.so.preload, the container
  runtime's and the CNI's configuration, the kubelet's configuration -- is watched by a Falco rule that warns, and by
  a Tetragon TracingPolicyNamespaced (`--enforce --enforce-template node-persistence`, monitor unless enforce is asked
  for). A hostPath that lands on one of those directories is watched at the path the container sees it under. Read
  back by `posture contain --sensor-events`, either one is RC-7 evidence for the workload whose pod it names.
- **Sensor and audit tamper guard** (`posture tripwires --tamper-guard --break-glass-group G`): a
  ValidatingAdmissionPolicy and binding, and the Kyverno ValidatingPolicy carrying the same CEL, that refuse UPDATE
  and DELETE of the Falco and Tetragon DaemonSets and the ConfigMaps they mount, TracingPolicies, OpenShift's audit
  configuration and kube-noob's own Kyverno policies, to anyone outside the named group. [Audit, Warn] unless
  `--guard-enforce`; refused without a group.
- **Exec, attach and port-forward gate** (`posture tripwires --exec-gate --break-glass-group G`): who holds the verbs
  that open pods/exec, pods/attach and pods/portforward in the reviewed namespaces, and a Role and RoleBinding that
  give them to the named group alone. No admission policy on CONNECT: whether a ValidatingAdmissionPolicy is sent
  CONNECT could not be established offline, and the file says so.
"""

from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from celpy import celtypes, json_to_cel

from kube_noob import controls
from kube_noob.cli import main
from kube_noob.containment import assess, guardrails, profile, sensors, tripwires
from kube_noob.errors import ConfigError
from kube_noob.schemas.validate import validate_documents
from kube_noob.yamlio import load_documents
from tests.policy_cel import evaluate
from tests.test_containment_escape_reads import _write
from tests.test_containment_sensors import POD
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
WEB = "Deployment/shop/web"
GROUP = "sre-break-glass"


def _compile(docs: list[Doc] | None = None) -> Doc:
    return tripwires.compile_documents(copy.deepcopy(docs or [_dep(), *BASE]), profile.Profile(ALL))


def _persist(out: Doc, workload: str = WEB) -> Doc:
    (found,) = [c for c in out["compiled"] if c["guards"] == tripwires.PERSIST and c["workload"] == workload]
    return dict(found)


def _hostpath(path: str, mount: str, **extra: Any) -> Doc:
    return _dep(
        spec={"volumes": [{"name": "h", "hostPath": {"path": path}}]},
        container={"volumeMounts": [{"name": "h", "mountPath": mount, **extra}]},
    )


# -- 1. node persistence: the Falco side ------------------------------------------------------------------------------


def test_every_reviewed_workload_gets_a_node_persistence_tripwire_that_warns() -> None:
    out = _compile()
    rule = _persist(out)
    assert rule["assumption"] == "" and rule["rule"] == f"{tripwires.PREFIX}no-node-persistence: {WEB}"
    for path in (
        "/etc/kubernetes/manifests/",
        "/etc/systemd/system/",
        "/usr/lib/systemd/system/",
        "/etc/cron",
        "/var/spool/cron/",
        "/etc/ld.so.preload",
        "/etc/containerd/",
        "/etc/crio/",
        "/etc/cni/net.d/",
        "/var/lib/kubelet/config.yaml",
    ):
        assert json.dumps(path) in rule["condition"], path
    assert '"/.ssh/authorized_keys"' in rule["condition"]
    assert "container.id != host" in rule["condition"] and "evt.is_open_write = true" in rule["condition"]
    rendered = {r["rule"]: r for r in yaml.safe_load(tripwires.render(out))}
    assert rendered[rule["rule"]]["priority"] == "WARNING"
    # The reader needs what was opened and how it ended to judge it: the output carries the fields it reads.
    for field in ("fd.name=%fd.name", "evt.type=%evt.type", "evt.rawres=%evt.rawres", "proc.exepath=%proc.exepath"):
        assert field in rendered[rule["rule"]]["output"]


def test_a_workload_whose_hostpath_already_reaches_a_persistence_directory_gets_no_tripwire() -> None:
    """Such a pod is found not contained: the ledger's cut is the work, not a tripwire (as for every guard)."""
    out = _compile([_hostpath("/etc", "/host/etc", readOnly=True), *BASE])
    assert not [c for c in out["compiled"] if c["guards"] == tripwires.PERSIST]
    assert any(
        n.get("guard") == tripwires.PERSIST and "already not contained" in n["reason"] for n in out["notCompiled"]
    )


def _fired(rule: str, pod: str = POD, **fields: Any) -> str:
    return json.dumps(
        {
            "rule": rule,
            "priority": "Warning",
            "source": "syscall",
            "time": "2026-12-08T11:00:00Z",
            "output_fields": {"k8s.ns.name": NS, "k8s.pod.name": pod, "container.id": "abc123", **fields},
        }
    )


def _assess(lines: list[str], docs: list[Doc] | None = None) -> Doc:
    return assess.assess_documents(
        copy.deepcopy(docs or [_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read(lines),
        keep_edges=True,
    )


def _rc7(report: Doc, workload: str = WEB) -> list[Doc]:
    (w,) = [w for w in report["workloads"] if w["workload"] == workload]
    return [e for e in w["edges"] if e["objective"] == "RC-7" and "persistence" in e["to"]]


def test_a_fired_persistence_tripwire_is_rc7_evidence_for_the_pod_it_names() -> None:
    assert {w["workload"]: w["verdict"] for w in _assess([])["workloads"]}[WEB] == "contained"
    rule = _persist(_compile())["rule"]
    fields = {"evt.type": "openat", "fd.name": "/etc/cron.d/x", "evt.is_open_write": "true", "fd.num": 3}
    report = _assess([_fired(rule, **fields)])
    (refuted,) = report["sensors"]["refuted"]
    assert (refuted["guard"], refuted["workload"]) == (tripwires.PERSIST, WEB)
    (edge,) = _rc7(report)
    # The path is the container's: an image may ship its own /etc/cron.d. An open for writing through no hostPath is
    # an attack step that leaves the node in doubt, never a write shown to have reached it.
    assert edge["state"] == "undetermined"
    assert {w["workload"]: w["verdict"] for w in report["workloads"]}[WEB] != "contained"


def test_a_persistence_tripwire_for_another_workload_leaves_this_one_contained() -> None:
    docs = [_dep(), _dep("api"), *BASE]
    rule = _persist(_compile(docs), "Deployment/shop/api")["rule"]
    report = _assess([_fired(rule, pod="api-7f6c-a1b2c")], docs)
    verdicts = {w["workload"]: w["verdict"] for w in report["workloads"]}
    assert verdicts[WEB] == "contained" and verdicts["Deployment/shop/api"] != "contained"
    assert _rc7(report) == []


# -- 1. node persistence: the Tetragon side ---------------------------------------------------------------------------


def _enforce(docs: list[Doc] | None = None, **kw: Any) -> Doc:
    given = copy.deepcopy(docs or [_dep(), *BASE])
    return tripwires.compile_enforcement(given, profile.Profile(ALL), ("node-persistence",), **kw)


def _tp(plan: Doc) -> Doc:
    (found,) = [p["policy"] for p in plan["policies"] if p["workload"] == WEB]
    return dict(found)


def test_the_persistence_template_is_named_only_and_monitors_by_default() -> None:
    assert "node-persistence" in tripwires.ELIGIBLE and "node-persistence" not in tripwires.DEFAULT_TEMPLATES
    assert tripwires.template_problem(tripwires.TEMPLATES["node-persistence"]) is None
    pol = _tp(_enforce())
    assert tripwires.validate_policy(pol) == []
    assert pol["spec"]["options"][1] == {"name": "policy-mode", "value": "monitor"}
    (probe,) = pol["spec"]["kprobes"]
    assert probe["call"] == "security_file_permission" and probe["syscall"] is False
    assert all("matchActions" not in s for s in probe["selectors"])
    operators = {s["matchArgs"][0]["operator"]: s["matchArgs"][0]["values"] for s in probe["selectors"]}
    assert "/etc/kubernetes/manifests/" in operators["Prefix"] and "/etc/ld.so.preload" in operators["Prefix"]
    assert "/.ssh/authorized_keys" in operators["Postfix"]
    assert all(s["matchArgs"][1] == {"index": 1, "operator": "Mask", "values": ["2"]} for s in probe["selectors"])


def test_under_enforce_mode_the_persistence_policy_overrides_and_kills_and_says_what_it_misses() -> None:
    pol = _tp(_enforce(mode="enforce"))
    assert tripwires.validate_policy(pol) == []
    (probe,) = pol["spec"]["kprobes"]
    assert all(
        s["matchActions"] == [{"action": "Override", "argError": -1}, {"action": "Sigkill"}] for s in probe["selectors"]
    )
    notes = pol["metadata"]["annotations"]
    risks = notes["kube-noob.io/false-positive-risks"]
    assert "container's own" in risks and "rename" in risks


def _tetragon_write(path: str, policy: str) -> str:
    event = _write(path, binary="/bin/sh")
    event["process_kprobe"]["policy_name"] = policy
    return json.dumps(event)


def test_a_tetragon_hit_of_the_persistence_policy_is_rc7_evidence_for_its_workload() -> None:
    name = _tp(_enforce())["metadata"]["name"]
    report = _assess([_tetragon_write("/etc/systemd/system/evil.service", name)])
    (edge,) = _rc7(report)
    assert edge["state"] == "undetermined"
    assert any(r["guard"] == tripwires.PERSIST for r in report["sensors"]["refuted"])
    assert {w["workload"]: w["verdict"] for w in report["workloads"]}[WEB] != "contained"


def test_a_persistence_policy_hit_in_another_workloads_pod_is_not_this_workloads() -> None:
    docs = [_dep(), _dep("api"), *BASE]
    name = _tp(_enforce(docs))["metadata"]["name"]  # web's policy
    event = json.loads(_tetragon_write("/etc/cron.d/x", name))
    event["process_kprobe"]["process"]["pod"]["name"] = "api-7f6c-a1b2c"
    report = _assess([json.dumps(event)], docs)
    assert not any(r["guard"] == tripwires.PERSIST for r in report["sensors"]["refuted"])
    assert _rc7(report) == [] and _rc7(report, "Deployment/shop/api") == []


def test_a_tetragon_hit_under_another_policy_name_is_not_read_as_the_tripwire() -> None:
    report = _assess([_tetragon_write("/etc/systemd/system/evil.service", "file-monitoring")])
    assert not any(r["guard"] == tripwires.PERSIST for r in report["sensors"]["refuted"])
    assert _rc7(report) == []


# -- 2. the sensor and audit tamper guard -----------------------------------------------------------------------------

FALCO_DS: Doc = {
    "apiVersion": "apps/v1",
    "kind": "DaemonSet",
    "metadata": {"name": "falco", "namespace": "falco"},
    "spec": {
        "selector": {"matchLabels": {"app": "falco"}},
        "template": {
            "metadata": {"labels": {"app": "falco"}},
            "spec": {
                "containers": [{"name": "falco", "image": "docker.io/falcosecurity/falco:0.41.0"}],
                "volumes": [
                    {"name": "rules", "configMap": {"name": "falco-rules"}},
                    {"name": "cfg", "projected": {"sources": [{"configMap": {"name": "falco"}}]}},
                ],
            },
        },
    },
}
TETRAGON_DS: Doc = {
    "apiVersion": "apps/v1",
    "kind": "DaemonSet",
    "metadata": {"name": "tetragon", "namespace": "kube-system"},
    "spec": {
        "selector": {"matchLabels": {"app": "tetragon"}},
        "template": {
            "metadata": {"labels": {"app": "tetragon"}},
            "spec": {
                "containers": [{"name": "tetragon", "image": "quay.io/cilium/tetragon:v1.4.0@sha256:" + "a" * 64}],
                "volumes": [{"name": "c", "configMap": {"name": "tetragon-config"}}],
            },
        },
    },
}
SENSORS = [FALCO_DS, TETRAGON_DS, _dep(), *BASE]


def _guard(docs: list[Doc] | None = None, **kw: Any) -> Doc:
    return guardrails.tamper_guard(copy.deepcopy(docs or SENSORS), GROUP, **kw)


def _by_kind(plan: Doc, kind: str) -> Doc:
    (found,) = [d for d in plan["documents"] if d["kind"] == kind]
    return dict(found)


def _admits(
    policy: Doc,
    resource: str,
    operation: str,
    obj: Doc | None,
    old: Doc | None = None,
    groups: tuple[str, ...] = ("system:authenticated",),
) -> bool:
    """The policy's verdict on one request, evaluated the way the API server does: match by resource and operation,
    then variables in order, then every validation (tests/policy_cel)."""
    spec = policy["spec"]
    group = {
        "daemonsets": "apps",
        "tracingpolicies": "cilium.io",
        "tracingpoliciesnamespaced": "cilium.io",
        "apiservers": "config.openshift.io",
        "validatingpolicies": "policies.kyverno.io",
    }.get(resource, "")
    matched = any(
        group in r["apiGroups"]
        and resource in r["resources"]
        and operation in r["operations"]
        and (not r.get("resourceNames") or ((obj or old) or {})["metadata"]["name"] in r["resourceNames"])
        for r in spec["matchConstraints"]["resourceRules"]
    )
    if not matched:
        return True
    activation: dict[str, Any] = {
        "object": json_to_cel(obj),
        "oldObject": json_to_cel(old),
        "request": json_to_cel(
            {
                "operation": operation,
                "resource": {"group": group, "resource": resource},
                "userInfo": {"username": "someone", "groups": list(groups)},
            }
        ),
    }
    variables: dict[Any, Any] = {}
    for v in spec["variables"]:
        activation["variables"] = celtypes.MapType(variables)
        variables[celtypes.StringType(v["name"])] = evaluate(v["expression"], activation)
    activation["variables"] = celtypes.MapType(variables)
    return all(bool(evaluate(val["expression"], activation)) for val in spec["validations"])


def _obj(name: str, ns: str | None = None, **extra: Any) -> Doc:
    return {"metadata": {"name": name, **({"namespace": ns} if ns else {})}, **extra}


def test_the_tamper_guard_is_refused_without_a_break_glass_group(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(SENSORS))
    assert main(["posture", "tripwires", "-f", str(m), "--tamper-guard"]) == 2
    assert "--break-glass-group" in capsys.readouterr().err
    for bad in ("", "a'b", "x\ny", "a b", "-x", "a\\b"):
        with pytest.raises(ConfigError):
            guardrails.tamper_guard(copy.deepcopy(SENSORS), bad)


def test_the_tamper_guard_audits_and_warns_unless_enforce_is_asked_for() -> None:
    plan = _guard()
    assert plan["mode"] == "audit" and plan["applied"] is False
    binding = _by_kind(plan, "ValidatingAdmissionPolicyBinding")
    assert binding["spec"]["validationActions"] == ["Audit", "Warn"]
    assert _by_kind(plan, "ValidatingAdmissionPolicy")["spec"]["failurePolicy"] == "Ignore"
    assert _by_kind(plan, "ValidatingPolicy")["spec"]["validationActions"] == ["Audit", "Warn"]
    enforced = _guard(enforce=True)
    assert _by_kind(enforced, "ValidatingAdmissionPolicyBinding")["spec"]["validationActions"] == ["Deny"]
    assert _by_kind(enforced, "ValidatingAdmissionPolicy")["spec"]["failurePolicy"] == "Fail"
    assert _by_kind(enforced, "ValidatingPolicy")["spec"]["validationActions"] == ["Deny"]


def test_the_tamper_guard_holds_to_the_vendored_kubernetes_schema_and_parses_back() -> None:
    plan = _guard()
    text = guardrails.render_tamper(plan)
    assert [d for d in yaml.safe_load_all(text) if d] == plan["documents"]
    native = [d for d in load_documents(text) if d.kind.startswith("ValidatingAdmission")]
    assert len(native) == 2
    findings, notes = validate_documents(native)
    assert findings == [] and notes == []


def test_the_tamper_guard_refuses_tampering_and_lets_the_break_glass_group_through() -> None:
    plan = _guard()
    assert plan["protected"]["daemonsets"] == ["falco/falco", "kube-system/tetragon"]
    assert plan["protected"]["configmaps"] == ["falco/falco", "falco/falco-rules", "kube-system/tetragon-config"]
    for policy in (_by_kind(plan, "ValidatingAdmissionPolicy"), _by_kind(plan, "ValidatingPolicy")):
        ds = _obj("falco", "falco")
        assert not _admits(policy, "daemonsets", "UPDATE", ds, ds)
        assert not _admits(policy, "daemonsets", "DELETE", None, ds)
        assert _admits(policy, "daemonsets", "UPDATE", ds, ds, groups=("system:authenticated", GROUP))
        # The neighbour: a DaemonSet of the same name in another namespace, and an unrelated ConfigMap.
        assert _admits(policy, "daemonsets", "UPDATE", _obj("falco", "shop"), _obj("falco", "shop"))
        assert not _admits(policy, "configmaps", "DELETE", None, _obj("falco-rules", "falco"))
        assert _admits(policy, "configmaps", "DELETE", None, _obj("kube-root-ca.crt", "falco"))
        assert not _admits(policy, "tracingpolicies", "DELETE", None, _obj("anything"))
        assert not _admits(policy, "tracingpoliciesnamespaced", "UPDATE", _obj("p", NS), _obj("p", NS))
        audit_old = _obj("cluster", spec={"audit": {"profile": "Default"}})
        audit_new = _obj("cluster", spec={"audit": {"profile": "None"}})
        assert not _admits(policy, "apiservers", "UPDATE", audit_new, audit_old)
        tls = _obj("cluster", spec={"audit": {"profile": "Default"}, "servingCerts": {}})
        assert _admits(policy, "apiservers", "UPDATE", tls, audit_old)
        ours = _obj("kube-noob-kn-s001", metadata_labels=None)
        ours["metadata"]["labels"] = {"app.kubernetes.io/managed-by": "kube-noob"}
        assert not _admits(policy, "validatingpolicies", "DELETE", None, ours)
        assert _admits(policy, "validatingpolicies", "DELETE", None, _obj("theirs"))
        assert not _admits(policy, "namespaces", "DELETE", None, _obj("falco"))


def test_the_vap_and_the_kyverno_policy_carry_the_same_cel() -> None:
    plan = _guard()
    vap, kyv = _by_kind(plan, "ValidatingAdmissionPolicy")["spec"], _by_kind(plan, "ValidatingPolicy")["spec"]
    for key in ("matchConstraints", "variables", "validations"):
        assert vap[key] == kyv[key]


def test_what_admission_cannot_guard_is_named_not_left_out() -> None:
    plan = _guard([_dep(), *BASE])
    reasons = " ".join(n["reason"] for n in plan["notCovered"])
    for said in ("audit-policy-file", "ValidatingAdmissionPolicy", "PATCH", "no Falco", "no Tetragon"):
        assert said in reasons, said
    assert plan["protected"]["daemonsets"] == []
    text = guardrails.render_tamper(plan)
    assert "audit-policy-file" in text and "NOTHING HERE HAS BEEN APPLIED" in text


# -- 3. the exec, attach and port-forward gate ------------------------------------------------------------------------


def _rb(name: str, role: Doc, subjects: list[Doc], ns: str | None = NS) -> Doc:
    kind = "RoleBinding" if ns else "ClusterRoleBinding"
    meta: Doc = {"name": name, **({"namespace": ns} if ns else {})}
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": kind,
        "metadata": meta,
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", **role},
        "subjects": subjects,
    }


PF_ROLE: Doc = {
    "apiVersion": "rbac.authorization.k8s.io/v1",
    "kind": "Role",
    "metadata": {"name": "debugger", "namespace": NS},
    "rules": [{"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]}],
}
EXEC_DOCS = [
    _dep(),
    *BASE,
    PF_ROLE,
    _rb("devs-admin", {"kind": "ClusterRole", "name": "admin"}, [{"kind": "Group", "name": "devs"}]),
    _rb("dbg", {"kind": "Role", "name": "debugger"}, [{"kind": "ServiceAccount", "name": "ci", "namespace": NS}]),
    _rb("ghost", {"kind": "ClusterRole", "name": "not-in-input"}, [{"kind": "User", "name": "eve"}]),
    _rb("elsewhere", {"kind": "ClusterRole", "name": "admin"}, [{"kind": "Group", "name": "x"}], ns="other"),
]


def _gate(docs: list[Doc] | None = None) -> Doc:
    return guardrails.exec_gate(copy.deepcopy(docs or EXEC_DOCS), GROUP)


def test_the_exec_gate_lists_who_holds_exec_attach_and_portforward_in_the_reviewed_namespaces() -> None:
    plan = _gate()
    assert plan["namespaces"] == [NS]
    held = {(h["binding"], h["subresource"], h["verb"]) for h in plan["holders"]}
    assert ("RoleBinding/shop/devs-admin", "pods/exec", "create") in held
    assert ("RoleBinding/shop/devs-admin", "pods/attach", "create") in held
    assert ("RoleBinding/shop/dbg", "pods/portforward", "create") in held
    assert not any(b.startswith("RoleBinding/other/") for b, _s, _v in held)  # not a reviewed namespace
    # A role the input does not hold is not read as granting nothing.
    assert [u["binding"] for u in plan["unknown"]] == ["RoleBinding/shop/ghost"]
    subjects = {s for h in plan["holders"] for s in h["subjects"]}
    assert {"Group/devs", "ServiceAccount/shop/ci"} <= subjects


def test_the_exec_gate_does_not_claim_an_admission_control_on_connect() -> None:
    plan = _gate()
    assert plan["connect"]["admission"] == "not generated"
    assert "could not be established offline" in plan["connect"]["reason"]
    assert not any("Admission" in d["kind"] or d["kind"] == "ValidatingPolicy" for d in plan["documents"])
    assert "CONNECT" in guardrails.render_exec(plan)


def test_the_break_glass_role_and_binding_hold_to_the_vendored_schema_and_grant_only_the_group() -> None:
    plan = _gate()
    text = guardrails.render_exec(plan)
    docs = [d for d in yaml.safe_load_all(text) if d]
    assert docs == plan["documents"] and [d["kind"] for d in docs] == ["Role", "RoleBinding"]
    role, binding = docs
    assert {tuple(r["resources"]) for r in role["rules"]} >= {("pods/exec", "pods/attach", "pods/portforward")}
    assert binding["subjects"] == [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": GROUP}]
    assert binding["metadata"]["namespace"] == role["metadata"]["namespace"] == NS
    findings, notes = validate_documents(list(load_documents(text)))
    assert findings == [] and notes == []


# -- for all three: nothing applied, nothing written, nothing reached --------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        ["--tamper-guard", "--break-glass-group", GROUP],
        ["--tamper-guard", "--break-glass-group", GROUP, "--guard-enforce"],
        ["--exec-gate", "--break-glass-group", GROUP],
        ["--enforce", "--enforce-template", "node-persistence"],
        [],
    ],
)
def test_nothing_is_applied_or_written_anywhere_but_standard_output(
    extra: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AssertionError("a guardrail tried to reach outside the process")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(subprocess, "run", refuse)
    m = tmp_path / "in" / "m.yaml"
    m.parent.mkdir()
    m.write_text(yaml.safe_dump_all([*SENSORS, *EXEC_DOCS[len(BASE) + 1 :]]))
    prof = tmp_path / "in" / "p.yaml"
    prof.write_text(
        yaml.safe_dump(
            {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
        )
    )
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
    before = sorted(p for p in tmp_path.rglob("*"))
    code = main(["posture", "tripwires", "-f", str(m), "--profile", str(prof), *extra])
    out = capsys.readouterr().out
    assert code == 0 and out
    assert sorted(p for p in tmp_path.rglob("*")) == before
    assert not any(os.scandir(work))


def test_the_guard_flags_need_each_other_and_exclude_enforce(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(SENSORS))
    for argv in (
        ["--break-glass-group", GROUP],
        ["--guard-enforce"],
        ["--exec-gate", "--guard-enforce", "--break-glass-group", GROUP],
        ["--tamper-guard", "--exec-gate", "--break-glass-group", GROUP],
        ["--tamper-guard", "--enforce", "--break-glass-group", GROUP],
        ["--exec-gate"],
    ):
        assert main(["posture", "tripwires", "-f", str(m), *argv]) == 2, argv
    capsys.readouterr()


# -- the catalogue ---------------------------------------------------------------------------------------------------


def test_the_catalogue_lists_each_new_control_with_its_evidence_source() -> None:
    by_id = {c["id"]: c for c in controls.catalogue()["controls"]}
    persist, tamper, gate = by_id["RUN-PERSIST"], by_id["RUN-TAMPER"], by_id["RUN-EXEC-GATE"]
    assert persist["evidence"] == ["--sensor-events"]
    assert gate["evidence"] == ["--audit-log"]
    # G544: what got past the guard is read back from the audit log (it used to say "not read back").
    assert tamper["evidence"] == ["--audit-log"]
    assert any("read back by posture contain --audit-log (G544)" in c for c in tamper["checks"])
    for c in (persist, tamper, gate):
        assert c["family"] == "runtime-evidence" and c["command"].startswith("kube-noob posture tripwires")
        assert c["id"] in controls.NIST
    assert any("CONNECT" in c for c in gate["checks"])


def test_a_daemonset_of_an_unexpected_shape_is_neither_a_crash_nor_a_guarded_sensor() -> None:
    odd = [
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "falco", "namespace": "falco"},
            "spec": "x",
        },
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "falco2", "namespace": "falco"},
            "spec": {"template": {"spec": {"containers": "falco", "volumes": {"configMap": "x"}}}},
        },
    ]
    plan = _guard([*odd, _dep(), *BASE])
    assert plan["protected"]["daemonsets"] == [] and plan["protected"]["configmaps"] == []
    assert any("no Falco" in n["reason"] for n in plan["notCovered"])
    renamed = copy.deepcopy(FALCO_DS)
    renamed["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"] = "Rules', 'x"
    plan = _guard([renamed, _dep(), *BASE])
    assert "falco/falco" in plan["protected"]["configmaps"]
    assert any("not plainly named" in n["reason"] for n in plan["notCovered"])
    assert "Rules'" not in json.dumps(plan["documents"])

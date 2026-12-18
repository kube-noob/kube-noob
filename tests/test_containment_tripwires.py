"""The containment verdict compiled to tripwires the operator's own sensor runs (G494).

A verdict that says contained rests on assumptions: the CNI enforces NetworkPolicy, admission sets restricted
defaults, a pod with its token mount off has no token. `posture tripwires` writes, for every workload the verdict did
not already find open, a Falco rule per assumption a syscall in the pod can refute. When one fires, the operator's
Falco writes an alert that `posture contain --sensor-events` reads back to the workload and the assumption.

Rules: every accepted assumption is compiled or named as not compiled, with the reason; no rule kills or blocks; the
same input gives the same bytes; a name from the input is never written into a condition unless it is a plain
Kubernetes name; an unfired tripwire proves nothing, and the file says so.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, profile, sensors, tripwires
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]


def _compile(docs: list[Doc] | None = None, accepted: frozenset[str] = ALL) -> Doc:
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return tripwires.compile_documents(given, profile.Profile(accepted))


def test_every_accepted_assumption_is_compiled_or_named_as_not_compiled() -> None:
    out = _compile()
    compiled = {c["assumption"] for c in out["compiled"] if c["assumption"]}
    named = {n["assumption"] for n in out["notCompiled"]}
    assert compiled | named == set(ALL)
    assert {"cni-enforces-networkpolicy", "admission-sets-restricted-defaults"} <= compiled
    assert all(n["reason"] for n in out["notCompiled"])


def test_the_rules_are_falco_rules_that_warn_and_never_block() -> None:
    out = _compile()
    rules = yaml.safe_load(tripwires.render(out))
    assert rules and all(set(r) >= {"rule", "desc", "condition", "output", "priority", "tags"} for r in rules)
    assert {r["priority"] for r in rules} == {"WARNING"}
    text = tripwires.render(out).lower()
    assert "sigkill" not in text and "action" not in text


def test_the_same_input_gives_the_same_bytes() -> None:
    assert tripwires.render(_compile()) == tripwires.render(_compile())


def test_the_file_says_an_unfired_tripwire_proves_nothing() -> None:
    head = tripwires.render(_compile()).splitlines()[:6]
    assert any("proves nothing" in line for line in head)


def test_a_workload_already_open_gets_no_tripwire() -> None:
    out = _compile([_dep(), _dep("db", {"hostPID": True}), *BASE])
    assert {c["workload"] for c in out["compiled"]} == {"Deployment/shop/web"}


def test_a_pod_with_its_token_mount_off_gets_a_token_read_tripwire() -> None:
    out = _compile()
    token = [c for c in out["compiled"] if c["guards"] == "no-token"]
    assert token and "/var/run/secrets/kubernetes.io/serviceaccount" in token[0]["condition"]


def test_a_name_that_is_not_a_plain_kubernetes_name_is_never_written_into_a_rule() -> None:
    evil = _dep('web") or (1=1')
    evil["metadata"]["namespace"] = NS
    out = _compile([evil, *BASE])
    assert not out["compiled"]
    assert any("plain Kubernetes name" in n["reason"] for n in out["notCompiled"])
    assert "1=1" not in tripwires.render(out)


def test_an_assumption_nobody_accepted_compiles_nothing() -> None:
    out = _compile(accepted=frozenset())
    # Spec facts and the verdict's own claims, not assumptions: nothing a profile accepts is compiled (G497).
    assert sorted(c["guards"] for c in out["compiled"]) == sorted(
        ["no-token", tripwires.NODE, tripwires.KERNEL, tripwires.PERSIST]
    )


def _fired(rule: str, pod: str = "web-5d8f-x7k2q") -> str:
    return json.dumps(
        {
            "rule": rule,
            "priority": "Warning",
            "time": "2026-12-08T11:00:00Z",
            "output_fields": {"k8s.ns.name": NS, "k8s.pod.name": pod},
        }
    )


def test_a_tripwire_that_fired_names_the_assumption_it_refutes() -> None:
    out = _compile()
    rule = next(c["rule"] for c in out["compiled"] if c["assumption"] == "cni-enforces-networkpolicy")
    report = assess.assess_documents(
        copy.deepcopy([_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read([_fired(rule)]),
    )
    (refuted,) = report["sensors"]["refuted"]
    assert refuted["guard"] == "cni-enforces-networkpolicy"
    assert refuted["workload"] == "Deployment/shop/web"
    assert report["verdict"] == "not-contained"


def test_the_negative_control_a_tripwire_for_another_workload_leaves_this_one_alone() -> None:
    out = _compile([_dep(), _dep("api"), *BASE])
    rule = next(
        c["rule"]
        for c in out["compiled"]
        if c["workload"] == "Deployment/shop/api" and c["assumption"] == "cni-enforces-networkpolicy"
    )
    report = assess.assess_documents(
        copy.deepcopy([_dep(), _dep("api"), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read([_fired(rule, pod="api-7f6c-a1b2c")]),
    )
    verdicts = {w["workload"]: w["verdict"] for w in report["workloads"]}
    assert verdicts["Deployment/shop/web"] == "contained"


def test_a_tripwire_name_no_report_holds_is_an_alert_not_ignored() -> None:
    bogus = tripwires.PREFIX + "cni-enforces-networkpolicy: Deployment/shop/nobody"
    report = assess.assess_documents(
        copy.deepcopy([_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read([_fired(bogus)]),
    )
    assert report["verdict"] == "undetermined"


def test_the_command_writes_the_rules(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main

    (tmp_path / "m.yaml").write_text(yaml.safe_dump_all([_dep(), *BASE]))
    (tmp_path / "p.yaml").write_text(
        yaml.safe_dump(
            {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
        )
    )
    code = main(["posture", "tripwires", "-f", str(tmp_path / "m.yaml"), "--profile", str(tmp_path / "p.yaml")])
    out = capsys.readouterr().out
    assert code == 0 and yaml.safe_load(out)
    assert (
        main(
            [
                "--format",
                "json",
                "posture",
                "tripwires",
                "-f",
                str(tmp_path / "m.yaml"),
                "--profile",
                str(tmp_path / "p.yaml"),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["schema"] == tripwires.SCHEMA


# -- red team rt9 ------------------------------------------------------------------------------------------------------


def _rule(out: Doc, guard: str, workload: str = "Deployment/shop/web") -> Doc:
    return next(c for c in out["compiled"] if c["guards"] == guard and c["workload"] == workload)


def test_the_metadata_tripwire_fires_on_data_returned_not_on_an_attempt() -> None:
    """rt9 F1: a non-blocking connect returns EINPROGRESS before a working policy drops the packet."""
    condition = _rule(_compile(), "cni-enforces-networkpolicy")["condition"]
    assert "evt.type = connect" not in condition and "evt.rawres > 0" in condition


def test_the_token_tripwire_does_not_fire_on_a_failed_open() -> None:
    """rt9 F2: fd.name is filled from the event even when the open fails with ENOENT."""
    assert "fd.num >= 0" in _rule(_compile(), "no-token")["condition"]


def test_only_top_level_workloads_compile_and_longer_names_come_first() -> None:
    """rt9 F3: Falco's default rule_matching is `first`; an owned ReplicaSet or Pod, or a shorter name that is a
    prefix of another, would shadow the rule that is read back."""
    rs = {
        "apiVersion": "apps/v1",
        "kind": "ReplicaSet",
        "metadata": {
            "name": "web-5d8f",
            "namespace": NS,
            "ownerReferences": [{"kind": "Deployment", "name": "web", "controller": True}],
        },
        "spec": copy.deepcopy(_dep()["spec"]),
    }
    out = _compile([_dep(), rs, _dep("web-api"), *BASE])
    workloads = [c["workload"] for c in out["compiled"] if c["guards"] == "cni-enforces-networkpolicy"]
    assert workloads == ["Deployment/shop/web-api", "Deployment/shop/web"]


@pytest.mark.parametrize("pod", ["web-debug", "web-api-5d8f9c7b6-x7k2q", "web"])
def test_a_tripwire_alert_from_a_pod_its_workload_would_not_name_refutes_nothing(pod: str) -> None:
    """rt9 F4: anybody can create a pod called web-debug; only a pod name of the workload's generated shape counts."""
    rule = _rule(_compile(), "cni-enforces-networkpolicy")["rule"]
    report = assess.assess_documents(
        copy.deepcopy([_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read([_fired(rule, pod=pod)]),
    )
    assert report["sensors"]["refuted"] == []


def test_a_name_too_long_for_its_pods_to_carry_is_not_compiled() -> None:
    """rt9 F5: generated pod names are cut to 58 characters before their suffix."""
    long = "w" * 60
    out = _compile([_dep(long), *BASE])
    assert not [c for c in out["compiled"] if long in c["workload"]]
    assert any("cut" in n["reason"] for n in out["notCompiled"] if long in n["workload"])


def test_a_pod_that_mounts_a_token_itself_gets_no_token_tripwire() -> None:
    """rt9 F6: automount off, but a projected token mounted at the standard path."""
    dep = _dep()
    spec = dep["spec"]["template"]["spec"]
    spec["volumes"] = [{"name": "tok", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]
    spec["containers"][0]["volumeMounts"] = [
        {"name": "tok", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}
    ]
    out = _compile([dep, *BASE])
    assert not [c for c in out["compiled"] if c["guards"] == "no-token"]


def test_a_workload_already_open_is_named_as_not_compiled() -> None:
    """rt9 F7: every accepted assumption is accounted for, even when nothing compiles."""
    out = _compile([_dep("db", {"hostPID": True}), *BASE])
    named = {n["assumption"] for n in out["notCompiled"]}
    assert {"cni-enforces-networkpolicy", "admission-sets-restricted-defaults"} <= named
    assert any(n["workload"] == "Deployment/shop/db" and "already" in n["reason"] for n in out["notCompiled"])


def test_a_tripwire_with_a_guard_this_module_never_writes_refutes_nothing() -> None:
    """rt9 F8."""
    bogus = tripwires.PREFIX + "lol: Deployment/shop/web"
    report = assess.assess_documents(
        copy.deepcopy([_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read([_fired(bogus)]),
    )
    assert report["sensors"]["refuted"] == []


# -- G497: the verdict's own claim that nothing in the pod reaches its node -----------------------------------------


def _report_with(rule: str, docs: list[Doc] | None = None, pod: str = "web-5d8f-x7k2q") -> Doc:
    return assess.assess_documents(
        copy.deepcopy(docs if docs is not None else [_dep(), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=sensors.read([_fired(rule, pod=pod)]),
    )


def _rule(out: Doc, guard: str, workload: str = "Deployment/shop/web") -> Doc:
    (found,) = [c for c in out["compiled"] if c["guards"] == guard and c["workload"] == workload]
    return dict(found)


@pytest.mark.parametrize("accepted", [ALL, frozenset()], ids=["all-accepted", "none-accepted"])
def test_every_workload_not_found_open_gets_the_escape_tripwires_whatever_the_profile(accepted: frozenset[str]) -> None:
    out = _compile(accepted=accepted)
    node, kernel = _rule(out, tripwires.NODE), _rule(out, tripwires.KERNEL)
    assert node["assumption"] == kernel["assumption"] == ""
    assert "finit_module" in node["condition"] and "fd.name" not in node["condition"]
    assert "setns" in kernel["condition"] and "/var/lib/kubelet/pki/" in kernel["condition"]
    assert "/release_agent" in kernel["condition"] and "core_pattern" in kernel["condition"]


def test_the_escape_tripwires_fire_only_on_success() -> None:
    node, kernel = _rule(_compile(), tripwires.NODE), _rule(_compile(), tripwires.KERNEL)
    assert "evt.rawres = 0" in node["condition"]
    assert "evt.rawres >= 0" in kernel["condition"] and "fd.num >= 0" in kernel["condition"]
    assert "evt.dir = <" in node["condition"] and "evt.dir = <" in kernel["condition"]


def test_the_rules_file_with_escape_tripwires_still_parses_and_only_warns() -> None:
    rules = yaml.safe_load(tripwires.render(_compile()))
    assert {r["priority"] for r in rules} == {"WARNING"}
    assert any(tripwires.NODE in r["rule"] for r in rules) and any(tripwires.KERNEL in r["rule"] for r in rules)


def test_a_node_tripwire_that_fired_is_a_path_out_that_was_used() -> None:
    report = _report_with(_rule(_compile(), tripwires.NODE)["rule"])
    web = next(w for w in report["workloads"] if w["workload"] == "Deployment/shop/web")
    assert web["verdict"] == "not-contained" and web["objectives"]["RC-1"] == "not-contained"
    assert any("escape from pod" in c["path"] for c in web["ledger"]["cut"]), web["ledger"]


def test_a_kernel_tripwire_that_fired_takes_the_verdict_away_without_proving_an_escape() -> None:
    report = _report_with(_rule(_compile(), tripwires.KERNEL)["rule"])
    web = next(w for w in report["workloads"] if w["workload"] == "Deployment/shop/web")
    assert web["verdict"] == "undetermined"
    assert report["sensors"]["refuted"][0]["guard"] == tripwires.KERNEL


def test_the_negative_control_a_node_tripwire_for_another_workload_leaves_this_one_alone() -> None:
    docs = [_dep(), _dep("api"), *BASE]
    rule = _rule(_compile(docs), tripwires.NODE, "Deployment/shop/api")["rule"]
    report = _report_with(rule, docs, pod="api-7f6c-a1b2c")
    verdicts = {w["workload"]: w["verdict"] for w in report["workloads"]}
    assert verdicts == {"Deployment/shop/web": "contained", "Deployment/shop/api": "not-contained"}


# -- red team rt11 ----------------------------------------------------------------------------------------------------


def test_a_tripwire_alert_from_a_pod_of_a_longer_named_sibling_refutes_nothing() -> None:
    node_agent = _dep("web-node", {"hostPID": True}, kind="DaemonSet")
    docs = [_dep(), node_agent, *BASE]
    out = _compile(docs)
    rule = _rule(out, tripwires.NODE)
    assert 'not k8s.pod.name startswith "web-node-"' in rule["condition"]
    # With `rule_matching: all`, or a Falco that fired web's rule anyway, the alert is placed by the longest name.
    report = _report_with(rule["rule"], docs, pod="web-node-x7k2q")
    web = next(w for w in report["workloads"] if w["workload"] == "Deployment/shop/web")
    assert web["verdict"] == "contained" and not report["sensors"]["refuted"]


def test_a_write_to_a_file_named_like_an_escape_hatch_never_proves_an_escape() -> None:
    node = _rule(_compile(), tripwires.NODE)["condition"]
    assert "release_agent" not in node and "core_pattern" not in node and "fd.name" not in node


def test_the_container_runtimes_own_setns_is_not_the_pods() -> None:
    kernel = _rule(_compile(), tripwires.KERNEL)["condition"]
    assert 'not (proc.name startswith "runc" or proc.name = "crun")' in kernel


def test_the_file_says_how_to_load_it_so_falcos_own_rules_do_not_fire_first() -> None:
    head = "\n".join(tripwires.render(_compile()).splitlines()[:9])
    assert "rule_matching: all" in head and "falco_rules.yaml" in head


def test_each_guard_not_compiled_for_a_workload_is_named() -> None:
    out = _compile([_dep(), _dep("db", {"hostPID": True}), *BASE])
    rows = [n for n in out["notCompiled"] if n["workload"] == "Deployment/shop/db"]
    assert {r["guard"] for r in rows} >= {tripwires.NODE, tripwires.KERNEL}

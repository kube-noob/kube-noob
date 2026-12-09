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
    assert [c["guards"] for c in out["compiled"]] == ["no-token"]  # a spec fact, not an assumption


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

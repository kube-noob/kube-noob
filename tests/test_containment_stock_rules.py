"""Stock Falco rules read by their name, whatever their priority (G508).

Falco ships "Terminal shell in container", a reverse shell ("Redirect STDOUT/STDIN to Network Connection in
Container"), "Contact K8S API Server From Container" and the cloud metadata rules at NOTICE. The sensor reader dropped
every Notice as "what a running pod does", so a stock alert about a shell in a reviewed pod read `contained` while the
same fact from the audit log took the verdict away (Fable lead round 4, FP-1; the suite hid it by defaulting the shell
rule to Critical, which stock Falco never emits). The rules held here:

- **A stock rule is read by its name**, case and spacing aside, at any priority, onto the objective it bears on: RC-1
  for something run in the pod, RC-4 for the network. Its edge is undetermined, never proven: Falco sees the call,
  not the answer.
- **An operator's own rule below Warning is still noted, and now named**, so a quiet rule is never only a count.
- **A stock rule from another source** (k8saudit) is about the API, which `--audit-log` reads.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from kube_noob.containment import assess, sensors
from tests.test_containment_sensors import POD, QUIET_RULE, _falco, _run, _web
from tests.test_containment_sideways import BASE, NS, _dep

Doc = dict[str, Any]


@pytest.mark.parametrize(
    ("rule", "objective"),
    [
        ("Terminal shell in container", "RC-1"),
        ("Redirect STDOUT/STDIN to Network Connection in Container", "RC-1"),
        ("Run shell untrusted", "RC-1"),
        ("Packet socket created in container", "RC-4"),
        ("Contact K8S API Server From Container", "RC-4"),
        ("Contact EC2 Instance Metadata Service From Container", "RC-4"),
        ("Contact cloud metadata service from container", "RC-4"),
    ],
)
def test_a_stock_rule_at_falcos_own_priority_takes_its_objective_away(rule: str, objective: str) -> None:
    report = _run([_falco("Notice", rule=rule)])
    web = _web(report)
    assert report["verdict"] == "undetermined" and web["verdict"] == "undetermined"
    assert web["objectives"][objective] == "undetermined", web["objectives"]
    (alert,) = report["sensors"]["alerts"]
    assert (alert["rule"], alert["objective"], alert["stock"]) == (rule, objective, True)


def test_a_stock_alert_is_never_a_proven_path() -> None:
    report = _run([_falco("Notice", rule="Contact cloud metadata service from container")])
    assert report["verdict"] != "not-contained"
    assert all(e["state"] != "holds" for w in report["workloads"] for e in w["ledger"]["cut"])


@pytest.mark.parametrize("priority", ["Debug", "Informational", "Info", "Notice", "Warning", "Critical"])
@pytest.mark.parametrize(
    "spelt", ["Terminal shell in container", "TERMINAL  shell in container ", "terminal shell in container"]
)
def test_a_stock_rule_is_read_whatever_its_priority_and_spelling(priority: str, spelt: str) -> None:
    report = _run([_falco(priority, rule=spelt)])
    assert report["verdict"] == "undetermined"
    assert len(report["sensors"]["alerts"]) == 1


def test_the_negative_control_an_operators_quiet_rule_is_named_and_changes_nothing() -> None:
    report = _run([_falco("Notice", rule=QUIET_RULE), _falco("Notice", rule=QUIET_RULE), _falco("Debug", rule="x")])
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["sensors"]["alerts"] == []
    assert report["sensors"]["notedRules"] == [{"rule": QUIET_RULE, "count": 2}, {"rule": "x", "count": 1}]
    lines = assess.render_text(report)
    assert any(f"'{QUIET_RULE}' x2" in line for line in lines)


def test_a_stock_rule_from_another_source_is_about_the_api() -> None:
    event = _falco("Notice", rule="Terminal shell in container") | {"source": "k8saudit"}
    report = _run([event])
    assert report["verdict"] == "contained"
    assert report["sensors"]["alerts"] == []


def test_a_stock_rule_that_names_no_pod_leaves_the_report_undetermined() -> None:
    report = _run([_falco("Notice", rule="Terminal shell in container", pod=None)])
    assert report["verdict"] == "undetermined"
    assert any("names no pod" in r for r in report["sensors"]["reasons"])


def test_noted_rules_past_the_cap_are_counted_as_withheld() -> None:
    events = [_falco("Notice", rule=f"ops rule {i:03}") for i in range(sensors.MAX_LISTED + 7)]
    report = _run(events)
    assert len(report["sensors"]["notedRules"]) == sensors.MAX_LISTED
    assert report["sensors"]["notedRulesWithheld"] == 7


def test_the_table_is_written_as_it_is_looked_up() -> None:
    for name in sensors.STOCK_RULES:
        assert name == " ".join(name.split()).casefold()
    assert sensors.stock("Change thread namespace") is None  # runc calls setns on every exec


def test_text_json_page_and_tool_say_the_same_stock_alert() -> None:
    import yaml

    from kube_noob.config import Settings
    from kube_noob.containment import html
    from kube_noob.toolkit import ContainmentIn, Toolkit

    event = _falco("Notice", rule="Terminal shell in container")
    report = _run([event])
    assert any("a stock rule read by its name, on RC-1" in line for line in assess.render_text(report))
    assert "a stock rule read by its name" in html.render_html(report)
    tool = Toolkit(Settings()).containment_assess(
        ContainmentIn(manifests=yaml.safe_dump_all([_dep(), *BASE]), sensor_events=json.dumps(event))
    )
    assert tool["sensors"]["alerts"][0]["stock"] is True
    assert tool["sensors"]["alerts"][0]["pod"] == f"{NS}/{POD}"


# rt18 (Opus): each finding on G508, reproduced.


def test_a_stock_rule_falco_places_on_the_host_is_a_host_process() -> None:
    """rt18 M3: "Run shell untrusted" has no container condition upstream; on the host it named no pod and made
    every report undetermined. A real container whose pod Falco could not resolve stays undetermined."""
    host = _falco("Notice", rule="Run shell untrusted", pod="<NA>", ns="<NA>")
    host["output_fields"]["container.id"] = "host"
    report = _run([host])
    assert report["verdict"] == "contained" and report["sensors"]["notedRules"] == [
        {"rule": "Run shell untrusted", "count": 1}
    ]
    unplaced = _falco("Notice", rule="Run shell untrusted", pod="<NA>", ns="<NA>")
    assert _run([unplaced])["verdict"] == "undetermined"


@pytest.mark.parametrize(
    ("rule", "objective"),
    [
        ("PTRACE anti-debug attempt", "RC-1"),
        ("Disallowed SSH Connection Non Standard Port", "RC-4"),
        ("Exfiltrating Artifacts via Kubernetes Control Plane", "RC-1"),
        ("Basic Interactive Reconnaissance", "RC-1"),
        ("Launch Sensitive Mount Container", "RC-1"),
    ],
)
def test_the_stock_rules_rt18_found_missing_are_read(rule: str, objective: str) -> None:
    """rt18 M4."""
    report = _run([_falco("Notice", rule=rule)])
    assert _web(report)["objectives"][objective] == "undetermined"


def test_an_invisible_character_in_a_stock_name_does_not_hide_it() -> None:
    """rt18 L3."""
    report = _run([_falco("Notice", rule="Terminal\u200b shell in container")])
    assert report["verdict"] == "undetermined"

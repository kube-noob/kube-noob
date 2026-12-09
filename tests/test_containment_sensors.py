"""A runtime sensor's alerts as evidence against a containment verdict (G493).

kube-noob runs no sensor. An operator who runs one -- Falco, Tetragon -- can hand its JSON output to
`posture contain --sensor-events FILE`, and every alert about a reviewed workload's pod takes that workload's verdict
away. The rules this file holds:

- **Alerts can only take a verdict away.** A file with no alert changes nothing, and says that a sensor's silence is
  not evidence that nothing happened.
- **Only detections count, not observability.** Falco alerts at Warning or above; Tetragon events from a
  TracingPolicy (`process_kprobe`, `process_tracepoint`, `process_uprobe`, `process_lsm`). A Falco Notice and every
  Tetragon `process_exec` are counted and change nothing: they are what a running pod does.
- **An alert nobody can attribute is not dropped.** One that names no pod, or a line that is not a sensor event,
  leaves the report undetermined, saying why.
- **An alert about a pod the input does not hold, in a namespace it read, is a workload the review never saw.**

Field names: Falco's `rule`, `priority`, `time` and `output_fields."k8s.ns.name"`/`"k8s.pod.name"`; Tetragon's
`process_kprobe.process.pod.{namespace,name}`, `process_kprobe.policy_name`, `node_name` and `time`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, profile, sensors
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
POD = "web-5d8f-x7k2q"


def _falco(
    priority: str = "Critical", pod: str | None = POD, ns: str | None = NS, rule: str = "Terminal shell in container"
) -> Doc:
    return {
        "output": f"{priority} {rule}",
        "priority": priority,
        "rule": rule,
        "source": "syscall",
        "time": "2026-12-08T11:00:00.000000000Z",
        "hostname": "falco-x7k2q",
        "output_fields": {"k8s.ns.name": ns, "k8s.pod.name": pod, "container.id": "abc123", "proc.cmdline": "sh"},
    }


def _tetragon(kind: str = "process_kprobe", pod: str = POD, policy: str | None = "block-sensitive-files") -> Doc:
    body: Doc = {"process": {"binary": "/bin/cat", "pod": {"namespace": NS, "name": pod}}}
    if policy is not None:
        body["policy_name"] = policy
    return {kind: body, "node_name": "n1", "time": "2026-12-08T11:00:00Z"}


def _run(events: list[Any] | None, docs: list[Doc] | None = None) -> Doc:
    read = None
    if events is not None:
        read = sensors.read(json.dumps(e) if not isinstance(e, str) else e for e in events)
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return assess.assess_documents(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Deployment/shop/web"]
    return dict(found)


def test_the_negative_control_what_a_running_pod_does_is_not_an_alert() -> None:
    quiet = [
        _falco("Notice"),
        _falco("Informational"),
        _falco("Debug"),
        _tetragon("process_exec", policy=None),
        _tetragon("process_exit", policy=None),
    ]
    report = _run(quiet)
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["sensors"]["alerts"] == [] and report["sensors"]["noted"] == 5


def test_no_sensor_file_and_an_empty_one_change_nothing() -> None:
    assert _run(None)["verdict"] == "contained"
    empty = _run([])
    assert empty["verdict"] == "contained"
    assert "not evidence" in empty["sensors"]["note"]


@pytest.mark.parametrize("priority", ["Emergency", "Alert", "Critical", "Error", "Warning", "WARNING", "critical"])
def test_a_falco_alert_in_a_reviewed_pod_takes_its_verdict_away(priority: str) -> None:
    report = _run([_falco(priority)])
    assert report["verdict"] == "undetermined"
    web = _web(report)
    assert web["objectives"]["RC-1"] == "undetermined"
    assert any("Terminal shell in container" in r for r in web["reasons"]), web["reasons"]
    (alert,) = report["sensors"]["alerts"]
    assert alert["pod"] == f"{NS}/{POD}" and alert["sensor"] == "falco"


@pytest.mark.parametrize("kind", ["process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm"])
def test_a_tetragon_tracing_policy_hit_in_a_reviewed_pod_takes_its_verdict_away(kind: str) -> None:
    report = _run([_tetragon(kind)])
    assert _web(report)["objectives"]["RC-1"] == "undetermined"
    assert report["sensors"]["alerts"][0]["rule"] == "block-sensitive-files"


def test_an_alert_in_another_workloads_pod_leaves_this_one_alone() -> None:
    report = _run([_falco(pod="db-7c9d-q1w2e")], [_dep(), _dep("db"), *BASE])
    assert _web(report)["verdict"] == "contained"
    assert {w["workload"]: w["verdict"] for w in report["workloads"]}["Deployment/shop/db"] == "undetermined"


def test_an_alert_in_a_pod_the_input_does_not_hold_is_a_workload_the_review_never_saw() -> None:
    report = _run([_falco(pod="stranger")])
    assert _web(report)["objectives"]["RC-4"] == "undetermined"
    assert report["sensors"]["unmatched"] == [f"{NS}/stranger"]
    # In a namespace the review did not read, it is reported and changes nothing here.
    other = _run([_falco(pod="x", ns="elsewhere")])
    assert other["verdict"] == "contained" and other["sensors"]["unmatched"] == ["elsewhere/x"]


@pytest.mark.parametrize("event", [_falco(pod=None, ns=None), _tetragon(pod="")])
def test_an_alert_that_names_no_pod_is_not_dropped(event: Doc) -> None:
    report = _run([event])
    assert report["verdict"] == "undetermined"
    assert any("names no pod" in r for r in report["sensors"]["reasons"])


@pytest.mark.parametrize("line", ["not json", '{"kind": "Event"}', "[1, 2]", '{"priority": "Critical"}'])
def test_a_line_that_is_not_a_sensor_event_is_not_read_as_a_quiet_one(line: str) -> None:
    report = _run([line, _falco("Notice")])
    assert report["verdict"] == "undetermined"
    assert report["sensors"]["unread"] == 1


def test_an_alert_from_before_the_review_still_counts() -> None:
    """A foothold taken before the manifests were collected is still there after."""
    early = _falco() | {"time": "2026-01-01T00:00:00Z"}
    assert _run([early])["verdict"] == "undetermined"


def test_the_command_and_the_mcp_tool_read_the_sensor_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    manifests = yaml.safe_dump_all([_dep(), *BASE])
    prof = yaml.safe_dump(
        {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
    )
    events = json.dumps(_falco()) + "\n"
    for name, text in (("m.yaml", manifests), ("p.yaml", prof), ("falco.json", events)):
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
    ]
    code = main([*argv, "--sensor-events", str(tmp_path / "falco.json")])
    from_cli = json.loads(capsys.readouterr().out)
    tool = Toolkit(Settings()).containment_assess(
        ContainmentIn(manifests=manifests, profile=prof, sensor_events=events)
    )
    assert code == 5 == tool["exitCode"] == from_cli["exitCode"]
    assert from_cli["sensors"] == tool["sensors"]


def test_the_text_and_the_page_show_the_alert() -> None:
    from kube_noob.containment import html

    report = _run([_falco()])
    assert any("Terminal shell in container" in line for line in assess.render_text(report))
    page = html.render_html(report)
    assert "What a sensor saw" in page and "rule Terminal shell in container (Critical) in shop/" in page


# -- fable red team: a sensor that says it missed something -----------------------------------------------------------


@pytest.mark.parametrize(
    "event",
    [
        {"rate_limit_info": {"number_of_dropped_process_events": "42"}, "node_name": "n1", "time": "t"},
        {"process_throttle": {"type": "THROTTLE_START", "cgroup": "x"}, "node_name": "n1", "time": "t"},
        {
            "rule": "Falco internal: syscall event drop",
            "priority": "Debug",
            "time": "t",
            "output_fields": {"n_drops": 12, "n_evts": 1000},
        },
        {
            "rule": "Falco internal: metrics snapshot",
            "priority": "Informational",
            "time": "t",
            "output_fields": {"scap.n_drops": 7, "falco.host": "n1"},
        },
    ],
)
def test_a_sensor_that_says_it_dropped_events_is_not_a_quiet_one(event: Doc) -> None:
    """What a sensor dropped is not in its file: the alerts it would have raised are missing, not absent."""
    report = _run([event])
    assert report["verdict"] == "undetermined"
    assert any("dropped" in r for r in report["sensors"]["reasons"])


@pytest.mark.parametrize(
    "event",
    [
        {"rate_limit_info": {"number_of_dropped_process_events": "0"}, "node_name": "n1", "time": "t"},
        {"process_throttle": {"type": "THROTTLE_STOP"}, "node_name": "n1", "time": "t"},
        {
            "rule": "Falco internal: metrics snapshot",
            "priority": "Informational",
            "time": "t",
            "output_fields": {"scap.n_drops": 0, "scap.n_evts": 900},
        },
    ],
)
def test_the_negative_control_a_sensor_that_says_it_dropped_nothing(event: Doc) -> None:
    assert _run([event])["verdict"] == "contained"


def test_a_tetragon_usdt_hit_is_a_detection() -> None:
    assert _web(_run([_tetragon("process_usdt")]))["objectives"]["RC-1"] == "undetermined"

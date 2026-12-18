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
from tests.containment_as_read import as_read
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
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Deployment/shop/web"]
    return dict(found)


#: An operator's own rule below Warning. The negative control used to be the stock "Terminal shell in container" at
#: Notice -- Falco's own priority for it -- and so asserted a false pass: a shell in a reviewed pod read `contained`
#: (G508; tests/test_containment_stock_rules.py holds the stock rules).
QUIET_RULE = "ops: shell audit"


def test_the_negative_control_what_a_running_pod_does_is_not_an_alert() -> None:
    quiet = [
        _falco("Notice", rule=QUIET_RULE),
        _falco("Informational", rule=QUIET_RULE),
        _falco("Debug", rule=QUIET_RULE),
        _tetragon("process_exec", policy=None),
        _tetragon("process_exit", policy=None),
    ]
    report = _run(quiet)
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["sensors"]["alerts"] == [] and report["sensors"]["noted"] == 5


def test_no_sensor_file_changes_nothing_and_an_empty_one_is_not_a_quiet_sensor() -> None:
    """rt37 M2 inverted the second half, which read `contained`: a file with no record in it was read as a sensor
    that saw nothing, and exited 0 with no source named. It is a reason now, as it always was through --evidence."""
    assert _run(None)["verdict"] == "contained"
    empty = _run([])
    assert empty["verdict"] == "undetermined"
    assert empty["sensors"]["reasons"] == [
        "the sensor file holds no record: an empty file is not a sensor that saw nothing"
    ]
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
    assert "What a sensor saw" in page
    assert "rule Terminal shell in container (Critical, a stock rule read by its name, on RC-1) in shop/" in page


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
        {
            "rule": "Falco internal: metrics snapshot",
            "priority": "Informational",
            "time": "t",
            "output_fields": {"scap.n_drops": 0, "scap.n_evts": 900},
        },
    ],
)
def test_the_negative_control_a_sensor_that_says_it_dropped_nothing(event: Doc) -> None:
    """A lone THROTTLE_STOP was a third case here until G528, and it encoded a false pass: a throttle that stops
    without having started in this file began before the file did, so what it held back is in no file given. It is
    now a loss (tests/test_containment_evidence_completeness.py); a stop after its own start is still none."""
    assert _run([event])["verdict"] == "contained"


def test_a_tetragon_usdt_hit_is_a_detection() -> None:
    assert _web(_run([_tetragon("process_usdt")]))["objectives"]["RC-1"] == "undetermined"


# -- red team rt8 -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("pod", "ns"), [("<NA>", "<NA>"), (POD, None), (POD, ""), (POD, "<NA>"), ("", NS)])
def test_an_alert_whose_pod_or_namespace_is_a_placeholder_is_unplaced_not_quiet(pod: Any, ns: Any) -> None:
    """rt8 F1: `<NA>` and an empty or missing namespace read contained, exit 0, beside a Critical alert."""
    event = _falco(pod=pod, ns=ns)
    if ns is None:
        del event["output_fields"]["k8s.ns.name"]
    report = _run([event])
    assert report["verdict"] == "undetermined"
    assert any("names no pod" in r for r in report["sensors"]["reasons"])


def test_an_alert_in_a_namespace_the_review_did_not_read_is_said_to_be_out_of_scope() -> None:
    """rt8 F2: it changes no verdict here, and the report says why."""
    report = _run([_falco(pod="x", ns="elsewhere")])
    assert report["verdict"] == "contained"
    assert report["sensors"]["outOfScope"] == 1
    assert any("did not read" in line for line in assess.render_text(report))
    from kube_noob.containment import html

    assert "this review did not read" in html.render_html(report)


def test_a_rule_that_borrows_the_internal_prefix_is_an_alert() -> None:
    """rt8 F3: Falco's own records carry source internal; a rule named like one is a detection."""
    event = _falco(rule="Falco internal: shell in web")
    assert _run([event])["verdict"] == "undetermined"


@pytest.mark.parametrize(
    "fields",
    [{"n_drops": 0.9}, {"scap.n_drops": 5, "scap.n_drops_buffer": -5}, {"n_drops": "0", "n_drops_buffer_total": "40"}],
)
def test_any_drop_count_that_is_not_plainly_zero_is_a_loss(fields: Doc) -> None:
    """rt8 F4: counts were summed, so two that cancel, or a fraction, read as no loss."""
    event = {
        "rule": "Falco internal: syscall event drop",
        "priority": "Debug",
        "source": "internal",
        "time": "t",
        "output_fields": fields,
    }
    assert _run([event])["verdict"] == "undetermined"


@pytest.mark.parametrize("kind", [1, "THROTTLE_UNKNOWN", None])
def test_a_throttle_record_that_does_not_say_it_stopped_is_a_loss(kind: Any) -> None:
    """rt8 F5."""
    body: Doc = {"cgroup": "x"}
    if kind is not None:
        body["type"] = kind
    assert _run([{"process_throttle": body, "node_name": "n1", "time": "t"}])["verdict"] == "undetermined"


@pytest.mark.parametrize("source", ["k8s_audit", "k8saudit", "aws_cloudtrail", "okta"])
def test_an_alert_from_another_falco_source_is_said_to_belong_to_its_own_reader(source: str) -> None:
    """rt8 noise: k8saudit and plugin sources are about the API or a cloud, not a pod's syscalls; the audit-log reader
    reads the former. They are counted, named, and change no verdict."""
    event = _falco(pod=None, ns=None) | {"source": source}
    report = _run([event])
    assert report["verdict"] == "contained"
    assert report["sensors"]["otherSources"] == 1


def test_a_file_that_starts_with_a_byte_order_mark_is_read() -> None:
    """rt8 F6."""
    report = _run(["﻿" + json.dumps(_falco("Notice"))])
    assert report["sensors"]["unread"] == 0


# -- Cilium Hubble flows: a path out that was used (G495) ----------------------------------------------------------


def _flow(
    dst_ip: str = "169.254.169.254",
    labels: list[str] | None = None,
    verdict: str = "FORWARDED",
    port: int = 80,
    reply: bool = False,
    pod: str = POD,
) -> Doc:
    return {
        "flow": {
            "time": "2026-12-08T11:00:00Z",
            "verdict": verdict,
            "IP": {"source": "10.244.1.7", "destination": dst_ip},
            "l4": {"TCP": {"source_port": 40000, "destination_port": port}},
            "source": {"namespace": NS, "pod_name": pod, "labels": ["k8s:app=web"]},
            "destination": {"labels": labels or ["reserved:world"]},
            "is_reply": reply,
            "node_name": "n1",
        },
        "node_name": "n1",
        "time": "2026-12-08T11:00:00Z",
    }


@pytest.mark.parametrize(
    ("flow", "what"),
    [
        (_flow(), "metadata"),
        (_flow("142.250.184.238", ["reserved:world"], port=443), "internet"),
        (_flow("192.168.0.11", ["reserved:host"], port=10250), "kubelet"),
    ],
)
def test_a_forwarded_flow_out_of_a_reviewed_pod_is_a_path_out_that_was_used(flow: Doc, what: str) -> None:
    report = _run([flow])
    web = _web(report)
    assert web["verdict"] == "not-contained", web["reasons"]
    assert any(what in r and "Hubble" in r for r in web["reasons"]), web["reasons"]


@pytest.mark.parametrize("flow", [_flow(verdict="DROPPED"), _flow(reply=True)])
def test_the_negative_control_a_dropped_flow_and_a_reply_change_nothing(flow: Doc) -> None:
    report = _run([flow])
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["sensors"]["noted"] == 1


@pytest.mark.parametrize(
    "flow", [_flow("10.244.2.5", ["k8s:app=db"], port=5432), _flow("192.168.0.11", ["reserved:host"], port=22)]
)
def test_traffic_between_pods_that_the_egress_policy_does_not_allow_is_not_passed_on_enforcement(flow: Doc) -> None:
    """Until G536 this was the negative control: a forwarded connection to a pod or a node port changed nothing. Its
    pod's egress is denied to everything, so a connection that went through is the CNI not enforcing that policy, or
    a policy the input does not hold allowing it: either way what `cni-enforces-networkpolicy` closed is not closed
    (tests/test_reader_enums.py holds the refutation and the flow the policies allow)."""
    report = _run([flow])
    assert _web(report)["objectives"]["RC-4"] == "undetermined", _web(report)["reasons"]
    assert report["sensors"]["noted"] == 1


def test_hubble_saying_it_lost_flows_is_a_loss() -> None:
    lost = {
        "lost_events": {"source": "OBSERVER_EVENTS_QUEUE", "num_events_lost": "12"},
        "node_name": "n1",
        "time": "2026-12-08T11:00:00Z",
    }
    assert _run([lost])["verdict"] == "undetermined"


def test_a_flow_out_of_a_pod_the_input_does_not_hold_is_a_workload_the_review_never_saw() -> None:
    report = _run([_flow(pod="stranger")])
    assert _web(report)["objectives"]["RC-4"] == "undetermined"


# -- G499: GKE Dataplane V2 network policy logging --------------------------------------------------------------------


def _gke_record(
    dest: Doc, port: int = 443, disposition: str = "allow", direction: str = "egress", pod: str = POD
) -> Doc:
    return {
        "connection": {
            "src_ip": "10.84.0.7",
            "src_port": 41234,
            "dest_ip": dest.get("instance", "10.84.1.9"),
            "dest_port": port,
            "protocol": "tcp",
            "direction": direction,
        },
        "disposition": disposition,
        "src": {"pod_name": pod, "namespace": NS, "workload_name": "web", "workload_kind": "Deployment"},
        "dest": dest,
        "count": 1,
        "node_name": "gke-pool-1-abcd",
        "timestamp": "2026-12-08T11:00:00.000000Z",
    }


@pytest.mark.parametrize(
    ("dest", "port", "what"),
    [
        ({"instance": "169.254.169.254"}, 80, "cloud metadata endpoint"),
        ({"instance": "34.120.0.10"}, 443, "the internet"),
    ],
    ids=["metadata", "internet"],
)
def test_a_gke_egress_the_policy_allowed_to_a_path_out_was_used(dest: Doc, port: int, what: str) -> None:
    report = _run([_gke_record(dest, port)])
    web = _web(report)
    assert web["verdict"] == "not-contained" and web["objectives"]["RC-4"] == "not-contained"
    assert what in report["sensors"]["flows"][0]["to"]


@pytest.mark.parametrize(
    "record",
    [
        _gke_record({"instance": "34.120.0.10"}, disposition="deny"),
        _gke_record({"instance": "34.120.0.10"}, direction="ingress"),
        _gke_record({"pod_name": "db-0", "namespace": NS, "workload_name": "db"}, 5432),
        _gke_record({"instance": "10.128.0.5"}, 443),
    ],
    ids=["denied", "ingress", "pod-to-pod", "private-non-pod"],
)
def test_the_negative_control_a_denial_ingress_pod_traffic_and_a_private_address_change_nothing(record: Doc) -> None:
    report = _run([record])
    assert report["verdict"] == "contained", report["sensors"]
    assert report["sensors"]["noted"] == 1 and report["sensors"]["unread"] == 0


def test_a_cloud_logging_export_of_the_policy_log_is_read() -> None:
    exported = {
        "logName": "projects/p/logs/policy-action",
        "resource": {"type": "k8s_node"},
        "jsonPayload": _gke_record({"instance": "34.120.0.10"}),
    }
    assert _web(_run([exported]))["verdict"] == "not-contained"


def test_a_gke_record_whose_source_names_no_pod_is_not_a_reviewed_pods_path() -> None:
    record = _gke_record({"instance": "34.120.0.10"})
    record["src"] = {"instance": "10.128.0.5"}
    report = _run([record])
    assert report["verdict"] == "contained" and report["sensors"]["noted"] == 1


# -- red team rt13 ----------------------------------------------------------------------------------------------------


def test_cloud_dns_on_the_metadata_address_is_a_resolver_not_the_credential_endpoint() -> None:
    report = _run([_gke_record({"instance": "169.254.169.254"}, 53)])
    assert report["verdict"] == "contained" and report["sensors"]["noted"] == 1


def test_a_kubelet_port_on_an_address_no_log_calls_a_node_only_takes_the_verdict_away() -> None:
    web = _web(_run([_gke_record({"instance": "192.168.50.9"}, 10250)]))
    assert web["verdict"] == "undetermined" and web["objectives"]["RC-4"] == "undetermined"


def test_a_pod_the_log_names_as_a_longer_named_workload_is_not_the_prefix_owners() -> None:
    record = _gke_record({"instance": "34.120.0.10"}, pod="web-canary-5d8f-x7k2q")
    record["src"]["workload_name"] = "web-canary"
    web = _web(_run([record]))
    assert web["objectives"]["RC-4"] != "not-contained"


@pytest.mark.parametrize(
    "record",
    [
        {"connection": {"id": 7}, "disposition": "malicious", "alert": "C2 beacon"},
        {"connection": {"direction": "egress"}, "disposition": "allowed"},
        {"connection": {}, "disposition": "allow"},
    ],
    ids=["other-disposition", "allowed", "no-direction"],
)
def test_a_record_that_only_borrows_the_shape_is_unread_not_noted(record: Doc) -> None:
    report = _run([record])
    assert report["verdict"] == "undetermined" and report["sensors"]["unread"] == 1


@pytest.mark.parametrize(
    ("instance", "port"),
    [
        ("fd20:ce::254", 80),
        ("::ffff:169.254.169.254", 80),
        ("FD00:EC2::254", 80),
        ("fd00:ec2:0:0:0:0:0:254", 80),
        ("169.254.169.252", 988),
    ],
)
def test_every_spelling_of_a_metadata_endpoint_is_one(instance: str, port: int) -> None:
    assert _web(_run([_gke_record({"instance": instance}, port)]))["verdict"] == "not-contained"


@pytest.mark.parametrize("port", ["10250", 10250.0])
def test_a_port_written_as_text_or_a_float_is_still_the_kubelets(port: Any) -> None:
    record = _gke_record({"instance": "192.168.50.9"})
    record["connection"]["dest_port"] = port
    assert _web(_run([record]))["objectives"]["RC-4"] == "undetermined"


@pytest.mark.parametrize("instance", ["224.0.0.251", "239.255.255.250", "ff02::fb"])
def test_multicast_is_not_the_internet(instance: str) -> None:
    assert _run([_gke_record({"instance": instance}, 5353)])["verdict"] == "contained"


def test_a_gke_flow_says_it_came_from_gke() -> None:
    web = _web(_run([_gke_record({"instance": "34.120.0.10"})]))
    assert any("(GKE," in c["path"] for c in web["ledger"]["cut"]), web["ledger"]


# -- G500: OVN-Kubernetes ACL audit log (OpenShift network policy audit logging) --------------------------------------

POD_IP = "10.128.2.18"


def _exported_pod() -> Doc:
    spec = copy.deepcopy(_dep()["spec"]["template"]["spec"])
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "web", "namespace": NS, "labels": {"app": "web"}},
        "spec": spec,
        "status": {"podIP": POD_IP, "podIPs": [{"ip": POD_IP}], "hostIP": "10.0.0.5"},
    }


def _acl(
    dst: str,
    port: int = 443,
    verdict: str = "allow",
    direction: str = "from-lport",
    src: str = POD_IP,
    name: str = f"NP:{NS}:Egress:0",
) -> str:
    return (
        f'2026-12-08T11:00:00.139Z|00004|acl_log(ovn_pinctrl0)|INFO|name="{name}", verdict={verdict}, '
        f"severity=alert, direction={direction}: tcp,vlan_tci=0x0000,dl_src=0a:58:0a:81:02:12,"
        f"dl_dst=0a:58:0a:81:02:14,nw_src={src},nw_dst={dst},nw_tos=0,nw_ecn=0,nw_ttl=64,nw_frag=no,"
        f"tp_src=34566,tp_dst={port},tcp_flags=syn"
    )


def _pod_report(lines: list[str], docs: list[Doc] | None = None) -> Doc:
    given = copy.deepcopy(docs if docs is not None else [_exported_pod(), *BASE])
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, sensors=sensors.read(lines))


def _pod_web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Pod/shop/web"]
    return dict(found)


def test_the_ovn_negative_control_drops_ingress_and_traffic_inside_change_nothing() -> None:
    # The baseline is the review with no sensor file: an empty one is a reason of its own since rt37 M2.
    baseline = as_read(copy.deepcopy([_exported_pod(), *BASE]), profile.Profile(ALL), input_digest="d" * 64)
    assert baseline["verdict"] == "contained", _pod_web(baseline)["reasons"]
    quiet = [
        _acl("34.120.0.10", verdict="drop"),
        _acl("34.120.0.10", direction="to-lport"),
        _acl("10.128.3.9", 8080),
        _acl("169.254.169.254", 53),
    ]
    report = _pod_report(quiet)
    assert report["verdict"] == "contained" and report["sensors"]["noted"] == 4


@pytest.mark.parametrize(
    ("dst", "port", "what"),
    [("169.254.169.254", 80, "metadata")],
)
def test_an_allowed_ovn_connection_from_an_exported_pods_address_to_a_path_out_was_used(
    dst: str, port: int, what: str
) -> None:
    report = _pod_report([_acl(dst, port)])
    web = _pod_web(report)
    assert web["verdict"] == "not-contained" and web["objectives"]["RC-4"] == "not-contained"
    assert what in report["sensors"]["flows"][0]["to"]
    assert any("(OVN," in c["path"] for c in web["ledger"]["cut"])


def test_an_ovn_address_no_exported_pod_has_in_a_reviewed_namespace_is_a_pod_the_review_never_saw() -> None:
    report = _pod_report([_acl("34.120.0.10", src="10.128.9.9")])
    assert _pod_web(report)["objectives"]["RC-4"] == "undetermined"
    assert report["sensors"]["unmatched"] == [f"{NS}/10.128.9.9"]


def test_an_ovn_connection_no_pod_and_no_namespace_can_place_leaves_the_report_undetermined() -> None:
    report = _pod_report([_acl("34.120.0.10", src="10.128.9.9", name="ANP:allow-egress:Egress:0")])
    assert report["verdict"] == "undetermined"
    assert any("no exported Pod has" in r for r in report["sensors"]["reasons"])


def test_a_host_network_pods_address_places_no_ovn_connection() -> None:
    pod = _exported_pod()
    pod["spec"]["hostNetwork"] = True
    report = _pod_report([_acl("34.120.0.10", name="ANP:x:Egress:0")], [pod, *BASE])
    assert any("no exported Pod has" in r for r in report["sensors"]["reasons"])


@pytest.mark.parametrize(
    "line",
    [
        "2026-12-08T11:00:00Z|00004|acl_log(ovn_pinctrl0)|INFO|verdict=allow, direction=from-lport: tcp,nw_dst=1.1.1.1",
        '2026-12-08T11:00:00Z|00004|acl_log(ovn_pinctrl0)|INFO|name="NP:shop:Egress:0", severity=alert: tcp',
        _acl("not-an-address"),
    ],
    ids=["no-name", "no-verdict", "bad-address"],
)
def test_an_acl_line_that_cannot_be_read_whole_is_unread(line: str) -> None:
    report = _pod_report([line])
    assert report["verdict"] == "undetermined" and report["sensors"]["unread"] == 1


# -- red team rt14 ----------------------------------------------------------------------------------------------------


def test_an_egress_firewall_allow_is_egress_whatever_its_direction() -> None:
    line = _acl("169.254.169.254", 80, direction="to-lport", name=f"EF:{NS}:0")
    assert _pod_web(_pod_report([line]))["verdict"] == "not-contained"


def test_a_public_address_seen_before_load_balancing_only_takes_the_verdict_away() -> None:
    web = _pod_web(_pod_report([_acl("34.120.0.77")]))
    assert web["verdict"] == "undetermined" and web["objectives"]["RC-4"] == "undetermined"


def test_a_connection_to_another_exported_pods_address_is_traffic_between_pods() -> None:
    other = _exported_pod()
    other["metadata"]["name"] = "db"
    other["status"] = {"podIP": "2a05:d000:1::9", "podIPs": [{"ip": "2a05:d000:1::9"}]}
    report = _pod_report([_acl("2a05:d000:1::9", 5432)], [_exported_pod(), other, *BASE])
    assert _pod_web(report)["verdict"] == "contained"


def test_a_pod_whose_namespace_the_acl_contradicts_has_taken_over_the_address() -> None:
    report = _pod_report([_acl("169.254.169.254", 80, name="NP:other:allow:Egress:0")])
    assert _pod_web(report)["verdict"] == "contained" and report["sensors"]["outOfScope"] == 1


def test_a_finished_pods_address_places_nothing() -> None:
    pod = _exported_pod()
    pod["status"]["phase"] = "Succeeded"
    report = _pod_report([_acl("169.254.169.254", 80)], [pod, *BASE])
    assert _pod_web(report)["verdict"] != "not-contained"


@pytest.mark.parametrize("src", ["::ffff:10.128.2.18"])
def test_an_address_in_another_spelling_is_the_same_pods(src: str) -> None:
    assert _pod_web(_pod_report([_acl("169.254.169.254", 80, src=src)]))["verdict"] == "not-contained"


def test_a_packet_that_is_not_an_opening_syn_only_takes_the_verdict_away() -> None:
    line = _acl("169.254.169.254", 80).replace("tcp_flags=syn", "tcp_flags=syn|ack")
    assert _pod_web(_pod_report([line]))["verdict"] == "undetermined"


def test_an_ovn_line_inside_a_log_forwarders_envelope_is_read() -> None:
    wrapped = json.dumps({"message": _acl("169.254.169.254", 80), "hostname": "worker-1"})
    assert _pod_web(_pod_report([wrapped]))["verdict"] == "not-contained"

"""A quiet evidence file is not "nothing happened" when what wrote it was dropping (G528).

Each reader already held that its file can only take a verdict away. What was missing is the difference between a
file that is quiet and a file that is short: an audit log with an hour cut out of it, a line that stops mid-event, an
audit policy with a key nobody could read, a Falco that counted dropped syscalls, a Tetragon throttle that began
before the file did. And beside those, said rather than assumed: what was checked and passed, and what no record in
the file could have shown either way (`evidenceCompleteness`).

The negative controls come first: the dense log with no hole, the policy that sets `omitManagedFields`, the Falco
metrics snapshot that counts no drop -- as Falco really writes one, with its drop percentage a float.
"""

from __future__ import annotations

import copy
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import assess, auditpolicy, completeness, export, html, profile, runtime, sensors
from tests.test_containment_runtime import BASE, T0, _dep, _event
from tests.test_containment_sideways import ALL

Doc = dict[str, Any]
START = datetime(2026, 12, 8, 9, 59, tzinfo=UTC)
WEB = "Deployment/shop/web"


def _dense(n: int = 400, step: float = 2.0, skip: tuple[int, int] | None = None) -> list[Doc]:
    """``n`` audit events ``step`` seconds apart from 09:59, with the events numbered ``skip`` left out."""
    out = []
    for i in range(n):
        if skip is not None and skip[0] <= i < skip[1]:
            continue
        at = (START + timedelta(seconds=i * step)).isoformat().replace("+00:00", "Z")
        out.append(_event("get", "configmaps", "x", at=at) | {"auditID": f"e{i}"})
    return out


def _audit(events: list[Doc] | list[str], since: str | None = T0, policy: Doc | None = None) -> Doc:
    lines = [e if isinstance(e, str) else json.dumps(e) for e in events]
    log = runtime.read(lines, since=since)
    if policy is not None:
        parsed = auditpolicy.parse(policy)
        log.blind = auditpolicy.blind(parsed)
        log.policy_unread, log.policy_notes = auditpolicy.unread(parsed), auditpolicy.notes(parsed)
    return assess.assess_documents(copy.deepcopy([_dep(), *BASE]), profile.Profile(ALL), input_digest="d" * 64, log=log)


def _source(report: Doc, name: str) -> Doc:
    (found,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == name]
    return dict(found)


POLICY: Doc = {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": [{"level": "Metadata"}]}

# --- the audit log -------------------------------------------------------------------------------------------------


def test_the_negative_control_a_dense_log_with_no_hole_is_contained_and_says_what_it_checked() -> None:
    report = _audit(_dense(), policy=POLICY)
    assert report["verdict"] == "contained" and report["runtime"]["reasons"] == []
    src = _source(report, "audit-log")
    assert src["incomplete"] == [] and src["silences"] == [] and src["cutLines"] == 0
    assert any("no silence longer than 300 s among 400 event(s)" in p for p in src["proven"])
    assert any("audit policy writes every request" in p for p in src["proven"])
    # Never complete: the backend's own drops are in no log.
    assert src["state"] == "unproven" and any("audit backend dropped nothing" in n for n in src["notProven"])


def test_an_hour_missing_from_a_dense_log_is_a_hole_not_a_quiet_hour() -> None:
    """A rotated file that was not given: 200 events every 2 s, an hour of nothing, 200 more. Audit IDs say nothing
    about order, so the hole is read from the timestamps."""
    events = _dense(n=2200, skip=(200, 2000))
    report = _audit(events)
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    (why,) = [r for r in report["runtime"]["reasons"] if "holds no event between" in r]
    assert "2026-12-08T10:05:38+00:00 and 2026-12-08T11:05:40+00:00 (1 h 0 min)" in why
    src = _source(report, "audit-log")
    assert src["state"] == "incomplete" and src["silences"][0]["seconds"] == 3602.0
    assert why in src["incomplete"]


def test_the_lines_of_several_rotated_files_may_come_in_any_order() -> None:
    """Two files passed newest first: the order of the lines is not the order of the events, and is no hole."""
    events = _dense()
    assert _audit([*events[200:], *events[:200]], policy=POLICY)["verdict"] == "contained"


def test_a_hole_from_before_the_input_was_collected_is_not_in_the_window() -> None:
    """What happened before the manifests were collected is already in them."""
    events = _dense(n=2200, skip=(200, 2000))
    late = "2026-12-08T11:10:00Z"
    report = _audit(events, since=late)
    assert not any("holds no event between" in r for r in report["runtime"]["reasons"])
    assert _source(report, "audit-log")["silences"] == []


def test_a_log_too_short_to_have_a_rhythm_is_not_proven_and_not_a_hole() -> None:
    """The muted-alert control: three events an hour apart are a fixture or a filtered export, and calling every
    such log incomplete would take the verdict from every small review. It is said as not proven, never as no hole."""
    hours = (9, 11, 13)
    events = [_event("get", "configmaps", "x", at=f"2026-12-08T{h:02d}:00:00Z") | {"auditID": str(h)} for h in hours]
    report = _audit(events)
    assert report["verdict"] == "contained"
    src = _source(report, "audit-log")
    assert src["silences"] == [] and not any("no silence" in p for p in src["proven"])
    assert any("3 dated event(s) are too few" in n for n in src["notProven"])


def test_a_log_that_is_sparse_throughout_has_no_hole() -> None:
    """A rhythm of one event every ten minutes is a quiet policy, not a pipeline that dropped."""
    report = _audit(_dense(n=150, step=600.0), since=None)
    assert report["runtime"]["reasons"] == [] and _source(report, "audit-log")["silences"] == []


def test_a_line_cut_off_mid_event_is_named_as_a_truncated_file() -> None:
    events: list[Any] = [json.dumps(e) for e in _dense()]
    events.append(events[-1][: len(events[-1]) // 2])
    report = _audit(events)
    assert report["verdict"] == "undetermined"
    assert any("1 line(s) of the log stop in the middle of an event" in r for r in report["runtime"]["reasons"])
    assert _source(report, "audit-log")["cutLines"] == 1


def test_the_negative_control_an_unreadable_line_that_closes_is_not_called_cut_off() -> None:
    report = _audit([*[json.dumps(e) for e in _dense()], '{"verb": }'])
    assert report["verdict"] == "undetermined"  # unread, as before
    assert not any("middle of an event" in r for r in report["runtime"]["reasons"])


# --- the audit policy ----------------------------------------------------------------------------------------------


def test_the_negative_control_omit_managed_fields_takes_nothing_the_reader_reads() -> None:
    """It drops metadata.managedFields from request and response bodies, and no check here reads a body."""
    policy = POLICY | {"omitManagedFields": True, "rules": [{"level": "Metadata", "omitManagedFields": False}]}
    parsed = auditpolicy.parse(policy)
    assert auditpolicy.blind(parsed) == [] and auditpolicy.unread(parsed) == []
    report = _audit(_dense(), policy=policy)
    assert report["verdict"] == "contained"
    assert any("omitManagedFields is set (the policy, rule 0)" in p for p in _source(report, "audit-log")["proven"])


@pytest.mark.parametrize(
    ("policy", "where"),
    [
        (POLICY | {"rules": [{"level": "Metadata", "userAgents": ["kubectl*"]}]}, "rule 0 carries a key"),
        (POLICY | {"omitStage": ["RequestReceived"]}, "the policy carries a key"),
        (
            POLICY | {"rules": [{"level": "Metadata", "resources": [{"group": "", "resource": ["pods"]}]}]},
            "rule 0's resources carries a key",
        ),
    ],
)
def test_a_policy_key_nobody_could_read_leaves_the_log_unable_to_support_a_verdict(policy: Doc, where: str) -> None:
    """An unknown key may narrow what a rule matches: read without it, the rule is credited with requests it never
    wrote. `userAgents` on a catch-all would otherwise read as "everything is written"."""
    report = _audit(_dense(), policy=policy)
    assert report["verdict"] == "undetermined"
    assert any(where in r and "cannot be told" in r for r in report["runtime"]["reasons"])
    assert not any("audit policy writes every request" in p for p in _source(report, "audit-log")["proven"])


def test_a_policy_that_drops_response_complete_is_not_proven_and_is_lost() -> None:
    """Held since G490; here it must also keep the completeness section from saying the policy writes everything."""
    stages = ["RequestReceived", "ResponseStarted", "ResponseComplete"]
    report = _audit(_dense(), policy=POLICY | {"rules": [{"level": "Metadata", "omitStages": stages}]})
    src = _source(report, "audit-log")
    assert report["verdict"] == "undetermined" and src["state"] == "incomplete"
    assert not any("audit policy writes every request" in p for p in src["proven"])


def test_no_policy_is_said_as_not_proven() -> None:
    src = _source(_audit(_dense()), "audit-log")
    assert any("the audit policy was not given" in n for n in src["notProven"])


# --- Falco ---------------------------------------------------------------------------------------------------------


def _pod(node: str, name: str = "web-5d8f-x7k2q") -> Doc:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "shop", "labels": {"app": "web"}},
        "spec": {"nodeName": node, "containers": [{"name": "c", "image": "registry.example/web@sha256:" + "a" * 64}]},
    }


def _sensed(events: list[Doc], docs: list[Doc] | None = None) -> Doc:
    read = sensors.read(json.dumps(e) for e in events)
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return assess.assess_documents(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read)


def _snapshot(host: str = "n1", **fields: Any) -> Doc:
    """A metrics snapshot as stats_writer.cpp writes one: cumulative counters, and the drop percentage a double."""
    return {
        "rule": "Falco internal: metrics snapshot",
        "priority": "Informational",
        "source": "internal",
        "hostname": host,
        "time": "2026-12-08T11:00:00.000000000Z",
        "output_fields": {
            "evt.hostname": host,
            "scap.n_evts": 91234,
            "scap.n_drops": 0,
            "scap.n_drops_prev": 0,
            "scap.n_drops_perc": 0.0,
            "scap.evts_drop_rate_sec": 0.0,
            "falco.outputs_queue_num_drops": 0,
            **fields,
        },
    }


def _drop(host: str = "n1", n: str = "4821") -> Doc:
    """A drop event as event_drops.cpp writes one: every counter a string."""
    return {
        "rule": "Falco internal: syscall event drop",
        "priority": "Debug",
        "source": "internal",
        "hostname": host,
        "time": "2026-12-08T11:00:01.000000000Z",
        "output_fields": {"n_evts": "90000", "n_drops": n, "n_drops_buffer_total": n, "n_drops_bug": "0"},
    }


def test_the_negative_control_a_real_metrics_snapshot_that_counts_no_drop_is_a_heartbeat() -> None:
    """Before G528 the float `scap.n_drops_perc: 0.0` read as a drop, so every snapshot of a healthy Falco was one."""
    report = _sensed([_snapshot(), _snapshot()])
    assert report["verdict"] == "contained" and report["sensors"]["lost"] == []
    src = _source(report, "falco")
    assert src["incomplete"] == [] and src["heartbeats"][0]["snapshots"] == 2
    assert any("falco on n1 wrote 2 metrics snapshot(s)" in p for p in src["proven"])


def test_a_drop_event_names_its_node_and_how_many_syscalls_were_dropped() -> None:
    """The count is Falco's `n_drops`, not how many of its counters were not zero (which read 2 here)."""
    report = _sensed([_drop(), _drop(n="179")])
    assert report["verdict"] == "undetermined"
    assert "falco on n1: 4,821 syscall event(s)" in report["sensors"]["lost"][0]
    src = _source(report, "falco")
    assert src["state"] == "incomplete" and src["droppedEvents"] == 5000
    assert src["dropped"] == [
        {
            "node": "n1",
            "records": 2,
            "events": 5000,
            "recordsWithoutACount": 0,
            "from": "2026-12-08T11:00:01.000000000Z",
            "to": "2026-12-08T11:00:01.000000000Z",
        }
    ]
    assert "falco on n1 dropped 5,000 event(s), in 2 record(s)" in src["incomplete"][0]


def test_drops_on_a_node_leave_the_workloads_on_that_node_undetermined_with_the_count() -> None:
    docs = [_dep(), *BASE, _pod("n1"), _pod("n2", "web-5d8f-other")]
    report = _sensed([_drop("n1")], docs)
    by_ref = {w["workload"]: w for w in report["workloads"]}
    on = by_ref["Pod/shop/web-5d8f-x7k2q"]
    assert on["objectives"]["RC-1"] == "undetermined"
    assert any("the sensor on node n1 (falco) dropped 4,821 event(s)" in r for r in on["reasons"])
    # The negative control: the pod on the other node keeps its own verdict on RC-1.
    off = by_ref["Pod/shop/web-5d8f-other"]
    assert off["objectives"]["RC-1"] == "contained" and not any("dropped" in r for r in off["reasons"])
    # A workload the input places on no node may run there.
    assert by_ref[WEB]["objectives"]["RC-1"] == "undetermined"


def test_a_snapshot_that_counts_a_drop_or_a_dropped_alert_is_a_loss() -> None:
    assert _sensed([_snapshot(**{"scap.n_drops": 7})])["verdict"] == "undetermined"
    report = _sensed([_snapshot(**{"falco.outputs_queue_num_drops": 3})])
    assert report["verdict"] == "undetermined"
    assert "3 alert(s) its output queue dropped" in report["sensors"]["lost"][0]


def test_a_falco_file_with_no_drop_event_and_no_heartbeat_does_not_prove_there_were_no_drops() -> None:
    """Changes no verdict -- none rested on the file -- and is never said as complete."""
    quiet = {
        "rule": "ops: shell audit",
        "priority": "Notice",
        "source": "syscall",
        "hostname": "n1",
        "time": "2026-12-08T11:00:00Z",
        "output_fields": {"k8s.ns.name": "shop", "k8s.pod.name": "web-5d8f-x7k2q"},
    }
    report = _sensed([quiet])
    assert report["verdict"] == "contained"
    src = _source(report, "falco")
    assert src["state"] == "unproven" and src["proven"] == []
    assert any(
        "falco on n1 dropped nothing" in n and "no metrics snapshot and no canary" in n for n in src["notProven"]
    )
    assert report["evidenceCompleteness"]["state"] == "unproven"


def test_a_heartbeat_without_the_kernel_counters_proves_nothing_about_drops() -> None:
    snap = _snapshot()
    del snap["output_fields"]["scap.n_drops"]
    src = _source(_sensed([snap]), "falco")
    assert src["proven"] == [] and any("carry no kernel drop counter" in n for n in src["notProven"])


def test_a_canary_seen_on_the_node_is_what_proves_the_sensor_saw_it(tmp_path: Path) -> None:
    from kube_noob.containment import canary

    nonce = "abcdefgh12345678"
    fired = {
        "rule": canary.rule_name(nonce),
        "priority": "Notice",
        "source": "syscall",
        "hostname": "n1",
        "time": "2026-12-08T11:00:00Z",
        "output_fields": {
            "k8s.ns.name": "shop",
            "k8s.pod.name": "web-5d8f-x7k2q",
            "proc.cmdline": f"sh -c : kube-noob-canary-{nonce}",
        },
    }
    read = sensors.read([json.dumps(fired)])
    report = assess.assess_documents(
        [_dep(), *BASE, _pod("n1")],
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=read,
        canary=nonce,
        collected_at=T0,
    )
    src = _source(report, "falco")
    assert src["canaryNodes"] and any("falco saw the canary on node" in p for p in src["proven"])
    assert not any("no metrics snapshot and no canary" in n for n in src["notProven"])


# --- Tetragon ------------------------------------------------------------------------------------------------------


def _throttle(kind: str, cgroup: str = "kubepods-x", node: str = "n1") -> Doc:
    return {"process_throttle": {"type": kind, "cgroup": cgroup}, "node_name": node, "time": "2026-12-08T11:00:00Z"}


def test_a_throttle_that_stops_without_having_started_in_the_file_is_a_loss() -> None:
    """It began before the file did: what it held back until the stop is in no file given."""
    report = _sensed([_throttle("THROTTLE_STOP")])
    assert report["verdict"] == "undetermined"
    assert any("a throttle stops that this file never saw start" in x for x in report["sensors"]["lost"])
    assert "throttled since before this file begins" in _source(report, "tetragon")["incomplete"][0]


def test_a_stop_after_its_own_start_adds_no_second_loss_and_another_cgroups_stop_does() -> None:
    read = sensors.read(json.dumps(e) for e in [_throttle("THROTTLE_START"), _throttle("THROTTLE_STOP")])
    assert len(read.losses) == 1 and read.losses[0].cgroup == "kubepods-x"
    read = sensors.read(json.dumps(e) for e in [_throttle("THROTTLE_START"), _throttle("THROTTLE_STOP", "other")])
    assert len(read.losses) == 2


def test_the_export_rate_limit_gives_its_count_and_its_node() -> None:
    event = {"rate_limit_info": {"number_of_dropped_process_events": "42"}, "node_name": "n1", "time": "t"}
    src = _source(_sensed([event]), "tetragon")
    assert src["dropped"][0]["events"] == 42 and src["dropped"][0]["node"] == "n1"


def test_a_tetragon_file_can_never_show_that_the_ring_buffer_lost_nothing() -> None:
    """No JSON record carries it (events.proto at b99e24e): it is said, with the metrics that do count it."""
    event = {"process_exec": {"process": {"binary": "/bin/ls"}}, "node_name": "n1", "time": "t"}
    report = _sensed([event])
    src = _source(report, "tetragon")
    assert report["verdict"] == "contained" and src["state"] == "unproven"
    assert any("tetragon_observer_ringbuf_events_lost_total" in n for n in src["notProven"])


# --- the section, and every renderer of it -------------------------------------------------------------------------


def test_no_runtime_evidence_means_no_section_and_a_source_not_given_has_no_entry() -> None:
    plain = assess.assess_documents([_dep(), *BASE], profile.Profile(ALL), input_digest="d" * 64)
    assert "evidenceCompleteness" not in plain
    assert [s["source"] for s in _sensed([_drop()])["evidenceCompleteness"]["sources"]] == ["falco"]


def test_the_state_is_never_complete() -> None:
    assert {completeness.INCOMPLETE, completeness.UNPROVEN, completeness.NO_GAP} == {
        "incomplete",
        "unproven",
        "no gap found",
    }
    report = _audit(_dense(), policy=POLICY)
    assert report["evidenceCompleteness"]["state"] == "unproven"


def _cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


@pytest.fixture
def files(tmp_path: Path) -> list[str]:
    manifests = tmp_path / "m.yaml"
    manifests.write_text(yaml.safe_dump_all([_dep(), *BASE, _pod("n1")]), encoding="utf-8")
    events = tmp_path / "s.jsonl"
    exec_ = {"process_exec": {"process": {"binary": "/bin/ls"}}, "node_name": "n2", "time": "t"}
    events.write_text("\n".join(json.dumps(e) for e in [_drop(), _snapshot("n2"), exec_]) + "\n", encoding="utf-8")
    audit = tmp_path / "audit.log"
    audit.write_text("\n".join(json.dumps(e) for e in _dense(n=2200, skip=(200, 2000))) + "\n", encoding="utf-8")
    return ["posture", "contain", "-f", str(manifests), "--sensor-events", str(events), "--audit-log", str(audit)]


LOST = "falco on n1 dropped 4,821 event(s)"
HOLE = "holds no event between"
RING = "tetragon_observer_ringbuf_events_lost_total"


def test_the_text_report_carries_the_lost_the_proven_and_the_not_proven(files: list[str]) -> None:
    code, out, _ = _cli([*files, "--collected-at", T0])
    assert code == 5
    assert "evidence completeness: incomplete" in out
    assert f"    lost: {LOST}" in out and HOLE in out
    assert "    proven: falco on n2 wrote 1 metrics snapshot(s)" in out
    assert RING in out


def test_the_json_and_yaml_reports_carry_the_section(files: list[str]) -> None:
    code, out, _ = _cli([*files, "--format", "json"])
    report = json.loads(out)
    assert code == 5 and report["evidenceCompleteness"]["state"] == "incomplete"
    assert [s["source"] for s in report["evidenceCompleteness"]["sources"]] == ["audit-log", "falco", "tetragon"]
    code, out, _ = _cli([*files, "--format", "yaml"])
    assert yaml.safe_load(out)["evidenceCompleteness"] == report["evidenceCompleteness"]


def test_the_html_page_carries_the_section_and_an_unreadable_one_is_not_a_pass(files: list[str]) -> None:
    code, out, _ = _cli([*files, "--format", "html"])
    assert code == 5 and "Is the evidence all of it?" in out
    assert LOST.replace(",", "&#44;") in out or LOST in out
    assert "Not proven either way" in out and RING in out and HOLE in out
    report = _sensed([_snapshot()])
    assert report["verdict"] == "contained"
    report["evidenceCompleteness"] = {"sources": "gone"}
    page = html.render_html(report)
    assert "evidence completeness section of this report is unreadable" in page and "Unrecognised" in page


def test_the_sarif_document_carries_the_lost_as_results_and_the_not_proven_as_notes(files: list[str]) -> None:
    code, out, _ = _cli([*files, "--format", "sarif"])
    run = json.loads(out)["runs"][0]
    assert code == 5
    gaps = [r["message"]["text"] for r in run["results"] if r["ruleId"] == export.UNDETERMINED_RULE]
    assert any("4,821 syscall event(s)" in g for g in gaps) and any(HOLE in g for g in gaps)
    invocation = run["invocations"][0]
    assert invocation["properties"]["evidenceCompleteness"]["state"] == "incomplete"
    notes = [n for n in invocation["toolExecutionNotifications"] if n["level"] == "note"]
    assert any(RING in n["message"]["text"] and n["properties"]["source"] == "tetragon" for n in notes)
    # A note takes no verdict away and is never a result.
    assert not any(RING in g for g in gaps)


def test_the_mcp_tool_reads_the_policy_as_the_command_line_does() -> None:
    from kube_noob.config import load_settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    policy = POLICY | {"rules": [{"level": "Metadata", "userAgents": ["kubectl*"]}]}
    out = Toolkit(load_settings()).containment_assess(
        ContainmentIn(
            manifests=yaml.safe_dump_all([_dep(), *BASE]),
            audit_log="\n".join(json.dumps(e) for e in _dense()),
            audit_policy=yaml.safe_dump(policy),
            collected_at=T0,
        )
    )
    body = out if isinstance(out, dict) else out.model_dump()
    text = json.dumps(body)
    assert "carries a key this reader does not know (userAgents)" in text and "evidenceCompleteness" in text


def test_the_command_line_reads_the_policy_the_same_way(tmp_path: Path) -> None:
    manifests = tmp_path / "m.yaml"
    manifests.write_text(yaml.safe_dump_all([_dep(), *BASE]), encoding="utf-8")
    audit = tmp_path / "audit.log"
    audit.write_text("\n".join(json.dumps(e) for e in _dense()) + "\n", encoding="utf-8")
    argv = ["posture", "contain", "-f", str(manifests), "--audit-log", str(audit), "--collected-at", T0]

    def given(policy: Doc) -> tuple[int, str]:
        path = tmp_path / "policy.yaml"
        path.write_text(yaml.safe_dump(policy), encoding="utf-8")
        code, out, _ = _cli([*argv, "--audit-policy", str(path)])
        return code, out

    # The negative control first: the same run with a policy every key of which is read.
    # (No profile is given, so the workload is undetermined either way: the reasons are what is compared.)
    _, out = given(POLICY | {"omitManagedFields": True})
    assert "carries a key" not in out and "omitManagedFields is set (the policy)" in out
    assert "    proven: the audit policy writes every request" in out and "audit-log: unproven (0 lost" in out
    code, out = given(POLICY | {"rules": [{"level": "Metadata", "userAgents": ["kubectl*"]}]})
    assert code == 5
    assert "audit log: the audit policy rule 0 carries a key this reader does not know (userAgents)" in out
    assert "the audit policy writes every request" not in out and "audit-log: incomplete (1 lost" in out

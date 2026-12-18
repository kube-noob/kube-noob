"""A JSON object that gives one key twice is evidence nobody can read one way (G542).

`json.loads` keeps the last copy of a repeated key, and a SIEM, `jq` or a human reading the same line may keep the
first. So one line can carry a Falco alert at Critical that kube-noob read as a Debug note, or an `exec` into a pod
that kube-noob read as a ConfigMap read: the smuggled copy decides, and the report said contained. Every evidence
reader now refuses such a line: it is counted unread (so the source is incomplete, wherever completeness is judged),
named under `duplicated`, and neither copy is taken. The receipt, `--since`, the attestation and CloudTrail readers
already did (rt10 F9, G521); the sensor, audit and flow readers did not.
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from kube_noob import sanitize
from kube_noob.containment import observed, profile, runtime, sensors
from tests.containment_as_read import as_read
from tests.test_containment_sensors import POD, _falco
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
T0, T1, T2 = "2026-12-08T10:00:00Z", "2026-12-08T11:00:00Z", "2026-12-08T12:00:00Z"


def _twice(doc: Doc, key: str, value: Any) -> str:
    """``doc`` as one JSON line with ``key`` given a second time, ``value`` as its last copy."""
    return json.dumps(doc)[:-1] + f", {json.dumps(key)}: {json.dumps(value)}}}"


def _sensor_report(lines: list[str]) -> Doc:
    read = sensors.read(lines)
    return as_read(copy.deepcopy([_dep(), *BASE]), profile.Profile(ALL), input_digest="d" * 64, sensors=read)


def test_the_duplicate_key_hook_raises_its_own_error_which_is_still_a_value_error() -> None:
    with pytest.raises(sanitize.DuplicateKey) as raised:
        sanitize.loads_bounded('{"a": 1, "a": 2}', object_pairs_hook=sanitize.unique_keys)
    assert isinstance(raised.value, ValueError)
    # The same key at two depths is two keys: nothing is refused.
    assert sanitize.loads_bounded('{"a": {"a": 1}}', object_pairs_hook=sanitize.unique_keys) == {"a": {"a": 1}}


def test_a_falco_alert_whose_priority_is_given_twice_is_unread_not_a_debug_note() -> None:
    """The smuggled last copy says Debug; before G542 the alert was noted and the report read contained."""
    line = _twice(_falco("Critical"), "priority", "Debug")
    assert json.loads(line)["priority"] == "Debug"  # what json.loads alone would decide
    log = sensors.read([line])
    assert (log.unread, log.duplicated, log.noted, log.alerts) == (1, 1, 0, [])
    assert any("twice" in r for r in log.reasons), log.reasons
    report = _sensor_report([line])
    assert report["verdict"] == "undetermined"
    assert report["sensors"]["duplicated"] == 1 and report["sensors"]["unread"] == 1


def test_the_negative_control_the_same_alert_with_each_key_once_is_read() -> None:
    quiet = _falco("Debug", rule="ops: shell audit")
    log = sensors.read([json.dumps(quiet)])
    assert (log.unread, log.duplicated, log.noted) == (0, 0, 1)
    assert _sensor_report([json.dumps(quiet)])["verdict"] == "contained"


def test_a_nested_repeated_key_is_refused_too() -> None:
    """`output_fields` with the pod named twice: the second copy would move the alert to a pod the review does not
    hold."""
    alert = _falco("Critical")
    raw = json.dumps(alert).replace(f'"k8s.pod.name": "{POD}"', f'"k8s.pod.name": "{POD}", "k8s.pod.name": "other"')
    assert raw != json.dumps(alert)
    log = sensors.read([raw])
    assert (log.unread, log.duplicated, log.alerts) == (1, 1, [])


def test_a_repeated_key_line_that_mentions_an_acl_is_not_read_as_an_ovn_line() -> None:
    """A line that is JSON is refused as JSON: the OVN reader, which reads text that is not JSON, never gets it."""
    acl = 'acl_log(ovn_pinctrl0)|00001|acl_log|INFO|name="np:shop:allow", verdict=allow, severity=alert'
    line = _twice({"message": acl}, "message", "nothing")
    log = sensors.read([line])
    assert (log.unread, log.duplicated, log.flows) == (1, 1, [])
    assert "ovn" not in log.seen


def _audit(**over: Any) -> Doc:
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": over.pop("auditID", "a1"),
        "stage": "ResponseComplete",
        "verb": "create",
        "user": {"username": "jane"},
        "sourceIPs": ["10.0.0.9"],
        "objectRef": {"resource": "pods", "namespace": NS, "name": POD, "subresource": "exec"},
        "responseStatus": {"code": 101},
        "requestReceivedTimestamp": T1,
        "stageTimestamp": T1,
        **over,
    }


HARMLESS = {"resource": "configmaps", "namespace": NS, "name": "x"}


def test_an_exec_whose_object_is_given_twice_is_unread_not_a_configmap_read() -> None:
    line = _twice(_audit(), "objectRef", HARMLESS)
    log = runtime.read([line], since=T0)
    assert (log.unread, log.duplicated, log.events) == (1, 1, [])
    assert any("twice" in r for r in log.reasons), log.reasons


def test_a_repeated_key_inside_an_envelopes_string_payload_is_refused_as_well() -> None:
    """EKS through CloudWatch Logs: the event is a JSON string in `message`, parsed a second time."""
    inner = _twice(_audit(), "objectRef", HARMLESS)
    log = runtime.read([json.dumps({"message": inner})], since=T0)
    assert (log.unread, log.duplicated, log.events) == (1, 1, [])


def test_the_negative_control_an_exec_with_each_key_once_is_kept() -> None:
    log = runtime.read([json.dumps(_audit())], since=T0)
    assert (log.unread, log.duplicated, len(log.events)) == (0, 0, 1)


def test_the_audit_reports_runtime_section_names_the_refused_lines() -> None:
    opening = _audit(auditID="open", verb="get", objectRef=HARMLESS, responseStatus={"code": 200}, stageTimestamp=T0)
    closing = {**opening, "auditID": "close", "stageTimestamp": T2}
    lines = [json.dumps(opening), _twice(_audit(), "objectRef", HARMLESS), json.dumps(closing)]
    log = runtime.read(lines, since=T0)
    report = as_read(copy.deepcopy([_dep(), *BASE]), profile.Profile(ALL), input_digest="d" * 64, log=log)
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["duplicated"] == 1
    assert any("twice" in r for r in report["runtime"]["reasons"]), report["runtime"]["reasons"]


def test_a_validation_failure_annotation_with_a_repeated_key_names_no_policy_as_passed() -> None:
    """The annotation is JSON inside the event: its policy given twice is a failure of a policy nobody can name."""
    raw = '[{"policy": "deny-privileged", "policy": "x", "validationActions": ["Audit"]}]'
    assert runtime._vap_failed(raw) == ("(a validation failure annotation kube-noob could not read)",)


def test_a_flow_record_with_a_repeated_key_is_unread() -> None:
    record = {"flow": {"verdict": "FORWARDED", "source": {"namespace": NS, "pod_name": POD}}}
    line = _twice(record, "flow", {"verdict": "DROPPED"})
    log = observed.read("flows.json", [line.encode()])
    assert log.unread == 1

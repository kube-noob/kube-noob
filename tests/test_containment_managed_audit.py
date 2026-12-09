"""A managed control plane's audit log, as its cloud exports it (G501).

On AKS and EKS nobody has the API server's own file: the events reach the operator inside the cloud's envelope. The
reader unwraps each to the same audit event a self-managed API server writes, so everything `--audit-log` reads works
the same. The rules: every event inside an envelope is read; an envelope that holds something that is not an event is
counted unread (the report is undetermined), never skipped.

Shapes:
- AKS diagnostic settings (storage account, Event Hub): `{"records": [{"category": "kube-audit", "properties":
  {"log": "<event JSON>"}}]}`.
- EKS control plane logging: `aws logs filter-log-events` writes `{"events": [{"message": "<event JSON>"}]}`; a
  subscription or forwarder writes `{"message": "<event JSON>"}`.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from kube_noob.containment import runtime
from tests.test_containment_runtime import NS, OPENING, QUIET, _event, _run, _web

Doc = dict[str, Any]
EXEC = _event("create", "pods", "web-5d8f-x7k2q", sub="exec", user="jane")


def _aks(*events: Doc) -> str:
    return json.dumps(
        {
            "records": [
                {
                    "category": "kube-audit",
                    "operationName": "Microsoft.ContainerService/managedClusters/diagnosticLogs/Read",
                    "properties": {"log": json.dumps(e), "stream": "stdout", "pod": "kube-apiserver-abc"},
                }
                for e in events
            ]
        }
    )


def _eks(*events: Doc) -> str:
    return json.dumps(
        {
            "events": [
                {"logStreamName": "kube-apiserver-audit-abc", "timestamp": 1, "message": json.dumps(e)} for e in events
            ]
        }
    )


@pytest.mark.parametrize(
    "shape",
    [
        lambda: _aks(OPENING, EXEC, QUIET),
        lambda: _eks(OPENING, EXEC, QUIET),
        lambda: "\n".join(json.dumps({"message": json.dumps(e)}) for e in (OPENING, EXEC, QUIET)),
        lambda: "\n".join(json.dumps({"log": json.dumps(e), "kubernetes": {}}) for e in (OPENING, EXEC, QUIET)),
    ],
    ids=["aks-records", "eks-filter-log-events", "message-per-line", "fluent-bit-log"],
)
def test_an_event_inside_a_managed_control_planes_envelope_is_read_like_the_api_servers_own(shape: Any) -> None:
    report = _run(shape())
    assert report["runtime"]["unread"] == 0, report["runtime"]
    assert _web(report)["verdict"] == "undetermined" and report["runtime"]["entered"]


def test_the_negative_control_an_envelope_of_quiet_events_changes_nothing() -> None:
    report = _run(_aks(OPENING, QUIET))
    assert report["verdict"] == "contained" and report["runtime"]["events"] == 2


@pytest.mark.parametrize(
    "line",
    [
        json.dumps({"records": [{"properties": {"log": "{not json"}}]}),
        json.dumps({"records": [{"properties": {"log": json.dumps({"hello": "world"})}}]}),
        json.dumps({"events": [{"message": "plain text from the api server"}]}),
        json.dumps({"records": [7]}),
    ],
    ids=["broken-payload", "not-an-event", "text-message", "not-a-record"],
)
def test_an_envelope_that_holds_something_other_than_an_event_is_unread(line: str) -> None:
    log = runtime.read([json.dumps(OPENING), line, json.dumps(QUIET)], since=None)
    assert log.unread == 1 and log.reasons


def test_a_raw_event_is_still_read_as_itself() -> None:
    assert _run([EXEC])["runtime"]["entered"][0]["pod"] == f"{NS}/web-5d8f-x7k2q"


# -- red team rt15 ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "envelope",
    [
        {"records": [], "events": [{"message": json.dumps(EXEC)}]},
        {"events": [], "message": json.dumps(EXEC)},
        {"properties": {"log": json.dumps(QUIET)}, "message": json.dumps(EXEC)},
        {"message": json.dumps(QUIET), "log": json.dumps(EXEC)},
        {**QUIET, "message": json.dumps(EXEC)},
    ],
    ids=["two-lists", "list-and-payload", "two-payloads", "message-and-log", "event-beside-payload"],
)
def test_an_envelope_with_two_candidates_is_unread_not_its_first(envelope: Doc) -> None:
    report = _run([envelope])
    assert report["verdict"] == "undetermined" and report["runtime"]["unread"] >= 1


def test_aks_kube_audit_admin_leaves_out_reads_and_says_so() -> None:
    line = json.dumps({"category": "kube-audit-admin", "properties": {"log": json.dumps(QUIET)}})
    report = _run("\n".join([json.dumps(OPENING), line]))
    assert report["verdict"] == "undetermined"
    assert any("kube-audit-admin" in r for r in report["runtime"]["reasons"])


def test_one_page_of_a_longer_cloudwatch_answer_says_the_rest_is_missing() -> None:
    page = json.dumps({"events": [{"message": json.dumps(QUIET)}], "nextToken": "abc"})
    report = _run("\n".join([json.dumps(OPENING), page]))
    assert any("next token" in r for r in report["runtime"]["reasons"])


def test_a_forwarded_line_from_a_container_other_than_the_api_server_is_unread() -> None:
    forged = json.dumps({"log": json.dumps(QUIET), "stream": "stdout", "kubernetes": {"container_name": "app"}})
    real = json.dumps({"log": json.dumps(EXEC), "kubernetes": {"container_name": "kube-apiserver"}})
    log = runtime.read([json.dumps(OPENING), forged, real], since=None)
    assert log.unread == 1 and log.total == 2


def test_a_cloudwatch_subscription_payloads_log_events_are_read() -> None:
    payload = json.dumps({"messageType": "DATA_MESSAGE", "logEvents": [{"id": "1", "message": json.dumps(EXEC)}]})
    assert _run([json.loads(payload)])["runtime"]["entered"]

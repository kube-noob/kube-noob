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

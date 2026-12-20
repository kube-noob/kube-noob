"""A request made before a pod started was not that pod's (Grok, 19 Dec, A8; G557).

Pod IPs are reused: an address the export gives a pod was another pod's before this one started. Comparing a
request's source with today's addresses alone would place a request from the earlier pod on the current one: a
reviewed account's token bound to no pod, used from an address that was some other pod's at the time, read as used
at home. The pod's own addresses count from its `status.startTime`; its node's addresses were the node's all along.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_token_away import HOME, NODE_IP, POD_IP, SA, _docs, _pod, _run, _use, _web

Doc = dict[str, Any]
STARTED = "2026-12-08T10:45:00Z"


def _started(when: str | None = STARTED) -> Doc:
    pod = _pod()
    if when is not None:
        pod["status"]["startTime"] = when
    return pod


def _unbound(source: list[str], at: str, n: int = 0) -> Doc:
    return _use(source, at=at, n=200 + n) | {"user": {"username": SA, "groups": ["system:serviceaccounts"]}}


def test_the_accounts_token_used_from_the_pods_address_before_it_started_is_not_at_home() -> None:
    report = _run(
        [HOME, _unbound([NODE_IP], "2026-12-08T10:31:00Z", 1), _unbound([POD_IP], "2026-12-08T10:40:00Z")],
        _docs(_started()),
    )
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    (found,) = report["runtime"]["tokenUse"]["unbound"]
    assert found["sources"] == [POD_IP] and "started at 2026-12-08T10:45:00Z, after the request" in found["why"]


def test_after_it_started_the_address_is_the_pods() -> None:
    report = _run([HOME, _unbound([POD_IP], "2026-12-08T11:00:00Z")], _docs(_started()))
    assert _web(report)["objectives"]["RC-2"] == "contained"
    assert report["runtime"]["tokenUse"]["unbound"] == []


def test_its_nodes_address_was_the_nodes_before_the_pod_started() -> None:
    report = _run([HOME, _unbound([NODE_IP], "2026-12-08T10:40:00Z")], _docs(_started()))
    assert report["runtime"]["tokenUse"]["unbound"] == []


def test_without_a_start_time_the_address_is_compared_as_before() -> None:
    report = _run([HOME, _unbound([POD_IP], "2026-12-08T10:40:00Z")], _docs(_started(None)))
    assert report["runtime"]["tokenUse"]["unbound"] == []


def test_a_request_from_a_pods_address_before_it_started_does_not_show_the_log_sees_sources() -> None:
    """The only request from a placed address came before the pod at it started: nothing shows the log sees where
    requests come from, so the token comparison is not made at all."""
    report = _run([_unbound([POD_IP], "2026-12-08T10:40:00Z")], _docs(_started()))
    (found,) = report["runtime"]["tokenUse"]["unbound"]
    assert "hides where requests come from" in found["why"]

"""A process in an init container after it terminated is not that init container (G572).

The spec still names the init container, so a later exec in the same name was held as the init's own process
(G547 only fires when the name is absent). ``status.initContainerStatuses[].state.terminated.finishedAt`` says the
init container had already exited. An exec at least ``CLOCK_SLACK`` after that is another container reusing the
name, and RC-1 is not settled.

An exec before ``finishedAt``, one inside the slack, and an init container that is still running are the init's.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_process_drift import POD, _docs, _exec, _kinds, _run, _web
from tests.test_containment_sideways import NS, RESTRICTED

Doc = dict[str, Any]
FINISH = "2026-12-08T11:00:00Z"
IMAGE = "example.invalid/app:1"
REF = f"Pod/{NS}/{POD}"


def _pod(finished: str | None) -> Doc:
    state: Doc = (
        {"terminated": {"exitCode": 0, "finishedAt": finished}} if finished else {"running": {"startedAt": FINISH}}
    )
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": POD, "namespace": NS, "labels": {"app": "web"}},
        "spec": {
            "nodeName": "n1",
            "initContainers": [{"name": "setup", "image": IMAGE, "securityContext": RESTRICTED}],
            "containers": [{"name": "a", "image": IMAGE, "securityContext": RESTRICTED}],
        },
        "status": {"initContainerStatuses": [{"name": "setup", "state": state}]},
    }


def _report(at: str, *, finished: str | None = FINISH) -> Doc:
    spec = {"initContainers": [{"name": "setup", "image": IMAGE, "securityContext": RESTRICTED}]}
    docs = _docs(IMAGE, spec=spec, more=[_pod(finished)])
    return _run([_exec("/bin/true", container="setup", at=at)], docs)


def test_an_exec_after_the_init_container_terminated_is_not_a_pass() -> None:
    report = _report("2026-12-08T11:00:30Z")
    assert "init-finished" in _kinds(report, REF, deciding=True)
    assert _web(report, REF)["verdict"] != "contained"
    assert "finishedAt" in " ".join(_web(report, REF)["reasons"])


def test_the_negative_control_an_exec_before_it_finished_is_the_inits() -> None:
    report = _report("2026-12-08T10:59:00Z")
    assert _kinds(report, REF, deciding=True) == []
    assert _web(report, REF)["verdict"] == "contained"


def test_the_negative_control_inside_the_clock_slack_is_not_decided() -> None:
    """Three seconds is inside the 5 s two clocks may disagree by (G560)."""
    report = _report("2026-12-08T11:00:03Z")
    assert _kinds(report, REF, deciding=True) == []
    assert _web(report, REF)["verdict"] == "contained"


def test_the_negative_control_a_running_init_container_is_its_own() -> None:
    report = _report("2026-12-08T11:00:30Z", finished=None)
    assert _kinds(report, REF, deciding=True) == []
    assert _web(report, REF)["verdict"] == "contained"

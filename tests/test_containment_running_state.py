"""What an exported Pod says about the pod that is running, with no audit log (G488).

A cluster export's Pods carry their status, and a few of its fields can only be there because the running pod is not
the reviewed one:

- an ephemeral container. A template has no such field and no rollout can add one: the pod's `ephemeralcontainers`
  subresource is the only way in, and once added the container stays in the Pod. Somebody put a debugging container
  into it after it started, which is the "entered" of G479 without a log;
- a status for a container the spec does not name;
- a container whose first process runs as UID 0 (`status.containerStatuses[].user.linux.uid`), whatever the spec or
  an accepted admission default says. A non-zero UID proves nothing: a privileged process can change its identity.

Each takes the verdict away (undetermined); none makes one better.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from kube_noob.containment import assess, profile
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]


def _pod(**status: Any) -> Doc:
    spec = copy.deepcopy(_dep()["spec"]["template"]["spec"])
    pod: Doc = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "web", "namespace": NS, "uid": "u-1", "labels": {"app": "web"}},
        "spec": spec,
        "status": {"phase": "Running", "containerStatuses": [{"name": "a", "ready": True, **status}]},
    }
    return pod


def _run(pod: Doc) -> Doc:
    return assess.assess_documents([pod, *copy.deepcopy(BASE)], profile.Profile(ALL), input_digest="d" * 64)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Pod/shop/web"]
    return dict(found)


def test_the_negative_control_a_running_pod_that_matches_its_spec_is_contained() -> None:
    for pod in (_pod(), _pod(user={"linux": {"uid": 1000, "gid": 1000}})):
        report = _run(pod)
        assert report["verdict"] == "contained", _web(report)["reasons"]


def _ephemeral(pod: Doc, where: str) -> Doc:
    debug = {"name": "debugger-x7", "image": "busybox", "targetContainerName": "a"}
    if where == "spec":
        pod["spec"]["ephemeralContainers"] = [debug]
    else:
        pod["status"]["ephemeralContainerStatuses"] = [{"name": "debugger-x7", "state": {"running": {}}}]
    return pod


@pytest.mark.parametrize("where", ["spec", "status"])
def test_an_ephemeral_container_in_an_exported_pod_means_somebody_entered_it(where: str) -> None:
    """fable1: a Pod export with a debugging container read contained, exit 0. Its securityContext may be restricted;
    who put it there, and what it ran, is not in the input."""
    report = _run(_ephemeral(_pod(), where))
    assert report["verdict"] == "undetermined"
    web = _web(report)
    assert web["objectives"]["RC-1"] == "undetermined"
    assert any("debugger-x7" in r and "ephemeral" in r for r in web["reasons"]), web["reasons"]


def test_a_status_for_a_container_the_spec_does_not_name() -> None:
    pod = _pod()
    pod["status"]["containerStatuses"].append({"name": "miner", "ready": True})
    report = _run(pod)
    assert report["verdict"] == "undetermined"
    assert any("miner" in r for r in _web(report)["reasons"])


def test_a_container_observed_running_as_root_refutes_what_the_spec_or_admission_says() -> None:
    """The spec here sets runAsNonRoot; the profile also accepts that admission sets restricted defaults. The status
    reports the first process's UID as 0."""
    report = _run(_pod(user={"linux": {"uid": 0, "gid": 0}}))
    assert report["verdict"] == "undetermined"
    assert any("UID 0" in r for r in _web(report)["reasons"]), _web(report)["reasons"]


@pytest.mark.parametrize(
    ("junk", "verdict"),
    [
        (None, "contained"),  # not reported
        ({"windows": {"userName": "ContainerUser"}}, "contained"),
        ("0", "undetermined"),
        ({"linux": "x"}, "undetermined"),
        ({"linux": {"uid": "0"}}, "undetermined"),
        ({"linux": {"uid": True}}, "undetermined"),
    ],
)
def test_a_status_user_that_is_not_the_apis_shape_is_unread_not_clean(junk: Any, verdict: str) -> None:
    """Only the API's own shape (an integer UID) is read. A user that is not reported proves nothing; one in a shape
    nobody reads must not read as not-root (rt5 F5, which inverted this test: it asserted contained for each)."""
    pod = _pod()
    pod["status"]["containerStatuses"][0]["user"] = junk
    assert _run(pod)["verdict"] == verdict


def test_a_deployment_without_pods_is_not_read_for_running_state() -> None:
    """A manifest from git has no status: nothing is claimed either way."""
    report = assess.assess_documents([_dep(), *copy.deepcopy(BASE)], profile.Profile(ALL), input_digest="d" * 64)
    assert report["verdict"] == "contained"


def test_the_text_report_says_what_the_running_pod_shows() -> None:
    lines = "\n".join(assess.render_text(_run(_ephemeral(_pod(), "status"))))
    assert "debugger-x7" in lines


@pytest.mark.parametrize("uid", ["0", 0.0, None, [0]])
def test_a_status_uid_that_is_not_an_integer_is_not_evidence_either_way_but_is_unread(uid: Any) -> None:
    """rt5 F5: the API emits an integer. Anything else is a shape nobody reads, and must not read as not-root."""
    pod = _pod(user={"linux": {"uid": uid}})
    assert _run(pod)["verdict"] == "undetermined"

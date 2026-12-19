"""A write the audit log dates before `--collected-at` that the input does not show is not already in it (Fable FP-3).

The rule it refines: a change from before the input was collected is already in the input. That holds only when the
input agrees. A binding created at 09:59:30 that the export does not hold, or a NetworkPolicy deleted at 09:59:59
that the export still holds, says the export was taken earlier than it claims (a slow export, a skewed clock): the
review read a cluster that was not there at `--collected-at`. Before this, both were dropped and the run exited 0.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_runtime import QUIET, WEB, _event, _run, _web
from tests.test_containment_sideways import BASE, _dep, _grant

Doc = dict[str, Any]
RBAC = "rbac.authorization.k8s.io"
NET = "networking.k8s.io"
EARLY = "2026-12-08T09:59:30Z"


def test_a_binding_created_before_collection_that_the_input_does_not_hold_is_not_a_pass() -> None:
    made = _event("create", "clusterrolebindings", "evil", RBAC, at=EARLY) | {
        "objectRef": {"resource": "clusterrolebindings", "name": "evil", "apiGroup": RBAC}
    }
    report = _run([made, QUIET])
    assert report["verdict"] != "contained", _web(report)["reasons"]
    (entry,) = report["runtime"]["changed"]
    assert entry["at"] == EARLY and "does not hold" in entry["how"]


def test_a_policy_deleted_before_collection_that_the_input_still_holds_is_not_a_pass() -> None:
    gone = _event("delete", "networkpolicies", "deny", NET, at="2026-12-08T09:59:59Z")
    report = _run([gone, QUIET])
    assert report["verdict"] != "contained"
    assert any("still holds" in c["how"] for c in report["runtime"]["changed"])


def test_a_policy_deleted_before_collection_that_the_input_no_longer_holds_is_already_in_it() -> None:
    gone = _event("delete", "networkpolicies", "old", NET, at="2026-12-08T09:59:59Z")
    assert _run([gone, QUIET])["verdict"] == "contained"


def test_a_binding_created_before_collection_that_the_input_holds_is_already_in_it() -> None:
    docs = [_dep(), *BASE, *_grant([{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}])]
    made = _event("create", "rolebindings", "r", RBAC, at=EARLY)
    report = _run([made, QUIET], docs)
    assert report["runtime"]["changed"] == []


def test_only_the_last_write_before_collection_is_held_against_the_input() -> None:
    made = _event("create", "rolebindings", "tmp", RBAC, at="2026-12-08T09:50:00Z")
    gone = _event("delete", "rolebindings", "tmp", RBAC, at="2026-12-08T09:55:00Z")
    assert _run([made, gone, QUIET])["verdict"] == "contained"


def test_a_change_to_an_object_the_input_holds_cannot_be_told_apart_and_is_left_alone() -> None:
    patched = _event("patch", "deployments", "web", "apps", at=EARLY)
    assert _run([patched, QUIET])["verdict"] == "contained"


def test_a_refused_write_before_collection_changed_nothing() -> None:
    made = _event("create", "rolebindings", "evil", RBAC, at=EARLY, code=403)
    assert _run([made, QUIET])["verdict"] == "contained"


def test_a_controller_creating_a_pod_before_collection_is_not_held_against_the_input() -> None:
    pod = _event(
        "create", "pods", "web-5d8f-x7k2q", user="system:serviceaccount:kube-system:replicaset-controller", at=EARLY
    )
    assert _run([pod, QUIET])["verdict"] == "contained" and WEB

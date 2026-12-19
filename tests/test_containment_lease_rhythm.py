"""A file whose rhythm is set by node Lease renewals has holes far shorter than 20 times its median (Fable FP-5, G550).

Every kubelet renews its node's Lease every 10 s, and the Lease expires after 40 s. In a quiet cluster those renewals
are most of the audit log, so the file's median interval is about 10 s and the rule of G528 (a hole is a silence over
20 times the median) let 190 s of deleted events through. A silence in the whole file is every node's renewal
stopping at once: no node outage does that, only a log with events missing. So where a file carries steady
renewals, a silence longer than four renewal intervals (one Lease duration) is a hole.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from tests.test_containment_evidence_completeness import POLICY, START, _audit, _source
from tests.test_containment_runtime import _event

Doc = dict[str, Any]


def _renewal(node: str, i: int, step: float = 10.0, offset: float = 0.0) -> Doc:
    at = (START + timedelta(seconds=i * step + offset)).isoformat().replace("+00:00", "Z")
    return _event(
        "update",
        "leases",
        node,
        "coordination.k8s.io",
        user=f"system:node:{node}",
        at=at,
        objectRef={
            "resource": "leases",
            "namespace": "kube-node-lease",
            "name": node,
            "apiGroup": "coordination.k8s.io",
        },
    ) | {"auditID": f"lease-{node}-{i}"}


def _quiet(n: int = 180, skip: tuple[int, int] | None = None, nodes: tuple[str, ...] = ("n1",)) -> list[Doc]:
    """A quiet cluster: each node renews every 10 s from 09:59, renewals numbered ``skip`` left out of the log."""
    out = []
    for k, node in enumerate(nodes):
        for i in range(n):
            if skip is not None and skip[0] <= i < skip[1]:
                continue
            out.append(_renewal(node, i, offset=k * 0.3))
    return out


def test_nineteen_deleted_renewals_are_a_hole() -> None:
    report = _audit(_quiet(skip=(60, 79)))
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    (why,) = [r for r in report["runtime"]["reasons"] if "holds no event between" in r]
    assert "Lease" in why
    src = _source(report, "audit-log")
    assert src["state"] == "incomplete" and src["silenceThresholdSeconds"] == 40.0


def test_the_negative_control_steady_renewals_with_nothing_missing_are_no_hole() -> None:
    report = _audit(_quiet(), policy=POLICY)
    assert report["verdict"] == "contained"
    src = _source(report, "audit-log")
    assert src["silences"] == [] and src["silenceThresholdSeconds"] == 40.0


def _without(events: list[Doc], node: str, first: int, last: int) -> list[Doc]:
    def dropped(e: Doc) -> bool:
        return e["auditID"].startswith(f"lease-{node}-") and first <= int(e["auditID"].rsplit("-", 1)[1]) < last

    return [e for e in events if not dropped(e)]


def _marked(node: str, i: int) -> Doc:
    """The node controller marking ``node`` NotReady, as it does once the node's Lease lapses."""
    at = (START + timedelta(seconds=i * 10 + 5)).isoformat().replace("+00:00", "Z")
    return _event(
        "patch", "nodes", node, user="system:serviceaccount:kube-system:node-controller", at=at, sub="status"
    ) | {"auditID": f"mark-{node}-{i}"}


def test_one_node_stopping_while_another_renews_is_no_hole() -> None:
    """A node that went down: its renewals stop, the other node's go on, and the node controller marks it."""
    events = _without(_quiet(nodes=("n1", "n2")), "n1", 60, 120) + [_marked("n1", 64)]
    assert _audit(events, policy=POLICY)["verdict"] == "contained"


def test_one_nodes_renewals_missing_with_no_mark_are_a_hole() -> None:
    """G556 (Grok): every line of a stretch deleted but another node's renewals keeps the file loud. A node really
    down is marked by the node controller; one whose renewals vanish with no mark lost lines."""
    report = _audit(_without(_quiet(nodes=("n1", "n2")), "n1", 60, 66))
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    (why,) = [r for r in report["runtime"]["reasons"] if "holds no renewal of node" in r]
    assert "node n1's Lease" in why and "node controller wrote nothing" in why
    assert _source(report, "audit-log")["state"] == "incomplete"


def test_a_mark_for_another_node_does_not_excuse_this_one() -> None:
    events = _without(_quiet(nodes=("n1", "n2")), "n1", 60, 66) + [_marked("n2", 62)]
    assert _audit(events, policy=POLICY)["verdict"] == "undetermined"


def test_three_missing_renewals_of_one_node_are_under_one_lease_duration() -> None:
    assert _audit(_without(_quiet(nodes=("n1", "n2")), "n1", 60, 63), policy=POLICY)["verdict"] == "contained"


def test_a_whole_file_silence_is_named_once_not_again_per_node() -> None:
    report = _audit(_quiet(skip=(60, 79), nodes=("n1", "n2")))
    assert [r for r in report["runtime"]["reasons"] if "holds no renewal of node" in r] == []
    assert [r for r in report["runtime"]["reasons"] if "holds no event between" in r]


def test_three_missing_renewals_are_under_one_lease_duration() -> None:
    assert _audit(_quiet(skip=(60, 63)), policy=POLICY)["verdict"] == "contained"


def test_a_lease_written_by_someone_else_sets_no_rhythm() -> None:
    """Only a node's own kubelet renewing its own Lease is the clock: anyone else's write to a Lease is not."""
    forged = [e | {"user": {"username": "jane"}} for e in _quiet(skip=(60, 79))]
    report = _audit(forged)
    assert _source(report, "audit-log")["silenceThresholdSeconds"] != 40.0

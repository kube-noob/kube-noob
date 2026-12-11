"""The ledger's first cut is the change that closes the most paths (G504).

One field can be what several proven paths rest on: a ServiceAccount token mounted into the pod is the start of every
right that account holds. Each cut now says how many of the workload's listed paths name the same field (`closes`),
and the cuts come in that order, most first; among equals the order is the one it always was. `closes` counts listed
paths only: it never says the change is enough.
"""

from __future__ import annotations

import copy
from typing import Any

from kube_noob.containment import assess, html, profile
from tests.test_containment_sideways import ALL, BASE, _dep

Doc = dict[str, Any]


def _ledger_of(edges: list[Doc]) -> Doc:
    return assess._ledger(edges, frozenset())


def _edge(n: int, path: str, field: str, state: str = "holds") -> Doc:
    return {"id": f"id{n}", "to": path, "state": state, "source": {"locator": field}, "assumptions": []}


def test_a_field_three_paths_rest_on_comes_before_a_field_one_path_rests_on() -> None:
    edges = [
        _edge(1, "in-pod:capability SYS_ADMIN", "spec.containers[0].securityContext.capabilities"),
        _edge(2, "network:the internet", "spec.volumes[0].hostPath"),
        _edge(3, "node:the node's filesystem", "spec.volumes[0].hostPath"),
        _edge(4, "capability:read secrets", "spec.volumes[0].hostPath"),
    ]
    cut = _ledger_of(edges)["cut"]
    assert [c["field"] for c in cut][:3] == ["spec.volumes[0].hostPath"] * 3
    assert cut[0]["closes"] == 3 and cut[-1]["closes"] == 1


def test_the_negative_control_among_equals_the_order_is_the_one_it_always_was() -> None:
    edges = [
        _edge(1, "network:b", "f3"),
        _edge(2, "capability:a", "f2"),
        _edge(3, "in-pod:z", "f1"),
    ]
    assert [c["path"] for c in _ledger_of(edges)["cut"]] == ["in-pod:z", "capability:a", "network:b"]


def test_the_text_and_the_page_say_how_many_paths_a_change_closes() -> None:
    edges = [_edge(1, "network:a", "spec.hostNetwork"), _edge(2, "node:b", "spec.hostNetwork")]
    led = _ledger_of(edges)
    assert all(c["closes"] == 2 for c in led["cut"])
    page = html._ledger(led)
    assert "closes 2 of these paths" in page
    report = assess.assess_documents(
        copy.deepcopy([_dep("web", {"hostPID": True, "hostNetwork": True}), *BASE]),
        profile.Profile(ALL),
        input_digest="d" * 64,
    )
    assert any("which closes" in line for line in assess.render_text(report)) or all(
        c["closes"] == 1 for w in report["workloads"] for c in w["ledger"]["cut"]
    )

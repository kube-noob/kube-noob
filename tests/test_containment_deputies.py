"""Confused deputies: a custom resource a more powerful controller acts on (G480)."""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob.containment import deputies
from tests.test_containment_sideways import BASE, _dep, _grant, _of, _run

HELD = [_dep("web", {"automountServiceAccountToken": True}), *BASE]
CASES = [(d, r) for d in deputies.DEPUTIES for r in d.resources]


def _web(rules: list[dict[str, Any]], *, cluster: bool = True) -> dict[str, Any]:
    return _of(_run([*HELD, *_grant(rules, cluster=cluster)]))


@pytest.mark.parametrize(("deputy", "resource"), CASES, ids=[f"{d.group}/{r}" for d, r in CASES])
def test_writing_a_deputys_resource_is_named_with_what_closes_it(deputy: deputies.Deputy, resource: str) -> None:
    web = _web([{"apiGroups": [deputy.group], "resources": [resource], "verbs": ["create"]}])
    (named,) = [s for s in web["ledger"]["supply"] if s["path"].startswith("deputy:")]
    assert deputy.does in named["path"] and f"{resource}.{deputy.group}" in named["path"]
    assert deputy.closed_by in named["field"] and deputy.source in named["field"]
    # Undetermined, never proven: the Role does not show that the controller runs. A guardrail of its own may hold.
    assert web["objectives"]["RC-3"] == "undetermined"


def test_reading_it_is_not_writing_it() -> None:
    web = _web([{"apiGroups": ["tekton.dev"], "resources": ["taskruns"], "verbs": ["get", "list", "watch"]}])
    assert web["verdict"] == "contained", web["reasons"]


def test_the_same_word_in_another_group_is_not_the_deputy() -> None:
    web = _web([{"apiGroups": ["example.io"], "resources": ["taskruns"], "verbs": ["create"]}])
    assert web["verdict"] == "undetermined"  # a write nothing explains
    assert not any(s["path"].startswith("deputy:") for s in web["ledger"]["supply"])


def test_a_rolebinding_grants_nothing_on_a_cluster_scoped_deputy() -> None:
    rule = {"apiGroups": ["machineconfiguration.openshift.io"], "resources": ["machineconfigs"], "verbs": ["create"]}
    web = _web([rule], cluster=False)
    assert not any(s["path"].startswith("deputy:") for s in web["ledger"]["supply"])


def test_full_control_is_not_buried_under_controllers_that_may_not_be_there() -> None:
    web = _web([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])
    assert web["verdict"] == "not-contained"
    assert not any(s["path"].startswith("deputy:") for s in web["ledger"]["supply"])


def test_every_row_names_its_source() -> None:
    assert all(d.source.startswith("https://") and d.closed_by and d.does for d in deputies.DEPUTIES)

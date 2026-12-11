"""The text report leads with what to act on (G502).

At a thousand workloads the ones that are not contained used to come in input order, between hundreds that need
nothing. The text report now says how many of each there are, lists the worst first, and folds every contained
workload into one line. Nothing that is not contained is ever folded away, and a report that is worse than all its
workloads says why.
"""

from __future__ import annotations

import copy
from typing import Any

from kube_noob.containment import assess, profile, sensors
from tests.test_containment_sideways import ALL, BASE, _dep

Doc = dict[str, Any]


def _report(docs: list[Doc], **evidence: Any) -> Doc:
    return assess.assess_documents(copy.deepcopy(docs), profile.Profile(ALL), input_digest="d" * 64, **evidence)


def test_the_counts_come_first_and_the_worst_workload_before_the_contained_ones() -> None:
    docs = [_dep("aaa"), _dep("zzz", {"hostPID": True}), _dep("mmm"), *BASE]
    lines = assess.render_text(_report(docs))
    assert lines[1] == "workloads: 1 not-contained, 2 contained"
    opened = next(i for i, line in enumerate(lines) if line.startswith("'Deployment/shop/zzz': not-contained"))
    folded = next(i for i, line in enumerate(lines) if line.startswith("contained: 2 workload(s):"))
    assert opened < folded
    assert not any(line.startswith("'Deployment/shop/aaa': contained") for line in lines)


def test_no_workload_that_is_not_contained_is_ever_folded() -> None:
    docs = [*(_dep(f"w{i:03d}") for i in range(30)), _dep("open", {"hostNetwork": True}), *BASE]
    lines = assess.render_text(_report(docs))
    assert any(line.startswith("'Deployment/shop/open': not-contained") for line in lines)
    assert any(line.startswith("contained: 30 workload(s):") and "and 20 more" in line for line in lines)


def test_a_report_worse_than_all_its_workloads_says_why() -> None:
    report = _report([_dep(), *BASE], sensors=sensors.read(["not a sensor line"]))
    lines = assess.render_text(report)
    assert report["verdict"] == "undetermined"
    assert any("although no workload is" in line for line in lines)


def test_the_negative_control_a_report_as_bad_as_its_worst_workload_needs_no_explanation() -> None:
    lines = assess.render_text(_report([_dep("x", {"hostPID": True}), *BASE]))
    assert not any("although no workload is" in line for line in lines)

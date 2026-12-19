"""The "roll out a new version" walk: the reconcile loop a changed Deployment starts, hop by hop (G554).

No lesson followed a change through the cluster after it was stored. This one does: the Deployment controller is
watching, sees a new pod template, and reconciles -- a new ReplicaSet for the new template, old pods traded for new
ones within maxSurge and maxUnavailable, each old pod stopped by its kubelet. Five hops are rules a manifest
answers (the selector keeps the template, the image is pinned, the new pods are not killed for starting cold, they
say when they are ready, the old ones get time to finish); three are a running cluster's and the walk says so.

Measured before the lesson was written, each rule present and fine, present and violating, absent, and present
beside something unrelated (an object of another kind), so no hop is claimed to hold on a rule that never ran.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.audit.engine import analyze
from kube_noob.cli import main
from kube_noob.learn import mechanism as M

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mechanism" / "rollout"
LESSON = "mech-cp-roll-out-a-new-version"
JUDGED = {
    "the-selector-keeps-its-pods": ("KN-V010",),
    "the-new-image-is-pinned": ("KN-S012",),
    "liveness-is-not-a-hair-trigger": ("KN-C003",),
    "new-pods-say-when-they-are-ready": ("KN-C001",),
    "old-pods-get-time-to-finish": ("KN-C011",),
}
NOT_CHECKED = [
    "the-controller-sees-the-new-template",
    "the-controller-trades-old-pods-for-new",
    "the-kubelet-stops-each-old-pod",
]


def _docs(which: str = "complete") -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all((FIXTURES / which / "bundle.yaml").read_text("utf-8")) if d]


def _changed(edit: Any) -> list[dict[str, Any]]:
    docs = copy.deepcopy(_docs())
    edit(docs[0])
    return docs


def _pod(d: dict[str, Any]) -> dict[str, Any]:
    spec: dict[str, Any] = d["spec"]["template"]["spec"]
    return spec


def _container(d: dict[str, Any]) -> dict[str, Any]:
    first: dict[str, Any] = _pod(d)["containers"][0]
    return first


UNRELATED = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "web-config", "namespace": "shop"}}


def _did(rule: str, docs: list[dict[str, Any]]) -> str:
    report = analyze(yaml.safe_dump_all(docs), "kubernetes", None, partial_bundle=False).as_dict()
    if any(f["ruleId"] == rule for f in report["findings"]):
        return "fires"
    return "abstains" if rule in (report.get("notEvaluated") or {}) else "silent"


@pytest.mark.parametrize(
    ("rule", "docs", "expected"),
    [
        # The selector hop: a selector that no longer matches the template it rolls out.
        ("KN-V010", _docs(), "silent"),
        ("KN-V010", _changed(lambda d: d["spec"]["selector"].update(matchLabels={"app": "web-v2"})), "fires"),
        ("KN-V010", [UNRELATED], "abstains"),
        ("KN-V010", [*_docs(), UNRELATED], "silent"),
        # The image hop: a version tag is not a pin, and the walk reads the INFO finding the audit hides by default.
        ("KN-S012", _docs(), "silent"),
        ("KN-S012", _docs("broken"), "fires"),
        ("KN-S012", _changed(lambda d: _container(d).update(image="registry.example.com/web:latest")), "fires"),
        ("KN-S012", [UNRELATED], "abstains"),
        ("KN-S012", [*_docs(), UNRELATED], "silent"),
        # The cold-start hop: no liveness probe is KN-C002's question, not this one's, so it stays silent.
        ("KN-C003", _docs(), "silent"),
        ("KN-C003", _docs("broken"), "fires"),
        ("KN-C003", _changed(lambda d: _container(d).pop("livenessProbe")), "silent"),
        ("KN-C003", [UNRELATED], "abstains"),
        ("KN-C003", [*_docs(), UNRELATED], "silent"),
        # The readiness hop.
        ("KN-C001", _docs(), "silent"),
        ("KN-C001", _changed(lambda d: _container(d).pop("readinessProbe")), "fires"),
        ("KN-C001", [UNRELATED], "abstains"),
        ("KN-C001", [*_docs(), UNRELATED], "silent"),
        # The old pods' hop: unset is the 30 s default, 0 is the kill.
        ("KN-C011", _docs(), "silent"),
        ("KN-C011", _docs("broken"), "fires"),
        ("KN-C011", _changed(lambda d: _pod(d).pop("terminationGracePeriodSeconds")), "silent"),
        ("KN-C011", [UNRELATED], "abstains"),
        ("KN-C011", [*_docs(), UNRELATED], "silent"),
    ],
)
def test_the_measurement_table(rule: str, docs: list[dict[str, Any]], expected: str) -> None:
    assert _did(rule, docs) == expected


def test_the_lesson_is_the_path_these_tests_describe() -> None:
    steps = M.lessons()[LESSON]["steps"]
    assert {s["id"]: tuple(s["rules"]) for s in steps if s.get("observable", True)} == JUDGED
    assert [s["id"] for s in steps if s.get("observable") is False] == NOT_CHECKED
    assert all(len(s["short"]) <= 24 for s in steps)


@pytest.mark.parametrize(("which", "code"), [("complete", 0), ("broken", 1)])
def test_the_walk_reaches_its_verdict_and_never_counts_what_it_did_not_check(
    which: str, code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--format", "json", "learn", "mechanism", LESSON, "-f", str(FIXTURES / which)]) == code
    doc = json.loads(capsys.readouterr().out)
    verdicts = {s["step"]: s["verdict"] for s in doc["steps"]}
    assert all(verdicts[h] == M.NOT_OBSERVABLE for h in NOT_CHECKED)
    assert doc["counts"] == {"declared": 8, "judged": 5, "notObservable": 3, "notReached": 0}
    broken = {h for h in JUDGED if verdicts[h] == M.FAILS}
    assert broken == (
        set()
        if which == "complete"
        else {"the-new-image-is-pinned", "liveness-is-not-a-hair-trigger", "old-pods-get-time-to-finish"}
    )


def test_a_namespace_with_no_deployment_stops_the_walk_instead_of_passing_it() -> None:
    report = analyze(yaml.safe_dump_all([UNRELATED]), "kubernetes", None, partial_bundle=False).as_dict()
    walked = M.walk(M.lessons()[LESSON], report)
    assert walked["verdict"] == "stopped"
    assert walked["exitCode"] == 5
    assert walked["stoppedAt"] == "the-selector-keeps-its-pods"


def test_one_file_walks_to_the_same_answer_as_its_directory(capsys: pytest.CaptureFixture[str]) -> None:
    """Every rule on this path reads the Deployment in front of it, and none fires on something absent, so the
    fragment/whole-namespace distinction (G408) changes nothing here. Measured, not assumed."""
    for which, code in (("complete", 0), ("broken", 1)):
        as_dir = main(["--format", "json", "learn", "mechanism", LESSON, "-f", str(FIXTURES / which)])
        whole = json.loads(capsys.readouterr().out)
        as_file = main(["--format", "json", "learn", "mechanism", LESSON, "-f", str(FIXTURES / which / "bundle.yaml")])
        part = json.loads(capsys.readouterr().out)
        assert as_dir == as_file == code
        assert [s["verdict"] for s in whole["steps"]] == [s["verdict"] for s in part["steps"]]


def test_a_rollout_that_also_breaks_its_selector_is_broken_at_the_first_hop() -> None:
    docs = _changed(lambda d: d["spec"]["selector"].update(matchLabels={"app": "web-v2"}))
    report = analyze(yaml.safe_dump_all(docs), "kubernetes", None, partial_bundle=False).as_dict()
    walked = M.walk(M.lessons()[LESSON], report)
    assert walked["verdict"] == "broken"
    assert walked["steps"][0]["verdict"] == M.FAILS
    assert [f["ruleId"] for f in walked["steps"][0]["findings"]] == ["KN-V010"]


def _as_kind(kind: str) -> list[dict[str, Any]]:
    """The complete bundle's workload as another kind: a Pod gets the template's spec, the others keep the template."""
    d = copy.deepcopy(_docs()[0])
    if kind == "Pod":
        return [{"apiVersion": "v1", "kind": "Pod", "metadata": d["metadata"], "spec": _pod(d)}]
    d["kind"] = kind
    d["spec"].pop("strategy", None)
    d["spec"].pop("progressDeadlineSeconds", None)
    if kind == "DaemonSet":
        d["spec"].pop("replicas", None)
    if kind == "StatefulSet":
        d["spec"]["serviceName"] = "web"
        d["spec"]["updateStrategy"] = {"type": "OnDelete"}
    return [d]


@pytest.mark.parametrize("kind", ["Pod", "StatefulSet", "DaemonSet"])
def test_a_workload_that_is_not_a_deployment_stops_the_walk(kind: str) -> None:
    """Every observable hop `needs` a Deployment, so a StatefulSet rolled out OnDelete, a DaemonSet or a bare Pod is not
    walked as if it were one. Each of these walked `complete` at exit 0 with `reads:` in place of `needs:` (G554
    review), and no other test told the two apart."""
    report = analyze(yaml.safe_dump_all(_as_kind(kind)), "kubernetes", None, partial_bundle=False).as_dict()
    walked = M.walk(M.lessons()[LESSON], report)
    assert (walked["verdict"], walked["exitCode"], walked["stoppedAt"]) == ("stopped", 5, "the-selector-keeps-its-pods")

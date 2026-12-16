"""The "one pod steps up" walk: what its hops rest on, and the one it hands to `posture contain` (G511).

Privilege step-up, as a lesson: somebody is inside one pod; can they get more than the pod was given? Five hops are
rules a manifest answers -- escalation inside the container, capabilities, the container being the node, the token,
and a role that may escalate. One is not, and the walk says so rather than holding it: what happened in the pod while
it ran, which `posture contain --evidence` reads. This file also holds the lesson's second key point, run: a grant
KN-S017 does not read (minting tokens) is one `posture contain` does.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.audit.engine import analyze
from kube_noob.cli import main
from kube_noob.containment import assess, profile
from kube_noob.learn import mechanism as M

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mechanism" / "stepup"
LESSON = "mech-sec-a-pod-steps-up"
JUDGED = {
    "the-container-cannot-gain-privileges": ("KN-S002",),
    "no-capability-is-added": ("KN-S005", "KN-S006"),
    "the-container-is-not-the-node": ("KN-S001", "KN-S009", "KN-S010"),
    "the-pod-carries-no-identity": ("KN-S014",),
    "no-role-escalates": ("KN-S017",),
}
NOT_CHECKED = ["nothing-was-done-with-it-since"]


def _docs(which: str = "complete") -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all((FIXTURES / which / "bundle.yaml").read_text("utf-8")) if d]


def _without(*kinds: str) -> list[dict[str, Any]]:
    return [d for d in _docs() if d["kind"] not in kinds]


def _container(**sc: Any) -> list[dict[str, Any]]:
    docs = _docs()
    docs[1]["spec"]["template"]["spec"]["containers"][0]["securityContext"].update(sc)
    return docs


def _did(rule: str, docs: list[dict[str, Any]]) -> str:
    report = analyze(yaml.safe_dump_all(docs), "kubernetes", None, partial_bundle=False).as_dict()
    if any(f["ruleId"] == rule for f in report["findings"]):
        return "fires"
    return "abstains" if rule in (report.get("notEvaluated") or {}) else "silent"


@pytest.mark.parametrize(
    ("rule", "docs", "expected"),
    [
        ("KN-S002", _docs(), "silent"),
        ("KN-S002", _container(allowPrivilegeEscalation=True), "fires"),
        ("KN-S002", _without("Deployment"), "abstains"),
        ("KN-S005", _docs(), "silent"),
        ("KN-S005", _container(capabilities={"drop": ["ALL"], "add": ["SYS_ADMIN"]}), "fires"),
        ("KN-S005", _without("Deployment"), "abstains"),
        ("KN-S006", _docs(), "silent"),
        ("KN-S006", _container(capabilities={}), "fires"),
        ("KN-S001", _container(privileged=True), "fires"),
        ("KN-S014", _docs(), "silent"),
        ("KN-S017", _docs(), "silent"),
        ("KN-S017", _docs("broken"), "fires"),
        ("KN-S017", _without("Role"), "abstains"),
    ],
)
def test_the_measurement_table(rule: str, docs: list[dict[str, Any]], expected: str) -> None:
    assert _did(rule, docs) == expected


def test_the_lesson_is_the_path_these_tests_describe() -> None:
    steps = M.lessons()[LESSON]["steps"]
    assert {s["id"]: tuple(s["rules"]) for s in steps if s.get("observable", True)} == JUDGED
    assert [s["id"] for s in steps if s.get("observable") is False] == NOT_CHECKED


@pytest.mark.parametrize(("which", "code"), [("complete", 0), ("broken", 1)])
def test_the_walk_reaches_its_verdict_and_never_counts_what_it_did_not_check(
    which: str, code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--format", "json", "learn", "mechanism", LESSON, "-f", str(FIXTURES / which)]) == code
    doc = json.loads(capsys.readouterr().out)
    verdicts = {s["step"]: s["verdict"] for s in doc["steps"]}
    assert all(verdicts[h] == M.NOT_OBSERVABLE for h in NOT_CHECKED)
    assert doc["counts"] == {"declared": 6, "judged": 5, "notObservable": 1, "notReached": 0}
    broken = {h for h in JUDGED if verdicts[h] == M.FAILS}
    assert broken == (
        set()
        if which == "complete"
        else {"the-container-cannot-gain-privileges", "no-capability-is-added", "no-role-escalates"}
    )


@pytest.mark.parametrize("kind", ["Deployment", "ServiceAccount", "Role"])
def test_an_object_that_is_not_there_stops_the_walk_instead_of_passing_it(kind: str) -> None:
    report = analyze(yaml.safe_dump_all(_without(kind)), "kubernetes", None, partial_bundle=False).as_dict()
    assert M.walk(M.lessons()[LESSON], report)["verdict"] == "stopped"


def test_posture_contain_reads_the_grant_the_walk_says_kube_noob_s017_does_not() -> None:
    """The lesson's second key point, run: a role that may only mint tokens, and `posture contain` calls the
    identity it yields a way out (RC-3). The name is what the lesson said until G534, when KN-S017 began to list
    `create` on `serviceaccounts/token` too, so the walk's role hop now fails on it; G511 cites the test by this
    name. The negative control is the role as shipped in ../complete, which yields nothing."""
    minting = _docs()
    minting[2]["rules"] = [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}]
    minting[1]["spec"]["template"]["spec"]["automountServiceAccountToken"] = True
    assert _did("KN-S017", minting) == "fires"
    accepted = profile.Profile(frozenset({"rbac-input-complete"}))
    rc3 = assess.assess_documents(minting, accepted, input_digest="d" * 64)["workloads"][0]["objectives"]["RC-3"]
    assert rc3 == "not-contained"
    control = _docs()
    control[1]["spec"]["template"]["spec"]["automountServiceAccountToken"] = True
    rc3 = assess.assess_documents(control, accepted, input_digest="d" * 64)["workloads"][0]["objectives"]["RC-3"]
    assert rc3 != "not-contained"

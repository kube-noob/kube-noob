"""The "one pod is a foothold" walk: what its hops rest on, and the two it hands to `posture contain` (G481).

Lateral movement, as a lesson: somebody is inside one pod; where can they go? Four hops are rules a manifest answers.
Two are not, and the walk says so rather than holding them -- which pods this one may call, and what happened after the
review. This file also holds that the command those hops name really answers them on the lesson's own bundle.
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

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mechanism" / "foothold"
LESSON = "mech-sec-one-pod-is-a-foothold"
JUDGED = {
    "the-pod-cannot-take-its-node": ("KN-S001", "KN-S009", "KN-S010"),
    "the-pod-carries-no-identity": ("KN-S014",),
    "no-role-opens-another-pod": ("KN-S017",),
    "the-network-is-not-flat": ("KN-N001",),
}
NOT_CHECKED = ["the-pods-it-may-call-are-contained-too", "nobody-has-been-inside-since"]


def _docs(which: str = "complete") -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all((FIXTURES / which / "bundle.yaml").read_text("utf-8")) if d]


def _without(*kinds: str) -> list[dict[str, Any]]:
    return [d for d in _docs() if d["kind"] not in kinds]


def _web(**spec: Any) -> list[dict[str, Any]]:
    docs = _docs()
    docs[1]["spec"]["template"]["spec"].update(spec)
    return docs


def _did(rule: str, docs: list[dict[str, Any]]) -> str:
    report = analyze(yaml.safe_dump_all(docs), "kubernetes", None, partial_bundle=False).as_dict()
    if any(f["ruleId"] == rule for f in report["findings"]):
        return "fires"
    return "abstains" if rule in (report.get("notEvaluated") or {}) else "silent"


PRIVILEGED = [{"name": "web", "image": "ghcr.io/acme/web:1.4.2", "securityContext": {"privileged": True}}]


@pytest.mark.parametrize(
    ("rule", "docs", "expected"),
    [
        ("KN-S001", _docs(), "silent"),
        ("KN-S001", _web(containers=PRIVILEGED), "fires"),
        ("KN-S001", _without("Deployment"), "abstains"),
        ("KN-S009", _docs(), "silent"),
        ("KN-S009", _web(hostPID=True), "fires"),
        ("KN-S009", _without("Deployment"), "abstains"),
        ("KN-S010", _docs(), "silent"),
        ("KN-S010", _web(volumes=[{"name": "h", "hostPath": {"path": "/"}}]), "fires"),
        ("KN-S010", _without("Deployment"), "abstains"),
        ("KN-S014", _docs(), "silent"),
        ("KN-S014", _web(automountServiceAccountToken=True), "fires"),
        ("KN-S014", _without("Deployment"), "abstains"),
        ("KN-S017", _docs(), "silent"),
        ("KN-S017", _docs("broken"), "fires"),
        ("KN-S017", _without("Role"), "abstains"),
        ("KN-N001", _docs(), "silent"),
        ("KN-N001", _without("NetworkPolicy"), "fires"),
        ("KN-N001", _without("Deployment"), "abstains"),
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
    assert doc["counts"] == {"declared": 6, "judged": 4, "notObservable": 2, "notReached": 0}
    broken = {h for h in JUDGED if verdicts[h] == M.FAILS}
    assert broken == (set() if which == "complete" else {"the-pod-cannot-take-its-node", "no-role-opens-another-pod"})


@pytest.mark.parametrize("kind", ["Deployment", "ServiceAccount", "Role"])
def test_an_object_that_is_not_there_stops_the_walk_instead_of_passing_it(kind: str) -> None:
    report = analyze(yaml.safe_dump_all(_without(kind)), "kubernetes", None, partial_bundle=False).as_dict()
    assert M.walk(M.lessons()[LESSON], report)["verdict"] == "stopped"


def _peer(docs: list[dict[str, Any]]) -> list[str]:
    report = assess.assess_documents(docs, profile.Profile(frozenset(profile.KNOWN_ASSUMPTIONS)), input_digest="d" * 64)
    (web,) = [w for w in report["workloads"] if w["workload"] == "Deployment/shop/web"]
    return [a for a in web["ledger"]["accept"] if a.endswith("Deployment/shop/db")]


def test_posture_contain_answers_the_hop_the_walk_hands_it() -> None:
    """The lesson's second key point, run: one field of `db` changes `web`'s ledger, and `web` did not change. (Both
    are undetermined on this bundle alone -- it names no node and no API server -- so the ledger is compared.)"""
    docs = [*_docs(), *NODE_AND_API]
    assert _peer(docs) == []
    docs[2]["spec"]["template"]["spec"]["hostPID"] = True
    assert docs[2]["metadata"]["name"] == "db"
    assert _peer(docs) == ["inside-the-boundary:Deployment/shop/db"]


NODE_AND_API: list[dict[str, Any]] = [
    {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "n1"},
        "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1.5"}]},
    },
    {
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": "kubernetes", "namespace": "default"},
        "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
    },
]

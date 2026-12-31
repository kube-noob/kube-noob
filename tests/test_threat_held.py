# ruff: noqa: E501 -- packets, manifests and what a node prints are clearer on one line
"""`vuln threat --evidence` (G707): a quiet source never makes a threat smaller."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import held, threat

SHOP = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec: {selector: {matchLabels: {app: web}}, template: {metadata: {labels: {app: web}}, spec: {serviceAccountName: web, containers: [{name: web, image: web}]}}}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: shop}
spec: {serviceName: db, selector: {matchLabels: {app: db}}, template: {metadata: {labels: {app: db}}, spec: {automountServiceAccountToken: false, containers: [{name: db, image: "redis:7", ports: [{containerPort: 6379}]}]}}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db, namespace: shop}
spec: {podSelector: {matchLabels: {app: db}}, policyTypes: [Ingress], ingress: [{from: [{podSelector: {matchLabels: {app: web}}}]}]}
"""


def packets(*findings: dict[str, Any], asked: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "command": "posture packets",
        "captures": [{"from": "a", "to": "b"}],
        "findings": list(findings),
        "asked": asked or {},
    }


DENIED = {"id": "1", "level": "critical", "what": "a connection that the NetworkPolicies deny was made", "from": "pod x/y-0", "to": "pod shop/db-0:6379"}  # fmt: skip


def model(*reports: dict[str, Any]) -> dict[str, Any]:
    m = threat.model(SHOP)
    held.hold(m, [(f"{i}.json", json.dumps(r)) for i, r in enumerate(reports)])
    return m


def words(m: dict[str, Any]) -> dict[str, str]:
    return {t["id"]: t["seen"]["word"] for a in m["applications"] for t in a["threats"]}


def test_nothing_given_is_not_looked_at_and_never_safe() -> None:
    m = model(packets())
    w = words(m)
    assert w["TM-I01 StatefulSet/shop/db"] == "not looked at" and w["TM-D01 StatefulSet/shop/db"] == "a setting"
    assert held.exit_code(m) == 5


def test_a_control_on_paper_that_packets_went_past() -> None:
    m = model(packets(DENIED))
    assert words(m)["TM-I01 StatefulSet/shop/db"] == "contradicted" and held.exit_code(m) == 1
    assert "went past a control" in held.text(m)


def test_watched_is_said_with_its_time_and_changes_no_status() -> None:
    before = {t["id"]: t["status"] for a in threat.model(SHOP)["applications"] for t in a["threats"]}
    m = model(packets(asked={"pod shop/db-0": {"allowed": 3}}))
    t = next(t for a in m["applications"] for t in a["threats"] if t["id"] == "TM-I01 StatefulSet/shop/db")
    assert t["seen"]["word"] == "watched" and t["seen"]["facts"][0]["during"] == "a to b"
    assert {t["id"]: t["status"] for a in m["applications"] for t in a["threats"]} == before


@pytest.mark.parametrize(
    ("ref", "seen", "want"),
    [
        ("Deployment/shop/web", "shop/web-7d9f8b6c5d-x2bcd", True),
        ("Deployment/shop/web", "shop/web-api-7d9f8b6c5d-x2bcd", False),
        ("DaemonSet/shop/web", "shop/web-x2bcd", True),
        ("DaemonSet/shop/web", "shop/web-api-x2bcd", False),
        ("StatefulSet/shop/db", "shop/db-12", True),
        ("StatefulSet/shop/db", "other/db-0", False),
        ("Pod/shop/a", "shop/a-0", False),
        ("Deployment/shop/web", "shop/web", True),
    ],
)
def test_a_pod_is_of_a_workload_only_by_the_form_of_its_name(ref: str, seen: str, want: bool) -> None:
    assert held._is(ref, seen) is want


def test_an_attack_that_no_threat_is_about_still_counts() -> None:
    found = {"id": "9", "level": "high", "what": "memory that can run comes from no file", "workload": "shop/db"}
    m = model({"command": "posture threads", "findings": [found], "looked": {}})
    assert m["evidence"]["inNoThreat"][0]["word"] == "happened" and held.exit_code(m) == 1


def test_rules_that_were_shown_to_fire_are_said_beside_the_threat() -> None:
    rec = {"recordedOn": {}, "attacks": [{"id": "tok", "techniques": ["T1528"], "seenBy": ["R"]}, {"id": "blind", "techniques": ["T1528"], "seenBy": []}]}  # fmt: skip
    m = model(rec)
    t = next(t for a in m["applications"] for t in a["threats"] if t["threat"] == "TM-S02")
    assert t["seen"]["detection"] == {"recordings": 2, "rules": ["R"], "notSeen": ["blind"]}
    assert t["seen"]["word"] == "not looked at"  # that a rule works is not that somebody looked


def test_the_command_and_a_file_that_is_something_else(tmp_path: Path) -> None:
    (tmp_path / "m.yaml").write_text(SHOP)
    (tmp_path / "p.json").write_text(json.dumps(packets(DENIED)))
    (tmp_path / "x.json").write_text("{}")
    run = ["vuln", "threat", "-f", str(tmp_path / "m.yaml")]
    assert main(run) == 0
    assert main([*run, "--evidence", str(tmp_path / "p.json")]) == 1
    assert main([*run, "--evidence", str(tmp_path / "x.json")]) == 2


def test_a_file_with_the_wrong_kinds_in_it_is_no_crash() -> None:
    for bad in ([["T1"]], {"a": 1}, 7, None, [None, "T1190"]):
        m = model({"recordedOn": "x", "attacks": [{"id": "a", "techniques": bad, "seenBy": bad}]})
        assert m["evidence"]["counts"]["happened"] == 0

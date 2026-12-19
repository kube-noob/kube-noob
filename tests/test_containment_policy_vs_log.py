"""The `--audit-policy` given must be the one that wrote the log (Fable FP-7, G552).

What the log leaves out is read from the policy: a policy that writes every exec makes a log with no exec mean that
nobody ran one. The policy is a file the reviewer is handed. One that is not the cluster's (an older copy, a
template, a hopeful one) makes the same quiet log say more than it can. The log itself records the level and stage
each request was written at, so a policy that would not have written it, or at another level, is not the one that
did; what is absent is then read from nothing, and the review is undetermined.
"""

from __future__ import annotations

import copy
import json
from datetime import timedelta
from typing import Any

from kube_noob.containment import assess, auditpolicy, profile, runtime
from tests.test_containment_evidence_completeness import START, T0, _source
from tests.test_containment_runtime import ALL, _event
from tests.test_containment_sideways import BASE, _dep

Doc = dict[str, Any]
CATCH_ALL: Doc = {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": [{"level": "Metadata"}]}


def _policy(*rules: Doc, **top: Any) -> Doc:
    return {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": list(rules), **top}


def _log(extra: list[Doc] | None = None, n: int = 400) -> list[Doc]:
    out = []
    for i in range(n):
        at = (START + timedelta(seconds=2 * i)).isoformat().replace("+00:00", "Z")
        out.append(_event("get", "configmaps", "x", at=at) | {"auditID": f"e{i}"})
    return out + (extra or [])


def _assess(events: list[Doc], policy: Doc) -> Doc:
    log = runtime.read([json.dumps(e) for e in events], since=T0)
    auditpolicy.apply(auditpolicy.parse(policy), log)
    return assess.assess_documents(copy.deepcopy([_dep(), *BASE]), profile.Profile(ALL), input_digest="d" * 64, log=log)


def _contradictions(report: Doc) -> list[str]:
    return [r for r in report["runtime"]["reasons"] if "is not the one that wrote the log" in r]


AT = "2026-12-08T10:05:00Z"


def test_the_negative_control_a_log_the_policy_could_have_written_is_contained() -> None:
    report = _assess(_log(), CATCH_ALL)
    assert report["verdict"] == "contained" and _contradictions(report) == []


def test_a_request_the_policy_writes_nothing_for_says_the_policy_is_not_the_clusters() -> None:
    policy = _policy(
        {"level": "None", "resources": [{"group": "", "resources": ["configmaps"]}]}, {"level": "Metadata"}
    )
    report = _assess(_log(), policy)
    assert report["verdict"] == "undetermined"
    (why,) = _contradictions(report)
    assert "rule 0 writes nothing" in why and "400 line(s)" in why and "get configmaps by jane" in why
    assert _source(report, "audit-log")["state"] != "noGapFound"


def test_a_request_at_another_level_than_the_policy_gives_it() -> None:
    policy = _policy({"level": "RequestResponse", "resources": [{"group": "", "resources": ["configmaps"]}]})
    (why,) = _contradictions(_assess(_log(), policy))
    assert "writes it at RequestResponse, and the log holds it at Metadata" in why


def test_a_stage_the_policy_leaves_out() -> None:
    received = _event("get", "configmaps", "x", at=AT) | {"auditID": "r1", "stage": "RequestReceived"}
    (why,) = _contradictions(_assess(_log([received]), _policy({"level": "Metadata"}, omitStages=["RequestReceived"])))
    assert "leaves out the RequestReceived stage" in why and "1 line(s)" in why


def test_rules_are_read_for_one_request_in_order_users_groups_and_names() -> None:
    """The first matching rule decides, as upstream: nodes' requests are not written, a named lease is, the rest are."""
    policy = _policy(
        {"level": "None", "userGroups": ["system:nodes"]},
        {
            "level": "Request",
            "resources": [{"group": "coordination.k8s.io", "resources": ["leases"], "resourceNames": ["lock"]}],
        },
        {"level": "Metadata"},
    )
    lease = _event("update", "leases", "lock", "coordination.k8s.io", at=AT) | {"auditID": "l1", "level": "Request"}
    other = _event("update", "leases", "other", "coordination.k8s.io", at=AT) | {"auditID": "l2"}
    assert _contradictions(_assess(_log([lease, other]), policy)) == []
    node = _event("get", "nodes", "n1", user="system:node:n1", at=AT) | {"auditID": "n1"}
    node["user"]["groups"] = ["system:nodes", "system:authenticated"]
    (why,) = _contradictions(_assess(_log([node]), policy))
    assert "rule 0 writes nothing" in why and "system:node:n1" in why


def test_subresource_wildcards_match_as_upstream() -> None:
    policy = _policy(
        {"level": "RequestResponse", "resources": [{"group": "", "resources": ["*/exec", "pods/*"]}]},
        {"level": "Metadata"},
    )
    exec_ = _event("create", "pods", "web-1", sub="exec", at=AT) | {"auditID": "x1", "level": "RequestResponse"}
    log_ = _event("get", "pods", "web-1", sub="log", at=AT) | {"auditID": "x2", "level": "RequestResponse"}
    assert _contradictions(_assess(_log([exec_, log_]), policy)) == []


def test_an_impersonated_request_is_matched_as_the_user_who_authenticated() -> None:
    policy = _policy({"level": "None", "users": ["jane"]}, {"level": "Metadata"})
    asked = _event("get", "secrets", "s", user="admin", at=AT) | {
        "auditID": "i1",
        "impersonatedUser": {"username": "jane"},
    }
    report = _assess([e | {"user": {"username": "bob"}} for e in _log()] + [asked], policy)
    assert _contradictions(report) == []

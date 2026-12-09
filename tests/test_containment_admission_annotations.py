"""What admission wrote about an object it let through, read from the audit log (G498).

The API server's audit log carries admission's own verdict on each request as annotations: Pod Security's
`pod-security.kubernetes.io/audit-violations` (the pod would violate the namespace's audit level), its
`pod-security.kubernetes.io/exempt` (the request was not checked at all, and on which dimension), and
`validation.policy.admission.k8s.io/validation_failure` (a ValidatingAdmissionPolicy failed, and its binding only
audited or warned). The rules this file holds:

- **A Pod Security violation on a reviewed workload's pod, or its own template, is RC-1 failing.** Any level's
  violation is a restricted violation (restricted includes baseline), so the pod that runs is not the one reviewed.
- **An exemption, or a policy that failed and let the request in, is no guardrail at all:** RC-1 is undetermined.
- **Nothing here improves a verdict.** A pod admitted with no annotation is not evidence it was checked: the namespace
  may audit at `privileged`, which writes none.
- **A pod admitted before it had a name** (a controller's generateName) cannot be placed: it is listed by namespace
  and changes no verdict; its workload's own writes carry the same annotation for its template.

Annotation keys and value shapes: https://kubernetes.io/docs/reference/labels-annotations-taints/audit-annotations/
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.test_containment_runtime import NS, QUIET, _event, _run, _web

Doc = dict[str, Any]
RS = "system:serviceaccount:kube-system:replicaset-controller"
POD = "web-5d8f-x7k2q"
VIOLATION = (
    'would violate PodSecurity "restricted:latest": allowPrivilegeEscalation != false (container "a" must set '
    "securityContext.allowPrivilegeEscalation=false)"
)
VAP = json.dumps(
    [
        {
            "message": "image must be signed",
            "policy": "require-signed-images",
            "binding": "require-signed-images-audit",
            "expressionIndex": "0",
            "validationActions": ["Audit"],
        }
    ]
)


def _admitted(notes: dict[str, str], name: str = POD, resource: str = "pods", user: str = RS, **over: Any) -> Doc:
    event = _event("create", resource, name, user=user, **over)
    event["annotations"] = {**event["annotations"], **notes}
    return event


def test_the_negative_control_a_pod_admitted_with_no_annotation_changes_nothing() -> None:
    report = _run([_admitted({})])
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["runtime"]["admitted"] == [] and report["runtime"]["admittedUnplaced"] == []


def test_a_pod_security_violation_on_a_reviewed_workloads_pod_is_rc1_failing() -> None:
    report = _run([_admitted({"pod-security.kubernetes.io/audit-violations": VIOLATION})])
    web = _web(report)
    assert web["verdict"] == "not-contained" and web["objectives"]["RC-1"] == "not-contained"
    assert any("would violate Pod Security" in c["path"] for c in web["ledger"]["cut"]), web["ledger"]
    (entry,) = report["runtime"]["admitted"]
    assert entry["what"] == f"pods {NS}/{POD}"


def test_a_violation_on_the_workloads_own_template_is_rc1_failing() -> None:
    event = _admitted(
        {"pod-security.kubernetes.io/audit-violations": VIOLATION}, name="web", resource="deployments", group="apps"
    )
    event["verb"] = "update"
    assert _web(_run([event]))["objectives"]["RC-1"] == "not-contained"


@pytest.mark.parametrize(
    "notes",
    [
        {"pod-security.kubernetes.io/exempt": "namespace"},
        {"pod-security.kubernetes.io/exempt": "runtimeClass"},
        {"validation.policy.admission.k8s.io/validation_failure": VAP},
        {"validation.policy.admission.k8s.io/validation_failure": "not json"},
        {"validation.policy.admission.k8s.io/validation_failure": "[]"},
    ],
    ids=["exempt-namespace", "exempt-runtimeclass", "vap-audit", "vap-unreadable", "vap-empty"],
)
def test_a_pod_no_guardrail_checked_leaves_its_workload_undetermined(notes: dict[str, str]) -> None:
    web = _web(_run([_admitted(notes)]))
    assert web["verdict"] == "undetermined" and web["objectives"]["RC-1"] == "undetermined"


def test_a_policy_that_denied_is_not_a_policy_that_let_it_in() -> None:
    denied = json.dumps([{"policy": "p", "validationActions": ["Deny", "Audit"]}])
    report = _run([_admitted({"validation.policy.admission.k8s.io/validation_failure": denied})])
    assert report["verdict"] == "contained" and report["runtime"]["admitted"] == []


@pytest.mark.parametrize("code", [400, 403, 422])
def test_a_refused_request_admitted_nothing(code: int) -> None:
    event = _admitted({"pod-security.kubernetes.io/audit-violations": VIOLATION}, code=code)
    assert _run([event])["verdict"] == "contained"


def test_a_pod_admitted_before_it_had_a_name_is_listed_and_places_nowhere() -> None:
    report = _run([_admitted({"pod-security.kubernetes.io/audit-violations": VIOLATION}, name="")])
    assert report["verdict"] == "contained"
    assert report["runtime"]["admittedUnplaced"] == [NS]


def test_another_workloads_pod_leaves_this_one_alone() -> None:
    report = _run([_admitted({"pod-security.kubernetes.io/audit-violations": VIOLATION}, name="api-6c4d-z9z9z")])
    assert _web(report)["verdict"] == "contained"


def test_a_violation_from_before_the_review_is_already_in_it() -> None:
    early = _admitted({"pod-security.kubernetes.io/audit-violations": VIOLATION}, at="2026-12-08T09:59:30Z")
    assert _run([early, QUIET])["verdict"] == "contained"


def test_the_text_and_the_page_show_what_admission_let_in() -> None:
    from kube_noob.containment import assess, html

    report = _run([_admitted({"pod-security.kubernetes.io/audit-violations": VIOLATION})])
    assert any(line.strip().startswith("admitted:") for line in assess.render_text(report))
    assert "Admitted against Pod Security or a policy" in html.render_html(report)

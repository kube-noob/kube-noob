"""Two more writes that change who may act in the cluster, read from the audit log (G491, red team fable1).

- An approved CertificateSigningRequest is a new client identity, with whatever name and groups it asked for; a
  metadata-level log does not show which signer or subject. The controllers that approve kubelets' own certificates
  are the negative control.
- An APIService routes a whole API group to a service of its choosing, which then answers, and may write, for every
  request of that group: an admission-like control over what the review read.

Each read contained, exit 0, before.
"""

from __future__ import annotations

import pytest

from tests.test_containment_runtime import QUIET, _event, _run, _web


def _approve(user: str, code: int = 200) -> dict[str, object]:
    return _event(
        "update", "certificatesigningrequests", "csr-x7", "certificates.k8s.io", sub="approval", user=user, code=code
    ) | {
        "objectRef": {
            "resource": "certificatesigningrequests",
            "name": "csr-x7",
            "apiGroup": "certificates.k8s.io",
            "subresource": "approval",
        }
    }


def test_a_certificate_approved_by_a_person_is_a_new_identity() -> None:
    report = _run([_approve("jane"), QUIET])
    web = _web(report)
    assert web["objectives"]["RC-3"] == "undetermined"
    assert report["verdict"] == "undetermined"


@pytest.mark.parametrize(
    "user",
    [
        "system:kube-controller-manager",
        "system:serviceaccount:kube-system:certificate-controller",
        "system:serviceaccount:openshift-cluster-machine-approver:machine-approver-sa",
    ],
)
def test_the_negative_control_the_controllers_that_approve_kubelet_certificates(user: str) -> None:
    assert _run([_approve(user), QUIET])["verdict"] == "contained"


def test_a_refused_approval_changes_nothing() -> None:
    assert _run([_approve("jane", code=403), QUIET])["verdict"] == "contained"


@pytest.mark.parametrize("verb", ["create", "update", "patch", "delete"])
def test_an_apiservice_written_takes_the_admission_objective_away(verb: str) -> None:
    write = _event(verb, "apiservices", "v1beta1.metrics.k8s.io", "apiregistration.k8s.io") | {
        "objectRef": {"resource": "apiservices", "name": "v1beta1.metrics.k8s.io", "apiGroup": "apiregistration.k8s.io"}
    }
    assert _web(_run([write, QUIET]))["objectives"]["RC-5"] == "undetermined"


def test_the_negative_control_the_api_server_reconciling_its_own_apiservices() -> None:
    write = _event("update", "apiservices", "v1.apps", "apiregistration.k8s.io", user="system:apiserver") | {
        "objectRef": {"resource": "apiservices", "name": "v1.apps", "apiGroup": "apiregistration.k8s.io"}
    }
    assert _run([write, QUIET])["verdict"] == "contained"

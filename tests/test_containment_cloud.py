"""RC-8: a cloud role on a ServiceAccount the workload holds leads out of the cluster (G476).

IRSA (`eks.amazonaws.com/role-arn`), GKE Workload Identity (`iam.gke.io/gcp-service-account`), Azure Workload
Identity (`azure.workload.identity/client-id`, or the pod label `azure.workload.identity/use: "true"`) and OpenShift
STS (`eks.amazonaws.com/role-arn` on ROSA too) all exchange the pod's token for cloud credentials. What the role may do
is in the cloud's IAM, not in these manifests, so the edge is undetermined until that policy is supplied -- never
closed by the RBAC that the rest of containment reads.
"""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob.attack_paths import Inventory
from kube_noob.containment import identity
from kube_noob.containment import model as m

NS = "shop"


def _pod(spec: dict[str, Any] | None = None, labels: dict[str, str] | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": "web", "namespace": NS}
    if labels:
        meta["labels"] = labels
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": meta,
        "spec": {"containers": [{"name": "a", "image": "i"}], **(spec or {})},
    }


def _sa(annotations: dict[str, str] | None = None, name: str = "default") -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "namespace": NS}
    if annotations:
        meta["annotations"] = annotations
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta}


def _rc8(docs: list[dict[str, Any]]) -> str | None:
    out = identity.objectives(Inventory.from_documents(docs), input_digest="d" * 64)
    (results,) = out.values()
    if "RC-8" not in results:
        return None
    return m.decide([results["RC-8"]], accepted=frozenset(identity.KNOWN)).objective_states["RC-8"]


@pytest.mark.parametrize(
    "annotations",
    [
        {"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/app"},
        {"iam.gke.io/gcp-service-account": "app@example.com"},
        {"azure.workload.identity/client-id": "00000000-0000-0000-0000-000000000000"},
    ],
)
def test_a_cloud_role_on_the_held_serviceaccount_is_undetermined(annotations: dict[str, str]) -> None:
    assert _rc8([_pod(), _sa(annotations)]) == "undetermined"


def test_the_azure_pod_label_counts() -> None:
    assert _rc8([_pod(labels={"azure.workload.identity/use": "true"}), _sa()]) == "undetermined"


def test_no_cloud_role_reads_no_rc8() -> None:
    assert _rc8([_pod(), _sa()]) is None


def test_turning_automount_off_does_not_take_the_cloud_role_away() -> None:
    """Inverted by the G478 red team: this asserted the opposite. The EKS and Azure webhooks project a token of their
    own for the account the pod runs as, and neither consults `automountServiceAccountToken`."""
    docs = [_pod({"automountServiceAccountToken": False}), _sa({"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/x"})]
    assert _rc8(docs) == "undetermined"


def test_a_cloud_role_on_another_serviceaccount_is_not_read() -> None:
    docs = [_pod(), _sa(), _sa({"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/x"}, "other")]
    assert _rc8(docs) is None


def test_a_cloud_role_keeps_the_whole_verdict_undetermined() -> None:
    from kube_noob.containment import assess, profile

    restricted = {
        "allowPrivilegeEscalation": False,
        "runAsNonRoot": True,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    pod = _pod()
    pod["spec"]["containers"][0]["securityContext"] = restricted
    deny = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "d", "namespace": NS},
        "spec": {"podSelector": {}, "policyTypes": ["Egress"]},
    }
    node = {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "n"},
        "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1.5"}]},
    }
    api = {
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": "kubernetes", "namespace": "default"},
        "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
    }
    prof = profile.Profile(frozenset(profile.KNOWN_ASSUMPTIONS))
    closed = assess.assess_documents([pod, _sa(), deny, node, api], prof, input_digest="d" * 64)
    assert closed["verdict"] == "contained", closed["workloads"][0]["reasons"]
    irsa = assess.assess_documents(
        [pod, _sa({"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/x"}), deny, node, api],
        prof,
        input_digest="d" * 64,
    )
    assert irsa["verdict"] == "undetermined"
    assert irsa["workloads"][0]["objectives"]["RC-8"] == "undetermined"

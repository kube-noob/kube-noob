"""A pod's node address is its token's home only where its traffic is masqueraded (Grok, 19 Dec, A3; G558).

A request with a pod's token from its node's address counts as the pod's own because a CNI that masquerades pod
traffic makes it so: every request the pod makes then comes from the node. Where the same pod's token reached the
API server from the pod's own address, once it had started, its traffic is not masqueraded, and a request from the
node is something on the node holding the pod's token: a host process that read the projected token from the
kubelet's volume, not the pod. That is undetermined, not proven theft: the order and the CNI are inferred.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_token_away import HOME, NODE_IP, POD_IP, _docs, _pod, _run, _use, _web

Doc = dict[str, Any]


def test_the_same_pods_token_from_its_own_address_and_from_its_node_is_not_a_pass() -> None:
    report = _run([HOME, _use([NODE_IP], n=2)])
    web = _web(report)
    assert web["objectives"]["RC-2"] == "undetermined" and report["verdict"] != "contained"
    (why,) = [r for r in web["reasons"] if "G558" in r]
    assert NODE_IP in why and POD_IP in why and "not masqueraded" in why
    assert [a["from"] for a in report["runtime"]["tokenAway"]] == [NODE_IP]


def test_only_from_its_node_is_a_masquerading_cni_and_stays_home() -> None:
    report = _run([_use([NODE_IP], at="2026-12-08T10:30:00Z", n=1), _use([NODE_IP], n=2)])
    assert _web(report)["objectives"]["RC-2"] == "contained"


def test_a_request_from_its_address_before_it_started_does_not_show_it_unmasqueraded() -> None:
    """The pod's own address before it started was another pod's (G557): that request says nothing about this pod's
    traffic, so the node address stays home."""
    pod = _pod()
    pod["status"]["startTime"] = "2026-12-08T10:45:00Z"
    report = _run([HOME, _use([NODE_IP], n=2)], _docs(pod))
    assert not [r for r in _web(report)["reasons"] if "G558" in r]


def test_a_pod_on_the_host_network_has_no_address_of_its_own() -> None:
    pod = _pod()
    pod["status"] |= {"podIP": NODE_IP, "podIPs": [{"ip": NODE_IP}]}
    pod["spec"]["hostNetwork"] = True
    report = _run([_use([NODE_IP], at="2026-12-08T10:30:00Z", n=1), _use([NODE_IP], n=2)], _docs(pod))
    assert not [r for r in _web(report)["reasons"] if "G558" in r]

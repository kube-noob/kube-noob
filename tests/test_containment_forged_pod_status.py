"""A pod's exported address is corroborated before a token used from it reads as the pod's own (G542).

The token check (G487) compares where a pod's token was used with the addresses its exported Pod carries:
`status.podIP(s)` and `status.hostIP(s)`. Those are written through `pods/status`, so anybody who can patch it can
put the address they will use the stolen token from into the export, and the request then reads as the pod's own:
contained, exit 0. The addresses are now held against everything else the input says about them, and a pod whose
addresses any of it contradicts is not compared -- its token use is undetermined on RC-2, with the reason named:

- `status.podIP` is not one of `status.podIPs`, or `status.hostIP` not one of `status.hostIPs` (the kubelet writes
  the first as the first of the second);
- a pod IP outside every pod CIDR of the pod's node, from an exported Node: `spec.podCIDR(s)`, or OVN-Kubernetes'
  `k8s.ovn.org/node-subnets` annotation where the node carries no `spec.podCIDR` (OpenShift);
- a host IP that is not one of that Node's `status.addresses`, and a host-network pod whose pod IP is not its node's;
- a pod IP of a family Hubble saw that pod use, that is not among the addresses Hubble saw it use;
- a write of the pod's `pods/status` in the audit log, by anybody but its own node's kubelet.

A pod nothing corroborates (no Node, no Hubble flow) is compared as before, and listed under `addressesUnchecked`.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from kube_noob.containment import profile, runtime, sensors
from tests.containment_as_read import as_read
from tests.test_containment_chains import _at, _exec
from tests.test_containment_sideways import ALL
from tests.test_containment_token_away import (
    CLOSING,
    HOME,
    NODE_IP,
    NS,
    OPENING,
    OTHER,
    POD_IP,
    T0,
    _docs,
    _pod,
    _use,
    _web,
    _worker,
)

Doc = dict[str, Any]
NODE = "w7"


def _node(**over: Any) -> Doc:
    node: Doc = {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": NODE},
        "spec": {"podCIDR": "10.244.1.0/24", "podCIDRs": ["10.244.1.0/24"]},
        "status": {"addresses": [{"type": "InternalIP", "address": NODE_IP}, {"type": "Hostname", "address": NODE}]},
    }
    node.update(over)
    return node


def _placed(**status: Any) -> Doc:
    pod = _pod()
    pod["spec"]["nodeName"] = NODE
    pod["status"].update(status)
    return pod


def _forged() -> Doc:
    """The export after a `pods/status` patch: the pod's address is the address the stolen token is used from."""
    return _placed(podIP=OTHER, podIPs=[{"ip": OTHER}])


def _status_write(user: str, *, code: int = 200, n: int = 0) -> Doc:
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"status-{n}",
        "stage": "ResponseComplete",
        "verb": "patch",
        "user": {"username": user},
        "sourceIPs": [NODE_IP],
        "objectRef": {"resource": "pods", "namespace": NS, "name": "web", "subresource": "status"},
        "responseStatus": {"code": code},
        "requestReceivedTimestamp": "2026-12-08T10:10:00Z",
        "stageTimestamp": "2026-12-08T10:10:00Z",
    }


def _hubble(ip: str) -> str:
    """A flow the policy dropped: it names the pod and its address, and is no connection that went anywhere."""
    return json.dumps(
        {
            "flow": {
                "time": "2026-12-08T10:20:00Z",
                "verdict": "DROPPED",
                "IP": {"source": ip, "destination": "10.244.2.5"},
                "source": {"namespace": NS, "pod_name": "web"},
                "destination": {"namespace": NS, "pod_name": "db"},
                "l4": {"TCP": {"destination_port": 5432}},
                "is_reply": False,
            },
            "node_name": NODE,
        }
    )


def _run(events: list[Doc], *docs: Doc, flows: list[str] | None = None) -> Doc:
    text = "\n".join(json.dumps(e) for e in [OPENING, *events, CLOSING])
    log = runtime.read(text.splitlines(), since=T0)
    sensed = sensors.read(flows) if flows is not None else None
    given = copy.deepcopy(_docs(*docs) if docs else _docs())
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, log=log, sensors=sensed)


def _why(report: Doc) -> str:
    (entry,) = report["runtime"]["tokenUse"]["uncompared"]
    assert entry["pod"] == f"{NS}/web"
    return str(entry["why"])


def test_the_negative_control_addresses_the_node_corroborates_are_compared() -> None:
    report = _run([HOME, _use([NODE_IP], n=2)], _placed(), _node())
    assert report["verdict"] == "contained", _web(report)["reasons"]
    use = report["runtime"]["tokenUse"]
    assert use["compared"] == 2 and use["uncompared"] == [] and use["addressesUnchecked"] == []


def test_a_forged_pod_ip_outside_its_nodes_pod_cidr_is_not_the_pods_own_address() -> None:
    """Before G542: the token used from OTHER, the export saying OTHER is the pod's address -- contained, exit 0."""
    report = _run([_use([OTHER], n=2)], _forged(), _node())
    assert report["verdict"] == "undetermined"
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    why = _why(report)
    assert OTHER in why and "10.244.1.0/24" in why, why


def test_without_the_node_the_same_forgery_still_passes_and_is_named_unchecked() -> None:
    """The limit, stated: nothing in this input contradicts the address, so it is compared, and the report says that
    no Node or Hubble flow corroborated it."""
    report = _run([_use([OTHER], n=2)], _forged())
    assert report["runtime"]["tokenUse"]["addressesUnchecked"] == [f"{NS}/web"]


def test_a_pod_ip_that_is_not_the_first_of_its_pod_ips_is_a_contradiction() -> None:
    report = _run([_use([OTHER], n=2)], _placed(podIP=OTHER))
    assert report["verdict"] == "undetermined"
    assert "podIPs" in _why(report)


def test_a_second_pod_ip_slipped_into_the_list_is_checked_too() -> None:
    report = _run([_use([OTHER], n=2)], _placed(podIPs=[{"ip": POD_IP}, {"ip": OTHER}]), _node())
    assert report["verdict"] == "undetermined"
    assert OTHER in _why(report)


def test_a_host_ip_the_node_does_not_have_is_a_contradiction() -> None:
    report = _run([_use([OTHER], n=2)], _placed(hostIP=OTHER, hostIPs=[{"ip": OTHER}]), _node())
    assert report["verdict"] == "undetermined"
    assert "status.addresses" in _why(report)


def test_a_host_network_pod_whose_pod_ip_is_not_its_nodes_is_a_contradiction() -> None:
    pod = _forged()
    pod["spec"]["hostNetwork"] = True
    report = _run([_use([OTHER], n=2)], pod, _node())
    assert report["verdict"] != "contained"  # the host network is a path out of its own
    assert "hostNetwork" in _why(report)


def test_openshifts_node_subnets_annotation_is_the_pod_cidr_where_the_spec_has_none() -> None:
    annotated = _node(spec={})
    annotated["metadata"]["annotations"] = {"k8s.ovn.org/node-subnets": json.dumps({"default": ["10.244.1.0/24"]})}
    assert _run([HOME], _placed(), annotated)["verdict"] == "contained"
    report = _run([_use([OTHER], n=2)], _forged(), annotated)
    assert report["verdict"] == "undetermined"
    assert "10.244.1.0/24" in _why(report)


def test_a_node_subnets_annotation_with_a_repeated_key_corroborates_nothing() -> None:
    annotated = _node(spec={})
    annotated["metadata"]["annotations"] = {
        "k8s.ovn.org/node-subnets": '{"default": ["10.244.3.0/24"], "default": ["10.244.1.0/24"]}'
    }
    report = _run([_use([OTHER], n=2)], _forged(), annotated)
    assert report["runtime"]["tokenUse"]["addressesUnchecked"] == [f"{NS}/web"]


def test_a_pod_ip_hubble_never_saw_the_pod_use_is_a_contradiction() -> None:
    report = _run([_use([OTHER], n=2)], _forged(), flows=[_hubble(POD_IP)])
    assert report["verdict"] == "undetermined"
    why = _why(report)
    assert "Hubble" in why and POD_IP in why, why


def test_the_negative_control_hubble_seeing_the_exported_address_corroborates_it() -> None:
    report = _run([HOME, _use([NODE_IP], n=2)], _placed(), flows=[_hubble(POD_IP)])
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["runtime"]["tokenUse"]["addressesUnchecked"] == []


def test_a_status_write_by_anybody_but_the_pods_kubelet_makes_its_addresses_untrusted() -> None:
    report = _run([_status_write("system:serviceaccount:kube-system:attacker"), _use([OTHER], n=2)], _forged())
    assert report["verdict"] == "undetermined"
    assert "pods/status" in _why(report)


def test_the_negative_control_its_own_kubelet_writing_status_is_how_status_is_written() -> None:
    report = _run([_status_write(f"system:node:{NODE}"), HOME, _use([NODE_IP], n=2)], _placed(), _node())
    assert report["verdict"] == "contained", _web(report)["reasons"]


def test_another_nodes_kubelet_writing_the_status_is_not_its_own() -> None:
    report = _run([_status_write("system:node:n9"), _use([OTHER], n=2)], _forged())
    assert report["verdict"] == "undetermined"


def test_a_refused_status_write_changed_nothing() -> None:
    report = _run([_status_write("mallory", code=403), HOME, _use([NODE_IP], n=2)], _placed(), _node())
    assert report["verdict"] == "contained", _web(report)["reasons"]


def test_a_forged_address_does_not_show_that_the_log_sees_where_requests_come_from() -> None:
    """Every request comes from a balancer, and one pod's export is forged to the balancer's address. A request from
    an address the input places shows the log sees where requests come from (rt4 F1); a doubted address places
    nothing, so the other pod's request from the balancer is not compared either, and is not a token away."""
    worker = _worker()
    report = _run([_use([OTHER], pod="worker", uid=worker["metadata"]["uid"], n=2)], _forged(), worker, _node())
    use = report["runtime"]["tokenUse"]
    assert use["compared"] == 0 and report["runtime"]["tokenAway"] == []
    assert any(u["pod"] == f"{NS}/worker" and "hides" in u["why"] for u in use["uncompared"]), use["uncompared"]


def test_a_doubted_pod_gives_the_attack_sequence_no_token_away_step() -> None:
    """`chains` makes the same comparison: an exec into the pod and its token used from an address that is neither
    the (forged) pod address nor its node's would be a proven sequence, not contained. Where the export's address is
    contradicted, where the token belongs is not known, so there is no such step and nothing is proven."""
    forged = "10.244.9.9"
    pod = _placed(podIP=forged, podIPs=[{"ip": forged}])
    events = [_exec(10), _use([forged], at=_at(20), n=1), _use([OTHER], at=_at(30), n=2)]
    assert _run(events, pod)["verdict"] == "not-contained"  # without the Node: the sequence, as before G542
    report = _run(events, pod, _node())
    assert report["verdict"] == "undetermined"
    assert not any(chain.get("proven") for chain in report["runtime"].get("chains", []))

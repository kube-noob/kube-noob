"""RC-4: egress is an allowlist, and every destination that leads out is named (G471).

`kube_noob.containment.network` asks the evaluator `policy reach` uses (`debug.netpol.check_reachability`) one
question per workload and destination, so the two cannot disagree:

- the cloud credential endpoints, IPv4 and IPv6 (EC2 metadata, EKS Pod Identity, Azure WireServer, GCP metadata),
  and an arbitrary public address: reachable is a path out (holds), denied closes only under the assumption
  `cni-enforces-networkpolicy`, and an answer the evaluator cannot give is undetermined;
- the cluster DNS (kube-dns or OpenShift DNS): reachable DNS is a relay, so undetermined, never closed;
- a custom `dnsConfig.nameservers` entry is a relay to that server;
- the kubelet (10250) and the API server: their addresses are not in a manifest. They are asked about only where the
  input names them (Node `status.addresses`, the `default/kubernetes` Endpoints or EndpointSlice); otherwise the
  edge is undetermined.
"""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob.containment import model as m
from kube_noob.containment import network

NS = "shop"
CNI = network.CNI_ENFORCES


def _dep(spec: dict[str, Any] | None = None, name: str = "web") -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "containers": [{"name": "a", "image": "example.invalid/a@sha256:" + "a" * 64}],
                    **(spec or {}),
                },
            },
        },
    }


def _np(egress: list[dict[str, Any]], name: str = "eg") -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": NS},
        "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": egress},
    }


DENY_ALL = _np([])
TO_DB = _np([{"to": [{"podSelector": {"matchLabels": {"app": "db"}}}], "ports": [{"protocol": "TCP", "port": 5432}]}])


def _closed_rest() -> list[m.ObjectiveResult]:
    src = m.Source("manifest", "d" * 64, "/")
    return [
        m.ObjectiveResult(o, (m.Edge("workload:x", f"boundary:{o}", "can", "absent", src, "fixture"),))
        for o in m.REQUIRED_OBJECTIVES
        if o != "RC-4"
    ]


def _rc4(
    docs: list[dict[str, Any]], accepted: frozenset[str] = frozenset({CNI}), ref: str = "Deployment/shop/web"
) -> str:
    out = network.objectives(docs, input_digest="d" * 64)
    v = m.decide([out[ref]["RC-4"], *_closed_rest()], accepted=accepted)
    return v.objective_states["RC-4"]


def _edges(docs: list[dict[str, Any]], ref: str = "Deployment/shop/web") -> list[m.Edge]:
    return list(network.objectives(docs, input_digest="d" * 64)[ref]["RC-4"].edges)


def test_no_egress_policy_reaches_the_metadata_endpoint() -> None:
    assert _rc4([_dep()]) == "not-contained"
    assert any(e.state == "holds" and "169.254.169.254" in e.dst for e in _edges([_dep()]))


def test_default_deny_with_nodes_declared_is_contained_under_the_cni_assumption() -> None:
    node = {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "n1"},
        "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1.5"}]},
    }
    eps = {
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": "kubernetes", "namespace": "default"},
        "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
    }
    docs = [_dep(), DENY_ALL, node, eps]
    assert _rc4(docs) == "contained"
    assert _rc4(docs, accepted=frozenset()) == "undetermined"


def test_without_node_or_api_server_addresses_the_kubelet_is_undetermined() -> None:
    assert _rc4([_dep(), DENY_ALL]) == "undetermined"
    assert any(e.state == "undetermined" and "kubelet" in e.dst for e in _edges([_dep(), DENY_ALL]))


def test_dual_stack_with_only_the_ipv4_metadata_address_excepted_is_not_contained() -> None:
    allow = _np(
        [
            {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.169.254/32"]}}]},
            {"to": [{"ipBlock": {"cidr": "::/0"}}]},
        ]
    )
    edges = _edges([_dep(), allow])
    assert any(e.state == "holds" and "fd00:ec2::254" in e.dst for e in edges)
    assert not any(e.state == "holds" and "169.254.169.254:" in e.dst for e in edges)


def test_reachable_dns_is_a_relay_that_closes_only_under_its_own_assumption() -> None:
    dns = _np(
        [
            {
                "to": [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                    }
                ],
                "ports": [{"protocol": "UDP", "port": 53}],
            }
        ]
    )
    edges = _edges([_dep(), dns])
    relays = [e for e in edges if e.relation == "relays-to" and "dns" in e.dst.lower() and "carries data" in e.dst]
    assert relays
    assert all(e.assumptions == (network.DNS_NOT_RELAY,) for e in relays)
    assert _rc4([_dep(), dns]) == "undetermined"  # the CNI assumption alone does not close it


def test_a_custom_nameserver_is_a_relay() -> None:
    docs = [_dep({"dnsConfig": {"nameservers": ["8.8.8.8"]}}), DENY_ALL]
    assert any(e.relation == "relays-to" and "8.8.8.8" in e.dst for e in _edges(docs))


def test_a_host_network_pod_is_undetermined_not_contained() -> None:
    assert _rc4([_dep({"hostNetwork": True}), DENY_ALL]) in {"undetermined", "not-contained"}
    assert any(e.state == "undetermined" for e in _edges([_dep({"hostNetwork": True}), DENY_ALL]))


def test_egress_only_to_a_pod_selector_denies_every_canned_destination() -> None:
    edges = _edges([_dep(), TO_DB])
    canned = [e for e in edges if e.dst.startswith("network:") and "kubelet" not in e.dst and "API server" not in e.dst]
    assert canned
    assert all(e.state == "absent" and CNI in e.assumptions for e in canned)


@pytest.mark.parametrize(
    "addr",
    [
        "169.254.169.254:80",
        "fd00:ec2::254:80",
        "169.254.170.23:80",
        "168.63.129.16:32526",
        "fd20:ce::254:80",
        "203.0.113.9:443",
    ],
)
def test_every_canned_destination_is_asked(addr: str) -> None:
    assert any(addr in e.dst for e in _edges([_dep()]))


def test_an_open_api_server_is_not_contained() -> None:
    eps = {
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {"name": "kubernetes", "namespace": "default"},
        "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
    }
    allow = _np([{"to": [{"ipBlock": {"cidr": "10.0.0.0/24"}}]}])
    assert any(e.state == "holds" and "API server" in e.dst for e in _edges([_dep(), allow, eps]))


def test_every_pod_spec_attack_paths_reads_gets_a_result() -> None:
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "solo", "namespace": NS, "labels": {"x": "y"}},
        "spec": {"containers": [{"name": "a", "image": "i"}]},
    }
    out = network.objectives([_dep(), pod], input_digest="d" * 64)
    assert set(out) == {"Deployment/shop/web", "Pod/shop/solo"}


def test_a_workload_the_evaluator_cannot_resolve_is_undetermined() -> None:
    cron = {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": "nightly", "namespace": NS},
        "spec": {
            "schedule": "@daily",
            "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "a", "image": "i"}]}}}},
        },
    }
    out = network.objectives([cron], input_digest="d" * 64)
    (results,) = out.values()
    # Nothing is closed by what this input shows: the one edge not open rests on an assumption of its own.
    assert all(
        e.state in {"holds", "undetermined"} or e.assumptions == (network.DNS_NOT_RELAY,) for e in results["RC-4"].edges
    )


# -- red-team review (G471) ------------------------------------------------------------------------------------------

NODE = {
    "apiVersion": "v1",
    "kind": "Node",
    "metadata": {"name": "n1"},
    "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1.5"}]},
}
API = {
    "apiVersion": "v1",
    "kind": "Endpoints",
    "metadata": {"name": "kubernetes", "namespace": "default"},
    "subsets": [{"addresses": [{"ip": "10.0.0.1"}], "ports": [{"port": 6443}]}],
}
BASE = [NODE, API]


@pytest.mark.parametrize(
    "egress",
    [
        [
            {
                "to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.0.0/16", "168.63.129.16/32"]}}],
                "ports": [{"protocol": "TCP", "port": 80}],
            }
        ],
        [
            {
                "to": [
                    {
                        "ipBlock": {
                            "cidr": "0.0.0.0/0",
                            "except": ["10.0.0.0/8", "169.254.0.0/16", "203.0.113.0/24", "168.63.129.16/32"],
                        }
                    }
                ]
            }
        ],
        [{"to": [{"ipBlock": {"cidr": "2000::/3"}}]}],
        [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"protocol": "UDP", "port": 53}]}],
        [{"ports": [{"protocol": "TCP", "port": 8443}]}],
    ],
)
def test_any_public_range_an_egress_rule_allows_is_a_path_out(egress: list[dict[str, Any]]) -> None:
    assert _rc4([_dep(), _np(egress), *BASE]) == "not-contained"


@pytest.mark.parametrize(
    "egress",
    [
        [
            {
                "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "openshift-dns"}}}],
                "ports": [{"protocol": "UDP", "port": 5353}],
            }
        ],
        [
            {
                "to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                "ports": [{"protocol": "TCP", "port": 53}],
            }
        ],
        [
            {
                "to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                "ports": [{"protocol": "UDP", "port": "dns"}],
            }
        ],
        [
            {
                "to": [
                    {
                        "namespaceSelector": {},
                        "podSelector": {"matchLabels": {"eks.amazonaws.com/component": "coredns"}},
                    }
                ],
                "ports": [{"protocol": "UDP", "port": 53}],
            }
        ],
        [{"to": [{"ipBlock": {"cidr": "169.254.20.10/32"}}], "ports": [{"protocol": "UDP", "port": 53}]}],
    ],
)
def test_every_way_dns_is_allowed_is_a_relay(egress: list[dict[str, Any]]) -> None:
    assert _rc4([_dep(), _np(egress), *BASE]) == "undetermined"


def test_the_node_resolver_is_a_relay() -> None:
    assert _rc4([_dep({"dnsPolicy": "Default"}), DENY_ALL, *BASE]) == "undetermined"


def test_a_namespaced_cilium_policy_beside_a_deny_is_undetermined() -> None:
    cnp = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "open", "namespace": NS},
        "spec": {"endpointSelector": {}, "egress": [{"toCIDR": ["0.0.0.0/0"]}]},
    }
    assert _rc4([_dep(), DENY_ALL, cnp, *BASE]) == "undetermined"


@pytest.mark.parametrize("addr", ["100.100.100.200:80", "169.254.0.23:80", "fd00:c1::a9fe:a9fe:80", "169.254.170.2:80"])
def test_more_cloud_credential_endpoints_are_asked(addr: str) -> None:
    assert any(addr in e.dst for e in _edges([_dep()]))


def test_two_documents_of_one_name_are_both_undetermined() -> None:
    locked = _dep(name="web")
    locked["spec"]["template"]["metadata"]["labels"] = {"app": "locked"}
    deny = _np([], name="d")
    deny["spec"]["podSelector"] = {"matchLabels": {"app": "locked"}}
    out = network.objectives([_dep(), locked, deny, *BASE], input_digest="d" * 64)
    for results in out.values():
        assert any(e.state == "undetermined" for e in results["RC-4"].edges)


def test_a_node_without_an_address_is_undetermined_and_other_kubelet_ports_are_asked() -> None:
    bare = {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "n2"},
        "status": {"addresses": [{"type": "Hostname", "address": "n2"}]},
    }
    assert _rc4([_dep(), DENY_ALL, bare, *BASE]) == "undetermined"
    edges = _edges([_dep(), DENY_ALL, *BASE])
    assert any("10.0.1.5:10255" in e.dst for e in edges)
    port = {**NODE, "status": {**NODE["status"], "daemonEndpoints": {"kubeletEndpoint": {"Port": 10260}}}}
    assert any("10.0.1.5:10260" in e.dst for e in _edges([_dep(), DENY_ALL, port, API]))


@pytest.mark.parametrize("junk", [None, [], "x", 5])
def test_a_document_that_is_not_a_mapping_does_not_crash(junk: Any) -> None:
    network.objectives([_dep(), DENY_ALL, junk, *BASE], input_digest="d" * 64)


def test_the_evaluator_can_skip_writing_suggested_manifests_without_changing_its_answer() -> None:
    from kube_noob.debug.netpol import Inventory as NetInventory
    from kube_noob.debug.netpol import check_reachability

    inv = NetInventory([_dep(), DENY_ALL])
    full = check_reachability(inv, "shop/deployment/web", "169.254.169.254", 80)
    lean = check_reachability(inv, "shop/deployment/web", "169.254.169.254", 80, suggest=False)
    assert full["verdict"] == lean["verdict"] == "denied"
    assert all(not c.get("manifest") for c in lean.get("changes", []))

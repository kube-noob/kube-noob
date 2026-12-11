"""The sideways reader's indexes change how fast it answers, never what it says (G507).

`peers.read` asked, for every pod spec, every document whether it isolates that pod's ingress, and matched every
egress peer against every pod spec in the input: the read grew with the square of the input (3.5 s at 1,000
workloads, 76 s at 5,000). `_Cluster` now keeps the NetworkPolicies, each namespace's ingress-isolating selectors and
each namespace's pod specs indexed. The rules held here: each index gives the answer the scan gave, in the scan's
order, including for an admin-tier policy anywhere in the input and a peer that names namespaces.
"""

from __future__ import annotations

import copy
from typing import Any

from kube_noob.attack_paths import _list, _ns
from kube_noob.containment import peers
from kube_noob.debug.netpol import selector_matches
from tests.test_containment_sideways import BASE, NS, _dep

Doc = dict[str, Any]


def _policy(name: str, ns: str, select: Doc | None, types: list[str] | None, egress: list[Doc] | None = None) -> Doc:
    spec: Doc = {"podSelector": select if select is not None else {}}
    if types is not None:
        spec["policyTypes"] = types
    if egress is not None:
        spec["egress"] = egress
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": ns},
        "spec": spec,
    }


def _labelled(name: str, ns: str, app: str) -> Doc:
    d = _dep(name)
    d["metadata"]["namespace"] = ns
    d["spec"]["selector"] = {"matchLabels": {"app": app}}
    d["spec"]["template"]["metadata"]["labels"] = {"app": app}
    return d


def _may_deny_scan(c: peers._Cluster, n: int) -> bool:
    """`_may_deny` as it was written before the index: the reference."""
    ns, labels = c.where[n]
    for d in c.docs:
        if d.get("kind") in peers._ADMIN_KINDS:
            return True
        spec = d.get("spec")
        if d.get("kind") == "NetworkPolicy" and _ns(d) == ns and isinstance(spec, dict):
            types = _list(spec.get("policyTypes")) or ["Ingress"]
            if "Ingress" in types and selector_matches(spec.get("podSelector"), labels):
                return True
    return False


PEERS: list[Doc] = [
    {"podSelector": {"matchLabels": {"app": "db"}}},
    {"podSelector": {}},
    {"namespaceSelector": {}},
    {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "other"}}, "podSelector": {}},
    {"namespaceSelector": {"matchLabels": {"team": "x"}}},
]


def _corpus() -> list[Doc]:
    return [
        _labelled("web", NS, "web"),
        _labelled("db", NS, "db"),
        _labelled("api", "other", "api"),
        _labelled("db", "other", "db"),
        _labelled("job", "third", "job"),
        _policy("web-in", NS, {"matchLabels": {"app": "web"}}, None),
        _policy("db-egress-only", NS, {"matchLabels": {"app": "db"}}, ["Egress"]),
        _policy("all-other", "other", {}, ["Ingress", "Egress"], [{"to": PEERS}]),
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "no-spec", "namespace": NS},
        },
        _policy("web-out", NS, {"matchLabels": {"app": "web"}}, ["Egress"], [{"to": PEERS}]),
        *BASE,
    ]


def test_each_site_is_asked_what_the_scan_asked() -> None:
    c = peers._Cluster(copy.deepcopy(_corpus()), None)
    assert c.shut == [_may_deny_scan(c, n) for n in range(len(c.sites))]
    assert any(c.shut) and not all(c.shut)


def test_an_admin_policy_anywhere_isolates_every_site() -> None:
    admin = {
        "apiVersion": "policy.networking.k8s.io/v1alpha1",
        "kind": sorted(peers._ADMIN_KINDS)[0],
        "metadata": {"name": "a"},
    }
    c = peers._Cluster(copy.deepcopy([*_corpus(), admin]), None)
    assert c.shut == [_may_deny_scan(c, n) for n in range(len(c.sites))] == [True] * len(c.sites)


def test_each_peer_matches_the_sites_the_scan_matched_in_its_order() -> None:
    c = peers._Cluster(copy.deepcopy(_corpus()), None)
    for ns in (NS, "other", "third", "absent"):
        for peer in PEERS:
            scan = [j for j in range(len(c.sites)) if c.selects(peer, ns, j)]
            among = range(len(c.sites)) if peer.get("namespaceSelector") is not None else c.by_ns.get(ns, ())
            assert [j for j in among if c.selects(peer, ns, j)] == scan, (ns, peer)


def test_the_read_is_the_read_the_scan_made() -> None:
    """End to end against a reference cluster whose indexes are the full scans."""

    class Scanned(peers._Cluster):
        def __init__(self, docs: list[Doc], cni: str | None) -> None:
            super().__init__(docs, cni)
            self.policies = list(self.docs)
            self.by_ns = {ns: list(range(len(self.sites))) for ns, _ in self.where}

    docs = _corpus()
    fast = peers.read(copy.deepcopy(docs), input_digest="d" * 64)
    real = peers._Cluster
    try:
        peers._Cluster = Scanned  # type: ignore[misc]
        slow = peers.read(copy.deepcopy(docs), input_digest="d" * 64)
    finally:
        peers._Cluster = real  # type: ignore[misc]
    assert fast.keys() == slow.keys()
    for ref in fast:
        assert fast[ref].edges == slow[ref].edges, ref
        assert fast[ref].peers == slow[ref].peers, ref

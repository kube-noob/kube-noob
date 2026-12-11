"""The containment engine's indexes change how fast a report is made, never what it says (G503).

Every evidence reader placed a pod or an account by scanning every reviewed site, once per event: 100k audit events
over 5,000 workloads took nine minutes. `runtime._Workloads` now keeps its sites indexed by namespace and by
kind/namespace/name, remembers where each pod name was placed, `Edge.id` is computed once, and the read-only step
classifier is cached. The rules held here: an index answers in the same order the scan did, and a remembered answer
cannot be changed by whoever asked for it.
"""

from __future__ import annotations

from kube_noob import attack_paths as ap
from kube_noob.containment import model, network, runtime
from tests.test_containment_sideways import BASE, NS, _dep


def _workloads(docs: list[dict]) -> runtime._Workloads:
    inv = ap.Inventory.from_documents(docs)
    sites = ap._sites(inv, owned=True)
    return runtime._Workloads(list(zip(network._refs(sites), sites, strict=True)))


def _scan(w: runtime._Workloads, ns: str, pod: str) -> list[str]:
    """`of_pod` as it was written before the indexes: the reference the index must agree with."""
    here = [(ref, s) for ref, s in w.sites if ap._ns(s.obj) == ns]
    exact = [ref for ref, s in here if s.obj.get("kind") == "Pod" and ap._name(s.obj) == pod]
    if exact:
        return exact
    owners = [(ref, ap._name(s.obj)) for ref, s in here if s.obj.get("kind") != "Pod"]
    fits = [(ref, name) for ref, name in owners if name and pod.startswith(f"{name}-"[:58])]
    longest = max((len(f"{name}-"[:58]) for _, name in fits), default=0)  # rt18 M2: ranked by what the pod carries
    return [ref for ref, name in fits if len(f"{name}-"[:58]) == longest]


def test_the_index_places_every_pod_where_the_scan_did() -> None:
    w = _workloads([_dep("web"), _dep("web-node"), _dep("api"), _dep("x" * 70), *BASE])
    for pod in ("web-5d8f-x7k2q", "web-node-5d8f-x7k2q", "api-1-abcde", "nobody", "x" * 70 + "-abc", "web"):
        assert w.of_pod(NS, pod) == _scan(w, NS, pod), pod
        assert w.of_pod("elsewhere", pod) == _scan(w, "elsewhere", pod) == [], pod


def test_a_remembered_placement_cannot_be_changed_by_its_caller() -> None:
    w = _workloads([_dep("web"), *BASE])
    first = w.of_pod(NS, "web-5d8f-x7k2q")
    first.append("Deployment/shop/intruder")
    assert w.of_pod(NS, "web-5d8f-x7k2q") == ["Deployment/shop/web"]


def test_an_edge_id_is_the_digest_of_its_path_whenever_it_is_read() -> None:
    e = model.Edge("workload:a", "network:b", "reaches", "holds", model.Source("export", "d" * 64, "x"), "basis")
    assert e.id == e.id == model.Edge(e.src, e.dst, e.relation, "absent", e.source, e.basis).id

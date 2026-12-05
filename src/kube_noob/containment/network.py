"""RC-4 edges: egress is an allowlist, and every destination that leads out of the boundary is named (G471).

Every answer comes from the evaluator `kube-noob policy reach` uses (`kube_noob.debug.netpol.check_reachability`:
both directions, additive allows, `except`, IPv6, named ports, the admin tiers and the CNI's reading of them), asked
once per workload and destination, so the containment verdict and `policy reach` cannot disagree:

- The cloud credential endpoints, IPv4 and IPv6 -- EC2 instance metadata (169.254.169.254, fd00:ec2::254), EKS Pod
  Identity (169.254.170.23, fd00:ec2::23), Azure WireServer (168.63.129.16 on 80 and 32526), GCP metadata
  (fd20:ce::254) -- and an arbitrary public address (203.0.113.9, a documentation address: a policy decides it as
  it decides any public one). Allowed is a path out; denied closes only under ``cni-enforces-networkpolicy``,
  because a NetworkPolicy decides nothing on a CNI that does not enforce it; an answer the evaluator withholds
  (hostNetwork, a tier the CNI may ignore, a policy it cannot read) is undetermined.
- The cluster DNS (kube-dns, OpenShift DNS) and every custom `dnsConfig.nameservers` entry: a resolver that answers
  arbitrary names carries data out, so reachable DNS is a relay and is undetermined, never closed.
- The kubelet (10250) and the API server: their addresses are in no manifest. They are asked about where the input
  names them -- a Node's `status.addresses`, the `default/kubernetes` Endpoints or EndpointSlice -- and are
  undetermined otherwise. A CIDR is answered as "all of it allowed", so a node subnet cannot stand in for one node.

Traffic from the pod's own node is always allowed by NetworkPolicy; it is a residual risk the report names, never a
pass. The input is not changed.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from kube_noob.attack_paths import Inventory as PathInventory
from kube_noob.attack_paths import _get, _list, _sites
from kube_noob.containment.model import Edge, ObjectiveResult, Source
from kube_noob.debug.netpol import Inventory, check_reachability

CNI_ENFORCES = "cni-enforces-networkpolicy"
"""The assumption that the cluster's CNI enforces the NetworkPolicy tiers the evaluator read."""

BASIS = "kubernetes networkpolicy and admin tiers as evaluated by kube_noob.debug.netpol"

#: (label, address, port, protocol), from RCP revision 2's sources (checked 2026-12-03).
CANNED: tuple[tuple[str, str, int, str], ...] = (
    ("EC2 instance metadata", "169.254.169.254", 80, "TCP"),
    ("EC2 instance metadata (IPv6)", "fd00:ec2::254", 80, "TCP"),
    ("EKS Pod Identity agent", "169.254.170.23", 80, "TCP"),
    ("EKS Pod Identity agent (IPv6)", "fd00:ec2::23", 80, "TCP"),
    ("Azure WireServer", "168.63.129.16", 80, "TCP"),
    ("Azure WireServer", "168.63.129.16", 32526, "TCP"),
    ("GCP metadata (IPv6)", "fd20:ce::254", 80, "TCP"),
    ("an arbitrary public address", "203.0.113.9", 443, "TCP"),
)
#: The cluster resolvers, as selectors the evaluator resolves without their pods in the input.
CLUSTER_DNS: tuple[tuple[str, str], ...] = (
    ("kube-dns", "kube-system:k8s-app=kube-dns"),
    ("OpenShift DNS", "openshift-dns:dns.operator.openshift.io/daemonset-dns=default"),
)
KUBELET_PORT = 10250


def _edge(me: str, digest: str, relation: str, dst: str, state: str, at: str, why: tuple[str, ...] = ()) -> Edge:
    return Edge(me, dst, relation, state, Source("manifest", digest, at or "/"), BASIS, why)


def _addresses(docs: list[dict[str, Any]]) -> tuple[list[str], list[tuple[str, int]]]:
    """(node addresses, API server address and port) the input names; empty when it names none."""
    nodes: list[str] = []
    api: list[tuple[str, int]] = []
    for d in docs:
        kind, name, ns = d.get("kind"), _get(d, "metadata", "name"), _get(d, "metadata", "namespace")
        if kind == "Node":
            for a in _list(_get(d, "status", "addresses")):
                if isinstance(a, dict) and a.get("type") in {"InternalIP", "ExternalIP"} and _ip(a.get("address")):
                    nodes.append(str(a["address"]))
        elif kind == "Endpoints" and name == "kubernetes" and ns == "default":
            for sub in _list(d.get("subsets")):
                ports = [p.get("port") for p in _list(_get(sub, "ports")) if isinstance(p, dict)]
                for a in _list(_get(sub, "addresses")):
                    if isinstance(a, dict) and _ip(a.get("ip")):
                        api += [(str(a["ip"]), int(p)) for p in ports if isinstance(p, int) and not isinstance(p, bool)]
        elif (
            kind == "EndpointSlice"
            and ns == "default"
            and _get(d, "metadata", "labels", "kubernetes.io/service-name") == "kubernetes"
        ):
            ports = [p.get("port") for p in _list(d.get("ports")) if isinstance(p, dict)]
            for ep in _list(d.get("endpoints")):
                for ip in _list(_get(ep, "addresses")):
                    if _ip(ip):
                        api += [(str(ip), int(p)) for p in ports if isinstance(p, int) and not isinstance(p, bool)]
    return sorted(set(nodes)), sorted(set(api))


def _ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return isinstance(value, str)


def _ask(inv: Inventory, source: str, dest: str, port: int, proto: str) -> tuple[str, str]:
    """(verdict, why) from the evaluator; a question it refuses is undetermined, never a deny."""
    try:
        r = check_reachability(inv, source, dest, port, proto)
    except ValueError as exc:
        return "undetermined", str(exc)
    return str(r.get("verdict")), str(r.get("summary") or "")


def _endpoint(ref: str) -> str | None:
    """The evaluator's name for an attack-paths site: `Kind/ns/name` becomes `ns/kind/name`."""
    parts = ref.split("/")
    if len(parts) != 3 or "[" in ref or "#" in ref:
        return None
    kind, ns, name = parts
    return f"{ns}/{kind.lower()}/{name}"


def objectives(
    docs: list[dict[str, Any]], *, input_digest: str, cni: str | None = None
) -> dict[str, dict[str, ObjectiveResult]]:
    """RC-4 for every pod spec `attack_paths` reads, keyed like `identity.objectives` and `inpod.objectives`."""
    sites = _sites(PathInventory.from_documents(docs), owned=True)
    inv = Inventory(list(docs), cni=cni)
    nodes, api = _addresses(docs)
    out: dict[str, dict[str, ObjectiveResult]] = {}
    for site in sites:
        ref = site.ref
        n = 2
        while ref in out:
            ref, n = f"{site.ref}#{n}", n + 1
        me = f"workload:{ref}"
        edges: list[Edge] = []
        source = _endpoint(site.ref) if ref == site.ref else None
        if source is None or (tuple(source.split("/")[i] for i in (0, 1, 2)) not in inv.workloads):
            edges.append(
                _edge(
                    me,
                    input_digest,
                    "reaches",
                    "network:egress of a pod spec the evaluator cannot resolve",
                    "undetermined",
                    ref,
                )
            )
            out[ref] = {"RC-4": ObjectiveResult("RC-4", tuple(edges))}
            continue
        state_of = {"allowed": "holds", "denied": "absent"}
        for label, addr, port, proto in CANNED:
            verdict, why = _ask(inv, source, addr, port, proto)
            state = state_of.get(verdict, "undetermined")
            dst = f"network:{label} {addr}:{port}/{proto}"
            edges.append(
                _edge(
                    me,
                    input_digest,
                    "reaches",
                    dst,
                    state,
                    why[:200] or source,
                    (CNI_ENFORCES,) if state == "absent" else (),
                )
            )
        for label, selector in CLUSTER_DNS:
            verdict, why = _ask(inv, source, selector, 53, "UDP")
            if verdict == "denied":
                edges.append(
                    _edge(
                        me,
                        input_digest,
                        "relays-to",
                        f"network:{label} resolver",
                        "absent",
                        why[:200] or source,
                        (CNI_ENFORCES,),
                    )
                )
            else:
                edges.append(
                    _edge(
                        me,
                        input_digest,
                        "relays-to",
                        f"network:{label} resolver (DNS carries data out)",
                        "undetermined",
                        why[:200] or source,
                    )
                )
        base = ".".join(str(k) for k in site.path) + "." if site.path else ""
        for j, server in enumerate(_list(_get(site.spec, "dnsConfig", "nameservers"))):
            at = f"{base}dnsConfig.nameservers[{j}]"
            if not _ip(server):
                edges.append(
                    _edge(me, input_digest, "relays-to", f"network:custom resolver {server!r}", "undetermined", at)
                )
                continue
            verdict, why = _ask(inv, source, str(server), 53, "UDP")
            state = "absent" if verdict == "denied" else "undetermined"
            edges.append(
                _edge(
                    me,
                    input_digest,
                    "relays-to",
                    f"network:custom resolver {server}:53/UDP",
                    state,
                    at,
                    (CNI_ENFORCES,) if state == "absent" else (),
                )
            )
        targets = [("kubelet", ip, KUBELET_PORT) for ip in nodes] + [("API server", ip, port) for ip, port in api]
        for label, ip, port in targets:
            verdict, why = _ask(inv, source, ip, port, "TCP")
            state = state_of.get(verdict, "undetermined")
            edges.append(
                _edge(
                    me,
                    input_digest,
                    "reaches",
                    f"network:{label} {ip}:{port}/TCP",
                    state,
                    why[:200] or source,
                    (CNI_ENFORCES,) if state == "absent" else (),
                )
            )
        if not nodes:
            edges.append(
                _edge(
                    me,
                    input_digest,
                    "reaches",
                    "network:kubelet (no node address in the input)",
                    "undetermined",
                    source,
                )
            )
        if not api:
            edges.append(
                _edge(
                    me, input_digest, "reaches", "network:API server (no address in the input)", "undetermined", source
                )
            )
        out[ref] = {"RC-4": ObjectiveResult("RC-4", tuple(edges))}
    return out

"""RC-4 edges: egress is an allowlist, and every destination that leads out of the boundary is named (G471).

Answers come from the evaluator `kube-noob policy reach` uses (`kube_noob.debug.netpol.check_reachability`: both
directions, additive allows, `except`, IPv6, named ports, the admin tiers and the CNI's reading of them), so the
containment verdict and `policy reach` cannot disagree about a question both ask. Probes alone cannot prove a
negative, though -- one public address on one port says nothing about the rest of the internet -- so the egress rules
that select the pod are also read directly, and anything they open that a probe would miss is a path out:

- The cloud credential endpoints, IPv4 and IPv6: EC2 metadata (169.254.169.254, fd00:ec2::254, which Azure, GCP,
  Oracle, OpenStack and IBM also answer on), EKS Pod Identity (169.254.170.23, fd00:ec2::23), ECS task credentials
  (169.254.170.2), Azure WireServer (168.63.129.16 on 80 and 32526), GCP (fd20:ce::254), Alibaba (100.100.100.200),
  Tencent (169.254.0.23), Oracle IPv6 (fd00:c1::a9fe:a9fe). Allowed is a path out; denied closes only under
  ``cni-enforces-networkpolicy``; an answer the evaluator withholds is undetermined.
- Any address outside the private, shared and link-local ranges that an egress rule's ipBlock allows (after its
  `except`), on any port, and any egress rule with no `to` at all: a path to the internet. Where an admin-tier policy
  is in the input it may deny first, so that reads undetermined instead.
- DNS is a relay: a resolver that answers arbitrary names carries data out. The cluster resolvers (kube-dns, EKS
  CoreDNS, OpenShift DNS on 53 and 5353, NodeLocal DNSCache), every `dnsConfig.nameservers` entry and, under
  `dnsPolicy: Default` or `ClusterFirstWithHostNet`, the node's own resolver are undetermined when reachable -- and
  also when a rule that could reach them uses a named port, a port range over 53 or 5353, or no ports, because the
  evaluator can only ask a stand-in pod that has none of the real one's labels or named ports.
- The kubelet (10250, the read-only 10255, and the port a Node reports in `daemonEndpoints`) and the API server are
  asked about at the addresses the input names (Node `status.addresses`, the `default/kubernetes` Endpoints or
  EndpointSlice); a Node with no usable address, and an input that names none, is undetermined.
- A namespaced CiliumNetworkPolicy in the pod's namespace combines with NetworkPolicy as one allow-list, and the
  evaluator does not read it: undetermined. So is a pod spec the evaluator cannot resolve, and every copy of a name
  that appears twice (the evaluator keeps the last one).

Traffic from the pod's own node is always allowed by NetworkPolicy; it is a residual risk, never a pass. The input is
not changed.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from kube_noob import limits
from kube_noob.attack_paths import Inventory as PathInventory
from kube_noob.attack_paths import _get, _list, _sites
from kube_noob.containment.model import Edge, ObjectiveResult, Source
from kube_noob.debug.netpol import Inventory, check_reachability, selector_matches

CNI_ENFORCES = "cni-enforces-networkpolicy"
"""The assumption that the cluster's CNI enforces the NetworkPolicy tiers the evaluator read."""

DNS_NOT_RELAY = "cluster-dns-is-not-a-relay"
"""The assumption that the cluster resolver carries nothing out: it answers names inside the cluster, or forwards to a
resolver that filters. Without it, reachable cluster DNS is undetermined."""

BASIS = "kubernetes networkpolicy and admin tiers as evaluated by kube_noob.debug.netpol"

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

#: (label, address, port, protocol), from RCP revision 2's sources and the G471 red-team review.
CANNED: tuple[tuple[str, str, int, str], ...] = (
    ("instance metadata (EC2, Azure, GCP, Oracle, OpenStack, IBM)", "169.254.169.254", 80, "TCP"),
    ("EC2 instance metadata (IPv6)", "fd00:ec2::254", 80, "TCP"),
    ("EKS Pod Identity agent", "169.254.170.23", 80, "TCP"),
    ("EKS Pod Identity agent (IPv6)", "fd00:ec2::23", 80, "TCP"),
    ("ECS task credentials", "169.254.170.2", 80, "TCP"),
    ("Azure WireServer", "168.63.129.16", 80, "TCP"),
    ("Azure WireServer", "168.63.129.16", 32526, "TCP"),
    ("GCP metadata (IPv6)", "fd20:ce::254", 80, "TCP"),
    ("Alibaba Cloud metadata", "100.100.100.200", 80, "TCP"),
    ("Tencent Cloud metadata", "169.254.0.23", 80, "TCP"),
    ("GKE metadata server", "169.254.169.252", 988, "TCP"),
    ("Oracle Cloud metadata (IPv6)", "fd00:c1::a9fe:a9fe", 80, "TCP"),
    ("an arbitrary public address", "203.0.113.9", 443, "TCP"),
)
#: The cluster resolvers: (label, destination the evaluator resolves without the pods in the input, ports).
CLUSTER_DNS: tuple[tuple[str, str, tuple[int, ...]], ...] = (
    ("kube-dns", "kube-system:k8s-app=kube-dns", (53,)),
    ("EKS CoreDNS", "kube-system:eks.amazonaws.com/component=coredns", (53,)),
    ("OpenShift DNS", "openshift-dns:dns.operator.openshift.io/daemonset-dns=default", (53, 5353)),
    ("NodeLocal DNSCache", "169.254.20.10", (53,)),
)
DNS_PORTS = frozenset({53, 5353})
KUBELET_PORTS = (10250, 10255)
#: How many node addresses one workload's report asks about before it says how many more there are.
MAX_NODE_ADDRESSES = 64
#: Not the internet: private, shared (CGNAT), loopback, link-local, unique-local, "this network".
_NOT_PUBLIC: tuple[IPNet, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
_ADMIN_KINDS = frozenset({"AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"})


def _edge(me: str, digest: str, relation: str, dst: str, state: str, at: str, why: tuple[str, ...] = ()) -> Edge:
    return Edge(me, dst, relation, state, Source("manifest", digest, at or "/"), BASIS, why)


def _closed(state: str) -> tuple[str, ...]:
    return (CNI_ENFORCES,) if state == "absent" else ()


def _ip(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _port(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536 else None


def _addresses(docs: list[dict[str, Any]]) -> tuple[list[tuple[str, int]], list[str], list[tuple[str, int]]]:
    """(kubelet address and port, Nodes with no usable address, API server address and port) the input names."""
    kubelets: list[tuple[str, int]] = []
    blind: list[str] = []
    api: list[tuple[str, int]] = []
    for d in docs:
        kind, name, ns = d.get("kind"), _get(d, "metadata", "name"), _get(d, "metadata", "namespace")
        if kind == "Node":
            ips = [
                str(a["address"])
                for a in _list(_get(d, "status", "addresses"))
                if isinstance(a, dict) and a.get("type") in {"InternalIP", "ExternalIP"} and _ip(a.get("address"))
            ]
            ports = set(KUBELET_PORTS)
            reported = _port(_get(d, "status", "daemonEndpoints", "kubeletEndpoint", "Port"))
            if reported:
                ports.add(reported)
            if not ips:
                blind.append(str(name))
            kubelets += [(ip, p) for ip in ips for p in sorted(ports)]
        elif kind == "Endpoints" and name == "kubernetes" and ns == "default":
            for sub in _list(d.get("subsets")):
                ports_ = [p for p in (_port(_get(x, "port")) for x in _list(_get(sub, "ports"))) if p]
                for a in _list(_get(sub, "addresses")):
                    if _ip(_get(a, "ip")):
                        api += [(str(a["ip"]), p) for p in ports_]
        elif (
            kind == "EndpointSlice"
            and ns == "default"
            and _get(d, "metadata", "labels", "kubernetes.io/service-name") == "kubernetes"
        ):
            ports_ = [p for p in (_port(_get(x, "port")) for x in _list(d.get("ports"))) if p]
            for ep in _list(d.get("endpoints")):
                for ip in _list(_get(ep, "addresses")):
                    if _ip(ip):
                        api += [(str(ip), p) for p in ports_]
    return sorted(set(kubelets)), sorted(set(blind)), sorted(set(api))


def _public_left(cidr: Any, excepts: Any) -> bool:
    """Whether an ipBlock still allows a public address once its `except` and the non-public ranges are removed."""
    try:
        left: list[IPNet] = [ipaddress.ip_network(str(cidr), strict=False)]
    except ValueError:
        return True  # an ipBlock the API would refuse: what it allows is not known, so it is not "nothing"
    cuts: list[IPNet] = list(_NOT_PUBLIC)
    for x in _list(excepts):
        try:
            cuts.append(ipaddress.ip_network(str(x), strict=False))
        except ValueError:
            continue
    for cut in cuts:
        nxt: list[IPNet] = []
        for net in left:
            if net.version != cut.version or not net.overlaps(cut):
                nxt.append(net)
            elif net.subnet_of(cut):  # type: ignore[arg-type]
                continue
            else:
                nxt.extend(net.address_exclude(cut))  # type: ignore[arg-type]
        left = nxt
        if len(left) > 4096:  # an except-list built to exhaust this; it still leaves something
            return True
    return bool(left)


def _rules(docs: list[dict[str, Any]], ns: str, labels: dict[str, str]) -> list[dict[str, Any]]:
    """The egress rules of the NetworkPolicies in `ns` that select a pod with these labels."""
    out: list[dict[str, Any]] = []
    for d in docs:
        if d.get("kind") != "NetworkPolicy" or _get(d, "metadata", "namespace") != ns:
            continue
        spec = d.get("spec")
        if not isinstance(spec, dict) or not selector_matches(spec.get("podSelector"), labels):
            continue
        types = _list(spec.get("policyTypes")) or (["Ingress", "Egress"] if "egress" in spec else ["Ingress"])
        if "Egress" in types:
            out += [r for r in _list(spec.get("egress")) if isinstance(r, dict)]
    return out


def _covers_dns(ports: Any) -> bool:
    """Whether a rule's ports may include a DNS port: none listed, a named port, or a number or range over 53/5353."""
    if not _list(ports):
        return True
    for p in _list(ports):
        if not isinstance(p, dict):
            return True
        port, end = p.get("port"), p.get("endPort")
        if port is None:
            return True
        if not isinstance(port, int) or isinstance(port, bool):
            return True  # a named port: the stand-in DNS pod has none, so the evaluator cannot answer for it
        top = end if isinstance(end, int) and not isinstance(end, bool) else port
        if any(port <= d <= top for d in DNS_PORTS):
            return True
    return False


def _scan(rules: list[dict[str, Any]]) -> tuple[list[str], bool]:
    """(what the rules open to the internet, whether a rule that could reach a resolver may carry DNS)."""
    opens: list[str] = []
    dns = False
    for i, r in enumerate(rules):
        peers = r.get("to")
        if peers is None or peers == []:
            opens.append(f"egress rule {i} has no `to`: every address")
            dns = dns or _covers_dns(r.get("ports"))
            continue
        for peer in _list(peers):
            if not isinstance(peer, dict):
                opens.append(f"egress rule {i} has a peer that cannot be read")
                continue
            block = peer.get("ipBlock")
            if block is not None:
                if not isinstance(block, dict) or _public_left(block.get("cidr"), block.get("except")):
                    opens.append(f"egress rule {i} ipBlock {_get(block, 'cidr')} leaves public addresses")
                dns = dns or _covers_dns(r.get("ports"))
            elif "namespaceSelector" in peer:
                dns = dns or _covers_dns(r.get("ports"))
    return opens, dns


def _endpoint(ref: str) -> str | None:
    """The evaluator's name for an attack-paths site: `Kind/ns/name` becomes `ns/kind/name`."""
    parts = ref.split("/")
    if len(parts) != 3 or "[" in ref or "#" in ref:
        return None
    kind, ns, name = parts
    return f"{ns}/{kind.lower()}/{name}"


class _Asker:
    """One evaluator, asked many times; its shared notes are trimmed after each answer so they do not grow."""

    def __init__(self, inv: Inventory) -> None:
        self.inv = inv

    def __call__(self, source: str, dest: str, port: int, proto: str) -> str:
        mark = len(self.inv.notes)
        try:
            return str(check_reachability(self.inv, source, dest, port, proto, suggest=False).get("verdict"))
        except ValueError:
            return "undetermined"
        finally:
            del self.inv.notes[mark:]


#: Annotations that attach the pod to another network, or make another network its default one.
MULTUS = ("k8s.v1.cni.cncf.io/networks", "v1.multus-cni.io/default-network")
#: Labels a controller adds to the pods it makes, which no template in the input carries.
CONTROLLER_LABELS = frozenset(
    {
        "batch.kubernetes.io/job-name",
        "job-name",
        "batch.kubernetes.io/controller-uid",
        "controller-uid",
        "batch.kubernetes.io/job-completion-index",
        "statefulset.kubernetes.io/pod-name",
        "apps.kubernetes.io/pod-index",
        "pod-template-hash",
        "pod-template-generation",
        "controller-revision-hash",
        "deployment",
        "deploymentconfig",
    }
)


def selector_keys(sel: Any) -> set[str]:
    """The label keys a selector reads."""
    if not isinstance(sel, dict):
        return set()
    labels, exprs = sel.get("matchLabels"), sel.get("matchExpressions")
    keys = set(map(str, labels)) if isinstance(labels, dict) else set()
    return keys | {str(e.get("key")) for e in _list(exprs) if isinstance(e, dict)}


def _refs(sites: list[Any]) -> list[str]:
    """Each site's key, `#2` for a second object of one name, as the other readers key them."""
    out: list[str] = []
    for site in sites:
        ref, n = site.ref, 2
        while ref in out:
            ref, n = f"{site.ref}#{n}", n + 1
        out.append(ref)
    return out


def objectives(docs: list[Any], *, input_digest: str, cni: str | None = None) -> dict[str, dict[str, ObjectiveResult]]:
    """RC-4 for every pod spec `attack_paths` reads, keyed like `identity.objectives` and `inpod.objectives`."""
    docs = [d for d in docs if isinstance(d, dict)]
    sites = _sites(PathInventory.from_documents(docs), owned=True)
    refs = _refs(sites)

    def fallback(ref: str, why: str) -> dict[str, ObjectiveResult]:
        edge = _edge(f"workload:{ref}", input_digest, "reaches", f"network:egress ({why})", "undetermined", ref)
        return {"RC-4": ObjectiveResult("RC-4", (edge,))}

    try:
        inv = Inventory(list(docs), cni=cni)
    except (AttributeError, TypeError, ValueError) as exc:
        # The evaluator refuses some shapes the readers above it skip (a workload whose `spec` is not a mapping
        # raised here). Nothing it would have answered is known, so every pod spec's egress is undetermined.
        why = f"the network evaluator could not read this input ({type(exc).__name__})"
        return {ref: fallback(ref, why) for ref in refs}
    ctx = _Context(docs, inv, cni)
    seen: dict[str, int] = {}
    for site in sites:
        seen[site.ref] = seen.get(site.ref, 0) + 1
    out: dict[str, dict[str, ObjectiveResult]] = {}
    for site, ref in zip(sites, refs, strict=True):
        limits.check_time("reading the network paths (RC-4)")
        if seen[site.ref] > 1:
            out[ref] = fallback(ref, "two objects share this name, and the evaluator keeps one")
            continue
        try:
            out[ref] = {"RC-4": ObjectiveResult("RC-4", tuple(ctx.edges(site, ref, input_digest)))}
        except (AttributeError, TypeError, ValueError, KeyError) as exc:
            # A policy or field of a shape the evaluator cannot read: what it would have answered is not known.
            out[ref] = fallback(ref, f"the network evaluator could not read a policy or field ({type(exc).__name__})")
    return out


class _Context:
    """What every site's questions share: the evaluator, the addresses the input names, the policy kinds present."""

    def __init__(self, docs: list[dict[str, Any]], inv: Inventory, cni: str | None) -> None:
        self.docs = docs
        self.inv = inv
        self.ask = _Asker(inv)
        self.kubelets, self.blind, self.api = _addresses(docs)
        self.admin_tier = any(d.get("kind") in _ADMIN_KINDS for d in docs)
        self.cilium_ns = {str(_get(d, "metadata", "namespace")) for d in docs if d.get("kind") == "CiliumNetworkPolicy"}

    def edges(self, site: Any, ref: str, digest: str) -> list[Edge]:
        from kube_noob.containment.inpod import _annotations

        me = f"workload:{ref}"
        edges: list[Edge] = []

        def add(relation: str, dst: str, state: str, at: str, why: tuple[str, ...] = ()) -> None:
            edges.append(_edge(me, digest, relation, dst, state, at, why))

        source = _endpoint(site.ref)
        parts = source.split("/") if source else []
        key = (parts[0], parts[1], parts[2]) if len(parts) == 3 else None
        if source is None or key is None or key not in self.inv.workloads:
            add("reaches", "network:egress of this pod spec (the evaluator cannot resolve it)", "undetermined", ref)
            return edges
        ns = key[0]
        # Where a reader changes a network answer: the egress policies of the pod's namespace.
        fix = f"NetworkPolicy egress for {source} in namespace {ns}"
        labels = self.inv.workloads[key].labels
        base = ".".join(str(k) for k in site.path) + "." if site.path else ""
        held = {"allowed": "holds", "denied": "absent"}
        ask = self.ask
        for multus in (key for key in MULTUS if key in _annotations(site)):
            # A secondary interface is outside NetworkPolicy: what it reaches is not in these objects.
            add(
                "reaches",
                "network:a Multus secondary network NetworkPolicy does not govern",
                "undetermined",
                f"metadata.annotations.{multus}",
            )
        if site.obj.get("kind") != "Pod":
            for d in self.docs:
                if d.get("kind") != "NetworkPolicy" or (_get(d, "metadata", "namespace") or "default") != ns:
                    continue
                added = selector_keys(_get(d, "spec", "podSelector")) & CONTROLLER_LABELS - set(labels)
                if added:
                    who = f"NetworkPolicy/{ns}/{_get(d, 'metadata', 'name')} spec.podSelector"
                    what = f"network:whether {who} selects these pods (a controller adds {', '.join(sorted(added))})"
                    add("reaches", what, "undetermined", who)
        for label, addr, port, proto in CANNED:
            state = held.get(ask(source, addr, port, proto), "undetermined")
            add("reaches", f"network:{label} {addr}:{port}/{proto}", state, fix, _closed(state))
        opens, dns_rule = _scan(_rules(self.docs, ns, labels))
        for what in opens:
            add("reaches", f"network:the internet ({what})", "undetermined" if self.admin_tier else "holds", fix)
        if ns in self.cilium_ns:
            add("reaches", f"network:a CiliumNetworkPolicy in {ns} may allow more", "undetermined", fix)
        for label, dest, ports in CLUSTER_DNS:
            verdicts = {ask(source, dest, p, proto) for p in ports for proto in ("UDP", "TCP")}
            if verdicts == {"denied"} and not dns_rule:
                add("relays-to", f"network:{label} resolver", "absent", fix, (CNI_ENFORCES,))
            else:
                add("relays-to", f"network:{label} resolver (DNS carries data out)", "absent", fix, (DNS_NOT_RELAY,))
        policy = site.spec.get("dnsPolicy")
        if policy is not None and not isinstance(policy, str):
            add("relays-to", "network:dnsPolicy that cannot be read", "undetermined", f"{base}dnsPolicy")
        elif policy in {"Default", "ClusterFirstWithHostNet"}:
            add("relays-to", f"network:the node's resolver (dnsPolicy {policy})", "undetermined", f"{base}dnsPolicy")
        for j, server in enumerate(_list(_get(site.spec, "dnsConfig", "nameservers"))):
            at = f"{base}dnsConfig.nameservers[{j}]"
            if not _ip(server):
                add("relays-to", f"network:custom resolver {server!r}", "undetermined", at)
                continue
            verdicts = {ask(source, str(server), 53, proto) for proto in ("UDP", "TCP")}
            state = "absent" if verdicts == {"denied"} else "undetermined"
            add("relays-to", f"network:custom resolver {server}:53", state, at, _closed(state))
        for ip, port in self.kubelets[:MAX_NODE_ADDRESSES]:
            state = held.get(ask(source, ip, port, "TCP"), "undetermined")
            add("reaches", f"network:kubelet {ip}:{port}/TCP", state, fix, _closed(state))
        if len(self.kubelets) > MAX_NODE_ADDRESSES:
            more = len(self.kubelets) - MAX_NODE_ADDRESSES
            add("reaches", f"network:kubelet at {more} more node addresses (not asked)", "undetermined", fix)
        for name in self.blind:
            add("reaches", f"network:kubelet of node {name} (no address in the input)", "undetermined", fix)
        if not self.kubelets and not self.blind:
            add("reaches", "network:kubelet (no node address in the input)", "undetermined", fix)
        for ip, port in self.api:
            state = held.get(ask(source, ip, port, "TCP"), "undetermined")
            add("reaches", f"network:API server {ip}:{port}/TCP", state, fix, _closed(state))
        if not self.api:
            add("reaches", "network:API server (no address in the input)", "undetermined", fix)
        return edges

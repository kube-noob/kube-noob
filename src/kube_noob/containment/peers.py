"""RC-4, sideways: which OTHER pods this pod can reach, and whether each of them is contained (G477).

A pod that cannot reach the internet, the node or the API server is still not contained if it may open a connection
to a pod that can. The probes in `containment.network` ask about fixed destinations, so an egress rule "to every pod
in every namespace" added no edge and the verdict stayed `contained`. This module follows those rules:

- **A pod in the input** that an egress rule selects, and whose own ingress policies do not deny every port the rule
  names, is a *peer*. So is a pod that mounts the same volume as a claim this pod can write.
- A peer that is itself contained adds nothing: code that reaches it is still inside. A peer that is not contained
  leaves this pod undetermined. It is never a proven path out, because an open connection is not a takeover -- that
  needs a weakness in what listens there, which no manifest shows.
- **Pods the input does not hold.** A selector that matches no pod here names something the verdict has not read. A
  selector that matches some may match more in the cluster, so that closes only under ``workload-input-complete``.
- **Private addresses.** An `ipBlock` that leaves no public address still leads somewhere nothing here describes.

Each of these may be declared inside the boundary in the containment profile (`spec.boundary`), by the name the
report prints. The declaration is an accepted assumption like any other: it is listed in every report that used it.

Containment of peers is a greatest fixed point: two contained pods that may only call each other are contained, and
one pod that is not takes every pod that may reach it with it. The input is not changed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kube_noob import limits
from kube_noob.attack_paths import Inventory as PathInventory
from kube_noob.attack_paths import _get, _list, _located_containers, _ns, _Site, _sites
from kube_noob.containment.model import Edge, Source
from kube_noob.containment.network import (
    _ADMIN_KINDS,
    BASIS,
    CLUSTER_DNS,
    CNI_ENFORCES,
    CONTROLLER_LABELS,
    DNS_PORTS,
    _Asker,
    _endpoint,
    _public_left,
    _refs,
    selector_keys,
)
from kube_noob.debug.netpol import Inventory, describe_selector, selector_matches, selector_problem

WORKLOADS_COMPLETE = "workload-input-complete"
"""The assumption that the workloads and volumes in the input are all the cluster has."""

BOUNDARY = "inside-the-boundary:"
"""Prefix of the assumption that one named destination is inside the boundary; the rest is a `spec.boundary` entry."""

#: How many peers one workload's report names before it says how many more there are.
MAX_PEERS = 50
#: How many pairs the network evaluator is asked about per workload. Past it a selected pod is simply a peer.
MAX_ASKED = 100


@dataclass(frozen=True)
class Peer:
    """Another pod spec in the input that this one can act on, how, and the field that opens it."""

    ref: str
    how: str
    at: str


@dataclass
class Sideways:
    """What one pod spec reaches beside it: edges already decided, and the peers whose own verdict decides theirs."""

    edges: list[Edge] = field(default_factory=list)
    peers: list[Peer] = field(default_factory=list)


def _egress_policies(docs: list[dict[str, Any]], ns: str, labels: dict[str, str]) -> list[dict[str, Any]]:
    """The NetworkPolicies of `ns` that isolate the egress of a pod with these labels."""
    out: list[dict[str, Any]] = []
    for d in docs:
        if d.get("kind") != "NetworkPolicy" or _ns(d) != ns:
            continue
        spec = d.get("spec")
        if not isinstance(spec, dict) or not selector_matches(spec.get("podSelector"), labels):
            continue
        types = _list(spec.get("policyTypes")) or (["Ingress", "Egress"] if "egress" in spec else ["Ingress"])
        if "Egress" in types:
            out.append(d)
    return out


def _numbers(ports: Any) -> list[tuple[int, str]] | None:
    """The (port, protocol) pairs a rule names, or None when it names every port, a range or a named port."""
    out: list[tuple[int, str]] = []
    for p in _list(ports):
        port = p.get("port") if isinstance(p, dict) else None
        if not isinstance(port, int) or isinstance(port, bool) or p.get("endPort") is not None:
            return None
        out.append((port, str(p.get("protocol") or "TCP").upper()))
    return out or None


#: (namespace, label) of each cluster resolver `network` asks about, as a NetworkPolicy peer selects it.
_RESOLVERS = {
    (ns, k, v)
    for _, dest, _ in CLUSTER_DNS
    if ":" in dest
    for ns, kv in [dest.split(":", 1)]
    for k, v in [kv.split("=", 1)]
}


def _a_cluster_resolver(peer: dict[str, Any]) -> bool:
    """A peer that selects one of the cluster resolvers and nothing else: its namespace by name, its pods by label."""
    names = _get(peer, "namespaceSelector", "matchLabels")
    labels = _get(peer, "podSelector", "matchLabels")
    if not isinstance(names, dict) or not isinstance(labels, dict) or set(names) != {"kubernetes.io/metadata.name"}:
        return False
    ns = names["kubernetes.io/metadata.name"]
    return not _get(peer, "podSelector", "matchExpressions") and any(
        (ns, k, v) in _RESOLVERS for k, v in labels.items()
    )


def _dns_only(rule: dict[str, Any]) -> bool:
    numbers = _numbers(rule.get("ports"))
    return numbers is not None and {p for p, _ in numbers} <= DNS_PORTS


def _admin_allows(docs: list[dict[str, Any]]) -> bool:
    """An admin-tier policy that allows egress, or that cannot be read: it is evaluated before NetworkPolicy, so the
    rules this module follows are not all of them."""
    for d in docs:
        if d.get("kind") not in _ADMIN_KINDS:
            continue
        rules = _get(d, "spec", "egress")
        if rules is None:
            continue
        if not isinstance(rules, list):
            return True
        for r in rules:
            if not isinstance(r, dict) or str(r.get("action")) not in {"Deny", "Pass"}:
                return True
    return False


class _Cluster:
    """The input, indexed once: pod specs with their namespace and labels, Namespaces, claims and volumes."""

    def __init__(self, docs: list[dict[str, Any]], cni: str | None) -> None:
        self.docs = docs
        paths = PathInventory.from_documents(docs)
        self.sites: list[_Site] = _sites(paths, owned=True)
        self.refs = _refs(self.sites)
        self.where = [(_ns(s.obj), {str(k): str(v) for k, v in s.labels.items()}) for s in self.sites]
        self.namespaces: dict[str, dict[str, str]] = {}
        for d in docs:
            if d.get("kind") == "Namespace":
                labels = _get(d, "metadata", "labels")
                self.namespaces[str(_get(d, "metadata", "name"))] = (
                    {str(k): str(v) for k, v in labels.items()} if isinstance(labels, dict) else {}
                )
        self.ask: _Asker | None
        self.known: set[tuple[str, str, str]]
        try:
            inv = Inventory(list(docs), cni=cni)
            self.ask, self.known = _Asker(inv), set(inv.workloads)
        except (AttributeError, TypeError, ValueError):
            self.ask, self.known = None, set()
        self.admin_allows = _admin_allows(docs)
        self.labels_read = _policy_label_keys(docs)
        # Indexed once (G507): each site's question and each peer's match used to walk every document and every site,
        # which made the read grow with the square of the input (76 s at 5,000 workloads).
        self.policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
        self.by_ns: dict[str, list[int]] = {}
        for n, (ns, _) in enumerate(self.where):
            self.by_ns.setdefault(ns, []).append(n)
        self._any_admin = any(d.get("kind") in _ADMIN_KINDS for d in docs)
        self._ingress_by_ns: dict[str, list[Any]] = {}
        for d in self.policies:
            spec = d.get("spec")
            if isinstance(spec, dict) and "Ingress" in (_list(spec.get("policyTypes")) or ["Ingress"]):
                self._ingress_by_ns.setdefault(_ns(d), []).append(spec.get("podSelector"))
        self.shut = [self._may_deny(n) for n in range(len(self.sites))]
        # A policy of a kind the evaluator does not enforce here may allow what NetworkPolicy denies: a Cilium,
        # Calico or Antrea policy, or an admin tier. With one in the input, "denied" is not believed.
        self.other_policies = any("Policy" in str(d.get("kind")) and d.get("kind") != "NetworkPolicy" for d in docs)
        self.storage = _Storage(docs)

    def _may_deny(self, n: int) -> bool:
        """Whether any policy in the input isolates the ingress of site `n`: the evaluator is asked only then, because
        nothing else can deny a connection an egress rule allows (500 open pods took 28 s of asking)."""
        ns, labels = self.where[n]
        if self._any_admin:
            return True
        return any(selector_matches(sel, labels) for sel in self._ingress_by_ns.get(ns, ()))

    def selects(self, peer: dict[str, Any], policy_ns: str, n: int) -> bool:
        """Whether a policy peer may select site `n`. A namespace whose labels the input does not carry, and a pod
        whose labels a controller or an operator completes, count as selected by a selector that reads them: "not seen
        to match" is not "does not match"."""
        ns, labels = self.where[n]
        ns_sel, pod_sel = peer.get("namespaceSelector"), peer.get("podSelector")
        if ns_sel is None:
            if ns != policy_ns:
                return False
        elif not selector_matches(ns_sel, {**self.namespaces.get(ns, {}), "kubernetes.io/metadata.name": ns}) and (
            ns in self.namespaces or _only_names(ns_sel)
        ):
            return False
        if pod_sel is None or self.sites[n].embedded or selector_matches(pod_sel, labels):
            return True
        return self.sites[n].obj.get("kind") != "Pod" and bool(selector_keys(pod_sel) & CONTROLLER_LABELS)

    def denied(self, i: int, j: int, rule: dict[str, Any]) -> bool:
        """Whether the evaluator says every port this rule names is denied between two pod specs. False whenever it
        cannot be asked, and whenever a policy reads labels the input does not carry: not knowing that a connection is
        refused leaves it open."""
        ns_keys, pod_keys = self.labels_read
        if pod_keys & CONTROLLER_LABELS or (
            ns_keys - {"kubernetes.io/metadata.name"}
            and not {self.where[i][0], self.where[j][0]} <= set(self.namespaces)
        ):
            return False
        numbers = _numbers(rule.get("ports"))
        src, dst = _endpoint(self.refs[i]), _endpoint(self.refs[j])
        if not self.shut[j] or self.other_policies or self.ask is None or numbers is None or src is None or dst is None:
            return False
        for e in (src, dst):
            ns, kind, name = e.split("/")
            if (ns, kind, name) not in self.known:
                return False
        ask = self.ask
        try:
            answers = {ask(src, dst, port, proto) for port, proto in numbers}
        except (AttributeError, KeyError, TypeError):
            return False
        return answers == {"denied"}


def _policy_label_keys(docs: list[dict[str, Any]]) -> tuple[set[str], set[str]]:
    """The (namespace, pod) label keys the NetworkPolicies in the input read, in any selector."""
    ns_keys: set[str] = set()
    pod_keys: set[str] = set()
    todo: list[Any] = [d.get("spec") for d in docs if d.get("kind") == "NetworkPolicy"]
    while todo:
        node = todo.pop()
        if isinstance(node, list):
            todo += node
        elif isinstance(node, dict):
            ns_keys |= selector_keys(node.get("namespaceSelector"))
            pod_keys |= selector_keys(node.get("podSelector"))
            todo += [v for k, v in node.items() if k in {"ingress", "egress", "from", "to"}]
    return ns_keys, pod_keys


def _only_names(sel: Any) -> bool:
    """A namespace selector that reads only `kubernetes.io/metadata.name`, which every Namespace carries."""
    return selector_keys(sel) == {"kubernetes.io/metadata.name"}


#: CSI volume attributes that name the share or bucket itself; a provisioner's own attributes do not.
_SHARE_ATTRIBUTES = ("bucketName", "bucket", "source", "share")


class _Storage:
    """Every name a claim's volume goes by, so that two claims of one volume, or of one share, are one place to write.

    A claim is known by its own name, by the PersistentVolume bound to it, and by what that volume points at: an NFS
    server and path (a path inside another one is inside it), a CSI driver and handle (an EFS access point is in its
    file system), or the bucket or share a CSI volume's attributes name."""

    def __init__(self, docs: list[dict[str, Any]]) -> None:
        pvs: dict[str, set[tuple[str, ...]]] = {}
        self.claim: dict[tuple[str, str], set[tuple[str, ...]]] = {}
        for d in docs:
            if d.get("kind") != "PersistentVolume":
                continue
            name, spec = str(_get(d, "metadata", "name")), d.get("spec")
            spec = spec if isinstance(spec, dict) else {}
            keys = pvs[name] = {("pv", name)}
            csi, nfs = spec.get("csi"), spec.get("nfs")
            if isinstance(csi, dict) and csi.get("volumeHandle"):
                driver, handle = str(csi.get("driver")), str(csi["volumeHandle"])
                keys.add(("csi", driver, handle.split(":", maxsplit=1)[0] if "efs" in driver else handle))
                attrs = csi.get("volumeAttributes")
                for k in _SHARE_ATTRIBUTES:
                    if isinstance(attrs, dict) and attrs.get(k):
                        keys.add(("share", driver, str(attrs[k])))
            if isinstance(nfs, dict) and nfs.get("path"):
                keys.add(("nfs", str(nfs.get("server")), "/" + str(nfs["path"]).strip("/")))
            for local in ("hostPath", "local"):
                if isinstance(spec.get(local), dict) and spec[local].get("path"):
                    keys.add(("host", "/" + str(spec[local]["path"]).strip("/")))
            ref = spec.get("claimRef")
            if isinstance(ref, dict) and ref.get("name"):
                self.claim.setdefault((str(ref.get("namespace") or "default"), str(ref["name"])), set()).update(keys)
        for d in docs:
            if d.get("kind") == "PersistentVolumeClaim":
                volume = _get(d, "spec", "volumeName")
                if isinstance(volume, str) and volume:
                    key = (_ns(d), str(_get(d, "metadata", "name")))
                    self.claim.setdefault(key, set()).update(pvs.get(volume, {("pv", volume)}))

    def keys(self, ns: str, claim: str) -> frozenset[tuple[str, ...]]:
        return frozenset({("pvc", ns, claim), *self.claim.get((ns, claim), set())})


def _claims(site: _Site, ns: str, storage: _Storage) -> list[tuple[frozenset[tuple[str, ...]], str, bool, str]]:
    """(the names its volume goes by, claim name, whether this pod can write it, field) for each claim a container of
    the pod mounts."""
    mounts: dict[str, list[dict[str, Any]]] = {}
    for _at, c in _located_containers(site.spec, site):
        for m in [*_list(c.get("volumeMounts")), *_list(c.get("volumeDevices"))]:
            if isinstance(m, dict):
                mounts.setdefault(str(m.get("name")), []).append(m)
    base = ".".join(str(k) for k in site.path) + "." if site.path else ""
    out: list[tuple[frozenset[tuple[str, ...]], str, bool, str]] = []
    for i, v in enumerate(_list(site.spec.get("volumes"))):
        source = v.get("persistentVolumeClaim") if isinstance(v, dict) else None
        claim = source.get("claimName") if isinstance(source, dict) else None
        if not isinstance(source, dict) or not isinstance(claim, str) or str(v.get("name")) not in mounts:
            continue
        read_only = source.get("readOnly") is True or all(m.get("readOnly") is True for m in mounts[str(v.get("name"))])
        out.append((storage.keys(ns, claim), claim, not read_only, f"{base}volumes[{i}].persistentVolumeClaim"))
    if site.obj.get("kind") == "StatefulSet":
        sts = str(_get(site.obj, "metadata", "name"))
        for i, t in enumerate(_list(_get(site.obj, "spec", "volumeClaimTemplates"))):
            name = _get(t, "metadata", "name")
            if isinstance(name, str) and name in mounts:
                read_only = all(m.get("readOnly") is True for m in mounts[name])
                at = f"spec.volumeClaimTemplates[{i}]"
                # Matched on the claim names the template makes, before anything resolves them to a volume.
                made = {
                    k for (cns, claim), ks in storage.claim.items() if cns == ns and _made(claim, name, sts) for k in ks
                }
                keys = frozenset({("template", ns, f"{name}-{sts}-"), *made})
                out.append((keys, f"{name}-{sts}-*", not read_only, at))
    return out


def _made(claim: str, template: str, sts: str) -> bool:
    prefix = f"{template}-{sts}-"
    return claim.startswith(prefix) and claim[len(prefix) :].isdigit()


def _same_volume(a: frozenset[tuple[str, ...]], b: frozenset[tuple[str, ...]]) -> bool:
    """Whether two sets of names name one place: a name in common, a claim a template makes, or one NFS path inside the
    other on the same server."""
    if a & b:
        return True
    for x in a:
        for y in b:
            for t, c in ((x, y), (y, x)):
                if (
                    t[0] == "template"
                    and c[0] == "pvc"
                    and t[1] == c[1]
                    and c[2].startswith(t[2])
                    and c[2][len(t[2]) :].isdigit()
                ):
                    return True
            if x[0] == y[0] in {"nfs", "host"} and x[:-1] == y[:-1]:
                p, q = x[-1], y[-1]
                if p == q or p.startswith(q.rstrip("/") + "/") or q.startswith(p.rstrip("/") + "/"):
                    return True
    return False


def _edge(me: str, digest: str, dst: str, state: str, at: str, why: tuple[str, ...] = ()) -> Edge:
    return Edge(me, dst, "reaches", state, Source("manifest", digest, at or "/"), BASIS, why)


def _say(peer: dict[str, Any], ns: str) -> str:
    pods = f"pods {describe_selector(peer['podSelector'])}" if peer.get("podSelector") is not None else "all pods"
    if peer.get("namespaceSelector") is not None:
        return f"{pods} in namespaces {describe_selector(peer['namespaceSelector'])}"
    return f"{pods} in namespace {ns}"


def _network(c: _Cluster, i: int, digest: str, out: Sideways) -> None:
    ns, labels = c.where[i]
    me = f"workload:{c.refs[i]}"
    policies = _egress_policies(c.policies, ns, labels)
    if not policies:
        out.edges.append(
            _edge(
                me,
                digest,
                "network:every pod in the cluster (no NetworkPolicy isolates this pod's egress)",
                "undetermined",
                f"NetworkPolicy egress in namespace {ns}",
            )
        )
        return
    if c.admin_allows:
        out.edges.append(
            _edge(
                me,
                digest,
                "network:pods an admin-tier policy allows before NetworkPolicy is read",
                "undetermined",
                "spec.egress of the admin-tier policies",
            )
        )
    asked = 0
    for pol in policies:
        name = str(_get(pol, "metadata", "name"))
        for r, rule in enumerate(_list(_get(pol, "spec", "egress"))):
            peers = rule.get("to") if isinstance(rule, dict) else None
            if not isinstance(rule, dict) or not isinstance(peers, list):
                continue  # no `to` is every address, which `network` reports
            for p, peer in enumerate(peers):
                at = f"NetworkPolicy/{ns}/{name} spec.egress[{r}].to[{p}]"
                if not isinstance(peer, dict):
                    continue  # `network` reports a peer that cannot be read
                if peer.get("ipBlock") is not None:  # `ipBlock: null` is unset, and the selectors beside it apply
                    block = peer["ipBlock"]
                    if isinstance(block, dict) and not _public_left(block.get("cidr"), block.get("except")):
                        cidr = str(block.get("cidr"))
                        out.edges.append(
                            _edge(
                                me,
                                digest,
                                f"network:private addresses {cidr}, which nothing in the input describes",
                                "absent",
                                at,
                                (f"{BOUNDARY}cidr {cidr}",),
                            )
                        )
                    continue
                problem = selector_problem(peer.get("podSelector")) or selector_problem(peer.get("namespaceSelector"))
                if problem:
                    out.edges.append(
                        _edge(me, digest, f"network:a peer that cannot be read ({at})", "undetermined", at)
                    )
                    continue
                if peer.get("podSelector") is None and peer.get("namespaceSelector") is None:
                    continue  # an empty peer matches nothing
                if _dns_only(rule) and _a_cluster_resolver(peer):
                    continue  # the cluster resolver: `network` reports it as a relay, under its own assumption
                # A peer with no namespaceSelector selects only pods of the policy's own namespace (`selects`).
                among = range(len(c.sites)) if peer.get("namespaceSelector") is not None else c.by_ns.get(ns, ())
                matched = [j for j in among if c.selects(peer, ns, j)]
                who = _say(peer, ns)
                # "Every namespace" that matches pods of this one only names pods the input does not hold.
                wide = peer.get("namespaceSelector") is not None and not _only_names(peer["namespaceSelector"])
                if not matched or (wide and all(c.where[j][0] == ns for j in matched)):
                    out.edges.append(
                        _edge(
                            me,
                            digest,
                            f"network:{who}, none of which the input holds",
                            "absent",
                            at,
                            (f"{BOUNDARY}{who}",),
                        )
                    )
                else:
                    held = f"network:{who} outside this input"
                    out.edges.append(_edge(me, digest, held, "absent", at, (WORKLOADS_COMPLETE,)))
                for j in matched:
                    if j == i:
                        continue
                    asked += 1
                    if asked <= MAX_ASKED and c.denied(i, j, rule):
                        dst = f"network:{c.refs[j]} by {at} (its ingress policies deny it)"
                        out.edges.append(_edge(me, digest, dst, "absent", at, (CNI_ENFORCES,)))
                    else:
                        out.peers.append(Peer(c.refs[j], "may open a connection", at))


def read(
    docs: list[Any],
    *,
    input_digest: str,
    cni: str | None = None,
    relays: dict[str, list[tuple[str, str]]] | None = None,
) -> dict[str, Sideways]:
    """What every pod spec `attack_paths` reads can reach beside it, keyed like the other readers. ``relays``: per
    workload, (scope, where) of each right its token holds to reach pods through the API server (G485)."""
    data = [d for d in docs if isinstance(d, dict)]
    c = _Cluster(data, cni)
    claims = [_claims(site, c.where[n][0], c.storage) for n, site in enumerate(c.sites)]
    out: dict[str, Sideways] = {}
    for i, ref in enumerate(c.refs):
        limits.check_time("reading what each pod can reach beside it (RC-4)")
        side = out[ref] = Sideways()
        try:
            _network(c, i, input_digest, side)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            why = f"network:peers of this pod (a policy could not be read: {type(exc).__name__})"
            side.edges.append(_edge(f"workload:{ref}", input_digest, why, "undetermined", ref))
        for volume, claim, writes, at in claims[i]:
            if not writes:
                continue
            side.edges.append(
                _edge(
                    f"workload:{ref}",
                    input_digest,
                    f"storage:claim {claim} as another pod outside this input reads it",
                    "absent",
                    at,
                    (WORKLOADS_COMPLETE,),
                )
            )
            for j, theirs in enumerate(claims):
                if j != i and any(_same_volume(volume, v) for v, *_ in theirs):
                    side.peers.append(Peer(c.refs[j], f"may write claim {claim}, which it mounts", at))
        for scope, at in (relays or {}).get(ref, []):
            me = f"workload:{ref}"
            what = f"network:pods in {scope} outside this input, through the API server"
            side.edges.append(_edge(me, input_digest, what, "absent", at, (WORKLOADS_COMPLETE,)))
            ns = scope.removeprefix("namespace ")
            for j, (where, _labels) in enumerate(c.where):
                if j != i and (scope == "cluster" or where == ns):
                    side.peers.append(Peer(c.refs[j], "may reach it through the API server (proxy, port-forward)", at))
        side.peers = sorted(set(side.peers), key=lambda p: (p.ref, p.how, p.at))
    return out


def inside(base: dict[str, str], reach: dict[str, Sideways], accepted: frozenset[str]) -> dict[str, bool]:
    """Whether each workload stays inside once its peers count: the greatest set of contained workloads none of which
    can act on a workload outside it, except one the profile declares inside the boundary."""
    held = {ref: state == "contained" for ref, state in base.items()}
    callers: dict[str, set[str]] = {}
    for ref, side in reach.items():
        for p in side.peers:
            if f"{BOUNDARY}{p.ref}" not in accepted:
                callers.setdefault(p.ref, set()).add(ref)
    lost = [ref for ref in {*held, *callers} if not held.get(ref, False)]
    while lost:
        for caller in callers.get(lost.pop(), ()):
            if held.get(caller):
                held[caller] = False
                lost.append(caller)
    return held


def edges_for(ref: str, side: Sideways, held: dict[str, bool], *, input_digest: str) -> list[Edge]:
    """The RC-4 edges of one workload's peers, once every workload's own verdict is known."""
    me = f"workload:{ref}"
    out: list[Edge] = []
    open_peers = [p for p in side.peers if not held.get(p.ref, False)]
    if len(open_peers) < len(side.peers):
        what = f"peer:{len({p.ref for p in side.peers if held.get(p.ref)})} pod spec(s) it can act on, all contained"
        out.append(_edge(me, input_digest, what, "absent", side.peers[0].at))
    for p in open_peers[:MAX_PEERS]:
        dst = f"peer:{p.ref}, which is not contained ({p.how})"
        out.append(_edge(me, input_digest, dst, "absent", p.at, (f"{BOUNDARY}{p.ref}",)))
    if len(open_peers) > MAX_PEERS:
        more = len(open_peers) - MAX_PEERS
        out.append(
            _edge(me, input_digest, f"peer:{more} more that are not contained", "undetermined", open_peers[-1].at)
        )
    return out

"""``kube-noob posture placement``: where pods may land, and whether what should keep them apart does (G656).

A cluster is divided with labels, taints and runtime classes, and each has a way to be there and to do nothing:

- a control-plane node holds the keys of the cluster, and a pod with a broad toleration lands beside them;
- "only on the payment nodes" rests on a label. The API server lets a node set most labels on itself
  (plugin/pkg/admission/noderestriction), so whoever holds one node can have those pods sent there;
- a RuntimeClass called ``gvisor`` is a sandbox only when the handler it names starts one;
- a pod started from a file on a node passes no admission policy, and shows as a mirror pod;
- a host port is open to the internet on a node that has a public address.

Which node takes which pod is worked out with the filters of `kube_noob.room`.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import limits, room
from kube_noob import node_runtime as nr
from kube_noob.attack_paths import controller_refs
from kube_noob.audit.podspec import pod_templates
from kube_noob.yamlio import Document

Obj = dict[str, Any]

_K8S = "https://kubernetes.io/docs/"
_TAINTS = f"{_K8S}concepts/scheduling-eviction/taint-and-toleration/"
_LABELS = f"{_K8S}concepts/scheduling-eviction/assign-pod-node/#node-isolation-restriction"
_CLASSES = f"{_K8S}concepts/containers/runtime-class/"
_STATIC = f"{_K8S}tasks/configure-pod-container/static-pod/"
_SERVICES = f"{_K8S}concepts/services-networking/service/#type-nodeport"
_CONTROL_PLANE = {"node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master"}
_RESTRICTED = "node-restriction.kubernetes.io"
#: What a node may set on itself although it is in a domain of Kubernetes (kubelet/pkg/apis/well_known_labels.go)
_KUBELETS = {
    "kubernetes.io/hostname", "kubernetes.io/os", "kubernetes.io/arch", "beta.kubernetes.io/os",
    "beta.kubernetes.io/arch", "topology.kubernetes.io/zone", "topology.kubernetes.io/region",
    "failure-domain.beta.kubernetes.io/zone", "failure-domain.beta.kubernetes.io/region",
    "beta.kubernetes.io/instance-type", "node.kubernetes.io/instance-type",
}  # fmt: skip
_KUBELETS_DOMAINS = ("kubelet.kubernetes.io", "node.kubernetes.io")
#: Programs that start an ordinary container, on the kernel of the node
_ORDINARY = {"runc", "crun", "youki"}
_SANDBOX = re.compile(
    r"gvisor|runsc|kata|sandbox|firecracker|qemu|clh|confidential|isolat|secure|untrusted|microvm|\bvm\b"
)
#: Static pods of the usual ways to set a cluster up
_USUAL = re.compile(
    r"(openshift-)?kube-(apiserver|controller-manager|scheduler|proxy|vip)|etcd(-.+)?|cloud-controller-manager|"
    r"haproxy|keepalived|coredns|nginx-proxy|openshift-kube-scheduler"
)
_MIRROR, _SOURCE = "kubernetes.io/config.mirror", "kubernetes.io/config.source"
_MANY = 10

_LIMITS = [
    "It says where the scheduler may put a pod. A free resource, a volume or another pod may still keep it away today.",
    "Who may create a pod may give it any toleration and any node name, unless an admission policy refuses that: "
    "`policy` and `verify` answer that, and this does not.",
    "That a node cannot set a label under node-restriction.kubernetes.io/ is the work of the NodeRestriction plugin of "
    "the API server, which `audit cluster-policy` or the API server's flags show.",
    "Firewalls and security groups of a cloud are not in the files: an address that is public may be closed.",
    "A pod in a file on a node that the API server refused has no mirror pod, and only the node's kubelet knows it.",
]


@dataclass
class Sources:
    files: Sequence[tuple[str, Sequence[Document]]]
    containerd: tuple[str, str] | None = None
    crio: tuple[str, str] | None = None


@dataclass
class _Site:
    """One workload: the pods it asks for, by its template, and those that run."""

    ref: str
    namespace: str
    kind: str
    templates: list[Obj] = field(default_factory=list)
    live: list[Obj] = field(default_factory=list)

    @property
    def asked(self) -> list[Obj]:
        """What the scheduler is asked for its next pod: the template, and what admission made of it in those that run.
        A pod of its own stays where it is, and one of a DaemonSet names its node, so there the template says more."""
        if self.kind == "Pod" or (self.kind == "DaemonSet" and self.templates):
            return self.templates or self.live
        return [*self.templates, *({**p, "spec": {**p["spec"], "nodeName": None}} for p in self.live)]


def _system(namespace: str) -> bool:
    return namespace in ("kube-system", "kube-public", "kube-node-lease") or namespace.startswith("openshift-")


def _some(names: Iterable[str]) -> str:
    held = sorted(set(names))
    more = f" and {len(held) - _MANY} more" if len(held) > _MANY else ""
    return ", ".join(held[:_MANY]) + more


def forgeable(label: str) -> bool:
    """Whether the API server lets a node set this label on itself (NodeRestriction, getForbiddenLabels)."""
    domain, slash, _ = label.partition("/")
    if not slash:
        return True

    def under(*domains: str) -> bool:
        return any(domain == d or domain.endswith(f".{d}") for d in domains)

    if under(_RESTRICTED):
        return False
    return not under("kubernetes.io", "k8s.io") or label in _KUBELETS or under(*_KUBELETS_DOMAINS)


class _Cluster:
    def __init__(self, st: nr._Report, files: Sequence[tuple[str, Sequence[Document]]]) -> None:
        self.nodes: dict[str, Obj] = {}
        self.classes: dict[str, Obj] = {}
        self.services: list[Obj] = []
        self.sites: dict[str, _Site] = {}
        pods: list[Obj] = []
        owners: dict[tuple[str, str, str], Obj] = {}
        templates: list[tuple[Document, list[Any]]] = []
        for path, held in files:
            for d in held:
                o = d.data
                if not isinstance(o, dict) or not isinstance(o.get("kind"), str) or not room._name(o):
                    st.open(
                        f"unread:{path}:{d.start_line}", f"{path}:{d.start_line} is no Kubernetes object with a name"
                    )
                    continue
                kind, group = o["kind"], str(o.get("apiVersion") or "").rpartition("/")[0]
                if kind == "Node" and not group:
                    self.nodes[room._name(o)] = o
                elif kind == "RuntimeClass":
                    self.classes[room._name(o)] = o
                elif kind == "Service" and not group:
                    self.services.append(o)
                elif kind == "Pod" and not group:
                    pods.append(o)
                elif found := pod_templates(d):
                    owners[kind, room._namespace(o), room._name(o)] = o
                    templates.append((d, found))
        self.control = {n for n, o in self.nodes.items() if set(room._labels(o)) & _CONTROL_PLANE}
        for p in pods:
            if not isinstance(p.get("spec"), dict):
                st.open(f"unread:{room._namespace(p)}/{room._name(p)}", f"the pod {room._name(p)} has no spec")
            elif room._get(p, "status", "phase") not in ("Succeeded", "Failed"):
                self._site(p, owners).live.append(p)
        for d, found in templates:
            o = d.data
            if room._get(o, "spec", "replicas") == 0 or room._get(o, "status", "completionTime"):
                continue
            site = self._site(o, owners)
            for t in found:
                meta = {"namespace": room._namespace(o), "name": room._name(o)}
                site.templates.append(self._admitted({"metadata": meta, "spec": t.spec}))
        self.pods = [p for s in self.sites.values() for p in s.live]

    def _site(self, o: Obj, owners: Mapping[tuple[str, str, str], Obj]) -> _Site:
        ns = room._namespace(o)
        kind, name = str(o["kind"]), room._name(o)
        for _ in range(5):
            refs = controller_refs(o)
            if not refs:
                break
            kind, name = str(refs[0].get("kind")), str(refs[0].get("name"))
            if (kind, ns, name) not in owners:
                break
            o = owners[kind, ns, name]
        ref = f"{kind}/{ns}/{name}"
        return self.sites.setdefault(ref, _Site(ref, ns, kind))

    def _admitted(self, pod: Obj) -> Obj:
        """A pod with what the API server adds for its RuntimeClass (plugin/pkg/admission/runtimeclass)."""
        held = self.classes.get(str(pod["spec"].get("runtimeClassName") or ""))
        adds = room._get(held, "scheduling")
        if not isinstance(adds, dict):
            return pod
        spec = dict(pod["spec"])
        chosen, tolerated = adds.get("nodeSelector"), adds.get("tolerations")
        if isinstance(chosen, dict) and isinstance(spec.get("nodeSelector") or {}, dict):
            spec["nodeSelector"] = {**(spec.get("nodeSelector") or {}), **chosen}
        if isinstance(tolerated, list) and isinstance(spec.get("tolerations") or [], list):
            spec["tolerations"] = [*(spec.get("tolerations") or []), *tolerated]
        return {**pod, "spec": spec}

    def taints(self, node: Obj) -> list[Obj]:
        """The taints somebody put on a node. Those of its state (not-ready, disk-pressure) come and go."""
        held = room._dicts(room._get(node, "spec", "taints"), f"the taints of node {room._name(node)}")
        return [t for t in held if not str(t.get("key")).startswith("node.kubernetes.io/")
                and t.get("effect") in room._NO_SCHEDULE]  # fmt: skip

    def tolerated(self, pod: Obj, node: Obj) -> bool:
        return all(room._tolerates(pod, t) for t in self.taints(node))

    def takes(self, pod: Obj, node: Obj) -> bool:
        """Whether a node may get this pod. A pod that names its node passes the scheduler by, and with it the taints
        that only keep pods from being scheduled."""
        named = room._get(pod, "spec", "nodeName")
        if named:
            return bool(named == room._name(node))
        return self.tolerated(pod, node) and room._wants_node(pod, node)


# -- the control plane -------------------------------------------------------------------------------------------------


def _control_plane(st: nr._Report, c: _Cluster, judge: Callable[[_Site, Callable[[], None]], None]) -> None:
    if not c.control:
        st.notes.append("no node is marked as a control-plane node: a managed cluster does not show its own")
        return
    if c.control == set(c.nodes):
        st.notes.append("every node is a control-plane node, so every pod runs beside the keys of the cluster")
        return
    bare = {n for n in c.control if not c.taints(c.nodes[n])}
    if bare:
        st.find(
            f"control-plane:open@{nr._digest(sorted(bare))}", "medium",
            f"control-plane nodes take any pod: {_some(bare)}",
            "No taint keeps pods away. Whoever breaks out of a container there has the keys of the cluster and its "
            "etcd.",
            "Put the taint node-role.kubernetes.io/control-plane:NoSchedule back. On OpenShift: mastersSchedulable: "
            "false in the Scheduler named cluster.", _TAINTS,
        )  # fmt: skip
    system = 0
    for site in c.sites.values():

        def one(site: _Site = site) -> None:
            nonlocal system
            there = {str(room._get(p, "spec", "nodeName")) for p in site.live} & c.control
            may = {n for n in c.control - bare for p in site.asked if c.takes(p, c.nodes[n])} | (there - bare)
            if not may or any(_mirror(p) for p in site.live):
                return
            if _system(site.namespace):
                system += 1
                return
            now = f"It runs on {_some(there)} now. " if there else "None of its pods is there now. "
            st.find(
                f"control-plane:{site.ref}", "low" if site.kind == "DaemonSet" else "medium",
                f"{site.ref} may run on control-plane nodes",
                f"Its tolerations let it onto {_some(may)}. {now}Whoever breaks out of it there has the keys of the "
                "cluster and its etcd.",
                "Take the toleration out, or name the taints it needs in place of tolerating all of them.", _TAINTS,
            )  # fmt: skip

        judge(site, one)
    if system:
        st.notes.append(f"{system} workloads of the system's own namespaces may run on control-plane nodes too")


# -- isolation that rests on a label -----------------------------------------------------------------------------------


def _drawn(pod: Obj, node: Obj) -> list[str] | None:
    """The labels a node would have to set on itself for its nodeSelector and required affinity to hold there; None
    when one of them is not the node's to set."""
    have = room._labels(node)
    wanted = room._dict(room._get(pod, "spec", "nodeSelector"), "its nodeSelector")
    needed = {str(k) for k, v in wanted.items() if have.get(str(k)) != str(v)}
    path = ("affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms")
    terms = room._get(pod, "spec", *path)
    if terms is not None:
        ways = []
        for t in room._dicts(terms, "a node affinity"):
            held = room._dicts(t.get("matchExpressions"), "a node affinity")
            fields = room._dicts(t.get("matchFields"), "a node affinity")
            by_name = {"metadata.name": room._name(node)}
            if (held or fields) and all(room._requirement(f, by_name) for f in fields):
                ways.append({str(r.get("key")) for r in held if not room._requirement(r, have)})
        ways = [w for w in ways if all(map(forgeable, w))]
        if not ways:
            return None
        needed |= min(ways, key=lambda w: (len(w), sorted(w)))
    return sorted(needed) if all(map(forgeable, needed)) else None


def _asks_for_a_device(pod: Obj) -> bool:
    for c in room._dicts(room._get(pod, "spec", "containers"), "its containers"):
        limits_, claims = room._get(c, "resources", "limits"), room._get(c, "resources", "claims")
        if claims or (isinstance(limits_, dict) and any("/" in str(k) for k in limits_)):
            return True
    return False


def _labels(st: nr._Report, c: _Cluster, judge: Callable[[_Site, Callable[[], None]], None]) -> None:
    workers = [n for name, n in c.nodes.items() if name not in c.control or c.control == set(c.nodes)]
    steered: list[str] = []
    for site in c.sites.values():

        def one(site: _Site = site) -> None:
            for pod in site.asked:
                if room._get(pod, "spec", "nodeName"):
                    continue
                own = [n for n in workers if room._wants_node(pod, n)]
                others = [n for n in workers if n not in own and c.tolerated(pod, n)]
                drawn = {room._name(n): d for n in others if (d := _drawn(pod, n))}
                if not own or not drawn:
                    continue
                #: Nodes kept for it: a taint that it tolerates by name
                kept = {str(t["key"]) for n in own for t in c.taints(n) if t.get("key") and _by_name(pod, t)}
                if not kept or _asks_for_a_device(pod) or _system(site.namespace):
                    steered.append(site.ref)
                    return
                named = sorted({x for d in drawn.values() for x in d})
                st.find(
                    f"label:{site.ref}@{'+'.join(named)}", "medium",
                    f"another node can have {site.ref} sent to it",
                    f"It has nodes of its own (taint {_some(kept)}) and finds them by the label {_some(named)}, which "
                    f"a node may set on itself. Whoever holds one of {_some(drawn)} can do that, and gets its next "
                    "pod with its Secrets.",
                    f"Choose the nodes by a label under {_RESTRICTED}/, which a node may not set.", _LABELS,
                )  # fmt: skip
                return

        judge(site, one)
    if steered:
        st.notes.append(
            f"{len(set(steered))} workloads choose their nodes by a label that a node may set on itself. That is fine "
            f"for hardware and keeps nobody apart: {_some(steered)}"
        )


def _by_name(pod: Obj, taint: Obj) -> bool:
    held = room._dicts(room._get(pod, "spec", "tolerations"), "its tolerations")
    return any(t.get("key") == taint.get("key") for t in held)


# -- runtime classes ---------------------------------------------------------------------------------------------------


def _program(r: Obj, handler: str, crio: bool) -> str:
    """What a handler of a runtime's configuration starts: runc, crun, or the name of something else."""
    if crio:
        if nr._get(r, "runtime_type") == "vm":
            return nr._get(r, "runtime_path") or "a virtual machine"
        return (nr._get(r, "runtime_path") or handler).rpartition("/")[2]
    kind = nr._get(r, "runtime_type") or ""
    named = (nr._get(r, "options", "BinaryName") or nr._get(r, "runtime_engine") or "").rpartition("/")[2]
    path = (nr._get(r, "runtime_path") or "").rpartition("/")[2]
    if re.fullmatch(r"io\.containerd\.(runc\.v[12]|runtime\.v1\.linux)", kind) and path in (
        "", "containerd-shim-runc-v2", "containerd-shim-runc-v1",
    ):  # fmt: skip
        return named or "runc"
    return path or kind


def _handlers(st: nr._Report, given: Sources) -> dict[str, str] | None:
    """What each handler starts, by the configuration of one node's runtime."""
    held: dict[str, str] | None = None
    for source, crio in ((given.containerd, False), (given.crio, True)):
        if source is None:
            continue
        try:
            d = nr._toml(*source)
            if crio:
                part = nr._table(d, "crio", "runtime")
            else:
                plugins = nr._table(d, "plugins")
                part = nr._table(
                    nr._effective(nr._table(plugins, nr._RUN) or nr._table(plugins, nr._CRI1)), "containerd"
                )
            runtimes = nr._table(part, "runtimes")
            if not runtimes:
                raise nr.NotRead(
                    "it names no handler: give the output of `containerd config dump` or `crio status config`"
                )
            held = {**(held or {}), **{k: _program(nr._table(runtimes, k), k, crio) for k in runtimes}}
        except nr.NotRead as exc:
            st.open(f"runtime:{source[0]}@{nr._digest(source[1])}", f"what {source[0]} says of the handlers: {exc}")
    return held


def _classes(st: nr._Report, c: _Cluster, given: Sources) -> None:
    starts = _handlers(st, given)
    users: dict[str, list[tuple[_Site, Obj]]] = defaultdict(list)
    for site in c.sites.values():
        for pod in site.asked:
            if name := room._get(pod, "spec", "runtimeClassName"):
                users[str(name)].append((site, pod))
    for name in sorted(users):
        refs = {s.ref for s, _ in users[name]}
        held = c.classes.get(name)
        if held is None:
            if c.classes:
                st.find(
                    f"class:{name}:missing", "medium",
                    f"there is no RuntimeClass {name}, and {_some(refs)} asks for it",
                    "The API server refuses such a pod, so the next one is not made.",
                    "Create the RuntimeClass, or take runtimeClassName out.", _CLASSES,
                )  # fmt: skip
            else:
                st.open(f"class:{name}", f"what the RuntimeClass {name} is, which {_some(refs)} asks for: export the "
                        "RuntimeClasses (kubectl get runtimeclasses -o yaml)")  # fmt: skip
            continue
        handler = str(held.get("handler") or "")
        lacks = {
            room._name(n) for _, pod in users[name] for n in c.nodes.values()
            if (there := _node_handlers(n)) and handler not in there and _may(c, pod, n)
        }  # fmt: skip
        if lacks:
            st.find(
                f"class:{name}:handler@{nr._digest(sorted(lacks))}", "medium",
                f"the handler {handler} of the RuntimeClass {name} is not on every node its pods may land on",
                f"{_some(lacks)} has no such handler, and {_some(refs)} may be put there. A pod does not start there.",
                "Name the nodes that have it in scheduling.nodeSelector of the RuntimeClass.", _CLASSES,
            )  # fmt: skip
        if starts is not None and handler not in starts and handler not in _ORDINARY:
            st.find(
                f"class:{name}:unknown-handler", "medium",
                f"the runtime's configuration has no handler {handler}, which the RuntimeClass {name} names",
                f"A pod of {_some(refs)} does not start on that node.",
                "Add the handler to the runtime, or keep these pods from that node.", _CLASSES,
            )  # fmt: skip
            continue
        program = (starts or {}).get(handler) or (handler if handler in _ORDINARY else "")
        if program in _ORDINARY:
            if _SANDBOX.search(name.lower()) or _SANDBOX.search(handler.lower()):
                st.find(
                    f"class:{name}:ordinary@{program}", "high",
                    f"the RuntimeClass {name} is no sandbox: it starts {program}",
                    f"Its handler {handler} starts an ordinary container on the kernel of the node. {_some(refs)} "
                    "runs with it and is kept apart no better than any other pod.",
                    "Give the handler the sandbox's own program in the runtime's configuration, and start it again.",
                    _CLASSES,
                )  # fmt: skip
            else:
                st.notes.append(f"the RuntimeClass {name} starts {program}, an ordinary container")
        elif program:
            st.notes.append(f"the RuntimeClass {name} starts {program}, on the node whose configuration was given")
        else:
            st.open(
                f"class:{name}:starts",
                f"what the handler {handler} of the RuntimeClass {name} starts: only the runtime of the node knows. "
                "Give the output of `containerd config dump` with --containerd, or of `crio status config` with --crio",
            )


def _node_handlers(node: Obj) -> set[str]:
    held = room._get(node, "status", "runtimeHandlers")
    return {str(h.get("name") or "") for h in held if isinstance(h, dict)} if isinstance(held, list) else set()


def _may(c: _Cluster, pod: Obj, node: Obj) -> bool:
    try:
        return c.takes(pod, node)
    except room.Unknown:
        return False


# -- pods from a file on a node ----------------------------------------------------------------------------------------


def _annotations(o: Obj) -> Obj:
    held = room._get(o, "metadata", "annotations")
    return held if isinstance(held, dict) else {}


def _mirror(pod: Obj) -> bool:
    return _MIRROR in _annotations(pod)


def _static(st: nr._Report, c: _Cluster) -> None:
    """A component that is on every node of its kind belongs to how the cluster was set up. One that is not does not."""
    held: dict[tuple[str, str], set[str]] = defaultdict(set)
    for p in c.pods:
        if not _mirror(p):
            continue
        node = str(room._get(p, "spec", "nodeName") or "")
        ns, name = room._namespace(p), room._name(p).removesuffix(f"-{node}")
        owners = room._get(p, "metadata", "ownerReferences")
        if not (isinstance(owners, list) and any(isinstance(o, dict) and o.get("kind") == "Node" for o in owners)):
            st.find(
                f"static:claimed:{ns}/{room._name(p)}", "medium",
                f"{ns}/{room._name(p)} says it is a mirror pod and is none",
                f"It has the annotation {_MIRROR} and belongs to no node. Tools that pass over mirror pods pass over "
                "it.",
                "Find out who made it, and delete it.", _STATIC,
            )  # fmt: skip
            continue
        if _annotations(p).get(_SOURCE) == "http":
            st.find(
                f"static:http:{ns}/{name}@{node}", "medium", f"{node} takes the pod {ns}/{name} from a web address",
                "Whoever answers at that address decides what runs on the node, and no admission policy sees it.",
                "Take staticPodURL out of the kubelet's configuration, and use a file on the node.", _STATIC,
            )  # fmt: skip
        held[ns, name].add(node)
    usual = []
    for (ns, name), nodes in sorted(held.items()):
        odd = []
        for kind in (c.control, set(c.nodes) - c.control):
            here = nodes & kind
            if here and not (here == kind and (len(kind) > 1 or _USUAL.fullmatch(name))):
                odd += sorted(here)
        odd += sorted(nodes - set(c.nodes))
        if not odd:
            usual.append(f"{ns}/{name}")
            continue
        st.find(
            f"static:{ns}/{name}@{nr._digest(odd)}", "medium",
            f"{ns}/{name} is started from a file on {_some(odd)}, and not on the other nodes of its kind",
            "The kubelet starts it without asking the API server: no admission policy sees it, and deleting the pod "
            "does nothing. Somebody with root on a node can put such a file there.",
            "Look at the file in the kubelet's staticPodPath on that node, and find out who put it there.", _STATIC,
        )  # fmt: skip
    if usual:
        st.notes.append(f"started from a file on every node of their kind: {_some(usual)}")


# -- nodes with a public address ---------------------------------------------------------------------------------------


def _public(node: Obj) -> list[str]:
    out = []
    for a in room._dicts(room._get(node, "status", "addresses"), f"the addresses of node {room._name(node)}"):
        if a.get("type") not in ("ExternalIP", "InternalIP"):
            continue
        try:
            at = ipaddress.ip_address(str(a.get("address")))
        except ValueError:
            continue
        # Every node of an IPv6 network has such an address, and only as an ExternalIP it says something.
        if at.is_global and (at.version == 4 or a["type"] == "ExternalIP"):
            out.append(str(at))
    return out


def _ports(pod: Obj) -> set[str]:
    spec = room._dict(pod.get("spec"), "its spec")
    held = {f"{n}/{proto}" for ip, proto, n in room._host_ports(pod) if not _loopback(ip)}
    if spec.get("hostNetwork") is True:
        for c in room._dicts(spec.get("containers"), "its containers"):
            for p in room._dicts(c.get("ports"), "its ports"):
                if isinstance(p.get("containerPort"), int) and not _loopback(str(p.get("hostIP") or "")):
                    held.add(f"{p['containerPort']}/{p.get('protocol') or 'TCP'}")
    return held


def _loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _addresses(st: nr._Report, c: _Cluster, judge: Callable[[_Site, Callable[[], None]], None]) -> None:
    public = {n for n, o in c.nodes.items() if _public(o)}
    if not public:
        return
    fix = "Give the nodes private addresses, or close these ports in the firewall and accept this."
    st.notes.append(f"{len(public)} of {len(c.nodes)} nodes have a public address: {_some(public)}. The kubelet "
                    "listens there too (port 10250): `posture kubelet` says whom it answers")  # fmt: skip
    own = []
    for site in c.sites.values():

        def one(site: _Site = site) -> None:
            found = [(ports, str(room._get(p, "spec", "nodeName"))) for p in site.live if (ports := _ports(p))]
            where = {n for _, n in found} & public
            if not where:
                return
            listed = sorted({x for held, n in found if n in public for x in held})
            if _system(site.namespace):
                own.append(site.ref)
                return
            st.find(
                f"public:{site.ref}@{'+'.join(listed)}", "medium",
                f"{site.ref} listens at a public address of its node: {_some(listed)}",
                f"It takes these ports of the node itself, on {_some(where)}. No Service or Ingress stands before it, "
                "and whether a firewall does is not in the files.",
                fix, _SERVICES,
            )  # fmt: skip

        judge(site, one)
    if own:
        st.notes.append(f"workloads of the system's own namespaces listen at public addresses too: {_some(own)}")
    behind = 0
    for s in c.services:
        kind = room._get(s, "spec", "type")
        ports = [
            str(p.get("nodePort")) for p in room._dicts(room._get(s, "spec", "ports"), "its ports") if p.get("nodePort")
        ]
        if not ports or kind not in ("NodePort", "LoadBalancer"):
            continue
        if kind == "LoadBalancer":
            behind += 1
            continue
        ref = f"{room._namespace(s)}/{room._name(s)}"
        st.find(
            f"public:Service/{ref}@{'+'.join(sorted(ports))}", "medium",
            f"the Service {ref} is open at the public addresses of the nodes: port {_some(ports)}",
            f"A NodePort is open on every node, and {_some(public)} has a public address. Whether a firewall stands "
            "before it is not in the files.",
            fix, _SERVICES,
        )  # fmt: skip
    if behind:
        st.notes.append(f"{behind} Services of the type LoadBalancer are open at the nodes' own addresses as well, "
                        "past the load balancer, unless allocateLoadBalancerNodePorts is false")  # fmt: skip


# -- the report --------------------------------------------------------------------------------------------------------


def report(given: Sources, accepted: Iterable[str] = ()) -> Obj:
    st = nr._Report()
    c = _Cluster(st, given.files)

    def judge(site: _Site, work: Callable[[], None]) -> None:
        limits.check_time("placing the pods")
        try:
            work()
        except room.Unknown as exc:
            st.open(f"unread:{site.ref}", f"where {site.ref} may run: {exc}")

    if not c.nodes:
        st.open("no-Node", "where anything may run: no Node is in the files. Export them (kubectl get nodes -o yaml)")
    if not c.sites:
        st.open("no-Pod", "what runs: neither a pod nor a workload is in the files. Export them")
    elif not any(s.live for s in c.sites.values()):
        st.open("no-live-Pod", "what runs where now, and what was started from a file on a node: no running pod is in "
                "the files. Export them (kubectl get pods -A -o yaml)")  # fmt: skip
    parts: tuple[Callable[[], None], ...] = (
        lambda: _control_plane(st, c, judge),
        lambda: _labels(st, c, judge),
        lambda: _classes(st, c, given),
        lambda: _static(st, c),
        lambda: _addresses(st, c, judge),
    )
    for part in parts if c.nodes else ():
        try:
            part()
        except room.Unknown as exc:
            st.open(f"unread@{nr._digest(str(exc))}", str(exc))
    return nr.settled(st, accepted, _LIMITS)


exit_code = nr.exit_code


def text(r: Obj) -> str:
    return nr.text(r, "placement")

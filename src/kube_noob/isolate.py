"""``kube-noob policy default-deny``: switch on default-deny one namespace after the other, and cut nothing (G674).

Everybody recommends a default-deny NetworkPolicy, and few switch it on, because nobody can say what it would cut. This
reads what is there and what a flow source saw (``hubble observe -o json``), and writes one file for each namespace:
a policy for each workload with what it needs, and the default-deny at the end. What decides is what must not break:

- **What was seen** is kept, whichever end of a connection a record is about: for two Pods of one node Hubble writes
  one record and not two. An address outside the cluster is kept as the port to any address outside, because such
  addresses change.
- **What is declared** is kept, seen or not: the port of a LoadBalancer or NodePort Service, of an Ingress, Route or
  Gateway route, of an admission webhook, a conversion webhook and an aggregated API, for whoever asks; and the Service
  that another workload's own configuration names, for that workload. A failover path or a webhook that nobody needed
  this week is how a default-deny becomes an outage. A declaration that leads nowhere in the files is said.
- **What cannot be told** is left open: a workload whose traffic was not watched for the whole window gets a policy
  that allows everything in that direction, by its name and with the reason, so that the default-deny of its namespace
  does not hold it. A namespace whose policies cannot be written without opening or cutting something waits.
- **What no window shows** is said: a CronJob that did not run, a Pod that nothing in the files makes again, an owner
  that is not in the files and whose next Pods may have other labels.

Whom a policy selects is asked of the labels of the Pods that run, and not only of the templates. The files are read
back into the evaluator and every connection that was seen is asked again before they are written. Policies add up and
each namespace holds only its own Pods, so what the last step lets through passed at every step before it. A later run
keeps every rule of an earlier one, and its undo puts back what was there. Within a file a policy comes before each one
that also selects its Pods, and the undo goes the other way. Nothing is applied, and a direction that a policy of today
already holds is left as it is.
"""

from __future__ import annotations

import itertools
import re
import shlex
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import yaml

from kube_noob import attack_paths as ap
from kube_noob import limits, paths, running, sanitize
from kube_noob.containment import network, observed, runtime, tripwires
from kube_noob.debug import netpol
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.yamlio import Document

Obj = dict[str, Any]
Port = tuple[str, int]
_NS_NAME = "kubernetes.io/metadata.name"
_SIDE = {"ingress": "from", "egress": "to"}
_TYPE = {"ingress": "Ingress", "egress": "Egress"}
#: Namespaces that hold the cluster itself. They are asked about only where they are named with -n.
_SYSTEM = re.compile(r"^(?:kube-(?:system|public|node-lease)|openshift(?:-.*)?)\Z")
_ROUTES = {"Ingress", "Route", "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute", "IngressRoute",
           "IngressRouteTCP", "IngressRouteUDP", "TraefikService", "HTTPProxy", "VirtualService"}  # fmt: skip
_WEBHOOKS = {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"}
_TEMPLATED = {"Job", "CronJob"}  # the API server makes their selector, so their template's labels are used
#: Labels that differ from one release to the next
_PASSING = re.compile(r"(?i)hash|revision|generation|version|chart|(?:^|[/_.-])(?:tag|commit|sha|build|release-id)\Z")
#: And those that differ between the Pods of one owner, or change while they run
_TURNS = re.compile(r"(?i)(?:^|[/_-])role\Z|instance[-_]?(?:name|index)|pod[-_]?(?:name|index)|ordinal")
#: How long a watched node may show nothing: probes and lookups are there every few seconds
GAP = timedelta(minutes=10)
MARK = "kube-noob.io/default-deny"
NAME = "kube-noob-default-deny"
_NEEDED = ("Node", "Service", "EndpointSlice", "CronJob", "Ingress", "ValidatingWebhookConfiguration",
           "MutatingWebhookConfiguration", "APIService", "CustomResourceDefinition", "NetworkPolicy")  # fmt: skip
_SCHEMES = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ldap": 389, "ldaps": 636, "smtp": 25, "smtps": 465,
            "amqp": 5672, "amqps": 5671, "postgres": 5432, "postgresql": 5432, "mysql": 3306, "redis": 6379,
            "rediss": 6379, "mongodb": 27017, "nats": 4222}  # fmt: skip
_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*)://(?:[^\s/@]*@)?([a-z0-9.-]+)(?::(\d{1,5}))?")
_HOST = re.compile(r"(?i)(?<![\w./@-])([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)")

_LIMITS = [
    "A window shows what ran in it. What runs less often, such as a yearly report or a restore, is kept only where a "
    "manifest names it, and what a release of the last hours needs is known from those hours alone. A Service that is "
    "named in a ConfigMap, a Secret or a program is not found, nor a route of a kind that is not read. Read are "
    "Ingress, OpenShift's Route, the Gateway API, Traefik, Contour and Istio's VirtualService.",
    "Only Hubble's flows are read. What its records mean was checked on Cilium 1.19.",
    "That the flows are complete and unfiltered is your word (--flows-unfiltered), and that the files hold every "
    "object too (--complete). What the records themselves contradict is found.",
    "The probes of a Pod come from its own node, which Cilium, Calico and OVN-Kubernetes always let in. A Pod on the "
    "host's network is held by no NetworkPolicy. A program on that node that asks the port of a probe looks like the "
    "probe, and is let in only from there.",
    "Connections that are open when a policy comes may last until they end, so watch longer than a moment.",
    "What starts later in such a namespace is closed until somebody writes it a policy. That is the purpose of it.",
    "An address outside is kept as its port to every address outside, so --egress does not stop data from leaving "
    "by that port.",
    "A later run keeps every rule of the earlier ones that the export holds: export right before it, and delete a "
    "policy to have it made from nothing.",
]


@dataclass
class _Side:
    """One direction of one workload: what it needs, or why that is not known."""

    rules: dict[str, tuple[Any, set[Port | None]]] = field(default_factory=dict)  # by the spelling of the peer
    seen: list[observed.Seen] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)  # what a manifest declares
    wide: list[str] = field(default_factory=list)  # what is kept wider than it was seen
    why: list[str] = field(default_factory=list)  # why it is left open
    held: bool = False  # by a policy of today
    closed: bool = False  # by an earlier run
    before: list[Obj] = field(default_factory=list)  # the rules of an earlier run, and what somebody wrote into them

    def allow(self, peer: Obj | None, *ports: Port | None) -> None:
        self.rules.setdefault(observed.sanitize_key(peer), (peer, set()))[1].update(ports)

    def spec(self, way: str) -> list[Obj]:
        anybody = self.rules.get(observed.sanitize_key(None), (None, set()))[1]
        out: list[Obj] = []
        for _, (peer, ports) in sorted(self.rules.items(), key=lambda x: (x[1][0] is not None, x[0])):
            left = ports if peer is None or None in ports else ports - anybody
            if not left:
                continue
            rule: Obj = {} if peer is None else {_SIDE[way]: [peer]}
            if None not in left:
                some = sorted(p for p in left if p is not None)
                rule["ports"] = [{"protocol": proto, "port": port} for proto, port in some]
            out.append(rule)
        return out + [x for x in self.before if x not in out]


@dataclass
class _Workload:
    """A workload of the files, or the Pods of one owner that the files do not hold."""

    kind: str
    ns: str
    name: str
    sides: dict[str, _Side]
    refs: list[str] = field(default_factory=list)
    specs: list[Obj] = field(default_factory=list)  # of its template and of its Pods that run
    labels: list[dict[str, str]] = field(default_factory=list)
    pods: list[Obj] = field(default_factory=list)  # that run
    selector: Obj | None = None
    made: datetime | None = None

    @property
    def ref(self) -> str:
        return f"{self.kind}/{self.ns}/{self.name}"

    @property
    def on_host(self) -> bool:
        return bool(self.specs) and all(x.get("hostNetwork") is True for x in self.specs)


def _owner(o: Obj) -> Obj | None:
    refs = running._sub(o, "metadata", "ownerReferences")
    held = [r for r in refs if isinstance(r, dict) and r.get("controller") is True] if isinstance(refs, list) else []
    return held[0] if held else None


def _active(o: Obj) -> bool:
    return running._sub(o, "status", "phase") not in ("Succeeded", "Failed")


class _World:
    def __init__(self, docs: list[Obj], cni: str | None, ways: Sequence[str], wanted: Sequence[str]) -> None:
        self.docs, self.cni, self.ways = docs, cni, ways
        self.review = observed._Review(docs, cni)
        self.services = {(ap._ns(d), ap._name(d)): d for d in docs if d.get("kind") == "Service"}
        self.slices: dict[tuple[str, str], list[Obj]] = defaultdict(list)
        for d in docs:
            name = running._sub(d, "metadata", "labels", "kubernetes.io/service-name")
            if d.get("kind") == "EndpointSlice" and isinstance(name, str):
                self.slices[ap._ns(d), name].append(d)
        self.waits: dict[str, list[str]] = defaultdict(list)  # a namespace -> why it has to wait
        self.answers: dict[Any, list[int | None]] = {}
        self.addresses = {str(running._sub(s, "spec", "clusterIP")) for s in self.services.values()}
        self.by_ref: dict[str, _Workload] = {}
        self.pods = {(ap._ns(d), ap._name(d)): d for d in docs if d.get("kind") == "Pod" and _active(d)}
        self.owners = {(ap._ns(d), str(d.get("kind")), ap._name(d)): d for d in docs}
        self.guessed: list[_Workload] = []  # those whose labels are the word of the Pods that run now
        groups: dict[Any, _Workload] = {}
        for ref, site in self.review.named:
            if self.review.belongs[ref] or (site.obj.get("kind") == "Pod" and not _active(site.obj)):
                continue
            self._add(groups, ref, site)
        for (ns, name), pod in self.pods.items():
            for ref in self.review.of_pod(ns, name):
                if (w := self.by_ref.get(ref)) is not None and pod not in w.pods:
                    w.pods.append(pod)
                    w.labels.append(_strings(running._sub(pod, "metadata", "labels")))
                    w.specs.append(pod.get("spec") or {})
        self.all = list(groups.values())
        for w in self.all:
            if w.selector is None:
                w.selector = _common(w)
                if w.kind not in ("Pod", *_TEMPLATED) and w.selector is not None:
                    self.guessed.append(w)
            if w.selector is not None and not all(_selected(w, x) for x in w.labels):
                self.waits[w.ns].append(f"{w.ref}: its selector does not match the labels of all its Pods")
            if not w.on_host and any(x.get("hostNetwork") is True for x in w.specs):
                self.waits[w.ns].append(f"{w.ref}: some of its Pods are on the host's network and some are not")
        spaces = {w.ns for w in self.all}
        if missing := sorted(set(wanted) - spaces):
            raise ConfigError(f"no workload in namespace(s) {', '.join(missing)} is in the files")
        self.spaces = sorted(set(wanted) or {s for s in spaces if not _SYSTEM.match(s)})
        self.skipped = sorted(s for s in spaces if s not in self.spaces and _SYSTEM.match(s))
        self.asked = [w for w in self.all if w.ns in self.spaces]
        self.by_ip = {ip: w for w in self.all for p in w.pods if not w.on_host for ip in paths._ips(p)}

    def _add(self, groups: dict[Any, _Workload], ref: str, site: Any) -> None:
        o, ns = site.obj, ap._ns(site.obj)
        kind, name = str(o.get("kind")), ap._name(o)
        owner = _owner(o)
        grouped = owner is not None and kind in ("Pod", "ReplicaSet") and owner.get("kind") != "Node"
        if owner is not None and grouped:  # an operator's own kind, or one that is not exported
            kind, name = str(owner.get("kind")), str(owner.get("name"))
        why = observed._refusals(self.review, ref, site)
        ident, unnamed = tripwires._identity(ref, site)
        if ident is None or not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,62}", kind) or not tripwires._NAME.match(name):
            why = why or [unnamed or "the name of its owner is not a plain Kubernetes name"]
        self.waits[ns] += [f"{tripwires._safe(ref)}: {x}" for x in why]
        sides = {way: _Side() for way in self.ways}
        w = groups.setdefault((kind, ns, name), _Workload(kind, ns, name, sides))
        w.refs.append(ref)
        w.labels.append({str(k): str(v) for k, v in site.template.labels().items()})
        w.specs.append(site.spec if isinstance(site.spec, dict) else {})
        w.made = observed.when(running._sub(o, "metadata", "creationTimestamp"))
        if grouped or (kind != "Pod" and kind not in _TEMPLATED):
            from_ = self.owners.get((ns, kind, name)) if grouped else o
            held = running._sub(from_, "spec", "selector")
            if grouped and isinstance(held, dict) and not {"matchLabels", "matchExpressions"} & set(held):
                held = {"matchLabels": held}
            if grouped and not (isinstance(held, dict) and netpol.selector_matches(held, w.labels[-1])):
                held = None  # its selector is about something else
            if isinstance(held, dict) and held and not {"matchLabels", "matchExpressions"} & set(held):
                held = {"matchLabels": held}  # a ReplicationController's or a DeploymentConfig's
            w.selector = observed._copy_selector(held) or None
        self.by_ref[ref] = w

    def behind(self, ns: str, name: str) -> list[_Workload]:
        """The workloads whose Pods answer for a Service: by its selector, and by its EndpointSlices."""
        service = self.services.get((ns, name))
        want = _strings(running._sub(service, "spec", "selector"))
        out = [w for w in self.all if want and w.ns == ns and any(want.items() <= x.items() for x in w.labels)]
        for s in self.slices.get((ns, name), []):
            for e in s.get("endpoints") or []:
                target = running._sub(e, "targetRef", "name") if running._sub(e, "targetRef", "kind") == "Pod" else None
                refs = self.review.of_pod(ns, str(target)) if target else set()
                out += [self.by_ref[r] for r in refs if r in self.by_ref]
                out += [self.by_ip[a] for a in e.get("addresses") or [] if a in self.by_ip]
        return list({w.ref: w for w in out}.values())

    def asked_at(self, server: list[_Workload], port: int | None) -> list[int | None]:
        """The ports of a Pod that an answer may be from: its own, or that of the Service that was asked."""
        key = (tuple(w.ref for w in server), port)
        if key not in self.answers:
            behind = {number for w in server for (ns, name), s in self.services.items() if ns == w.ns
                      for p in running._sub(s, "spec", "ports") or [] if running._sub(p, "port") == port
                      and w in self.behind(ns, name) for _, number in _ports(self, ns, name, w, port)[0]}  # fmt: skip
            self.answers[key] = [port, *sorted(behind - {port})]
        return self.answers[key]


def _strings(value: Any) -> dict[str, str]:
    return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}


def _common(w: _Workload) -> Obj | None:
    """What selects the Pods of an owner that says no selector: the labels that all of them have, but for those that
    differ from Pod to Pod or from one release to the next."""
    shared = set.intersection(*(set(x.items()) for x in w.labels)) if w.labels else set()

    def lasts(key: str) -> bool:
        if w.kind == "Pod" or key in network.CONTROLLER_LABELS:
            return key not in network.CONTROLLER_LABELS
        return not _PASSING.search(key) and (w.kind in _TEMPLATED or not _TURNS.search(key))

    labels = {k: v for k, v in shared if lasts(k)}
    return observed._copy_selector({"matchLabels": labels}) or None


def _selected(w: _Workload, labels: dict[str, str]) -> bool:
    return w.selector is not None and netpol.selector_matches(w.selector, labels)


# --------------------------------------------------------------------------------------------- what was watched


@dataclass
class _Flows:
    in_window: set[str] = field(default_factory=set)  # the workloads that a record of the window names
    #: a workload -> each Pod of it that a record names -> when it was named first and last
    spans: dict[str, dict[str, tuple[datetime, datetime]]] = field(default_factory=lambda: defaultdict(dict))
    gone: set[str] = field(default_factory=set)  # those with Pods that the files do not hold
    orphans: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # a namespace -> Pods of nothing
    nameless: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    nodes: dict[str, str] = field(default_factory=dict)  # each node -> why it was not watched, or ""
    all_: list[str] = field(default_factory=list)  # why nothing was watched
    joined: list[str] = field(default_factory=list)  # why a node may be missing
    dropped: dict[Any, None] = field(default_factory=dict)  # what a policy dropped: client, server, protocol, port


def _nodes(world: _World, logs: list[observed.FlowLog], window: tuple[datetime, datetime], out: _Flows) -> None:
    """Why each node was not watched for the whole window, and "" for each one that was."""
    start, end = window
    nodes = {str(running._sub(d, "metadata", "name")): d for d in world.docs if d.get("kind") == "Node"}
    if not nodes:
        out.joined.append("the files hold no Node, so whether each one was watched is not known")
    records: dict[str, list[observed.Record]] = defaultdict(list)
    clusters = set()
    for log in logs:
        for r in log.records:
            cluster, _, name = r.node.rpartition("/")
            clusters.add(cluster)
            records[name].append(r)
    if len(clusters) > 1:
        out.all_.append(f"the flows are of several clusters ({running._some(sorted(clusters))})")
    lost = [x for log in logs for x in log.lost if x.reaches(start, end)]
    if strange := sorted({*records, *(x.node.rpartition("/")[2] for x in lost if x.node)} - set(nodes)):
        out.joined.append(f"the flows are also of {running._some(strange)}, which is no Node in the files (any more)")
    for name, node in nodes.items():
        limits.check_time("asking what each node shows of the window", evidence=True)
        made = observed.when(running._sub(node, "metadata", "creationTimestamp"))
        since = max(start, made + GAP) if made is not None else start
        own = {k for k, p in world.pods.items() if running._sub(p, "spec", "nodeName") == name
               and running._sub(p, "spec", "hostNetwork") is not True}  # fmt: skip
        out.nodes[name] = _watched(records.get(name, []), since, end, own)
        if any(not x.node or x.node.rpartition("/")[2] == name for x in lost):
            out.nodes[name] = "the flow source dropped events in the window"


def _watched(held: list[observed.Record], start: datetime, end: datetime, own: set[tuple[str, str]]) -> str:
    if start >= end:
        return ""  # it came when the window was over
    for way in observed.DIRECTIONS:
        times = sorted(r.when for r in held if r.when is not None and r.verdict == "FORWARDED" and r.direction == way)
        if not times or times[0] > start or times[-1] < end:
            return f"it shows no forwarded {way} record on both sides of the window"
        for a, b in itertools.pairwise(times):
            if b - a > GAP and b > start and a < end:
                return f"it shows no {way} record from {a:%Y-%m-%d %H:%M} to {b:%Y-%m-%d %H:%M} UTC"
    # What all of its Pods have in common, its records have too.
    spaces = {ns for ns, _ in own}
    one = (spaces if len(spaces) == 1 else set(), own if len(own) == 1 else set())
    shared = observed._anchors(held, *one)
    return f"every record from it has {shared[0]}, as after a filter" if shared else ""


def _unwatched(w: _Workload, flows: _Flows, window: tuple[datetime, datetime]) -> list[str]:
    """Why what this workload does was not seen for the whole window; [] when it was."""
    if flows.all_:
        return flows.all_
    seen = w.ref in flows.in_window
    if not seen and (w.kind in _TEMPLATED or not w.pods):
        return ["no Pod of it ran in the window"]
    born = [observed.when(running._sub(p, "metadata", "creationTimestamp")) for p in w.pods]
    if w.kind not in _TEMPLATED:
        ran = sorted([*((t, window[1]) for t in born if t is not None), *flows.spans.get(w.ref, {}).values()])
        if not ran or ran[0][0] > window[0] + GAP:
            return ["nothing shows a Pod of it at the start of the window"]
        if not seen and not any(t is not None and t <= window[0] + GAP for t in born):
            return ["no record of the window is about it, and its Pods are younger than that"]
        upto, shown = window[0], timedelta()
        for a, b in ran:
            shown += max(timedelta(), min(b, window[1]) - max(a, upto))
            upto = max(upto, b)
        if shown * 2 < window[1] - window[0]:
            return ["nothing shows a Pod of it for more than half of the window"]
    bad = [*(f"node {n}: {why}" for n, why in sorted(flows.nodes.items()) if why), *flows.joined]
    if not bad:
        return []
    if w.ref in flows.gone or None in born or any(t is not None and t > window[0] for t in born):
        return [f"where a Pod of it ran that is gone is not known, and not every node was watched: {bad[0]}"]
    for p in w.pods:
        node = str(running._sub(p, "spec", "nodeName"))
        if flows.nodes.get(node, "it is not in the files"):
            return [f"its node {node} was not watched: {flows.nodes.get(node, 'it is not in the files')}"]
    return []


def _read(world: _World, logs: list[observed.FlowLog], window: tuple[datetime, datetime]) -> _Flows:
    """Put each connection to the workloads at both ends of it. ``traffic_direction`` does not say whose end a record is
    about: Cilium 1.19 writes egress for the way there at the client's node and at the server's, and ingress for the
    way back."""
    review, out = world.review, _Flows()
    names: dict[observed.End, list[_Workload]] = {}
    born = {k: observed.when(running._sub(p, "metadata", "creationTimestamp")) for k, p in world.pods.items()}
    there: dict[Any, None] = {}
    back: dict[Any, None] = {}
    for n, r in enumerate(rec for log in logs for rec in log.records):
        if not n % 4096:
            limits.check_time("placing the observed flows", evidence=True)
        for e in (r.src, r.dst):
            key = (e.ns, e.pod)
            if e not in names:
                found = [world.by_ref[x] for x in sorted(review.of_pod(*key)) if x in world.by_ref] if e.pod else []
                names[e] = list({w.ref: w for w in found}.values())
                if e.pod and key not in world.pods:
                    out.gone |= {w.ref for w in found}
                    if not found:
                        out.orphans[e.ns].add(e.pod)
            if e.ns and not e.pod and not any(x.startswith("reserved:") for x in e.labels):
                out.nameless[e.ns] += 1
            for w in names[e]:
                if (at := r.when) is not None:
                    # A StatefulSet gives the name of a Pod to the next one: what was before it is another life.
                    made = born.get(key)
                    life = f"{e.pod} before" if made is not None and at < made else e.pod
                    a, b = out.spans[w.ref].get(life, (at, at))
                    out.spans[w.ref][life] = min(a, at), max(b, at)
                    if window[0] <= at <= window[1]:
                        out.in_window.add(w.ref)
        # What a policy dropped does not work today, and a trace point is no connection. What the dataplane dropped for
        # a reason of its own was meant to pass.
        if r.verdict == "DROPPED" and r.drop in observed.POLICY_DROPS:
            if not r.reply and (names[r.src] or names[r.dst]):
                out.dropped[r.src, r.dst, r.proto, r.port] = None
            continue
        if r.verdict in observed._NOT_A_VERDICT:
            continue
        if r.reply:
            back[r.dst, r.src, r.proto, r.sport] = None
        else:
            there[r.src, r.dst, r.proto, r.port] = None
    held: set[Any] = set()
    for n, (client, server, proto, port) in enumerate(there):
        if not n % 256:
            limits.check_time("placing the observed flows", evidence=True)
        _place(world, names, held, client, server, proto, port)
    for n, (client, server, proto, port) in enumerate(back):
        if not n % 256:
            limits.check_time("placing the observed flows", evidence=True)
        asked = world.asked_at(names[server], port)
        if any((client, server, proto, x) in there for x in asked):
            continue  # the way there was seen, and it names the port of the Pod
        for number in asked:
            _place(world, names, held, client, server, proto, number)
    return out


def _place(
    world: _World, names: dict[observed.End, list[_Workload]], held: set[Any], client: observed.End,
    server: observed.End, proto: str, port: int | None,
) -> None:  # fmt: skip
    for way, me, other in (("egress", client, server), ("ingress", server, client)):
        if way not in world.ways or not names[me]:
            continue
        peer = world.review.peer(other, way)
        for w in names[me]:
            if way == "ingress" and not other.pod and other.ip.startswith(("169.254.", "fe80:")):
                peer = observed.Peer("workload", w.refs[0], w.ns, other.ip)  # itself, by way of its Service
            if (key := (w.ref, way, peer, proto, port)) not in held:
                held.add(key)
                w.sides[way].seen.append(observed.Seen(peer, proto, port))


# ------------------------------------------------------------------------------------------------- what is needed


def _of(w: _Workload, ns: str, selector: Obj) -> Obj:
    where = {} if ns == w.ns else {"namespaceSelector": {"matchLabels": {_NS_NAME: ns}}}
    return {**where, "podSelector": selector}


def _peers(world: _World, w: _Workload, s: observed.Seen) -> tuple[list[Obj | None], str]:
    """The peers of a rule for what was seen, and in what it is wider than that."""
    p = s.peer
    if p.kind == "workload" and (other := world.by_ref.get(p.ref)) is not None:
        if other.on_host:
            return [None], f"{s.shown}: it is on the host's network, so the port is kept for everybody"
        if other.selector is not None:
            return [_of(w, other.ns, other.selector)], ""
        return [_of(w, other.ns, {})], f"{s.shown}: its Pods cannot be selected by a label, so their namespace is kept"
    if p.kind == "external":
        return list(_OUTSIDE), ""
    if p.ns and p.ns in world.review.namespaces:
        return [_of(w, p.ns, {})], f"{s.shown}: its namespace is kept"
    return [None], f"{s.shown}: no selector names it, so the port is kept for everybody"


#: Every address outside, of both families: a client that has both may take the other one next time
_OUTSIDE: tuple[Obj, ...] = ({"ipBlock": {"cidr": "0.0.0.0/0"}}, {"ipBlock": {"cidr": "::/0"}})


def _seen(world: _World, w: _Workload, way: str) -> None:
    side = w.sides[way]
    probes = _probes(w)
    for s in side.seen:
        if s.peer.kind == "own-node" and s.port in probes:
            continue
        if s.proto not in observed.PROTOCOLS or s.port is None:
            side.why.append(f"{s.shown} was seen, and a NetworkPolicy cannot name it")
            continue
        peers, wide = _peers(world, w, s)
        for peer in peers:
            side.allow(peer, (s.proto, s.port))
            if way == "egress" and s.port in network.DNS_PORTS:  # an answer that is too long is asked again over TCP
                side.allow(peer, ("TCP", s.port), ("UDP", s.port))
        if wide:
            side.wide.append(wide)
    if way == "egress" and not any(s.port in network.DNS_PORTS for s in side.seen):
        side.allow(None, *((proto, port) for proto in ("TCP", "UDP") for port in network.DNS_PORTS))
        side.kept.append("DNS to anywhere (ports 53 and 5353), which it was not seen asking")
    if w.kind == "StatefulSet" and w.selector is not None:
        side.allow({"podSelector": w.selector}, None)
        side.kept.append("everything among its own Pods, which may need it only on a failover")


def _boxes(w: _Workload) -> list[Obj]:
    """Every container of its template and of its Pods, those that run only at the start among them."""
    return [c for spec in w.specs for k in ("containers", "initContainers") for c in spec.get(k) or []
            if isinstance(c, dict)]  # fmt: skip


def _named(w: _Workload) -> dict[tuple[str, str], int]:
    """The ports by name. Where a name is there twice Kubernetes takes the first."""
    out: dict[tuple[str, str], int] = {}
    for c in _boxes(w):
        for p in c.get("ports") or []:
            if p.get("name") and isinstance(p.get("containerPort"), int):
                out.setdefault((str(p["name"]), str(p.get("protocol") or "TCP").upper()), p["containerPort"])
    return out


def _number(w: _Workload, port: Any, proto: str = "TCP") -> int | None:
    if isinstance(port, str) and not (port.isascii() and port.isdigit()):
        port = _named(w).get((port, proto))
    number = int(port) if port is not None else 0
    return number if 0 < number < 65536 else None


def _probes(w: _Workload) -> set[int | None]:
    """The ports that the kubelet asks."""
    out: set[int | None] = set()
    for c in _boxes(w):
        for at in ("livenessProbe", "readinessProbe", "startupProbe", "postStart", "preStop"):
            probe = c.get(at) or running._sub(c, "lifecycle", at) or {}
            out |= {_number(w, running._sub(probe, k, "port")) for k in ("httpGet", "tcpSocket", "grpc")}
    return out - {None}


def _fronts(world: _World) -> Iterator[tuple[str, str, Any, str]]:
    """(namespace, Service, its port or None for every one, who asks) for each Service that somebody asks whom no
    Pod selector names."""
    for d in world.docs:
        kind, name = str(d.get("kind")), ap._name(d)
        if kind == "Service":
            way = running._sub(d, "spec", "type")
            if way in ("LoadBalancer", "NodePort") or running._sub(d, "spec", "externalIPs"):
                yield ap._ns(d), name, None, f"{way if way in ('LoadBalancer', 'NodePort') else 'external'} Service"
        elif kind in _WEBHOOKS:
            for hook in d.get("webhooks") or []:
                yield from _client(running._sub(hook, "clientConfig"), f"webhook {name}")
        elif kind == "CustomResourceDefinition":
            yield from _client(
                running._sub(d, "spec", "conversion", "webhook", "clientConfig"), f"conversion of {name}"
            )
        elif kind == "APIService":
            yield from _client(d.get("spec"), f"aggregated API {name}")
        elif kind in _ROUTES:
            for ns, service in _backends(d.get("spec"), ap._ns(d)):
                yield ns, service, None, f"{kind} {ap._ns(d)}/{name}"


def _client(config: Any, who: str) -> Iterator[tuple[str, str, Any, str]]:
    at, url = running._sub(config, "service"), running._sub(config, "url")
    if isinstance(at, dict):
        yield str(at.get("namespace")), str(at.get("name")), at.get("port") or 443, who
    elif isinstance(url, str) and (m := _URL.match(url)) and ".svc" in m[2]:
        name, _, rest = m[2].partition(".")
        yield rest.partition(".")[0], name, int(m[3] or 443), who


def _backends(at: Any, ns: str) -> Iterator[tuple[str, str]]:
    """The Services that a route of any kind names."""
    if isinstance(at, list):
        for x in at:
            yield from _backends(x, ns)
    elif isinstance(at, dict):
        for key, held in at.items():
            if key == "service" and isinstance(held, dict) and held.get("name"):  # Ingress
                yield ns, str(held["name"])
            elif key in ("destination", "mirror") and isinstance(held, dict) and isinstance(held.get("host"), str):
                # Istio
                name, _, rest = held["host"].partition(".")
                yield rest.partition(".")[0] or ns, name
            elif key in (
                "to",
                "alternateBackends",
                "backendRefs",
                "backendRef",
                "services",
                "tcpproxy",
                "mirroring",
                "mirrors",
            ):  # and others
                yield from _backends(held, ns) if key in ("tcpproxy", "mirroring", "mirrors") else ()
                for x in held if isinstance(held, list) else [held]:
                    if isinstance(x, dict) and x.get("name") and x.get("kind") in (None, "Service"):
                        yield str(x.get("namespace") or ns), str(x["name"])
                        yield from _backends(x.get("filters"), ns)
            else:
                yield from _backends(held, ns)


def _ports(world: _World, ns: str, name: str, w: _Workload, only: Any = None) -> tuple[list[Port], list[str]]:
    """The ports of the Pods behind a Service, and those that cannot be told."""
    out: list[Port] = []
    lost: list[str] = []
    service = world.services.get((ns, name))
    asked = [p for p in running._sub(service, "spec", "ports") or [] if isinstance(p, dict)
             and (only is None or p.get("port") == only)]  # fmt: skip
    for p in asked:
        proto = str(p.get("protocol") or "TCP").upper()
        slices = [x.get("port") for s in world.slices.get((ns, name), []) for x in s.get("ports") or []
                  if (x.get("name") or "") == (p.get("name") or "")]  # fmt: skip
        given = {_number(w, p.get("targetPort") or p.get("port"), proto), *slices}
        numbers = sorted(n for n in given if isinstance(n, int))
        if not numbers:
            lost.append(f"port {p.get('port')} of Service {name} names a port that its Pods do not name")
        out += [(proto, n) for n in numbers]
    if not asked and (only is not None or running._sub(service, "spec", "clusterIP") != "None"):
        lost.append(f"Service {name} has no port {only if only is not None else 'at all'}")
    return out, lost


def _declared(world: _World, left: running._Report) -> None:
    """What a manifest says somebody will ask, whether anybody did or not."""
    if "ingress" in world.ways:
        for ns, name, only, who in _fronts(world):
            behind = world.behind(ns, name)
            where = f"{who} {name}" if who.endswith("Service") else f"{who}, Service {name}"
            if not behind and ns in world.spaces:
                left.open("nothing in the files answers for it, so what it needs is not kept", f"{where} in {ns}",
                          f"front={ns}/{name}")  # fmt: skip
            for w in behind:
                side = w.sides["ingress"]
                ports, lost = _ports(world, ns, name, w, only)
                side.why += lost
                side.allow(None, *ports)
                side.kept += [f"{proto} {port} for everybody: {where}" for proto, port in ports]
        for w in world.all:
            for c in _boxes(w):
                for p in c.get("ports") or []:
                    if p.get("hostPort") and not w.on_host:
                        proto = str(p.get("protocol") or "TCP").upper()
                        w.sides["ingress"].allow(None, (proto, p["containerPort"]))
                        w.sides["ingress"].kept.append(f"{proto} {p['containerPort']} for everybody: its hostPort")
    _by_name(world, left)


def _by_name(world: _World, left: running._Report) -> None:
    """Keep the way to each Service that the configuration of a workload names."""
    texts = {w.ref: _texts(w) for w in world.all}
    short: dict[tuple[str, str], tuple[str, str]] = {k: k for k in world.services}
    for key, s in world.services.items():
        leads = str(running._sub(s, "spec", "externalName") or "").split(".")
        if running._sub(s, "spec", "type") == "ExternalName" and len(leads) > 2 and leads[2] == "svc":
            short[key] = (leads[1], leads[0])
    for (ns, name), at in short.items():
        limits.check_time("looking for the Services that manifests name")
        behind = world.behind(*at)
        ip = str(running._sub(world.services[ns, name], "spec", "clusterIP") or "")
        for caller in world.all if behind else []:
            found = [(what, value) for what, value in texts[caller.ref] if (name in value or (ip and ip in value))
                     and _says(value, name, ns, caller.ns == ns, ip)]  # fmt: skip
            if not found:
                continue
            where = found[0][0]
            for w in behind:
                ports: list[Port | None] = [*_ports(world, *at, w)[0]]
                if running._sub(world.services.get(at), "spec", "clusterIP") == "None" or not ports:
                    ports = [None]  # a headless Service leads to the Pod itself, on whatever port the client names
                for way, me, other in (("ingress", w, caller), ("egress", caller, w)):
                    if way in world.ways and me is not other:
                        some = ports
                        if other.on_host and None in ports:  # the port alone names it, so it takes one
                            spelled = re.compile(rf"{re.escape(name)}[\w.-]*:(\d{{1,5}})(?!\d)")
                            numbers = {int(m) for _, v in found for m in spelled.findall(v)}
                            spelt = [*_ports(world, *at, w)[0], *(("TCP", n) for n in sorted(numbers) if 0 < n < 65536)]
                            some = list(dict.fromkeys(spelt))
                        if not some:
                            me.sides[way].why.append(f"{caller.ref} names Service {ns}/{name} in {where} and no port, "
                                                     f"and {other.ref} is on the host's network")  # fmt: skip
                            continue
                        me.sides[way].allow(None if other.on_host else _of(me, other.ns, other.selector or {}), *some)
                        shown = ", ".join(f"{p[0]} {p[1]}" if p else "every port" for p in some)
                        me.sides[way].kept.append(
                            f"{shown} {_SIDE[way]} {other.ref}: {caller.ref} names Service {ns}/{name} in {where}"
                        )
    if "egress" in world.ways:
        for w in world.all:
            for what, value in texts[w.ref]:
                named, bare = _outside(value, world)
                partner = re.sub(r"(?i)(?:HOST(?:NAME)?|SERVER|ADDR(?:ESS)?|ENDPOINT)$", "PORT", what)
                if bare and partner != what:
                    given = [v for k, v in texts[w.ref] if k == partner and v.isascii() and v.isdigit()]
                    named |= {int(v) for v in given if 0 < int(v) < 65536}
                    if not given:
                        left.open(f"{what} names an address outside and no port, so it is kept only if it was seen",
                                  w.ref, f"outside={w.ref}")  # fmt: skip
                for port in named:
                    for peer in _OUTSIDE:
                        w.sides["egress"].allow(peer, ("TCP", port))
                    w.sides["egress"].kept.append(f"TCP {port} to any address outside: {what} names one")
        for (ns, name), service in world.services.items():
            named_ = running._sub(service, "spec", "type") == "ExternalName" and short[ns, name] == (ns, name)
            slices = [x.get("port") for s in world.slices.get((ns, name), []) for x in s.get("ports") or []]
            if world.behind(*short[ns, name]) or not (named_ or slices):
                continue
            ports_ = {x for x in slices if isinstance(x, int)}
            ports_ |= {
                p["port"] for p in running._sub(service, "spec", "ports") or [] if isinstance(p.get("port"), int)
            }
            for w in world.all:
                hit = [(k, v) for k, v in texts[w.ref] if name in v and _says(v, name, ns, w.ns == ns, "")]
                if not hit:
                    continue
                more: set[int] = {
                    int(m) for _, v in hit for m in re.findall(rf"{re.escape(name)}[\w.-]*:(\d{{1,5}})(?!\d)", v)
                }
                for port in sorted(ports_ | more):
                    for peer in _OUTSIDE:
                        w.sides["egress"].allow(peer, ("TCP", port))
                    w.sides["egress"].kept.append(
                        f"TCP {port} to any address outside: {hit[0][0]} names Service {name}"
                    )
                if not ports_ | more:
                    left.open(f"{hit[0][0]} names Service {name}, which leads outside, and no port", w.ref,
                              f"outside={w.ref}")  # fmt: skip


def _texts(w: _Workload) -> list[tuple[str, str]]:
    out = []
    for c in _boxes(w):
        out += [(f"variable {str(e.get('name'))[:60]}", e["value"]) for e in c.get("env") or []
                if isinstance(e.get("value"), str)]  # fmt: skip
        out += [(k, x) for k in ("command", "args") for x in c.get(k) or [] if isinstance(x, str)]
    return list(dict.fromkeys(out))


def _says(value: str, name: str, ns: str, same: bool, ip: str) -> bool:
    """Whether a value names a Service: its full name, with a Pod's before it or not, or the short one in its own
    namespace. One too many keeps a way that nobody uses, and one too few cuts one."""
    if ip not in ("", "None") and re.search(rf"(?<![\w.]){re.escape(ip)}(?![\w.]*\d)", value):
        return True
    before = r"(?:^|(?<=[\s,;=@\"'(\[{|.])|(?<=//))"
    full = rf"{before}{re.escape(name)}\.{re.escape(ns)}(?![\w-])"
    alone = rf"{before}{re.escape(name)}(?=$|[\s:/,;\"')\]}}|?])"
    return bool(re.search(full, value) or (same and re.search(alone, value)))


def _outside(value: str, world: _World) -> tuple[set[int], bool]:
    """The ports of addresses outside the cluster that a value names, and whether it is such an address without one."""
    found = [(m[2], int(m[3]) if m[3] else _SCHEMES.get(m[1].lower(), 0)) for m in _URL.finditer(value)]
    found += [(m[1], int(m[2])) for m in _HOST.finditer(value)]
    out = {port for host, port in found if 0 < port < 65536 and _is_outside(host, world)}
    alone = re.fullmatch(r"(?i)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\.?|\d{1,3}(?:\.\d{1,3}){3}", value)
    return out, bool(alone) and _is_outside(value, world)


def _is_outside(host: str, world: _World) -> bool:
    parts = host.lower().rstrip(".").split(".")
    if len(parts) < 2 or "svc" in parts or parts[-1] == "local" or parts[1] in world.review.namespaces:
        return False
    return host not in world.addresses and host not in world.by_ip and parts[0] not in ("127", "0")


# ------------------------------------------------------------------------------------------------- the files


def _policy(w: _Workload, way: str) -> Obj:
    side = w.sides[way]
    # What somebody wrote beside the rule for everybody is kept for the day when that one goes.
    rules = [{}, *side.before] if side.why else side.spec(way)
    about = {MARK: "open" if side.why else "keep", "kube-noob.io/for": w.ref}
    if side.why:
        about["kube-noob.io/left-open"] = "; ".join(dict.fromkeys(side.why))[:500]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        # The same name whether it is open or not, so that a later run replaces it.
        "metadata": {"name": tripwires._policy_name(way, w.kind, w.name), "namespace": w.ns, "annotations": about},
        "spec": {"podSelector": w.selector, "policyTypes": [_TYPE[way]], way: rules},
    }


def _anybody(rule: Any) -> bool:
    """A rule that lets everybody in, or out to everywhere, on every port."""
    return isinstance(rule, dict) and not any(rule.get(k) for k in ("from", "to", "ports"))


def _open_today(w: _Workload, way: str, ours: dict[tuple[str, str], Obj]) -> bool:
    """Whether a policy of an earlier run lets everybody in to its Pods, be it for them or for another workload."""
    for (ns, _), p in ours.items():
        if ns == w.ns and any(_anybody(x) for x in p["spec"].get(way) or []):
            chosen = p["spec"].get("podSelector")
            if any(netpol.selector_matches(chosen, labels) for labels in w.labels):
                return True
    return False


def _deny(ns: str, way: str) -> Obj:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{NAME}-{way}", "namespace": ns, "annotations": {MARK: "deny"}},
        "spec": {"podSelector": {}, "policyTypes": [_TYPE[way]]},
    }


def _today(world: _World, ns: str, way: str) -> list[Obj]:
    return [p for p in world.review.inv.policies
            if p["metadata"]["namespace"] == ns and _TYPE[way] in netpol.policy_types(p["spec"])]  # fmt: skip


def _hold(world: _World, ns: str, members: list[_Workload]) -> None:
    """Whom a policy of today holds already, and whether one more could open or cut something."""
    for way in world.ways:
        today = _today(world, ns, way)
        for w in members:
            by = [any(netpol.selector_matches(p["spec"].get("podSelector"), x) for p in today) for x in w.labels]
            w.sides[way].held = any(by)
            if any(by) and False in by and not w.on_host:
                world.waits[ns].append(f"a policy of today holds some of the Pods of {w.ref} for {way}, by a label "
                                       "that the others or its template do not have")  # fmt: skip
        for w in members:
            for v in members:
                if v is not w and not w.on_host and not w.sides[way].held and v.sides[way].held and not v.on_host \
                        and any(_selected(w, x) for x in v.labels):  # fmt: skip
                    world.waits[ns].append(f"the labels of {w.ref} also select {v.ref}, which a policy of today holds "
                                           f"for {way}, and one more would open it")  # fmt: skip


def _ordered(world: _World, ns: str, members: list[_Workload]) -> list[_Workload]:
    """Each workload before those whose policy also selects its Pods: a Pod that is selected has to have what it needs
    from then on."""
    before = {w.ref: {v.ref for v in members if v is not w and any(_selected(w, x) for x in v.labels)} for w in members}
    out: list[_Workload] = []
    left = sorted(members, key=lambda w: w.ref)
    while left:
        done = {w.ref for w in out}
        ready = [w for w in left if before[w.ref] <= done]
        if not ready:
            world.waits[ns].append(f"{left[0].ref} and {left[1].ref} have labels that select each other's Pods, so "
                                   "neither can be closed before the other")  # fmt: skip
            return members
        out += ready
        left = [w for w in left if w not in ready]
    return out


def _check(world: _World, written: list[Obj], logs: list[observed.FlowLog]) -> dict[str, str]:
    """Ask the evaluator, with the files among the policies, about every connection that was seen: once by the rules
    of each side, and once from the records themselves, of the Pods as they run. Returns the namespaces whose file
    would cut one of them, which is a mistake in here."""
    review = observed._Review([*world.docs, *written], world.cni)
    spaces = {p["metadata"]["namespace"] for p in written}
    cut: dict[str, str] = {}
    for w in world.asked:
        me = review.endpoint(w.refs[0])
        if w.ns not in spaces or w.on_host or me is None:
            continue
        selecting = observed._selecting(review, w.ns, me)
        for way, side in w.sides.items():
            _, grid = observed._grid(selecting, way)
            for s in side.seen if not side.held else []:
                limits.check_time("asking about every connection again")
                if s.peer.kind == "own-node" or s.port is None:
                    continue
                far = observed._far(review, s.peer)
                if far is None and s.peer.ns:
                    continue  # a Pod that is gone, of a namespace that is kept
                if not any(_through(review, cell, w.ns, me, far, s) for cell in grid):
                    cut.setdefault(w.ns, f"its file would cut {way} {s.shown} of {w.ref}, which was seen")
    asked: set[Any] = set()

    def alike(e: observed.End) -> Any:
        """Pods with the same labels and ports get the same answer."""
        pod = world.pods.get((e.ns, e.pod))
        if pod is None:
            return None
        ports = tuple(str(c.get("ports")) for c in running._sub(pod, "spec", "containers") or [])
        return e.ns, tuple(sorted(_strings(running._sub(pod, "metadata", "labels")).items())), ports

    kinds: dict[observed.End, Any] = {}
    for n, r in enumerate(rec for log in logs for rec in log.records):
        if not n % 256:
            limits.check_time("asking about every connection again")
        client, server, port = (r.dst, r.src, r.sport) if r.reply else (r.src, r.dst, r.port)
        for e in (client, server):
            if e not in kinds:
                kinds[e] = alike(e)
        key = (kinds[client], kinds[server], r.proto, port, r.reply)
        if key in asked or None in key[:2] or r.verdict != "FORWARDED" or port is None or client == server \
                or r.proto not in observed.PROTOCOLS or not {client.ns, server.ns} & spaces:  # fmt: skip
            continue
        asked.add(key)
        ends = [f"{e.ns}/pod/{e.pod}" for e in (client, server)]
        behind = [world.by_ref[x] for x in world.review.of_pod(server.ns, server.pod) if x in world.by_ref]
        numbers = [x for x in world.asked_at(behind, port) if x is not None] if r.reply else [port]
        said = [[netpol.check_reachability(inv, ends[0], ends[1], x, r.proto, suggest=False)["verdict"]
                 for inv in (world.review.inv, review.inv)] for x in numbers]  # fmt: skip
        if said and all(now == "denied" and was != "denied" for was, now in said):
            for ns in {client.ns, server.ns} & spaces:
                cut.setdefault(ns, f"its file would cut {ends[0]} from {ends[1]} at {r.proto} {port}, which was seen")
    return cut


def _through(review: Any, cell: observed.Cell, ns: str, me: netpol.Endpoint, far: Any, s: observed.Seen) -> bool:
    if cell.default or (cell.peer is None and cell.port is None):
        return True
    if far is not None:
        return observed._matches(review, cell, ns, me, far, s)
    port = cell.port
    return (
        cell.peer is None and isinstance(port, dict) and (port.get("protocol"), port.get("port")) == (s.proto, s.port)
    )


def _file(title: str, policies: list[Obj], says: list[str], again: bool = True) -> str:
    out = tripwires._comment("\n".join([title, *says]))
    for p in policies:
        limits.check_time("writing the files")
        out += "---\n" + yaml.dump(p, Dumper=tripwires._PolicyDumper, sort_keys=False, width=4096)
    if again and [d for d in sanitize.safe_load_all_bounded(out) if d is not None] != policies:
        raise KubeNoobError("a file does not read back as it was made: not written")
    return out


# ------------------------------------------------------------------------------------------------- the answer


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    logs: list[observed.FlowLog],
    window: tuple[str, str],
    unfiltered: bool = False,
    egress: bool = False,
    namespaces: Sequence[str] = (),
    cni: str | None = None,
    complete: bool = False,
    accepted: Iterable[str] = (),
) -> tuple[Obj, dict[str, str]]:
    """The steps, and the files by their names."""
    when = (runtime.parse_time(window[0]), runtime.parse_time(window[1]))
    if when[0] >= when[1]:
        raise ConfigError("the window's start is not before its end")
    left = running._Report()
    try:
        docs = [o for o in running._objects(files, left) if isinstance(o.get("metadata"), dict)]
        ways = ("ingress", "egress") if egress else ("ingress",)
        steps, texts, notes = _answer(docs, logs, when, ways, unfiltered, namespaces, cni, complete, left)
    except (AttributeError, TypeError, ValueError, KeyError, RecursionError) as exc:
        if isinstance(exc, ConfigError):
            raise
        raise ConfigError(f"an object has a field that is not of its type ({type(exc).__name__})") from exc
    known = {key for _, key in left.unsettled if key}
    asked = {str(a) for a in accepted}
    for x in sorted(asked - known):
        left.open(f"nothing here is accepted as {x}: give it exactly as the report prints it", "-")
    open_ = {k: who for k, who in left.unsettled.items() if k[1] not in asked & known}

    from kube_noob.sanitize import visible

    def clean(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return visible(v) if isinstance(v, str) else [clean(x) for x in v] if isinstance(v, list) else v

    return {
        "verdict": "not-determined" if open_ else "ready" if steps else "nothing-to-do",
        "window": {"start": window[0], "end": window[1]},
        "directions": list(ways),
        "steps": clean(steps),
        "notDetermined": running._rows(open_, visible),
        "acceptedUndetermined": running._rows({k: v for k, v in left.unsettled.items() if k[1] in asked}, visible),
        "notes": clean(notes),
        "limits": _LIMITS,
    }, texts  # fmt: skip


def _answer(
    docs: list[Obj], logs: list[observed.FlowLog], when: tuple[datetime, datetime], ways: Sequence[str],
    unfiltered: bool, namespaces: Sequence[str], cni: str | None, complete: bool, left: running._Report,
) -> tuple[list[Obj], dict[str, str], list[str]]:  # fmt: skip
    notes: list[str] = []
    ours = {(ap._ns(d), ap._name(d)): d for d in docs if d.get("kind") == "NetworkPolicy"
            and running._sub(d, "metadata", "annotations", MARK) and not netpol.policy_problem(d)}  # fmt: skip
    if ours:
        notes.append(f"{len(ours)} policies of an earlier run are there. Each is written anew, with every rule that it "
                     "has: delete one that is not needed any more first")  # fmt: skip
        docs = [d for d in docs if d.get("kind") != "NetworkPolicy" or (ap._ns(d), ap._name(d)) not in ours]
    kinds = {str(d.get("kind")) for d in docs}
    if not complete:
        absent = [k for k in _NEEDED if k not in kinds]
        what = f" They hold no {', '.join(absent)}, nor say whether there is one." if absent else ""
        left.open(f"do the files hold every object of every kind that is asked for here (--complete)?{what}", "-",
                  "complete")  # fmt: skip
    world = _World(docs, cni, ways, namespaces)
    flows = _read(world, logs, when)
    unread = sum(log.unread for log in logs)
    if not unfiltered:
        flows.all_.append("the flows are not said to be unfiltered (--flows-unfiltered)")
    if unread or not logs:
        flows.all_.append(f"{unread} lines of the flows could not be read" if logs else "no flows are given")
    _nodes(world, logs, when, flows)
    _declared(world, left)
    for w in world.asked:
        for way, side in w.sides.items():
            old = ours.get((w.ns, tripwires._policy_name(way, w.kind, w.name)))
            rules = list(old["spec"].get(way) or []) if old is not None else []
            side.before = [x for x in rules if not _anybody(x)]
            # By its rules and not by its mark, because somebody may have narrowed it by hand. One without a policy of
            # its own came later, and the default-deny holds it, unless what is open for another selects it too.
            held = old is not None or (w.ns, f"{NAME}-{way}") in ours
            side.closed = held and not _open_today(w, way, ours)
        why = _unwatched(w, flows, when)
        for way, side in w.sides.items():
            _seen(world, w, way)
            # What an earlier run closed stays closed, with what it had: to open it now would undo that.
            why_ = list(dict.fromkeys([*why, *side.why]))
            side.why = [] if side.closed else why_
            if side.closed and why_ and not w.on_host:
                left.open("it stays closed, as it is today, but for what was seen or declared, and what it needs is "
                          f"not known: {'; '.join(why_)}", f"{way} of {w.ref}", f"closed={way}:{w.ref}")  # fmt: skip
    for client, server, proto, port in flows.dropped if ours else ():
        ends = [f"{e.ns}/{e.pod}" if e.pod else e.ip or "?" for e in (client, server)]
        what = f"{ends[0]} to {ends[1]} {proto} {port or 'no port'}"
        if {client.ns, server.ns} & set(world.spaces):
            left.open("a policy dropped it while those of an earlier run were there. If it is needed, write a rule for "
                      "it into that policy: the next run keeps it", what,
                      f"dropped={server.ns or client.ns}")  # fmt: skip
    for w in world.guessed:
        if w.ns in world.spaces and not w.on_host:
            labels = (w.selector or {}).get("matchLabels") or {}
            left.open("the files do not hold it, so its Pods are selected by the labels that they have now: will the "
                      f"next ones have {', '.join(f'{k}={v}' for k, v in sorted(labels.items()))} too?", w.ref,
                      f"labels={w.ref}")  # fmt: skip
    for w in world.asked:
        if w.kind == "Pod" and not w.on_host:
            notes.append(f"nothing makes {w.ref} again, and what replaces it is closed unless it has the same labels")
    for ns in world.spaces:
        for pod in sorted(flows.orphans.get(ns, ())):
            left.open("it ran in the window, and nothing in the files makes it again: what starts like it would be "
                      "closed", f"Pod {ns}/{pod}", f"gone={ns}")  # fmt: skip
        if flows.nameless.get(ns):
            left.open(f"{flows.nameless[ns]} records are about it and name no Pod", ns, f"nameless={ns}")
    for w in world.all:
        if not w.pods and w.ref not in flows.in_window and not _suspended(world, w):
            left.open("no Pod of it ran in the window, so whom it asks is not known: it is let through only where its "
                      "manifest names a Service", w.ref, f"quiet={w.ref}")  # fmt: skip
    if world.skipped:
        notes.append(f"{running._some(world.skipped)}: these hold the cluster itself and are left out; name one with "
                     "-n to ask about it")  # fmt: skip
    found: dict[Any, list[str]] = {k: [*v] for k, v in left.unsettled.items()}
    said = [*notes]
    steps, texts, cut = _steps(world, logs, left, notes, ours)
    if cut:  # the evaluator says that a file is wrong: that namespace waits, and the others are written without it
        for ns, says in cut.items():
            world.waits[ns].append(f"{says}. This is a mistake in kube-noob: please report it")
        left.unsettled, notes = found, said
        steps, texts, cut = _steps(world, logs, left, notes, ours)
        if cut:
            raise KubeNoobError(f"{next(iter(cut.values()))}: nothing is written")
    return steps, texts, list(dict.fromkeys(notes))


def _suspended(world: _World, w: _Workload) -> bool:
    return any(running._sub(world.review.sites[r].obj, "spec", "suspend") is True for r in w.refs)


def _steps(
    world: _World, logs: list[observed.FlowLog], left: running._Report, notes: list[str],
    ours: dict[tuple[str, str], Obj],
) -> tuple[list[Obj], dict[str, str], dict[str, str]]:  # fmt: skip
    rows: list[tuple[Any, str, list[str], list[_Workload]]] = []
    taken = {(ap._ns(d), ap._name(d)) for d in world.docs if d.get("kind") == "NetworkPolicy"}
    for ns in world.spaces:
        members = [w for w in world.asked if w.ns == ns]
        ways = []
        for way in world.ways:
            whole = [p for p in _today(world, ns, way) if not _narrow(p["spec"].get("podSelector"))]
            if any(not p["spec"].get(way) for p in whole):
                notes.append(f"every Pod of {ns} is held by a default-deny for {way} already")
                continue
            if whole:
                world.waits[ns].append(f"the policy {whole[0]['metadata']['name']} lets somebody in or out for every "
                                       f"Pod of it, so a default-deny for {way} would not close that")  # fmt: skip
            ways.append(way)
        if not ways:
            continue
        _hold(world, ns, members)
        world.waits[ns] += [f"{w.ref}: its Pods have no label to select them by that the next one will have too"
                            for w in members if w.selector is None and not w.on_host]  # fmt: skip
        inside = [w for w in members if not w.on_host]
        notes += [f"{w.ref} is on the host's network, which no NetworkPolicy holds" for w in members if w.on_host]
        inside = _ordered(world, ns, inside) if not world.waits[ns] else inside
        names = {tripwires._policy_name(way, w.kind, w.name) for w in inside for way in ways}
        names |= {f"{NAME}-{way}" for way in ways}
        if clash := sorted(n for n in names if (ns, n) in taken):
            world.waits[ns].append(f"it holds a policy named {clash[0]} that is not of this command")
        if waits := list(dict.fromkeys(world.waits[ns])):
            left.open(f"{ns} has to wait: {waits[0]}" + (f" (and {len(waits) - 1} more)" if waits[1:] else ""), ns,
                      f"waits={ns}")  # fmt: skip
            continue
        # The one that fewest others ask comes first: what goes wrong there is felt least, and it is good practice.
        callers = {s.peer.ref or s.peer.ip or s.peer.ns for w in members for s in w.sides.get("ingress", _Side()).seen
                   if s.peer.ns != ns and s.peer.kind != "own-node"}  # fmt: skip
        front = any("for everybody" in k for w in members for side in w.sides.values() for k in side.kept)
        rows.append(((front, len(callers), len(members), ns), ns, ways, inside))
    steps: list[Obj] = []
    texts: dict[str, str] = {}
    written: list[Obj] = []
    for n, (_, ns, ways, inside) in enumerate(sorted(rows, key=lambda r: r[0]), 1):
        policies, says = [], []
        told: dict[str, list[str]] = {"closes": [], "leftOpen": [], "keptDeclared": [], "keptWider": []}
        for w in inside:
            for way in ways:
                # Whatever led to it: a side that everybody may use on every port is open, and is called so.
                if not w.sides[way].why and any(_anybody(x) for x in w.sides[way].spec(way)):
                    w.sides[way].why.append("what is kept for it lets everybody through on every port")
        for way in ways:
            for w in inside:
                side = w.sides[way]
                if side.held:
                    continue
                policies.append(_policy(w, way))
                by = [v.ref for v in inside if v is not w and v.sides[way].why and not v.sides[way].held
                      and any(_selected(v, x) for x in w.labels)]  # fmt: skip
                if by and not side.why:
                    told["leftOpen"].append(f"{way} of {w.ref}: the policy that leaves {by[0]} open selects it too")
                    left.open(f"left open, because the policy that leaves {by[0]} open selects it too",
                              f"{way} of {w.ref}", f"open={way}:{w.ref}")  # fmt: skip
                elif side.why:
                    why = list(dict.fromkeys(side.why))
                    told["leftOpen"].append(f"{way} of {w.ref}: {why[0]}")
                    left.open(f"left open, because {'; '.join(why)}", f"{way} of {w.ref}", f"open={way}:{w.ref}")
                else:
                    told["closes"].append(f"{way} of {w.ref}")
                    told["keptDeclared"] += [f"{w.ref}: {k}" for k in dict.fromkeys(side.kept)]
                    told["keptWider"] += [f"{w.ref}: {k}" for k in dict.fromkeys(side.wide)]
        policies += [_deny(ns, way) for way in ways]
        for key, title in _TITLES.items():
            says += [f"{title}:", *(f"  {x}" for x in told[key])] if told[key] else []
        name = f"{n:02d}-{ns}.yaml"
        who = "Written by kube-noob policy default-deny, applied by nobody."
        texts[name] = _file(f"Step {n} of {len(rows)}: default-deny for namespace {ns}. {who}", policies, says)
        # What an earlier run made is not deleted by the undo of this one: it is put back as it was.
        new = [p for p in policies if (ns, p["metadata"]["name"]) not in ours]
        was = [_plain(ours[ns, p["metadata"]["name"]]) for p in policies if p not in new]
        texts[f"undo/{name}"] = _file(
            f"The undo of step {n}, for kubectl delete -f: the default-deny goes first, and each policy before those "
            "that a Pod of it still needs. Not for kubectl apply.", new[::-1], [], again=False)  # fmt: skip
        if was:
            texts[f"undo/before-{name}"] = _file(
                f"What step {n} replaces, as it was before it, for kubectl apply -f.", was, [])  # fmt: skip
        written += policies
        steps.append({"step": n, "namespace": ns, "file": name, "undo": f"undo/{name}",
                      "before": f"undo/before-{name}" if was else None, **told,
                      "watch": f"hubble observe --namespace {ns} --verdict DROPPED --follow"})  # fmt: skip
    return steps, texts, _check(world, written, logs) if written else {}


def _plain(policy: Obj) -> Obj:
    """A policy of the export as it can be applied again."""
    meta = policy["metadata"]
    notes = {k: v for k, v in (meta.get("annotations") or {}).items() if str(k).partition("/")[0] == "kube-noob.io"}
    held = {"name": meta["name"], "namespace": meta["namespace"], "annotations": notes}
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": held, "spec": policy["spec"]}


def _narrow(selector: Any) -> bool:
    return isinstance(selector, dict) and bool(selector.get("matchLabels") or selector.get("matchExpressions"))


_TITLES = {
    "closes": "closed but for what is below",
    "leftOpen": "left open",
    "keptDeclared": "kept because it is declared, whether it was seen or not",
    "keptWider": "kept wider than it was seen",
}


def exit_code(r: Obj) -> int:
    return 5 if r["verdict"] == "not-determined" else 0


def text(r: Obj, where: str = "") -> str:
    lines = [f"kube-noob policy default-deny: {r['verdict']} ({', '.join(r['directions'])})"]
    for s in r["steps"]:
        lines.append(f"step {s['step']}: {s['namespace']} ({len(s['closes'])} closed, {len(s['leftOpen'])} left open)")
        for key in ("leftOpen", "keptDeclared", "keptWider"):
            lines += [f"  {_TITLES[key]}: {x}" for x in s[key][:10]]
            if len(s[key]) > 10:
                lines.append(f"  {_TITLES[key]}: and {len(s[key]) - 10} more, in the file")
        if where:
            apply, undo = (shlex.quote(f"{where.rstrip('/')}/{s[k]}") for k in ("file", "undo"))
            back = f"kubectl apply -f {shlex.quote(where.rstrip('/') + '/' + s['before'])} && " if s["before"] else ""
            lines += [f"  apply: kubectl apply -f {apply}", f"  watch: {s['watch']}",
                      f"  undo:  {back}kubectl delete --ignore-not-found -f {undo}"]  # fmt: skip
    for title, rows in (
        ("not determined", r["notDetermined"]),
        ("not determined, accepted with --accept and not counted", r["acceptedUndetermined"]),
    ):
        if rows:
            lines.append(f"{title}:")
        for x in rows:
            lines.append(f"  - {running._some(x['containers']) + ': ' if x['containers'] else ''}{x['what']}")
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    if r["steps"] and not where:
        lines.append("write the files with -o DIR; nothing is applied")
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])

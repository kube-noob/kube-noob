"""``kube-noob policy default-deny``: switch on default-deny one namespace after the other, and cut nothing (G674).

Everybody recommends a default-deny NetworkPolicy, and few switch it on, because nobody can say what it would cut. This
reads what is there and what a flow source saw (``hubble observe -o json``), and writes one file for each namespace:
a policy for each workload with what it needs, and the default-deny at the end. What decides is what must not break:

- **What was seen** is kept: each forwarded connection of the window. An address outside the cluster is kept as the port
  to any address outside, because such addresses change.
- **What is declared** is kept, seen or not: the port of a LoadBalancer or NodePort Service, of an Ingress, Route or
  Gateway route, of an admission webhook and of an aggregated API, for whoever asks; and the Service that another
  workload's own configuration names, for that workload. A failover path or a webhook that nobody needed this week is
  how a default-deny becomes an outage.
- **What cannot be told** is left open: a workload whose traffic was not watched for the whole window gets a policy
  that allows everything in that direction, by its name and with the reason, so that the default-deny of its namespace
  does not hold it.
- **What no window shows** is said: a CronJob that did not run, a Deployment at no replicas.

The files are read back into the evaluator and every connection that was seen is asked again before they are written.
Policies add up and each namespace holds only its own Pods, so what the last step lets through passed at every step
before it. Nothing is applied, and a direction that a policy of today already holds is left as it is.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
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
_ROUTES = {"Ingress", "Route", "HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute"}
_WEBHOOKS = {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"}
_TEMPLATED = {"Job", "CronJob"}  # the API server makes their selector, so their template's labels are used
NAME = "kube-noob-default-deny"

_LIMITS = [
    "A window shows what ran in it. What runs less often, such as a yearly report or a restore, is kept only where a "
    "manifest names it. A Service that is named in a ConfigMap, a Secret or a program is not found.",
    "That the flows are complete and unfiltered is your word (--flows-unfiltered); what the records themselves "
    "contradict is found.",
    "Traffic from a Pod's own node, its probes among it, is taken as allowed: Cilium, Calico and OVN-Kubernetes allow "
    "it. A Pod on the host's network is held by no NetworkPolicy.",
    "Connections that are open when a policy comes may last until they end, so watch longer than a moment.",
    "What starts later in such a namespace is closed until somebody writes it a policy. That is the purpose of it.",
]


@dataclass
class _Side:
    """One direction of one workload: what it needs, or why that is not known."""

    rules: dict[str, tuple[Any, set[Port | None]]] = field(default_factory=dict)  # by the spelling of the peer
    seen: list[observed.Seen] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)  # what nobody saw and a manifest declares
    wide: list[str] = field(default_factory=list)  # what is kept wider than it was seen
    why: list[str] = field(default_factory=list)  # why it is left open
    held: bool = False  # by a policy of today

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
        return out


@dataclass
class _Workload:
    ref: str
    ns: str
    site: Any
    me: netpol.Endpoint
    selector: Obj | None
    sides: dict[str, _Side]

    @property
    def spec(self) -> Obj:
        return self.site.spec if isinstance(self.site.spec, dict) else {}

    @property
    def on_host(self) -> bool:
        return self.spec.get("hostNetwork") is True


class _World:
    def __init__(self, docs: list[Obj], cni: str | None, ways: Sequence[str], wanted: Sequence[str]) -> None:
        self.docs, self.cni, self.ways = docs, cni, ways
        try:
            self.review = observed._Review(docs, cni)
        except (AttributeError, TypeError, ValueError) as exc:
            raise ConfigError(f"the NetworkPolicy evaluator could not read this input ({type(exc).__name__})") from exc
        self.services = [d for d in docs if d.get("kind") == "Service"]
        self.refused: dict[str, list[str]] = defaultdict(list)  # a namespace -> why it has to wait
        self.all: list[_Workload] = []
        for ref, site in self.review.named:
            phase = running._sub(site.obj, "status", "phase") if site.obj.get("kind") == "Pod" else None
            if self.review.belongs[ref] or phase in ("Succeeded", "Failed"):
                continue
            ns = ap._ns(site.obj)
            me = self.review.endpoint(ref)
            why = observed._refusals(self.review, ref, site)
            ident, unnamed = tripwires._identity(ref, site)
            if why or ident is None or me is None:
                self.refused[ns] += [f"{tripwires._safe(ref)}: {x}" for x in why or [unnamed]]
            if me is None:
                continue
            sides = {way: _Side() for way in ways}
            self.all.append(_Workload(ref, ns, site, me, _selector(site), sides))
        self.by_ref = {w.ref: w for w in self.all}
        spaces = {w.ns for w in self.all}
        if missing := sorted(set(wanted) - spaces):
            raise ConfigError(f"no workload in namespace(s) {', '.join(missing)} is in the files")
        self.spaces = sorted(wanted or (s for s in spaces if not _SYSTEM.match(s)))
        self.skipped = sorted(s for s in spaces if s not in self.spaces and _SYSTEM.match(s))
        self.asked = [w for w in self.all if w.ns in self.spaces]

    def behind(self, service: Obj) -> list[_Workload]:
        chosen = running._sub(service, "spec", "selector")
        if not isinstance(chosen, dict) or not chosen or running._sub(service, "spec", "type") == "ExternalName":
            return []
        want = {str(k): str(v) for k, v in chosen.items()}
        return [w for w in self.all if w.ns == ap._ns(service) and want.items() <= w.me.labels.items()]


def _selector(site: Any) -> Obj | None:
    """What selects the Pods of a workload, as it may be written into a policy."""
    kind, spec = site.obj.get("kind"), site.obj.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    held = spec.get("selector")
    if kind == "Pod" or kind in _TEMPLATED:
        # A Pod that a controller nobody exported made: what differs from Pod to Pod selects only this one.
        labels = {k: v for k, v in site.template.labels().items() if k not in network.CONTROLLER_LABELS}
        held = {"matchLabels": labels}
    elif isinstance(held, dict) and held and not {"matchLabels", "matchExpressions"} & set(held):
        held = {"matchLabels": held}  # a ReplicationController's or a DeploymentConfig's
    return observed._copy_selector(held) or None


# --------------------------------------------------------------------------------------------- what was watched


def _watched_nodes(world: _World, logs: list[observed.FlowLog], window: tuple[datetime, datetime]) -> list[str]:
    """Why not every node was watched for the whole window; [] when each one was. Then it does not matter where a Pod
    ran that is gone by now."""
    start, end = window
    why: list[str] = []
    nodes = {str(running._sub(d, "metadata", "name")): d for d in world.docs if d.get("kind") == "Node"}
    if not nodes:
        return ["the files hold no Node, so whether each one was watched is not known"]
    records: dict[str, list[observed.Record]] = defaultdict(list)
    for log in logs:
        for r in log.records:
            records[r.node.rpartition("/")[2]].append(r)
    if strange := sorted(set(records) - set(nodes)):
        why.append(f"the flows are also of {running._some(strange)}, which is no Node in the files (any more)")
    lost = [x for log in logs for x in log.lost if x.reaches(start, end)]
    for name, node in sorted(nodes.items()):
        held = records.get(name, [])
        made = observed.when(running._sub(node, "metadata", "creationTimestamp"))
        times = [r.when for r in held if r.when is not None and r.verdict == "FORWARDED"]
        if not (times and max(times) >= end and (min(times) <= start or (made is not None and made > start))):
            why.append(f"node {name} has no forwarded record on both sides of the window")
        if any(not x.node or x.node.rpartition("/")[2] == name for x in lost):
            why.append(f"node {name}: the flow source dropped events in the window")
        if shared := observed._anchors(held, set(), set()):
            why.append(f"node {name}: every record from it has {shared[0]}, as after a filter")
    return why


@dataclass
class _Flows:
    subjects: dict[tuple[str, str], set[str]]  # a Pod that a forwarded record is about -> the nodes that say so
    named: set[str]  # the workloads that any record names
    gone: dict[str, set[str]]  # a workload -> its Pods that the files do not hold


def _read(world: _World, logs: list[observed.FlowLog]) -> _Flows:
    """Put each connection to the workload at its own end."""
    review, subjects, named, gone = world.review, defaultdict(set), set(), defaultdict(set)
    held: dict[Any, observed.Seen] = {}
    for n, r in enumerate(rec for log in logs for rec in log.records):
        if not n % 4096:
            limits.check_time("placing the observed flows", evidence=True)
        ends = [review.of_pod(e.ns, e.pod) for e in (r.src, r.dst)]
        named |= ends[0] | ends[1]
        for e, refs in zip((r.src, r.dst), ends, strict=True):
            if (e.ns, e.pod) not in review.w._pods:
                for ref in refs:
                    gone[ref].add(f"{e.ns}/{e.pod}")
        if r.direction not in observed.DIRECTIONS:
            for ref in ends[0] | ends[1]:
                if (w := world.by_ref.get(ref)) is not None:
                    for side in w.sides.values():
                        side.why.append("the flows hold a record of it without a direction")
            continue
        subject, other = (r.src, r.dst) if r.direction == "egress" else (r.dst, r.src)
        if r.verdict == "FORWARDED" and subject.pod:
            subjects[subject.ns, subject.pod].add(r.node)
        # What was dropped does not work today, and a trace point is no connection.
        if r.reply or r.verdict == "DROPPED" or r.verdict in observed._NOT_A_VERDICT or r.direction not in world.ways:
            continue
        peer = review.peer(other, r.direction)
        if peer.kind == "own-node":
            continue
        for ref in ends[0 if r.direction == "egress" else 1]:
            key = (ref, r.direction, peer, r.proto, r.port)
            if key in held or ref not in world.by_ref:
                continue
            held[key] = observed.Seen(peer, r.proto, r.port)
            world.by_ref[ref].sides[r.direction].seen.append(held[key])
    return _Flows(subjects, named, gone)


# ------------------------------------------------------------------------------------------------- what is needed


def _peer(world: _World, w: _Workload, s: observed.Seen) -> tuple[Obj | None, str]:
    """The peer of a rule for what was seen, and in what it is wider than that."""
    p = s.peer
    if p.kind == "workload":
        other = world.by_ref.get(p.ref)
        if other is not None and other.on_host:
            return None, f"{s.shown}: it is on the host's network, so the port is kept for everybody"
        if other is not None and other.selector is not None:
            return _of(w, other.ns, other.selector), ""
        return _of(w, p.ns, {}), f"{s.shown}: its Pods cannot be selected by a label, so their namespace is kept"
    if p.kind == "external":
        net = observed._net(p.ip)
        return {"ipBlock": {"cidr": "::/0" if net is not None and net.version == 6 else "0.0.0.0/0"}}, ""
    if p.ns and p.ns in world.review.namespaces:
        return _of(w, p.ns, {}), f"{s.shown}: its namespace is kept"
    return None, f"{s.shown}: no selector names it, so the port is kept for everybody"


def _of(w: _Workload, ns: str, selector: Obj) -> Obj:
    where = {} if ns == w.ns else {"namespaceSelector": {"matchLabels": {_NS_NAME: ns}}}
    return {**where, "podSelector": selector}


def _seen(world: _World, w: _Workload, way: str) -> None:
    side = w.sides[way]
    for s in side.seen:
        if s.proto not in observed.PROTOCOLS or s.port is None:
            side.why.append(f"{s.shown} was seen, and a NetworkPolicy cannot name it")
            continue
        peer, wide = _peer(world, w, s)
        side.allow(peer, (s.proto, s.port))
        if wide:
            side.wide.append(wide)
        if way == "egress" and s.port in network.DNS_PORTS:  # an answer that is too long is asked again over TCP
            side.allow(peer, ("TCP", s.port), ("UDP", s.port))
    if way == "egress" and not any(s.port in network.DNS_PORTS for s in side.seen):
        side.allow(None, *((proto, port) for proto in ("TCP", "UDP") for port in network.DNS_PORTS))
        side.kept.append("DNS to anywhere (ports 53 and 5353)")
    if w.site.obj.get("kind") == "StatefulSet" and w.selector is not None:
        side.allow({"podSelector": w.selector}, None)
        side.kept.append("everything among its own Pods, which may need it only on a failover")


def _fronts(world: _World) -> Iterator[tuple[str, str, int | None, str]]:
    """(namespace, Service, its port or None for every one, who asks) for each Service that somebody asks whom no
    Pod selector names."""
    for d in world.docs:
        kind, name = str(d.get("kind")), str(running._sub(d, "metadata", "name"))
        if kind == "Service" and (
            running._sub(d, "spec", "type") in ("LoadBalancer", "NodePort") or running._sub(d, "spec", "externalIPs")
        ):
            yield ap._ns(d), name, None, f"{running._sub(d, 'spec', 'type')} Service {name}"
        elif kind in _WEBHOOKS:
            for hook in d.get("webhooks") or []:
                if isinstance(at := running._sub(hook, "clientConfig", "service"), dict):
                    yield str(at.get("namespace")), str(at.get("name")), at.get("port") or 443, f"webhook {name}"
        elif kind == "APIService" and isinstance(at := running._sub(d, "spec", "service"), dict):
            yield str(at.get("namespace")), str(at.get("name")), at.get("port") or 443, f"aggregated API {name}"
        elif kind in _ROUTES:
            for ns, service in _backends(d.get("spec"), ap._ns(d)):
                yield ns, service, None, f"{kind} {ap._ns(d)}/{name}"


def _backends(at: Any, ns: str) -> Iterator[tuple[str, str]]:
    """The Services that a route of any kind names."""
    if isinstance(at, list):
        for x in at:
            yield from _backends(x, ns)
    elif isinstance(at, dict):
        for key, held in at.items():
            if key == "service" and isinstance(held, dict) and held.get("name"):  # Ingress
                yield ns, str(held["name"])
            elif key in ("to", "alternateBackends", "backendRefs", "backendRef"):  # Route, Gateway API
                for x in held if isinstance(held, list) else [held]:
                    if isinstance(x, dict) and x.get("name") and x.get("kind") in (None, "Service"):
                        yield str(x.get("namespace") or ns), str(x["name"])
                        yield from _backends(x.get("filters"), ns)
            else:
                yield from _backends(held, ns)


def _ports(service: Obj, w: _Workload, only: int | None = None) -> tuple[list[Port], list[str]]:
    """The ports of the Pod behind a Service, and those that cannot be told."""
    out, lost = [], []
    for p in running._sub(service, "spec", "ports") or []:
        if not isinstance(p, dict) or (only is not None and p.get("port") != only):
            continue
        number = paths._number(p, w.spec)
        if number is None:
            lost.append(f"port {p.get('port')} of Service {ap._name(service)} names a port that its Pods do not name")
        else:
            out.append((str(p.get("protocol") or "TCP").upper(), number))
    return out, lost


def _declared(world: _World) -> None:
    """What a manifest says somebody will ask, whether anybody did or not."""
    services = {(ap._ns(s), ap._name(s)): s for s in world.services}
    if "ingress" in world.ways:
        for ns, name, only, who in _fronts(world):
            service = services.get((ns, name))
            for w in world.behind(service) if service is not None else []:
                side = w.sides["ingress"]
                ports, lost = _ports(service or {}, w, only)
                side.why += lost
                side.allow(None, *ports)
                side.kept += [f"{proto} {port} for everybody: {who}" for proto, port in ports]
    texts = {w.ref: _text(w.spec) for w in world.all}
    for (ns, name), service in services.items():
        limits.check_time("looking for the Services that manifests name")
        behind = world.behind(service)
        for caller in world.all if behind else []:
            if name not in texts[caller.ref]:
                continue
            where = paths._mentions(caller.spec, name, ns, caller.ns == ns)
            if where is None:
                continue
            for w in behind:
                ports, _ = _ports(service, w)
                for way, me, other in (("ingress", w, caller), ("egress", caller, w)):
                    if way not in world.ways:
                        continue
                    peer = None if other.on_host else _of(me, other.ns, other.selector or {})
                    side = me.sides[way]
                    known = side.rules.get(observed.sanitize_key(peer), (None, set()))[1]
                    side.allow(peer, *ports)
                    side.kept += [f"{proto} {port} {_SIDE[way]} {other.ref}: {caller.ref} names Service {ns}/{name} "
                                  f"in {where}" for proto, port in ports if (proto, port) not in known]  # fmt: skip


def _text(spec: Obj) -> str:
    out = []
    for box in paths._boxes(spec):
        out += [str(e.get("value")) for e in box.get("env") or [] if isinstance(e, dict)]
        out += [str(x) for k in ("command", "args") for x in box.get(k) or []]
    return "\n".join(out)


# ------------------------------------------------------------------------------------------------- the files


def _policy(w: _Workload, way: str) -> Obj:
    side = w.sides[way]
    kind, _, rest = w.ref.partition("/")
    about = {"kube-noob.io/for": w.ref}
    if side.why:
        about["kube-noob.io/left-open"] = "; ".join(dict.fromkeys(side.why))[:500]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": tripwires._policy_name(f"{'open' if side.why else 'keep'}-{way}", kind, rest.partition("/")[2]),
            "namespace": w.ns,
            "annotations": about,
        },
        "spec": {"podSelector": w.selector, "policyTypes": [_TYPE[way]], way: [{}] if side.why else side.spec(way)},
    }


def _deny(ns: str, ways: Sequence[str]) -> Obj:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{NAME}-{'-'.join(ways)}", "namespace": ns},
        "spec": {"podSelector": {}, "policyTypes": [_TYPE[w] for w in ways]},
    }


def _denied(world: _World, ns: str, way: str) -> bool:
    """Whether a policy of today already holds every Pod of the namespace in this direction."""
    return any(p["metadata"]["namespace"] == ns and not p["spec"].get("podSelector")
               and _TYPE[way] in netpol.policy_types(p["spec"]) for p in world.review.inv.policies)  # fmt: skip


def _check(world: _World, written: list[Obj]) -> None:
    """Ask the evaluator, with the files among the policies, about every connection that was seen."""
    review = observed._Review([*world.docs, *written], world.cni)
    spaces = {p["metadata"]["namespace"] for p in written}
    for w in world.asked:
        me = review.endpoint(w.ref)
        if w.ns not in spaces or w.on_host or me is None:
            continue
        selecting = observed._selecting(review, w.ns, me)
        for way, side in w.sides.items():
            if side.held:
                continue
            _, grid = observed._grid(selecting, way)
            for s in side.seen:
                far = observed._far(review, s.peer)
                for cell in grid:
                    anybody = cell.default or (cell.peer is None and cell.port is None)
                    if anybody or (far is None and cell.peer is None and _names(cell.port, s)):
                        break
                    if far is not None and observed._matches(review, cell, w.ns, me, far, s):
                        break
                else:
                    if far is None and s.peer.ns:
                        continue  # a Pod that is gone, of a namespace that is kept
                    raise KubeNoobError(f"the files would cut {way} {s.shown} of {w.ref}, which was seen: not written")


def _names(port: Any, s: observed.Seen) -> bool:
    return isinstance(port, dict) and (port.get("protocol", "TCP"), port.get("port")) == (s.proto, s.port)


def _file(number: int, of: int, ns: str, policies: list[Obj], says: list[str]) -> str:
    comment = tripwires._comment
    out = comment("\n".join([
        f"Step {number} of {of}: default-deny for namespace {ns}. Written by kube-noob policy default-deny, applied by "
        "nobody.", *says,
    ]))  # fmt: skip
    for p in policies:
        out += "---\n" + yaml.dump(p, Dumper=tripwires._PolicyDumper, sort_keys=False, width=4096)
    if [d for d in sanitize.safe_load_all_bounded(out) if d is not None] != policies:
        raise KubeNoobError(f"the file for namespace {ns} does not read back as it was made: not written")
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
    accepted: Iterable[str] = (),
) -> tuple[Obj, dict[str, str]]:
    """The steps, and the file of each by its name."""
    left = running._Report()
    docs = [o for o in running._objects(files, left) if isinstance(o.get("metadata"), dict)]
    when = (runtime.parse_time(window[0]), runtime.parse_time(window[1]))
    if when[0] >= when[1]:
        raise ConfigError("the window's start is not before its end")
    ways = ("ingress", "egress") if egress else ("ingress",)
    world = _World(docs, cni, ways, namespaces)
    flows = _read(world, logs)
    unread = sum(log.unread for log in logs)
    all_ = ["the flows are not said to be unfiltered (--flows-unfiltered)"] if not unfiltered else []
    if unread or not logs:
        all_.append(f"{unread} lines of the flows could not be read" if logs else "no flows are given")
    nodes = _watched_nodes(world, logs, when)
    live = {ref for ref, _ in world.review.named if world.review.placed.keys.get(ref)}
    try:
        _declared(world)
        for w in world.asked:
            for way, side in w.sides.items():
                selecting = observed._selecting(world.review, w.ns, w.me)
                side.held = bool(observed._grid(selecting, way)[0])
                _seen(world, w, way)
                side.why = [*_unwatched(world, w, logs, when, flows, unfiltered, all_, nodes, live),
                            *side.why]  # fmt: skip
    except (AttributeError, TypeError) as exc:
        raise ConfigError(
            f"a workload or a Service has a field that is not of its type ({type(exc).__name__})"
        ) from exc

    for w in world.all:
        if w.ref not in live and w.ref not in flows.named and running._sub(w.site.obj, "spec", "suspend") is not True:
            left.open("no Pod of it ran in the window, so whom it asks is not known: it is let through only where its "
                      "manifest names a Service", w.ref, f"quiet={w.ref}")  # fmt: skip
    steps, texts, notes = _steps(world, left)
    known = {key for _, key in left.unsettled if key}
    asked = {str(a) for a in accepted}
    for x in sorted(asked - known):
        left.open(f"nothing here is accepted as {x}: give it exactly as the report prints it", "-")
    open_ = {k: who for k, who in left.unsettled.items() if k[1] not in asked & known}
    if world.skipped:
        notes.append(
            f"{running._some(world.skipped)} hold the cluster itself and are left out; name one with -n to ask"
        )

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


def _unwatched(
    world: _World, w: _Workload, logs: list[observed.FlowLog], when: tuple[datetime, datetime],
    flows: _Flows, unfiltered: bool, all_: list[str], nodes: list[str], live: set[str],
) -> list[str]:  # fmt: skip
    """Why what this workload does was not seen for the whole window; [] when it was."""
    if all_:
        return all_
    if w.ref not in live and w.ref not in flows.named:
        return ["no Pod of it ran in the window"]
    if not nodes:
        made = observed.when(running._sub(w.site.obj, "metadata", "creationTimestamp"))
        if made is None or made > when[0]:
            return ["it is younger than the window, or does not say how old it is"]
        return []
    own = observed._witness(
        world.review, w.ref, logs, when, flows.subjects, sorted(flows.gone.get(w.ref, ())), unfiltered
    )[0]
    return [f"it was not watched for the whole window: {own[0]}", nodes[0]] if own else []


def _steps(world: _World, left: running._Report) -> tuple[list[Obj], dict[str, str], list[str]]:
    rows: list[tuple[Any, str, list[str], list[_Workload]]] = []
    notes: list[str] = []
    taken = {(ap._ns(d), ap._name(d)) for d in world.docs if d.get("kind") == "NetworkPolicy"}
    for ns in world.spaces:
        members = [w for w in world.asked if w.ns == ns]
        ways = [way for way in world.ways if not _denied(world, ns, way)]
        waits = list(dict.fromkeys(world.refused.get(ns, [])))
        waits += [f"{w.ref}: its Pods have no label of their own to select them by" for w in members
                  if w.selector is None and not w.on_host and any(not w.sides[x].held for x in ways)]  # fmt: skip
        if not ways:
            notes.append(f"every Pod of {ns} is held by a default-deny already")
            continue
        if waits:
            left.open(f"{ns} has to wait: {waits[0]}" + (f" (and {len(waits) - 1} more)" if waits[1:] else ""), ns,
                      f"waits={ns}")  # fmt: skip
            continue
        # The one that fewest others ask comes first: what goes wrong there is felt least, and it is good practice.
        callers = {s.peer.ref or s.peer.ip or s.peer.ns for w in members for s in w.sides.get("ingress", _Side()).seen
                   if s.peer.ns != ns}  # fmt: skip
        front = any("for everybody" in k for w in members for side in w.sides.values() for k in side.kept)
        rows.append(((front, len(callers), len(members), ns), ns, ways, members))
    steps, texts, written = [], {}, []
    for n, (_, ns, ways, members) in enumerate(sorted(rows, key=lambda r: r[0]), 1):
        policies, closes, says = [], [], []
        opened, kept, wide = [], [], []
        for w in members:
            for way in ways:
                side = w.sides[way]
                if w.on_host:
                    notes.append(f"{w.ref} is on the host's network, which no NetworkPolicy holds")
                elif not side.held:
                    policies.append(_policy(w, way))
                    if side.why:
                        why = list(dict.fromkeys(side.why))
                        opened.append(f"{way} of {w.ref}: {why[0]}")
                        left.open(f"left open, because {'; '.join(why)}", f"{way} of {w.ref}", f"open={way}:{w.ref}")
                    else:
                        closes.append(f"{way} of {w.ref}")
                        kept += [f"{w.ref}: {k}" for k in dict.fromkeys(side.kept)]
                        wide += [f"{w.ref}: {k}" for k in dict.fromkeys(side.wide)]
        policies.append(_deny(ns, ways))
        clash = sorted(p["metadata"]["name"] for p in policies if (ns, p["metadata"]["name"]) in taken)
        if clash:
            left.open(f"{ns} has to wait: it holds a policy named {clash[0]} already", ns, f"waits={ns}")
            continue
        name = f"{n:02d}-{ns}.yaml"
        told = {"Closed but for what is below": closes, "Left open, and why": opened,
                "Kept though nobody was seen using it": kept, "Kept wider than it was seen": wide}  # fmt: skip
        for title, some in told.items():
            says += [f"{title}:", *(f"  {x}" for x in some)] if some else []
        texts[name] = _file(n, len(rows), ns, policies, says)
        written += policies
        steps.append({
            "step": n, "namespace": ns, "file": name, "closes": closes, "leftOpen": opened, "keptUnseen": kept,
            "keptWider": wide, "apply": f"kubectl apply -f {name}", "undo": f"kubectl delete -f {name}",
            "watch": f"hubble observe --namespace {ns} --verdict DROPPED --follow",
        })  # fmt: skip
    if written:
        _check(world, written)
    return steps, texts, list(dict.fromkeys(notes))


def exit_code(r: Obj) -> int:
    return 5 if r["verdict"] == "not-determined" else 0


def text(r: Obj, where: str = "") -> str:
    lines = [f"kube-noob policy default-deny: {r['verdict']} ({', '.join(r['directions'])})"]
    for s in r["steps"]:
        lines.append(f"step {s['step']}: {s['namespace']} ({len(s['closes'])} closed, {len(s['leftOpen'])} left open)")
        for title, key in (("left open", "leftOpen"), ("kept though nobody was seen using it", "keptUnseen"),
                           ("kept wider than it was seen", "keptWider")):  # fmt: skip
            lines += [f"  {title}: {x}" for x in s[key][:10]]
            if len(s[key]) > 10:
                lines.append(f"  {title}: and {len(s[key]) - 10} more, in the file")
        if where:
            at = f"{where.rstrip('/')}/{s['file']}"
            lines += [f"  apply: kubectl apply -f {at}", f"  watch: {s['watch']}", f"  undo:  kubectl delete -f {at}"]
    for title, rows in (
        ("not determined", r["notDetermined"]),
        ("not determined, accepted with --accept and not counted", r["acceptedUndetermined"]),
    ):
        if rows:
            lines.append(f"{title}:")
        for x in rows:
            lines.append(f"  - {running._some(x['containers']) + ': ' if x['containers'] else ''}{x['what']}")
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept '{x['acceptAs']}'")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    if r["steps"] and not where:
        lines.append("write the files with -o DIR; nothing is applied")
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])

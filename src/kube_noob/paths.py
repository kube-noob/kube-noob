"""Which connections a changed NetworkPolicy cuts or opens, for `kube-noob plan` (G628).

`kubectl` reports a policy as configured, and the first sign of a rule too few is a timeout in another namespace. This
asks the evaluator of `policy reach` the same questions before and after the change: may each workload open each port it
could, may anybody still reach each Service, do the pods it selects still get an answer from the cluster's DNS.

That a path is closed is certain, and that somebody uses it is not in the API. So a path is said to break something
when there is a sign of use: nobody at all may reach a Service any more, a pod's own configuration names the Service, an
ingress controller serves it, or it is DNS. Any other path that closes is named and leaves the answer not determined.
Addresses are compared as sets (kube_noob.ranges), so that no part of a range closes unseen.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from kube_noob import impact, ranges
from kube_noob.debug import netpol
from kube_noob.impact import _active, _name, _ns, _strings, _sub

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]
Edit = tuple[str, Obj | None, Obj | None]  # who it is, the policy as it is, and as it will be
Port = tuple[int, str]
Answer = tuple[str, str]  # allowed, denied or undetermined, when an ipBlock matches no pod and when it does

#: Policies of other kinds that decide before or after a NetworkPolicy.
_TIERS = ("adminnetworkpolicies", "baselineadminnetworkpolicies", "clusternetworkpolicies",
          "ciliumclusterwidenetworkpolicies", "globalnetworkpolicies")  # fmt: skip
#: Labels that tell pods of one workload apart. Pods that differ in nothing else are asked about once.
_OWN = {"pod-template-hash", "controller-revision-hash", "statefulset.kubernetes.io/pod-name",
        "apps.kubernetes.io/pod-index", "pod-template-generation", "batch.kubernetes.io/job-name", "job-name",
        "batch.kubernetes.io/controller-uid", "controller-uid"}  # fmt: skip
#: Where a cluster keeps the servers its pods ask for names, and the label of the usual ones.
_DNS_SPACES = {"kube-system", "openshift-dns"}
_DNS_LABEL = ("k8s-app", "kube-dns")
_NODE_DNS = ("kube-system", "k8s-app", "node-local-dns")
_CONTROLLER = re.compile(
    r"ingress-nginx/controller|nginx-ingress|traefik|haproxy-ingress|kubernetes-ingress|ingress-controller"
)
#: A variable that holds the address of something, by its name.
_ADDRESS = re.compile(r"(?:\A|_)(HOST|ADDR|ADDRESS|URL|URI|DSN|ENDPOINT|SERVER|BROKERS?)\Z", re.IGNORECASE)
_FILE = re.compile(r"(?:\w+\+)?(?:sqlite\d?|file|unix):", re.IGNORECASE)
MAX_PAIRS = 40_000


@dataclass(frozen=True)
class Group:
    """Pods that no policy tells apart, by one of them."""

    ns: str
    ref: str  # as netpol's inventory names it
    who: str
    labels: dict[str, str] = field(hash=False, compare=False)
    spec: Obj = field(hash=False, compare=False)
    on_host: bool = field(default=False, compare=False)
    ips: tuple[str, ...] = field(default=(), compare=False)
    many: bool = field(default=False, compare=False)  # more than one pod runs, so they may talk to each other


@dataclass(frozen=True)
class Door:
    """A port of a Service, or of a workload that no Service names, and the pods behind it."""

    who: str
    ns: str
    name: str  # of the Service, or ""
    port: Port
    behind: tuple[Group, ...]


def judge(m: _Model, edits: Sequence[Edit]) -> None:
    edits = [e for e in edits if e[1] is not None or e[2] is not None]
    try:
        for who, before, after in edits:
            if after is not None and (bad := netpol.policy_problem(after) or _bad_range(before, after)):
                m.out.blocks.append(f"the API server refuses {who}: {bad}")
                return
        if edits:
            _Paths(m, edits).run()
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        # An export that was edited can hold anything where the API has a type.
        m.miss("a policy, pod or Service has a field that is not of its type, so which connections change is not known")


class _Paths:
    def __init__(self, m: _Model, edits: list[Edit]) -> None:
        self.m, self.edits = m, edits
        self.memo: dict[tuple[str, str, Port], tuple[Answer, Answer]] = {}
        self.gone: dict[Any, list[ranges.Stretch]] = {}
        self.said: dict[Any, list[ranges.Rule]] = {}
        self.of: dict[Any, list[Obj]] = {}
        self.unknown: dict[str, None] = {}

    # reading

    def run(self) -> None:
        m = self.m
        why = "which connections change is not known"
        pods = [p for p in m.need("pods", None, why) if _active(p)]
        policies = m.need("networkpolicies", None, why)
        self.services = m.need("services", None, why)
        if any(m.items(r, None) is None for r in ("pods", "networkpolicies", "services")):
            return
        spaces = m.items("namespaces")
        tiers: list[Obj] = []
        for resource in _TIERS:
            found = m.items(resource)
            kind = impact._KIND_OF[resource]
            if found is None:
                m.miss(f"{resource} could not be read, and one of them can overrule a NetworkPolicy")
            tiers += [{**o, "kind": kind} for o in found or []]
        self.above = bool(tiers)
        runs = [o for o in m.need("cronjobs", None, "whether the next run of one loses a connection is not known")
                if _sub(o, "spec", "suspend") is not True]  # fmt: skip
        self.groups = [*self._grouped(pods, policies), *self._scheduled(runs)]
        first = {g.ref for g in self.groups}
        rest = [
            *({**o, "kind": "Namespace"} for o in spaces or []), *tiers,
            *({**p, "kind": "Pod"} for p in pods if f"{_ns(p)}/pod/{_name(p)}" in first),
            *({**o, "kind": "CronJob"} for o in runs),
        ]  # fmt: skip
        changed = {(_ns(o), _name(o)) for _, a, b in self.edits for o in (a, b) if o is not None}
        same = [o for o in policies if (_ns(o), _name(o)) not in changed]
        before = [a for _, a, _ in self.edits if a is not None]
        self.held: list[list[Obj]] = [[*same, *before], [*same, *(b for _, _, b in self.edits if b is not None)]]
        self.views = [
            netpol.Inventory([*({**_slim(o), "kind": "NetworkPolicy"} for o in side), *rest], cni_unread=True)
            for side in self.held
        ]
        known = {_name(o) for o in spaces or []}
        for v in self.views:
            v.namespace_unread = sorted({g.ns for g in self.groups} - known)
        families = {ipaddress.ip_address(ip).version for g in self.groups for ip in g.ips}
        self.families = families or {4, 6}
        self._answer()
        for text in list(self.unknown)[:5]:
            m.miss(text)

    def _grouped(self, pods: list[Obj], policies: list[Obj]) -> Iterator[Group]:
        read = str([o.get("spec") for o in policies] + [o.get("spec") for e in self.edits for o in e[1:] if o])
        own = {k for k in _OWN if k not in read}
        found: dict[Any, tuple[Obj, str]] = {}
        count: Counter[Any] = Counter()
        for p in pods:
            labels, spec = _strings(impact._meta(p).get("labels")), p.get("spec") or {}
            ns, kind, name = self.m._top(p)
            who = f"{kind} {ns}/{name}" if kind != "None" else f"Pod {ns}/{_name(p)}"
            alike = tuple(sorted((k, v) for k, v in labels.items() if k not in own))
            key = (ns, who, alike, spec.get("hostNetwork") is True, *_names_of_ports(spec).items())
            found.setdefault(key, (p, who))
            count[key] += 1
        for key, (p, who) in found.items():
            spec = p.get("spec") or {}
            yield Group(_ns(p), f"{_ns(p)}/pod/{_name(p)}", who, _strings(impact._meta(p).get("labels")), spec,
                        spec.get("hostNetwork") is True, _ips(p), count[key] > 1)  # fmt: skip

    @staticmethod
    def _scheduled(runs: list[Obj]) -> Iterator[Group]:
        """The pods a CronJob makes when its time comes: none may run at the moment the policy is changed."""
        for o in runs:
            template = _sub(o, "spec", "jobTemplate", "spec", "template") or {}
            labels, spec = _strings(_sub(template, "metadata", "labels")), _sub(template, "spec") or {}
            ns = _ns(o)
            on_host = spec.get("hostNetwork") is True
            yield Group(ns, f"{ns}/cronjob/{_name(o)}", f"CronJob {ns}/{_name(o)}", labels, spec, on_host)

    # asking about pods

    def _may(self, source: Group, target: Group, port: Port) -> tuple[Answer, Answer]:
        """Before and after, each by the two readings of an ipBlock that holds the address of a pod: the API leaves
        open whether it matches the pod, and network plugins differ."""
        key = (source.ref, target.ref, port)
        if key not in self.memo:
            before, after = (self._ask(side, source, target, port) for side in (0, 1))
            self.memo[key] = before, after
        return self.memo[key]

    def _ask(self, side: int, source: Group, target: Group, port: Port) -> Answer:
        r = netpol.check_reachability(self.views[side], source.ref, target.ref, *port, suggest=False)
        strict = str(r["verdict"])
        if strict != "denied":
            return strict, strict
        by_address = [
            any(x.names(*port) and (not other.ips or any(x.holds(ip) for ip in other.ips))
                for x in self._rules(side, g, way, target))
            for way, g, other in (("Egress", source, target), ("Ingress", target, source))
            if not r[way.lower()]["allowed"]
        ]  # fmt: skip
        return strict, "denied" if not by_address or False in by_address else "allowed"

    def _moves(self, source: Group, target: Group, port: Port, what: str) -> str:
        """closes, opens or "" for one path."""
        before, after = self._may(source, target, port)
        if "undetermined" in {*before, *after}:
            self.unknown[f"whether {what} is not known: a policy that may decide it could not be judged"] = None
            return ""
        strict, loose = (_move(b, a) for b, a in zip(before, after, strict=True))
        if strict != loose and "closes" not in {strict, loose}:
            return "opens"
        if strict != loose:
            self.unknown[f"whether {what} after this goes by whether the network plugin lets an ipBlock match pods"] = (
                None
            )
            return ""
        return strict

    # asking about addresses

    def _policies(self, side: int, g: Group, way: str) -> list[Obj]:
        key = (side, g.ref, way)
        if key not in self.of:
            self.of[key] = [p for p in self.held[side] if self._holds(p, g, way)]
        return self.of[key]

    def _rules(self, side: int, g: Group, way: str, server: Group | None = None) -> list[ranges.Rule]:
        """What the policies that hold these pods say of addresses. A named port is one of the pod that is reached."""
        policies = self._policies(side, g, way)
        if not policies:
            return ranges.EVERYTHING
        names = _names_of_ports(server.spec) if server else {}
        key = (*(id(p) for p in policies), way, *names.items())
        if key not in self.said:
            self.said[key] = ranges.rules(policies, way, names)
        return self.said[key]

    def _shut(self, g: Group, way: str, opened: bool = False) -> list[ranges.Stretch]:
        """The addresses and ports that close for these pods, or open."""
        sides = [self._rules(side, g, way, g if way == "Ingress" else None) for side in (0, 1)]
        key = (id(sides[0]), id(sides[1]), opened)
        if key not in self.gone:
            found = ranges.lost(*(sides[::-1] if opened else sides))
            self.gone[key] = [s for s in found if s.family in self.families]
        return self.gone[key]

    # which pods

    @staticmethod
    def _selects(o: Obj, g: Group) -> bool:
        return _ns(o) == g.ns and netpol.selector_matches(_sub(o, "spec", "podSelector") or {}, g.labels)

    def _holds(self, o: Obj, g: Group, way: str) -> bool:
        return way in netpol.policy_types(o.get("spec") or {}) and self._selects(o, g)

    def _touched(self, g: Group, way: str) -> bool:
        return not g.on_host and any(o is not None and self._holds(o, g, way) for _, a, b in self.edits for o in (a, b))

    def _isolated(self, side: int, g: Group, way: str) -> bool:
        return bool(self._policies(side, g, way))

    # the answer

    def _answer(self) -> None:
        m = self.m
        inward = [g for g in self.groups if self._touched(g, "Ingress")]
        outward = [g for g in self.groups if self._touched(g, "Egress")]
        for who, before, after in self.edits:
            if not any(not g.on_host and self._selects(o, g) for g in self.groups for o in (before, after) if o):
                m.out.notes.append(f"{who} selects no pod that runs now, on its own network")
            self._left_out(who, after)
        if not inward and not outward:
            return
        m.out.notes.append("this holds where the network plugin enforces NetworkPolicy, and connections that are open "
                           "already may last until they end")  # fmt: skip
        doors = list(self._doors())
        clients = [g for g in self.groups if not g.on_host]
        into = [d for d in doors if any(g in inward for g in d.behind)]
        cost = sum(len(d.behind) for d in into) * len(clients) + sum(len(d.behind) for d in doors) * len(outward)
        if cost > MAX_PAIRS:
            m.miss(f"{cost} connections would have to be judged, more than the {MAX_PAIRS} this asks about")
            return
        said: dict[tuple[Group, Door], str] = {}
        known = {g.ref for d in into for g in d.behind}
        for g in inward:
            if g.ref not in known and self._isolated(1, g, "Ingress"):
                m.miss(f"{g.who} names no port and no Service leads to one, so which connections to it stop is not "
                       "known")  # fmt: skip
        m.out.notes.append("a port that neither a pod nor a Service names is not asked about, nor whether the one pod "
                           "of a workload may reach itself")  # fmt: skip
        for d in into:
            self._into(d, clients, said)
        for g in outward:
            for d in doors:
                if (g, d) not in said and (move := self._through(g, d)):
                    said[g, d] = move
            self._lookups(g, doors, said)
            self._away(g)
        self._tell(said)
        for way, held, says in (("Ingress", inward, "anybody may connect to it"),
                                ("Egress", outward, "it may connect to anywhere")):  # fmt: skip
            for g in held:
                if self._isolated(0, g, way) and not self._isolated(1, g, way):
                    but = ", unless a cluster-wide policy refuses it" if self.above else ""
                    m.out.opens.append(f"no NetworkPolicy holds {g.who} for {way} any more: {says}{but}")

    def _left_out(self, who: str, after: Obj | None) -> None:
        """Rules of a direction its policyTypes do not name do nothing, which an apply over an older policy leaves."""
        spec = (after or {}).get("spec") or {}
        named = netpol.policy_types(spec)
        for way in ("Ingress", "Egress"):
            if spec.get(way.lower()) and way not in named:
                self.m.out.notes.append(f"{who} has {way.lower()} rules and its policyTypes leave {way} out, so they "
                                        "do nothing")  # fmt: skip

    # the ports

    def _doors(self) -> Iterator[Door]:
        named: set[tuple[str, Port]] = set()
        for s in self.services:
            selector = _strings(_sub(s, "spec", "selector"))
            if not selector or _sub(s, "spec", "type") == "ExternalName":
                continue
            ns, name = _ns(s), _name(s)
            behind = [g for g in self.groups if g.ns == ns and "/pod/" in g.ref
                      and selector.items() <= g.labels.items()]  # fmt: skip
            for p in _sub(s, "spec", "ports") or []:
                by: dict[Port, list[Group]] = {}
                for g in behind:
                    if (number := _number(p, g.spec)) is not None:
                        by.setdefault((number, str(p.get("protocol") or "TCP").upper()), []).append(g)
                for port, groups in by.items():
                    named |= {(g.ref, port) for g in groups}
                    some = f" (its pods with port {port[0]})" if len(by) > 1 else ""
                    yield Door(f"Service {ns}/{name}:{p.get('port')}{some}", ns, name, port, tuple(groups))
        for g in self.groups:
            for port in _declared(g.spec):
                if (g.ref, port) not in named and "/pod/" in g.ref:
                    yield Door(f"port {port[0]} of {g.who}", g.ns, "", port, (g,))

    @staticmethod
    def _asked(client: Group, server: Group) -> bool:
        return not server.on_host and (client.ref != server.ref or client.many)

    def _through(self, client: Group, door: Door) -> str:
        """What becomes of a client's way to a port. Traffic goes to any of the pods, so one that is shut is felt."""
        what = f"{client.who} may reach {door.who}"
        moves = {self._moves(client, g, door.port, what) for g in door.behind if self._asked(client, g)}
        return "closes" if "closes" in moves else "opens" if "opens" in moves else ""

    def _into(self, door: Door, clients: list[Group], said: dict[tuple[Group, Door], str]) -> None:
        m, (number, protocol) = self.m, door.port
        for c in clients:
            if move := self._through(c, door):
                said[c, door] = move
        servers = [g for g in door.behind if not g.on_host]

        def at_the_port(rules: list[ranges.Stretch]) -> list[ranges.Stretch]:
            return [ranges.Stretch(s.family, s.protocol, number, number, s.spans) for s in rules
                    if s.protocol == protocol and s.first <= number <= s.last]  # fmt: skip

        answers = [self._may(c, g, door.port) for g in servers for c in clients if self._asked(c, g)]
        still = any(x != "denied" for _, after in answers for x in after) or any(
            r.names(number, protocol) for g in servers for r in self._rules(1, g, "Ingress", g)
        )
        shut = {s for g in servers for s in at_the_port(self._shut(g, "Ingress"))}
        if servers and not still and (shut or any("allowed" in before for before, _ in answers)):
            m.out.breaks.append(f"nobody may reach {door.who} any more")
            for c, d in [k for k in said if k[1] == door]:
                m.closed.append({"from": c.who, "to": d.who, "sign": "nobody is left"})
                del said[c, d]
            return
        if shut:
            where = _some_ranges([*shut])
            m.closed.append({"from": where, "to": door.who, "sign": ""})
            m.miss(f"{where} may no longer reach {door.who}{self._fronts(door)}; nodes, pods on the host network and "
                   "load balancers come from such addresses, and whether any does is not known")  # fmt: skip
        if new := {s for g in servers for s in at_the_port(self._shut(g, "Ingress", opened=True))}:
            m.opened.append({"from": _some_ranges([*new]), "to": door.who})
            m.out.notes.append(f"{_some_ranges([*new])} may reach {door.who}, and could not before")

    def _fronts(self, door: Door) -> str:
        held = self._routes(door)
        return f" (which {', '.join(held[:3])} sends traffic to)" if held else ""

    def _routes(self, door: Door) -> list[str]:
        if not door.name:
            return []
        return [f"{kind} {door.ns}/{_name(f)}" for resource, kind, backends, _ in impact._FRONTS
                for f in self.m.items(resource, door.ns) or [] if door.name in backends(f)]  # fmt: skip

    # what a pod needs

    def _lookups(self, g: Group, doors: list[Door], said: dict[tuple[Group, Door], str]) -> None:
        """DNS: the one thing nearly every pod uses, and that an egress policy forgets."""
        if g.spec.get("dnsPolicy") in {"None", "Default"} or not self._isolated(1, g, "Egress"):
            return
        paths = {(s, d.port) for d in doors if d.ns in _DNS_SPACES and d.port[1] == "UDP" and ":53" in d.who
                 for s in d.behind}  # fmt: skip
        k, v = _DNS_LABEL
        paths |= {(s, (53, "UDP")) for s in self.groups if s.ns in _DNS_SPACES and s.labels.get(k) == v and not paths}
        here = [(s, p) for s, p in paths if not s.on_host]
        if len(here) < len(paths) or not paths:
            if self._shut(g, "Egress") or self._for_names(0, g) - self._for_names(1, g):
                why = "its servers are on the host network" if paths else "no DNS server of this cluster was found"
                self.m.miss(f"whether {g.who} can still look up a name is not known: {why}")
            return
        moves = [self._moves(g, s, p, f"{g.who} may reach the cluster's DNS") for s, p in here]
        if "closes" not in moves:
            return
        for d in doors:  # said once, as DNS
            if any((s, d.port) in paths for s in d.behind) and said.get((g, d)) == "closes":
                del said[g, d]
        ns, k, v = _NODE_DNS
        self.m.closed.append({"from": g.who, "to": "dns", "sign": "DNS"})
        if any(x.ns == ns and x.labels.get(k) == v for x in self.groups):
            self.m.miss(f"{g.who} may no longer reach the cluster's DNS, and whether the cache on its node still "
                        "answers it is not known")  # fmt: skip
        elif len(set(moves)) > 1:
            self.m.miss(f"{g.who} may no longer reach some of the cluster's DNS servers")
        else:
            self.m.out.breaks.append(f"{g.who} may no longer reach the cluster's DNS, so it cannot look up a name")

    def _for_names(self, side: int, g: Group) -> set[str]:
        """The pods that rules let these ask on UDP 53, as they are written."""
        return {
            str(peer) for p in self._policies(side, g, "Egress") for rule in _sub(p, "spec", "egress") or []
            if ranges.Rule({}, ranges.ports(rule.get("ports"), {})).names(53, "UDP")
            for peer in rule.get("to") or [{}] if "ipBlock" not in peer
        }  # fmt: skip

    def _away(self, g: Group) -> None:
        if shut := self._shut(g, "Egress"):
            self.m.closed += [{**x, "sign": ""} for x in self._listed(g, shut)]
            api = ", and the API server has an address too" if any(s.everywhere for s in shut) else ""
            self.m.miss(f"{g.who} may no longer reach {ranges.words(shut)}; whether it does is not known{api}")
        new = self._shut(g, "Egress", opened=True)
        self.m.opened += self._listed(g, new)
        if new and self._isolated(1, g, "Egress"):
            self.m.out.notes.append(f"{g.who} may reach {ranges.words(new)}, and could not before")

    @staticmethod
    def _listed(g: Group, found: list[ranges.Stretch]) -> list[Obj]:
        return [{"from": g.who, "to": "addresses", "ranges": s.cidrs(20), "protocol": s.protocol,
                 "ports": [s.first, s.last]} for s in found[:50]]  # fmt: skip

    # saying it

    def _tell(self, said: dict[tuple[Group, Door], str]) -> None:
        shut: dict[str, list[str]] = {}
        opened: dict[str, list[str]] = {}
        for (g, d), move in said.items():
            row = {"from": g.who, "to": d.who}
            if move == "opens":
                self.m.opened.append(row)
                opened.setdefault(d.who, []).append(g.who)
                continue
            sign = self._sign(g, d)
            self.m.closed.append({**row, "sign": sign})
            if sign:
                self.m.out.breaks.append(f"{g.who} may no longer reach {d.who}, {sign}")
            else:
                shut.setdefault(d.who, []).append(g.who)
        for who, by in shut.items():
            self.m.miss(f"{_some(by)} may no longer reach {who}; whether they do is not known")
        for who, by in opened.items():
            self.m.out.notes.append(f"{_some(by)} may reach {who}, and could not before")

    def _sign(self, g: Group, d: Door) -> str:
        """Why the client is taken to use the Service, or ""."""
        if not d.name or g in d.behind:
            return ""
        if (where := _mentions(g.spec, d.name, d.ns, g.ns == d.ns)) is not None:
            return f"which its {where} names"
        images = " ".join(str(c.get("image")) for c in _boxes(g.spec))
        if (held := self._routes(d)) and _CONTROLLER.search(images):
            return f"which {held[0]} sends traffic to through such a controller"
        return ""


def _move(before: str, after: str) -> str:
    return "" if before == after else "closes" if before == "allowed" else "opens"


def _ips(pod: Obj) -> tuple[str, ...]:
    held = [x.get("ip") for x in _sub(pod, "status", "podIPs") or [] if isinstance(x, dict)]
    return tuple(dict.fromkeys(str(x) for x in [_sub(pod, "status", "podIP"), *held] if x))


def _slim(policy: Obj) -> Obj:
    """The policy without its ranges of addresses: the evaluator lets none match a pod, and there can be thousands.
    A rule that has nothing else lets no pod through, and the directions stay those of the whole policy."""
    spec = dict(policy.get("spec") or {})
    types = sorted(netpol.policy_types(spec))
    for way, side in (("ingress", "from"), ("egress", "to")):
        kept = []
        for r in spec.get(way) or []:
            peers = [x for x in r.get(side) or [] if "ipBlock" not in x]
            if peers or not r.get(side):
                kept.append({**r, side: peers})
        spec[way] = kept
    return {**policy, "spec": {**spec, "policyTypes": types}}


def _bad_range(before: Obj | None, after: Obj) -> str | None:
    """A range the API server refuses. It lets one stay that the policy had, whatever it thinks of it now."""
    held = {str(x) for _, x in _cidrs(before or {})}
    for way, cidr in _cidrs(after):
        try:
            ranges.network(cidr)
        except ValueError:
            if str(cidr) not in held:
                return f"{str(cidr)[:40]!r} in {way} is not a range of addresses"
    return None


def _cidrs(policy: Obj) -> Iterator[tuple[str, Any]]:
    for way, side in (("ingress", "from"), ("egress", "to")):
        for rule in _sub(policy, "spec", way) or []:
            for peer in rule.get(side) or []:
                if isinstance(block := peer.get("ipBlock"), dict):
                    yield from ((way, x) for x in [block.get("cidr"), *(block.get("except") or [])])


def _some(by: Iterable[str]) -> str:
    names = sorted(set(by))
    more = len(names) - 5
    return ", ".join(names[:5]) + (f" and {more} more" if more > 0 else "")


def _some_ranges(held: list[ranges.Stretch]) -> str:
    if any(s.everywhere for s in held):
        return "addresses outside the pod network"
    return "; ".join(dict.fromkeys(s.where if s.where.startswith("any") else f"addresses in {s.where}" for s in held))


def _boxes(spec: Obj) -> list[Obj]:
    """The containers that run as long as the pod does: a sidecar is an init container that is restarted."""
    aside = [c for c in spec.get("initContainers") or [] if c.get("restartPolicy") == "Always"]
    return [*(spec.get("containers") or []), *aside]


def _declared(spec: Obj) -> list[Port]:
    found = [(p.get("containerPort"), str(p.get("protocol") or "TCP").upper())
             for c in _boxes(spec) for p in c.get("ports") or []]  # fmt: skip
    return list(dict.fromkeys((n, proto) for n, proto in found if isinstance(n, int) and 0 < n < 65536))


def _names_of_ports(spec: Obj) -> dict[tuple[str, str], int]:
    ports = [p for c in _boxes(spec) for p in c.get("ports") or [] if p.get("name") and p.get("containerPort")]
    # Of two ports with one name Kubernetes takes the first.
    return {(str(p["name"]), str(p.get("protocol") or "TCP").upper()): p["containerPort"] for p in reversed(ports)}


def _number(port: Obj, spec: Obj) -> int | None:
    """The port of the pod a Service port leads to."""
    want = port.get("targetPort")
    if want in (None, "", 0):
        want = port.get("port")
    if isinstance(want, str) and not want.isdigit():
        want = _names_of_ports(spec).get((want, str(port.get("protocol") or "TCP").upper()))
    number = int(want) if want is not None else 0
    return number if 0 < number < 65536 else None


def _mentions(spec: Obj, name: str, ns: str, same: bool) -> str | None:
    """Where the pod's own configuration names a Service: its full name, or the short one where an address goes."""
    end = r"(?:\.svc(?:\.[\w-]+)*)?\.?(?![\w.-])"
    full = re.compile(rf"(?<![\w.-]){re.escape(name)}\.{re.escape(ns)}{end}")
    short = re.compile(rf"(?:(?<=//)|(?<=@)|(?<![\w./@-])){re.escape(name)}(?=:\d)|(?<=//){re.escape(name)}(?=[/:]|$)")

    def says(value: str) -> bool:
        return not _FILE.match(value) and bool(full.search(value) or (same and short.search(value)))

    for box in _boxes(spec):
        for e in box.get("env") or []:
            value, called = e.get("value"), str(e.get("name"))
            if isinstance(value, str) and (says(value) or (same and value == name and _ADDRESS.search(called))):
                return f"variable {called[:60]}"
        for k in ("command", "args"):
            if any(says(w) for w in box.get(k) or [] if isinstance(w, str)):
                return k
    return None

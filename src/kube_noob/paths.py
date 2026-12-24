"""Which connections a changed NetworkPolicy cuts or opens, for `kube-noob plan` (G628).

`kubectl` reports a policy as configured, and the first sign of a rule too few is a timeout in another namespace. This
asks the evaluator of `policy reach` the same questions before and after the change: may each workload open each port it
could, may anybody still reach each Service, do the pods it selects still get an answer from the cluster's DNS.

That a path is closed is certain, and that somebody uses it is not in the API. So a path is said to break something
when there is a sign of use: nobody at all may reach a Service any more, a pod's own configuration names the Service, an
ingress controller serves it, or it is DNS. Any other path that closes is named and leaves the answer not determined.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from kube_noob import impact
from kube_noob.debug import netpol
from kube_noob.impact import _active, _count, _name, _ns, _strings, _sub

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]
Edit = tuple[str, Obj | None, Obj | None]  # who it is, the policy as it is, and as it will be
Port = tuple[int, str]
Answer = tuple[str, str]  # allowed, denied or undetermined, when an ipBlock matches no pod and when it does

#: An address of nobody (RFC 5737): what a policy says of it, it says of any address it does not name.
OUTSIDE = "203.0.113.9"
#: Policies of other kinds that decide before or after a NetworkPolicy.
_TIERS = ("adminnetworkpolicies", "baselineadminnetworkpolicies", "clusternetworkpolicies",
          "ciliumclusterwidenetworkpolicies", "globalnetworkpolicies")  # fmt: skip
#: Labels that tell pods of one workload apart. Pods that differ in nothing else are asked about once.
_OWN = {"pod-template-hash", "controller-revision-hash", "statefulset.kubernetes.io/pod-name",
        "apps.kubernetes.io/pod-index", "pod-template-generation", "batch.kubernetes.io/job-name", "job-name",
        "batch.kubernetes.io/controller-uid", "controller-uid"}  # fmt: skip
_DNS = {("kube-system", "k8s-app", "kube-dns"), ("openshift-dns", "dns.operator.openshift.io/daemonset-dns", "default")}
_NODE_DNS = ("kube-system", "k8s-app", "node-local-dns")
_CONTROLLER = re.compile(
    r"ingress-nginx|nginx-ingress|ingress-controller|traefik|haproxy|contour|envoy|istio/proxy|kong"
)
_ADDRESS = re.compile(r"HOST|URL|URI|ADDR|ENDPOINT|SERVER|SERVICE|UPSTREAM|BROKER|DSN|TARGET|BACKEND", re.IGNORECASE)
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

    @property
    def outside(self) -> bool:
        return not self.ns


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
    for who, _, after in edits:
        if after is not None and (bad := netpol.policy_problem(after) or _bad_range(after)):
            m.out.blocks.append(f"the API server refuses {who}: {bad}")
            return
    if edits:
        _Paths(m, edits).run()


class _Paths:
    def __init__(self, m: _Model, edits: list[Edit]) -> None:
        self.m, self.edits = m, edits
        self.memo: dict[tuple[str, str, Port], tuple[Answer, Answer]] = {}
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
                m.miss(f"{resource} could not be read, and a {kind} can overrule a NetworkPolicy")
            tiers += [{**o, "kind": kind} for o in found or []]
        runs = [o for o in m.items("cronjobs", None) or [] if _sub(o, "spec", "suspend") is not True]
        self.groups = [*self._grouped(pods, policies), *self._scheduled(runs)]
        rest = [
            *({**o, "kind": "Namespace"} for o in spaces or []), *tiers,
            *({**p, "kind": "Pod"} for p in pods if f"{_ns(p)}/pod/{_name(p)}" in {g.ref for g in self.groups}),
            *({**o, "kind": "CronJob"} for o in runs),
        ]  # fmt: skip
        gone = {(_ns(o), _name(o)) for _, a, b in self.edits for o in (a, b) if o is not None}
        same = [o for o in policies if (_ns(o), _name(o)) not in gone]
        self.views = [
            netpol.Inventory([*({**o, "kind": "NetworkPolicy"} for o in [*same, *side]), *rest], cni_unread=True)
            for side in ([a for _, a, _ in self.edits if a], [b for _, _, b in self.edits if b])
        ]
        for v in self.views:
            v.namespace_unread = sorted({g.ns for g in self.groups}) if spaces is None else []
        self._answer()
        for text in list(self.unknown)[:5]:
            m.miss(text)

    def _grouped(self, pods: list[Obj], policies: list[Obj]) -> Iterator[Group]:
        read = str([o.get("spec") for o in policies] + [o.get("spec") for e in self.edits for o in e[1:] if o])
        own = {k for k in _OWN if k not in read}
        seen: set[Any] = set()
        for p in pods:
            labels, spec = _strings(impact._meta(p).get("labels")), p.get("spec") or {}
            ns, kind, name = self.m._top(p)
            who = f"{kind} {ns}/{name}" if kind != "None" else f"Pod {ns}/{_name(p)}"
            key = (ns, who, tuple(sorted((k, v) for k, v in labels.items() if k not in own)))
            if key not in seen:
                seen.add(key)
                on_host = spec.get("hostNetwork") is True
                yield Group(ns, f"{ns}/pod/{_name(p)}", who, labels, spec, on_host, _ips(p))

    @staticmethod
    def _scheduled(runs: list[Obj]) -> Iterator[Group]:
        """The pods a CronJob makes when its time comes: none may run at the moment the policy is changed."""
        for o in runs:
            template = _sub(o, "spec", "jobTemplate", "spec", "template") or {}
            labels, spec = _strings(_sub(template, "metadata", "labels")), _sub(template, "spec") or {}
            ns = _ns(o)
            on_host = spec.get("hostNetwork") is True
            yield Group(ns, f"{ns}/cronjob/{_name(o)}", f"CronJob {ns}/{_name(o)}", labels, spec, on_host)

    # asking

    def _may(self, source: Group, target: Group, port: Port) -> tuple[Answer, Answer]:
        """Before and after, each by the two readings of an ipBlock that holds the address of a pod: the API leaves
        open whether it matches the pod, and network plugins differ."""
        key = (source.ref, target.ref, port)
        if key not in self.memo:
            before, after = (self._ask(v, source, target, port) for v in self.views)
            self.memo[key] = before, after
        return self.memo[key]

    @staticmethod
    def _ask(view: netpol.Inventory, source: Group, target: Group, port: Port) -> Answer:
        r = netpol.check_reachability(view, source.ref, target.ref, *port, suggest=False)
        strict = str(r["verdict"])
        if strict != "denied" or source.outside or target.outside:
            return strict, strict
        shut = [(way, *who) for way, who in (("Egress", (source, target)), ("Ingress", (target, source)))
                if not r[way.lower()]["allowed"]]  # fmt: skip
        by_address = [_by_address(view, *x, port, view.resolve(target.ref)) for x in shut]
        return strict, "denied" if not by_address or False in by_address else "allowed"

    def _moves(self, source: Group, target: Group, port: Port, what: str) -> str:
        """closes, opens or "" for one path."""
        before, after = self._may(source, target, port)
        if "undetermined" in {*before, *after}:
            self.unknown[f"whether {what} is not known: a policy that may decide it could not be judged"] = None
            return ""
        strict, loose = (_move(b, a) for b, a in zip(before, after, strict=True))
        if strict != loose:
            self.unknown[f"whether {what} after this goes by whether the network plugin lets an ipBlock match pods"] = (
                None
            )
            return ""
        return strict

    def _touched(self, group: Group, way: str) -> bool:
        return not group.on_host and any(
            o is not None and _ns(o) == group.ns and way in netpol.policy_types(o.get("spec") or {})
            and netpol.selector_matches(_sub(o, "spec", "podSelector") or {}, group.labels)
            for _, a, b in self.edits for o in (a, b)
        )  # fmt: skip

    def _isolated(self, side: int, group: Group, way: str) -> bool:
        return any(
            _ns(p) == group.ns and way in netpol.policy_types(p.get("spec") or {})
            and netpol.selector_matches(_sub(p, "spec", "podSelector") or {}, group.labels)
            for p in self.views[side].policies
        )  # fmt: skip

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
        if inward:
            m.out.notes.append("a port that neither a pod nor a Service names is not asked about")
        for d in into:
            self._into(d, clients, said)
        for g in outward:
            for d in doors:
                if (move := self._through(g, d)) and (g, d) not in said:
                    said[g, d] = move
            self._names(g)
            self._away(g, before=0)
        self._tell(said)
        for way, held, says in (("Ingress", inward, "anybody may connect to it"),
                                ("Egress", outward, "it may connect to anywhere")):  # fmt: skip
            for g in held:
                if self._isolated(0, g, way) and not self._isolated(1, g, way):
                    m.out.opens.append(f"no NetworkPolicy holds {g.who} for {way} any more: {says}")

    @staticmethod
    def _selects(o: Obj, g: Group) -> bool:
        return _ns(o) == g.ns and netpol.selector_matches(_sub(o, "spec", "podSelector") or {}, g.labels)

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
                    yield Door(f"Service {ns}/{name}:{p.get('port')}", ns, name, port, tuple(groups))
        for g in self.groups:
            for port in _declared(g.spec):
                if (g.ref, port) not in named and "/pod/" in g.ref:
                    yield Door(f"port {port[0]} of {g.who}", g.ns, "", port, (g,))

    def _through(self, client: Group, door: Door) -> str:
        """What becomes of a client's way to a port. Traffic goes to any of the pods, so one that is shut is felt."""
        moves = {
            self._moves(client, g, door.port, f"{client.who} may reach {door.who}")
            for g in door.behind
            if g.ref != client.ref and not g.on_host
        }
        return "closes" if "closes" in moves else "opens" if "opens" in moves else ""

    def _into(self, door: Door, clients: list[Group], said: dict[tuple[Group, Door], str]) -> None:
        for c in clients:
            if move := self._through(c, door):
                said[c, door] = move
        outside = {self._moves(_NOBODY, g, door.port, f"addresses outside the pod network may reach {door.who}")
                   for g in door.behind if not g.on_host}  # fmt: skip
        everybody = [(c, g) for g in door.behind if not g.on_host
                     for c in (*clients, _NOBODY) if c.ref != g.ref]  # fmt: skip
        answers = [self._may(a, b, door.port) for a, b in everybody]
        still = any(x != "denied" for _, after in answers for x in after)
        if not still and any("allowed" in before for before, _ in answers):
            self.m.out.breaks.append(f"nobody may reach {door.who} any more")
            for k in [k for k in said if k[1] == door]:
                del said[k]
        elif "closes" in outside:
            fronts = self._fronts(door)
            self.m.miss(f"addresses outside the pod network, nodes and pods on the host network among them, may no "
                        f"longer reach {door.who}{fronts}; whether any does is not known")  # fmt: skip
        elif "opens" in outside:
            self.m.out.opens.append(f"addresses outside the pod network may reach {door.who}, and could not before")

    def _fronts(self, door: Door) -> str:
        held = self._routes(door)
        return f" (which {', '.join(held[:3])} sends traffic to)" if held else ""

    def _routes(self, door: Door) -> list[str]:
        if not door.name:
            return []
        return [f"{kind} {door.ns}/{_name(f)}" for resource, kind, backends, _ in impact._FRONTS
                for f in self.m.items(resource, door.ns) or [] if door.name in backends(f)]  # fmt: skip

    # what a pod needs

    def _names(self, g: Group) -> None:
        """DNS: the one thing nearly every pod uses, and that an egress policy forgets."""
        if g.spec.get("dnsPolicy") in {"None", "Default"}:
            return
        servers = [x for x in self.groups if any(x.ns == ns and x.labels.get(k) == v for ns, k, v in _DNS)]
        ns, k, v = _NODE_DNS
        cached = any(x.ns == ns and x.labels.get(k) == v for x in self.groups)
        shut = []
        for s in servers:
            for port in {p for p in _declared(s.spec) if p[1] == "UDP"} or {(53, "UDP")}:
                move = "" if s.on_host else self._moves(g, s, port, f"{g.who} may reach the cluster's DNS")
                shut.append(move == "closes")
        if any(shut):
            if cached:
                self.m.miss(f"{g.who} may no longer reach the cluster's DNS, and whether the cache on its node still "
                            "answers it is not known")  # fmt: skip
            else:
                self.m.out.breaks.append(f"{g.who} may no longer reach the cluster's DNS, so it cannot look up a name")
        elif not servers and self._isolated(1, g, "Egress") and not self._isolated(0, g, "Egress"):
            self.m.miss(f"no DNS server of this cluster was found, so whether {g.who} can still look up names is not "
                        "known")  # fmt: skip

    def _away(self, g: Group, before: int) -> None:
        """Addresses: those a policy named, and everything else."""
        asked: dict[tuple[str, Port], None] = {(OUTSIDE, (443, "TCP")): None}
        for p in self.views[before].policies:
            if self._selects(p, g):
                for rule in _sub(p, "spec", "egress") or []:
                    ports = [_first(x) for x in (rule or {}).get("ports") or []] or [(443, "TCP")]
                    peers = (rule or {}).get("to") or []
                    where = [str(_sub(x, "ipBlock", "cidr")) for x in peers if _sub(x, "ipBlock", "cidr")]
                    for address in where or ([] if peers else [OUTSIDE]):
                        asked |= {(address, x): None for x in ports if x is not None}
        shut = [
            (a, x) for a, x in asked if self._moves(g, _address(a), x, f"{g.who} may reach {_where(a)}") == "closes"
        ]
        for a, (number, protocol) in shut[: impact.MAX_NAMES]:
            self.m.miss(f"{g.who} may no longer reach {_where(a)} on {protocol} {number}; whether it does is not known")

    # saying it

    def _tell(self, said: dict[tuple[Group, Door], str]) -> None:
        shut: dict[str, list[str]] = {}
        opened: dict[str, list[str]] = {}
        for (g, d), move in said.items():
            if move == "opens":
                opened.setdefault(d.who, []).append(g.who)
            elif sign := self._sign(g, d):
                self.m.out.breaks.append(f"{g.who} may no longer reach {d.who}, {sign}")
            else:
                shut.setdefault(d.who, []).append(g.who)
        for who, by in shut.items():
            self.m.miss(f"{_some(by)} may no longer reach {who}; whether they do is not known")
        for who, by in opened.items():
            self.m.out.notes.append(f"{_some(by)} may reach {who}, and could not before")

    def _sign(self, g: Group, d: Door) -> str:
        """Why the client is taken to use the Service, or ""."""
        if not d.name:
            return ""
        if (where := _mentions(g.spec, d.name, d.ns, g.ns == d.ns)) is not None:
            return f"which its {where} names"
        images = " ".join(str(c.get("image")) for c in _boxes(g.spec))
        if (held := self._routes(d)) and _CONTROLLER.search(images):
            return f"which {held[0]} sends traffic to through such a controller"
        return ""


_NOBODY = Group("", OUTSIDE, "", {}, {})


def _address(at: str) -> Group:
    return Group("", at, at, {}, {})


def _move(before: str, after: str) -> str:
    return "" if before == after else "closes" if before == "allowed" else "opens"


def _ips(pod: Obj) -> tuple[str, ...]:
    held = [x.get("ip") for x in _sub(pod, "status", "podIPs") or [] if isinstance(x, dict)]
    return tuple(str(x) for x in [_sub(pod, "status", "podIP"), *held] if x)


def _by_address(
    view: netpol.Inventory, way: str, subject: Group, other: Group, port: Port, dest: netpol.Endpoint
) -> bool:
    """Whether a rule lets the other pod in or out by its address. Pods that share labels have addresses of their own,
    and one that is made later has another, so a range counts when it holds any address of the cluster's pods."""
    for p in view.policies:
        spec = p.get("spec") or {}
        if (_ns(p) != subject.ns or way not in netpol.policy_types(spec)
                or not netpol.selector_matches(spec.get("podSelector") or {}, subject.labels)):  # fmt: skip
            continue
        for rule in spec.get(way.lower()) or []:
            if netpol._port_matches(rule.get("ports"), *port, dest)[0] and any(
                _holds(x["ipBlock"], other.ips) for x in rule.get("to" if way == "Egress" else "from") or []
                if isinstance(x, dict) and isinstance(x.get("ipBlock"), dict)
            ):  # fmt: skip
                return True
    return False


def _holds(block: Obj, ips: tuple[str, ...]) -> bool:
    try:
        net = ipaddress.ip_network(str(block.get("cidr")), strict=False)
        out = [ipaddress.ip_network(str(x), strict=False) for x in block.get("except") or []]
        found = [ipaddress.ip_address(x) for x in ips]
    except ValueError:
        return True
    return not found or any(ip in net and not any(ip in x for x in out) for ip in found)


def _bad_range(policy: Obj) -> str | None:
    for way, side in (("ingress", "from"), ("egress", "to")):
        for rule in _sub(policy, "spec", way) or []:
            for peer in rule.get(side) or []:
                block = peer.get("ipBlock") if isinstance(peer, dict) else None
                for cidr in [block.get("cidr"), *(block.get("except") or [])] if isinstance(block, dict) else []:
                    try:
                        ipaddress.ip_network(str(cidr) if "/" in str(cidr) else "", strict=False)
                    except ValueError:
                        return f"{str(cidr)[:40]!r} in {way} is not a range of addresses"
    return None


def _where(address: str) -> str:
    return "addresses outside the cluster, its API server among them," if address == OUTSIDE else address


def _some(by: Iterable[str]) -> str:
    names = sorted(set(by))
    more = len(names) - 5
    return ", ".join(names[:5]) + (f" and {_count(more, 'more')}".removesuffix("s") if more > 0 else "")


def _boxes(spec: Obj) -> list[Obj]:
    return [c for k in ("containers", "initContainers") for c in spec.get(k) or [] if isinstance(c, dict)]


def _declared(spec: Obj) -> list[Port]:
    found = [(p.get("containerPort"), str(p.get("protocol") or "TCP").upper())
             for c in _boxes(spec) for p in c.get("ports") or [] if isinstance(p, dict)]  # fmt: skip
    return list(dict.fromkeys((n, proto) for n, proto in found if isinstance(n, int) and 0 < n < 65536))


def _number(port: Obj, spec: Obj) -> int | None:
    """The port of the pod a Service port leads to."""
    want = port.get("targetPort")
    if want in (None, "", 0):
        want = port.get("port")
    if isinstance(want, str) and not want.isdigit():
        want = next((p.get("containerPort") for c in _boxes(spec) for p in c.get("ports") or []
                     if isinstance(p, dict) and p.get("name") == want
                     and str(p.get("protocol") or "TCP") == str(port.get("protocol") or "TCP")), None)  # fmt: skip
    try:
        number = int(want)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return number if 0 < number < 65536 else None


def _first(port: Any) -> Port | None:
    number = port.get("port") if isinstance(port, dict) else None
    if number is None:
        return 443, str((port or {}).get("protocol") or "TCP")
    return (number, str(port.get("protocol") or "TCP")) if isinstance(number, int) else None


def _mentions(spec: Obj, name: str, ns: str, same: bool) -> str | None:
    """Where the pod's own configuration names a Service: its full name, or the short one where an address goes."""
    full = re.compile(rf"(?<![\w.-]){re.escape(name)}\.{re.escape(ns)}(?![\w-])")
    short = re.compile(rf"(?:(?<=//)|(?<=@)|(?<![\w./@-])){re.escape(name)}(?=:\d)|(?<=//){re.escape(name)}(?=[/:]|$)")
    for box in _boxes(spec):
        for e in box.get("env") or []:
            value = e.get("value") if isinstance(e, dict) else None
            if not isinstance(value, str):
                continue
            plain = same and (short.search(value) or (value == name and _ADDRESS.search(str(e.get("name")))))
            if full.search(value) or plain:
                return f"variable {str(e.get('name'))[:60]}"
        for k in ("command", "args"):
            for word in box.get(k) or []:
                if isinstance(word, str) and (full.search(word) or (same and short.search(word))):
                    return k
    return None

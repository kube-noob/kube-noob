"""Whether the pods a drain evicts have another node to go to (G622).

A drain evicts pods, and their controllers make new ones. Nothing in ``kubectl drain`` says whether another node takes
them. This reads the nodes, what runs on them and what each pod asks for, and applies the filters of kube-scheduler,
read from its source at v1.35.0 (pkg/scheduler/framework/plugins: nodeunschedulable, tainttoleration, nodeaffinity,
noderesources/fit.go, nodeports, podtopologyspread, interpodaffinity, volumebinding).

Three answers for each pod, and only two of them are a claim:

- *stuck*: every node refuses it, each for a reason that was read. Whatever else the drain does, this does not change:
  pods that are leaving are taken as gone, pods of a lower priority as evicted in its favour, and the other evicted
  pods as placed wherever that helps most.
- *fits*: a node takes it, taken on its own.
- *not known*: something a filter needs was not read, or is not modelled.

Pods of one controller are also counted against the room there is for copies of them, and all of them together against
what the nodes have left. What the scheduler can also be told, and this does not see: a profile that turns a filter off,
how many volumes a node may attach, and an autoscaler that adds a node.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from kube_noob.audit.quantity import parse_quantity

Obj = dict[str, Any]
Sizes = dict[str, Decimal]

UNSCHEDULABLE = "node.kubernetes.io/unschedulable"
_NO_SCHEDULE = frozenset({"NoSchedule", "NoExecute"})
#: What the kubelet itself counts. Any other resource comes from a device plugin, or from a DeviceClass.
_NATIVE = ("cpu", "memory", "ephemeral-storage", "pods")
#: What `spec.resources` of a pod replaces the sum of its containers for.
_POD_LEVEL = ("cpu", "memory")
#: The API server holds a quantity in 63 bits. A file may hold any, and one of a million digits takes minutes.
_MOST_DIGITS = 30


class Unknown(Exception):
    """A filter cannot be answered from what was read."""


@dataclass
class Verdict:
    """What was found for the pods of one drain. ``stuck`` holds each pod with the reason, in words."""

    stuck: list[tuple[Obj, str]] = field(default_factory=list)
    crowded: list[str] = field(default_factory=list)  # some stay Pending, and which is not known
    unknown: list[str] = field(default_factory=list)
    preempts: list[str] = field(default_factory=list)  # fits only where pods of a lower priority make way
    fits: int = 0


# -- reading the objects ------------------------------------------------------------------------------------------


def _get(o: Any, *path: str) -> Any:
    for p in path:
        o = o.get(p) if isinstance(o, dict) else None
    return o


def _dicts(v: Any, what: str) -> list[Obj]:
    """A list of objects that may be absent; anything else cannot be read."""
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
        raise Unknown(f"{what} cannot be read")
    return v


def _dict(v: Any, what: str) -> Obj:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise Unknown(f"{what} cannot be read")
    return v


def _name(o: Obj) -> str:
    return str(_get(o, "metadata", "name") or "")


def _namespace(o: Obj) -> str:
    return str(_get(o, "metadata", "namespace") or "default")


def _labels(o: Obj) -> dict[str, str]:
    v = _get(o, "metadata", "labels")
    return {str(k): str(x) for k, x in v.items()} if isinstance(v, dict) else {}


def _sizes(v: Any, what: str) -> Sizes:
    try:
        out = {str(k): parse_quantity(x) for k, x in _dict(v, what).items()}
    except (ValueError, TypeError, ArithmeticError):
        raise Unknown(f"{what} cannot be read") from None
    if any(not n.is_finite() or n.adjusted() > _MOST_DIGITS for n in out.values()):
        raise Unknown(f"{what} cannot be read")
    return out


def _add(a: Sizes, b: Sizes) -> Sizes:
    return {k: a.get(k, Decimal(0)) + b.get(k, Decimal(0)) for k in {*a, *b}}


def _most(a: Sizes, b: Sizes) -> Sizes:
    return {k: max(a.get(k, Decimal(0)), b.get(k, Decimal(0))) for k in {*a, *b}}


def requests(pod: Obj) -> Sizes:
    """What the scheduler counts for a pod: resourcehelper.PodRequests, without a resize that is on its way."""
    spec, who = _dict(pod.get("spec"), "its spec"), "what its containers request"

    def of(c: Obj) -> Sizes:
        return _sizes(_get(c, "resources", "requests"), who)

    total: Sizes = {}
    for c in _dicts(spec.get("containers"), "its containers"):
        total = _add(total, of(c))
    beside: Sizes = {}  # init containers that keep running
    peak: Sizes = {}
    for c in _dicts(spec.get("initContainers"), "its init containers"):
        if c.get("restartPolicy") == "Always":
            beside = _add(beside, of(c))
            peak = _most(peak, beside)
        else:
            peak = _most(peak, _add(of(c), beside))
    total = _most(_add(total, beside), peak)
    for k, v in _sizes(_get(spec, "resources", "requests"), who).items():
        if k in _POD_LEVEL or k.startswith("hugepages-"):
            total[k] = v
    return _add(total, _sizes(spec.get("overhead"), "its overhead"))


def _tolerates(pod: Obj, taint: Obj) -> bool:
    for t in _dicts(_get(pod, "spec", "tolerations"), "its tolerations"):
        if t.get("effect") and t.get("effect") != taint.get("effect"):
            continue
        if t.get("key") and t.get("key") != taint.get("key"):
            continue
        how = t.get("operator") or "Equal"
        if how == "Exists" or (how == "Equal" and (t.get("value") or "") == (taint.get("value") or "")):
            return True
        if not isinstance(how, str) or how not in {"Exists", "Equal"}:
            raise Unknown(f"it has a toleration with the operator {str(how)[:20]}, which not every scheduler applies")
    return False


def _cordoned_for(pod: Obj, node: Obj) -> bool:
    cordoned = _get(node, "spec", "unschedulable") is True
    return cordoned and not _tolerates(pod, {"key": UNSCHEDULABLE, "effect": "NoSchedule"})


def _taint_in_the_way(pod: Obj, node: Obj) -> Obj | None:
    taints = _dicts(_get(node, "spec", "taints"), f"the taints of node {_name(node)}")
    return next((t for t in taints if str(t.get("effect")) in _NO_SCHEDULE and not _tolerates(pod, t)), None)


def _requirement(r: Obj, have: dict[str, str]) -> bool:
    """One NodeSelectorRequirement. A label that is not there satisfies NotIn, as in apimachinery."""
    key, how, values = str(r.get("key")), r.get("operator"), r.get("values") or []
    if not isinstance(values, list) or not isinstance(how, str):
        raise Unknown("a node affinity cannot be read")
    if how == "In":
        return have.get(key) in values
    if how == "NotIn":
        return have.get(key) not in values
    if how == "Exists":
        return key in have
    if how == "DoesNotExist":
        return key not in have
    if how in {"Gt", "Lt"} and len(values) == 1:
        try:
            left, right = int(have[key]), int(values[0])
        except (KeyError, ValueError):
            return False
        except TypeError:
            raise Unknown("a node affinity cannot be read") from None
        return left > right if how == "Gt" else left < right
    raise Unknown("a node affinity cannot be read")


def _terms(terms: Any, node: Obj, by_name: bool = True) -> bool:
    """NodeSelectorTerms: one of them must hold, and an empty one holds for no node. For a volume the scheduler looks
    at the labels alone and lets what a term says about the node's name pass."""
    for t in _dicts(terms, "a node affinity"):
        labels = _dicts(t.get("matchExpressions"), "a node affinity")
        fields = _dicts(t.get("matchFields"), "a node affinity")
        if not labels and not fields:
            continue
        if any(f.get("key") != "metadata.name" for f in fields):
            raise Unknown("a node affinity names a field this does not read")
        if all(_requirement(r, _labels(node)) for r in labels) and all(
            _requirement(f, {"metadata.name": _name(node)}) for f in fields if by_name
        ):
            return True
    return False


def _wants_node(pod: Obj, node: Obj) -> bool:
    """spec.nodeSelector and the required node affinity."""
    have = _labels(node)
    wanted = _dict(_get(pod, "spec", "nodeSelector"), "its nodeSelector")
    if any(have.get(str(k)) != str(v) for k, v in wanted.items()):
        return False
    required = _get(
        pod, "spec", "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms"
    )
    return required is None or _terms(required, node)


def _selects(selector: Any, labels: dict[str, str]) -> bool:
    from kube_noob.impact import selects

    got = selects(selector, labels)
    if got is None:
        raise Unknown("a label selector cannot be read")
    return got


def _pod_terms(pod: Obj, kind: str) -> list[Obj]:
    what = "a pod affinity"
    return _dicts(_get(pod, "spec", "affinity", kind, "requiredDuringSchedulingIgnoredDuringExecution"), what)


def _term_matches(term: Obj, owner: Obj, other: Obj) -> bool:
    """Whether an affinity term of ``owner`` is about ``other``."""
    where = term.get("namespaces") or []
    by_label = term.get("namespaceSelector")
    if not isinstance(where, list) or not (by_label is None or isinstance(by_label, dict)):
        raise Unknown("a pod affinity cannot be read")
    if not _selects(term.get("labelSelector"), _labels(other)):
        return False
    if _namespace(other) in ([_namespace(owner)] if not where and by_label is None else where):
        return True
    if by_label:
        raise Unknown("a pod affinity picks namespaces by their labels, which this does not read")
    return by_label is not None  # an empty selector is every namespace


def _at_home(pod: Obj) -> bool:
    """Whether its anti-affinity is about pods of its own namespace only. What cannot be read is not said to be."""
    try:
        terms = _pod_terms(pod, "podAntiAffinity")
    except Unknown:
        return False
    return not any(t.get("namespaces") or t.get("namespaceSelector") is not None for t in terms)


def _host_ports(pod: Obj) -> list[tuple[str, str, int]]:
    found = []
    spec = _dict(pod.get("spec"), "its spec")
    kept = [c for c in _dicts(spec.get("initContainers"), "its init containers") if c.get("restartPolicy") == "Always"]
    for c in [*_dicts(spec.get("containers"), "its containers"), *kept]:
        for p in _dicts(c.get("ports"), "its ports"):
            n = p.get("hostPort")
            if isinstance(n, int) and not isinstance(n, bool) and n > 0:
                found.append((str(p.get("hostIP") or "0.0.0.0"), str(p.get("protocol") or "TCP"), n))  # noqa: S104
    return found


def _clash(a: tuple[str, str, int], b: tuple[str, str, int]) -> bool:
    return a[1:] == b[1:] and (a[0] == b[0] or "0.0.0.0" in {a[0], b[0]})  # noqa: S104


def _priority(pod: Obj) -> int:
    n = _get(pod, "spec", "priority")
    if n is None:
        return 0
    if not isinstance(n, int) or isinstance(n, bool):
        raise Unknown("its priority cannot be read")
    return n


def _resizing(pod: Obj) -> bool:
    """Its request is changing, so the scheduler may count something else than the spec says."""
    conditions = _get(pod, "status", "conditions")
    return bool(_get(pod, "status", "resize")) or any(
        isinstance(c, dict) and c.get("type") == "PodResizePending" and c.get("status") == "True"
        for c in (conditions if isinstance(conditions, list) else [])
    )


# -- the filters --------------------------------------------------------------------------------------------------


class Room:
    """The nodes after ``evicted`` have left ``drained``. ``volumes`` gives the bound volumes of a pod, or raises."""

    def __init__(
        self,
        nodes: Iterable[Obj],
        pods: Iterable[Obj],
        drained: str,
        evicted: list[Obj],
        volumes: Callable[[Obj], list[Obj]],
        sums: dict[tuple[str, int | None], tuple[int, Sizes, dict[str, str]]] | None = None,
    ) -> None:
        self.nodes = [self._cordoned(n) if _name(n) == drained else n for n in nodes]
        self.drained, self.evicted, self.volumes = drained, evicted, volumes
        leaving = {(_namespace(p), _name(p)) for p in evicted}
        self.on: dict[str, list[Obj]] = {_name(n): [] for n in self.nodes}
        for p in pods:
            at = _get(p, "spec", "nodeName")
            done = _get(p, "status", "phase") in {"Succeeded", "Failed"} or _get(p, "metadata", "deletionTimestamp")
            if at in self.on and not done and (_namespace(p), _name(p)) not in leaving:
                self.on[at].append(p)
        #: The same pods by namespace, each with its node, and those with an anti-affinity of their own: by namespace
        #: where every term is about its own namespace, and under None where one is about another.
        self.in_space: dict[str, list[tuple[Obj, Obj]]] = {}
        self.keeping_away: dict[str | None, list[tuple[Obj, Obj]]] = {}
        for n in self.nodes:
            for p in self.on[_name(n)]:
                self.in_space.setdefault(_namespace(p), []).append((n, p))
                if _get(p, "spec", "affinity", "podAntiAffinity"):
                    self.keeping_away.setdefault(_namespace(p) if _at_home(p) else None, []).append((n, p))
        #: What is worked out once for a pod and asked of every node. The pod is kept, so its id stays its own.
        self._known: dict[tuple[str, int, bool], tuple[Obj, Any]] = {}
        #: What each node's pods ask for in all. A walk over many nodes of one world hands the same dict to each room,
        #: since a drain changes this for the drained node alone, which is not kept.
        self._sums = {} if sums is None else sums

    def _once(self, what: str, pod: Obj, work: Callable[[], Any], yielding: bool = False) -> Any:
        key = (what, id(pod), yielding)
        if key not in self._known:
            try:
                self._known[key] = (pod, work())
            except Unknown as exc:
                self._known[key] = (pod, exc)
        found = self._known[key][1]
        if isinstance(found, Unknown):
            raise Unknown(str(found))
        return found

    def _asks(self, pod: Obj) -> Sizes:
        found: Sizes = self._once("asks", pod, lambda: requests(pod))
        return found

    @staticmethod
    def _cordoned(node: Obj) -> Obj:
        held = node.get("spec")
        spec: Obj = held if isinstance(held, dict) else {}
        taints = [*(spec.get("taints") or []), {"key": UNSCHEDULABLE, "effect": "NoSchedule"}]
        return {**node, "spec": {**spec, "unschedulable": True, "taints": taints}}

    def staying(self, node: Obj, pod: Obj, yielding: bool) -> list[Obj]:
        """What runs on a node; with ``yielding``, without what the scheduler may evict to make room for ``pod``."""
        here = self.on[_name(node)]
        if not yielding or _get(pod, "spec", "preemptionPolicy") == "Never":
            return here
        mine = _priority(pod)
        return [p for p in here if _priority(p) >= mine]

    def _taken(self, node: Obj, floor: int | None) -> tuple[int, Sizes, dict[str, str]]:
        """What the pods of a node ask for in all: how many they are, each size, and for each size a pod whose ask is
        changing. ``floor`` leaves out the pods of a lower priority. Each node is added up once for each floor."""
        key = (_name(node), floor)
        if key in self._sums and key[0] != self.drained:
            return self._sums[key]
        here = [p for p in self.on[_name(node)] if floor is None or _priority(p) >= floor]
        total: Sizes = {}
        moving: dict[str, str] = {}
        for p in here:
            asks = self._asks(p)
            for k, v in asks.items():
                total[k] = total.get(k, Decimal(0)) + v
            if _resizing(p):
                moving |= dict.fromkeys(asks, f"{_namespace(p)}/{_name(p)}")
        found = (len(here), total, moving)
        if key[0] != self.drained:
            self._sums[key] = found
        return found

    def _gives(self, node: Obj) -> Sizes:
        found: Sizes = self._once(
            "gives", node, lambda: _sizes(_get(node, "status", "allocatable"), f"what node {_name(node)} can give")
        )
        return found

    def left(self, node: Obj, pod: Obj, yielding: bool) -> Sizes:
        """What a node has left of what ``pod`` asks for, `pods` included."""
        has = self._gives(node)
        floor = _priority(pod) if yielding and _get(pod, "spec", "preemptionPolicy") != "Never" else None
        many, asked, moving = self._taken(node, floor)
        out: Sizes = {}
        for k in {*(k for k, v in self._asks(pod).items() if v > 0), "pods"}:
            if k not in has:
                if k in _NATIVE:
                    raise Unknown(f"node {_name(node)} does not say how much {k} it can give")
                if not self._from_a_plugin(k):
                    raise Unknown(f"no node says it can give {k}, which a DeviceClass may serve")
            if k in moving:
                raise Unknown(f"pod {moving[k]} is being resized")
            out[k] = has.get(k, Decimal(0)) - (many if k == "pods" else asked.get(k, Decimal(0)))
        return out

    def _from_a_plugin(self, resource: str) -> bool:
        return any(resource in (_get(n, "status", "allocatable") or {}) for n in self.nodes)

    def refuses(self, node: Obj, pod: Obj, yielding: bool = True) -> str | None:
        """Why a node does not take the pod, in the order the scheduler asks, or None when it does."""
        if _cordoned_for(pod, node):
            return "is cordoned"
        t = _taint_in_the_way(pod, node)
        if t is not None:
            value = f"={t['value']}" if t.get("value") else ""
            return f"has the taint {t.get('key')}{value}:{t.get('effect')}, which it does not tolerate"
        if not _wants_node(pod, node):
            return "is not a node its nodeSelector or node affinity allows"
        for v in self.volumes(pod):
            place = _get(v, "spec", "nodeAffinity", "required", "nodeSelectorTerms")
            if place is not None and not _terms(place, node, by_name=False):
                return f"cannot reach its volume {_name(v)}"
        asks = self._asks(pod)
        for k, free in sorted(self.left(node, pod, yielding).items()):
            need = Decimal(1) if k == "pods" else asks[k]
            if need > free:
                if k == "pods":
                    return "runs as many pods as it may"
                return f"has too little {k} left ({_shown(k, need)} asked, {_shown(k, max(free, Decimal(0)))} free)"
        mine = _host_ports(pod)
        if mine and any(_clash(a, b) for p in self.staying(node, pod, yielding) for a in mine for b in _host_ports(p)):
            return "has its host port in use"
        return self._spread(node, pod, yielding) or self._apart(node, pod, yielding) or self._together(node, pod)

    def _spread(self, node: Obj, pod: Obj, yielding: bool) -> str | None:
        have = _labels(node)
        for key, most, here, fewest, itself, empty in self._once(
            "spread", pod, lambda: self._spreads(pod, yielding), yielding
        ):
            if key not in have:
                return f"has no label {key}, which its topology spread needs"
            if here.get(have[key], 0) + itself - fewest > most:
                says = f"; {key} of the drained node still counts, with none" if empty else ""
                return f"would break its topology spread over {key} (maxSkew {most}{says})"
        return None

    def _spreads(self, pod: Obj, yielding: bool) -> list[tuple[str, int, dict[str, int], int, int, bool]]:
        """Each DoNotSchedule constraint: its key, its maxSkew, the pods in each place, the fewest there can be in one
        when this pod is placed, whether the pod counts itself, and whether the drained node is a place with none."""
        rules = [
            c
            for c in _dicts(_get(pod, "spec", "topologySpreadConstraints"), "its topology spread")
            if c.get("whenUnsatisfiable") == "DoNotSchedule"
        ]
        keys, space = [str(c.get("topologyKey")) for c in rules], _namespace(pod)
        spares = yielding and _get(pod, "spec", "preemptionPolicy") != "Never"
        out = []
        for c, key in zip(rules, keys, strict=True):
            most, least = c.get("maxSkew"), c.get("minDomains") or 1
            if not isinstance(most, int) or not isinstance(least, int):
                raise Unknown("its topology spread cannot be read")
            selector = c.get("labelSelector")
            pinned = {k: _labels(pod)[k] for k in c.get("matchLabelKeys") or [] if k in _labels(pod)}
            nobody = selector == {} and not pinned  # the scheduler counts no pod for an empty selector

            def counts(
                p: Obj, selector: Any = selector, pinned: dict[str, str] = pinned, nobody: bool = nobody
            ) -> bool:
                if (nobody and p is not pod) or _namespace(p) != space:
                    return False
                labels = _labels(p)
                return pinned.items() <= labels.items() and _selects(selector, labels)

            # Another evicted pod that counts may already have landed in the emptiest place, which would help this one.
            others = [p for p in self.evicted if p is not pod and counts(p)]
            here: dict[str, int] = {}
            best: dict[str, int] = {}
            many: dict[str, tuple[int, int]] = {}
            for n, p in self.in_space.get(space, []):
                if counts(p):
                    stays = not spares or _priority(p) >= _priority(pod)
                    was = many.get(_name(n), (0, 0))
                    many[_name(n)] = (was[0] + stays, was[1] + 1)
            for n in self.nodes:
                labels = _labels(n)
                if any(k not in labels for k in keys):
                    continue
                if (c.get("nodeAffinityPolicy") or "Honor") == "Honor" and not _wants_node(pod, n):
                    continue
                if c.get("nodeTaintsPolicy") == "Honor" and _taint_in_the_way(pod, n) is not None:
                    continue
                at = labels[key]
                staying, all_there = many.get(_name(n), (0, 0))
                here[at] = here.get(at, 0) + staying
                best[at] = best.get(at, 0) + all_there
                best[at] += sum(1 for p in others if not _cordoned_for(p, n) and _taint_in_the_way(p, n) is None)
            fewest = 0 if len(best) < least else min(best.values(), default=0)
            out.append((key, most, here, fewest, int(counts(pod)), self._still_counts(key, best)))
        return out

    def _still_counts(self, key: str, best: dict[str, int]) -> bool:
        gone = next((n for n in self.nodes if _name(n) == self.drained), None)
        return gone is not None and best.get(_labels(gone).get(key, "")) == 0

    def _apart(self, node: Obj, pod: Obj, yielding: bool) -> str | None:
        """Required anti-affinity, of this pod against those that stay and of those against this one."""
        closed = self._once("apart", pod, lambda: self._closed(pod, yielding), yielding)
        hit = [closed[place] for place in _labels(node).items() if place in closed]
        said = next((h for h in hit if not isinstance(h, Unknown)), None)
        if said is None:
            if hit:
                raise Unknown(str(hit[0]))
            return None
        at, who, key = said
        same = "" if at == _name(node) else f" (same {key})"
        return f"runs {who}, which it must be kept apart from{same}"

    def _closed(self, pod: Obj, yielding: bool) -> dict[tuple[str, str], tuple[str, str, str] | Unknown]:
        """The places, each a label and its value, that a pod which stays there closes to this one."""
        mine = _pod_terms(pod, "podAntiAffinity")
        out: dict[tuple[str, str], tuple[str, str, str] | Unknown] = {}

        def look(n: Obj, term: Obj, p: Obj, owner: Obj, other: Obj) -> None:
            key = str(term.get("topologyKey"))
            place = (key, _labels(n).get(key, ""))
            if key not in _labels(n) or isinstance(out.get(place), tuple):
                return
            try:
                if _term_matches(term, owner, other):
                    out[place] = (_name(n), f"{_namespace(p)}/{_name(p)}", key)
            except Unknown as exc:
                out[place] = exc

        spares = yielding and _get(pod, "spec", "preemptionPolicy") != "Never"
        if mine:
            near = self.in_space.get(_namespace(pod), [])
            for n, p in near if _at_home(pod) else [x for some in self.in_space.values() for x in some]:
                if not spares or _priority(p) >= _priority(pod):
                    for t in mine:
                        look(n, t, p, pod, p)
        for n, p in [*self.keeping_away.get(_namespace(pod), []), *self.keeping_away.get(None, [])]:
            if not spares or _priority(p) >= _priority(pod):
                for t in _pod_terms(p, "podAntiAffinity"):
                    look(n, t, p, p, pod)
        return out

    def _together(self, node: Obj, pod: Obj) -> str | None:
        """Required pod affinity. Another evicted pod it follows may land first, anywhere."""
        have = _labels(node)
        terms = _pod_terms(pod, "podAffinity")
        for t in terms:
            if str(t.get("topologyKey")) not in have:
                return f"has no label {t.get('topologyKey')}, which its pod affinity needs"
        if not terms:
            return None
        anywhere, places = self._once("together", pod, lambda: self._followed(pod, terms))
        if anywhere or all((str(t.get("topologyKey")), have[str(t.get("topologyKey"))]) in places for t in terms):
            return None
        return "runs none of the pods its pod affinity asks for"

    def _followed(self, pod: Obj, terms: list[Obj]) -> tuple[bool, set[tuple[str, str]]]:
        """Whether any place will do, and else the places with a pod that every term is about, as the scheduler
        counts them: a place for each term, so that two terms may be met by two pods."""

        def followed(p: Obj) -> bool:
            return all(_term_matches(t, pod, p) for t in terms)

        if any(followed(p) for p in self.evicted if p is not pod):
            return True, set()
        keys = {str(t.get("topologyKey")) for t in terms}
        places = {
            (k, _labels(n)[k])
            for n in self.nodes
            if keys & _labels(n).keys() and any(map(followed, self.on[_name(n)]))
            for k in keys & _labels(n).keys()
        }
        # The first of a group that follows itself may go anywhere.
        return not places and followed(pod), places

    # -- the answer -----------------------------------------------------------------------------------------------

    def judge(self) -> Verdict:
        out = Verdict()
        takes: dict[int, list[Obj]] = {}  # by position in evicted: the nodes that take it
        open_ = set()  # those a node may take, for all that is known
        for i, pod in enumerate(self.evicted):
            who = f"{_namespace(pod)}/{_name(pod)}"
            why_not = self._not_modelled(pod)
            no: list[str] = []
            yes: list[Obj] = []
            for n in [] if why_not else self.nodes:
                try:
                    said = self.refuses(n, pod)
                except Unknown as exc:
                    why_not = why_not or str(exc)
                    continue
                if said is None:
                    yes.append(n)
                else:
                    no.append(f"{_name(n)} {said}")
            if yes:
                takes[i] = yes
                if why_not:
                    open_.add(i)
                elif all(self.refuses(n, pod, yielding=False) for n in yes):
                    out.preempts.append(who)
            elif why_not:
                out.unknown.append(f"whether another node takes {who} is not known: {why_not}")
            else:
                out.stuck.append((pod, _because(no, self.drained)))
        for more in (self._copies, self._in_all):
            try:
                more(out, takes, open_)
            except Unknown as exc:
                out.unknown.append(f"whether all the evicted pods fit together is not known: {exc}")
        out.fits = len(takes)
        return out

    @staticmethod
    def _not_modelled(pod: Obj) -> str:
        by = _get(pod, "spec", "schedulerName") or "default-scheduler"
        if by != "default-scheduler":
            return f"the scheduler {str(by)[:60]} places it, by rules of its own"
        if _get(pod, "spec", "resourceClaims"):
            return "it claims a device, and which nodes have one is not read"
        return ""

    def _copies(self, out: Verdict, takes: dict[int, list[Obj]], open_: set[int]) -> None:
        """Pods of one controller that ask for the same: how many of them the nodes hold at most."""
        groups: dict[tuple[Any, ...], list[int]] = {}
        for i in takes:
            pod = self.evicted[i]
            refs = _get(pod, "metadata", "ownerReferences") or []
            owner = next((r for r in refs if isinstance(r, dict) and r.get("controller") is True), {})
            asks = tuple(sorted(self._asks(pod).items()))
            groups.setdefault((_namespace(pod), owner.get("kind"), owner.get("name"), asks), []).append(i)
        for group in groups.values():
            if len(group) < 2 or open_ & set(group):
                continue
            # Pods with volumes of their own differ in where they may go: together they may go wherever one may.
            pod = self.evicted[group[0]]
            nodes = {_name(n): n for i in group for n in takes[i]}
            most = self.at_most(pod, list(nodes.values()))
            if most >= len(group):
                continue
            n = len(group) - most
            # Which of them is left is chance. One that is not ready answers nobody, so naming it claims the least.
            waiting = sorted(group, key=lambda i: (_is_ready(self.evicted[i]), i))[:n]
            for i in waiting:
                why = f"the nodes that take it have room for {most} of the {len(group)} like it"
                out.stuck.append((self.evicted[i], why))
                del takes[i]

    def at_most(self, pod: Obj, nodes: list[Obj]) -> int:
        """How many copies of a pod these nodes hold at most, each of which takes one."""
        return self.fit(pod, nodes, self.holds(pod, nodes))

    def holds(self, pod: Obj, nodes: list[Obj], yielding: bool = True) -> dict[str, int]:
        asks = {**{k: v for k, v in self._asks(pod).items() if v > 0}, "pods": Decimal(1)}
        holds: dict[str, int] = {}
        for n in nodes:
            free = self.left(n, pod, yielding)
            holds[_name(n)] = max(0, min(int(free[k] // v) for k, v in asks.items()))
            if _host_ports(pod):
                holds[_name(n)] = min(1, holds[_name(n)])
        return holds

    @staticmethod
    def fit(pod: Obj, nodes: list[Obj], holds: dict[str, int]) -> int:
        total = sum(holds[_name(n)] for n in nodes)
        for t in _pod_terms(pod, "podAntiAffinity"):
            if not _term_matches(t, pod, pod):
                continue
            key = str(t.get("topologyKey"))
            places = {_labels(n)[key] for n in nodes if key in _labels(n) and holds[_name(n)]}
            total = min(total, len(places) + sum(holds[_name(n)] for n in nodes if key not in _labels(n)))
        return total

    def _in_all(self, out: Verdict, takes: dict[int, list[Obj]], open_: set[int]) -> None:
        """All that move against all there is: more asked than left means that some wait, and not which."""
        if len(takes) < 2 or open_:
            return
        pods = [self.evicted[i] for i in takes]
        first = max(pods, key=_priority)  # who may push the most aside
        if any(_get(p, "spec", "preemptionPolicy") == "Never" for p in pods) and first not in pods[:1]:
            first = next((p for p in pods if _get(p, "spec", "preemptionPolicy") != "Never"), first)
        nodes = {_name(n): n for some in takes.values() for n in some}.values()
        for k in ("cpu", "memory"):
            need = sum((self._asks(p).get(k, Decimal(0)) for p in pods), Decimal(0))
            asking = {"spec": {**first["spec"], "containers": [{"resources": {"requests": {k: 1}}}]}}
            free = sum((max(self.left(n, asking, yielding=True)[k], Decimal(0)) for n in nodes), Decimal(0))
            if need > free:
                out.crowded.append(
                    f"the {len(pods)} evicted pods ask for {_shown(k, need)} {k} together, and the nodes that take "
                    f"them have {_shown(k, free)} left, so some stay Pending"
                )


def _is_ready(pod: Obj) -> bool:
    conditions = _get(pod, "status", "conditions")
    return any(
        isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True"
        for c in (conditions if isinstance(conditions, list) else [])
    )


def _because(no: list[str], drained: str) -> str:
    rest = [x for x in no if not x.startswith(f"{drained} is cordoned")]
    if not rest:
        return "there is no other node"
    more = f"; and {len(rest) - 3} more" if len(rest) > 3 else ""
    return "; ".join(f"node {x}" for x in rest[:3]) + more


def _shown(resource: str, n: Decimal) -> str:
    """A size as people write it, rounded down."""
    if resource == "cpu":
        return f"{int(n)}" if n == int(n) else f"{int(n * 1000)}m"
    if resource in {"memory", "ephemeral-storage"} or resource.startswith("hugepages-"):
        for unit, size in (("Gi", 2**30), ("Mi", 2**20), ("Ki", 2**10)):
            if n >= size:
                return f"{(n / size):.1f}".removesuffix(".0") + unit
    return f"{n.normalize():f}"

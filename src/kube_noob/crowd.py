"""Whom new pods push out, for `kube-noob plan` (G638).

A new Deployment with a higher priority, and a cluster that is nearly full: `kubectl apply` reports success, and the
scheduler evicts somebody's pods to make room. With a default PriorityClass nobody even asked for that; it is how
Grafana lost its production ingesters in 2019. This asks, for the pods a scale-up or a new workload needs, how many find
room as things are, and where the rest can go only if others make way.

It uses the filters of the scheduler (kube_noob.room, G622) and its rule for whom it may evict: pods of a lower priority
(pkg/scheduler/framework/preemption, v1.35.0). What it claims is that somebody is pushed out, and from among whom; which
ones is the scheduler's choice. The new pods are placed one after another until no node takes the next, and where that
number depends on the order nothing is claimed. Pods that fit nowhere stay Pending, which hurts nobody who runs, so that
is said and is no deny.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from kube_noob import impact, quota, room
from kube_noob.impact import _active, _count, _name, _ns, _sub

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]


class _NoClass(Exception):
    """A PriorityClass that is not there, so the API server refuses the pod."""


def _class_of(m: _Model, template: Any, pods: Sequence[Obj]) -> tuple[int, str]:
    """The priority a new pod gets and its preemptionPolicy, as the Priority admission plugin sets them."""
    name = _sub(template, "spec", "priorityClassName")
    found = m.items("priorityclasses")
    if not found:  # every cluster has two of its own, so none means that they were not read
        # Those that run already show what admission gave them, if the template asks for the same.
        same = next((p for p in pods if name and _sub(p, "spec", "priorityClassName") == name), None)
        if same is None:
            raise room.Unknown("the PriorityClasses were not read, so the priority of the new pods is not known")
        return room._priority(same), str(_sub(same, "spec", "preemptionPolicy") or "")
    if name:
        held = next((c for c in found if _name(c) == name), None)
        if held is None:
            if isinstance(m.w, impact.FileWorld):
                raise room.Unknown(f"PriorityClass {name} is not in the files")
            raise _NoClass(str(name))
    else:
        # Of several defaults the API server takes the one with the lowest value.
        defaults = [c for c in found if c.get("globalDefault") is True]
        held = min(defaults, key=_value, default=None)
    return (0, "") if held is None else (_value(held), str(held.get("preemptionPolicy") or ""))


def _value(c: Obj) -> int:
    n = c.get("value")
    if not isinstance(n, int) or isinstance(n, bool):
        raise room.Unknown(f"PriorityClass {_name(c)} has no value")
    return n


def judge(m: _Model, asks: Sequence[quota.Ask]) -> None:
    """The new pods of scale-ups and new workloads. What a restart replaces makes room for itself."""
    new = [a for a in asks if a.how == "more" and a.count > 0]
    if not new:
        return
    if isinstance(m.w, impact.FileWorld) and not m.w.holds("nodes"):
        for a in new:
            m.out.notes.append(f"whether the cluster has room for the new pods of {a.who} is not judged without nodes")
        return
    nodes, running = m.items("nodes"), m.items("pods")
    if nodes is None or running is None:
        for a in new:
            m.out.notes.append(f"whether the cluster has room for the new pods of {a.who} is not known: nodes or pods "
                               "could not be read")  # fmt: skip
        return
    going = {*m.stopped, *m.replaced}
    running = [p for p in running if _active(p) and (_ns(p), _name(p)) not in going]
    likes: list[tuple[quota.Ask, Obj]] = []
    for a in new:
        try:
            likes.append((a, _like(m, a)))
        except _NoClass as exc:
            m.out.refuses.append(f"{a.who}: there is no PriorityClass {exc}, so the API server refuses its new pods")
        except (room.Unknown, quota.Unknown) as exc:
            m.out.notes.append(f"whether the cluster has room for the new pods of {a.who} is not known: {exc}")
    for a, like in likes:
        others = [p for b, p in likes if b is not a for _ in range(b.count)]
        try:
            _one(m, a, like, room.Room(nodes, running, "", [like, *others], lambda pod: []))
        except room.Unknown as exc:
            m.out.notes.append(f"whether the cluster has room for the new pods of {a.who} is not known: {exc}")


def _like(m: _Model, a: quota.Ask) -> Obj:
    """A pod like the new ones, as it is when admission is done with it."""
    ns, name = _ns(a.workload), _name(a.workload)
    pods = m._next_pod(ns, a.template, a.pods)
    if len(pods) > 1:
        raise room.Unknown("the pods that run do not ask for what their template now gives")
    asked = {k: v for k, v in (pods[0].get("spec") or {}).items() if k != "nodeName"}
    value, policy = _class_of(m, a.template, a.pods)
    owner = {"kind": a.kind, "name": name, "controller": True}
    labels = _sub(a.template, "metadata", "labels") or {}
    meta = {"name": f"{name}-new", "namespace": ns, "labels": labels, "ownerReferences": [owner]}
    return {
        "metadata": meta,
        "spec": {**asked, "priority": value, "preemptionPolicy": policy or "PreemptLowerPriority"},
    }


def _one(m: _Model, a: quota.Ask, like: Obj, r: room.Room) -> None:
    if why := r._not_modelled(like):
        raise room.Unknown(why)
    if _sub(a.workload, "spec", "volumeClaimTemplates") or _claims(like):
        raise room.Unknown("where its volumes can be reached is not worked out")
    pods = _count(a.count, "new pod")
    most, makes = _Fill(r, like).upto(a.count)
    if a.count <= most:
        find = "find" if a.count > 1 else "finds"
        m.out.notes.append(f"{a.who}: the {pods} {find} room on the nodes as they are, taken on its own")
        return
    mine = room._priority(like)
    if not makes:
        why = f"{pods} and room for {most}" if most else f"no node takes {'them' if a.count > 1 else 'it'} now"
        m.out.notes.append(f"{a.who}: {why}, so some stay Pending until a node has room or one more is there")
        return
    lower = [p for n in makes for p in r.on[_name(n)] if room._priority(p) < mine]
    whose = sorted({"/".join(x for x in (m._top(p)[0], m._top(p)[2]) if x) for p in lower})
    named = f"{', '.join(whose[:5])}{f' and {len(whose) - 5} more' if len(whose) > 5 else ''}"
    m.pushed = [*m.pushed, *lower]
    m.out.pushes.append(
        f"{a.who} asks for {pods} of priority {mine}, and the nodes have room for {most}: the scheduler evicts "
        f"pods of a lower priority to make more, from among those of {named}"
    )
    _again(m, lower, mine)


class _Fill:
    """Pods that are all alike, put on the nodes one after another as the scheduler may put them.

    Where one goes changes where the next may go: a place that has one is closed by anti-affinity, and a place the
    topology spread closes opens when the others have caught up. With one such rule the number that finds room is the
    same in whatever order they go, so it is counted here. With two it depends on the order, and is not claimed.
    """

    def __init__(self, r: room.Room, like: Obj) -> None:
        self.r, self.like = r, like
        self.bare = {**like, "spec": {k: v for k, v in like["spec"].items() if k != "topologySpreadConstraints"}}
        if any(room._term_matches(t, like, p) for t in room._pod_terms(like, "podAffinity") for p in r.evicted):
            raise room.Unknown("its pod affinity follows the new pods themselves, wherever the first one goes")
        away = {str(t.get("topologyKey")) for t in room._pod_terms(like, "podAntiAffinity")
                if room._term_matches(t, like, like)}  # fmt: skip
        self.spread = r._spreads(like, yielding=False)
        rules = [c for c in _sub(like, "spec", "topologySpreadConstraints") or []
                 if c.get("whenUnsatisfiable") == "DoNotSchedule"]  # fmt: skip
        # An empty selector counts the pod that is placed and none that is there, so nothing moves with it.
        self.step = [itself if c.get("labelSelector") or c.get("matchLabelKeys") else 0
                     for c, (_, _, _, _, itself, _) in zip(rules, self.spread, strict=True)]  # fmt: skip
        moving = [key for (key, *_), step in zip(self.spread, self.step, strict=True) if step]
        if len(away) > 1 or len(moving) > 1 or (moving and any(map(self._shared, away))):
            raise room.Unknown("two rules on how its pods are kept apart depend on where each one goes")
        self.away = next(iter(away), "")
        self.few = []  # with fewer places than minDomains the emptiest one counts as having none, however many go there
        for c, (_, _, here, fewest, _, _) in zip(rules, self.spread, strict=True):
            self.few.append(len(here) < (c.get("minDomains") or 1))
            if fewest > min(here.values(), default=0):
                raise room.Unknown("its topology spread counts other new pods as well")

    def _shared(self, key: str) -> bool:
        """Whether two nodes have one value of this label."""
        have = [room._labels(n).get(key) for n in self.r.nodes]
        return len(set(have)) < len(have)

    def _closed(self, node: Obj) -> bool:
        have = room._labels(node)
        if self.away and (have.get(self.away) in self.taken):
            return True
        for (key, most, here, _, itself, _), few in zip(self.spread, self.few, strict=True):
            fewest = 0 if few else min(here.values(), default=0)
            if key not in have or here.get(have[key], 0) + itself - fewest > most:
                return True
        return False

    def upto(self, count: int) -> tuple[int, list[Obj]]:
        """How many of so many find room, and the nodes on which others would have to go for one more."""
        r, name = self.r, impact._name
        self.taken: set[Any] = set()
        free = [n for n in r.nodes if r.refuses(n, self.bare, yielding=False) is None]
        left = r.holds(self.bare, free, yielding=False)
        if not self.spread and not self.away:
            placed = min(count, sum(left.values()))
        else:
            placed = 0
            while placed < count:
                node = next((n for n in free if left[name(n)] and not self._closed(n)), None)
                if node is None:
                    break
                have = room._labels(node)
                left[name(node)] -= 1
                placed += 1
                if self.away in have:
                    self.taken.add(have[self.away])
                for (key, _, here, *_), step in zip(self.spread, self.step, strict=True):
                    here[have[key]] = here.get(have[key], 0) + step
        if placed == count or _sub(self.like, "spec", "preemptionPolicy") == "Never":
            return placed, []
        spared = [here for _, _, here, _, _, _ in r._spreads(self.like, yielding=True)]
        if spared != [here for _, _, here, _, _, _ in r._spreads(self.like, yielding=False)]:
            raise room.Unknown("its topology spread counts pods that it could push out")
        had = r.holds(self.bare, r.nodes, yielding=False)
        open_ = [n for n in r.nodes if not self._closed(n) and r.refuses(n, self.bare, yielding=True) is None]
        could = r.holds(self.bare, open_, yielding=True)
        taking = {name(n) for n in free}
        more = [n for n in open_ if could[name(n)] > (had[name(n)] if name(n) in taking else 0)]
        return placed, [n for n in more if self._alone(n)]

    def _alone(self, node: Obj) -> bool:
        """Whether pushing out the lower pods of this one node is enough. The scheduler evicts from no second node for a
        pod, so one it must be kept apart from in the same zone stays where it is. And one it has to follow may be among
        those that go."""
        r, mine = self.r, room._priority(self.like)
        if r._apart(node, self.bare, yielding=False) is None and not room._pod_terms(self.like, "podAffinity"):
            return True
        stay = [p for n in r.nodes for p in r.on[impact._name(n)] if n is not node or room._priority(p) >= mine]
        return room.Room(r.nodes, stay, "", [self.bare], lambda pod: []).refuses(node, self.bare, False) is None


def _claims(pod: Obj) -> bool:
    held = _sub(pod, "spec", "volumes")
    return isinstance(held, list) and any(isinstance(v, dict) and "persistentVolumeClaim" in v for v in held)


def _again(m: _Model, lower: Sequence[Obj], mine: int) -> None:
    """A pod that is pushed out is made again from its template, and gets the priority its class has now. Where that is
    more than it had, it pushes out others in its turn."""
    raised: set[str] = set()
    for p in lower:
        ns, kind, name = m._top(p)
        owner = m._workload(ns, kind, name)
        if owner is None:
            continue
        try:
            value, _ = _class_of(m, _sub(owner, "spec", "template"), [])
            if value > room._priority(p):
                raised.add(f"{ns}/{name}")
        except (room.Unknown, _NoClass):
            continue
    if raised:
        m.out.notes.append(
            f"the pods of {', '.join(sorted(raised)[:5])} come back with a higher priority than they have now, and can "
            "push out others in their turn: one after another"
        )

"""Whom new pods push out, for `kube-noob plan` (G638).

A new Deployment with a higher priority, and a cluster that is nearly full: `kubectl apply` reports success, and the
scheduler evicts somebody's pods to make room. With a default PriorityClass nobody even asked for that; it is how
Grafana lost its production ingesters in 2019. This asks, for the pods a scale-up or a new workload needs, how many find
room as things are, and where the rest can go only if others make way.

It uses the filters of the scheduler (kube_noob.room, G622) and its rule for whom it may evict: pods of a lower priority
(pkg/scheduler/framework/preemption, v1.35.0). What it claims is that somebody is pushed out, and from among whom; which
ones is the scheduler's choice. It is a claim only when more pods are asked for than the free room can hold however they
are placed. Pods that fit nowhere stay Pending, which hurts nobody who runs, so that is said and is no deny.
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
    free = [n for n in r.nodes if r.refuses(n, like, yielding=False) is None]
    has = r.holds(like, free, yielding=False)
    most = r.fit(like, free, has)
    if a.count <= most:
        find = "find" if a.count > 1 else "finds"
        m.out.notes.append(f"{a.who}: the {pods} {find} room on the nodes as they are, taken on its own")
        return
    mine = room._priority(like)
    never = _sub(like, "spec", "preemptionPolicy") == "Never"
    open_ = [] if never else [n for n in r.nodes if r.refuses(n, like, yielding=True) is None]
    could = r.holds(like, open_, yielding=True)
    makes = [n for n in open_ if could[_name(n)] > has.get(_name(n), 0)]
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

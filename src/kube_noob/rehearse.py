"""``kube-noob rehearse``: whether an upgrade that drains a pool of nodes one by one gets to the end (G633).

An upgrade of a cluster drains every node in turn. ``kubectl drain`` is asked about one node and says nothing of the
next, so where a rollout stops is found out when it has stopped. This asks the question for all of them before the
first is touched, and answers in two parts that are not the same claim:

- *Whatever the order.* A disruption budget that wants as many pods as there are lets none go, now or later, and the
  pods it guards do not move by themselves, so the node they run on is where the rollout stops. Copies of one pod that
  the other nodes cannot hold, with everything that can move placed where it helps most, leave some waiting each time.
- *As things stand.* Each node is drained in ``kube_noob.impact``, by the rules `plan` has for one: what blocks it, what
  finds no other node, which Services go dark and what is lost. It is exact for the node that goes first. For a later
  one it is a reading of today, since pods that moved there are not in it.

Nodes come back when they are done (kubeadm, OpenShift's machine config), or are replaced by new ones that are there
before the old one goes (``surge``, as managed node pools do). Nothing is drained and nothing is changed.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterable
from typing import Any

from kube_noob import impact, room
from kube_noob.impact import Obj, _active, _controller, _count, _name, _ns, _ready, _strings, _sub

HOST = "kubernetes.io/hostname"
#: A drain is asked about each of these by the rules of `plan`. More are named as not looked at.
MAX_NODES = 1000
_FORCED = "--ignore-daemonsets --delete-emptydir-data --force"
#: A pod that may take longer than this to stop holds its node up for as long.
LONG_GRACE = 600

LIMITS = [
    "Nodes are taken one at a time. More at once leaves less room, and is not predicted.",
    "A node is judged on what runs now. Pods that move to it before its turn are not in the answer for it.",
    "Some managed services delete a pod that a budget protects after a time of their own; this says where they wait.",
]


class _With:
    """A world and one node more: the new one that is there before the old one goes."""

    def __init__(self, world: impact.World, node: Obj) -> None:
        self.world, self.node = world, node
        self.source, self.unread = world.source, world.unread
        self.complete = getattr(world, "complete", True)
        self.sound, self.sums = getattr(world, "sound", {}), getattr(world, "sums", {})

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        found = self.world.items(resource, namespace)
        return [*found, self.node] if resource == "nodes" and found is not None else found


class _FilesWith(_With, impact.FileWorld):
    """The same over files: `impact` asks whether the objects came from files before it believes a gap."""

    def __init__(self, world: impact.FileWorld, node: Obj) -> None:
        _With.__init__(self, world, node)
        self._by = {**world._by, "nodes": [*world._by.get("nodes", []), node]}

    items = _With.items


def twin(node: Obj) -> Obj:
    """The new node of a pool: like the old one in all but its name, and with nothing on it."""
    new = copy.deepcopy(node)
    name = f"{_name(node)}-new"
    new["metadata"]["name"] = name
    labels = new["metadata"].get("labels")
    if isinstance(labels, dict) and HOST in labels:
        labels[HOST] = name
    if isinstance(new.get("spec"), dict):
        new["spec"].pop("unschedulable", None)
        taints = new["spec"].get("taints")
        if isinstance(taints, list):
            new["spec"]["taints"] = [
                t for t in taints if str(_sub(t, "key") or "").split("/")[0] != "node.kubernetes.io"
            ]
    return new


def _stays(pod: Obj) -> bool:
    """A pod a drain leaves where it is: one of a DaemonSet, or one the kubelet runs from a file."""
    above = _controller(pod)
    mirror = "kubernetes.io/config.mirror" in _strings(_sub(pod, "metadata", "annotations"))
    return mirror or (above is not None and above.get("kind") == "DaemonSet")


def rehearse(world: impact.World, chosen: Callable[[Obj], bool], surge: bool = False) -> dict[str, Any]:
    """The answer for the nodes ``chosen`` picks. ``surge``: a new node is there before each old one goes."""
    from kube_noob.debug.cluster import keeping_applied

    missing: list[str] = []
    for kept in ("sound", "sums"):  # what is worked out once, and not once for every node
        world.__dict__.setdefault(kept, {})
    out: dict[str, Any] = {
        "verdict": "not-determined", "source": world.source, "mode": "replaced" if surge else "in place", "nodes": [],
        "never": [], "waits": [], "may": [], "slow": [], "interrupted": [], "notes": [],
    }  # fmt: skip
    with keeping_applied():
        nodes, pods = world.items("nodes"), world.items("pods")
        for what, found in (("nodes", nodes), ("pods", pods)):
            if found is None:
                missing.append(f"the {what} could not be read")
        picked = sorted((n for n in nodes or [] if chosen(n)), key=_name)
        if nodes is not None and not picked:
            missing.append("no node matches, so there is nothing to rehearse")
        if picked and pods is not None:
            _walk(world, out, missing, picked, nodes or [], [p for p in pods if _active(p)], surge)
    stops = any(n["stops"] for n in out["nodes"])
    harm = stops or any(n["dark"] or n["lost"] for n in out["nodes"])
    out["verdict"] = "deny" if harm else ("not-determined" if missing else "allow")
    out["finishes"] = "no" if stops else ("not known" if missing else "yes")
    out["notDetermined"] = list(dict.fromkeys(missing))
    out["notRead"] = [
        {"what": k, "why": v} for k, v in sorted(world.unread.items()) if v != impact._NOT_HERE
    ]  # fmt: skip
    out["limits"] = LIMITS
    clean: dict[str, Any] = _clean(out)
    return clean


def _clean(value: Any) -> Any:
    from kube_noob.sanitize import visible

    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return visible(value) if isinstance(value, str) else value


def _walk(
    world: impact.World, out: dict[str, Any], missing: list[str], picked: list[Obj], nodes: list[Obj],
    pods: list[Obj], surge: bool,
) -> None:  # fmt: skip
    if len(picked) > MAX_NODES:
        missing.append(f"{len(picked) - MAX_NODES} nodes past the first {MAX_NODES} are not looked at")
        picked = picked[:MAX_NODES]
    names = {_name(n) for n in picked}
    on: dict[str, list[Obj]] = {}
    for p in pods:
        on.setdefault(str(_sub(p, "spec", "nodeName") or ""), []).append(p)
    budgets = world.items("poddisruptionbudgets")
    if budgets is None:
        missing.append("the disruption budgets could not be read, so whether one stops a drain is not known")
    guarded = [p for n in names for p in on.get(n, []) if not _stays(p)]
    never = _never(budgets or [], guarded, missing)
    out["never"] = [{**f, "nodes": sorted(f["nodes"])} for f in never]
    for node in picked:
        out["nodes"].append(_one(world, node, on.get(_name(node), []), surge, missing))
    missing += _gathered(out["nodes"])
    if not surge:
        out["waits"] = _too_few(nodes, pods, names, missing)
    out["may"] = _together(world, pods, names, budgets or [])
    for p in guarded:
        grace = _sub(p, "spec", "terminationGracePeriodSeconds")
        if isinstance(grace, int) and grace >= LONG_GRACE:
            out["slow"].append(f"{_ns(p)}/{_name(p)} may take {_long(grace)} to stop, and its node waits for it")
        held = [f for f in _sub(p, "metadata", "finalizers") or [] if f != "batch.kubernetes.io/job-tracking"]
        if held:
            out["slow"].append(f"{_ns(p)}/{_name(p)} is not gone before {held[0]} is taken off it, and a drain waits")
    lone = sorted({x for n in out["nodes"] for x in n.pop("briefly")})
    out["interrupted"] = lone


def _gathered(rows: list[dict[str, Any]]) -> list[str]:
    """What could not be told of the nodes, each thing once with the nodes it is about."""
    about: dict[str, list[str]] = {}
    for row in rows:
        for x in row["notDetermined"]:
            about.setdefault(x, []).append(row["node"])
    return [f"{'node' if len(on) == 1 else f'{len(on)} nodes,'} {_listed(on)}: {x}" for x, on in about.items()]


def _long(seconds: int) -> str:
    return f"{seconds // 60} minutes" if seconds < 7200 else f"{seconds // 3600} hours"


def _one(world: impact.World, node: Obj, here: list[Obj], surge: bool, missing: list[str]) -> dict[str, Any]:
    """What draining one node does now, by the rules `plan` has for it."""
    name = _name(node)
    seen: impact.World = world
    if surge:
        extra = twin(node)
        seen = _FilesWith(world, extra) if isinstance(world, impact.FileWorld) else _With(world, extra)
    leaving = [p for p in here if not _stays(p)]
    row: dict[str, Any] = {
        "node": name, "pods": len(leaving), "stops": [], "dark": [], "waits": [], "lost": [], "notDetermined": [],
        "briefly": [],
    }  # fmt: skip
    if not leaving:
        return row  # nothing a drain moves
    result, model = impact.study(f"kubectl drain {name} {_FORCED}", lambda context: (seen, None, None))
    row["stops"] = result["blocks"]
    row["dark"] = result["breaks"]
    row["briefly"] = [x.split(" has no ready endpoint")[0] for x in result["interrupts"]]
    row["waits"] = [*result["strands"], *result["refuses"]]
    if surge:
        # The node does not come back, so what waits for it waits for good.
        row["lost"] = [f"{x} (the node is not coming back)" for x in result["strands"]]
        row["waits"] = result["refuses"]
    row["lost"] = [*[x for x in result["ends"] if "nothing recreates" in x], *row["lost"]]
    empties = [x for x in result["destroys"] if x.startswith("the emptyDir data of")]
    row["lost"] += [x for x in result["destroys"] if x not in empties]
    row["emptyDirs"] = empties
    row["notDetermined"] = result["notDetermined"]
    if model is None and not result["notDetermined"]:
        missing.append(f"node {name} could not be judged")
    return row


def _never(budgets: list[Obj], pods: list[Obj], missing: list[str]) -> list[dict[str, Any]]:
    """The budgets that let no pod go even when every pod is ready, with the nodes they stop the rollout at."""
    found = []
    for b in budgets:
        why = impact.never_allows(b)
        if not why:
            continue
        mine = []
        for p in pods:
            if _ns(p) != _ns(b):
                continue
            hit = impact.selects(_sub(b, "spec", "selector"), _strings(_sub(p, "metadata", "labels")))
            if hit is None:
                missing.append(f"PodDisruptionBudget {_ns(b)}/{_name(b)} has a selector this cannot read")
                break
            if hit and _sub(p, "status", "phase") != "Pending" and not impact.leaves_unasked(b, p):
                mine.append(p)
        if mine:
            found.append({
                "budget": f"{_ns(b)}/{_name(b)}", "why": why, "pods": sorted(f"{_ns(p)}/{_name(p)}" for p in mine),
                "nodes": {str(_sub(p, "spec", "nodeName")) for p in mine},
            })  # fmt: skip
    return found


def _family(pod: Obj) -> tuple[str, str, str]:
    above = _controller(pod) or {}
    return _ns(pod), str(above.get("kind")), str(above.get("name"))


def _too_few(nodes: list[Obj], pods: list[Obj], picked: set[str], missing: list[str]) -> list[dict[str, Any]]:
    """Copies of one pod that the nodes left cannot all hold while one of the pool is away, wherever the rest goes.

    Everything that can move is taken as out of the way. A pod's own topology spread is left out, which can only make
    more room than there is, so what is said here holds in any order."""
    staying = [p for p in pods if _stays(p)]
    movable = [p for p in pods if not _stays(p) and (_controller(p) or {}).get("kind") not in {None, "Job"}]
    families: dict[tuple[str, str, str], list[Obj]] = {}
    for p in movable:
        families.setdefault(_family(p), []).append(p)
    r = room.Room(nodes, staying, "", [], lambda pod: [])
    found = []
    for (ns, kind, name), copies in sorted(families.items()):
        if len(copies) < 2 or any(_claims(p) for p in copies):
            continue  # one alone is judged with its node; pods with volumes of their own are not alike
        like = copy.deepcopy(copies[0])
        like["spec"].pop("topologySpreadConstraints", None)
        for side in ("podAffinity",):
            (_sub(like, "spec", "affinity") or {}).pop(side, None)
        if room.Room._not_modelled(like) or any(room.requests(p) != room.requests(like) for p in copies):
            continue
        try:
            takes = [n for n in nodes if r.refuses(n, like) is None]
            able = {_name(n) for n in takes}
            if any(str(_sub(p, "spec", "nodeName") or "") not in able for p in copies):
                continue  # one runs where it could not be placed now, so counting places proves nothing
            short: dict[int, list[str]] = {}
            holds = r.holds(like, takes)
            places = [min(1, h) for h in holds.values()]
            by_node = {t.get("topologyKey") for t in room._pod_terms(like, "podAntiAffinity")} <= {HOST}
            if by_node and sum(places) > len(copies):
                continue  # even one on each leaves a place more than is needed, whichever node goes
            for gone in sorted(picked & able):
                most = r.fit(like, [n for n in takes if _name(n) != gone], holds)
                if most < len(copies):
                    short.setdefault(most, []).append(gone)
        except room.Unknown:
            continue
        for most, away in sorted(short.items()):
            found.append({
                "workload": f"{kind} {ns}/{name}", "pods": len(copies), "room": most, "nodes": away,
            })  # fmt: skip
    return found


def _claims(pod: Obj) -> bool:
    volumes = _sub(pod, "spec", "volumes")
    return any(_sub(v, "persistentVolumeClaim") for v in (volumes if isinstance(volumes, list) else []))


def _together(world: impact.World, pods: list[Obj], picked: set[str], budgets: list[Obj]) -> list[str]:
    """Services with several pods that nothing keeps apart: a drain may bring them onto the next node to go."""
    if len(picked) < 2:
        return []
    out = []
    for s in world.items("services") or []:
        selector = _sub(s, "spec", "selector")
        if not isinstance(selector, dict) or not selector:
            continue
        mine = [
            p
            for p in pods
            if _ns(p) == _ns(s)
            and _ready(p)
            and impact.selects({"matchLabels": selector}, _strings(_sub(p, "metadata", "labels")))
        ]
        if len(mine) < 2 or not {str(_sub(p, "spec", "nodeName")) for p in mine} & picked:
            continue
        kept = any(
            _sub(p, "spec", "affinity", "podAntiAffinity", "requiredDuringSchedulingIgnoredDuringExecution")
            or any(_sub(c, "whenUnsatisfiable") == "DoNotSchedule" for c in _constraints(p))
            for p in mine
        )
        guarded = any(
            _ns(b) == _ns(s) and impact.selects(_sub(b, "spec", "selector"), _strings(_sub(p, "metadata", "labels")))
            for b in budgets
            for p in mine
        )
        if not kept and not guarded:
            out.append(f"Service {_ns(s)}/{_name(s)} ({_count(len(mine), 'ready pod')})")
    return sorted(out)


def _constraints(pod: Obj) -> Iterable[Any]:
    found = _sub(pod, "spec", "topologySpreadConstraints")
    return found if isinstance(found, list) else []


def exit_code(result: dict[str, Any]) -> int:
    """AGENTS.md's table: 1 a verdict that is not a pass, 5 none was reached."""
    return {"allow": 0, "deny": 1}.get(str(result["verdict"]), 5)


def _listed(names: list[str]) -> str:
    more = f" and {len(names) - impact.MAX_NAMES} more" if len(names) > impact.MAX_NAMES else ""
    return ", ".join(names[: impact.MAX_NAMES]) + more


def text(result: dict[str, Any]) -> str:
    nodes = result["nodes"]
    says = {"no": "it does not get to the end", "yes": "it gets to the end", "not known": "not known"}
    lines = [
        f"kube-noob rehearse: {says[result['finishes']]}",
        f"  nodes: {len(nodes)}, one at a time, {result['mode']}",
        f"  read from: {result['source']}",
    ]

    def section(title: str, rows: list[str]) -> None:
        if rows:
            lines.append(f"{title}:")
            lines.extend(f"  - {r}" for r in rows[: impact.MAX_NAMES])
            if len(rows) > impact.MAX_NAMES:
                lines.append(f"  - and {len(rows) - impact.MAX_NAMES} more (--format json lists all of them)")

    section(
        "stops there, whatever the order",
        [f"{_listed(f['nodes'])}: PodDisruptionBudget {f['budget']} lets no pod go ({f['why']}), and guards "
         f"{_listed(f['pods'])}" for f in result["never"]],
    )  # fmt: skip
    named = [f"PodDisruptionBudget {f['budget']} " for f in result["never"]]
    section(
        "stops there, as things stand",
        [f"{n['node']}: {x}" for n in nodes for x in n["stops"] if not x.startswith(tuple(named) or "\0")],
    )
    back = "until the node is back" if result["mode"] == "in place" else "for good"
    section(f"goes dark {back}", [f"{n['node']}: {x}" for n in nodes for x in n["dark"]])
    section("is lost", [f"{n['node']}: {x}" for n in nodes for x in n["lost"]])
    section(
        "always leaves pods waiting",
        [f"{f['workload']}: the nodes left hold {f['room']} of its {f['pods']} pods while {_listed(f['nodes'])} "
         f"{'is' if len(f['nodes']) == 1 else 'are, one by one,'} away" for f in result["waits"]],
    )  # fmt: skip
    section("waits until the node is back", [f"{n['node']}: {x}" for n in nodes for x in n["waits"]])
    section("one pod or one node, so interrupted each time it moves", result["interrupted"])
    section("nothing keeps its pods apart, so one drain may take all of them", result["may"])
    section("may take long", result["slow"])
    if result["verdict"] == "allow":
        lines.append("no node holds the drain up, and nothing that runs is lost or dark while its node is away")
    section("not determined", result["notDetermined"])
    section("not read", [f"{r['what']}: {r['why']}" for r in result["notRead"]])
    section("limits", result["limits"])
    return "\n".join(lines)


__all__ = ["exit_code", "rehearse", "text", "twin"]

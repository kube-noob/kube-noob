"""Whether the new pods a command needs can start at all, for `kube-noob plan` (G711, G712, G713).

`kubectl apply` reports `configured`, and the new pods then wait for a node that does not exist or for a ConfigMap that
nobody made. The old ones stay or go as the rollout says, and nobody is told. This asks, before the command:

- **Does a node take them?** By the filters of the scheduler (kube_noob.room). Two answers are a claim: no node could
  take one even with nothing else on it, and no node has room for one now, with the old pods that the rollout takes away
  first already gone, wherever that helps most. A new workload that only waits for room hurts nobody who runs, so that
  stays a note (kube_noob.crowd).
- **Is there what the template names?** A ServiceAccount or PriorityClass that is not there makes the API server refuse
  the pod. A ConfigMap, Secret, key or claim that is not there leaves it waiting. What is made by the same files counts
  as there, and `optional: true` is respected.

"Not there" is said only when that kind was read completely. An export is complete when the user says so with
`--complete` and it holds at least one of the kind: every namespace has a ConfigMap and a ServiceAccount of its own and
every cluster two PriorityClasses, so an export with none left them out. Secrets are never read from a cluster. In files
only their names and the names of their keys are kept. Where it is not known, a pod that runs with the same name answers
it, and otherwise it is said to be not known.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from decimal import Decimal
from typing import TYPE_CHECKING, Any, NamedTuple

from kube_noob import change, contradicts, impact, quota, rights, room
from kube_noob.impact import _active, _controller, _count, _meta, _name, _ns, _ready, _strings, _sub
from kube_noob.vuln.rank import parse_ref

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]

_PLURAL = {
    "ConfigMap": "configmaps", "ServiceAccount": "serviceaccounts", "PriorityClass": "priorityclasses",
    "PersistentVolumeClaim": "persistentvolumeclaims", "StorageClass": "storageclasses",
}  # fmt: skip
#: What a controller puts into every namespace, so a pod may name it without anybody having made it.
_EVERYWHERE = {("ServiceAccount", "default"), ("ConfigMap", "kube-root-ca.crt"),
               ("ConfigMap", "openshift-service-ca.crt")}  # fmt: skip
#: Two classes that every cluster has and nobody may delete.
_SYSTEM_CLASSES = {"system-node-critical", "system-cluster-critical"}
#: The API server refuses a pod that names one of these, if it is not there. Without one of the others a pod waits.
_REFUSED = {"ServiceAccount", "PriorityClass"}
_DEFAULT_CLASS = ("storageclass.kubernetes.io/is-default-class", "storageclass.beta.kubernetes.io/is-default-class")
#: Taints that the node controller sets and takes away again. A DaemonSet tolerates them.
_PASSING = "node.kubernetes.io/"
#: With more pods or nodes than this only the best case is asked: that all of the old pods are gone.
_MANY_PODS, _MANY_NODES = 40, 200
_MOST = 3


class Ref(NamedTuple):
    """Something a pod names. ``key`` is "" when it needs the object and no key of it."""

    kind: str
    name: str
    key: str
    who: str  # what of the pod needs it, in words


# -- what a template names ----------------------------------------------------------------------------------------


def _dicts(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def refs(spec: Any, own_claims: frozenset[str] = frozenset()) -> Iterator[Ref]:
    """Everything a pod cannot start without, by name. ``own_claims`` are the volumes a StatefulSet makes itself."""
    account = _sub(spec, "serviceAccountName") or _sub(spec, "serviceAccount")
    if isinstance(account, str):
        yield Ref("ServiceAccount", account, "", "it runs as")
    if isinstance(named := _sub(spec, "priorityClassName"), str) and named:
        yield Ref("PriorityClass", named, "", "it names")
    for part in ("initContainers", "containers"):
        for c in _dicts(_sub(spec, part)):
            who = f"container {c.get('name')}"
            for e in _dicts(c.get("envFrom")):
                for field, kind in (("configMapRef", "ConfigMap"), ("secretRef", "Secret")):
                    yield from _ref(e.get(field), kind, "name", "", f"{who} takes its environment from")
            for e in _dicts(c.get("env")):
                for field, kind in (("configMapKeyRef", "ConfigMap"), ("secretKeyRef", "Secret")):
                    held = _sub(e, "valueFrom", field)
                    yield from _ref(
                        held, kind, "name", str(_sub(held, "key") or ""), f"{who} takes {e.get('name')} from"
                    )
    # The kubelet makes only the volumes that a container mounts (desired_state_of_world_populator.go, v1.35.0), so one
    # that none mounts stops nothing. A claim is asked for by the scheduler, whether it is mounted or not.
    mounted = {str(m.get("name")) for part in ("initContainers", "containers") for c in _dicts(_sub(spec, part))
               for where in ("volumeMounts", "volumeDevices") for m in _dicts(c.get(where))}  # fmt: skip
    for v in _dicts(_sub(spec, "volumes")):
        who = f"volume {v.get('name')} is"
        if str(v.get("name")) in mounted:
            yield from _volume(v.get("configMap"), "ConfigMap", "name", who)
            yield from _volume(v.get("secret"), "Secret", "secretName", who)
            for s in _dicts(_sub(v, "projected", "sources")):
                yield from _volume(s.get("configMap"), "ConfigMap", "name", who)
                yield from _volume(s.get("secret"), "Secret", "name", who)
        if str(v.get("name")) not in own_claims:
            yield from _ref(v.get("persistentVolumeClaim"), "PersistentVolumeClaim", "claimName", "", who)


def _ref(held: Any, kind: str, field: str, key: str, who: str) -> Iterator[Ref]:
    name = _sub(held, field)
    if isinstance(name, str) and name and _sub(held, "optional") is not True:
        yield Ref(kind, name, key, who)


def _volume(held: Any, kind: str, field: str, who: str) -> Iterator[Ref]:
    items = _dicts(_sub(held, "items"))
    for key in [str(i.get("key")) for i in items] or [""]:
        yield from _ref(held, kind, field, key, who)


def _of(workload: Obj, template: Any) -> list[Ref]:
    claims = frozenset(_name(t) for t in _dicts(_sub(workload, "spec", "volumeClaimTemplates")))
    return list(dict.fromkeys(refs(_sub(template, "spec"), claims)))


# -- what is there -------------------------------------------------------------------------------------------------


def _keys(o: Obj) -> frozenset[str]:
    return frozenset(str(k) for part in ("data", "binaryData", "stringData") for k in _sub(o, part) or {}
                     if isinstance(_sub(o, part), dict))  # fmt: skip


def _have(m: _Model, kind: str, ns: str) -> tuple[dict[str, frozenset[str]], bool]:
    """The objects of a kind by name with their keys, and whether one that is not among them is not there."""
    w = m.w
    if kind == "Secret":
        mine = getattr(w, "secrets", {}).get(ns, {})
        return mine, bool(mine) and getattr(w, "complete", False) is True
    if isinstance(w, impact.FileWorld):
        found = w.look(_PLURAL[kind], ns or None)
        whole = w.complete and (bool(found) or (kind == "PersistentVolumeClaim" and w.knows(ns)))
    else:
        got = m.items(_PLURAL[kind], ns or None)
        found, whole = got or [], got is not None
    if kind == "PriorityClass":
        whole = whole and {_name(o) for o in found} >= _SYSTEM_CLASSES if isinstance(w, impact.FileWorld) else (
            whole and bool(found))  # fmt: skip
    return {_name(o): _keys(o) for o in found}, whole


def merged_keys(m: _Model, ns: str, name: str) -> tuple[frozenset[str], bool]:
    """The keys of a ConfigMap as the files leave it, and whether these are all of them."""
    wanted = m.made[("ConfigMap", ns, name)]
    rows = m.w.look("configmaps", ns) if isinstance(m.w, impact.FileWorld) else m.items("configmaps", ns)
    live = next((o for o in rows or [] if _name(o) == name), None)
    if live is None:
        return _keys(wanted), ns in m.new_spaces or _have(m, "ConfigMap", ns)[1]
    try:
        return _keys(dict(change.applied(live, wanted))), True
    except change.NotMerged:
        return _keys(wanted), False


def state(m: _Model, r: Ref, ns: str) -> str:
    """`there`, `gone`, `no key` or `unknown`."""
    ns = "" if r.kind in {"PriorityClass", "StorageClass"} else ns
    made = m.made.get((r.kind, ns, r.name))
    have, whole = _have(m, r.kind, ns)
    if made is not None:
        if not r.key:
            return "there"
        keys, all_of_them = merged_keys(m, ns, r.name) if r.kind == "ConfigMap" else (_keys(made), r.name in have)
        if r.kind == "Secret":
            keys |= have.get(r.name, frozenset())
        return "there" if r.key in keys else "no key" if all_of_them else "unknown"
    if r.name in have:
        return "there" if not r.key or r.key in have[r.name] else "no key"
    if (r.kind, r.name) in _EVERYWHERE:
        return "there"
    if _may_be_made(m, r):
        return "unknown"
    return "gone" if whole or ns in m.new_spaces else "unknown"


def _may_be_made(m: _Model, r: Ref) -> bool:
    """Whether something in the same files is of a kind whose controller makes such an object: a Certificate, an
    ExternalSecret, a SealedSecret."""
    return r.kind in {"Secret", "ConfigMap"} and any(
        "." in str(d.get("apiVersion")).partition("/")[0]
        and not str(d.get("apiVersion")).partition("/")[0].endswith(".k8s.io")
        and r.name in {_name(d), _sub(d, "spec", "secretName"), _sub(d, "spec", "target", "name")}
        for d in m.documents
    )


def _in_use(m: _Model, r: Ref, ns: str) -> bool:
    """Whether a pod that has started names the same: then it was there at that time."""
    for p in m.items("pods", ns) or []:
        if (
            _active(p)
            and (_ready(p) is not False or _started(p))
            and any(x[:3] == r[:3] for x in refs(_sub(p, "spec")))
        ):
            return True
    return False


def _started(pod: Obj) -> bool:
    return any(_sub(c, "state", "running") is not None or c.get("restartCount")
               for c in _dicts(_sub(pod, "status", "containerStatuses")))  # fmt: skip


def _said(r: Ref, ns: str, how: str) -> str:
    at = r.name if r.kind == "PriorityClass" else f"{ns}/{r.name}"
    if how == "no key":
        return f"{r.who} key {r.key} of {r.kind} {at}, which has no such key"
    return f"{r.who} {r.kind} {at}, which is not there"


def lacks(m: _Model, who: str, workload: Obj, template: Any) -> tuple[list[str], list[str]]:
    """Why the API server refuses such a pod, and why it does not get ready. What is not known is said."""
    ns = _ns(workload)
    refused: list[str] = []
    waits: list[str] = []
    unknown: list[Ref] = []
    for r in _of(workload, template):
        how = state(m, r, ns)
        if how == "there":
            continue
        if how == "unknown":
            if not _in_use(m, r, ns):
                unknown.append(r)
        elif r.kind == "PriorityClass":
            refused.append(f"there is no PriorityClass {r.name}, so the API server refuses its new pods")
        else:
            (refused if r.kind in _REFUSED else waits).append(_said(r, ns, how))
    kind = who.split(" ", 1)[0]
    ran = (
        [p for p in m.pods_of(kind, workload) if _active(p)]
        if kind in {"Deployment", "StatefulSet", "DaemonSet"}
        else []
    )
    waits += [f"{w}, which a node never starts" for w in contradicts.not_root(_sub(template, "spec"), ran)[0].values()]
    if unknown and not refused and not waits:
        names = list(dict.fromkeys(f"{r.kind} {r.name}{f' (key {r.key})' if r.key else ''}" for r in unknown))
        secret = ". Secrets are never read from a cluster" if any(r.kind == "Secret" for r in unknown) else ""
        m.miss(f"{who} needs {_some(names)}, and whether that is there is not known{secret}")
    return refused, waits


def _some(names: Sequence[str]) -> str:
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def _all(whys: Sequence[str]) -> str:
    return "; ".join(whys[:_MOST]) + (f"; and {len(whys) - _MOST} more" if len(whys) > _MOST else "")


# -- a node for them ------------------------------------------------------------------------------------------------


class _Space(quota.Quotas):
    """The nodes in place of a quota: how many pods like the new ones find room once some of the old ones are gone. It
    is the best case, so what it denies is so whichever of them go first."""

    def __init__(self, a: quota.Ask, like: Obj, nodes: list[Obj], others: list[Obj], volumes: Any) -> None:
        super().__init__([])
        self.a, self.like, self.nodes, self.others, self.volumes = a, like, nodes, others, volumes
        self._seen: dict[tuple[tuple[int, ...], int], int] = {}

    def _room(self, gone: set[int]) -> room.Room:
        stay = [p for p in self.a.pods if id(p) not in gone]
        return room.Room(self.nodes, [*self.others, *stay], "", [self.like], self.volumes)

    def _holds(self, gone: set[int], wanted: int) -> int:
        from kube_noob import crowd

        key = tuple(sorted(gone)), wanted
        if key not in self._seen:
            placed, makes = crowd._Fill(self._room(gone), self.like).upto(wanted)
            self._seen[key] = wanted if makes else placed  # the scheduler evicts pods of a lower priority for it
        return self._seen[key]

    def fit(self, pods: list[Obj], freed: quota.Freed, wanted: int) -> quota.Fit:
        if wanted <= 0:
            return quota.Fit(0, "")
        many = sum(n for _, n in freed)
        gone = {id(p) for p, _ in freed}
        if self.a.how == "surge" and len(freed) == 1:  # so many of them, and which is the controller's choice
            gone = self._best(many, wanted)
        n = self._holds(gone, wanted)
        return quota.Fit(n, "" if n >= wanted else self.why(gone, n))

    def _best(self, many: int, wanted: int) -> set[int]:
        if many >= len(self.a.pods) or len(self.a.pods) > _MANY_PODS or len(self.nodes) > _MANY_NODES:
            return {id(p) for p in self.a.pods}
        gone: set[int] = set()
        for _ in range(many):
            here: dict[str, Obj] = {}
            for p in self.a.pods:
                if id(p) not in gone:
                    here.setdefault(str(_sub(p, "spec", "nodeName")), p)
            # Of nodes that help as much, one where another has gone already: two small ones make room for a big one.
            left = {str(_sub(p, "spec", "nodeName")) for p in self.a.pods if id(p) in gone}
            best = max(here.items(), key=lambda x: (self._holds({*gone, id(x[1])}, wanted), x[0] in left, x[0]))
            gone.add(id(best[1]))
        return gone

    def why(self, gone: set[int], n: int) -> str:
        if n:
            return f"the nodes have room for {n} of them"
        r = self._room(gone)
        return f"no node takes a new pod: {_reasons(r, self.like)}"


def _reasons(r: room.Room, like: Obj) -> str:
    """Why each node does not take it, the nodes that say the same together."""
    by: dict[str, list[str]] = {}
    for n in r.nodes:
        try:
            said = r.refuses(n, like, yielding=False)
        except room.Unknown:
            said = None
        by.setdefault(said or "is kept from it by a rule on its other pods", []).append(_name(n))
    parts = []
    for said, names in list(by.items())[:_MOST]:
        more = f" and {len(names) - 3} more" if len(names) > 3 else ""
        parts.append(f"{'node' if len(names) == 1 else 'each of'} {', '.join(names[:3])}{more} {said}")
    rest = sum(map(len, list(by.values())[_MOST:]))
    return "; ".join(parts) + (f"; and {_count(rest, 'more node')}" if rest else "")


def _like(m: _Model, a: quota.Ask) -> Obj:
    """A pod like the new ones. Where the LimitRanges were not read it asks for what the template says: never more."""
    ns = _ns(a.workload)
    try:
        made = m._next_pod(ns, a.template, a.pods, a.before)
        found = made[0] if len(made) == 1 else None
    except quota.Unknown:
        found = None
    if found is None:
        found = quota._from_template(a.template, [])
    if found is None:
        raise room.Unknown("its template cannot be read")
    spec = {k: v for k, v in (found.get("spec") or {}).items() if k != "nodeName"}
    if pinned := _sub(a.template, "spec", "nodeName"):
        spec["nodeName"] = pinned
    # Rules that count the pods of one rollout only go by the label its controller writes.
    labels = {**_strings(_sub(a.template, "metadata", "labels")),
              "pod-template-hash" if a.kind == "Deployment" else "controller-revision-hash": "new"}  # fmt: skip
    if any("atchLabelKeys" in k for kind in ("podAffinity", "podAntiAffinity")
           for t in room._pod_terms({"spec": spec}, kind) for k in t):  # fmt: skip
        raise room.Unknown("a pod affinity picks pods by the labels of the new one")
    owner = {"kind": a.kind, "name": _name(a.workload), "controller": True}
    return {"metadata": {"name": f"{_name(a.workload)}-new", "namespace": ns, "labels": labels,
                         "ownerReferences": [owner]}, "spec": spec}  # fmt: skip


def _with_priority(m: _Model, a: quota.Ask, like: Obj) -> Obj:
    from kube_noob import crowd

    name = _sub(a.template, "spec", "priorityClassName")
    alive = next(iter(a.pods), None)
    if alive is not None and _sub(alive, "spec", "priorityClassName") == name:
        value, policy = room._priority(alive), _sub(alive, "spec", "preemptionPolicy")
    else:
        value, policy = crowd._class_of(m, a.template, a.pods)
    return {**like, "spec": {**like["spec"], "priority": value, "preemptionPolicy": policy or "PreemptLowerPriority"}}


def _empty(nodes: list[Obj]) -> list[Obj]:
    """The nodes as they are on a good day: not cordoned, and without the taints that come and go."""
    out = []
    for n in nodes:
        spec = {k: v for k, v in (n.get("spec") or {}).items() if k != "unschedulable"}
        spec["taints"] = [t for t in _dicts(spec.get("taints")) if not str(t.get("key")).startswith(_PASSING)]
        out.append({**n, "spec": spec})
    return out


def _bare(like: Obj) -> Obj:
    """Without the rules about other pods, which an empty cluster cannot answer."""
    spec = {k: v for k, v in like["spec"].items() if k != "topologySpreadConstraints"}
    held = spec.get("affinity")
    spec["affinity"] = {"nodeAffinity": near} if (near := _sub(held, "nodeAffinity")) else {}
    return {**like, "spec": spec}


def _adds_nodes(nodes: list[Obj], pods: list[Obj]) -> bool:
    """Whether something in this cluster adds nodes when pods wait, which may be of another size or have other labels. A
    cloud may do it with nothing to see here."""
    marks = ("karpenter.sh/", "eks.amazonaws.com/compute-type", "eks.amazonaws.com/nodeclass")
    return (
        any(k.startswith(marks) for n in nodes for k in _strings(_meta(n).get("labels")))
        or any(_name(n).startswith("gk3-") for n in nodes)  # GKE Autopilot
        or any(x in _name(p) for p in pods for x in ("cluster-autoscaler", "karpenter"))
    )


def _rules(spec: Any) -> Any:
    """What decides besides amounts where a pod may go."""
    affinity = _sub(spec, "affinity") or {}
    hard = {k: _sub(affinity, k, "requiredDuringSchedulingIgnoredDuringExecution")
            for k in ("nodeAffinity", "podAffinity", "podAntiAffinity")}  # fmt: skip
    return change.plain([
        {k: v for k, v in hard.items() if v}, _sub(spec, "nodeSelector") or {}, _sub(spec, "nodeName"),
        [c for c in _dicts(_sub(spec, "topologySpreadConstraints")) if c.get("whenUnsatisfiable") == "DoNotSchedule"],
        sorted(str(p.get("hostPort")) for c in _dicts(_sub(spec, "containers")) for p in _dicts(c.get("ports"))
               if p.get("hostPort")),
    ])  # fmt: skip


_NO_RULES = _rules({})


def _leans_on_nodes(m: _Model, a: quota.Ask, like: Obj) -> str:
    """Why the answer depends on nodes that were not read, or "". A pod that asks for no more than one that runs, and
    has no rule that is new, is one that some node takes as a rule."""
    try:
        asks = room.requests(like)
        anywhere = m.w.look("pods") if isinstance(m.w, impact.FileWorld) else m.items("pods")
        beside = a.pods or [p for p in anywhere or [] if _active(p)]
        most: dict[str, Decimal] = {}
        for p in beside:
            most = room._most(most, room.requests(p))
    except room.Unknown:
        return ""
    now = _rules(_sub(a.before or a.template, "spec")) if a.pods else _NO_RULES
    if _rules(_sub(a.template, "spec")) != now:
        return "its rules on where it may run are new" if not a.pods else "its rules on where it may run change"
    if beside and (more := sorted(k for k, v in asks.items() if v > most.get(k, Decimal(0)))):
        than = "its pods ask for now" if a.pods else "any pod that was read"
        return f"it asks for more {' and '.join(more)} than {than}"
    return ""


def _nodes(m: _Model) -> list[Obj] | None:
    if isinstance(m.w, impact.FileWorld) and not m.w.holds("nodes"):
        return None
    return m.items("nodes")


def _place(m: _Model, a: quota.Ask) -> quota.Quotas | None:
    """What keeps the new pods of one workload from a node, as something that can be asked how many it lets in."""
    try:
        like = _like(m, a)
    except (room.Unknown, quota.Unknown):
        return None
    nodes = _nodes(m)
    if nodes is None:
        if why := _leans_on_nodes(m, a, like):
            m.miss(f"whether a node takes the new pods of {a.who} is not known: the nodes were not read, and {why}")
        return None
    if not nodes or room.Room._not_modelled(like):
        return None
    try:
        never = room.Room(_empty(nodes), [], "", [_bare(like)], lambda pod: [])
        if never.nodes and all(never.refuses(n, _bare(like), yielding=False) for n in never.nodes):
            return quota.Refusing(f"no node could take a new pod, even with nothing else on it: "
                                  f"{_reasons(never, _bare(like))}")  # fmt: skip
        if a.how == "more":  # one that waits for room hurts nobody who runs (kube_noob.crowd)
            return None
        running = m.items("pods")
        if running is None:
            return None
        like = _with_priority(m, a, like)
        own = {(_ns(p), _name(p)) for p in a.pods}
        going = {*m.stopped, *m.replaced, *own}
        others = [p for p in running if _active(p) and (_ns(p), _name(p)) not in going]
        # A StatefulSet takes its pods in order, and each keeps its volumes.
        first = a.pods[0] if a.kind == "StatefulSet" and a.pods else like
        return _Space(a, like, nodes, others, lambda pod: m.volumes(first))
    except room.Unknown:
        return None


def _on_each_node(m: _Model, a: quota.Ask) -> quota.Quotas | None:
    """A DaemonSet's new pod has one node to go to: that of the old one."""
    nodes = {_name(n): n for n in _nodes(m) or []}
    running = m.items("pods") if nodes else None
    if not nodes or running is None:
        return None
    try:
        like = _with_priority(m, a, _like(m, a))
        like["spec"]["tolerations"] = [*_dicts(like["spec"].get("tolerations")),
                                       *({"key": f"{_PASSING}{k}", "operator": "Exists"} for k in
                                         ("unschedulable", "not-ready", "unreachable", "disk-pressure",
                                          "memory-pressure", "pid-pressure", "network-unavailable"))]  # fmt: skip
        no = []
        for p in a.pods:
            node = nodes.get(str(_sub(p, "spec", "nodeName")))
            if node is None:
                continue
            gone = None if a.how == "beside" else p
            r = room.Room([node], [x for x in running if _active(x) and x is not gone], "", [like], lambda pod: [])
            if why := r.refuses(node, like):
                no.append(f"{_name(node)} {why}")
    except (room.Unknown, quota.Unknown):
        return None
    if not no:
        return None
    why = f"its new pod does not fit on {len(no)} of {_count(len(a.pods), 'node')}: {room._because(no, '')}"
    if len(no) == len(a.pods):
        return quota.Refusing(why)
    m.out.strands.append(f"{a.who}: {why}")
    return None


# -- the answer -----------------------------------------------------------------------------------------------------


def judge(m: _Model, asks: list[quota.Ask]) -> list[quota.Ask]:
    """The asks whose pods can start, as far as it is seen. What becomes of the others is what a quota does to them."""
    out = []
    for a in asks:
        refused, waits = lacks(m, a.who, a.workload, a.template)
        where = "refuses" if refused else "fails" if waits else "strands"
        q: quota.Quotas | None
        if refused or waits:
            q = quota.Refusing(_all(refused or waits))
        else:
            q = _on_each_node(m, a) if a.kind == "DaemonSet" else _place(m, a)
        if q is None:
            out.append(a)
            continue
        try:
            x = quota.answer(q, a, [a.pods[0] if a.pods else {}], _ready)
        except room.Unknown as exc:
            if refused or waits:  # that none starts is known, and only what becomes of the old ones is not
                getattr(m.out, where).append(f"{a.who}: no new pod of it starts: {_all(refused or waits)}")
                m.miss(f"how many pods {a.who} keeps is not known: {exc}")
                continue
            m.out.notes.append(f"whether the nodes have room for the new pods of {a.who} is not known: {exc}")
            out.append(a)
            continue
        if x.ok:
            out.append(a)
        elif where == "strands" and a.kind != "DaemonSet" and _adds_nodes(_nodes(m) or [], m.items("pods") or []):
            m.miss(f"{a.who} needs another node ({x.why}), and whether the autoscaler here adds one that fits is not "
                   "known")  # fmt: skip
            out.append(a)
        else:
            m._refused(a, x, where)
    return out


def later(m: _Model, asked: set[tuple[str, str, str]]) -> None:
    """The templates this changes and whose pods are made another time: of a CronJob, a paused Deployment, a new
    DaemonSet. And the workloads that need a key which a ConfigMap of the files no longer has."""
    for key, (before, after) in m.edited.items():
        if key in asked or _sub(after, "spec", "replicas") == 0:
            continue
        template = impact.template_of(after)
        if before is not None and impact.template_of(before) == template:
            continue
        whose = f"{key[0]} {key[1]}/{key[2]}"
        refused, waits = lacks(m, whose, after, template)
        if not (why := refused or waits):
            continue
        says = "its next run does not start" if key[0] == "CronJob" else "no pod of its template starts"
        into = m.out.fails if before is None and key[0] != "CronJob" else m.out.later
        into.append(f"{whose}: {says}: {_all(why)}")
    for (kind, ns, name), wanted in m.made.items():
        if kind == "ConfigMap":
            _keys_that_go(m, ns, name, wanted, asked)


def _keys_that_go(m: _Model, ns: str, name: str, wanted: Obj, asked: set[tuple[str, str, str]]) -> None:
    rows = m.w.look("configmaps", ns) if isinstance(m.w, impact.FileWorld) else m.items("configmaps", ns)
    live = next((o for o in rows or [] if _name(o) == name), None)
    if live is None and (ns in m.new_spaces or _have(m, "ConfigMap", ns)[1]):
        return  # it is new
    stay, known = merged_keys(m, ns, name)
    had = _keys(live) if live is not None else None
    hit: list[tuple[str, Ref]] = []
    for whose, workload, template in _templates(m, ns, asked):
        hit += [(whose, r) for r in _of(workload, template)
                if (r.kind, r.name) == ("ConfigMap", name) and r.key and r.key not in stay
                and (had is None or r.key in had)]  # fmt: skip
    for whose, r in hit:
        if not known or had is None:
            m.miss(f"{whose} needs key {r.key} of ConfigMap {ns}/{name}, which the file does not have, and whether the "
                   "key goes is not known")  # fmt: skip
            continue
        says = (
            "its next run does not start" if whose.startswith("CronJob") else "a pod that is lost does not start again"
        )
        m.out.later.append(f"{whose}: {says}: {r.who} key {r.key} of ConfigMap {ns}/{name}, and this takes the key out")
    if set(_keys(live) if live else ()) - stay and not hit:
        gone = sorted((had or frozenset()) - stay)
        m.out.notes.append(f"ConfigMap {ns}/{name} loses {_some(gone)}; no template names it, and a program may still "
                           "look for it")  # fmt: skip


def _templates(m: _Model, ns: str, asked: set[tuple[str, str, str]]) -> Iterator[tuple[str, Obj, Any]]:
    """Every template of a namespace that pods are made from later, as the files leave it."""
    for plural, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("daemonsets", "DaemonSet"),
                         ("replicasets", "ReplicaSet"), ("cronjobs", "CronJob")):  # fmt: skip
        found = m.w.look(plural, ns) if isinstance(m.w, impact.FileWorld) else m.items(plural, ns)
        for o in found or []:
            key = (kind, ns, _name(o))
            if _controller(o) is not None or key in asked or key in m.edited:
                continue
            yield f"{kind} {ns}/{_name(o)}", o, impact.template_of(o)


# -- what nothing here shows ----------------------------------------------------------------------------------------


def _pulls(box: Obj) -> bool:
    """Whether the kubelet asks the registry even when the node has the image (defaults.go, parsers.ParseImageName)."""
    how, image = box.get("imagePullPolicy"), str(box.get("image"))
    if how in {"Always", "IfNotPresent", "Never"}:
        return bool(how == "Always")
    return "@" not in image and parse_ref(image).tag in {"", "latest"}


def image_shown(m: _Model, box: Obj) -> str:
    """What here shows that a node gets this image, or "". A list that does not have it shows nothing: a node names no
    more than fifty of its images, and one that was never pulled can be a good one."""
    image = box.get("image")
    look = m.w.look if isinstance(m.w, impact.FileWorld) else m.items
    for p in look("pods", None) or []:
        held = [*_dicts(_sub(p, "spec", "containers")), *_dicts(_sub(p, "spec", "initContainers"))]
        names = {c.get("name") for c in held if c.get("image") == image}
        said = [*_dicts(_sub(p, "status", "containerStatuses")), *_dicts(_sub(p, "status", "initContainerStatuses"))]
        if any(c.get("name") in names and (c.get("ready") is True or _sub(c, "state", "running")) for c in said):
            return f"pod {_ns(p)}/{_name(p)} runs it"
    nodes = look("nodes", None) or []
    want = parse_ref(str(image))
    if nodes and not _pulls(box) and all(
        any(parse_ref(n) == want or (want.digest and parse_ref(n).digest == want.digest)
            for i in _dicts(_sub(o, "status", "images")) for n in i.get("names") or [] if isinstance(n, str))
        for o in nodes
    ):  # fmt: skip
        return "every node has it"
    return ""


def unshown(m: _Model, who: str, old: Any, new: Any) -> None:
    """The new pods of a workload, and what nothing here shows about their start. That is no claim that they fail."""
    if any(x.startswith(f"{who}: ") for x in m.out.unshown):
        return
    why = [
        f"no pod that runs and no node here shows that the image {str(c.get('image'))[:200]} can be had"
        for c in _boxes_of(new)
        if not image_shown(m, c)
    ]
    if old != new:
        why.append("what its program does with the change is not known" if old is not None
                   else "it is new, and what its program does is not known")  # fmt: skip
    if why:
        m.out.unshown.append(f"{who}: " + "; ".join(dict.fromkeys(why)))


def unshown_of(m: _Model, asks: Sequence[quota.Ask]) -> None:
    """The same for new pods that are like the old ones: of a restart, a scale-up, a pod that is deleted or moved."""
    for a in asks:
        unshown(m, a.who, a.template, a.template)
    for p in m.returning:
        ns, kind, name = m._top(p)
        unshown(m, f"{kind} {ns}/{name}", {"spec": p.get("spec")}, {"spec": p.get("spec")})


def _boxes_of(template: Any) -> list[Obj]:
    spec = _sub(template, "spec")
    return [*_dicts(_sub(spec, "initContainers")), *_dicts(_sub(spec, "containers"))]


# -- a claim --------------------------------------------------------------------------------------------------------


def claim(m: _Model, who: str, spec: Any, ns: str) -> None:
    """A new claim: whether anything will ever give it a volume."""
    named = _sub(spec, "storageClassName")
    if _sub(spec, "volumeName") or named == "":
        return  # somebody made the volume for it
    have, whole = _have(m, "StorageClass", "")
    rows = m.w.look("storageclasses", None) if isinstance(m.w, impact.FileWorld) else m.items("storageclasses")
    if named is None:
        defaults = [o for o in rows or [] if any(_strings(_meta(o).get("annotations")).get(k) == "true"
                                                 for k in _DEFAULT_CLASS)]  # fmt: skip
        if whole and have and not defaults:
            m.out.fails.append(f"{who} names no StorageClass and the cluster has no default one, so it waits")
        return
    if str(named) in have or ("StorageClass", "", str(named)) in m.made:
        return
    volumes = m.w.look("persistentvolumes", None) if isinstance(m.w, impact.FileWorld) else m.items("persistentvolumes")
    if any(_sub(v, "spec", "storageClassName") == named and _sub(v, "spec", "claimRef") is None for v in volumes or []):
        return  # a class is only a name for a volume that somebody made by hand
    bound = [c for c in (m.items("persistentvolumeclaims", ns) or []) if _sub(c, "spec", "storageClassName") == named
             and _sub(c, "status", "phase") == "Bound"] if not whole else []  # fmt: skip
    if whole and volumes is not None:
        m.out.fails.append(
            f"{who} waits for a volume: there is no StorageClass {named}, and no free volume of that name"
        )
    elif not bound:
        m.miss(f"{who} names StorageClass {named}, and whether that is there is not known")


# -- a budget ------------------------------------------------------------------------------------------------------


def budget(m: _Model, who: str, before: Obj | None, after: Obj) -> None:
    """A budget that lets no pod go: nothing happens now, and the next drain or upgrade hangs."""
    now, why = _lets_go(m, after)
    if why:
        m.miss(f"whether {who} lets a drain through is not known: {why}")
        return
    if now is None:
        m.out.notes.append(f"{who} guards no pod that is there now")
        return
    wants, there = now
    if wants < there:
        m.out.notes.append(f"{who} lets {there - wants} of {_count(there, 'pod')} go at a time")
        return
    says = f"{who} wants {wants} ready and there are to be {there}, so it lets no pod go: a drain or an upgrade hangs"
    was, _ = _lets_go(m, before) if before is not None else (None, "")
    if was is not None and was[0] >= was[1]:
        m.out.notes.append(f"{says}, before this change as well")
    else:
        m.out.traps.append(says)


def _lets_go(m: _Model, o: Obj) -> tuple[tuple[int, int] | None, str]:
    """How many ready pods a budget wants and how many there are to be, or None when it guards none."""
    ns, selector, counted = _ns(o), _sub(o, "spec", "selector"), 0
    alone = 0
    sizes: dict[tuple[str, str], int] = {}
    seen: set[tuple[str, str]] = set()
    for plural, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet"), ("replicasets", "ReplicaSet")):
        found = m.w.look(plural, ns) if isinstance(m.w, impact.FileWorld) else m.items(plural, ns)
        if found is None:
            return None, f"the {plural} of {ns} were not read"
        mine = {_name(x): x for x in found if _controller(x) is None}
        mine |= {k[2]: after for k, (_, after) in m.edited.items() if k[0] == kind and k[1] == ns}
        for name, x in mine.items():
            seen.add((kind, name))
            n = _sub(x, "spec", "replicas")
            hit = impact.selects(selector, _strings(_sub(x, "spec", "template", "metadata", "labels")))
            if hit is None:
                return None, "its selector cannot be read"
            if hit:
                sizes[(kind, name)] = 1 if n is None else int(n)
    pods = [] if ns in m.new_spaces else m.items("pods", ns)
    if pods is None and not sizes:
        return None, f"the pods of {ns} were not read"
    for p in pods or []:
        if _active(p) and impact.selects(selector, _strings(_meta(p).get("labels"))):
            top = m._top(p)
            if top[1:] not in seen:
                alone += 1
    counted = sum(sizes.values()) + alone
    if not counted:
        return None, ""
    low, most = _sub(o, "spec", "minAvailable"), _sub(o, "spec", "maxUnavailable")
    if alone and (most is not None or isinstance(low, str)):
        return None, "some of its pods have no controller that says how many there are to be"
    share = impact._share(low if low is not None else most, "0", counted, up=True)
    if share is None:
        return None, "its number cannot be read"
    return (share if low is not None else max(0, counted - share), counted), ""


# -- a token -------------------------------------------------------------------------------------------------------


def _mounts(spec: Any, account: Obj | None) -> bool:
    """Whether a pod of this spec gets the token of its account."""
    own = _sub(spec, "automountServiceAccountToken")
    asks = own if own is not None else _sub(account, "automountServiceAccountToken")
    return asks is not False or rights.holds_token({"spec": spec})


def _account(m: _Model, ns: str, name: str) -> Obj | None:
    found = m.w.look("serviceaccounts", ns) if isinstance(m.w, impact.FileWorld) else m.items("serviceaccounts", ns)
    return next((o for o in found or [] if _name(o) == name), None)


def token(m: _Model, who: str, before: Obj, after: Obj, pods: Sequence[Obj]) -> None:
    """Pods that had the token of their account, and whose next ones do not."""
    ns, was, then = _ns(after), _sub(before, "spec", "template", "spec"), _sub(after, "spec", "template", "spec")
    account = rights.account_of(then, ns)
    made = m.made.get(("ServiceAccount", ns, account.name))
    live = _account(m, ns, account.name)
    if not _mounts(was, live) or _mounts(then, made or live):
        return
    _token_goes(m, who, account, pods)


def account_closes(m: _Model, wanted: Obj, ns: str) -> None:
    """An applied ServiceAccount that no longer hands out its token."""
    if wanted.get("automountServiceAccountToken") is not False:
        return
    live = _account(m, ns, _name(wanted))
    if live is None or live.get("automountServiceAccountToken") is False:
        return
    account = rights.Account("ServiceAccount", _name(wanted), ns)
    by: dict[str, list[Obj]] = {}
    for p in m.items("pods", ns) or []:
        spec = _sub(p, "spec")
        if _active(p) and rights.account_of(spec, ns) == account and _sub(spec, "automountServiceAccountToken") is None:
            by.setdefault("/".join(m._top(p)[1:]), []).append(p)
    for top, pods in sorted(by.items()):
        _token_goes(m, f"{top} of {ns}", account, pods)


def _token_goes(m: _Model, who: str, account: rights.Account, pods: Sequence[Obj]) -> None:
    if pods and not any(rights.holds_token(p) for p in pods):
        return
    signs = []
    for plural, space in (("rolebindings", None), ("clusterrolebindings", "")):
        found = m.w.look(plural, None) if isinstance(m.w, impact.FileWorld) else m.items(plural)
        if not found:
            signs.append("")  # every cluster has some, so none means that they were not read
            continue
        for b in found:
            try:
                mine = account in rights._subjects(b, _ns(b) if space is None else "")
            except rights._Malformed:
                mine, signs = False, [*signs, ""]
            if mine:
                signs.append(f"{impact._KIND_OF[plural]} {_name(b)}")
    named = [s for s in signs if s]
    if named:
        m.miss(f"the next pods of {who} get no token of {account}, which {_some(named)} gives rights: whether they use "
               "the API is not known")  # fmt: skip
    elif signs:
        m.miss(f"the next pods of {who} get no token of {account}, and whether they use the API is not known")
    else:
        m.out.notes.append(f"the next pods of {who} get no token of {account}, which no binding gives a right")


__all__ = ["account_closes", "budget", "claim", "judge", "later", "refs", "token"]

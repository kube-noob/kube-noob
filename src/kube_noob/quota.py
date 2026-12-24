"""Whether the ResourceQuotas of a namespace let a change make the pods it needs (G625).

A Deployment that is restarted, a pod that is deleted and a workload that is scaled up all need new pods, and the
quota admission plugin may refuse them. kubectl reports success anyway: the refusal is an event on a ReplicaSet. This
applies the plugin's own rules, read from its source at v1.35.0 (pkg/quota/v1/evaluator/core/pods.go and
persistent_volume_claims.go, apiserver/pkg/admission/plugin/resourcequota/controller.go, the LimitRanger's defaults),
and then follows what each controller does when it is refused (deployment/rolling.go, daemon/update.go,
statefulset/stateful_set_control.go).

What a quota counts is taken from its ``status``, as the plugin does. A quota whose status does not follow its spec, a
pod that is being resized, and a pod whose size cannot be told from what was read raise ``Unknown``: never a pass.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from decimal import ROUND_FLOOR, Decimal
from typing import Any

from kube_noob import room
from kube_noob.room import _POD_LEVEL, Sizes, _dict, _dicts, _get, _name, _resizing, _sizes, requests

Obj = dict[str, Any]
Unknown = room.Unknown
Freed = list[tuple[Obj, int]]  # pods that go, each with how many like it

#: For these a quota also demands that every container names an amount (validationSet in pods.go).
_DEMANDED = ("cpu", "memory", "requests.cpu", "requests.memory", "limits.cpu", "limits.memory")
_STORAGE = ("cpu", "memory", "ephemeral-storage")
_OF_PODS = frozenset({"count/pods", "pods", *_DEMANDED, "ephemeral-storage", "requests.ephemeral-storage",
                      "limits.ephemeral-storage"})  # fmt: skip
_CLASS = ".storageclass.storage.k8s.io/"
_DEVICES = ("requests.deviceclass.resource.kubernetes.io/", ".deviceclass.resource.k8s.io/")
_OF_CLAIMS = ("persistentvolumeclaims", "requests.storage")
#: A rollout is followed step by step, and one this long is not worth the time.
_MAX_STEPS = 20_000


# -- what one pod counts for ----------------------------------------------------------------------------------------


def _containers(pod: Obj) -> list[Obj]:
    spec = _dict(pod.get("spec"), "its spec")
    return [
        *_dicts(spec.get("containers"), "its containers"),
        *_dicts(spec.get("initContainers"), "its init containers"),
    ]


def _amounts(container: Obj, which: str) -> Sizes:
    return _sizes(_get(container, "resources", which), f"what its containers have as {which}")


def _limits(pod: Obj) -> Sizes:
    """resourcehelper.PodLimits: the same sum as for requests, and the overhead only on what has a limit."""
    spec = copy.copy(_dict(pod.get("spec"), "its spec"))
    overhead = _sizes(spec.pop("overhead", None), "its overhead")
    for k in ("containers", "initContainers"):
        spec[k] = [
            {**c, "resources": {"requests": _get(c, "resources", "limits")}} for c in _dicts(spec.get(k), "containers")
        ]
    total = requests({"spec": spec})
    return {k: v + overhead.get(k, Decimal(0)) if v else v for k, v in total.items()}


def usage(pod: Obj) -> Sizes:
    """What a pod that is not finished counts for (PodUsageFunc)."""
    if _get(pod, "spec", "resources"):
        raise Unknown("it sets resources for the whole pod, which not every Kubernetes version counts the same way")
    if _resizing(pod):
        raise Unknown("it is being resized")
    asks, may = requests(pod), _limits(pod)
    out = {"pods": Decimal(1), "count/pods": Decimal(1)}
    for k in _STORAGE:
        if k in asks:
            out[k] = out[f"requests.{k}"] = asks[k]
        if k in may:
            out[f"limits.{k}"] = may[k]
    for k, v in asks.items():
        if k.startswith("hugepages-"):
            out[k] = out[f"requests.{k}"] = v
        elif "/" in k and "kubernetes.io/" not in k:
            out[f"requests.{k}"] = v
    return out


def _claim_usage(claim: Obj) -> Sizes:
    out = {"persistentvolumeclaims": Decimal(1), "count/persistentvolumeclaims": Decimal(1)}
    size = _sizes(_get(claim, "spec", "resources", "requests"), "the size of its claims").get("storage")
    of = _get(claim, "spec", "storageClassName")
    if of is None:
        of = _dict(_get(claim, "metadata", "annotations"), "its claims").get(
            "volume.beta.kubernetes.io/storage-class", None
        )
    if of:
        out[f"{of}{_CLASS}persistentvolumeclaims"] = Decimal(1)
    if size is not None:
        out["requests.storage"] = size
        if of:
            out[f"{of}{_CLASS}requests.storage"] = size
    return out


# -- which quotas count it ------------------------------------------------------------------------------------------


def _best_effort(pod: Obj) -> bool:
    said = _get(pod, "status", "qosClass")
    if said:
        return bool(said == "BestEffort")
    return not any(
        v > 0
        for c in _containers(pod)
        for which in ("requests", "limits")
        for k, v in _amounts(c, which).items()
        if k in _POD_LEVEL
    )


def _across_namespaces(pod: Obj) -> bool:
    for kind in ("podAffinity", "podAntiAffinity"):
        terms = _dict(_get(pod, "spec", "affinity", kind), "its affinity")
        needs = _dicts(terms.get("requiredDuringSchedulingIgnoredDuringExecution"), "its affinity")
        likes = _dicts(terms.get("preferredDuringSchedulingIgnoredDuringExecution"), "its affinity")
        for t in [*needs, *[_dict(w.get("podAffinityTerm"), "its affinity") for w in likes]]:
            if t.get("namespaces") or t.get("namespaceSelector") is not None:
                return True
    return False


def _scopes(quota: Obj) -> list[tuple[str, str, list[str]]]:
    who = f"the scopes of ResourceQuota {_name(quota)}"
    spec = _dict(quota.get("spec"), who)
    plain = spec.get("scopes") or []
    if not isinstance(plain, list):
        raise Unknown(f"{who} cannot be read")
    out = [(str(s), "Exists", list[str]()) for s in plain]
    for e in _dicts(_get(spec, "scopeSelector", "matchExpressions"), who):
        values = e.get("values") or []
        if not isinstance(values, list):
            raise Unknown(f"{who} cannot be read")
        out.append((str(e.get("scopeName")), str(e.get("operator")), [str(v) for v in values]))
    return out


def _in_scope(pod: Obj, scope: str, operator: str, values: list[str]) -> bool:
    if scope in {"Terminating", "NotTerminating"}:
        deadline = _get(pod, "spec", "activeDeadlineSeconds")
        return (deadline is not None) == (scope == "Terminating")
    if scope in {"BestEffort", "NotBestEffort"}:
        return _best_effort(pod) == (scope == "BestEffort")
    if scope == "CrossNamespacePodAffinity":
        return _across_namespaces(pod)
    if scope == "VolumeAttributesClass":
        return False
    if scope != "PriorityClass":
        raise Unknown(f"a quota has the scope {scope[:40]}, which this does not know")
    has = _get(pod, "spec", "priorityClassName") or None
    if has is None and pod.get("made") == "template":
        raise Unknown("a quota goes by priority class, and which one is the default was not read")
    if operator == "Exists":
        return has is not None
    if operator == "DoesNotExist":
        return has is None
    if operator == "In":
        return has in values
    if operator == "NotIn":
        return has not in values
    raise Unknown(f"a quota has a scope with the operator {operator[:20]}, which this does not know")


def _of_pods(resource: str) -> bool:
    """Whether a quota of this counts pods (MatchingResources in pods.go)."""
    if resource in _OF_PODS or resource.startswith(("hugepages-", "requests.hugepages-", _DEVICES[0])):
        return True
    rest = resource.removeprefix("requests.")
    return rest != resource and "/" in rest and "kubernetes.io/" not in rest


@dataclass
class _Quota:
    name: str
    hard: Sizes
    used: Sizes
    raw: Obj
    uncounted: frozenset[str] = frozenset()  # limits that are new, and what counts for them is not known

    def knows(self, wanted: Iterable[str]) -> None:
        if new := sorted(self.uncounted & set(wanted)):
            raise Unknown(f"ResourceQuota {self.name} gets a limit on {new[0]}, and how much of it is used is not read")

    def counts(self, pod: Obj) -> bool:
        if any(k.startswith(_DEVICES[0]) or _DEVICES[1] in k for k in self.hard) and (
            _get(pod, "spec", "resourceClaims") or any("/" in k for k in requests(pod))
        ):
            raise Unknown(f"ResourceQuota {self.name} counts devices, which this does not")
        return any(map(_of_pods, self.hard)) and all(_in_scope(pod, *s) for s in _scopes(self.raw))

    def names_missing(self, pod: Obj) -> str | None:
        """What this quota demands of every container, and one that does not say it (enforcePodContainerConstraints)."""
        for k in _DEMANDED:
            if k not in self.hard:
                continue
            which, _, what = k.rpartition(".")
            for c in _containers(pod):
                if what not in _amounts(c, which or "requests"):
                    kind = "limit" if which == "limits" else "request"
                    return f"it demands a {what} {kind} of every container, and container {c.get('name')} has none"
        return None


def edited(quota: Obj, hard: dict[str, Any], pods: list[Obj]) -> Obj:
    """The quota with other limits, once its controller has counted. ``pods`` are all those of the namespace: one that
    is finished still counts as an object. What counts for a new limit on something else than pods is not
    here: it is named, and whoever asks about it gets no answer."""
    status = _dict(quota.get("status"), "its status")
    counted = _dict(status.get("used"), "its status")
    limits = {k: v for k, v in hard.items() if _of_pods(k) or k in counted}
    uncounted = sorted({*hard, *(quota.get("uncounted") or [])} - set(limits))
    used = {k: v for k, v in counted.items() if k in limits}
    if fresh := [k for k in limits if k not in used]:
        q = _Quota(_name(quota), _sizes(limits, "its limits"), {}, quota)
        total: Sizes = dict.fromkeys(fresh, Decimal(0))
        for p in pods:
            if q.counts(p):
                done = _get(p, "status", "phase") in {"Succeeded", "Failed"}
                got = {"count/pods": Decimal(1)} if done else usage(p)
                total = {k: v + got.get(k, Decimal(0)) for k, v in total.items()}
        used |= _plain(total)
    return {**quota, "spec": {**_dict(quota.get("spec"), "its spec"), "hard": limits},
            "status": {"hard": limits, "used": used}, "uncounted": uncounted}  # fmt: skip


def read_quotas(found: list[Obj]) -> list[_Quota]:
    out = []
    for q in found:
        who = f"ResourceQuota {_name(q)}"
        wants = _sizes(_get(q, "spec", "hard"), f"the limits of {who}")
        hard = _sizes(_get(q, "status", "hard"), f"the status of {who}")
        used = _sizes(_get(q, "status", "used"), f"the status of {who}")
        if hard != wants:
            raise Unknown(f"{who} was changed a moment ago or carries no status, so what it has left is not known")
        if behind := sorted(k for k in hard if k not in used):
            raise Unknown(f"{who} does not say how much {behind[0]} is used")
        out.append(_Quota(_name(q), hard, used, q, frozenset(q.get("uncounted") or [])))
    return out


# -- the pod a workload makes next ----------------------------------------------------------------------------------


def _defaults(ranges: list[Obj]) -> tuple[Sizes, Sizes]:
    """What the LimitRanger gives a container that names nothing: requests and limits. A LimitRange in a file has not
    been through the API server, which fills the one from the other (SetDefaults_LimitRangeItem)."""
    asks: list[Sizes] = []
    may: list[Sizes] = []
    for r in ranges:
        who = f"LimitRange {_name(r)}"
        one: Sizes = {}
        two: Sizes = {}
        for item in _dicts(_get(r, "spec", "limits"), who):
            if item.get("type") != "Container":
                continue
            limit = {**_sizes(item.get("max"), who), **_sizes(item.get("default"), who)}
            one |= {**_sizes(item.get("min"), who), **limit, **_sizes(item.get("defaultRequest"), who)}
            two |= limit
        asks.append(one)
        may.append(two)

    def merge(found: list[Sizes]) -> Sizes:
        out: Sizes = {}
        for given in found:
            for k, v in given.items():
                if out.setdefault(k, v) != v:
                    raise Unknown(f"two LimitRanges give a different {k}, and which comes first is not fixed")
        return out

    return merge(asks), merge(may)


def _from_template(template: Any, ranges: list[Obj]) -> Obj | None:
    """The pod as it reaches the quota: a request follows from a limit first, and the LimitRanger fills the rest."""
    if not isinstance(template, dict) or not _get(template, "spec", "containers"):
        return None
    asks, may = _defaults(ranges)
    spec = copy.copy(_dict(template.get("spec"), "its template"))
    if spec.get("runtimeClassName") and "overhead" not in spec:
        raise Unknown("its RuntimeClass may add an overhead, which was not read")
    for k in ("containers", "initContainers"):
        made = []
        for c in _dicts(spec.get(k), "the containers of its template"):
            wants, limit = _amounts(c, "requests"), _amounts(c, "limits")
            wants = {**asks, **limit, **wants}
            limit = {**may, **limit}
            made.append({**c, "resources": {"requests": _plain(wants), "limits": _plain(limit)}})
        spec[k] = made
    return {"metadata": _dict(template.get("metadata"), "its template"), "spec": spec, "made": "template"}


def _plain(sizes: Sizes) -> dict[str, str]:
    return {k: format(v, "f") for k, v in sizes.items()}


def _same(template: Obj, pod: Obj) -> bool:
    """Whether the pod is what the template gives now, whatever else was put into it on the way (a sidecar)."""
    has = {str(c.get("name")): c for c in _containers(pod)}
    for c in _containers(template):
        mine = has.get(str(c.get("name")))
        if mine is None or any(_amounts(c, k) != _amounts(mine, k) for k in ("requests", "limits")):
            return False
    wants = _get(template, "spec", "priorityClassName")
    return bool(not wants or wants == _get(pod, "spec", "priorityClassName"))


def _with_another(template: Any, before: Any, alive: Obj, ranges: list[Obj]) -> list[Obj]:
    """The next pod after the template changed: what it gives now, and what was put into the pods that run besides
    what the old template gave them."""
    made, old = _from_template(template, ranges), _from_template(before, ranges)
    if made is None or old is None:
        raise Unknown("its template could not be read")
    own = {str(c.get("name")) for c in _containers(old)}
    spec, has = dict(made["spec"]), _dict(alive.get("spec"), "its spec")
    for k in ("containers", "initContainers"):
        extra = [c for c in _dicts(has.get(k), "its containers") if str(c.get("name")) not in own]
        spec[k] = [*_dicts(spec.get(k), "its containers"), *extra]
    if not spec.get("priorityClassName") and _get(before, "spec", "priorityClassName") is None:
        spec["priorityClassName"] = has.get("priorityClassName")
    bare = _from_template(before, [])
    if not _same(old, alive) and (bare is None or not _same(bare, alive)):
        raise Unknown("its pods do not ask for what their template gives, so what the next ones ask for is not known")
    # What a webhook puts into the pod is there before the LimitRanger looks at it again, and is filled as well.
    whole = _from_template({"spec": spec}, ranges)
    return [{**made, "spec": spec if whole is None else whole["spec"], "made": "pod"}]


def shapes(template: Any, pods: list[Obj], ranges: Callable[[], list[Obj]], before: Any = None) -> list[Obj]:
    """What the next pod may look like: one of the pods that run, the template with its defaults, or either of the two
    when they do not agree (a LimitRange that changed, an autoscaler that sets requests, a pod resized in place)."""
    alive = max(pods, key=lambda p: str(_get(p, "metadata", "creationTimestamp") or ""), default=None)
    if before is not None and alive is not None:
        return _with_another(template, before, alive, ranges())
    try:
        made = _from_template(template, ranges())
    except Unknown:
        if alive is None:
            raise
        return [alive]
    if made is None:
        if alive is None:
            raise Unknown("neither its template nor one of its pods could be read")
        return [alive]
    if alive is None:
        return [made]
    if _same(made, alive):
        return [alive]
    bare = _from_template(template, [])
    if bare is not None and _same(bare, alive):
        # Only the LimitRange is newer than the pod, and it fills what else is in the pod as well.
        again = _from_template({"spec": alive["spec"]}, ranges())
        if again is not None:
            return [{**alive, "spec": again["spec"], "status": {}}]
    spec = {**made["spec"], "priorityClassName": _get(alive, "spec", "priorityClassName")}
    return [{**made, "spec": spec}, alive]


def _shown(resource: str, n: Decimal) -> str:
    kind = resource.removeprefix("requests.").removeprefix("limits.")
    return room._shown("memory" if kind.endswith("storage") else kind, n)


# -- how many fit ---------------------------------------------------------------------------------------------------


@dataclass
class Fit:
    n: int
    why: str = ""


class Quotas:
    """The quotas of one namespace. ``leaving`` are pods that are being deleted already: they count until they are
    gone, and whether the quota still counts one is not said, so an answer that hangs on them is not known."""

    def __init__(self, found: list[Obj], leaving: Iterable[Obj] = ()) -> None:
        self.quotas = read_quotas(found)
        self.leaving = list(leaving)
        self._known: dict[tuple[int, str], tuple[Freed, Sizes]] = {}

    def fit(self, pods: list[Obj], freed: Freed, wanted: int) -> Fit:
        """How many of ``wanted`` new pods are let in once ``freed`` are gone. ``pods`` is what `shapes` gives."""
        answers = []
        for out in (freed, [*freed, *[(p, 1) for p in self.leaving]]) if self.leaving else (freed,):
            answers += [self._fit(p, out, wanted) for p in pods]
        if len({a.n for a in answers}) != 1:
            why = "pods that are being deleted right now still count" if len(pods) == 1 else (
                "the pods that run do not ask for what their template now gives"
            )  # fmt: skip
            raise Unknown(f"{answers[0].why or answers[-1].why}, but {why}")
        return answers[0]

    def _fit(self, pod: Obj, freed: Freed, wanted: int) -> Fit:
        best = Fit(wanted)
        if not self.quotas:
            return best
        asks: Sizes | None = None
        for q in self.quotas:
            if not q.counts(pod):
                continue
            if lacks := q.names_missing(pod):
                if _get(pod, "spec", "resources"):
                    raise Unknown("it sets resources for the whole pod, which some versions take instead")
                return Fit(0, f"ResourceQuota {q.name}: {lacks}")
            asks = usage(pod) if asks is None else asks
            best = min(best, self._least(q, asks, self._back(q, freed), wanted), key=lambda f: f.n)
        return best

    def _back(self, q: _Quota, freed: Freed) -> Sizes:
        # The same pods are asked about once for each workload. The list is kept, so its id stays its own.
        if (id(freed), q.name) in self._known:
            return self._known[(id(freed), q.name)][1]
        back: Sizes = {}
        for p, times in freed:
            if times and q.counts(p):
                for k, v in usage(p).items():
                    back[k] = back.get(k, Decimal(0)) + v * times
        self._known[(id(freed), q.name)] = (freed, back)
        return back

    def all_fit(self, needs: list[tuple[list[Obj], int]], freed: Freed) -> Fit:
        """Whether every one of several workloads gets its pods: ``n`` is 1 or 0. ``needs`` holds what `shapes` gives
        and how many."""
        answers = []
        for pick in (0, -1):
            for gone in ([], [(p, 1) for p in self.leaving]):
                answers.append(self._all_fit([(like[pick], n) for like, n in needs], [*freed, *gone]))
        if len({a.n for a in answers}) != 1:
            raise Unknown(f"{next(a.why for a in answers if a.why)}, but what all the new pods ask for is not settled")
        return answers[0]

    def _all_fit(self, needs: list[tuple[Obj, int]], freed: Freed) -> Fit:
        for q in self.quotas:
            total: Sizes = {}
            for pod, n in needs:
                if n and q.counts(pod):
                    for k, v in usage(pod).items():
                        total[k] = total.get(k, Decimal(0)) + v * n
            got = self._least(q, total, self._back(q, freed), 1)
            if got.n < 1:
                return Fit(0, got.why.replace("each pod adds", "all of them together add"))
        return Fit(1)

    @staticmethod
    def _least(q: _Quota, asks: Sizes, back: Sizes, wanted: int) -> Fit:
        best = Fit(wanted)
        for k, each in asks.items():
            if k not in q.hard or each <= 0:
                continue
            left = q.hard[k] - q.used[k] + back.get(k, Decimal(0))
            n = max(0, int((left / each).to_integral_value(ROUND_FLOOR)))
            if n < best.n:
                what = f"{_shown(k, q.used[k])} of {_shown(k, q.hard[k])} {k} used"
                asked = "" if k in {"pods", "count/pods"} and each == 1 else f", and each pod adds {_shown(k, each)}"
                best = Fit(n, f"ResourceQuota {q.name}: {what} now{asked}")
        return best

    def over(self, name: str) -> list[str]:
        """What one quota has more of in use than it allows."""
        return [
            f"{_shown(k, q.used[k])} of {_shown(k, v)} {k} used"
            for q in self.quotas if q.name == name for k, v in sorted(q.hard.items()) if q.used[k] > v
        ]  # fmt: skip

    def limits(self, pod: Obj) -> bool:
        """Whether any quota says something about the size of this pod, and not only that it is one."""
        return any(q.counts(pod) and any(_of_pods(k) and k not in {"pods", "count/pods"} for k in q.hard)
                   for q in self.quotas)  # fmt: skip

    def objects(self, resource: str, wanted: int = 1) -> Fit:
        """Room for more objects of a kind that is only counted, such as ``replicasets.apps``."""
        k = f"count/{resource}"
        best = Fit(wanted)
        for q in self.quotas:
            q.knows([k])
            if k in q.hard and not _scopes(q.raw):
                best = min(best, self._least(q, {k: Decimal(1)}, {}, wanted), key=lambda f: f.n)
        return best

    def claims(self, templates: Any, there: Callable[[int], bool], wanted: int) -> Fit:
        """How many of ``wanted`` further pods of a StatefulSet get their claims. ``there`` says whether the claims of
        the next, the one after and so on exist already: scaling down keeps them."""
        each: Sizes = {}
        for t in _dicts(templates, "its claim templates"):
            for k, v in _claim_usage(t).items():
                each[k] = each.get(k, Decimal(0)) + v
        by_class = any(_CLASS in k for q in self.quotas for k in q.hard)
        if by_class and any(not _get(t, "spec", "storageClassName") for t in templates or []):
            raise Unknown("a quota goes by storage class, and which one is the default was not read")
        best = Fit(wanted)
        for q in self.quotas:
            q.knows(each)
            if not each or not any(k in q.hard for k in each):
                continue
            if _scopes(q.raw):
                if any(s[0] == "VolumeAttributesClass" for s in _scopes(q.raw)):
                    raise Unknown(f"ResourceQuota {q.name} goes by volume attributes class, which this does not")
                continue
            got = self._least(q, each, {}, wanted)
            if got.n < wanted:
                n, new = 0, 0
                while n < wanted and n < _MAX_STEPS and (there(n) or new < got.n):
                    new += not there(n)
                    n += 1
                got = Fit(n, got.why.replace("each pod", "the claims of each pod"))
            best = min(best, got, key=lambda f: f.n)
        return best


# -- what a controller does when it is refused ----------------------------------------------------------------------


class Refusing(Quotas):
    """In place of a quota: something else refuses every new pod of a workload (kube_noob.podsecurity, G631)."""

    def __init__(self, why: str) -> None:
        super().__init__([])
        self.why = why

    def fit(self, pods: list[Obj], freed: Freed, wanted: int) -> Fit:
        return Fit(0, self.why)


@dataclass
class Ask:
    """New pods a command needs of one workload. ``how``: `more` (a scale-up), `swap` (they replace `leaves`, which
    go first), `surge` (a Deployment's rolling update), `step` (a StatefulSet or DaemonSet that takes `down` at a time)
    or `beside` (a DaemonSet that starts the new pod first)."""

    who: str
    kind: str
    workload: Obj
    how: str
    pods: list[Obj]  # its pods that run, in the order a StatefulSet replaces them
    count: int
    leaves: list[Obj] = field(default_factory=list)
    template: Any = None
    before: Any = None  # the template its pods were made from, when the command gives it another one
    down: int = 0
    surge: int = 0
    replicas: int = 0
    old_asked: int = 0  # what its ReplicaSets ask for now, which is more than run when some were refused before
    needs: str = ""  # an object it makes first, such as a ReplicaSet
    missing: int | None = 0  # how many pods fewer than asked for run now, which are made before one is replaced
    unready: bool = False  # one of all its pods is not ready, those this leaves alone included
    rollouts: int = 1  # how many of its ReplicaSets ask for pods

    @property
    def gives_room(self) -> bool:
        return self.how in {"swap", "step"} or (self.how == "surge" and self.down > 0)


@dataclass
class Answer:
    """``short`` pods fewer than now, or than asked for when it is a scale-up; ``left`` is what it runs with then."""

    ok: bool
    left: int = 0
    short: int = 0
    old: int = 0  # old pods that stay, for a rollout that stops
    made: int = 0
    why: str = ""
    first: bool = False  # it stops at the first of `pods`
    waits: bool = False  # it gets through, and only by waiting for room its own old pods give back


def answer(q: Quotas, ask: Ask, like: list[Obj], ready: Callable[[Obj], bool | None]) -> Answer:
    """What becomes of one ask, taken on its own."""
    now = len(ask.pods)
    if ask.needs:
        first = q.objects(ask.needs)
        if first.n < 1 and ask.how == "swap":
            # A Deployment that recreates stops the old pods, and makes the new ReplicaSet only then.
            return Answer(False, 0, now, 0, 0, first.why)
        if first.n < 1:
            return Answer(False, now, 0, now, 0, first.why)
    if ask.how == "more":
        got = q.fit(like, [], ask.count)
        return Answer(got.n >= ask.count, now + got.n, ask.count - got.n, now, got.n, got.why)
    if ask.how == "swap":
        n = len(ask.leaves)
        got = q.fit(like, [(p, 1) for p in ask.leaves], n)
        return Answer(got.n >= n, now - n + got.n, n - got.n, now - n, got.n, got.why)
    if ask.missing is None:
        raise Unknown("its status does not say how many pods it wants")
    if ask.missing and (first := q.fit(like, [], ask.missing)).n < ask.missing:
        # The controller makes the missing ones first, and does not get past the refusal.
        return Answer(False, now, 0, now, 0, first.why)
    everything = q.fit(like, [(p, 1) for p in ask.pods], now)
    if ask.how == "surge":
        return _rolling(q, ask, like, ready)
    sizes = usage(ask.pods[0]) if q.quotas else {}
    if [p for p in ask.pods[1:] if q.quotas and usage(p) != sizes] and q.fit(like, [], now).n < now:
        raise Unknown("its pods do not all count for the same, so what the first ones free is not known")
    down = [p for p in ask.pods if ready(p) is False]
    if ask.how == "step":
        if everything.n < now and ask.kind == "StatefulSet" and ask.unready:
            raise Unknown("one of its pods is not ready, and a StatefulSet may replace nothing until it is")
        if now - everything.n > 1 and ask.kind == "StatefulSet" and ask.down > 1:
            raise Unknown("it sets maxUnavailable, which Kubernetes before 1.35 does not follow for a StatefulSet")
        # A DaemonSet replaces those that are not ready all at once.
        lost = min(now - everything.n, max(ask.down, len(down)))
        at_first = lost == 1 and ask.down == 1 and q.fit(like, [(ask.pods[0], 1)], 1).n < 1
        return Answer(lost == 0, now - lost, lost, 0, 0, everything.why, at_first)
    one = q.fit(like, [], 1)
    return Answer(one.n >= 1 and everything.n >= now, now, 0, now, 0, one.why or everything.why)


def _rolling(q: Quotas, ask: Ask, like: list[Obj], ready: Callable[[Obj], bool | None]) -> Answer:
    """deployment/rolling.go, step by step, with new pods that become ready as soon as they are let in."""
    n, now = ask.replicas, len(ask.pods)
    odd = [p for p in ask.pods[1:] if usage(p) != usage(ask.pods[0])]
    old_asked, old, healthy = ask.old_asked, now, sum(1 for p in ask.pods if ready(p) is not False)
    new_asked = made = 0
    why = ""
    for _ in range(_MAX_STEPS):
        before = (old_asked, new_asked, old, made)
        new_asked += max(0, min(n + ask.surge - old_asked - new_asked, n - new_asked))
        gone = now - old
        if odd and gone and q.fit(like, [], new_asked).n < new_asked:
            raise Unknown("its pods do not all count for the same, so what the first ones free is not known")
        got = q.fit(like, [(ask.pods[0], gone)] if gone else [], new_asked)
        made = max(made, got.n)
        why = got.why or why
        spare = old_asked + new_asked - (n - ask.down) - (new_asked - made)
        if spare > 0 and old_asked:
            old_asked -= min(max(0, old_asked - healthy), spare)
            if (up := healthy + made - (n - ask.down)) > 0:
                old_asked -= min(old_asked, up)
            old = min(old, old_asked)
            healthy = min(healthy, old)
        if (old_asked, new_asked, old, made) == before:
            break
    else:
        raise Unknown("it has too many pods to follow its rollout")
    done = old_asked == 0 and made >= n
    if not done and ask.rollouts > 1:
        raise Unknown(f"{why}, and a rollout is under way already, so which pods it is left with is not known")
    short = max(0, now - old - made)
    return Answer(done, old + made, short, old, made, "" if done else why, waits=done and bool(why))


@dataclass
class Together:
    """The answers of all asks of one namespace, in their order; None where it is not known."""

    answers: list[Answer | None]
    unknown: list[str] = field(default_factory=list)
    crowded: str = ""  # not all of the new pods fit, and whose do not is not known


def together(
    q: Quotas, asks: list[Ask], like: list[list[Obj]], ready: Callable[[Obj], bool | None],
    waiting: Callable[[], list[str]],
) -> Together:  # fmt: skip
    """What becomes of asks that draw on the same quotas at the same time. ``waiting`` names the other workloads of the
    namespace that run fewer pods than they ask for: they may take what gets free."""
    out = Together([])
    for a, pods in zip(asks, like, strict=True):
        try:
            out.answers.append(answer(q, a, pods, ready))
        except Unknown as exc:
            out.answers.append(None)
            out.unknown.append(f"whether a quota lets {a.who} make its new pods is not known: {exc}")
    if out.unknown:
        return out
    known = [x for x in out.answers if x is not None]
    at_once = not [a for a in asks if a.how not in {"more", "swap"}]
    everything = [(p, 1) for a in asks for p in a.leaves]
    if len(asks) > 1:
        if at_once:
            try:
                all_of_them = q.all_fit(
                    [(pods, a.count) for a, pods in zip(asks, like, strict=True)],
                    everything,
                )
            except Unknown as exc:
                return Together([None] * len(asks), [f"whether a quota lets all the new pods in is not known: {exc}"])
            if all_of_them.n < 1:
                if next((1 for pods in like if q.fit(pods, everything, 1).n), None) is None:
                    return out  # not one of them gets a pod, whatever the others free
                return Together([None] * len(asks), [], all_of_them.why)
        elif any(not x.ok for x in known) and any(a.gives_room for a in asks):
            why = next(x.why for x in known if not x.ok)
            said = f"{why}: which of the restarts gets the room another one frees is not known"
            return Together([None] * len(asks), [said])
    others: list[str] | None = None
    for i, (a, pods, x) in enumerate(zip(asks, like, known, strict=True)):
        if not (x.made if a.how in {"more", "swap"} else x.ok) or not _tight(q, a, pods):
            continue
        others = waiting() if others is None else others
        if others:
            out.answers[i] = None
            out.unknown.append(
                f"{', '.join(others[:3])} {'runs' if len(others) == 1 else 'run'} fewer pods than asked for and may "
                f"take the room {a.who} needs"
            )
    return out


def _tight(q: Quotas, a: Ask, like: list[Obj]) -> bool:
    """Whether nothing is left once this has its pods."""
    if a.how in {"more", "swap"}:
        freed, n = [(p, 1) for p in a.leaves], a.count
    elif a.how == "step":
        freed, n = [(p, 1) for p in a.pods], len(a.pods)
    else:
        freed, n = [], 1
    try:
        return q.fit(like, freed, n + 1).n <= n
    except Unknown:
        return True

"""What `kubectl apply -f`, `kubectl patch` and `kubectl set image` turn an object into (G626).

`plan` follows a change from the object as it is to the object as it will be. This works out the second: the three-way
merge of `kubectl apply` (the file, what was applied last, what is there now) and the two patches kubectl merges on its
own. Lists are merged by the keys the Kubernetes API names for them (x-kubernetes-patch-merge-key in its OpenAPI
document, v1.35). A list without one is replaced as a whole, and in a merge patch every list is: that is how a patch
that adds one container takes the others out.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from kube_noob.audit.quantity import parse_quantity
from kube_noob.receipt import digest_of
from kube_noob.sanitize import loads_bounded

Obj = dict[str, Any]
Path = tuple[str | int, ...]

#: The manager of what `kubectl apply` sets without --server-side.
APPLIES = "kubectl-client-side-apply"
LAST = "kubectl.kubernetes.io/last-applied-configuration"
#: What kubectl and the Deployment controller write by themselves, which is nobody's change.
THEIR_NOTES = frozenset({LAST, "deployment.kubernetes.io/revision"})
#: The key by which the items of a list are told apart. `ports` has one in a container and another in a Service.
_KEYS = {
    "containers": "name", "initContainers": "name", "ephemeralContainers": "name", "volumes": "name", "env": "name",
    "volumeMounts": "mountPath", "volumeDevices": "devicePath", "imagePullSecrets": "name", "hostAliases": "ip",
    "topologySpreadConstraints": "topologyKey", "resourceClaims": "name", "schedulingGates": "name",
    "ownerReferences": "uid", "secrets": "name", "conditions": "type", "webhooks": "name", "matchConditions": "name",
}  # fmt: skip
#: Lists of plain values that are joined and not replaced.
_JOINED = frozenset({"finalizers"})
#: What keeps only the fields the change names: another kind of volume does not add to the old one.
_RETAIN = frozenset({"volumes", "resourceClaims"})
#: What the API server fills in where a field is left out, by the field that holds it ("" is the pod's own spec). Taking
#: one of these away, or writing it out, changes nothing. Anything else counts as a change.
_FILLED: dict[str, Obj] = {
    "workload": {
        "podManagementPolicy": "OrderedReady", "revisionHistoryLimit": 10, "progressDeadlineSeconds": 600,
        "sessionAffinity": "None", "internalTrafficPolicy": "Cluster",
        "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}},
    },
    "pod": {
        "terminationGracePeriodSeconds": 30, "dnsPolicy": "ClusterFirst", "restartPolicy": "Always",
        "schedulerName": "default-scheduler", "securityContext": {}, "enableServiceLinks": True,
    },
    "container": {"terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File"},
    "port": {"protocol": "TCP"},
    "probe": {"timeoutSeconds": 1, "periodSeconds": 10, "successThreshold": 1, "failureThreshold": 3},
    "httpGet": {"scheme": "HTTP"}, "fieldRef": {"apiVersion": "v1"},
    "configMap": {"defaultMode": 420}, "secret": {"defaultMode": 420}, "projected": {"defaultMode": 420},
    "downwardAPI": {"defaultMode": 420}, "serviceAccountToken": {"expirationSeconds": 3600},
    "claim": {"volumeMode": "Filesystem"},
    "resourceFieldRef": {"divisor": "0"}, "podCondition": {"status": "True"},
}  # fmt: skip
#: What the server puts in the place of a null, by where the field stands: `type` means another thing in every place. A
#: row for another value rests on this or on the managers.
_NULLS: dict[Path, Any] = {("spec", *k.split(".")): v for k, v in {
    "replicas": 1, "minReplicas": 1, "parallelism": 1, "suspend": False, "completionMode": "NonIndexed",
    "concurrencyPolicy": "Allow", "successfulJobsHistoryLimit": 3, "failedJobsHistoryLimit": 1,
    "volumeMode": "Filesystem", "type": "ClusterIP", "strategy.type": "RollingUpdate",
    "updateStrategy.type": "RollingUpdate",
}.items()}  # fmt: skip
_ROLLS = {"partition": 0, "maxSurge": 0, "maxUnavailable": 1}
_WITHIN = {
    **dict.fromkeys(("containers", "initContainers", "ephemeralContainers"), "container"), "ports": "port",
    **dict.fromkeys(("livenessProbe", "readinessProbe", "startupProbe"), "probe"), "volumeClaimTemplates": "template",
    "onPodConditions": "podCondition",
}  # fmt: skip
#: Flags that are left out when they are off, so that off and not there are the same. Others, such as
#: allowPrivilegeEscalation, tell the two apart.
_OFF = frozenset({"hostNetwork", "hostPID", "hostIPC", "stdin", "stdinOnce", "tty", "readOnly", "paused",
                  "publishNotReadyAddresses"})  # fmt: skip
#: Numbers that are left out when they are 0.
_ZERO = frozenset({"initialDelaySeconds", "hostPort", "minReadySeconds", "nodePort", "healthCheckNodePort"})
#: Maps of amounts.
_SIZES = frozenset({"limits", "requests", "hard", "overhead"})
#: Amounts that stand outside those. `value` is one only in the target of an autoscaler.
_AMOUNTS = frozenset({"sizeLimit", "divisor", "averageValue"})
#: Maps of a person's own words, in which an empty value is one.
_WORDS = frozenset({"labels", "annotations", "nodeSelector", "matchLabels", "selector"})
#: Maps that may be empty or not there. An empty one elsewhere can say something: `emptyDir: {}`.
_EMPTY = frozenset({"limits", "requests", "labels", "annotations", "nodeSelector", "resources", "metadata", "overhead",
                    "matchLabels", "volumeAttributes", "options"})  # fmt: skip


class NotMerged(Exception):
    """Why what the change makes of an object cannot be told."""


def _key(name: str, items: list[Any]) -> str | None:
    if name == "ports":
        return "containerPort" if any(isinstance(i, dict) and "containerPort" in i for i in items) else "port"
    return _KEYS.get(name)


def _directives(value: Any) -> None:
    """`$patch`, `$retainKeys` and the like say something else than what to merge."""
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).startswith("$"):
                raise NotMerged(f"the patch holds {str(k)[:40]}, which this does not follow")
            _directives(v)
    elif isinstance(value, list):
        for v in value:
            _directives(v)


def _by(key: str, items: Any, where: str) -> dict[Any, Obj]:
    out: dict[Any, Obj] = {}
    for i in items if isinstance(items, list) else []:
        k = i.get(key) if isinstance(i, dict) else None
        if not isinstance(k, str | int):
            raise NotMerged(f"an item of {where} has no {key}")
        if k in out:
            raise NotMerged(f"two items of {where} have the {key} {str(k)[:40]}, and how they are merged is not fixed")
        out[k] = i
    return out


def merge(was: Any, wants: Any, now: Any, name: str = "", *, applied: bool = True) -> Any:
    """The three-way merge of one value. ``was`` is what was applied last, ``wants`` the file or the patch and ``now``
    what is there. Without ``applied`` nothing is taken away for being left out: that is a strategic patch."""
    if isinstance(wants, dict):
        old, live = was if isinstance(was, dict) else {}, now if isinstance(now, dict) else {}
        out = dict(live)
        for k in old if applied else ():
            if k not in wants:
                out.pop(k, None)
        if name == "strategy" and applied and wants:
            out = {k: v for k, v in out.items() if k in wants}
        for k, v in wants.items():
            if v is None:
                out.pop(k, None)
            else:
                out[k] = merge(old.get(k), v, live.get(k), str(k), applied=applied)
        return out
    if isinstance(wants, list):
        key = _key(name, wants)
        if key is not None:
            olds, news = _by(key, was, name), _by(key, wants, name)
            lives = _by(key, now, name)
            made: dict[Any, Any] = {}
            for k, item in news.items():
                live_item = lives.get(k)
                if name in _RETAIN and applied and live_item is not None:
                    live_item = {f: v for f, v in live_item.items() if f in item}
                made[k] = merge(olds.get(k), item, live_item, applied=applied)
            kept = {k: i for k, i in lives.items() if k not in news and not (applied and k in olds)}
            return copy.deepcopy(_woven(kept, made, list(lives)))
        if name in _JOINED:
            held = now if isinstance(now, list) else []
            return [*wants, *[v for v in held if v not in wants and not (applied and v in (was or []))]]
    return copy.deepcopy(wants)


def _woven(kept: dict[Any, Any], made: dict[Any, Any], order: list[Any]) -> list[Any]:
    """The two lists as one, each in its own order: what only the cluster has goes before the first item that stood
    behind it (mergeSortedSlice in strategicpatch/patch.go). The order is part of a pod template."""
    at = {k: i for i, k in enumerate(order)}
    left, right, out = list(kept), list(made), []
    while left and right:
        if right[0] in at and at[left[0]] < at[right[0]]:
            out.append(kept[left.pop(0)])
        else:
            out.append(made[right.pop(0)])
    return [*out, *(kept[k] for k in left), *(made[k] for k in right)]


def json_merge(now: Any, wants: Any) -> Any:
    """RFC 7386, which knows no keys: a list takes the place of the list that was there."""
    if not isinstance(wants, dict):
        return copy.deepcopy(wants)
    out = dict(now) if isinstance(now, dict) else {}
    for k, v in wants.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = json_merge(out.get(k), v)
    return out


def _last(live: Obj) -> Obj:
    text = ((live.get("metadata") or {}).get("annotations") or {}).get(LAST)
    if text is None:
        return {}
    try:
        found = loads_bounded(text) if isinstance(text, str) else None
    except (ValueError, RecursionError):
        raise NotMerged("what was applied last cannot be read from its annotation") from None
    if not isinstance(found, dict):
        raise NotMerged("what was applied last cannot be read from its annotation")
    return found


def applied(live: Obj, file: Obj) -> Obj:
    """The object after a client-side `kubectl apply` of this file. What the server owns stays as it is."""
    out = merge(_last(live), {k: v for k, v in file.items() if k != "status"}, live)
    return _kept(live, out)


def patched(live: Obj, patch: Any, how: str) -> Obj:
    """The object after `kubectl patch`, by `strategic` or `merge`."""
    if not isinstance(patch, dict) or not isinstance(patch.get("metadata") or {}, dict):
        raise NotMerged("the patch is not an object")
    _directives(patch)
    body = {k: v for k, v in patch.items() if k != "status"}
    out = json_merge(live, body) if how == "merge" else merge({}, body, live, applied=False)
    return _kept(live, out)


@dataclass(frozen=True)
class Undone:
    """A field that has another value than the file gives it. ``meant`` is that the file has another value than it had
    at the last apply, so its author changes the field too; without it the file only says again what it said before."""

    path: Path
    now: Any  # None where it was taken out
    wants: Any
    meant: bool


def undone(live: Obj, file: Obj) -> tuple[list[Undone], list[Path]] | None:
    """What `kubectl apply` of this file takes back of the changes others made since the last one, and what it takes out
    because the file no longer names it. None when it is not known what was applied last: `apply` only compares the file
    with what is there, and says "configured" either way (G632)."""
    last, now = _last(live), _in_version_of(file, live)
    versions = [v for v in (last.get("apiVersion"), file.get("apiVersion"), now.get("apiVersion")) if v is not None]
    if not isinstance(last.get("spec"), dict) or [v for v in versions if v != versions[0]]:
        return None  # in another version a field can have another name
    walk = _walked(last, file, now)
    return walk.back, walk.out


def overwritten(live: Obj, file: Obj) -> list[Undone]:
    """What an apply sets to another value, when it is not known what was applied last."""
    return _walked(file, file, _in_version_of(file, live)).back


def _walked(last: Obj, file: Obj, live: Obj) -> _Walk:
    walk = _Walk()
    was, wants, now = _told(last), _told(file), _told(live)
    walk.maps(was["metadata"], wants["metadata"], now["metadata"], "metadata", "", ("metadata",))
    walk.maps(was["spec"], wants["spec"], now["spec"], "", "workload", ("spec",))
    return walk


def _told(o: Obj) -> Obj:
    """What a file can change: of the metadata only the labels and annotations."""
    meta, spec = o.get("metadata") or {}, o.get("spec") or {}
    if not isinstance(meta, dict) or not isinstance(spec, dict):
        raise NotMerged("its metadata or spec is not an object")
    return {"metadata": {k: v for k, v in meta.items() if k in {"labels", "annotations"} and v}, "spec": spec}


def _in_version_of(file: Obj, live: Obj) -> Obj:
    """An autoscaler that is read in v2, as the API server gives it to an apply of a file in v1. What v1 has no field
    for is in an annotation there, which the apply leaves alone."""
    spec = live.get("spec")
    if (file.get("apiVersion"), live.get("apiVersion")) != ("autoscaling/v1", "autoscaling/v2"):
        return live
    if not isinstance(spec, dict) or not isinstance(spec.get("metrics") or [], list):
        raise NotMerged("its metrics are not a list")
    out = {k: v for k, v in spec.items() if k in {"scaleTargetRef", "minReplicas", "maxReplicas"}}
    for m in spec.get("metrics") or []:
        held = m.get("resource") if isinstance(m, dict) and m.get("type") == "Resource" else None
        target = held.get("target") if isinstance(held, dict) and held.get("name") == "cpu" else None
        if isinstance(target, dict) and target.get("averageUtilization") is not None:
            out.setdefault("targetCPUUtilizationPercentage", target["averageUtilization"])
    return {**live, "apiVersion": "autoscaling/v1", "spec": out}


def _is_filled(at: Path, live: Any) -> bool:
    """Whether this is what the server makes of a null."""
    if len(at) > 1 and at[-2] in _SIZES:
        return _amount(live) == "0"
    if at == ("spec", "updateStrategy") and isinstance(live, dict) and live.get("type") == "RollingUpdate":
        return all(_ROLLS.get(f) == v for f, v in (live.get("rollingUpdate") or {}).items())
    return at in _NULLS and bool(_NULLS[at] == live)


class _Walk:
    """The file, what was applied last and what is there, side by side."""

    def __init__(self) -> None:
        self.back: list[Undone] = []
        self.out: list[Path] = []

    def maps(
        self, was: Obj, wants: Obj, now: Obj, name: str, within: str, path: Path, keyed: bool = True
    ) -> None:  # fmt: skip
        """``keyed`` is off inside a list that is replaced as one: nothing in it is merged by a key either."""
        within = "pod" if name == "spec" and "containers" in {*wants, *now} else within

        def same(k: str, a: Any, b: Any) -> bool:
            if k == "imagePullPolicy" and within == "container":  # what it is when it is left out goes by the image
                return bool((a or _pull(wants.get("image"))) == (b or _pull(wants.get("image"))))
            return bool(plain({k: a}, name, within) == plain({k: b}, name, within))

        self.out += [(*path, k) for k in was if k not in wants and not same(k, now.get(k), None)]
        for k, v in wants.items():
            old, live, at = was.get(k), now.get(k), (*path, k)
            if same(k, live, v) or (v is None and _is_filled(at, live)):
                continue
            if v is None:  # apply takes out what is there, and the server puts its own value in its place
                self.back += [Undone(at, live, None, False)] if old is None else []
                self.out += [at] if old is not None else []
                continue
            if old is None:
                if not same(k, live, None):  # the file adds what is there already, from somebody or from the server
                    self.back.append(Undone(at, live, v, True))
                continue
            inner = _WITHIN.get(k, "")
            if isinstance(v, dict) and isinstance(old, dict) and isinstance(live, dict):
                self.maps(old, v, live, k, inner, at, keyed)
            elif isinstance(v, list) and isinstance(old, list) and isinstance(live, list):
                if keyed and (key := _key(k, v)):
                    self.keyed(_by(key, old, k), _by(key, v, k), _by(key, live, k), k, inner, at)
                elif not keyed or k not in _JOINED:
                    self.whole(old, v, live, k, inner, at)
            elif not same(k, live, old):
                self.back.append(Undone(at, live, v, not same(k, old, v)))

    def keyed(self, olds: Obj, news: Obj, lives: Obj, name: str, within: str, path: Path) -> None:
        self.out += [(*path, i) for i in olds if i in lives and i not in news]
        for i, item in news.items():
            if i in olds and i in lives:
                self.maps(olds[i], item, lives[i], "", within, (*path, i))
            elif i in olds:
                same = plain({name: [olds[i]]}) == plain({name: [item]})
                self.back.append(Undone((*path, i), None, item, not same))

    def whole(self, old: list[Any], new: list[Any], live: list[Any], name: str, within: str, path: Path) -> None:
        """A list without a key is replaced as one, so an item that somebody added goes as well."""

        def said(items: list[Any]) -> list[Any]:
            return [plain(x, "", within) for x in items]

        was, wants, now = said(old), said(new), said(live)
        if now == was:
            return
        if len(was) == len(wants) == len(now):
            for i, (a, b, c) in enumerate(zip(was, wants, now, strict=True)):
                if c in (a, b):
                    continue
                before = len(self.back)
                if isinstance(a, dict) and isinstance(b, dict) and isinstance(c, dict):
                    self.maps(old[i], new[i], live[i], "", within, (*path, i), keyed=False)
                if len(self.back) == before:  # it only has more than the file
                    self.back.append(Undone((*path, i), live[i], new[i], a != b))
            return
        returned = [x for x in wants if x in was and x not in now]
        self.back.append(Undone(path, live, new, was != wants and not returned and len(now) <= len(was)))


def shown(path: Path) -> str:
    """`spec.template.spec.containers[web].image`: what stands behind a list is the key or the place of the item."""
    out, keyed = "", False
    for step in path:
        inside = keyed or isinstance(step, int)
        out += f"[{str(step)[:63]}]" if inside else f".{str(step)[:80]}"
        keyed = not inside and (step in _KEYS or step == "ports")
    return out.lstrip(".")


#: Kinds whose selector cannot be changed, so that whoever set it made the object.
_FIXED = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}


def _same_manager(a: Obj, b: Obj) -> bool:
    return bool(a["manager"] == b["manager"] and a.get("subresource") == b.get("subresource"))


class Setters:
    """Who set the fields of an object, by the managers the API server writes down."""

    def __init__(self, live: Obj) -> None:
        self.live_meta, self.kind = live.get("metadata") or {}, str(live.get("kind"))
        held = self.live_meta.get("managedFields")
        self.managers = [m for m in held if isinstance(m, dict) and m.get("subresource") != "status"
                         and isinstance(m.get("manager"), str)] if isinstance(held, list) else []  # fmt: skip
        self._by: dict[int, dict[str | int, Any]] = {}

    def _named(self, at: Obj) -> dict[str | int, Any]:
        """The items of a keyed list by what they are named with: `k:{"name":"web"}`."""
        if id(at) not in self._by:
            out: dict[str | int, Any] = {}
            for k, v in at.items():
                try:
                    key = loads_bounded(str(k)[2:]) if str(k).startswith("k:") else None
                except (ValueError, RecursionError):
                    key = None
                for name in key.values() if isinstance(key, dict) else ():
                    if isinstance(name, str | int):
                        out.setdefault(name, v)
            self._by[id(at)] = out
        return self._by[id(at)]

    def _holding(self, path: Path) -> list[Obj]:
        found = []
        for m in self.managers:
            at, keyed = m.get("fieldsV1"), False
            for step in path:
                if not isinstance(at, dict) or not at:
                    break  # all of it is this manager's
                at = self._named(at).get(step) if keyed else at.get(f"f:{step}")
                keyed = not keyed and (step in _KEYS or step == "ports")
            if isinstance(at, dict):
                found.append(m)
        return found

    def of(self, path: Path) -> str:
        """Somebody else than `kubectl apply`, and the last day they wrote anything, or ""."""
        found = [(str(m.get("time") or "")[:10], m["manager"]) for m in self._holding(path) if m["manager"] != APPLIES]
        if not found:
            return ""
        when, who = max(found)
        return f"{who[:80]}, last seen {when}" if re.fullmatch(r"\d{4}-\d\d-\d\d", when) else str(who[:80])

    def others(self, path: Path, than: str) -> list[str]:
        """Every other manager that holds the field."""
        return sorted({str(m["manager"])[:80] for m in self._holding(path) if m["manager"] != than})

    def maker(self) -> Obj | None:
        """The manager that made the object, or None when that cannot be told. The time of a manager is that of the last
        thing it did, so it is known only when that was to make it, when nobody else is there, or by a field that nobody
        can change afterwards."""
        made = self.live_meta.get("creationTimestamp")
        first = [m for m in self.managers if made is not None and m.get("time") == made and not m.get("subresource")]
        fixed = self._holding(("spec", "selector")) if self.kind in _FIXED else []
        for found in (first, fixed, self.managers):
            if len(found) == 1:
                return found[0]
        return None

    def anybody(self, path: Path) -> bool:
        return self._holding(path) != []

    def set_by(self, path: Path, maker: Obj) -> bool:
        """The same name with a subresource is another command: `kubectl scale` beside `kubectl apply --server-side`."""
        return [m for m in self._holding(path) if _same_manager(m, maker)] != []

    def came_with_apply(self, path: Path) -> bool:
        """Nobody but `kubectl apply` set it, so another value than the file's came in while it was applied."""
        found = self._holding(path)
        return bool(found) and not [m for m in found if m["manager"] != APPLIES]


def known_default(path: Path) -> bool:
    """Whether it is known what the server puts in the place of a null here."""
    return (
        path in {*_NULLS, ("spec", "strategy"), ("spec", "updateStrategy")}
        or path[-1] == "imagePullPolicy"
        or (len(path) > 1 and path[-2] in _SIZES)
    )


def keeps(o: Obj, path: Path) -> bool:
    """Whether the API has a field, by its own schema (v1.35). The server drops one it does not have."""
    from kube_noob.schemas.validate import schema_index

    group, _, version = str(o.get("apiVersion")).rpartition("/")
    index = schema_index()
    name = index.by_gvk.get((group, version, str(o.get("kind"))))
    at: Any = {"$ref": f"#/definitions/{name}"} if name else None
    for step in path:
        while isinstance(at, dict) and "$ref" in at:
            at = index.definitions.get(str(at["$ref"]).rpartition("/")[2])
        if not isinstance(at, dict):
            return True  # not known
        if at.get("type") == "array":
            at = at.get("items")
        elif "properties" in at:
            if step not in at["properties"]:
                return False
            at = at["properties"][step]
        else:
            at = at.get("additionalProperties")
    return True


def _kept(live: Obj, out: Obj) -> Obj:
    meta = dict(out.get("metadata") or {})
    for k in ("name", "namespace", "uid", "generation", "ownerReferences", "creationTimestamp"):
        if k in (live.get("metadata") or {}):
            meta[k] = live["metadata"][k]
    return {**out, "metadata": meta, **({"status": live["status"]} if "status" in live else {})}


# -- whether two values are the same to the API server ---------------------------------------------------------------


def plain(value: Any, name: str = "", within: str = "") -> Any:
    """A value without what is written differently and means the same to the API server. ``name`` is the field it is
    in, and ``within`` what kind of thing it is. Where this is in doubt the two stay different."""
    if isinstance(value, dict):
        if name in _SIZES:
            return {k: _amount(v) for k, v in value.items() if v is not None}
        if name in _WORDS and not any(isinstance(v, dict | list) for v in value.values()):
            return {k: v for k, v in value.items() if v is not None}
        if name == "spec" and "containers" in value:
            within = "pod"
        fills = _FILLED.get(within) or _FILLED.get(name) or {}
        out = {}
        for k, v in value.items():
            if (
                v is None
                or (v is False and k in _OFF)
                or (v == 0 and k in _ZERO)
                or (v in ("", []) and k != "storageClassName")
                or (v == 0 and within == "probe" and k in fills)
            ):
                continue
            amount = not isinstance(v, dict | list) and (k in _AMOUNTS or (k == "value" and name == "target"))
            made = (
                _amount(v)
                if amount
                else plain(v, str(k), _WITHIN.get(str(k), "claim" if within == "template" and k == "spec" else ""))
            )
            if (k in fills and made == fills[k]) or (made == {} and k in _EMPTY):
                continue
            out[k] = made
        if within == "template":  # a claim template is stored as an object of its own
            out = {k: v for k, v in out.items() if k in {"metadata", "spec"}}
        if within == "container" and out.get("imagePullPolicy") == _pull(out.get("image")):
            del out["imagePullPolicy"]
        if within == "pod" and out.get("serviceAccount") == out.get("serviceAccountName"):
            out.pop("serviceAccount", None)
        if name == "metadata":
            out.pop("creationTimestamp", None)
        return out
    if isinstance(value, list):
        return [plain(v, "", within) for v in value]
    return value


def _pull(image: Any) -> str:
    """The pull policy a container gets when it names none."""
    last = str(image).rpartition("/")[2]
    tag = "" if "@" in last else last.partition(":")[2] or "latest"
    return "Always" if tag == "latest" else "IfNotPresent"


def _amount(v: Any) -> str:
    try:
        return format(parse_quantity(v).normalize(), "f")
    except (ValueError, TypeError, ArithmeticError):
        return str(v)


def differences(before: Any, after: Any, path: Path = (), within: str = "") -> Iterator[tuple[Path, Any]]:
    """Where ``after`` says something else, with what it says; None where a field is gone. A list is one value."""
    if isinstance(before, dict) and isinstance(after, dict):
        name = str(path[-1]) if path else ""
        within = "pod" if name == "spec" and "containers" in {*before, *after} else within
        for k in sorted({*before, *after}, key=str):
            if plain({k: before.get(k)}, name, within) != plain({k: after.get(k)}, name, within):
                yield from differences(before.get(k), after.get(k), (*path, k), _WITHIN.get(str(k), ""))
    else:
        yield path, after


def digest(value: Any, path: Path, salt: str) -> str:
    """What stands for a value in a promise, which is kept on disk: enough to see it again, and nothing to read. Two
    values that mean the same have the same one. What is masked counts as masked, whatever is behind it."""
    name = str(path[-1]) if path else ""
    made = plain({name: value}, "spec" if "containers" in path else "", _within(path))
    return digest_of([salt, _blind(made)])[:32]


def _within(path: Path) -> str:
    """What kind of thing holds the last field of a path that starts in a spec."""
    if len(path) >= 2 and path[-2] == "spec" and path[0] == "template":
        return "pod"
    return "workload" if len(path) == 1 else _WITHIN.get(str(path[-2]), "")


def _blind(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _blind(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_blind(v) for v in value]
    return "***" if isinstance(value, str) and ("***" in value or "<redacted" in value) else value


def odd_key(value: Any) -> bool:
    """Whether a map has a key that is no text, which JSON and the API do not know."""
    if isinstance(value, dict):
        return any(not isinstance(k, str) or odd_key(v) for k, v in value.items())
    return isinstance(value, list) and any(map(odd_key, value))

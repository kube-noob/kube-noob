"""What `kubectl apply -f`, `kubectl patch` and `kubectl set image` turn an object into (G626).

`plan` follows a change from the object as it is to the object as it will be. This works out the second: the three-way
merge of `kubectl apply` (the file, what was applied last, what is there now) and the two patches kubectl merges on its
own. Lists are merged by the keys the Kubernetes API names for them (x-kubernetes-patch-merge-key in its OpenAPI
document, v1.35). A list without one is replaced as a whole, and in a merge patch every list is: that is how a patch
that adds one container takes the others out.
"""

from __future__ import annotations

import copy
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
}  # fmt: skip
_WITHIN = {
    **dict.fromkeys(("containers", "initContainers", "ephemeralContainers"), "container"), "ports": "port",
    **dict.fromkeys(("livenessProbe", "readinessProbe", "startupProbe"), "probe"), "volumeClaimTemplates": "template",
}  # fmt: skip
#: Flags that are left out when they are off, so that off and not there are the same. Others, such as
#: allowPrivilegeEscalation, tell the two apart.
_OFF = frozenset({"hostNetwork", "hostPID", "hostIPC", "stdin", "stdinOnce", "tty", "readOnly", "paused"})
#: Numbers that are left out when they are 0.
_ZERO = frozenset({"initialDelaySeconds", "hostPort", "minReadySeconds", "nodePort"})
#: Maps of a person's own words, in which an empty value is one.
_WORDS = frozenset({"labels", "annotations", "nodeSelector", "matchLabels", "selector"})
#: Maps that may be empty or not there. An empty one elsewhere can say something: `emptyDir: {}`.
_EMPTY = frozenset({"limits", "requests", "labels", "annotations", "nodeSelector", "resources", "metadata", "overhead"})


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
    """A field that somebody changed after the last apply. ``meant`` is that the file has another value than it had
    then, so its author changes the field too; without it the file only says again what it said before."""

    path: Path
    now: Any  # None where it was taken out
    wants: Any
    meant: bool


def undone(live: Obj, file: Obj) -> tuple[list[Undone], list[Path]] | None:
    """What `kubectl apply` of this file takes back of the changes others made since the last one, and what it takes out
    because the file no longer names it. None when it is not known what was applied last: `apply` only compares the file
    with what is there, and says "configured" either way (G632)."""
    last = _last(live)
    if not last or len({o.get("apiVersion") for o in (last, file, live) if o.get("apiVersion")}) > 1:
        return None  # in another version a field can have another name

    def told(o: Obj) -> Obj:
        """Of the metadata only the labels and annotations are a file's to change."""
        meta = {k: v for k, v in (o.get("metadata") or {}).items() if k in {"labels", "annotations"} and v}
        return {"metadata": meta, "spec": o.get("spec")}

    back: list[Undone] = []
    out: list[Path] = []
    _undone(told(last), told(file), told(live), "", "workload", (), back, out)
    return back, out


def _undone(
    was: Obj, wants: Obj, now: Obj, name: str, within: str, path: Path, back: list[Undone], out: list[Path]
) -> None:
    within = "pod" if name == "spec" and "containers" in {*wants, *now} else within

    def same(k: str, a: Any, b: Any) -> bool:
        return bool(plain({k: a}, name, within) == plain({k: b}, name, within))

    out += [(*path, k) for k in was if wants.get(k) is None and not same(k, now.get(k), None)]
    for k, v in wants.items():
        old, live = was.get(k), now.get(k)
        if v is None or old is None or same(k, live, v) or (live is None and not v):
            continue  # the file adds it, it is there, or the server leaves out what is off
        inner, at = _WITHIN.get(k, ""), (*path, k)
        if isinstance(v, dict) and isinstance(old, dict) and isinstance(live, dict):
            _undone(old, v, live, k, inner, at, back, out)
        elif isinstance(v, list) and isinstance(old, list) and isinstance(live, list) and (key := _key(k, v)):
            olds, lives, news = _by(key, old, k), _by(key, live, k), _by(key, v, k)
            out += [(*at, i) for i in olds if i in lives and i not in news]
            for i, item in news.items():
                if i in olds and i in lives:
                    _undone(olds[i], item, lives[i], "", inner, (*at, i), back, out)
                elif i in olds:
                    back.append(Undone((*at, i), None, item, not same(k, [olds[i]], [item])))
        elif not same(k, live, old):
            back.append(Undone(at, live, v, not same(k, old, v)))


def shown(path: Path) -> str:
    """`spec.template.spec.containers[web].image`: what stands behind a keyed list is the key of the item."""
    out, keyed = "", False
    for step in path:
        out += f"[{str(step)[:63]}]" if keyed else f".{str(step)[:80]}"
        keyed = not keyed and (step in _KEYS or step == "ports")
    return out.lstrip(".")


def setter(live: Obj, path: Path) -> str:
    """Who set a field last and when, by the managers the API server writes down, or "" when that is not there."""
    found = []
    for m in (live.get("metadata") or {}).get("managedFields") or []:
        if not isinstance(m, dict) or m.get("subresource") == "status" or m.get("manager") == APPLIES:
            continue
        at, keyed = m.get("fieldsV1"), False
        for step in path:
            if not isinstance(at, dict):
                break
            at = next((v for k, v in at.items() if _is_step(str(k), step, keyed)), None)
            keyed = not keyed and (step in _KEYS or step == "ports")
        if isinstance(at, dict):
            found.append((str(m.get("time") or ""), str(m.get("manager") or "")))
    if not found:
        return ""
    when, who = max(found)
    return f"{who[:80]} on {when[:10]}" if when else who[:80]


def _is_step(field: str, step: str | int, keyed: bool) -> bool:
    if not keyed:
        return field == f"f:{step}"
    try:
        key = loads_bounded(field.removeprefix("k:")) if field.startswith("k:") else None
    except (ValueError, RecursionError):
        return False
    return isinstance(key, dict) and step in key.values()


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
        if name in {"limits", "requests", "hard"}:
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
            ):
                continue
            made = plain(v, str(k), _WITHIN.get(str(k), "claim" if within == "template" and k == "spec" else ""))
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

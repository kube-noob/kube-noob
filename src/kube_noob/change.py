"""What `kubectl apply -f`, `kubectl patch` and `kubectl set image` turn an object into (G626).

`plan` follows a change from the object as it is to the object as it will be. This works out the second: the three-way
merge of `kubectl apply` (the file, what was applied last, what is there now) and the two patches kubectl merges on its
own. Lists are merged by the keys the Kubernetes API names for them (x-kubernetes-patch-merge-key in its OpenAPI
document, v1.35). A list without one is replaced as a whole, and in a merge patch every list is: that is how a patch
that adds one container takes the others out.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from typing import Any

from kube_noob.audit.quantity import parse_quantity

Obj = dict[str, Any]
Path = tuple[str | int, ...]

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
#: What the API server fills in when a pod template leaves it out, so that leaving it out changes nothing.
_FILLED: Obj = {
    "terminationGracePeriodSeconds": 30, "dnsPolicy": "ClusterFirst", "restartPolicy": "Always",
    "schedulerName": "default-scheduler", "terminationMessagePath": "/dev/termination-log",
    "terminationMessagePolicy": "File", "protocol": "TCP", "securityContext": {}, "resources": {},
    "creationTimestamp": None, "enableServiceLinks": True,
}  # fmt: skip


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
            made = []
            for k, item in news.items():
                live_item = lives.get(k)
                if name in _RETAIN and applied and live_item is not None:
                    live_item = {f: v for f, v in live_item.items() if f in item}
                made.append(merge(olds.get(k), item, live_item, applied=applied))
            kept = [i for k, i in lives.items() if k not in news and not (applied and k in olds)]
            # The API server keeps what the change does not name behind what it does, and order says nothing here.
            return made + copy.deepcopy(kept)
        if name in _JOINED:
            held = now if isinstance(now, list) else []
            return [*wants, *[v for v in held if v not in wants and not (applied and v in (was or []))]]
    return copy.deepcopy(wants)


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
        found = json.loads(text)
    except (TypeError, ValueError, RecursionError):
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
    if not isinstance(patch, dict):
        raise NotMerged("the patch is not an object")
    _directives(patch)
    body = {k: v for k, v in patch.items() if k != "status"}
    out = json_merge(live, body) if how == "merge" else merge({}, body, live, applied=False)
    return _kept(live, out)


def _kept(live: Obj, out: Obj) -> Obj:
    meta = dict(out.get("metadata") or {})
    for k in ("name", "namespace", "uid", "generation", "ownerReferences", "creationTimestamp"):
        if k in (live.get("metadata") or {}):
            meta[k] = live["metadata"][k]
    return {**out, "metadata": meta, **({"status": live["status"]} if "status" in live else {})}


# -- whether two values are the same to the API server ---------------------------------------------------------------


def plain(value: Any, name: str = "") -> Any:
    """A value without what is written differently and means the same."""
    if isinstance(value, dict):
        if name in {"limits", "requests"}:
            return {k: _amount(v) for k, v in value.items()}
        out = {k: plain(v, k) for k, v in value.items() if v is not None}
        return {k: v for k, v in out.items() if not (k in _FILLED and v == _FILLED[k]) and v not in ({}, [])}
    if isinstance(value, list):
        made = [plain(v) for v in value]
        key = _key(name, value)
        if key is None or not all(isinstance(m, dict) and key in m for m in made):
            return made
        # In which order named things stand matters to init containers and to env, where one may use another.
        return made if name in {"initContainers", "env"} else sorted(made, key=lambda m: str(m[key]))
    return value


def _amount(v: Any) -> str:
    try:
        return format(parse_quantity(v).normalize(), "f")
    except (ValueError, TypeError, ArithmeticError):
        return str(v)


def differences(before: Any, after: Any, path: Path = ()) -> Iterator[tuple[Path, Any]]:
    """Where ``after`` says something else, with what it says; None where a field is gone. A list is one value."""
    if isinstance(before, dict) and isinstance(after, dict):
        for k in sorted({*before, *after}, key=str):
            if plain({k: before.get(k)}) != plain({k: after.get(k)}):
                yield from differences(before.get(k), after.get(k), (*path, k))
    else:
        yield path, after

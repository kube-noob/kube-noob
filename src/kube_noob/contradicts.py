"""Settings of a pod that do not go together (G723).

A scanner names one field and the value it should have. The field next to it can make that value impossible, and then
one of two things happens. The API server refuses the object, so nothing changes: ``allowPrivilegeEscalation: false``
beside ``privileged: true``. Or it takes the object and no pod of it ever starts, which the kubelet says on the node and
nobody at the prompt: ``runAsNonRoot: true`` for a program that runs as root.

Read in pkg/apis/core/validation (ValidateSecurityContext, validateContainerResourceRequirements, ValidateVolumeMounts)
and pkg/kubelet/kuberuntime/security_context.go (verifyRunAsNonRoot) at v1.37, and held to an API server of that version
(``scripts/fixes_api_test.py``).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

from kube_noob.audit.quantity import parse_quantity

Obj = dict[str, Any]
_PARTS = ("initContainers", "containers", "ephemeralContainers")


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def boxes(spec: Any) -> Iterator[Obj]:
    for part in _PARTS:
        yield from (c for c in _list(_dict(spec).get(part)) if isinstance(c, dict))


def asked(spec: Any, box: Obj, field: str) -> Any:
    """What holds for this container: its own word, and the pod's where it has none."""
    own = _dict(box.get("securityContext")).get(field)
    return own if own is not None else _dict(_dict(spec).get("securityContext")).get(field)


def refused(spec: Any, claims: Sequence[str] = ()) -> list[str]:
    """Why the API server does not take a pod of this spec. ``claims`` are the volumes that a StatefulSet adds."""
    out = []
    volumes = {str(v.get("name")) for v in _list(_dict(spec).get("volumes")) if isinstance(v, dict)} | set(claims)
    for c in boxes(spec):
        who, own = f"container {c.get('name')}", _dict(c.get("securityContext"))
        if own.get("allowPrivilegeEscalation") is False:
            if own.get("privileged") is True:
                out.append(f"{who} sets allowPrivilegeEscalation to false and is privileged")
            # The API server compares the word, so SYS_ADMIN without the prefix gets through.
            if "CAP_SYS_ADMIN" in _list(_dict(own.get("capabilities")).get("add")):
                out.append(f"{who} sets allowPrivilegeEscalation to false and adds CAP_SYS_ADMIN")
        asks, most = (_dict(_dict(c.get("resources")).get(k)) for k in ("requests", "limits"))
        for what in sorted(map(str, asks)):
            whole = what.startswith("hugepages-") or ("/" in what and "kubernetes.io/" not in what)
            if what not in most:
                if whole:
                    out.append(f"{who} asks for {what} and sets no limit for it, which has to be the same")
                continue
            try:
                ask, limit = parse_quantity(asks[what]), parse_quantity(most[what])
            except (ValueError, TypeError, ArithmeticError):
                continue  # another rule says that it is no amount
            if ask > limit:
                out.append(f"{who} asks for more {what} ({asks[what]}) than its limit ({most[what]})")
            elif whole and ask != limit:
                out.append(
                    f"{who} asks for {asks[what]} of {what} and its limit is {most[what]}, which has to be the same"
                )
        for m in _list(c.get("volumeMounts")):
            if isinstance(m, dict) and isinstance(m.get("name"), str) and m["name"] not in volumes:
                out.append(f"{who} mounts a volume {m['name']} that the pod does not have")
    return out


def _runs_as(pods: Sequence[Obj], box: Obj) -> set[int | None]:
    """The user of this container's first process in the pods there are, as their nodes report it (Kubernetes 1.31 and
    later). None stands for a pod that does not say, or that runs another image or was told its user."""
    out: set[int | None] = set()
    for p in pods:
        spec, name = p.get("spec"), box.get("name")
        mine = next((c for c in boxes(spec) if c.get("name") == name), None)
        rows = [s for k in ("initContainerStatuses", "containerStatuses") for s in _list(_dict(p.get("status")).get(k))]
        said = next((s for s in rows if isinstance(s, dict) and s.get("name") == name), {})
        uid = _dict(_dict(said.get("user")).get("linux")).get("uid")
        same = mine is not None and mine.get("image") == box.get("image") and asked(spec, mine, "runAsUser") is None
        out.add(uid if same and isinstance(uid, int) and not isinstance(uid, bool) and uid >= 0 else None)
    return out


def user_of(pods: Sequence[Obj], box: Obj) -> int | None:
    """The user the image gives this container, when every pod that runs says the same one."""
    found = _runs_as(pods, box)
    return next(iter(found)) if len(found) == 1 else None


def _windows(spec: Any) -> bool:
    """A pod for Windows, where a user is a name and runAsUser says nothing."""
    return _dict(_dict(spec).get("os")).get("name") == "windows" or (
        _dict(_dict(spec).get("nodeSelector")).get("kubernetes.io/os") == "windows"
    )


def not_root(spec: Any, pods: Sequence[Obj] = ()) -> tuple[dict[str, str], dict[str, str]]:
    """Containers that ask for ``runAsNonRoot`` and never start, and those of which it is not known, each with why."""
    bad: dict[str, str] = {}
    open_: dict[str, str] = {}
    if _windows(spec):
        return bad, open_
    for c in boxes(spec):
        if asked(spec, c, "runAsNonRoot") is not True:
            continue
        name, user = str(c.get("name")), asked(spec, c, "runAsUser")
        who = f"container {name}"
        if isinstance(user, int) and not isinstance(user, bool):
            if user == 0:
                bad[name] = f"{who} asks for runAsNonRoot and for user 0"
            continue
        runs = user_of(pods, c)
        if runs == 0:
            bad[name] = f"{who} asks for runAsNonRoot, and its image runs as root: the pods there are say user 0"
        elif runs is None:
            open_[name] = f"{who} asks for runAsNonRoot and names no user, and which one its image has is not known"
        else:
            open_[name] = (
                f"{who} asks for runAsNonRoot and names no user. Its image runs as {runs}: a node takes that when the "
                f"image says the number and no name, and runAsUser: {runs} settles it"
            )
    return bad, open_


__all__ = ["asked", "boxes", "not_root", "refused", "user_of"]

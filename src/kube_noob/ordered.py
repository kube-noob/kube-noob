"""When a StatefulSet does nothing with a change, for `kube-noob plan` (G630).

With `podManagementPolicy: OrderedReady`, the default, the controller goes through the pods from the lowest ordinal and
stops at the first that is not ready (stateful_set_control.go, processReplica). It does so before it looks at an update
or at pods to remove. So a pod that crashes keeps its old template however often a better one is applied, and nobody is
told: `kubectl apply` says "configured" (kubernetes/kubernetes#67250). Deleting that pod by hand is what gets it going.

What holds it up is a fact of the moment. That it stays so is only said when the pod itself says that waiting does not
help; a pod that may be starting, waits for a node, or is being deleted leaves the answer not determined.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

Obj = dict[str, Any]

#: Why a container waits that no waiting ends. A pod that only starts slowly has another reason or none, and a first
#: failed pull (ErrImagePull) may be a registry that was away for a moment.
_FOR_GOOD = frozenset({
    "CrashLoopBackOff", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull", "CreateContainerConfigError",
    "CreateContainerError", "RunContainerError",
})  # fmt: skip


@dataclass(frozen=True)
class Stop:
    """The pod a controller waits for, why it is not ready, and whether that lasts."""

    pod: Obj
    why: str
    lasts: bool
    before: Obj | None = None  # a pod with a lower ordinal that is not ready either, and may be soon


def healthy(pod: Obj) -> bool:
    """Running and Ready, as the controller asks it. A pod that does not say is taken as healthy, and nobody stops."""
    status, conditions = pod.get("status") or {}, (pod.get("status") or {}).get("conditions")
    if (pod.get("metadata") or {}).get("deletionTimestamp") or status.get("phase") not in {None, "Running"}:
        return False
    if not isinstance(conditions, list):
        return True
    return any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)


def trouble(pod: Obj) -> str:
    """Why a pod that is not ready will not become ready by itself, or ""."""
    status = pod.get("status") or {}
    for field in ("initContainerStatuses", "containerStatuses"):
        for c in status.get(field) or []:
            reason = str((((c.get("state") or {}).get("waiting")) or {}).get("reason") or "")
            if reason in _FOR_GOOD:
                return reason
    return ""


def _stop(pod: Obj, on_dead_node: Callable[[Obj], bool]) -> Stop:
    status = pod.get("status") or {}
    if (pod.get("metadata") or {}).get("deletionTimestamp"):
        if on_dead_node(pod):
            return Stop(pod, "it is being deleted, and its node does not answer", True)
        return Stop(pod, "it is being deleted", False)
    if status.get("phase") in {"Failed", "Succeeded"}:
        return Stop(pod, f"it has {str(status['phase']).lower()}", False)
    why = trouble(pod)
    return Stop(pod, why or "its status gives no lasting reason", bool(why))


def in_order(workload: Obj) -> bool:
    return (workload.get("spec") or {}).get("podManagementPolicy") != "Parallel"


def first_ordinal(workload: Obj) -> int:
    return int(((workload.get("spec") or {}).get("ordinals") or {}).get("start") or 0)


def split(workload: Obj, pods: list[Obj], want: int, ordinal: Callable[[Obj], int]) -> tuple[list[Obj], list[Obj]]:
    """The pods that stay with this many replicas, lowest first, and those that go, highest first."""
    start = first_ordinal(workload)
    stay = sorted((p for p in pods if start <= ordinal(p) < start + want), key=ordinal)
    go = sorted((p for p in pods if not start <= ordinal(p) < start + want), key=ordinal, reverse=True)
    return stay, go


def among_those_that_stay(stay: list[Obj], on_dead_node: Callable[[Obj], bool]) -> Stop | None:
    """What the controller waits for before it does anything else: one that lasts, if there is one."""
    stops = [_stop(p, on_dead_node) for p in stay if not healthy(p)]
    found = next((s for s in stops if s.lasts), stops[0] if stops else None)
    if found is None or found is stops[0]:
        return found
    return Stop(found.pod, found.why, found.lasts, stops[0].pod)


def among_those_that_go(go: list[Obj], on_dead_node: Callable[[Obj], bool]) -> tuple[list[Obj], Stop | None]:
    """The pods that are removed, highest first, and what the controller waits for before it removes the next. Of those
    that are not healthy only the lowest may go; any other holds it up, one that has failed included."""
    sick = [p for p in go if not healthy(p)]
    gone: list[Obj] = []
    for p in go:
        deleting = (p.get("metadata") or {}).get("deletionTimestamp")
        if deleting or (sick and p is not sick[-1] and p in sick):
            stop = _stop(p, on_dead_node)
            # It is the lowest one itself once those below it are ready, and then it goes. So it stays in the way only
            # as long as the lowest does. One that failed is one too many here, and nothing makes it again.
            failed = not deleting and (p.get("status") or {}).get("phase") in {"Failed", "Succeeded"}
            below = p is sick[-1] or _stop(sick[-1], on_dead_node).lasts
            return gone, Stop(p, stop.why, (stop.lasts or failed) and below)
        gone.append(p)
    return gone, None

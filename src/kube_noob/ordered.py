"""When a StatefulSet does nothing with a change, for `kube-noob plan` (G630).

With `podManagementPolicy: OrderedReady`, the default, the controller goes through the pods from the lowest ordinal and
stops at the first that is not ready (stateful_set_control.go, processReplica). It does so before it looks at an update
or at pods to remove. So a pod that crashes keeps its old template however often a better one is applied, and nobody is
told: `kubectl apply` says "configured" (kubernetes/kubernetes#67250). Deleting that pod by hand is what gets it going.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

Obj = dict[str, Any]

#: Why a container waits that no waiting ends. A pod that only starts slowly has another reason or none.
_FOR_GOOD = frozenset({
    "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "InvalidImageName", "ErrImageNeverPull",
    "CreateContainerConfigError", "CreateContainerError", "RunContainerError",
})  # fmt: skip
#: Between two crashes a container runs for a moment and says nothing of them but this.
_CRASHES = 3


def trouble(pod: Obj) -> str:
    """Why a pod that is not ready will not become ready by itself, or ""."""
    status = pod.get("status") or {}
    for field in ("initContainerStatuses", "containerStatuses"):
        for c in status.get(field) or []:
            reason = str((((c.get("state") or {}).get("waiting")) or {}).get("reason") or "")
            if reason in _FOR_GOOD:
                return reason
            if (c.get("restartCount") or 0) >= _CRASHES and c.get("ready") is False:
                return f"{c['restartCount']} restarts"
    for c in status.get("conditions") or []:
        if c.get("type") == "PodScheduled" and c.get("status") == "False" and c.get("reason") == "Unschedulable":
            return "Unschedulable"
    return ""


def in_order(workload: Obj) -> bool:
    return (workload.get("spec") or {}).get("podManagementPolicy") != "Parallel"


def split(workload: Obj, pods: list[Obj], want: int, ordinal: Callable[[Obj], int]) -> tuple[list[Obj], list[Obj]]:
    """The pods that stay with this many replicas, lowest first, and those that go, highest first."""
    start = ((workload.get("spec") or {}).get("ordinals") or {}).get("start") or 0
    stay = sorted((p for p in pods if start <= ordinal(p) < start + want), key=ordinal)
    go = sorted((p for p in pods if not start <= ordinal(p) < start + want), key=ordinal, reverse=True)
    return stay, go

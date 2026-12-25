"""Which node to patch first (G640): of the nodes something was found on, the ones an attacker gets to first.

A hole in a kubelet or a runtime is used from a pod on that node. So the order asks, one after the other:

1. can somebody outside reach a pod on the node: from the internet, or on an address of the network the nodes are in;
2. how bad is the worst thing found;
3. is it a control-plane node, which holds the whole cluster;
4. does a pod on it use the very thing one of its holes takes;
5. how many of its pods can be reached, then how many already have a way out of their container.

It is an order and not a score, and every number behind it is printed. It reads the pods the files place on a node,
and the Services, Ingresses, Routes and Gateways that lead to them, with the reader `posture reach` uses.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.yamlio import Document

Obj = dict[str, Any]
#: Everything but the pods and what leads to them. A pod's owner in the files would make the reader skip the pod.
_LEFT_OUT = (ap.WORKLOAD_KINDS - {"Pod"}) | {
    "ServiceAccount",
    "Role",
    "RoleBinding",
    "ClusterRole",
    "ClusterRoleBinding",
    "SecurityContextConstraints",
    "Node",
    "Secret",
    "ConfigMap",
}
_INTERNET, _NETWORK, _NONE = 0, 1, 2
_FROM = {
    _INTERNET: "reachable from the internet",
    _NETWORK: "reachable from the nodes' network",
    _NONE: "no way in from outside seen",
}
_CONTROL = ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master")


@dataclass
class _On:
    pods: int = 0
    reached: dict[int, list[str]] = field(default_factory=lambda: defaultdict(list))
    #: Pods that already have a way out: privileged, a host path, a host namespace, a dangerous capability
    open: list[str] = field(default_factory=list)


def _host_ports(spec: Obj) -> bool:
    held = [c for k in ("containers", "initContainers") for c in ap._list(spec.get(k)) if isinstance(c, dict)]
    ports = [p for c in held for p in ap._list(c.get("ports")) if isinstance(p, dict)]
    return any(p.get("hostPort") for p in ports) or (spec.get("hostNetwork") is True and bool(ports))


def _runs(o: Any) -> bool:
    phase = ap._get(o, "status", "phase")
    return isinstance(o, dict) and o.get("kind") == "Pod" and phase not in ("Succeeded", "Failed")


def _pods(files: Sequence[tuple[str, Sequence[Document]]]) -> tuple[dict[str, _On], list[str]]:
    """(what is on each node, why the picture is not whole)."""
    held = [d.data for _, docs in files for d in docs if isinstance(d.data, dict)]
    kept = [o for o in held if str(o.get("kind")) not in _LEFT_OUT and (o.get("kind") != "Pod" or _runs(o))]
    pods = [o for o in kept if o.get("kind") == "Pod" and ap._get(o, "spec", "nodeName")]
    if not pods:
        return {}, []
    inv = ap.Inventory.from_documents(kept)
    placed: dict[str, set[str]] = defaultdict(set)
    ports: dict[str, bool] = {}
    for o in pods:
        placed[ap._ref(o)].add(str(ap._get(o, "spec", "nodeName")))
        ports[ap._ref(o)] = ports.get(ap._ref(o), False) or _host_ports(ap._get(o, "spec") or {})
    found: dict[str, _On] = defaultdict(_On)
    seen: set[str] = set()
    for reach in ap.workload_reach(inv).values():
        ref = reach.object
        if ref not in placed or ref in seen:
            continue
        seen.add(ref)
        entry = reach.exposure
        far = _NONE if entry is None else _INTERNET if "internet" in entry.exposure else _NETWORK
        if far == _NONE and ports[ref]:
            far = _NETWORK
        for node in placed[ref]:
            on = found[node]
            on.pods += 1
            if far != _NONE:
                on.reached[far].append(ref.removeprefix("Pod/"))
            if reach.node:
                on.open.append(ref.removeprefix("Pod/"))
    unseen = []
    if not any(o.get("kind") == "Service" for o in kept):
        unseen.append("the files hold no Service, so which pods can be reached from outside is not known")
    if inv.unmodelled:
        unseen.append(f"{len(inv.unmodelled)} object(s) that route traffic are of a kind this does not read")
    if missed := len(set(placed) - seen):
        unseen.append(f"{missed} pod(s) could not be read")
    return dict(found), unseen


def rank(
    files: Sequence[tuple[str, Sequence[Document]]],
    worst: dict[str, tuple[int, str, bool]],
    labels: Mapping[str, Iterable[str]],
    in_use: Mapping[str, Collection[str]] | None = None,
) -> tuple[list[Obj], list[str]]:
    """``worst`` is node -> (the order of its worst severity, that severity, whether it is settled). The rows are in
    the order to patch in; empty when the files hold no pod. ``in_use``: the holes of a node whose way in a pod
    there uses."""
    in_use = in_use or {}
    on, unseen = _pods(files)
    if not on or not worst:
        return [], []
    rows = []
    for node, (order, severity, settled) in worst.items():
        at = on.get(node, _On())
        far = min(at.reached, default=_NONE)
        control = any(x in _CONTROL for x in labels.get(node, ()))
        reached = [p for k in (_INTERNET, _NETWORK) for p in sorted(at.reached.get(k, ()))]
        key = (far, order, not settled, not control, node not in in_use, -len(reached), -len(at.open), node)
        rows.append(
            (
                key,
                {
                    "node": node,
                    "reachable": _FROM[far] if at.pods else "no pod of it is in the files",
                    "worst": severity,
                    "settled": settled,
                    "inUse": sorted(in_use.get(node, ())),
                    "controlPlane": control,
                    "podsReached": len(reached),
                    "podsWithAWayOut": len(at.open),
                    "pods": at.pods,
                    "reachedPods": reached[:5],
                },
            )
        )
    if empty := sorted(n for n in worst if n not in on):
        shown = ", ".join(empty[:3]) + (" and more" if len(empty) > 3 else "")
        unseen.append(f"no pod on {shown} is in the files, so its place in the order rests on the finding alone")
    return [row for _, row in sorted(rows, key=lambda x: x[0])], unseen

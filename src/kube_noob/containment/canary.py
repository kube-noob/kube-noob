"""A sensor's coverage, witnessed by a canary through the sensor's own pipeline (G513).

A sensor file with no alert in it says nothing about whether the sensor ran on a reviewed pod's node at all. The
positive control is a no-op with a nonce in its command line, run once in a pod on each node: `posture tripwires
--canary NONCE` writes the Falco rule that names it (Tetragon exports every exec and needs no policy) and prints the
commands, and `posture contain --canary NONCE` looks for it in `--sensor-events`.

What holds it up:

- A canary is never an alert against a workload, and never improves a verdict: it only removes a reason this module
  would otherwise add.
- `--canary` given and no canary of that nonce in the output leaves the report undetermined. A node that runs a
  reviewed pod and shows none, while another does, leaves that node's workloads undetermined on RC-1. A workload the
  input names no node for is listed, and leaves the report undetermined.
- A canary of another nonce, one from before `--collected-at`, one whose time cannot be read when a collection time
  was given, and one that names no pod do not count: an old file replayed must not witness today's sensor.
- A node is the one the exported Pod names (`spec.nodeName`) for the pod the canary ran in; the sensor's own name for
  its host is used only for a pod the input does not hold.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.containment import runtime
from kube_noob.containment.sensors import CANARY_MARK, CANARY_RULE, MAX_LISTED, NONCE, SensorLog
from kube_noob.errors import ConfigError

_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?\Z")
NOTE = "a canary shows that the sensor saw one process on that node at that time, and nothing more"
TETRAGON = (
    "Tetragon needs no TracingPolicy for the canary: it exports a process_exec event for every exec, and the canary is "
    "read from that event's arguments. It witnesses Tetragon's agent and its export on the node, not that any "
    "TracingPolicy of yours is loaded"
)


def check(nonce: str) -> str:
    """The nonce, or ConfigError: it is written into a rule's condition and a command line."""
    if not NONCE.match(nonce):
        raise ConfigError("a canary's nonce is 8 to 32 lowercase letters and digits, such as 7f3k9q2m4x1b")
    return nonce


def auto(input_digest: str) -> str:
    """A nonce from the input's digest: the same manifests give the same nonce, so the rules file stays the same
    bytes. It is not fresh: give `posture contain` `--collected-at` with it, or a nonce of your own."""
    return hashlib.sha256(f"{CANARY_RULE}{input_digest}".encode()).hexdigest()[:16]


def rule_name(nonce: str) -> str:
    return f"{CANARY_RULE}{nonce}"


def condition(nonce: str) -> str:
    """A process spawned in a container whose command line carries the canary's token."""
    return (
        "evt.type in (execve, execveat) and evt.dir = < and container.id != host and "
        f'proc.cmdline contains "{CANARY_MARK}{nonce}"'
    )


def command(ns: str, pod: str, nonce: str) -> str:
    """The no-op that fires it: `:` does nothing with its argument, so the command changes nothing in the pod."""
    return f"kubectl exec -n {ns} {pod} -- sh -c ': {CANARY_MARK}{nonce}'"


def _owners(
    obj: dict[str, Any], w: runtime._Workloads, by_ref: dict[str, Any], controllers: runtime._Workloads
) -> set[str]:
    """The workloads in the input a Pod belongs to, by its ownerReferences; a controller the input does not hold is
    replaced by the workload whose generated pod names this one's is (a ReplicaSet nobody exported)."""
    from kube_noob.containment import tripwires

    ns = ap._ns(obj)
    out: set[str] = set()
    todo, seen = [obj], {id(obj)}
    while todo:
        current = todo.pop()
        meta = current.get("metadata")
        owners = meta.get("ownerReferences") if isinstance(meta, dict) else None
        for owner in owners if isinstance(owners, list) else []:
            if not isinstance(owner, dict):
                continue
            held = w.by_kind_ns_name.get((owner.get("kind"), ns, str(owner.get("name"))), [])
            for ref in held:
                out.add(ref)
                above = by_ref[ref].obj
                if id(above) not in seen:
                    seen.add(id(above))
                    todo.append(above)
            if not held:
                name = ap._name(obj)
                out.update(r for r in controllers.of_pod(ns, name) if tripwires.names_pod(r, ns, name))
    return out


def placement(named: list[tuple[str, Any]]) -> tuple[dict[str, set[str]], dict[tuple[str, str], str]]:
    """workload -> the nodes its exported Pods run on, and (namespace, pod) -> node, from `spec.nodeName`."""
    w = runtime._Workloads(named)
    controllers = runtime._Workloads([(ref, site) for ref, site in named if site.obj.get("kind") != "Pod"])
    by_ref = dict(named)
    nodes: dict[str, set[str]] = {ref: set() for ref, _ in named}
    pods: dict[tuple[str, str], str] = {}
    for ref, site in named:
        if site.obj.get("kind") != "Pod":
            continue
        node = site.spec.get("nodeName")
        if not isinstance(node, str) or not node.strip():
            continue
        pods[(ap._ns(site.obj), ap._name(site.obj))] = node
        nodes[ref].add(node)
        for owner in _owners(site.obj, w, by_ref, controllers):
            nodes[owner].add(node)
    return nodes, pods


def plan(named: list[tuple[str, Any]], nonce: str) -> dict[str, Any]:
    """The canary rule and, for each node a reviewed pod runs on, the command that fires it in one pod there."""
    nodes, pods = placement(named)
    fire: dict[str, tuple[str, str]] = {}
    unwritten: list[str] = []
    for (ns, pod), node in sorted(pods.items()):
        if not (_NAME.match(ns) and _NAME.match(pod) and _NAME.match(node)):
            unwritten.append(f"{ns}/{pod}")
        elif node not in fire:
            fire[node] = (ns, pod)
    return {
        "nonce": nonce,
        "rule": rule_name(nonce),
        "condition": condition(nonce),
        "tetragon": TETRAGON,
        "fire": [
            {"node": node, "pod": f"{ns}/{pod}", "command": command(ns, pod, nonce)}
            for node, (ns, pod) in sorted(fire.items())
        ],
        # A name that is not a plain Kubernetes name is never written into a command.
        "notWritten": unwritten[:MAX_LISTED],
        "nodeUnknown": sorted(ref for ref, on in nodes.items() if not on)[:MAX_LISTED],
        "note": NOTE,
    }


def witness(
    log: SensorLog, named: list[tuple[str, Any]], merged: dict[str, Any], nonce: str, since: datetime | None
) -> tuple[dict[str, Any], list[str]]:
    """The report's `sensors.canary`, and the reasons it leaves the report undetermined. A workload on a node that
    showed no canary, while another node did, gets a path not followed on RC-1."""
    nodes, pods = placement(named)
    seen: list[dict[str, str]] = []
    skipped = {"otherNonce": 0, "beforeCollection": 0, "noTime": 0, "noPod": 0, "noNode": 0}
    witnessed: set[str] = set()
    for c in log.canaries:
        when = runtime._time(c.at)
        node = pods.get((c.ns, c.pod)) or c.node
        if c.nonce != nonce:
            skipped["otherNonce"] += 1
        elif not (c.ns and c.pod):
            skipped["noPod"] += 1
        elif since is not None and when is None:
            skipped["noTime"] += 1
        elif since is not None and when is not None and when < since:
            skipped["beforeCollection"] += 1
        elif not node:
            skipped["noNode"] += 1
        else:
            witnessed.add(node)
            seen.append({"node": node, "pod": f"{c.ns}/{c.pod}", "at": c.at, "sensor": c.sensor})
    required = {n for on in nodes.values() for n in on}
    without = sorted(required - witnessed)
    unknown = sorted(ref for ref, on in nodes.items() if not on)
    exposed = sorted(ref for ref, on in nodes.items() if on - witnessed)
    reasons: list[str] = []
    if not seen:
        dropped = sum(skipped.values())
        reasons.append(
            f"the sensor output holds no canary {nonce}, so whether the sensor saw anything cannot be told"
            + (
                f" ({dropped} canary event(s) did not count: another nonce, a time before the collection or none, "
                "or no pod or node named)"
                if dropped
                else ""
            )
        )
    else:
        for ref in exposed:
            for node in sorted(nodes[ref] - witnessed):
                merged.setdefault(ref, {}).setdefault("RC-1", ([], []))[1].append(
                    f"the sensor showed no canary on node {node}"
                )
    if unknown:
        reasons.append(
            f"{len(unknown)} workload(s) run on a node the input does not name ({', '.join(unknown[:3])}"
            f"{', ...' if len(unknown) > 3 else ''}), so no canary can be placed beside them: export the Pods with "
            "their status"
        )
    seen.sort(key=lambda s: (s["node"], s["pod"], s["at"], s["sensor"]))
    return (
        {
            "nonce": nonce,
            "seen": seen[:MAX_LISTED],
            "seenWithheld": max(0, len(seen) - MAX_LISTED),
            "nodesSeen": sorted(witnessed)[:MAX_LISTED],
            "nodesWithout": without[:MAX_LISTED],
            "workloadsOnNodesWithout": exposed[:MAX_LISTED],
            "nodeUnknown": unknown[:MAX_LISTED],
            "notCounted": skipped,
        },
        reasons,
    )

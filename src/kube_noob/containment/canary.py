"""A sensor's coverage, witnessed by a canary through the sensor's own pipeline (G513).

A sensor file with no alert in it says nothing about whether the sensor ran on a reviewed pod's node at all. The
positive control is a no-op with a nonce in its command line, run once in a pod on each node: `posture tripwires
--canary NONCE` writes the Falco rule that names it (Tetragon exports every exec and needs no policy) and prints the
commands, and `posture contain --canary NONCE --collected-at TIME` looks for it in `--sensor-events`.

What holds it up:

- A canary is never an alert against a workload, and never improves a verdict: it only removes a reason this module
  would otherwise add.
- `--canary` given and no canary of that nonce in the output leaves the report undetermined. A node that runs a
  reviewed pod and shows none, while another does, leaves that node's workloads undetermined on RC-1.
- A node is witnessed per runtime class: a pod under gVisor or Kata is seen through another path than a runc pod on
  the same node, so a runc pod's canary says nothing about it (rt20 M1).
- A canary counts only from a pod the input holds, on the node the export gives that pod, and only when the sensor
  names the same node: a pod's name reused elsewhere, or a host the input cannot place, witnesses nothing (rt20 M2).
- A canary of another nonce, one from before the collection time, and one whose time cannot be read do not count.
  The collection time is required: without it an old file replayed would witness today's sensor (rt20 H2).
- A controller with fewer exported Pods than it runs is not placed by the ones that were exported (rt20 H3); one whose
  node nobody names is listed, and both leave the report undetermined. A workload that runs no pod (a CronJob between
  runs, zero replicas) is listed and holds nothing up: nothing runs for a sensor to see (rt20 M4).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import parse_qs

from kube_noob import attack_paths as ap
from kube_noob.containment import runtime
from kube_noob.containment.sensors import CANARY_MARK, CANARY_RULE, MAX_LISTED, NONCE, SHELL_PATHS, SensorLog
from kube_noob.errors import ConfigError

_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?\Z")
NOTE = "a canary shows that the sensor saw one process on that node at that time, and nothing more"
TETRAGON = (
    "Tetragon needs no TracingPolicy for the canary: it exports a process_exec event for every exec, and the canary is "
    "read from that event's arguments. It witnesses Tetragon's agent and its export on the node, not that any "
    "TracingPolicy of yours is loaded"
)
NEEDS = (
    "each command needs the `create` verb on `pods/exec` in that namespace and a shell at /bin/sh in the container; "
    "where the first pod has none, use one of the others listed for the node"
)
#: How many pods are offered per node: an image may ship no shell, and nothing in a manifest says which do.
CANDIDATES = 3
#: Kinds whose pod count the API defaults to one when the manifest does not say.
_REPLICATED = frozenset({"Deployment", "ReplicaSet", "StatefulSet", "ReplicationController", "DeploymentConfig"})
_FINISHED = frozenset({"Succeeded", "Failed"})


def check(nonce: str) -> str:
    """The nonce, or ConfigError: it is written into a rule's condition and a command line."""
    if not NONCE.match(nonce):
        raise ConfigError("a canary's nonce is 8 to 32 lowercase letters and digits, such as 7f3k9q2m4x1b")
    return nonce


def auto(input_digest: str) -> str:
    """A nonce from the input's digest: the same manifests give the same nonce, so the rules file stays the same
    bytes. It is not fresh, which is why the reader refuses a canary without a collection time."""
    return hashlib.sha256(f"{CANARY_RULE}{input_digest}".encode()).hexdigest()[:16]


def rule_name(nonce: str) -> str:
    return f"{CANARY_RULE}{nonce}"


def condition(nonce: str) -> str:
    """Exactly the no-op and nothing that could carry a payload under it (rt20 H1): a process named `sh` whose
    arguments are the no-op, whose executable is a shell the image shipped (one of the usual paths, and not a file
    written into the container's upper layer at run time), with nothing in its environment that makes a shell run
    something first. Any other exec falls through to the rules below and to Falco's own. No `evt.dir`: an enter event
    carries the caller's name and arguments, never these."""
    paths = ", ".join(SHELL_PATHS)
    return (
        "evt.type in (execve, execveat) and container.id != host and "
        f'proc.name = "sh" and proc.args = "-c : {CANARY_MARK}{nonce}" and '
        f"proc.exepath in ({paths}) and proc.is_exe_upper_layer = false and "
        'not (proc.env contains "LD_PRELOAD=" or proc.env contains "LD_AUDIT=" or proc.env contains "BASH_ENV=" '
        'or proc.env contains "BASH_FUNC_")'
    )


def command(ns: str, pod: str, container: str, nonce: str) -> str:
    """The no-op that fires it: `:` does nothing with its argument, so the command changes nothing in the pod."""
    return f"kubectl exec -n {ns} {pod} -c {container} -- sh -c ': {CANARY_MARK}{nonce}'"


def is_exec(event: runtime.Event, nonce: str) -> bool:
    """Whether an audit event is the canary's own `kubectl exec`: a pods/exec whose command is the no-op, whole. The
    API server writes the command into the request's URI, so nothing else can be run under it (rt20 M3)."""
    if event.group or event.resource != "pods" or event.sub != "exec":
        return False
    asked = parse_qs(event.uri.partition("?")[2], keep_blank_values=True).get("command", [])
    return asked == ["sh", "-c", f": {CANARY_MARK}{nonce}"]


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


def _number(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _desired(obj: dict[str, Any]) -> int | None:
    """How many pods a controller runs, from what it says of itself; None when it does not say."""
    kind = obj.get("kind")
    spec, status = obj.get("spec"), obj.get("status")
    spec = spec if isinstance(spec, dict) else {}
    exported = isinstance(status, dict)
    status = status if isinstance(status, dict) else {}
    if kind in _REPLICATED:
        if "replicas" in spec and _number(spec.get("replicas")) is None:
            return None  # a count nobody can read is not the default
        counts = [n for n in (_number(spec.get("replicas")), _number(status.get("replicas"))) if n is not None]
        return max(counts) if counts else 1
    if kind == "DaemonSet":
        return _number(status.get("desiredNumberScheduled"))
    if kind == "Job":
        return (_number(status.get("active")) or 0) if exported else None
    if kind == "CronJob":
        active = status.get("active")
        if isinstance(active, list):
            return len(active)
        return 0 if exported and active is None else None
    return None


@dataclass
class Placement:
    #: workload -> the (node, runtimeClassName) its exported, running Pods are on.
    keys: dict[str, set[tuple[str, str]]] = field(default_factory=dict)
    #: (namespace, pod) -> (node, runtimeClassName, first container).
    pods: dict[tuple[str, str], tuple[str, str, str]] = field(default_factory=dict)
    #: Workloads with no pod that names a node.
    unknown: list[str] = field(default_factory=list)
    #: Controllers that run more pods than the input exports, or whose count cannot be read: (ref, wanted, exported).
    short: list[tuple[str, int | None, int]] = field(default_factory=list)
    #: Workloads that run no pod.
    idle: list[str] = field(default_factory=list)


def shown(key: tuple[str, str]) -> str:
    """A node as the report names it: with its runtime class when the pod runs under one."""
    node, runtime_class = key
    return f"{node} (runtimeClassName {runtime_class})" if runtime_class else node


def placement(named: list[tuple[str, Any]]) -> Placement:
    """Where each workload's pods run, from exported Pods' `spec.nodeName`, and which workloads that does not place."""
    w = runtime._Workloads(named)
    controllers = runtime._Workloads([(ref, site) for ref, site in named if site.obj.get("kind") != "Pod"])
    by_ref = dict(named)
    out = Placement(keys={ref: set() for ref, _ in named})
    live: dict[str, int] = {}
    finished: set[str] = set()
    for ref, site in named:
        if site.obj.get("kind") != "Pod":
            continue
        status = site.obj.get("status")
        if isinstance(status, dict) and status.get("phase") in _FINISHED:
            finished.add(ref)
            continue
        owners = _owners(site.obj, w, by_ref, controllers)
        for owner in owners:
            live[owner] = live.get(owner, 0) + 1
        node, runtime_class = site.spec.get("nodeName"), site.spec.get("runtimeClassName")
        if not isinstance(node, str) or not node.strip():
            continue
        key = (node, runtime_class if isinstance(runtime_class, str) else "")
        first = (site.spec.get("containers") or [{}])[0]
        container = str(first.get("name", "")) if isinstance(first, dict) else ""
        out.pods[(ap._ns(site.obj), ap._name(site.obj))] = (*key, container)
        for placed in (ref, *owners):
            out.keys[placed].add(key)
    for ref, site in sorted(named, key=lambda rs: rs[0]):
        if site.obj.get("kind") == "Pod":
            if ref in finished:
                out.idle.append(ref)
            elif not out.keys[ref]:
                out.unknown.append(ref)
            continue
        wanted, have = _desired(site.obj), live.get(ref, 0)
        if wanted == 0 and have == 0:
            out.idle.append(ref)
        elif not out.keys[ref]:
            out.unknown.append(ref)  # no pod exported, or none of them on a node yet
        elif wanted is None or have < wanted:
            out.short.append((ref, wanted, have))
    return out


def plan(named: list[tuple[str, Any]], nonce: str) -> dict[str, Any]:
    """The canary rule and, for each node (and runtime class) a reviewed pod runs on, the command that fires it."""
    placed = placement(named)
    offered: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    unwritten: list[str] = []
    for (ns, pod), (node, runtime_class, container) in sorted(placed.pods.items()):
        names = [ns, pod, node, container, *([runtime_class] if runtime_class else [])]
        if [n for n in names if not _NAME.match(n)]:
            unwritten.append(f"{ns}/{pod}")  # never written into a command
            continue
        offered.setdefault((node, runtime_class), []).append((ns, pod, container))
    fire = []
    for key, pods in sorted(offered.items()):
        commands = [command(ns, pod, container, nonce) for ns, pod, container in pods[:CANDIDATES]]
        fire.append(
            {
                "node": key[0],
                "runtimeClassName": key[1],
                "pod": f"{pods[0][0]}/{pods[0][1]}",
                "command": commands[0],
                "alternatives": commands[1:],
            }
        )
    unknown = sorted({*placed.unknown, *(ref for ref, _, _ in placed.short)})
    out: dict[str, Any] = {
        "nonce": nonce,
        "rule": rule_name(nonce),
        "condition": condition(nonce),
        "tetragon": TETRAGON,
        "needs": NEEDS,
        "fire": fire,
    }
    _capped(out, "notWritten", unwritten)
    _capped(out, "nodeUnknown", unknown)
    _capped(out, "notRunning", placed.idle)
    out["note"] = NOTE
    return out


def _capped(out: dict[str, Any], key: str, items: list[Any]) -> None:
    """Counted before it is cut: a list that stops at the cap says how many more there are (rt20 L1)."""
    out[key] = items[:MAX_LISTED]
    out[f"{key}Withheld"] = max(0, len(items) - MAX_LISTED)


def seen_on(
    log: SensorLog, placed: Placement, nonce: str, since: datetime
) -> tuple[set[tuple[str, str]], list[dict[str, str]], dict[str, int]]:
    """The (node, runtime class) pairs canary ``nonce`` was seen on after ``since``, each sighting, and how many
    canary events did not count and why. The one reading of a canary: the verdict (`witness`) and profile synthesis
    (`containment.harden`, G530) both take a node as witnessed from here."""
    seen: list[dict[str, str]] = []
    skipped = {
        "otherNonce": 0,
        "beforeCollection": 0,
        "noTime": 0,
        "noPod": 0,
        "podNotInInput": 0,
        "nodeDisagrees": 0,
    }
    witnessed: set[tuple[str, str]] = set()
    for c in log.canaries:
        when = runtime._time(c.at)
        held = placed.pods.get((c.ns, c.pod))
        if c.nonce != nonce:
            skipped["otherNonce"] += 1
        elif not (c.ns and c.pod):
            skipped["noPod"] += 1
        elif when is None:
            skipped["noTime"] += 1
        elif when < since:
            skipped["beforeCollection"] += 1
        elif held is None:
            skipped["podNotInInput"] += 1
        elif c.node != held[0]:
            skipped["nodeDisagrees"] += 1
        else:
            key = (held[0], held[1])
            witnessed.add(key)
            seen.append({"node": shown(key), "pod": f"{c.ns}/{c.pod}", "at": c.at, "sensor": c.sensor})
    return witnessed, seen, skipped


def witness(
    log: SensorLog, named: list[tuple[str, Any]], merged: dict[str, Any], nonce: str, since: datetime
) -> tuple[dict[str, Any], list[str], str]:
    """The report's `sensors.canary`, the reasons it leaves the report undetermined, and the coverage line. A workload
    on a node that showed no canary, while another node did, gets a path not followed on RC-1."""
    placed = placement(named)
    witnessed, seen, skipped = seen_on(log, placed, nonce, since)
    required = {key for on in placed.keys.values() for key in on}
    without = sorted(required - witnessed)
    exposed = sorted(ref for ref, on in placed.keys.items() if on - witnessed)
    unknown = sorted({*placed.unknown, *(ref for ref, _, _ in placed.short)})
    reasons: list[str] = []
    dropped = sum(skipped.values())
    if seen:
        for ref in exposed:
            for key in sorted(placed.keys[ref] - witnessed):
                merged.setdefault(ref, {}).setdefault("RC-1", ([], []))[1].append(
                    f"the sensor showed no canary on node {shown(key)}"
                )
    elif required or unknown or dropped:
        detail = ", ".join(f"{k} {n}" for k, n in sorted(skipped.items()) if n)
        reasons.append(
            f"the sensor output holds no canary {nonce}, so whether the sensor saw anything cannot be told"
            + (f" ({dropped} canary event(s) did not count: {detail})" if dropped else "")
        )
    if placed.unknown:
        reasons.append(
            f"{len(placed.unknown)} workload(s) run on a node the input does not name ({', '.join(placed.unknown[:3])}"
            f"{', ...' if len(placed.unknown) > 3 else ''}), so no canary can be placed beside them: export the Pods "
            "with their status"
        )
    if placed.short:
        named_short = ", ".join(
            f"{ref}: {have} of {wanted if wanted is not None else 'a number the input does not give'}"
            for ref, wanted, have in placed.short[:3]
        )
        reasons.append(
            f"{len(placed.short)} workload(s) run more pods than the input exports ({named_short}"
            f"{', ...' if len(placed.short) > 3 else ''}): a pod nobody exported may be on a node no canary was "
            "fired on; export every Pod of each"
        )
    seen.sort(key=lambda s: (s["node"], s["pod"], s["at"], s["sensor"]))
    out: dict[str, Any] = {"nonce": nonce}
    _capped(out, "seen", seen)
    _capped(out, "nodesSeen", [shown(k) for k in sorted(witnessed)])
    _capped(out, "nodesWithout", [shown(k) for k in without])
    _capped(out, "workloadsOnNodesWithout", exposed)
    _capped(out, "nodeUnknown", unknown)
    short = [{"workload": ref, "desired": wanted, "exported": have} for ref, wanted, have in placed.short]
    _capped(out, "podsNotExported", short)
    # Listed, and held against nothing: no pod of these runs, so no sensor could see one. Read again when they run.
    _capped(out, "notRunning", placed.idle)
    out["notCounted"] = skipped
    if required or unknown:
        coverage = f"canary {nonce} seen on {len(witnessed)} node(s), missing on {len(without)}; {NOTE}"
    else:
        coverage = f"no reviewed workload runs a pod, so there was nothing for canary {nonce} to witness"
    return out, reasons, coverage

"""``kube-noob posture guards``: which security tools are installed and protect nothing (G619).

A policy engine whose every policy only reports, a sensor that is not on half the nodes, an alert that goes nowhere:
each looks installed, and none says so. This reads the exported objects of the tools themselves and says, for each
policy, whether it blocks or only reports, and for each sensor, which nodes it is not running on and what it was told
to do with what it sees.

What each field means is from the tool's own documentation, read 2026-12-24:

- Kyverno: ``validationFailureAction`` "Defaults to Audit", ``validate.failureAction`` of a rule wins over it, and
  overrides change it for namespaces; ``admission: false`` takes a policy out of admission (kyverno.io, policy settings,
  1.13; validate rules, 1.18). A ValidatingPolicy blocks with ``validationActions: [Deny]``. Kyverno 1.20 no longer runs
  ClusterPolicy and Policy (its release announcement, 2026-11-12).
- Gatekeeper: ``enforcementAction`` is ``deny`` when absent; with ``scoped`` only ``scopedEnforcementActions`` counts.
- ValidatingAdmissionPolicy: it does nothing without a binding, and only ``Deny`` rejects.
- Tetragon: ``spec.options`` may hold ``policy-mode: monitor``, which keeps a policy from acting. The command line and
  ``tetra tp set-mode`` win over it and leave no trace in the object.
- KubeArmor: ``action`` is ``Block`` when absent; rules for system calls only ever report.
- NeuVector: only ``Protect`` blocks. Without ``policymode`` the mode is kept in its console.
- Falco: it never blocks. ``falco.yaml`` says which outputs are on and which rules are loaded.
- Red Hat ACS: a policy without ``enforcementActions`` only informs. Its built-in policies are not objects in the
  cluster, so nothing here is an answer about them.

A running sensor pod is not proof that the sensor sees anything; only a canary is, and the report says so.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.containment.guardrails import FALCO_IMAGES, TETRAGON_IMAGES, _config_maps, _image_name
from kube_noob.errors import KubeNoobError
from kube_noob.impact import _active, _name, _ns, _ready, _sub
from kube_noob.yamlio import Document, load_documents

Obj = dict[str, Any]

FALCO, TETRAGON, KUBEARMOR, NEUVECTOR, RHACS = "Falco", "Tetragon", "KubeArmor", "NeuVector", "Red Hat ACS"
KYVERNO, GATEKEEPER, VAP = "Kyverno", "Gatekeeper", "ValidatingAdmissionPolicy"
#: Image name (without registry, tag and digest) -> the sensor that runs on every node.
_SENSORS: dict[str, str] = {
    **dict.fromkeys(FALCO_IMAGES, FALCO),
    **dict.fromkeys(TETRAGON_IMAGES, TETRAGON),
    "kubearmor": KUBEARMOR,
    "kubearmor-ubi": KUBEARMOR,
    "enforcer": NEUVECTOR,
    "neuvector-enforcer": NEUVECTOR,
    "mirrored-neuvector-enforcer": NEUVECTOR,
    "collector": RHACS,
    "collector-slim": RHACS,
    "collector-rhel8": RHACS,
    "rhacs-collector-slim-rhel8": RHACS,
    "rhacs-collector-rhel8": RHACS,
    "rhacs-collector-rhel9": RHACS,
}
#: Two of those names are words anybody may use, so the image must also come from the tool's own path.
_NEEDS_PATH = {
    "enforcer": re.compile(r"neuvector"),
    **dict.fromkeys(("collector", "collector-slim"), re.compile(r"stackrox|rhacs|advanced-cluster-security")),
}
_KYVERNO_IMAGE = re.compile(r"(?:^|/)(?:kyverno-)?kyverno(?:[:@]|\Z)")
#: gogatekeeper is a login proxy that has nothing to do with it.
_GATEKEEPER_IMAGE = re.compile(r"(?:^|(?<!gogatekeeper)/)gatekeeper(?:-rhel\d{1,3})?(?:[:@]|\Z)")
_TAG = re.compile(r":v?(\d{1,4})\.(\d{1,4})")
#: Falco settings that change where alerts go or which rules run, as `-o` takes them.
_FALCO_OPTION = re.compile(r"(stdout|file|syslog|program|http|grpc)_output|rules|priority|config_files|^-c|--config")
#: Tetragon actions that stop something; the others only record.
_STOPS = frozenset({"Sigkill", "Override", "Signal", "NotifyEnforcer"})
_FALCO_OUTPUTS = ("stdout_output", "file_output", "syslog_output", "program_output", "http_output")
#: Falco 0.44 removed it, and an older one may still send there.
_FALCO_OLD_OUTPUT = "grpc_output"
#: Falco's priorities, the most severe first (falco.org, Rules, basic elements).
_PRIORITIES = ("emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug")

_LIMITS = [
    "A pod that is Ready is not a sensor that sees: `kube-noob posture tripwires` writes a canary that proves it.",
    "What a tool keeps in its own console or was told on its command line is not in the cluster's objects: Red Hat "
    "ACS's built-in policies and a Tetragon mode set with `tetra` among it.",
    "What Falco reads from the files under `config_files`, and falcosidekick from its Secret, is not read.",
    "Whether the tool's admission webhook is installed is not judged: without it a policy that blocks refuses nothing.",
    "Whether a policy that blocks covers the right workloads is not judged; `kube-noob policy exemptions` reads who is "
    "let through, and `kube-noob policy outage` what happens while the tool is down.",
    "Tools read: Falco, Tetragon, KubeArmor, NeuVector, Red Hat ACS, Kyverno, Gatekeeper and "
    "ValidatingAdmissionPolicy.",
]


@dataclass(frozen=True)
class Policy:
    tool: str
    name: str
    where: str
    #: True: it blocks somewhere. False: it only reports, or does nothing. None: not settled.
    blocks: bool | None
    why: str


@dataclass
class _Report:
    findings: list[dict[str, Any]] = field(default_factory=list)
    unsettled: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def find(
        self, key: str, severity: str, title: str, detail: str, fix: str, on: Iterable[str] = (), each: bool = False
    ) -> None:
        """``each``: every name in ``on`` is accepted on its own, as KEY@NAME, so a new one is never let through."""
        held = {"key": key, "severity": severity, "title": title, "detail": detail, "fix": fix}
        self.findings.append({**held, "on": sorted(set(on)), "each": each})

    def open(self, key: str, what: str, on: Iterable[str] = ()) -> None:
        self.unsettled.append({"key": key, "what": what, "on": sorted(set(on))})


class _Unreadable(Exception):
    """An object that cannot be judged, and why."""


# -- reading --------------------------------------------------------------------------------------------------------


def _map(v: Any, what: str) -> Obj:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise _Unreadable(f"{what} is not a mapping")
    return v


def _list(v: Any, what: str) -> list[Any]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise _Unreadable(f"{what} is not a list")
    return v


def _words(v: Any, what: str) -> list[str]:
    held = _list(v, what)
    if [x for x in held if not isinstance(x, str)]:
        raise _Unreadable(f"{what} holds something that is not text")
    return held


def _word(v: Any, what: str) -> str | None:
    if v is not None and not isinstance(v, str):
        raise _Unreadable(f"{what} is not text")
    return v


def _group(o: Obj) -> str:
    version = o.get("apiVersion")
    return version.partition("/")[0] if isinstance(version, str) and "/" in version else ""


def _under(o: Any, key: str) -> Iterator[Any]:
    """Every value of ``key`` at any depth."""
    if isinstance(o, dict):
        for k, v in o.items():
            if k == key:
                yield v
            yield from _under(v, key)
    elif isinstance(o, list):
        for v in o:
            yield from _under(v, key)


# -- one policy: does it block ----------------------------------------------------------------------------------------


def _kyverno_action(v: Any) -> bool | None:
    return {"enforce": True, "audit": False}.get(v.lower()) if isinstance(v, str) else None


def _overrides(v: Any, blocks: bool | None) -> bool | None:
    """An override changes the action for the namespaces it names. A policy that blocks anywhere blocks; one that
    blocks except where it was told not to is only known to when the exceptions are plain names."""
    for o in _list(v, "the failure action overrides"):
        one = _map(o, "an override")
        action = _kyverno_action(one.get("action"))
        spaces = _words(one.get("namespaces"), "the namespaces of an override")
        plain = bool(spaces) and not one.get("namespaceSelector") and not [n for n in spaces if "*" in n or "?" in n]
        if action is None:
            return None
        if action:
            blocks = True
        elif blocks and not plain:
            return None
    return blocks


def _legacy_kyverno(spec: Obj) -> tuple[bool | None, str] | None:
    """None when the policy has no rule that could refuse anything (it changes or creates objects)."""
    rules = [_map(r, "a rule") for r in _list(spec.get("rules"), "spec.rules")]
    judged = []
    for r in rules:
        for part in ("validate", "verifyImages"):
            held = r.get(part)
            if held is None:
                continue
            bodies = [_map(b, part) for b in (_list(held, part) if part == "verifyImages" else [held])]
            for body in bodies:
                own = body.get("failureAction")
                action = _kyverno_action(own if own is not None else spec.get("validationFailureAction", "Audit"))
                overrides = body.get("failureActionOverrides", spec.get("validationFailureActionOverrides"))
                judged.append(_overrides(overrides, action))
    if not judged:
        return None
    if spec.get("admission") is False:
        return False, "admission is false, so it only reports on what is already there"
    if True in judged:
        only = judged.count(False)
        return True, f"it blocks; {only} of its {len(judged)} checks only report" if only else "it blocks"
    if None in judged:
        return None, "its failure action is not Enforce or Audit, or an override may audit in every namespace"
    return False, "its failure action is Audit"


def _actions(spec: Obj, name: str) -> tuple[bool | None, str]:
    actions = _words(spec.get(name), f"spec.{name}")
    if not actions:
        return None, f"it has no {name}"
    if "Deny" in actions:
        return True, "it denies"
    if set(actions) <= {"Audit", "Warn"}:
        return False, f"{name} is {', '.join(actions)}"
    return None, f"{name} holds a value this does not know"


def _cel_kyverno(spec: Obj) -> tuple[bool | None, str]:
    if _sub(spec, "evaluation", "admission", "enabled") is False:
        return False, "evaluation.admission.enabled is false, so it only reports on what is already there"
    return _actions(spec, "validationActions")


def _constraint(spec: Obj) -> tuple[bool | None, str]:
    action = spec.get("enforcementAction", "deny")
    if action == "deny":
        return True, "it denies"
    if action in ("dryrun", "warn"):
        return False, f"enforcementAction is {action}"
    if action != "scoped":
        return None, "enforcementAction holds a value this does not know"
    native = False
    for s in _list(spec.get("scopedEnforcementActions"), "spec.scopedEnforcementActions"):
        one = _map(s, "a scoped action")
        points = {
            _word(_map(p, "an enforcement point").get("name"), "the name of a point")
            for p in _list(one.get("enforcementPoints"), "points")
        }
        if one.get("action") == "deny" and points & {"validation.gatekeeper.sh", "*"}:
            return True, "it denies at admission"
        native = native or (one.get("action") == "deny" and bool(points & {"vap.k8s.io"}))
    if native:
        return None, "it denies only through a ValidatingAdmissionPolicy that Gatekeeper may or may not have made"
    return False, "it is scoped, and denies nowhere at admission"


def _tetragon(spec: Obj) -> tuple[bool | None, str] | None:
    stops = {
        _word(_map(a, "an action").get("action"), "action")
        for held in _under(spec, "matchActions")
        for a in _list(held, "matchActions")
    } & _STOPS
    if not stops:
        return None  # written to watch, and that is what it does
    mode = "enforce"
    for o in _list(spec.get("options"), "spec.options"):
        if _map(o, "an option").get("name") == "policy-mode":
            mode = _word(o.get("value"), "policy-mode") or ""
    if mode == "enforce":
        return True, f"it stops with {', '.join(sorted(map(str, stops)))}"
    if mode.startswith("monitor"):
        return False, f"it is written to stop with {', '.join(sorted(map(str, stops)))}, and policy-mode is {mode}"
    return None, "policy-mode holds a value this does not know"


def _kubearmor(spec: Obj) -> tuple[bool | None, str]:
    parts = [k for k in ("process", "file", "network", "capabilities", "presets") if spec.get(k)]
    if not parts:
        only = "it only has rules for system calls, which only report"
        return False, only if spec.get("syscalls") else "it has no rule"
    actions = {_word(spec.get("action"), "action")} - {None}
    actions |= {_word(a, "action") for k in parts for a in _under(spec[k], "action")} - {None}
    if not actions or "Block" in actions:
        return True, "it blocks"
    if actions == {"Audit"}:
        return False, "action is Audit"
    if actions <= {"Audit", "Allow"}:
        return None, "it allows a list, and what happens to the rest is up to the default posture"
    return None, "action holds a value this does not know"


def _neuvector(spec: Obj) -> tuple[bool | None, str]:
    mode = _sub(spec, "target", "policymode")
    if "Protect" in (mode, _sub(spec, "process_profile", "mode")):
        return True, "it protects"
    if mode in ("Discover", "Monitor"):
        return False, f"policymode is {mode}"
    return None, "it has no policymode, so the mode is the one in NeuVector's console"


def _stackrox(spec: Obj) -> tuple[bool | None, str]:
    if spec.get("disabled") is True:
        return False, "it is disabled"
    actions = set(_words(spec.get("enforcementActions"), "spec.enforcementActions")) - {"UNSET_ENFORCEMENT"}
    if actions == {"FAIL_BUILD_ENFORCEMENT"}:
        return False, "it fails builds and refuses nothing in the cluster"
    return (True, "it enforces") if actions else (False, "it has no enforcementActions, so it only informs")


_KINDS: dict[tuple[str, str], tuple[str, Any]] = {
    ("kyverno.io", "ClusterPolicy"): (KYVERNO, _legacy_kyverno),
    ("kyverno.io", "Policy"): (KYVERNO, _legacy_kyverno),
    ("policies.kyverno.io", "ValidatingPolicy"): (KYVERNO, _cel_kyverno),
    ("policies.kyverno.io", "NamespacedValidatingPolicy"): (KYVERNO, _cel_kyverno),
    ("policies.kyverno.io", "ImageValidatingPolicy"): (KYVERNO, _cel_kyverno),
    ("policies.kyverno.io", "NamespacedImageValidatingPolicy"): (KYVERNO, _cel_kyverno),
    ("cilium.io", "TracingPolicy"): (TETRAGON, _tetragon),
    ("cilium.io", "TracingPolicyNamespaced"): (TETRAGON, _tetragon),
    ("security.kubearmor.com", "KubeArmorPolicy"): (KUBEARMOR, _kubearmor),
    ("security.kubearmor.com", "KubeArmorClusterPolicy"): (KUBEARMOR, _kubearmor),
    ("neuvector.com", "NvSecurityRule"): (NEUVECTOR, _neuvector),
    ("neuvector.com", "NvClusterSecurityRule"): (NEUVECTOR, _neuvector),
    ("config.stackrox.io", "SecurityPolicy"): (RHACS, _stackrox),
}


def _not_ready(o: Obj) -> bool:
    status = _sub(o, "status", "conditions")
    ready = [_sub(c, "status") for c in (status if isinstance(status, list) else []) if _sub(c, "type") == "Ready"]
    return ready == ["False"] or _sub(o, "status", "conditionStatus", "ready") is False


def judge(o: Obj) -> Policy | None:
    """What one policy object does, or None when it is not a policy that could block."""
    group, kind = _group(o), str(o.get("kind"))
    tool, reader = _KINDS.get((group, kind), ("", None))
    if group == "constraints.gatekeeper.sh":
        tool, reader = GATEKEEPER, _constraint
    if reader is None:
        return None
    full = f"{kind} {_ns(o)}/{_name(o)}" if _sub(o, "metadata", "namespace") else f"{kind} {_name(o)}"
    try:
        found = reader(_map(o.get("spec"), "spec"))
    except _Unreadable as exc:
        return Policy(tool, full, "", None, str(exc))
    if found is None:
        return None
    if tool == KYVERNO and _not_ready(o):
        found = (False, "its status says it is not ready, so Kyverno does not run it")
    return Policy(tool, full, "", *found)


# -- the sensors ------------------------------------------------------------------------------------------------------


def _sensor(ds: Obj) -> str | None:
    containers = _sub(ds, "spec", "template", "spec", "containers")
    for c in containers if isinstance(containers, list) else []:
        image = c.get("image") if isinstance(c, dict) else None
        name = _image_name(image)
        path = _NEEDS_PATH.get(name)
        if name in _SENSORS and (path is None or path.search(str(image))):
            return _SENSORS[name]
    return None


def _left_out(node: Obj) -> str:
    """Why no sensor is expected on this node, or ""."""
    labels = _sub(node, "metadata", "labels")
    labels = labels if isinstance(labels, dict) else {}
    if labels.get("kubernetes.io/os") == "windows" or _sub(node, "status", "nodeInfo", "operatingSystem") == "windows":
        return "Windows"
    if labels.get("eks.amazonaws.com/compute-type") == "fargate":
        return "Fargate"
    if labels.get("type") == "virtual-kubelet":
        return "virtual"
    return "not Ready itself" if _ready(node) is False else ""


def _on_nodes(tool: str, sets: list[Obj], pods: list[Obj], nodes: list[Obj], out: _Report) -> None:
    """A tool may have one DaemonSet per processor or runtime, so a node is watched when any of them runs there."""
    full = " and ".join(f"{_ns(d)}/{_name(d)}" for d in sets)
    mine = [p for p in pods if [d for d in sets if _owned(p, d)]]
    working = [p for p in mine if _active(p) and _ready(p) is True]
    ready = {str(_sub(p, "spec", "nodeName")) for p in working}
    counts = [_sub(d, "status", "numberReady") for d in sets]
    counted = sum(c for c in counts if isinstance(c, int))
    skipped = {_name(n): why for n in nodes if (why := _left_out(n)) and _name(n) not in ready}
    for why in sorted(set(skipped.values())):
        on = sorted(n for n, w in skipped.items() if w == why)
        out.notes.append(f"{tool}: {len(on)} node(s) not counted, {why}: {', '.join(on[:5])}")
    wanted = [_name(n) for n in nodes if _name(n) not in skipped]
    without = [n for n in wanted if n not in ready]
    why = (
        f"nothing {tool} would see there is seen. A taint it does not tolerate, a selector that leaves the node out "
        "and a pod that keeps failing all look like this."
    )
    first = sets[0]
    fix = f"kubectl -n {_ns(first)} describe daemonset {_name(first)}, then add the missing toleration or fix the pod."
    if not wanted or (mine and len(working) < counted and without):
        what = f"{tool} ({full}): on which nodes it runs is not known. Export the Nodes and all of its Pods too"
        out.open(f"{tool}:coverage", what)
    elif mine and without:
        title = f"{tool} does not run on {len(without)} of {len(wanted)} nodes"
        out.find(f"{tool}:no-sensor", "high", title, f"No pod of {full} is Ready there, so {why}", fix, without, True)
    elif not mine and (None in counts or len(sets) > 1):
        out.open(f"{tool}:coverage", f"{tool} ({full}): on which nodes it runs is not known. Export its Pods too")
    elif not mine and counted < len(wanted):
        title = f"{tool} runs on {counted} of {len(wanted)} nodes"
        detail = f"{full} reports {counted} ready pods. On the other nodes {why}"
        out.find(f"{tool}:no-sensor={counted}/{len(wanted)}", "high", title, detail, fix)
    for d in sets:
        _restarts(tool, f"{_ns(d)}/{_name(d)}", [p for p in mine if _owned(p, d)], out)


def _owned(pod: Obj, ds: Obj) -> bool:
    owners = _sub(pod, "metadata", "ownerReferences")
    named = [
        r
        for r in (owners if isinstance(owners, list) else [])
        if _sub(r, "kind") == "DaemonSet" and _sub(r, "name") == _name(ds)
    ]
    return bool(named) and _ns(pod) == _ns(ds)


def _restarts(tool: str, full: str, pods: list[Obj], out: _Report) -> None:
    killed = set()
    restarted = 0
    for p in pods:
        statuses = _sub(p, "status", "containerStatuses")
        for c in statuses if isinstance(statuses, list) else []:
            count = _sub(c, "restartCount")
            restarted += count if isinstance(count, int) else 0
            if "OOMKilled" in [_sub(c, state, "terminated", "reason") for state in ("lastState", "state")]:
                killed.add(str(_sub(p, "spec", "nodeName")))
    if killed:
        out.find(
            f"{tool}:out-of-memory:{full}",
            "high",
            f"{tool} was killed for using more memory than its limit",
            f"While a pod of DaemonSet {full} restarts, its node is not watched.",
            "Raise the memory limit of the DaemonSet's container.",
            killed,
            each=True,
        )
    elif restarted:
        out.notes.append(f"{tool} ({full}) restarted {restarted} time(s); each time, its node was not watched")


def _texts(v: Any) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _falco_config(ds: Obj, maps: dict[tuple[str, str], Obj], out: _Report) -> None:
    full = f"{_ns(ds)}/{_name(ds)}"
    key = f"Falco:{full}"
    pod = _sub(ds, "spec", "template", "spec")
    given = [a for held in (*_under(pod, "args"), *_under(pod, "command")) for a in _texts(held)]
    if [a for a in given if _FALCO_OPTION.search(a)]:
        out.open(
            f"{key}:command-line", f"Falco ({full}) is given settings on its command line, which win over its file"
        )
    found = [m for n in _config_maps(ds) if isinstance(m := _sub(maps.get((_ns(ds), n)), "data", "falco.yaml"), str)]
    if len(found) != 1:
        what = "its falco.yaml was not found" if not found else "it has more than one falco.yaml"
        out.open(
            f"{key}:settings-not-found",
            f"Falco ({full}): {what}, so where its alerts go is not known. Export the ConfigMaps of {_ns(ds)} too",
        )
        return
    try:
        docs = [d for d in load_documents(found[0]) if d.data is not None]
        if len(docs) != 1 or docs[0].duplicate_keys:
            raise _Unreadable("falco.yaml is not one document with each key once")
        o = _map(docs[0].data, "falco.yaml")
        if _mounts_more(pod, _list(o.get("config_files"), "config_files")):
            out.open(
                f"{key}:more-files", f"Falco ({full}) also reads settings from config_files, which can change these"
            )
        _falco_yaml(o, full, out)
        _falco_rules(o, full, out)
    except _Unreadable as exc:
        out.open(f"{key}:settings", f"Falco ({full}): {exc}")
    except (KubeNoobError, ValueError):
        out.open(f"{key}:settings", f"Falco ({full}): its falco.yaml could not be read")


def _mounts_more(pod: Any, extra: list[Any]) -> bool:
    """Whether a ConfigMap or Secret is mounted where falco.yaml says more settings are read from."""
    volumes = _sub(pod, "volumes")
    held = {
        str(_sub(v, "name"))
        for v in (volumes if isinstance(volumes, list) else [])
        if isinstance(v, dict) and ("configMap" in v or "secret" in v or "projected" in v)
    }
    at = [
        str(_sub(m, "mountPath")).rstrip("/")
        for mounts in _under(pod, "volumeMounts")
        for m in (mounts if isinstance(mounts, list) else [])
        if str(_sub(m, "name")) in held
    ]
    places = [str(e.get("path") if isinstance(e, dict) else e).rstrip("/") for e in extra]
    return bool([m for m in at for e in places if m == e or m.startswith(e + "/") or e.startswith(m + "/")])


def _falco_yaml(o: Obj, full: str, out: _Report) -> None:
    on = []
    for name in (*_FALCO_OUTPUTS, _FALCO_OLD_OUTPUT):
        held = _map(o.get(name), name)
        enabled = held.get("enabled")
        if enabled is None and name in o:
            raise _Unreadable(f"{name} does not say whether it is enabled")
        if enabled is not None and not isinstance(enabled, bool):
            raise _Unreadable(f"{name}.enabled is not true or false")
        target = {"http_output": "url", "program_output": "program", "file_output": "filename"}.get(name)
        if enabled and target and not held.get(target):
            out.notes.append(f"Falco ({full}): {name} is on and has no {target}, so it sends nothing")
        elif enabled:
            on.append(name)
    named = [n for n in _FALCO_OUTPUTS if n in o]
    if not on and len(named) < len(_FALCO_OUTPUTS):
        what = f"Falco ({full}): no output is on in falco.yaml, and it does not name all of them"
        out.open(f"Falco:{full}:outputs-not-named", what)
    elif not on:
        out.find(
            f"Falco:{full}:no-output",
            "high",
            "Falco is told to send its alerts nowhere",
            f"Every output in the falco.yaml of {full} is off, so an attack it sees is told to nobody.",
            "Turn on one output, such as http_output to falcosidekick.",
        )
    elif on == ["stdout_output"]:
        out.notes.append(
            f"Falco ({full}) writes alerts to its own pod's log only: they reach somebody if something collects them"
        )


def _falco_rules(o: Obj, full: str, out: _Report) -> None:
    all_off = False
    back: list[str] = []
    for r in _list(o.get("rules"), "rules"):
        step = _map(r, "an entry of rules")
        for what, held in step.items():
            pick = _map(held, f"rules.{what}")
            wide = "*" in (pick.get("rule"), pick.get("tag"))
            if what == "disable" and wide:
                all_off, back = True, []
            elif what == "enable" and wide:
                all_off = False
            elif what == "enable":
                back.append(str(pick.get("rule") or f"tag {pick.get('tag')}"))
            elif what == "disable" and not all_off:
                out.notes.append(f"Falco ({full}): {pick.get('rule') or 'tag ' + str(pick.get('tag'))} is switched off")
    files = o.get("rules_files", o.get("rules_file"))
    if files == []:
        out.find(
            f"Falco:{full}:no-rules",
            "high",
            "Falco loads no rules",
            f"rules_files in the falco.yaml of {full} is empty, so nothing it sees is an alert.",
            "List your rule files, such as /etc/falco/falco_rules.yaml.",
        )
    elif all_off and not back:
        out.find(
            f"Falco:{full}:rules-off",
            "high",
            "every Falco rule is switched off",
            f"The falco.yaml of {full} disables all rules and enables none again.",
            "Remove the entry that disables '*', or enable the rules you want after it.",
        )
    elif all_off:
        out.notes.append(f"Falco ({full}) runs only these rules: {', '.join(back[:10])}")
    priority = o.get("priority")
    if isinstance(priority, str) and priority.lower() in _PRIORITIES[:2]:
        out.open(
            f"Falco:{full}:priority",
            f"Falco ({full}) loads only rules of priority {priority.lower()} or more severe, and whether you have any "
            "is not known",
        )
    elif isinstance(priority, str) and priority.lower() in _PRIORITIES[:4]:
        out.notes.append(
            f"Falco ({full}) loads only rules of priority {priority.lower()} or more severe; most of its own rules are "
            "warnings and notices"
        )


# -- the report -------------------------------------------------------------------------------------------------------


def _images(objects: list[Obj]) -> list[str]:
    """The images of the exported Deployments."""
    out = []
    for o in objects:
        containers = _sub(o, "spec", "template", "spec", "containers") if o.get("kind") == "Deployment" else None
        out += [str(_sub(c, "image") or "") for c in (containers if isinstance(containers, list) else [])]
    return out


def _kyverno_version(objects: list[Obj]) -> tuple[int, int] | None:
    seen = [m for i in _images(objects) if _KYVERNO_IMAGE.search(i) and (m := _TAG.search(i))]
    found = {(int(m[1]), int(m[2])) for m in seen}
    # Two that differ on the one thing asked do not say which of them runs the policies.
    return max(found) if found and (min(found) >= (1, 20)) is (max(found) >= (1, 20)) else None


def _versionless(objects: list[Obj]) -> bool:
    images = [i for i in _images(objects) if _KYVERNO_IMAGE.search(i)]
    return not images or _kyverno_version(objects) is None or bool([i for i in images if not _TAG.search(i)])


def _bindings(objects: list[tuple[str, Obj]], out: _Report) -> list[Policy]:
    """ValidatingAdmissionPolicy: the policy says what is wrong and only its bindings say whether that is refused."""
    group = "admissionregistration.k8s.io"
    bound: dict[str, list[tuple[bool | None, str]]] = {}
    for _, o in objects:
        if _group(o) == group and o.get("kind") == "ValidatingAdmissionPolicyBinding":
            try:
                spec = _map(o.get("spec"), "spec")
                bound.setdefault(str(spec.get("policyName")), []).append(_actions(spec, "validationActions"))
            except _Unreadable as exc:
                out.open(f"{VAP}:{_name(o)}", f"{VAP}Binding {_name(o)}: {exc}")
    found = []
    for where, o in objects:
        if _group(o) != group or o.get("kind") != "ValidatingAdmissionPolicy":
            continue
        held = bound.get(_name(o), [])
        if not _sub(o, "spec", "validations"):
            verdict: tuple[bool | None, str] = (False, "it has no validations, so there is nothing it could refuse")
        elif not held:
            verdict = (
                None,
                "the files hold no binding of it, and without one it does nothing",
            )
        elif [b for b, _ in held if b is True]:
            verdict = (True, "a binding denies")
        elif [b for b, _ in held if b is None]:
            verdict = (None, next(why for b, why in held if b is None))
        else:
            verdict = (False, held[0][1])
        found.append(Policy(VAP, f"{VAP} {_name(o)}", where, *verdict))
    return found


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    """``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    out = _Report()
    objects: list[tuple[str, Obj]] = []
    for path, docs in files:
        for d in docs:
            if not isinstance(d.data, dict):
                continue
            where = f"{path}:{d.start_line}"
            if d.duplicate_keys:
                out.open(where, f"{where}: a key is written twice, and which one counts depends on the reader")
                continue
            objects.append((where, d.data))
    plain = [o for _, o in objects]
    policies = [
        Policy(p.tool, p.name, where, p.blocks, p.why) for where, o in objects if (p := judge(o)) is not None
    ] + _bindings(objects, out)
    version = _kyverno_version(plain)
    if version and version >= (1, 20):
        policies = [
            Policy(p.tool, p.name, p.where, False, f"Kyverno {version[0]}.{version[1]} no longer runs this kind")
            if p.name.split(" ")[0] in ("ClusterPolicy", "Policy")
            else p
            for p in policies
        ]
    elif _versionless(plain) and [
        p for p in policies if p.name.split(" ")[0] in ("ClusterPolicy", "Policy") and p.blocks
    ]:
        out.open(
            f"{KYVERNO}:version",
            "which Kyverno runs is not known, and 1.20 or later no longer runs ClusterPolicy and Policy. Export its "
            "Deployment, with a version in the image's tag",
        )
    _policies(policies, out)

    nodes = [o for o in plain if o.get("kind") == "Node" and o.get("apiVersion") == "v1"]
    pods = [o for o in plain if o.get("kind") == "Pod" and o.get("apiVersion") == "v1"]
    maps = {(_ns(o), _name(o)): o for o in plain if o.get("kind") == "ConfigMap"}
    sensors = [(tool, o) for o in plain if o.get("kind") == "DaemonSet" and (tool := _sensor(o))]
    for tool in sorted({t for t, _ in sensors}):
        _on_nodes(tool, [ds for t, ds in sensors if t == tool], pods, nodes, out)
    for tool, ds in sensors:
        if tool == FALCO:
            _falco_config(ds, maps, out)
    for o in plain:
        if _group(o) == "platform.stackrox.io" and o.get("kind") == "SecuredCluster":
            _secured_cluster(o, out)
    tools = sorted({p.tool for p in policies} | {t for t, _ in sensors})
    for tool, image in ((KYVERNO, _KYVERNO_IMAGE), (GATEKEEPER, _GATEKEEPER_IMAGE)):
        mine = [o for o in plain if [i for i in _images([o]) if image.search(i)]]
        if mine and not [o for o in mine if _sub(o, "spec", "replicas") != 0]:
            out.find(
                f"{tool}:stopped",
                "high",
                f"{tool} is scaled to zero",
                f"{', '.join(f'{_ns(o)}/{_name(o)}' for o in mine)} asks for no pod, so no policy of it is applied.",
                f"kubectl -n {_ns(mine[0])} scale deployment {_name(mine[0])} --replicas=3",
            )
    for tool, image, kinds in (
        (KYVERNO, _KYVERNO_IMAGE, "clusterpolicies,validatingpolicies"),
        (GATEKEEPER, _GATEKEEPER_IMAGE, "constraints"),
    ):
        if tool not in tools and [i for i in _images(plain) if image.search(i)]:
            out.open(
                f"{tool}:policies", f"{tool} is installed and the files hold no policy of it: export its {kinds} too"
            )
            tools.append(tool)
    seen, told = {t for t, _ in sensors}, {p.tool for p in policies}
    for tool in (KUBEARMOR, NEUVECTOR):
        if tool in seen and tool not in told:
            out.open(f"{tool}:policies", f"{tool} is installed and the files hold no policy of it: export those too")
    for tool in (TETRAGON, KUBEARMOR, NEUVECTOR, RHACS):
        if tool in told and tool not in seen:
            out.open(f"{tool}:coverage", f"{tool} has policies, and no DaemonSet of it was found in the files")
    if RHACS in seen | told or [o for o in plain if _group(o) == "platform.stackrox.io"]:
        out.open(
            f"{RHACS}:built-in",
            "Red Hat ACS keeps its built-in policies in Central and not in the cluster, so whether those enforce is "
            "not known here",
        )
    if not tools:
        out.open("no-tool", "the files hold no security tool this reads")
    return _answer(out, policies, tools, len(nodes), set(accepted), visible)


def _secured_cluster(o: Obj, out: _Report) -> None:
    full = f"SecuredCluster {_ns(o)}/{_name(o)}"
    enforcement = _sub(o, "spec", "admissionControl", "enforcement")
    if enforcement == "Disabled":
        out.find(
            f"{RHACS}:enforcement",
            "high",
            "Red Hat ACS refuses nothing at deploy time",
            f"spec.admissionControl.enforcement of {full} is Disabled, so a policy set to enforce only informs.",
            "Set spec.admissionControl.enforcement: Enabled.",
        )
    elif enforcement != "Enabled":
        out.open(
            f"{RHACS}:enforcement",
            f"{full} does not set spec.admissionControl.enforcement: a new installation of 4.9 or later enforces, and "
            "an upgraded one keeps what its older settings said",
        )
    if _sub(o, "spec", "admissionControl", "failurePolicy") != "Fail":
        out.notes.append(f"{full}: while Red Hat ACS does not answer, everything is let in (failurePolicy is Ignore)")


def _policies(policies: list[Policy], out: _Report) -> None:
    for tool in sorted({p.tool for p in policies}):
        mine = [p for p in policies if p.tool == tool]
        reports = [p for p in mine if p.blocks is False]
        unsure = [p for p in mine if p.blocks is None]
        if tool == TETRAGON:  # each was written to stop something
            for p in reports:
                out.find(
                    f"{tool}:{p.name}",
                    "high",
                    f"{p.name} is written to stop an attack and only watches it",
                    f"{p.why} ({p.where}).",
                    "Remove the policy-mode option, or set it to enforce once its events look right.",
                )
        elif tool != RHACS and len(reports) == len(mine):
            out.find(
                f"{tool}:only-reports",
                "high",
                f"{tool} is installed and blocks nothing",
                f"None of its {len(mine)} policies in these files refuses anything: they only report.",
                "Pick the policies nothing breaks any more and make those block.",
                [p.name for p in mine],
            )
        for p in unsure:
            out.open(f"{tool}:{p.name}", f"{p.name} ({p.where}): whether it blocks is not known: {p.why}")


def _keys(f: dict[str, Any]) -> list[str]:
    return [f"{f['key']}@{x}" for x in f["on"]] if f["each"] else [str(f["key"])]


def _answer(
    out: _Report, policies: list[Policy], tools: list[str], nodes: int, asked: set[str], visible: Any
) -> dict[str, Any]:
    known = {k for f in out.findings for k in _keys(f)} | {str(u["key"]) for u in out.unsettled}
    for a in sorted(asked - known):
        out.open("", f"nothing here is accepted as {a}: give it exactly as the report prints it")
    take = asked & known
    rows = []
    for f in out.findings:
        left = [k for k in _keys(f) if k not in take]
        rows.append({**f, "left": left, "accepted": not left})
    rows.sort(key=lambda f: (f["accepted"], ("high", "medium", "low").index(f["severity"]), f["key"]))
    unsettled = [u for u in out.unsettled if u["key"] not in take]
    counted = [f for f in rows if not f["accepted"]]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: dict[str, Any] = clean(
        {
            "verdict": "not-protecting" if counted else "not-determined" if unsettled else "ok",
            "tools": sorted(tools),
            "nodes": nodes,
            "findings": [
                {
                    "title": f["title"],
                    "severity": f["severity"],
                    "detail": f["detail"],
                    "fix": f["fix"],
                    "on": f["on"],
                    "acceptAs": f["left"] or _keys(f),
                    "accepted": f["accepted"],
                }
                for f in rows
            ],
            "policies": [
                {"tool": p.tool, "policy": p.name, "where": p.where, "blocks": p.blocks, "why": p.why}
                for p in sorted(policies, key=lambda p: (p.tool, p.name))
            ],
            "notDetermined": [{"what": u["what"], "acceptAs": u["key"]} for u in unsettled],
            "acceptedUndetermined": [{"what": u["what"]} for u in out.unsettled if u["key"] in take],
            "notes": out.notes,
            "limits": _LIMITS,
        }
    )
    return answer


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "not-protecting": 1}.get(str(r["verdict"]), 5)


def text(r: dict[str, Any]) -> str:
    from kube_noob.sanitize import argument

    lines = [
        f"kube-noob posture guards: {r['verdict']}",
        f"read: {', '.join(r['tools']) or 'no security tool'}; {len(r['policies'])} policies, {r['nodes']} node(s)",
    ]
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        if f["on"]:
            more = f" and {len(f['on']) - 5} more" if len(f["on"]) > 5 else ""
            lines.append(f"  {', '.join(f['on'][:5])}{more}")
        lines.append(f"  {f['detail']}")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            more = f" (and one for each of {len(f['acceptAs']) - 1} more)" if len(f["acceptAs"]) > 1 else ""
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {argument(f['acceptAs'][0])}{more}"]
    for title, blocks in (("blocks", True), ("does not block", False)):
        held = [p for p in r["policies"] if p["blocks"] is blocks]
        if held:
            lines.append(f"{title}:")
            lines += [f"  - {p['policy']}: {p['why']}" for p in held]
    if r["notDetermined"]:
        lines.append("not determined:")
        for x in r["notDetermined"]:
            lines.append(f"  - {x['what']}")
            if x["acceptAs"]:
                lines.append(f"    looked into and fine? --accept {argument(x['acceptAs'])}")
    for title, rows in (
        ("not determined, accepted with --accept and not counted", [x["what"] for x in r["acceptedUndetermined"]]),
        ("worth knowing, not counted", r["notes"]),
        ("limits", r["limits"]),
    ):
        if rows:
            lines.append(f"{title}:")
            lines += [f"  - {x}" for x in rows]
    return "\n".join(lines)

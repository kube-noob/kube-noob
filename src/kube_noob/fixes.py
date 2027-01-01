"""``kube-noob posture fixes``: which of a scanner's fixes break something, before one of them is applied (G725).

A scan of a cluster ends in a list of a hundred failed controls. Each has the field to change and the value to give it,
and nothing says what happens then. So the list stays as it is, or somebody applies it on a Friday. This reads the
report of Kubescape, makes each fix the change that it is, and asks about that what ``kube-noob plan`` asks about every
change. Then it says of each:

- **breaks**: the API server refuses it, no new pod starts, or something that runs is lost;
- **holds**: everything that decides it was read, and nothing is lost;
- **try it**: nothing that runs is lost, and whether the program can live with it shows only when it runs. The question
  to ask is named, and ``--canary`` writes a pod to ask it with, which gets no traffic;
- **yours**: the report leaves the value to you, or names no change;
- **done**: the object here already has it.

The same change is asked for by several controls, and is told once. What the report did not look at is named, because a
control that was skipped is not one that passed. Nothing is changed and nothing is sent.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import change, contradicts, impact, rights
from kube_noob.errors import KubeNoobError
from kube_noob.impact import _active, _name, _ns, _ready, _sub

Obj = dict[str, Any]
Path = tuple[str | int, ...]

MAX_CONTROLS = 400_000
CANARY = "kube-noob.io/canary-of"
ANSWERS = "kube-noob.io/canary-asks"
_STEP = re.compile(r"([^.\[\]]+)|\[([^\[\]]+)\]")
_PLAIN = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\Z")
_NUMBERS = {"runAsUser", "runAsGroup", "fsGroup", "replicas", "terminationGracePeriodSeconds"}
_ROLLED = ("Deployment", "StatefulSet", "DaemonSet")
_ORDER = ("breaks", "holds", "try", "not-determined", "yours", "done")
_HARM = [k for k, _ in impact._SECTIONS if k not in {"reduces", "deletes"}]
LIMITS = [
    "It asks whether a fix breaks something, and not whether it is worth doing: that is the scanner's word.",
    "A fix is judged as a patch of the object in the cluster. Where a chart or GitOps holds it, change it there.",
    "It is a reading of one moment, from the files given.",
    "A canary starts the program a second time: one that takes work from a queue takes real work. That it became ready "
    "shows that it starts with the fixes, and not that it can do everything with them. Policies of a network plugin "
    "itself, such as Cilium's, are not read, and may hold it in another way.",
]

#: What only a running program can answer, by the last words of the field.
_ASKS = {
    "readOnlyRootFilesystem": "does it write anywhere outside its volumes (a cache, a pid file, /tmp)?",
    "allowPrivilegeEscalation": "does it start anything through sudo, or a program that has capabilities of its own?",
    "privileged": "does it use devices, mounts or kernel settings of its node?",
    "drop": "does it use the capability (NET_RAW: ping and raw sockets)?",
    "automountServiceAccountToken": "does it talk to the API server?",
    "type": "does it make system calls that the runtime's profile does not allow?",
    "runAsUser": "can that user read its files, write where it writes, and open its ports?",
    "runAsGroup": "can that group read its files and write where it writes?",
    "runAsNonRoot": "can it work as the user it gets?",
    "labels": "does anything go by this label: a policy, something that adds a sidecar, or the program itself?",
    "readOnly": "does it write into this mount?",
    "hostNetwork": "does it listen on an address of its node, or is it reached there?",
    "hostPID": "does it look at processes of its node?",
    "hostIPC": "does it share memory with processes of its node?",
}


class FixError(ValueError):
    """What was given is no report this reads."""


# -- the report ---------------------------------------------------------------------------------------------------


@dataclass
class Ask:
    """One field of one object that the report wants to be otherwise."""

    who: tuple[str, str, str]  # kind, namespace, name
    path: Path
    value: Any  # None takes the field away
    controls: dict[str, str] = field(default_factory=dict)  # id -> title
    yours: str = ""  # why there is nothing to rehearse


@dataclass
class Scan:
    asks: list[Ask] = field(default_factory=list)
    failed: int = 0  # controls that failed, each counted once for an object
    lines: int = 0  # the changes the report lists, with every repetition
    passed: int = 0
    skipped: dict[str, str] = field(default_factory=dict)  # control -> title: nobody looked
    bare: dict[tuple[str, str, str], dict[str, str]] = field(default_factory=dict)  # failed, and no change is named
    unread: list[str] = field(default_factory=list)


def _dicts(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def path_of(text: str) -> Path | None:
    """``spec.containers[0].image`` and ``metadata.labels[app.kubernetes.io/name]``, or None when it is neither."""
    out: list[str | int] = []
    at = 0
    for m in _STEP.finditer(text):
        between = text[at : m.start()]
        if between not in ({"", "."} if out else {""}) or (m[1] is not None and out and between != "."):
            return None
        at = m.end()
        out.append(m[1] if m[1] is not None else int(m[2]) if re.fullmatch(r"[0-9]{1,6}", m[2]) else m[2])
    return tuple(out) if out and at == len(text) else None


def _value(path: Path, text: str) -> Any:
    if {"labels", "annotations", "matchLabels", "nodeSelector"} & set(path[:-1]):
        return text  # the API takes nothing but text there
    if text in {"true", "false"}:
        return text == "true"
    if path[-1] in _NUMBERS and re.fullmatch(r"[0-9]{1,10}", text):
        return int(text)
    return text


def _subject(rid: Any) -> tuple[str, str, str] | None:
    """Kind, namespace and name out of ``apps/v1/shop/Deployment/web`` or ``path=1/api=apps/v1/shop/Deployment/web``.
    Another API can have a kind of the same name, and then the kind is told with its group."""
    said = str(rid).rpartition("api=")[2]
    parts = said.split("/")
    if len(parts) == 4 and re.fullmatch(r"v[0-9][a-z0-9]*", parts[0]):
        parts.insert(0, "")
    if len(parts) != 5 or not (parts[1] and parts[3] and parts[4]):
        return None
    group, _, ns, kind, name = parts
    known = next((g for _, k, g in impact._KINDS.values() if k == kind), None)
    return (kind if known is None or known == group else f"{kind}.{group or 'v1'}", ns, name)


def read(text: str) -> Scan:
    """Kubescape's JSON report (`--format json`), as version 4 writes it."""
    from kube_noob.sanitize import MAX_JSON_DEPTH_FILE, loads_bounded

    try:
        doc = loads_bounded(text, MAX_JSON_DEPTH_FILE)
    except (ValueError, RecursionError):
        raise FixError("the report is not JSON this can read") from None
    if (
        not isinstance(doc, dict)
        or not isinstance(doc.get("summaryDetails"), dict)
        or not isinstance(doc.get("results"), list)
    ):
        raise FixError("this is no report of Kubescape: write one with `kubescape scan --format json --output FILE`")
    scan = Scan()
    made: dict[Any, Ask] = {}
    listed = doc["summaryDetails"].get("controls") or {}
    if not isinstance(listed, dict):
        raise FixError("the report's list of controls is not one this can read")
    claimed = set()
    for cid, c in listed.items():
        state = c.get("status") if isinstance(c, dict) else None
        if state == "failed":
            claimed.add(str(cid))
        elif state == "skipped":
            scan.skipped[str(cid)] = str(c.get("name") or "")
        elif state != "passed":
            scan.unread.append(f"{str(cid)[:60]}: whether it passed is not said in a way this can read")
    seen, found = 0, set()
    for at, r in enumerate(doc["results"]):
        rows = r.get("controls") if isinstance(r, dict) else None
        if not isinstance(rows, list) or not all(isinstance(c, dict) for c in rows):
            scan.unread.append(f"result {at + 1} of the report is not one this can read")
            continue
        who = _subject(r.get("resourceID"))
        for c in rows:
            seen += 1
            if seen > MAX_CONTROLS:
                raise FixError(f"the report has more than {MAX_CONTROLS:,} results")
            cid, title, state = str(c.get("controlID")), str(c.get("name") or ""), _sub(c, "status", "status")
            if state == "passed":
                scan.passed += 1
            elif state == "skipped":
                scan.skipped.setdefault(cid, title)
            elif state == "failed":
                found.add(cid)
                scan.failed += 1
                _failed(scan, made, who, str(r.get("resourceID")), cid, title, c)
            else:
                scan.unread.append(
                    f"{cid[:60]} on {str(r.get('resourceID'))[:120]}: whether it passed is not said in a "
                    "way this can read"
                )
    for cid in sorted(claimed - found):
        scan.unread.append(f"{cid[:60]} failed, says the summary, and the report does not say for which object")
    return scan


def _failed(
    scan: Scan, made: dict[Any, Ask], who: tuple[str, str, str] | None, rid: str, cid: str, title: str, c: Obj
) -> None:
    named = False
    for rule in _dicts(c.get("rules")):
        for p in _dicts(rule.get("paths")):
            fix, gone = p.get("fixPath"), p.get("deletePath")
            text = fix.get("path") if isinstance(fix, dict) else None
            if not text and not gone:
                continue
            named, scan.lines = True, scan.lines + 1
            # A control can be about one object and change another: a workload, and the binding of its account.
            on = _subject(p["resourceID"]) if p.get("resourceID") else who
            path = path_of(str(text or gone))
            value = fix.get("value") if text and isinstance(fix, dict) else None
            if on is None or path is None or (text and not isinstance(value, str)):
                what = "which object it changes" if on is None else f"its field or value ({str(text or gone)[:120]!r})"
                scan.unread.append(f"{cid} on {rid[:120]}: {what} cannot be read")
                continue
            if text:
                value = _value(path, str(value))
            elif path[-1] == "privileged":
                value = False  # the same thing, asked for in two ways
            key = (on, path, json.dumps(value, sort_keys=True))
            ask = made.get(key)
            if ask is None:
                ask = made[key] = Ask(on, path, value)
                if text and isinstance(value, str) and "YOUR_" in value:
                    ask.yours = "the report leaves the value to you"
                scan.asks.append(ask)
            ask.controls[cid] = title
    if not named and who is None:
        scan.unread.append(f"{cid} on {rid[:120]}: which object that is cannot be told")
    elif not named and who is not None:
        scan.bare.setdefault(who, {})[cid] = title


def _said(who: tuple[str, str, str]) -> str:
    kind, ns, name = who
    return f"{kind} {ns}/{name}" if ns else f"{kind} {name}"


# -- one fix as a patch -------------------------------------------------------------------------------------------


@dataclass
class Row:
    ask: Ask
    verdict: str = "not-determined"
    at: str = ""  # the field as a person says it, with the container's name for its number
    why: list[str] = field(default_factory=list)
    question: str = ""
    command: str = ""
    with_: list[str] = field(default_factory=list)  # fields that have to change with it
    notes: list[str] = field(default_factory=list)
    patch: Any = None


def _at(o: Any, path: Path) -> Any:
    for step in path:
        if isinstance(step, int):
            o = o[step] if isinstance(o, list) and step < len(o) else None
        else:
            o = o.get(step) if isinstance(o, dict) else None
    return o


def _patch(live: Any, path: Path, value: Any) -> Any:
    """The strategic merge patch that sets one field. Raises FixError where a patch cannot say it."""
    step, rest = path[0], path[1:]
    if isinstance(step, int):
        raise FixError("the field stands in a list of lists")
    now = live.get(step) if isinstance(live, dict) else None
    if not rest:
        return {step: value}
    if not isinstance(rest[0], int):
        return {step: _patch(now, rest, value)}
    items = now if isinstance(now, list) else []
    at, rest = rest[0], rest[1:]
    if not rest:
        if value is None:
            raise FixError("it takes an entry out of a list, and what stands in its place is for you to say")
        if any(isinstance(i, dict) for i in items) or isinstance(value, dict):
            raise FixError("it puts an entry into a list of objects")
        return {step: [*items, value] if value not in items else list(items)}
    key = change._key(step, items)
    if at >= len(items) or not isinstance(items[at], dict) or key is None or items[at].get(key) is None:
        raise FixError("the object here has no such entry: it is not the one that was scanned")
    if rest[0] == key:
        raise FixError(f"it changes the {key} of an entry, which makes it another one")
    return {step: [{key: items[at][key], **_patch(items[at], rest, value)}]}


def _joined(live: Obj, patches: Iterable[Any]) -> Any:
    """Several patches of one object as one."""

    def both(a: Any, b: Any, name: str = "") -> Any:
        if isinstance(a, dict) and isinstance(b, dict):
            return {
                k: both(a[k], b[k], k) if k in a and k in b else a.get(k, b.get(k))
                for k in [*a, *(k for k in b if k not in a)]
            }
        if isinstance(a, list) and isinstance(b, list):
            key = change._key(name, [*a, *b])
            if key is None:
                return [*a, *(x for x in b if x not in a)]
            left = {i.get(key): i for i in a}
            for i in b:
                left[i.get(key)] = both(left[i.get(key)], i) if i.get(key) in left else i
            return list(left.values())
        return b

    out: Any = {}
    for p in patches:
        out = both(out, p)
    return out


def _shown(live: Obj, path: Path) -> str:
    """``container web: securityContext.privileged``."""
    for i, step in enumerate(path):
        if step in contradicts._PARTS and i + 1 < len(path) and isinstance(path[i + 1], int):
            name = _sub(_at(live, path[: i + 2]), "name")
            rest = path[i + 2 :]
            rest = rest[:-1] if len(rest) > 1 and isinstance(rest[-1], int) else rest
            return f"container {name if name else path[i + 1]}: {change.shown(rest)}"
    if path[:2] == ("spec", "template"):
        return f"its pods: {change.shown(path[2:])}"
    return change.shown(path)


def _command(who: tuple[str, str, str], patch: Any) -> str:
    kind, ns, name = who
    if kind == "Namespace" and set(patch) == {"metadata"} and set(patch["metadata"]) == {"labels"}:
        pairs = [f"{k}={v}" for k, v in patch["metadata"]["labels"].items()]
        return shlex.join(["kubectl", "label", "namespace", name, *pairs, "--overwrite"])
    where = ["-n", ns] if ns else []
    body = json.dumps(patch, sort_keys=True, separators=(",", ":"))
    return shlex.join(["kubectl", *where, "patch", kind.lower(), name, "-p", body])


# -- what it does -------------------------------------------------------------------------------------------------


class _Object:
    """One object of the report as it is in the files, and the fixes that are asked of it."""

    def __init__(self, world: impact.World, who: tuple[str, str, str], live: Obj) -> None:
        self.w, self.who, self.live = world, who, live
        self.rows: list[Row] = []
        notes, labels = (impact._strings(_sub(live, "metadata", k)) for k in ("annotations", "labels"))
        release = notes.get("meta.helm.sh/release-name") or (
            labels.get("app.kubernetes.io/managed-by") == "Helm" and labels.get("app.kubernetes.io/instance", "?")
        )
        self.by = impact.managed_by(live) or (f"Helm release {release}" if release else "")
        self.pods: list[Obj] = []
        if who[0] in _ROLLED:
            model = impact._Model(world, impact._Args("patch"), who[1] or "default")
            self.pods = [p for p in model.pods_of(who[0], live) if _active(p)]

    def ask(self, patch: Any) -> Obj:
        return impact.plan(_command(self.who, patch), lambda context: (self.w, context, None))

    def judge(self, row: Row) -> None:
        said = self.ask(row.patch)
        row.command = _command(self.who, row.patch)
        row.why = [x for k in _HARM for x in said[k]]
        if said["verdict"] == "deny":
            row.verdict = "breaks"
        elif said["verdict"] != "allow" and not _a_try_tells(said):
            row.why = list(said["notDetermined"])
        elif said["verdict"] == "allow" and not self.in_pods(row.ask.path):
            row.verdict = "holds"
        elif said["verdict"] == "allow" and (why := self.settled(row)):
            row.verdict, row.why = "holds", [why]
        else:
            row.verdict, row.question, row.why = "try", _question(row.ask.path), list(said["notDetermined"])

    def in_pods(self, path: Path) -> bool:
        """Whether the field is one of its pods, so that a program runs with it."""
        if self.who[0] == "Pod" or not isinstance(_sub(impact.template_of(self.live), "spec"), dict):
            return self.who[0] == "Pod"
        return "template" in path

    def settled(self, row: Row) -> str:
        """Why the program cannot notice this one, or ""."""
        path, value, last = row.ask.path, row.ask.value, row.ask.path[-1]
        spec = _sub(impact.template_of(self.live), "spec")
        if last == "automountServiceAccountToken" and value is False:
            tokens = sum(rights.holds_token(p) for p in self.pods)
            return "no pod of it that runs has a token" if self.pods and tokens == 0 else ""
        box = next((_at(self.live, path[: i + 2]) for i, s in enumerate(path) if s in contradicts._PARTS), None)
        if box is not None and last == "runAsNonRoot":
            user = contradicts.asked(spec, box, "runAsUser")
            return f"it runs as user {user} already" if isinstance(user, int) and user else ""
        return ""

    def companions(self, row: Row) -> None:
        """A fix that is refused because of a field which another fix of the same report changes."""
        if not any("the API server refuses it" in w for w in row.why):
            return
        for other in self.rows:
            if other is row or other.patch is None or other.ask.path == row.ask.path or other.with_:
                continue
            both = _joined(self.live, [row.patch, other.patch])
            said = self.ask(both)
            if not any("the API server refuses it" in w for k in _HARM for w in said[k]):
                row.with_, row.patch = [other.at], both
                alone = row.why[0].partition(": ")[2] or row.why[0]
                row.question = ""
                self.judge(row)
                if row.verdict == "try" and other.verdict == "try":
                    row.question = " ".join(dict.fromkeys(filter(None, (row.question, other.question))))
                row.notes.append(f"alone it is refused: {alone}. Apply it with {other.at}")
                return


def _a_try_tells(said: Obj) -> bool:
    """Whether all that is not known is what one pod that runs would show."""
    asks = ("asks for runAsNonRoot and names no user", "get no token of ")
    open_ = said["notDetermined"]
    other = [w for w in open_ if not any(a in w for a in asks)]
    return bool(said["verdict"] == "allow" or (said["verdict"] == "not-determined" and open_ and not other))


def _question(path: Path) -> str:
    return next((_ASKS[str(s)] for s in reversed(path) if str(s) in _ASKS), "can its program live with that?")


# -- a pod to ask with --------------------------------------------------------------------------------------------


#: Volumes that are made for one pod and go with it. Anything else may be shared or kept.
_OWN = {"emptyDir", "configMap", "secret", "projected", "downwardAPI", "image"}


def _unfit(obj: _Object, spec: Obj) -> str:
    """Why a second copy of this pod is not put beside the first, or ""."""
    if obj.who[0] not in {"Deployment", "DaemonSet"}:
        return f"a pod of a {obj.who[0]} is not started a second time here"
    for v in _dicts(spec.get("volumes")):
        if other := sorted(set(v) - {"name"} - _OWN):
            return f"its volume {v.get('name')} is a {other[0]}, and two of it may write there"
    if any(c.get("restartPolicy") != "Always" for c in _dicts(spec.get("initContainers"))):
        return "it has init containers, and what they do once may not be meant to be done again"
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(key) is True:
            return f"it uses {key}, and two of it on a node are in each other's way"
    if any(p.get("hostPort") for c in contradicts.boxes(spec) for p in _dicts(c.get("ports"))):
        return "it takes a port of its node"
    held = obj.w.items("networkpolicies", obj.who[1])
    if held is None:
        return "the NetworkPolicies were not read, and a pod without its labels may be held by none of them"
    labels = impact._strings(_sub(impact.template_of(obj.live), "metadata", "labels"))
    for p in held:
        if impact.selects(_sub(p, "spec", "podSelector") or {}, labels) != impact.selects(
            _sub(p, "spec", "podSelector") or {}, _LABELS
        ):
            return f"NetworkPolicy {_name(p)} goes by its labels, and a pod without them has other connections"
    return ""


_LABELS = {"app.kubernetes.io/managed-by": "kube-noob"}


def _asks_of(obj: _Object, rows: Sequence[Row]) -> tuple[str, Obj]:
    """What a canary with these fixes is a canary of: the sum of its spec, and the spec."""
    after = change.patched(obj.live, _joined(obj.live, [r.patch for r in rows]), "strategic")
    spec = copy.deepcopy(_sub(impact.template_of(after), "spec"))
    said = json.dumps(spec, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(said.encode()).hexdigest()[:40], spec


def _canary(obj: _Object) -> tuple[Obj | None, str]:
    """A pod with every fix that only a running program can judge. It has none of the workload's labels, so no Service,
    budget or NetworkPolicy takes it for one of them."""
    rows = [r for r in obj.rows if r.verdict == "try"]
    if not rows:
        return None, ""
    if why_not := _unfit(obj, _sub(impact.template_of(obj.live), "spec") or {}):
        return None, why_not
    said = obj.ask(_joined(obj.live, [r.patch for r in rows]))
    if not _a_try_tells(said):
        why = [x for k in _HARM for x in said[k]] or said["notDetermined"]
        return None, f"together they do not get through: {why[0]}"
    sum_, spec = _asks_of(obj, rows)
    kind, ns, name = obj.who
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"{name[:40].rstrip('.-')}-canary-{sum_[:8]}",
            "namespace": ns,
            "labels": dict(_LABELS),
            "annotations": {CANARY: f"{kind}/{name}", ANSWERS: sum_},
        },
        "spec": {**spec, "restartPolicy": "Always"},
    }, ""


def _as_written(pod: Obj, want: Obj) -> str:
    """What the pod that ran has otherwise than the canary was written, or "". Admission fills in some."""
    spec = copy.deepcopy(pod.get("spec"))
    if not isinstance(spec, dict):
        return "spec"
    for k in ("nodeName", "priority", "preemptionPolicy", "serviceAccount"):
        if k not in want:
            spec.pop(k, None)
    if "serviceAccountName" not in want and spec.get("serviceAccountName") == "default":
        del spec["serviceAccountName"]
    if "tolerations" not in want:
        spec["tolerations"] = [
            t
            for t in _dicts(spec.get("tolerations"))
            if t.get("key") not in {"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"}
        ]
    token = {
        v.get("name")
        for v in _dicts(spec.get("volumes"))
        if str(v.get("name")).startswith("kube-api-access-") and "projected" in v
    }
    spec["volumes"] = [v for v in _dicts(spec.get("volumes")) if v.get("name") not in token]
    for c in contradicts.boxes(spec):
        c["volumeMounts"] = [m for m in _dicts(c.get("volumeMounts")) if m.get("name") not in token]
    want = copy.deepcopy(want)
    for c in contradicts.boxes(want):  # the API server asks for what a container is limited to, where it asks for none
        if most := _sub(c, "resources", "limits"):
            c["resources"]["requests"] = {**most, **(_sub(c, "resources", "requests") or {})}
    found = next(change.differences({"spec": want}, {"spec": spec}), None)
    return change.shown(found[0]) if found else ""


def _tried(obj: _Object, pods: Sequence[Obj]) -> tuple[str, str] | None:
    """What the canaries in the files say: ("holds", "try" or "not-determined", why), or None without one."""
    rows = [r for r in obj.rows if r.verdict == "try"]
    if not rows:
        return None
    sum_, spec = _asks_of(obj, rows)
    mine = [p for p in pods if _sub(p, "metadata", "annotations", ANSWERS) == sum_ and _ns(p) == obj.who[1]]
    said = [_one_try(p, {**spec, "restartPolicy": "Always"}) for p in mine]
    return min(said, key=lambda x: ("not-determined", "try", "holds").index(x[0])) if said else None


def _one_try(p: Obj, want: Obj) -> tuple[str, str]:
    name = f"pod {_name(p)}"
    if _sub(p, "metadata", "deletionTimestamp"):
        return "not-determined", f"{name} was tried and is being deleted"
    if other := _as_written(p, want):
        return "not-determined", f"{name} is not as it was written ({other} differs), so it shows nothing"
    said = [*_dicts(_sub(p, "status", "initContainerStatuses")), *_dicts(_sub(p, "status", "containerStatuses"))]
    for s in said:
        waits = _sub(s, "state", "waiting", "reason")
        if (
            s.get("restartCount")
            or _sub(s, "state", "terminated")
            or waits not in {None, "ContainerCreating", "PodInitializing"}
        ):
            more = _sub(s, "state", "waiting", "message") or _sub(s, "lastState", "terminated", "reason") or ""
            how = f"is in {waits}" if waits else "ended"
            return "not-determined", (
                f"{name} has all of these together and did not stay up: container {s.get('name')} {how}. {more}".strip()
                + " Try them one at a time"
            )
    names = {c.get("name") for c in contradicts.boxes(want)}
    up = {s.get("name") for s in said if s.get("ready") is True and _sub(s, "state", "running")}
    if _ready(p) is not True or _sub(p, "status", "phase") != "Running" or not names <= up:
        return "not-determined", f"{name} was tried and is not ready yet"
    blind = [str(c.get("name")) for c in _dicts(want.get("containers")) if not c.get("readinessProbe")]
    if blind:
        return "try", (
            f"{name} started with it and runs. Container {blind[0]} has no readiness probe, so that it works "
            "is for you to see"
        )
    return "holds", f"{name} was tried with it, became ready and did not restart"


# -- the report ---------------------------------------------------------------------------------------------------


def _live(world: impact.FileWorld, who: tuple[str, str, str]) -> Obj | None:
    kind, ns, name = who
    plural = next((p for p, k in impact._KIND_OF.items() if k == kind), None)
    if plural is None:
        return None
    found = [o for o in world.look(plural, ns or None) if _name(o) == name]
    return found[0] if len(found) == 1 else None  # a scan of files may not say the namespace


def _misses(live: Obj, path: Path, gone: bool) -> str:
    """Why this is not the object that was scanned, or ""."""
    at: Any = live
    for n, step in enumerate(path):
        if isinstance(step, int):
            last = n == len(path) - 1 and not gone
            if not last and (not isinstance(at, list) or step >= len(at)):
                return f"the object here has no {change.shown(path[: n + 1])}: it is not the one that was scanned"
        elif at is not None and not isinstance(at, dict):
            return f"the object here has something else at {change.shown(path[:n])}"
        at = (
            (at[step] if isinstance(at, list) and step < len(at) else None)
            if isinstance(step, int)
            else (at.get(step) if isinstance(at, dict) else None)
        )
    return ""


def _not_taken(live: Obj, patch: Any) -> str:
    """What the API's own schema has against the object with this patch and not against the object as it is, or ""."""
    from kube_noob.schemas.validate import validate_documents
    from kube_noob.yamlio import load_documents

    def against(o: Obj) -> tuple[set[str], list[str]]:
        bare = {k: v for k, v in o.items() if k != "status"}
        found, notes = validate_documents(load_documents(json.dumps(bare)))
        return {f"{f.path}: {f.message}" for f in found}, notes

    was, _ = against(live)
    then, notes = against(change.patched(live, patch, "strategic"))
    if notes:
        return "the fields of this kind are not known here, so whether the API server takes the change is not known"
    return f"the API server does not know it so: {sorted(then - was)[0]}" if then - was else ""


def _without_the_open_ones(asks: list[Ask]) -> list[Ask]:
    """Without the value that one control leaves open and another names."""
    out = []
    for a in asks:
        other = [b for b in asks if b is not a and not b.yours and b.path[: len(a.path)] == a.path] if a.yours else []
        if not other:
            out.append(a)
        for b in other:
            b.controls |= a.controls
    return out


def _read_object(world: impact.FileWorld, who: tuple[str, str, str], asks: list[Ask], report: Obj) -> _Object | None:
    live = _live(world, who)
    if live is None:
        known = who[0] in impact._KIND_OF.values()
        why = "it is not in the files" if known else f"what a change of a {who[0]} does is not modelled"
        report["notDetermined"].append(f"{_said(who)}: {why}, so its {len(asks)} fixes are not rehearsed")
        return None
    if not who[1] and who[0] not in impact._CLUSTER_WIDE:
        who = (who[0], _ns(live), who[2])
    obj = _Object(world, who, live)
    for a in _without_the_open_ones(asks):
        row = Row(a, at=_shown(live, a.path))
        obj.rows.append(row)
        if a.yours:
            row.verdict, row.why = "yours", [a.yours]
            continue
        if why := _misses(live, a.path, a.value is None):
            row.why = [why]
            continue
        now = _at(live, a.path)
        if a.path[-1] == "privileged" and a.value is False and now is None:
            row.verdict, row.why = "done", ["a container is not privileged unless it says so"]
            continue
        inside = isinstance(a.path[-1], int) and a.value is not None
        held = _at(live, a.path[:-1]) if inside else None
        if (inside and isinstance(held, list) and (a.value in held or (a.path[-2] == "drop" and "ALL" in held))) or (
            not inside and (now == a.value if a.value is not None else now is None)
        ):
            row.verdict, row.why = "done", ["the object here has it already"]
            continue
        try:
            row.patch = _patch(live, a.path, a.value)
        except FixError as exc:
            row.verdict, row.why = "yours", [str(exc)]
            continue
        if why := _not_taken(live, row.patch):
            row.patch, row.why = None, [why]
    return obj


def report(text: str, exported: str, complete: bool) -> tuple[Obj, list[Obj]]:
    """The answer, and the canary pods that would settle what is open."""
    from kube_noob.sanitize import visible

    scan = read(text)
    try:
        world = impact.FileWorld(exported, complete)
    except KubeNoobError as exc:
        raise FixError(str(exc)) from exc
    out: Obj = {"notDetermined": [*scan.unread], "objects": []}
    by: dict[tuple[str, str, str], list[Ask]] = {}
    for a in scan.asks:
        by.setdefault(a.who, []).append(a)
    canaries: list[Obj] = []
    everywhere = world.look("pods")

    def clean(values: Iterable[str]) -> list[str]:
        return [visible(v) for v in dict.fromkeys(values)]

    counts = dict.fromkeys(_ORDER, 0)
    for who, asks in sorted(by.items()):
        obj = _read_object(world, who, asks, out)
        if obj is None:
            counts["not-determined"] += len(asks)
            continue
        todo = [r for r in obj.rows if r.patch is not None]
        for row in todo:
            obj.judge(row)
        for row in todo:
            if row.verdict == "breaks":
                obj.companions(row)
        tried = _tried(obj, everywhere)
        if tried is not None:
            for row in obj.rows:
                if row.verdict == "try":
                    row.verdict, row.why = tried[0], [tried[1]]
                    row.question = row.question if tried[0] == "try" else ""
        canary, why_not = _canary(obj) if tried is None else (None, "")
        if canary is not None:
            canaries.append(canary)
        ready = [r for r in obj.rows if r.verdict == "holds"]
        together = _together(obj, ready, tried is not None and tried[0] == "holds")
        for r in obj.rows:
            counts[r.verdict] += 1
        out["objects"].append(
            {
                "object": visible(_said(obj.who)),
                "managedBy": obj.by or None,
                "fixes": [
                    {
                        "field": visible(r.at),
                        "value": visible(r.ask.value) if isinstance(r.ask.value, str) else r.ask.value,
                        "verdict": r.verdict,
                        "why": clean(r.why),
                        "question": r.question or None,
                        "with": clean(r.with_),
                        "notes": clean(r.notes),
                        "controls": [
                            {"id": visible(c), "title": visible(t)} for c, t in sorted(r.ask.controls.items())
                        ],
                        "command": visible(r.command) or None,
                    }
                    for r in sorted(obj.rows, key=lambda r: (_ORDER.index(r.verdict), r.at))
                ],
                "command": visible(together) or None,
                "canary": visible(_name(canary)) if canary else None,
                "noCanary": visible(why_not) or None,
            }
        )
    bare = [
        {
            "object": visible(_said(w)),
            "controls": [{"id": visible(c), "title": visible(t)} for c, t in sorted(cs.items())],
        }
        for w, cs in sorted(scan.bare.items())
    ]
    looked = scan.failed + scan.passed
    if not looked:
        out["notDetermined"].append("the report has no result for any object, which is not a clean one")
    harm = counts["breaks"] > 0
    open_ = bool(out["notDetermined"]) or any(counts[k] for k in ("try", "not-determined", "yours")) or bool(bare)
    return {
        "verdict": "breaks" if harm else "not-determined" if open_ else "holds",
        "failedControls": scan.failed,
        "listed": scan.lines,
        "fixes": sum(counts.values()),
        "counts": counts,
        "objects": out["objects"],
        "noFixNamed": bare,
        "notChecked": [{"id": visible(c), "title": visible(t)} for c, t in sorted(scan.skipped.items())],
        "notDetermined": clean(out["notDetermined"]),
        "source": world.source,
        "limits": LIMITS,
    }, canaries


def _together(obj: _Object, rows: list[Row], tried: bool) -> str:
    """One command for every fix that holds, when they hold together and nothing else writes the object."""
    if not rows or obj.by or not all(map(_PLAIN.match, filter(None, obj.who[1:]))):
        return ""
    by: dict[Path, Row] = {}
    for row in rows:
        other = by.get(row.ask.path)
        if other is not None and {row.ask.value, other.ask.value} != {"baseline", "restricted"}:
            return ""  # the report asks for two values of one field
        if other is None or row.ask.value == "restricted":
            by[row.ask.path] = row
    patch = _joined(obj.live, [r.patch for r in by.values()])
    said = obj.ask(patch)
    through = said["verdict"] == "allow" or (tried and _a_try_tells(said))
    return _command(obj.who, patch) if through else ""


def exit_code(r: Obj) -> int:
    return {"holds": 0, "breaks": 1}.get(str(r["verdict"]), 5)


_TITLES = {
    "breaks": "breaks something",
    "holds": "can go in now",
    "try": "nothing read here speaks against it, and only the program can say the rest",
    "not-determined": "not determined",
    "yours": "needs your word",
    "done": "already so",
}


def text(r: Obj) -> str:
    n = r["counts"]
    lines = [
        f"kube-noob posture fixes: {r['verdict']}",
        f"  {r['failedControls']} failed controls list {r['listed']} changes, which are {r['fixes']} different ones",
        *(f"  {n[k]:>4}  {t}" for k, t in _TITLES.items() if n[k]),
        f"  read from: {r['source']}",
    ]
    for o in r["objects"]:
        lines += ["", o["object"] + (f" (held by {o['managedBy']}: change it there)" if o["managedBy"] else "")]
        for k, title in _TITLES.items():
            rows = [f for f in o["fixes"] if f["verdict"] == k]
            if not rows:
                continue
            lines.append(f"  {title}:")
            if k in {"yours", "done"}:
                lines.append("    - " + ", ".join(f["field"] for f in rows))
                continue
            for f in rows:
                value = "taken away" if f["value"] is None else json.dumps(f["value"])
                lines.append(f"    - {f['field']} = {value}  [{', '.join(c['id'] for c in f['controls'])}]")
                lines += [f"        {x}" for x in [*f["why"][:3], f["question"], *f["notes"]] if x]
        if o["command"]:
            lines += ["  to apply what can go in now:", f"    {o['command']}"]
        if o["canary"]:
            lines.append(f"  to settle the rest: pod {o['canary']} (--canary FILE writes it)")
        if o["noCanary"]:
            lines.append(f"  no canary is written: {o['noCanary']}")
    _section(
        lines,
        "failed, and the report names no change",
        [f"{b['object']}: {', '.join(c['id'] + ' ' + c['title'] for c in b['controls'])}" for b in r["noFixNamed"]],
    )
    _section(
        lines, "not checked by the scanner, which is not a pass", [f"{c['id']} {c['title']}" for c in r["notChecked"]]
    )
    _section(lines, "not determined", r["notDetermined"])
    _section(lines, "limits", r["limits"])
    return "\n".join(lines)


def _section(lines: list[str], title: str, rows: Sequence[str], most: int = 20) -> None:
    if rows:
        lines += ["", f"{title}:", *(f"  - {x}" for x in rows[:most])]
        if len(rows) > most:
            lines.append(f"  - and {len(rows) - most} more (--format json lists all of them)")


__all__ = ["FixError", "exit_code", "path_of", "read", "report", "text"]

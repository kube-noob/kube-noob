"""RHACS policies asked about files: manifests, the processes a sensor saw, and the API server's audit log (G691).

``kube_noob.rhacs_engine`` decides one policy on one object. Here the objects come from: :func:`check` asks the
deploy-time policies about every workload of the manifests, and :func:`runtime` asks the runtime policies about each
process of Tetragon's export and each request of an audit log. Neither needs Central, a sensor or a cluster.

What an input does not hold is not determined. A policy that no input can answer (a network flow, a file that was
touched) is named and is no pass, and so are the requests that StackRox's own reader leaves out before it asks a
policy: a list of every Secret is one of them.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from kube_noob import rhacs, sanitize
from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_objects as obj

Obj = dict[str, Any]
Owner = tuple[str, str, str]

#: The most processes that are held at once, to find what started what.
MAX_PROCESSES = 500_000
MAX_ROWS = 20_000
_SEVERITY = {
    "CRITICAL_SEVERITY": "critical",
    "HIGH_SEVERITY": "high",
    "MEDIUM_SEVERITY": "medium",
    "LOW_SEVERITY": "low",
}
_ORDER = ("critical", "high", "medium", "low", "")
_BLOCKS = {
    "SCALE_TO_ZERO_ENFORCEMENT": "scales to zero", "UNSATISFIABLE_NODE_CONSTRAINT_ENFORCEMENT": "makes unschedulable",
    "KILL_POD_ENFORCEMENT": "kills the pod", "FAIL_BUILD_ENFORCEMENT": "fails the build",
    "FAIL_KUBE_REQUEST_ENFORCEMENT": "refuses the request", "FAIL_DEPLOYMENT_CREATE_ENFORCEMENT": "refuses to create",
    "FAIL_DEPLOYMENT_UPDATE_ENFORCEMENT": "refuses to update",
}  # fmt: skip


# -- the policies ------------------------------------------------------------------------------------------------------


@dataclass
class Policies:
    held: list[eng.Policy] = field(default_factory=list)
    #: Those StackRox would not run, with its reason. Nothing is guarded by them.
    refused: list[Obj] = field(default_factory=list)
    disabled: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def bundled() -> list[Obj]:
    """The policies StackRox comes with, as they are in its source."""
    text = resources.files("kube_noob").joinpath("data", "rhacs", "default_policies.json").read_text(encoding="utf-8")
    return list(sanitize.loads_bounded(text)["policies"])


def _from_resource(o: Obj) -> Obj:
    """A policy that is kept as a ``SecurityPolicy`` resource, as Central takes it."""
    spec = o.get("spec")
    if not isinstance(spec, dict):
        raise rhacs.RhacsError("a SecurityPolicy without a spec")

    def bare(x: Any) -> Any:
        """An empty scope or label is none: the resource writes one where the export leaves it out."""
        if isinstance(x, dict):
            kept = {k: bare(v) for k, v in x.items()}
            return {k: v for k, v in kept.items() if not (k in _MAYBE and v in ({}, None))}
        return [bare(v) for v in x] if isinstance(x, list) else x

    return {**bare({k: v for k, v in spec.items() if k != "policyName"}), "name": spec.get("policyName"),
            "policyVersion": "1.1"}  # fmt: skip


_MAYBE = frozenset({"deployment", "scope", "label", "clusterLabel", "namespaceLabel", "image", "excludeByKind"})


def raw_policies(files: Iterable[tuple[str, str]]) -> list[Any]:
    """The policies in exports (JSON) and in ``SecurityPolicy`` resources (YAML or JSON)."""
    from kube_noob.yamlio import load_documents

    out: list[Any] = []
    for name, text in files:
        found = 0
        if text.lstrip()[:1] in ("{", "["):
            try:
                data = sanitize.loads_bounded(text)
            except (ValueError, RecursionError) as exc:
                raise rhacs.RhacsError(f"{name}: not JSON: {str(exc)[:120]}") from exc
            held = data.get("policies") if isinstance(data, dict) else data
            if isinstance(data, dict) and "policySections" in data:
                held = [data]
            if isinstance(held, list) and not (isinstance(data, dict) and data.get("kind")):
                if len(held) > rhacs.MAX_POLICIES:
                    raise rhacs.RhacsError(f"{name}: more than {rhacs.MAX_POLICIES} policies")
                out += held
                found = len(held)
        if not found:
            for d in load_documents(text):
                o = d.data
                if (
                    isinstance(o, dict)
                    and o.get("kind") == "SecurityPolicy"
                    and str(o.get("apiVersion")).partition("/")[0] == "config.stackrox.io"
                ):
                    out.append(_from_resource(o))
                    found += 1
        if not found:
            raise rhacs.RhacsError(f"{name}: holds no policy, neither an export nor a SecurityPolicy resource")
    return out


def read_policies(raw: Iterable[Any], only: Sequence[str] = (), without: Sequence[str] = (), every: bool = False
                  ) -> Policies:  # fmt: skip
    """``every`` takes the disabled ones too, which StackRox does not ask."""
    out = Policies()
    used: set[str] = set()
    for r in raw:
        name = r.get("name") if isinstance(r, dict) else None
        name = name if isinstance(name, str) else ""

        def hit(patterns: Sequence[str], name: str = name) -> bool:
            got = [p for p in patterns if fnmatch.fnmatchcase(name.lower(), p.lower())]
            used.update(got)
            return bool(got)

        chosen, dropped = hit(only), hit(without)
        if (only and not chosen) or dropped:
            out.skipped.append(name)
            continue
        try:
            p = eng.read_policy(r)
        except eng.PolicyRefused as exc:
            out.refused.append({"policy": name or "a policy without a name", "why": str(exc)})
            continue
        if p.disabled and not every:
            out.disabled.append(name)
            continue
        out.held.append(p)
    if idle := [p for p in (*only, *without) if p not in used]:
        raise rhacs.RhacsError(f"no policy is called {idle[0]!r}")
    return out


def _severity(p: eng.Policy) -> str:
    return _SEVERITY.get(p.severity, "")


def _blind(p: eng.Policy) -> list[str]:
    """Why a policy that StackRox takes without a word can never be violated, or not where it seems to be."""
    dead = [s for s in p.sections if s.never]
    out = [f"{', '.join(s.never)}: no value of it can match, so "
           + ("the policy guards nothing" if len(dead) == len(p.sections) else f"section {s.name or '?'!r} never does")
           for s in dead]  # fmt: skip
    for s in p.sections:
        for q in s.queries:
            if q.label == "Process Name" and not q.negate:
                long = [v for v in q.values if re.fullmatch(r"[\w.-]{16,}", v, re.ASCII)]
                if long:
                    out.append(
                        f"Process Name {long[0]!r}: the kernel cuts a name after 15 letters, so none is this one"
                    )
    return [*p.notes, *dict.fromkeys(out)]


# -- what matched ------------------------------------------------------------------------------------------------------


def _said(label: str, kind: str, value: Any) -> str:
    if label == "Environment Variable" and isinstance(value, str):
        return "\t".join(value.split("\t")[:2]).replace("\t", " ")  # never what it holds
    if kind in eng.ENUMS and isinstance(value, int):
        return eng.ENUMS[kind][value]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, Mapping):
        return " ".join(sorted(map(str, value))[:4])[:200]  # The names and never the values
    return str(value)[:200]


def because(p: eng.Policy, a: eng.Answer) -> list[str]:
    """One line for each part of the object that matched."""
    out = []
    for row in a.rows[:8]:
        words = [f"{label}={'|'.join(_said(label, p.paths[label][1], v) for v in values[:4])}"
                 for label, values in sorted(row.items()) if values]  # fmt: skip
        out.append(", ".join(words))
    if len(a.rows) > 8:
        out.append(f"and {len(a.rows) - 8} more")
    return list(dict.fromkeys(x for x in out if x))


def _row(p: eng.Policy, a: eng.Answer, about: str) -> Obj:
    row: Obj = {"policy": p.name, "id": p.id, "severity": _severity(p), "about": about,
                "result": "violated" if a.word == eng.YES else "undetermined"}  # fmt: skip
    if a.section:
        row["section"] = a.section
    if a.rows:
        row["matched"] = because(p, a)
    if a.missing:
        row["missing"] = a.missing
    if a.word == eng.YES:
        row["centralWould"] = [_BLOCKS.get(x, x) for x in p.actions if x != "UNSET_ENFORCEMENT"] or ["only alert"]
    return row


def _outside(p: eng.Policy, at: eng.Place, a: eng.Answer, now: dt.datetime) -> tuple[eng.Answer | None, str]:
    """The answer with the policy's scope and exclusions: None where it is not about this."""
    about, excluded = eng.applies(p, at, now)
    if about is False:
        return None, excluded
    if about is None:
        why = []
        scopes = [*p.scopes, *(x.scope for x in p.exclusions if x.scope is not None)]
        if any(s.cluster or s.cluster_label for s in scopes) and not at.cluster:
            why.append("which cluster this is (--cluster)")
        elif any(s.cluster_label for s in scopes):
            why.append("the labels of the cluster")
        if any(s.namespace_label for s in scopes) and at.space is None:
            why.append(f"the labels of the namespace {at.namespace or '?'}")
        if at.name is None and (any(x.deployment is not None or x.kinds for x in p.exclusions)
                                or any(s.label for s in scopes)):  # fmt: skip
            why.append("the workload that the pod belongs to")
        why = [f"whether the policy leaves this out: {w}" for w in why or ["a pattern that is not followed here"]]
        return eng.Answer(eng.UNKNOWN, a.rows, a.section, [*a.missing, *why]), ""
    return a, ""


def _sorted(rows: list[Obj]) -> list[Obj]:
    return sorted(rows, key=lambda r: (r["result"] != "violated", _ORDER.index(r["severity"]), r["policy"], r["about"]))


def _head(ps: Policies, asked: Sequence[eng.Policy]) -> Obj:
    out: Obj = {}
    if ps.refused:
        out["refused"] = ps.refused
    blind = [{"policy": p.name, "why": why} for p in asked for why in _blind(p)]
    if blind:
        out["guardsNothing"] = blind
    return out


# -- manifests ---------------------------------------------------------------------------------------------------------


def check(ps: Policies, objects: Sequence[Any], *, complete: bool = False, cluster: str = "", image: bool = True,
          now: dt.datetime | None = None) -> Obj:  # fmt: skip
    """The deploy-time policies on every workload. ``image`` False leaves out what only a scan of the image answers."""
    now = now or dt.datetime.now(dt.UTC)
    world = obj.world(objects)
    asked = [p for p in ps.held if "DEPLOY" in p.stages]
    left = []
    if not image:
        left = [p.name for p in asked if all(s.image for s in p.sections)]
        asked = [p for p in asked if p.name not in left]
    rows: list[Obj] = []
    count = {"violated": 0, "undetermined": 0, "passed": 0, "excluded": 0}
    for w in world.workloads:
        at = world.place(w, cluster)
        for p in asked:
            if eng.applies(p, at, now)[0] is False:
                count["excluded"] += 1
                continue
            a: eng.Answer | None = eng.decide(p, w.held, complete=complete)
            if a is not None and a.word != eng.NO:
                a, _ = _outside(p, at, a, now)
            if a is None or a.word == eng.NO:
                count["passed"] += 1
                continue
            row = _row(p, a, f"{w.kind}/{w.name} in {w.namespace}")
            count[row["result"]] += 1
            rows.append(row)
    limits = ["decided on each object as written: a mutating webhook may change it before Central's sensor sees it",
              "containers that `kubectl debug` adds to a pod are not looked at, by StackRox neither"]  # fmt: skip
    if not complete:
        limits.append("another object of the cluster can expose, connect or empower a workload: --complete says that "
                      "the files hold all there are")  # fmt: skip
    return {
        "command": "rhacs check",
        "summary": {"workloads": len(world.workloads), "policies": len(asked), **count},
        "results": _sorted(rows),
        **_head(ps, asked),
        "notRead": [{"object": o, "why": why} for o, why in world.unread],
        "leftOut": {"disabled": len(ps.disabled), "needOnlyTheImage": left,
                    "otherStage": [p.name for p in ps.held if "DEPLOY" not in p.stages]},
        "notes": [f"{b} names a role that is not in the files" for b in world.dangling],
        "limits": limits,
    }  # fmt: skip


# -- processes ---------------------------------------------------------------------------------------------------------


@dataclass
class _Process:
    binary: str
    args: str
    uid: int | None
    parent: str
    at: str
    namespace: str
    pod: str
    container: str
    number: str
    owner: tuple[str, str]
    #: What of it the sensor cut or could not read
    cut: tuple[str, ...] = ()


@dataclass
class Processes:
    known: dict[str, _Process] = field(default_factory=dict)
    unread: int = 0
    lost: int = 0
    more: int = 0
    #: Those that ran in no container: StackRox leaves the node's own processes out
    outside: int = 0
    #: Those of a container whose pod the sensor did not know
    homeless: int = 0


_FLAGS = {"truncArgs": "args", "errorArgs": "args", "truncFilename": "name", "errorFilename": "name"}


def _text(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _at(o: Any, *path: str) -> Any:
    for k in path:
        o = o.get(k) if isinstance(o, dict) else None
    return o


def _process(p: Obj) -> _Process:
    uid = p.get("uid")
    flags = set(_text(p.get("flags")).split())
    number = _text(_at(p, "pod", "container", "id")) or _text(p.get("docker"))
    return _Process(
        _text(p.get("binary")), _text(p.get("arguments")),
        uid if isinstance(uid, int) and not isinstance(uid, bool) else None, _text(p.get("parent_exec_id")),
        _text(p.get("start_time")), _text(_at(p, "pod", "namespace")), _text(_at(p, "pod", "name")),
        _text(_at(p, "pod", "container", "name")), number.rpartition("://")[2][:31],
        (_text(_at(p, "pod", "workload_kind")), _text(_at(p, "pod", "workload"))),
        tuple(sorted({_FLAGS[f] for f in flags if f in _FLAGS})),
    )  # fmt: skip


def read_processes(lines: Iterable[str]) -> Processes:
    """Every process that Tetragon's export names, whatever the event it names it in."""
    from kube_noob import joined, limits
    from kube_noob.containment import sensors

    out = Processes()
    for line in limits.timed_lines(lines, "reading the events"):
        text = line.strip()
        if not text:
            continue
        try:
            body = sanitize.loads_bounded(text[text.index("{") :])
        except (ValueError, RecursionError):
            out.unread += 1
            continue
        if not isinstance(body, dict):
            out.unread += 1
            continue
        if any(k in body for k in sensors.TETRAGON_LOSS):
            out.lost += 1
            continue
        kind = next((k for k in ("process_exec", "process_exit", *joined._KINDS, "process_loader") if k in body), "")
        event = body.get(kind) if kind else None
        if not isinstance(event, dict) or not isinstance(event.get("process"), dict):
            out.unread += "test" not in body
            continue
        for x in (event.get("parent"), event["process"]):
            number = _text(_at(x, "exec_id"))
            if not isinstance(x, dict) or not number:
                continue
            made = _process(x)
            old = out.known.get(number)
            if old is not None:
                if (old.binary, old.args) == (made.binary, made.args):
                    continue
                number = f"{number} {made.binary} {made.args}"  # The number again for another program: both are asked
                if number in out.known:
                    continue
            if len(out.known) >= MAX_PROCESSES:
                out.more += 1
                continue
            out.known[number] = made
    return out


def _runs_init(p: _Process) -> bool:
    """The runtime inside the container, before it becomes the program. StackRox's collector leaves out this path and
    no name: a program that is called like a runtime is a program."""
    return p.binary.rpartition(":")[2].startswith("/proc/self")


def ancestors(p: _Process, known: Mapping[str, _Process]) -> tuple[list[str], bool]:
    """The programs above this one in its container, nearest first, and whether that is all of them.

    As StackRox's collector tells them: it stops at the container's edge, takes ten, and names a program once where it
    is its own parent."""
    out: list[str] = []
    seen: set[str] = set()
    number = p.parent
    while number and number not in seen:
        seen.add(number)
        above = known.get(number)
        if above is None:
            return out, False
        if _runs_init(above) or not (above.number or above.pod):
            return out, True
        if not above.number or not p.number:
            return out, False
        if above.number != p.number:
            return out, True
        if "name" in above.cut or not above.binary:
            return out, False
        if not out or out[-1] != above.binary:
            out.append(above.binary)
        if len(out) >= 10:
            return out, True
        number = above.parent
    return out, True


_QUOTED = re.compile(r'(?:(?<=\s)|^)"([^"]*)"(?=\s|$)')


def arguments(told: str) -> list[str]:
    """What the arguments can have been. Tetragon writes an argument with a space in it, and an empty one, in quotes,
    and does not escape the quotes that were there; StackRox joins them with spaces alone."""
    if '"' not in told:
        return [told]
    plain = _QUOTED.sub(r"\1", told)
    if '"' not in plain:
        return [plain]
    first, last = told.index('"'), told.rindex('"')
    outer = told[:first] + told[first + 1 : last] + told[last + 1 :] if last > first else told
    return list(dict.fromkeys([told, plain, outer]))


#: What a manifest answers, and an event does not.
_OF_EVENT = frozenset(n for n, c in eng.CRITERIA.items() if c.kinds)


def _manifest_asks(p: eng.Policy) -> set[str]:
    return {q.name for s in p.sections for q in s.queries} - _OF_EVENT - {"Container Name", "Namespace"}


@dataclass
class _Tally:
    """Findings that say the same are one, with how often and when."""

    rows: dict[tuple[Any, ...], Obj] = field(default_factory=dict)
    more: int = 0

    def add(self, row: Obj, when: str, **told: Any) -> None:
        key = (row["policy"], row["about"], row["result"], row.get("section"), *map(str, told.values()))
        old = self.rows.get(key)
        if old is None:
            if len(self.rows) >= MAX_ROWS:
                self.more += 1
                return
            self.rows[key] = {**row, **told, "count": 1, "first": when, "last": when}
            return
        old["count"] += 1
        old["first"], old["last"] = min(old["first"], when), max(old["last"], when)


@dataclass
class _Known:
    """The workloads of the files, by what an event names."""

    world: obj.World
    by: dict[Owner, obj.Workload]
    #: The workload each pod belongs to: as the files say, and as the sensor does.
    pods: dict[tuple[str, str], tuple[str, str]]
    cluster: str

    def find(self, namespace: str, pod: str, owner: tuple[str, str] = ("", "")) -> tuple[eng.Place, Obj | None]:
        kind, name = owner if all(owner) else self.pods.get((namespace, pod), ("", ""))
        w = self.by.get((namespace, kind, name))
        if w is not None:
            return self.world.place(w, self.cluster), w.held
        space = self.world.spaces.get(namespace)
        return eng.Place(kind, namespace, name or None, None, space, self.cluster), None


def _owners(objects: Sequence[Any]) -> dict[tuple[str, str], tuple[str, str]]:
    """The workload each Pod among the objects belongs to."""
    above: dict[Owner, tuple[str, str]] = {}
    pods: dict[tuple[str, str], tuple[str, str]] = {}
    for o in objects:
        kind = obj.kind_of(o)
        if kind not in obj.WORKLOADS:
            continue
        meta = o.get("metadata") if isinstance(o.get("metadata"), dict) else {}
        space, name = _text(meta.get("namespace")) or "default", _text(meta.get("name"))
        refs = meta.get("ownerReferences")
        ref = next((r for r in refs if isinstance(r, dict) and r.get("controller")), None) if isinstance(
            refs, list) else None  # fmt: skip
        if ref is not None:
            above[space, kind, name] = (_text(ref.get("kind")), _text(ref.get("name")))
        if kind == "Pod":
            pods[space, name] = above.get((space, kind, name), ("Pod", name))
    for (space, pod), at in pods.items():
        top = at
        for _ in range(4):
            top = above.get((space, *top), top)
        pods[space, pod] = top
    return pods


def _on_processes(ps: Sequence[eng.Policy], seen: Processes, learned: Processes | None, known: _Known,
                  complete: bool, now: dt.datetime, tally: _Tally) -> int:  # fmt: skip
    base: dict[tuple[Any, ...], set[str]] = {}
    for x in learned.known.values() if learned else ():
        if x.pod and x.binary:
            base.setdefault((x.namespace, _who(x, known), x.container), set()).add(x.binary)
    asked = 0
    cache: dict[tuple[Any, ...], list[tuple[Obj, Obj]]] = {}
    for p in seen.known.values():
        if not p.pod or not p.namespace:
            if p.number or p.pod or p.namespace:
                seen.homeless += 1
            else:
                seen.outside += 1
            continue
        if _runs_init(p):
            continue
        asked += 1
        above, whole = ancestors(p, seen.known)
        who = _who(p, known)
        key = (p.namespace, p.pod if who == ("", "") else "", who, p.container, p.binary, p.args, p.uid, tuple(above),
               whole, p.cut)  # fmt: skip
        if key not in cache:
            cache[key] = _one_process(ps, p, above, whole, who, base if learned else None, known, complete, now)
        for row, told in cache[key]:
            tally.add(dict(row), p.at, **told)
    return asked


def _who(p: _Process, known: _Known) -> tuple[str, str]:
    return p.owner if all(p.owner) else known.pods.get((p.namespace, p.pod), ("", ""))


def _one_process(ps: Sequence[eng.Policy], p: _Process, above: list[str], whole: bool, who: tuple[str, str],
                 base: Mapping[tuple[Any, ...], set[str]] | None, known: _Known, complete: bool, now: dt.datetime
                 ) -> list[tuple[Obj, Obj]]:  # fmt: skip
    at, held = known.find(p.namespace, p.pod, who)
    lacks: dict[str, str] = {}
    if "name" in p.cut or not p.binary:
        lacks["Process Name"] = lacks["Unexpected Process Executed"] = "the sensor could not read the program's path"
    if "args" in p.cut:
        lacks["Process Arguments"] = "the sensor cut the arguments"
    if p.uid is None:
        lacks["Process UID"] = "the event names no user"
    if not whole:
        lacks["Process Ancestor"] = "the events do not hold every process above this one"
    odd = False
    if base is None:
        lacks["Unexpected Process Executed"] = "what the container used to run (--learned, an earlier export)"
    elif (usual := base.get((p.namespace, who, p.container))) is None:
        lacks["Unexpected Process Executed"] = "the earlier export has no process of this container"
    else:
        odd = p.binary not in usual
    readings = arguments(p.args)
    file = held
    if file is not None and all(c["Name"] != p.container for c in file["Containers"]):
        file = None
    whom = f"{at.kind}/{at.name}" if at.name else f"Pod/{p.pod}"
    out = []
    for q in ps:
        if eng.applies(q, at, now)[0] is False:
            continue
        gone = dict(lacks)
        if file is None:
            gone |= dict.fromkeys(_manifest_asks(q), "the files do not hold this workload with this container")
            if q.skip_init or q.skip_regular:
                gone |= dict.fromkeys(_OF_EVENT, "whether this is an init container")
        answers = []
        for words in readings:
            signal = {"Signal": {"Name": posixpath.basename(p.binary)[:15], "Args": words, "Uid": p.uid or 0,
                                 "LineageInfo": [{"ParentExecFilePath": x} for x in above]},
                      "BaselineResult": {"NotInBaseline": odd}}  # fmt: skip
            o = file if file is not None else {"Namespace": p.namespace, "Containers": [{"Name": p.container}]}
            mine = obj.with_process(o, p.container, signal)
            answers.append(eng.decide(q, mine or o, complete=complete, kind=eng.PROCESS, missing=gone))
        a: eng.Answer | None = answers[0]
        if len({x.word for x in answers}) > 1:
            a = eng.Answer(eng.UNKNOWN, [], answers[0].section,
                           ["Process Arguments: the sensor's quotes can be read in two ways"])  # fmt: skip
        if a is None or a.word == eng.NO:
            continue
        a, _ = _outside(q, at, a, now)
        if a is not None:
            out.append((_row(q, a, f"{whom} in {p.namespace}"),
                        {"container": p.container, "ran": f"{p.binary} {p.args}".strip()[:300]}))  # fmt: skip
    return out


# -- requests ----------------------------------------------------------------------------------------------------------


@dataclass
class _Requests:
    events: int = 0
    asked: int = 0
    #: An exec that RBAC refused: nobody asks a webhook about it
    refused: int = 0
    #: Requests that the log holds no answer to
    waiting: set[tuple[Any, ...]] = field(default_factory=set)
    #: Whoever read a kind of object in a way that StackRox's reader leaves out
    unsent: dict[tuple[str, str, str, str], int] = field(default_factory=dict)
    acted: dict[tuple[str, str], int] = field(default_factory=dict)
    unread: int = 0
    notes: set[str] = field(default_factory=set)


_FINAL = frozenset({"ResponseComplete", "Panic"})


def _unasked(e: Obj, out: _Requests) -> None:
    """Ways into a container that no policy of StackRox has a word for."""
    ref = e.get("objectRef")
    ref = ref if isinstance(ref, dict) else {}
    what, code = (ref.get("resource"), ref.get("subresource")), _at(e, "responseStatus", "code")
    if what not in _WAYS_IN or (isinstance(code, int) and code >= 400) or e.get("stage") not in (None, *_FINAL):
        return
    if what[0] == "pods" and e.get("verb") not in ("patch", "update", "create"):
        return
    key = (_text(_at(e, "user", "username")), _text(e.get("verb")), "/".join(what), _text(ref.get("namespace")))
    out.unsent[key] = out.unsent.get(key, 0) + 1


#: A debug container that is added to a pod, and the kubelet by way of the API server.
_WAYS_IN = (("pods", "ephemeralcontainers"), ("nodes", "proxy"))


def _on_requests(ps: Sequence[eng.Policy], lines: Iterable[str], known: _Known, complete: bool, now: dt.datetime,
                 tally: _Tally) -> _Requests:  # fmt: skip
    from kube_noob import accounts, limits

    out = _Requests()
    audit = [p for p in ps if p.source == eng.AUDIT]
    kube = [p for p in ps if p.source != eng.AUDIT]
    told: set[tuple[Any, ...]] = set()

    def each(_: Any, e: Obj) -> None:
        got = obj.request(e)
        if got is None:
            _unasked(e, out)
            return
        how, o = got
        stage = e.get("stage")
        who, acting = _text(_at(e, "user", "username")), _text(_at(e, "impersonatedUser", "username"))
        ref = e.get("objectRef") or {}
        space, name = o["Object"]["Namespace"], o["Object"]["Name"]
        when = _text(e.get("requestReceivedTimestamp"))
        code = _at(e, "responseStatus", "code")
        told_of = {"user": who, "request": f"{e.get('verb')} {ref.get('resource')}"
                   + (f"/{ref['subresource']}" if ref.get("subresource") else "") + (f" {name}" if name else ""),
                   "answered": code if isinstance(code, int) else None}  # fmt: skip
        if acting:
            told_of["actingAs"] = acting
        about = f"namespace {space}" if space else "the cluster"
        one = (e.get("auditID"), when, who, space, name, ref.get("resource"), ref.get("subresource"))
        final = stage is None or stage in _FINAL or (how == "kube" and stage == "ResponseStarted")
        if not final:
            if how != "unsent" and one not in told:
                out.waiting.add(one)
            return
        out.waiting.discard(one)
        if how == "kube":
            if one in told:
                return
            told.add(one)
            if _at(e, "annotations", "authorization.k8s.io/decision") == "forbid":
                out.refused += 1
                return
            out.asked += 1
            if acting:
                out.acted[who, acting] = out.acted.get((who, acting), 0) + 1
            at, held = known.find(space, name)
            for p in kube:
                if eng.applies(p, at, now)[0] is False:
                    continue
                alone = "the files do not hold the workload of this pod"
                gone = {} if held is not None else dict.fromkeys(_manifest_asks(p), alone)
                full = {**(held or {"Namespace": space, "Containers": []}), "KubernetesEvent": o}
                _tell(p, eng.decide(p, full, complete=complete, kind=eng.KUBE, missing=gone), at,
                      f"Pod/{name} in {space}", when, told_of)  # fmt: skip
            return
        told.add(one)
        if how == "unsent":
            if not (isinstance(code, int) and code >= 400):
                key = (who, _text(e.get("verb")), _text(ref.get("resource")), space)
                out.unsent[key] = out.unsent.get(key, 0) + 1
            return
        out.asked += 1
        at = eng.Place("", space, request=True, space=known.world.spaces.get(space), cluster=known.cluster)
        for p in audit:
            _tell(p, eng.decide(p, o), at, about, when, told_of)

    def _tell(p: eng.Policy, a: eng.Answer | None, at: eng.Place, about: str, when: str, said: Obj) -> None:
        if a is not None and a.word != eng.NO:
            a, _ = _outside(p, at, a, now)
        if a is not None and a.word != eng.NO:
            tally.add(_row(p, a, about), when, **said)

    log = accounts.read_log(limits.timed_lines(lines, "asking the policies about the log"), each)
    out.events, out.unread, out.notes = log.events, log.unread, set(log.notes)
    return out


def _source(p: eng.Policy) -> str:
    kinds = frozenset().union(*(s.kinds for s in p.sections))
    if p.source == eng.AUDIT:
        return "audit"
    if p.source == eng.NODE:
        return "node"
    return next((k for k in (eng.PROCESS, eng.KUBE, eng.FLOW, eng.FILE) if k in kinds), "")


_CANNOT = {
    eng.FLOW: "it asks about network flows against a learned baseline: `posture netpol` compares Hubble's flows",
    eng.FILE: "it asks which files were touched, which is not read here",
    "node": "it asks about the node's own files or processes, which are not read here",
    "": "it asks about no event",
}


def runtime(ps: Policies, objects: Sequence[Any], events: Iterable[str] | None, log: Iterable[str] | None, *,
            learned: Iterable[str] | None = None, complete: bool = False, cluster: str = "",
            now: dt.datetime | None = None) -> Obj:  # fmt: skip
    """The runtime policies on what happened: ``events`` of Tetragon, ``log`` of the API server."""
    from kube_noob.containment import runtime as contained

    now = now or dt.datetime.now(dt.UTC)
    world = obj.world(objects)
    known = _Known(world, {(w.namespace, w.kind, w.name): w for w in world.workloads}, _owners(objects), cluster)
    tally = _Tally()
    held = [p for p in ps.held if "RUNTIME" in p.stages]
    by: dict[str, list[eng.Policy]] = {}
    for p in held:
        by.setdefault(_source(p), []).append(p)
    opened: list[str] = []
    not_given: list[Obj] = []
    summary: Obj = {"policies": 0}
    asked: list[eng.Policy] = []
    if events is not None:
        seen = read_processes(events)
        for x in seen.known.values():
            if x.pod and all(x.owner):
                known.pods.setdefault((x.namespace, x.pod), x.owner)
        before = read_processes(learned) if learned is not None else None
        asked += by.get(eng.PROCESS, [])
        summary["processes"] = _on_processes(by.get(eng.PROCESS, []), seen, before, known, complete, now, tally)
        summary["processesOutsidePods"] = seen.outside
        if not summary["processes"]:
            opened.append("the events hold no process of a pod")
        for n, what in (
            (seen.unread, "line(s) of the events cannot be read as Tetragon's"),
            (seen.lost, "time(s) Tetragon says that it left out or throttled events"),
            (seen.homeless, "process(es) of a container whose pod the sensor did not name"),
            (seen.more, f"process(es) past the first {MAX_PROCESSES}"),
            (before.unread if before else 0, "line(s) of the earlier export cannot be read"),
        ):  # fmt: skip
            if n:
                opened.append(f"{n} {what}")
    elif eng.PROCESS in by:
        not_given.append({"needs": "--events", "policies": [p.name for p in by[eng.PROCESS]]})
    blind: list[Obj] = []
    if log is not None:
        mine = [*by.get(eng.KUBE, []), *by.get("audit", [])]
        asked += mine
        got = _on_requests(mine, log, known, complete, now, tally)
        summary |= {"requests": got.events, "requestsAsked": got.asked, "refusedByRBAC": got.refused}
        if not got.events:
            opened.append("the log holds no audit event")
        if got.waiting:
            opened.append(f"{len(got.waiting)} request(s) of which the log holds no answer")
        if got.unread:
            opened.append(f"{got.unread} line(s) of the audit log cannot be read")
        if contained._ADMIN_ONLY in got.notes:
            opened.append("the log is AKS's kube-audit-admin, which leaves out every get and list (export kube-audit)")
        if "page" in got.notes:
            opened.append("the log is one page of a longer answer: the rest is not in it")
        for (user, verb, what, space), n in sorted(got.unsent.items(), key=lambda x: (-x[1], x[0])):
            blind.append({"user": user, "request": f"{verb} {what}", "namespace": space, "count": n})
        for (user, acting), n in sorted(got.acted.items()):
            blind.append({"user": user, "actingAs": acting, "request": "exec, attach or port-forward", "count": n})
    elif mine := [*by.get(eng.KUBE, []), *by.get("audit", [])]:
        not_given.append({"needs": "--audit-log", "policies": [p.name for p in mine]})
    cannot = [{"policy": p.name, "why": why} for k, why in _CANNOT.items() for p in by.get(k, [])]
    rows = _sorted(list(tally.rows.values()))
    if tally.more:
        opened.append(f"{tally.more} finding(s) past the first {MAX_ROWS}")
    summary["policies"] = len(asked)
    summary |= {w: sum(r["result"] == w for r in rows) for w in ("violated", "undetermined")}
    limits = (
        ["Tetragon's export does not say what the kernel's buffer lost: its metrics do"] if events is not None else []
    )
    if log is not None:
        limits.append("an audit policy that does not log a request leaves no line of it")
    return {
        "command": "rhacs runtime", "summary": summary, "results": rows, **_head(ps, asked),
        "notDetermined": opened, "cannotAsk": cannot, "notGiven": not_given, "centralNeverSees": blind,
        "notRead": [{"object": o, "why": why} for o, why in world.unread],
        "leftOut": {"disabled": len(ps.disabled), "otherStage": len(ps.held) - len(held)}, "limits": limits,
    }  # fmt: skip


def exit_code(r: Obj) -> int:
    s = r["summary"]
    if s["violated"] or r.get("guardsNothing"):
        return 1
    if s["undetermined"] or r["notRead"] or r.get("refused") or r.get("notDetermined") or r.get("cannotAsk"):
        return 5
    if r.get("notGiven"):
        return 5
    if not s["policies"] or s.get("workloads") == 0:
        return 5
    return 0


def text(r: Obj, most: int = 60) -> str:
    s = r["summary"]
    out = []
    for x in r["results"][:most]:
        word = "violated" if x["result"] == "violated" else "not determined"
        more = f", {x['count']} times, last {x['last']}" if x.get("count", 1) > 1 else f", {x['last']}" if x.get(
            "last") else ""  # fmt: skip
        out.append(f"{word}: {x['policy']} ({x['severity'] or 'no severity'}): {x['about']}{more}")
        if "ran" in x:
            out.append(f"    ran {x['ran']} in {x['container'] or '?'}")
        if "request" in x:
            acting = f" acting as {x['actingAs']}" if x.get("actingAs") else ""
            out.append(f"    {x['user'] or '?'}{acting}: {x['request']}, answered {x['answered'] or '?'}")
        out += [f"    {line}" for line in x.get("matched", [])[:3]]
        if x.get("missing"):
            out.append(f"    not in the input: {'; '.join(x['missing'][:4])}")
        if "centralWould" in x and x["centralWould"] != ["only alert"]:
            out.append(f"    Central {', '.join(x['centralWould'])}")
    if len(r["results"]) > most:
        out.append(f"and {len(r['results']) - most} more: --format json has them all")
    out += [f"guards nothing: {x['policy']}: {x['why']}" for x in r.get("guardsNothing", [])]
    out += [f"StackRox would not run: {x['policy']}: {x['why']}" for x in r.get("refused", [])]
    out += [f"not read: {x['object']}: {x['why']}" for x in r["notRead"]]
    out += [f"not determined: {x}" for x in r.get("notDetermined", [])]
    out += [f"cannot be asked: {x['policy']}: {x['why']} (--skip leaves it out)" for x in r.get("cannotAsk", [])]
    out += [
        f"not asked without {x['needs']}: {len(x['policies'])} policies (--policy or --skip narrows)"
        for x in r.get("notGiven", [])
    ]
    never = r.get("centralNeverSees", [])
    for x in never[:12]:
        where = f" in {x['namespace']}" if x.get("namespace") else " in every namespace" if "namespace" in x else ""
        acting = f", acting as {x['actingAs']}, who alone is told to Central" if "actingAs" in x else ""
        out.append(
            f"Central's policies never see: {x['request']}{where} by {x['user'] or '?'}, {x['count']} times{acting}"
        )
    if len(never) > 12:
        out.append(f"and {len(never) - 12} more that Central's policies never see")
    words = {"workloads": "workloads", "processes": "processes in pods", "requests": "requests"}
    counted = ", ".join(f"{s[k]} {what}" for k, what in words.items() if k in s)
    out.append(f"{s['policies']} policies on {counted}: "
               f"{s['violated']} violated, {s['undetermined']} not determined")  # fmt: skip
    if s.get("excluded"):
        out.append(f"note: {s['excluded']} times a policy leaves a workload out by its own scope or exclusions")
    if left := r["leftOut"].get("needOnlyTheImage"):
        out.append(f"note: {len(left)} policies ask only about the image and are left out (--no-image)")
    out += [f"note: {x}" for x in (*r.get("notes", []), *r["limits"])]
    return "\n".join(("    " if x.startswith("    ") else "") + sanitize.one_line(x) for x in out)

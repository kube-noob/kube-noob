"""``kube-noob vuln patch``: what rolling out the image that closes a hole breaks now (G715).

`vuln act` ends with "move to the fixed image". Whether that gets through is another question: a quota without room, a
node without room, a budget, a StatefulSet that replaces nothing. This finds every workload that runs the image, asks
each the same as ``kube-noob plan 'kubectl set image'``, and gives the commands in the order that risks the least.

It goes by the objects that were exported and says where they do not tell. Two things it never says: that an image is
not used when its use could not be read, and that the new image works. Whether that starts shows when it runs.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import impact
from kube_noob.errors import KubeNoobError
from kube_noob.impact import _active, _controller, _count, _name, _ns, _strings, _sub
from kube_noob.vuln.rank import ImageRef, parse_ref
from kube_noob.vuln.reports import ScanReport

Obj = dict[str, Any]
CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,499}\Z")
_PLAIN = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\Z")
_ROLLED = ("Deployment", "DaemonSet", "StatefulSet")  # and the order among equals: what keeps data comes last
_SPECS = ("containers", "initContainers")
#: Kinds whose pods are looked at themselves, or that hold no image.
_READ = {*_ROLLED, "ReplicaSet", "CronJob", "Job", "Pod", "Node", "ControllerRevision"}
LIMITS = [
    "Whether the new image starts and does its work is not seen: it is not looked at. `kube-noob build fits` holds an "
    "image on disk to the pods that use it.",
    "Each workload is judged on its own, as if the ones before it were done: wait for each rollout.",
    "It is a reading of one moment, from the files given.",
]


class PatchError(ValueError):
    """What was given does not go together."""


@dataclass
class Row:
    kind: str
    o: Obj
    boxes: list[tuple[str, str]]  # container, the new image
    pods: int = 0
    verdict: str = "not-determined"
    breaks: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    by: str = ""  # the GitOps tool that holds it
    gap: bool = False  # it gets through, and something is dark until a new pod is ready
    last: bool = False  # the cluster itself needs it

    @property
    def who(self) -> str:
        return f"{self.kind} {_ns(self.o)}/{_name(self.o)}"

    @property
    def command(self) -> str:
        pairs = [f"{c}={image}" for c, image in self.boxes]
        words = ["kubectl", "-n", _ns(self.o), "set", "image", f"{self.kind.lower()}/{_name(self.o)}", *pairs]
        return shlex.join(words)


# -- which image --------------------------------------------------------------------------------------------------


def _norm(r: ImageRef) -> ImageRef:
    return ImageRef(r.registry, r.repository, r.tag or ("" if r.digest else "latest"), r.digest)


def move(text: str) -> tuple[str, str]:
    """``IMAGE=FIXED_IMAGE``."""
    old, eq, new = text.partition("=")
    if not eq or not all(_IMAGE.match(x) for x in (old, new)) or not all(parse_ref(x).repository for x in (old, new)):
        raise PatchError(f"{text[:80]!r} is not IMAGE=FIXED_IMAGE, such as registry.example.com/web:1.4=registry."
                         "example.com/web:1.5")  # fmt: skip
    if _norm(parse_ref(old)) == _norm(parse_ref(new)):
        raise PatchError(f"{old[:80]} and the fixed image are the same")
    return old, new


def has(r: ScanReport, cve: str) -> bool:
    return any(cve in {f.cve, f.vuln_id, *f.aliases} for f in r.findings)


def _silent(r: ScanReport) -> bool:
    """A report that does not show that what it leaves out is not there."""
    return r.sbom or bool(r.incomplete) or r.unread > 0 or not r.packages


def moves(cve: str, given: Iterable[str], reports: Sequence[ScanReport]) -> tuple[dict[str, str], list[str], list[str]]:
    """The images to replace, what a report says against a fix, and what is not known. A report names the fixed image
    when it is of the same repository as one with the hole, and the only one without it."""
    out = dict(map(move, given))
    still: list[str] = []
    unknown: list[str] = []
    with_, without = [r for r in reports if has(r, cve)], [r for r in reports if not has(r, cve)]
    news = {_norm(parse_ref(n)) for n in out.values()}
    for r in with_:
        named = [_norm(parse_ref(n)) for n in [*r.image.names, *r.image.digests]]
        if news & set(named):
            still.append(f"{r.image.label} has {cve} as well, says its report: it is not the fix")
            continue
        if any(_norm(parse_ref(o)) in named for o in out):
            continue
        where = {(n.registry, n.repository) for n in named if n.repository}
        fixed = [x for x in without if x.image.names and not _silent(x) and where & {
            (n.registry, n.repository) for n in map(parse_ref, x.image.names)}]  # fmt: skip
        if r.image.names and len(fixed) == 1 and _IMAGE.match(fixed[0].image.names[0]):
            out[r.image.names[0]] = fixed[0].image.names[0]
        else:
            why = "several reports are of images without it" if fixed else "no report is of a fixed one"
            unknown.append(f"{r.image.label} has {cve}, and which image replaces it is not known ({why}): give --to "
                           "IMAGE=FIXED_IMAGE")  # fmt: skip
    return out, still, unknown


class _Images:
    """The images to replace, each with every name that is known of it."""

    def __init__(self, moves_: dict[str, str], reports: Sequence[ScanReport]) -> None:
        self.to: list[tuple[set[ImageRef], str]] = []
        for old, new in moves_.items():
            mine = {_norm(parse_ref(old))}
            for r in reports:
                named = {_norm(parse_ref(n)) for n in [*r.image.names, *r.image.digests]}
                if mine & named:
                    # A digest without a repository is that of the one image the report is of.
                    home = next(iter(mine))
                    mine |= {n if n.repository else ImageRef(home.registry, home.repository, "", n.digest)
                             for n in named}  # fmt: skip
            self.to.append((mine, new))
        self.olds = {(r.registry, r.repository) for mine, _ in self.to for r in mine}
        self.news = {_norm(parse_ref(n)) for n in moves_.values()}

    def becomes(self, image: str, ran: str = "") -> str | None:
        """The fixed image for this one. ``ran`` is the digest that a pod says it runs."""
        for said in filter(None, (image, ran)):
            r = _norm(parse_ref(said))
            for mine, new in self.to:
                if r in mine or (r.digest and ImageRef(r.registry, r.repository, "", r.digest) in mine):
                    return new
        return None

    def other(self, image: str) -> bool:
        """Another version of the same repository, which nothing here says anything about."""
        r = _norm(parse_ref(image))
        return (r.registry, r.repository) in self.olds and r not in self.news


# -- who runs it --------------------------------------------------------------------------------------------------


def _boxes(spec: Any) -> Iterator[tuple[str, Any]]:
    for part in _SPECS:
        held = _sub(spec, part)
        for c in held if isinstance(held, list) else []:
            if isinstance(c, dict):
                yield str(c.get("name")), c.get("image")


def _ran(pod: Obj) -> dict[str, str]:
    """The digest that each container runs, in the repository it was pulled from."""
    out = {}
    for part in ("containerStatuses", "initContainerStatuses"):
        held = _sub(pod, "status", part)
        for s in held if isinstance(held, list) else []:
            if isinstance(s, dict) and isinstance(s.get("imageID"), str):
                out[str(s.get("name"))] = re.sub(r"\A[a-z-]+://", "", s["imageID"])
    return out


def _strings_in(v: Any, depth: int = 0) -> Iterator[str]:
    if isinstance(v, str):
        yield v
    elif depth < 30:
        for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
            yield from _strings_in(x, depth + 1)


class _Search:
    def __init__(self, world: impact.FileWorld, objects: list[Obj], images: _Images) -> None:
        self.w, self.images = world, images
        self.rows: list[Row] = []
        self.unknown: list[str] = []
        self.pods = [p for p in world.look("pods") if _active(p)]
        self.sets = {(_ns(r), _name(r)): r for r in world.look("replicasets")}
        self.seen: set[tuple[str, str, str]] = set()
        for kind in (*_ROLLED, "ReplicaSet", "CronJob", "Job"):
            for o in world.look(next(p for p, k in impact._KIND_OF.items() if k == kind)):
                self._workload(kind, o)
        for p in self.pods:
            self._pod(p)
        for o in objects:
            if o.get("kind") not in _READ and str(o.get("kind")) not in {"Secret", "ConfigMap", "Event"}:
                hit = next((s for s in _strings_in(o.get("spec")) if _IMAGE.match(s) and self.images.becomes(s)), None)
                if hit:
                    self.unknown.append(f"{o.get('kind')} {_ns(o)}/{_name(o)} names {hit}, and what it makes of that "
                                        "is not modelled: change it there")  # fmt: skip

    def _top(self, pod: Obj) -> tuple[str, str, str]:
        above = _controller(pod) or {}
        if above.get("kind") == "ReplicaSet":
            above = _controller(self.sets.get((_ns(pod), str(above.get("name")))) or {}) or above
        return _ns(pod), str(above.get("kind") or "Pod"), str(above.get("name") or _name(pod))

    def _workload(self, kind: str, o: Obj) -> None:
        above = _controller(o)
        if kind in {"ReplicaSet", "Job"} and (above or {}).get("kind") in {"Deployment", "CronJob"}:
            return  # asked about above it
        if kind == "Job" and any(c.get("type") in {"Complete", "Failed"} and c.get("status") == "True"
                                 for c in _sub(o, "status", "conditions") or [] if isinstance(c, dict)):  # fmt: skip
            return
        self.seen.add((_ns(o), kind, _name(o)))
        mine = [p for p in self.pods if self._top(p) == (_ns(o), kind, _name(o))]
        row, others = Row(kind, o, [], len(mine)), []
        for name, image in _boxes(_sub(impact.template_of(o), "spec")):
            if not isinstance(image, str) or not image:
                self.unknown.append(f"container {name} of {row.who} names no image, so what it runs is not known")
                continue
            new = self.images.becomes(image) or next(
                (n for p in mine if (n := self.images.becomes("", _ran(p).get(name, "")))), None)  # fmt: skip
            if new:
                row.boxes.append((name, new))
            elif self.images.other(image):
                others.append(image)
        if others:
            self.unknown.append(f"{row.who} runs {', '.join(sorted(set(others)))}, another version of the same image, "
                                "and whether that has the hole is not known")  # fmt: skip
        if row.boxes:
            if above is not None:
                self.unknown.append(f"{row.who} runs it, and {above.get('kind')} {above.get('name')} sets its image: "
                                    "change it there")  # fmt: skip
            else:
                self.rows.append(row)
        for v in _sub(impact.template_of(o), "spec", "volumes") or []:
            ref = _sub(v, "image", "reference")
            if isinstance(ref, str) and self.images.becomes(ref):
                self.unknown.append(f"{row.who} mounts it as volume {_name({'metadata': v})}, which `set image` does "
                                    "not change")  # fmt: skip

    def _pod(self, p: Obj) -> None:
        """A pod whose owner does not say that it runs the image: a bare one, one of a kind that is not read, and one
        whose image was changed on its way in."""
        ns, kind, name = self._top(p)
        ran = _ran(p)
        hit = [c for c, image in _boxes(_sub(p, "spec"))
               if self.images.becomes(image if isinstance(image, str) else "", ran.get(c, ""))]  # fmt: skip
        if not hit:
            return
        if kind == "Pod":
            self.unknown.append(f"Pod {ns}/{name} runs it and nothing makes it again: `kubectl set image` restarts its "
                                "container where it is")  # fmt: skip
        elif (ns, kind, name) not in self.seen:
            self.unknown.append(f"{kind} {ns}/{name} runs it in pod {_name(p)}, and was not read")
        elif not any((r.kind, _ns(r.o), _name(r.o)) == (kind, ns, name) for r in self.rows) and not any(
            x.startswith(f"{kind} {ns}/{name} ") for x in self.unknown
        ):
            self.unknown.append(f"pod {_name(p)} of {kind} {ns}/{name} runs it, and the template names another image: "
                                "a rollout is under way, or something changes the image on its way in")  # fmt: skip


# -- what the rollout does ------------------------------------------------------------------------------------------


_HARM = [k for k, _ in impact._SECTIONS if k not in {"reduces", "deletes"}]


def _stays(row: Row) -> str:
    """Why the new image does not reach the pods that run by itself, or ""."""
    if row.kind == "Deployment" and _sub(row.o, "spec", "paused") is True:
        return "it is paused, so no pod is replaced until `kubectl rollout resume`"
    how = _sub(row.o, "spec", "updateStrategy")
    if _sub(how, "type") == "OnDelete":
        return "it updates OnDelete, so each pod keeps the hole until it is deleted"
    if held := _sub(how, "rollingUpdate", "partition"):
        return f"it has a partition of {held}, so the pods below that keep the hole"
    return ""


def _judge(row: Row, world: impact.FileWorld) -> None:
    row.by = impact.managed_by(row.o)
    if row.kind == "CronJob":
        row.verdict = "allow"
        row.notes.append("nothing stops now: its next run has the new image, and one that runs now ends with the old")
        return
    if row.kind not in _ROLLED:
        fix = ("its template cannot be changed: let it end, or make it again with the new image" if row.kind == "Job"
               else "only pods made after the change have the new image: delete the old ones one by one")  # fmt: skip
        row.unknown.append(fix)
        return
    said = impact.plan(row.command, lambda context: (world, context, None))
    row.verdict = str(said["verdict"])
    row.breaks = [x for k in _HARM for x in said[k]]
    row.unknown = list(said["notDetermined"])
    row.gap = row.breaks == said["interrupts"] != []
    if why := _stays(row):
        row.verdict, row.gap = "deny", False
        row.breaks.insert(0, f"the fix does not get through: {why}")


def _needed(row: Row, world: impact.FileWorld) -> bool:
    """Whether the cluster or its admission hangs on it: then it goes last, when the image has shown that it starts."""
    if _ns(row.o) == "kube-system" or _ns(row.o).startswith("openshift-"):
        return True
    from kube_noob import webhooks

    labels = _strings(_sub(row.o, "spec", "template", "metadata", "labels"))
    services = {_name(s) for s in world.look("services", _ns(row.o))
                if (wants := _strings(_sub(s, "spec", "selector"))) and wants.items() <= labels.items()}  # fmt: skip
    configs = [(kind, o) for plural, kind in webhooks.CONFIGS.items() for o in world.look(plural)]
    return any(h.service and h.service[0] == _ns(row.o) and h.service[1] in services
               for h in webhooks.read_hooks(configs)[0])  # fmt: skip


def _order(row: Row) -> tuple[Any, ...]:
    """What is known to get through first, and of that the smallest: if the new image is bad, that shows where it costs
    the least. A workload that keeps data and one the cluster needs come after the others."""
    kinds = (*_ROLLED, "CronJob")
    return (
        ("allow", "not-determined", "deny").index(row.verdict), not row.gap and row.verdict == "deny", row.last,
        kinds.index(row.kind) if row.kind in kinds else len(kinds), row.pods, _ns(row.o), _name(row.o),
    )  # fmt: skip


def report(cve: str, given: Sequence[str], text: str, complete: bool, reports: Sequence[ScanReport] = ()) -> Obj:
    from kube_noob.sanitize import visible
    from kube_noob.yamlio import load_documents

    if not CVE.match(cve):
        raise PatchError(f"{cve[:40]!r} is not the id of a CVE, such as CVE-2026-1234")
    todo, still, unknown = moves(cve, given, reports)
    if not todo and not still and not unknown:
        raise PatchError(f"no report lists {cve}" if reports else "say which image replaces which: --to IMAGE=FIXED")
    notes = []
    if reports and not any(has(r, cve) for r in reports):
        notes.append(f"no report here lists {cve}: is the number right?")
    images = _Images(todo, reports)
    for new in sorted(set(todo.values())):
        mine = [r for r in reports if _norm(parse_ref(new)) in {
            _norm(parse_ref(n)) for n in [*r.image.names, *r.image.digests]}]  # fmt: skip
        if not mine:
            notes.append(f"that {new} closes {cve} is your word: no report of it was given")
        elif all(_silent(r) for r in mine):
            unknown.append(f"the report of {new} does not show that it is without {cve}")
    try:
        world = impact.FileWorld(text, complete)
        objects = [d.data for d in load_documents(text) if isinstance(d.data, dict)]
    except KubeNoobError as exc:
        raise PatchError(str(exc)) from exc
    found = _Search(world, objects, images)
    rows = found.rows
    for row in rows:
        row.last = _needed(row, world)
        _judge(row, world)
    rows.sort(key=_order)
    unknown += found.unknown
    if not complete and not rows and not found.unknown:
        unknown.append("nothing in the files names it, which does not mean that the cluster does not run it: export "
                       "every namespace, and say so with --complete")  # fmt: skip
    if todo and not rows and not found.pods and not world.look("deployments"):
        unknown.append("the files hold no pod and no Deployment, so what runs is not known")
    able = [r for r in rows if r.kind in {*_ROLLED, "CronJob"} and not r.by and _pastes(r)]
    for r in rows:
        if not _pastes(r):
            unknown.append(f"{r.who} has a name that is not put into a command")
    harm = bool(still) or any(r.verdict == "deny" for r in rows)
    open_ = bool(unknown) or any(r.verdict != "allow" for r in rows)
    verdict = "breaks" if harm else "not-determined" if open_ else "gets-through" if rows else "not-used"

    def clean(values: Iterable[str]) -> list[str]:
        return [visible(v) for v in dict.fromkeys(values)]

    return {
        "verdict": verdict, "cve": cve,
        "moves": [{"image": visible(a), "fixedImage": visible(b)} for a, b in todo.items()],
        "stillAffected": clean(still),
        "workloads": [{
            "workload": visible(r.who), "kind": r.kind, "namespace": visible(_ns(r.o)), "name": visible(_name(r.o)),
            "containers": clean(c for c, _ in r.boxes), "pods": r.pods, "verdict": r.verdict,
            "breaks": clean(r.breaks), "notDetermined": clean(r.unknown), "notes": clean(r.notes),
            "gap": r.gap, "managedBy": r.by or None, "clusterNeedsIt": r.last,
        } for r in rows],
        "notDetermined": clean(unknown), "notes": clean(notes),
        "commands": [c for r in able if r.verdict != "deny" for c in _commands(r)],
        "commandsWithAGap": [c for r in able if r.gap for c in _commands(r)],
        "source": world.source, "limits": LIMITS,
    }  # fmt: skip


def _pastes(r: Row) -> bool:
    return all(map(_PLAIN.match, (_ns(r.o), _name(r.o), *(c for c, _ in r.boxes)))) and all(
        _IMAGE.match(image) for _, image in r.boxes
    )


def _commands(r: Row) -> list[str]:
    wait = f"kubectl -n {_ns(r.o)} rollout status {r.kind.lower()}/{_name(r.o)} --timeout=10m"
    return [r.command] if r.kind == "CronJob" else [r.command, wait]


def exit_code(r: Obj) -> int:
    return {"gets-through": 0, "not-used": 0, "breaks": 1}.get(str(r["verdict"]), 5)


_SAYS = {
    "gets-through": "the fix gets through",
    "breaks": "something breaks, or the fix does not get through",
    "not-determined": "not determined",
    "not-used": "nothing in the files runs it",
}


def text(r: Obj) -> str:
    lines = [f"kube-noob vuln patch {r['cve']}: {_SAYS[r['verdict']]}"]
    lines += [f"  {m['image']} -> {m['fixedImage']}" for m in r["moves"]]
    lines += [f"  {x}" for x in r["stillAffected"]]
    marks = {"allow": "ok  ", "deny": "STOP", "not-determined": "?   "}
    if r["workloads"]:
        runs = "runs" if len(r["workloads"]) == 1 else "run"
        lines.append(f"{_count(len(r['workloads']), 'workload')} {runs} it, in the order to take them:")
    for n, w in enumerate(r["workloads"], 1):
        held = f"{_count(w['pods'], 'pod')}, container {', '.join(w['containers'])}"
        lines.append(f"{n:>3}. {'GAP ' if w['gap'] else marks[w['verdict']]} {w['workload']} ({held})")
        lines += [f"       - {x}" for x in w["breaks"]]
        lines += [f"       ? {x}" for x in w["notDetermined"]]
        lines += [f"       - {x}" for x in w["notes"]]
        if w["managedBy"]:
            lines.append(f"       - {w['managedBy']} sets it back: change the image in Git")
        if w["clusterNeedsIt"]:
            lines.append("       - the cluster needs it, so it goes after the others")
    for title, rows in (("not determined", r["notDetermined"]), ("also", r["notes"]), ("limits", r["limits"])):
        if rows:
            lines += [f"{title}:", *(f"  - {x}" for x in rows)]
    left = [w["workload"] for w in r["workloads"] if w["verdict"] == "deny" and not w["gap"]]
    if left:
        lines.append(f"not in the commands, since it does not get through: {', '.join(left)}")
    for title, key in (("to roll it out (stops at the first that does not get through):", "commands"),
                       ("in a maintenance window, since something is dark until the new pod is ready:",
                        "commandsWithAGap")):  # fmt: skip
        if r[key]:
            lines += [title, "", " &&\n".join(r[key]), ""]
    return "\n".join(lines).rstrip()


__all__ = ["PatchError", "exit_code", "report", "text"]

"""``kube-noob vuln rollback``: which holes come back when somebody takes a workload back a version (G671).

A Deployment keeps ten earlier ReplicaSets, and `kubectl rollout undo` starts the last of them again, usually at night
and in a hurry. A scan of what runs says nothing of them. This reads the revisions a workload keeps, holds the images of
each to the scan reports, and says which holes a container would have that it does not have now.

What it has now is what its pods run, and the template only where there is no pod: in the middle of a rollout that
hangs, the old version is still the one that serves.

A hole comes back when the report of the old image lists it and the one for today's image does not. Two reports differ
for other reasons too, by their day, their scanner, their platform and what they were told to leave out. So reports are
held to those of the same scanner and platform. A hole that is missing today counts when its package is gone or has the
version with the fix, and otherwise only when today's report is the later one and left nothing out.

An earlier revision names its image mostly by a tag, and a tag can be moved. What a report of that tag lists is told;
that nothing comes back is told only for a digest, or when you say that your tags stay (``--fixed-tags``).
"""

from __future__ import annotations

import shlex
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cached_property
from typing import Any

from kube_noob import running
from kube_noob.receipt import digest_of
from kube_noob.vuln import coverage
from kube_noob.vuln.affected import _of_report, _older
from kube_noob.vuln.rank import parse_ref
from kube_noob.vuln.reports import Package, ScanReport
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_KINDS = {"Deployment": "ReplicaSet", "StatefulSet": "ControllerRevision", "DaemonSet": "ControllerRevision"}
_KEPT = ("ReplicaSet", "ControllerRevision", "ReplicationController")
_WORST = ("critical", "high", "medium", "low")
_NUMBER = "deployment.kubernetes.io/revision"
_SYSTEMS = {"deb", "rpm", "apk"}
_BY_TWO = {"alpine", "ubuntu", "wolfi", "opensuse", "opensuse-leap", "sles"}  # 3.19 and 3.20 are two releases
_SHOWN = 200  # holes of one finding in the JSON
_DAY = timedelta(days=1)

_LIMITS = [
    "It reads the revisions that Kubernetes keeps. A rollback by Helm, Argo CD or Flux applies an older manifest, and "
    "its image can be from before them.",
    "A tag can be moved: what an earlier revision starts is what its tag stands for on that day, or what the node has "
    "under it.",
    "A report is taken at its word. Holes that were published after the old image was scanned are not in its report.",
    "Grype's report does not say that a system has ended, which Trivy's does. A Trivy report does not say how old its "
    "data were, so its own time is taken for theirs.",
    "A package that a report of today's image does not list is taken to be gone, so scan both in the same way.",
    "The reports of the Trivy Operator in the cluster are not read here, only files of a scanner.",
    "Only the images are compared, and not the settings, which go back as well.",
]


@dataclass(frozen=True)
class Asked:
    fixed_tags: bool = False
    unfiltered: bool = False
    max_age: int = 7


@dataclass
class _Hole:
    packages: dict[tuple[str, str, str], tuple[Package, tuple[str, ...]]]  # with the versions that have the fix
    worst: str = ""


def _worse(a: str, b: str) -> str:
    return min((x for x in (a, b) if x in _WORST), key=_WORST.index, default="")


@dataclass
class _Scan:
    of: coverage.Scan
    holes: dict[str, _Hole]
    packages: dict[tuple[str, str], list[Package]]  # by ecosystem and name; empty where the report has no list
    told: bool  # it says itself what it left out
    kinds: dict[str, list[Package]] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)  # why a hole it does not list may be there
    release: tuple[str, str] = ("", "")  # of the distribution: the fix for one is no fix for the next

    @property
    def known(self) -> datetime | None:
        return self.of.data or self.of.made

    def all_of(self, ecosystem: str) -> list[Package]:
        if ecosystem not in self.kinds:
            self.kinds[ecosystem] = [p for (kind, _), held in self.packages.items() if kind == ecosystem for p in held]
        return self.kinds[ecosystem]

    @property
    def platform(self) -> str:
        return self.of.platform or "linux/amd64"


def _scan(source: str, r: ScanReport) -> _Scan:
    holes: dict[str, _Hole] = {}
    for f in (*r.findings, *r.suppressed):
        # An advisory of a distribution can stand for several.
        for cve in {i.upper() for i in f.aliases if i.upper().startswith("CVE-")} | {f.cve}:
            held = holes.setdefault(cve, _Hole({}))
            held.packages[f.package.key] = (f.package, f.fix_versions)
            held.worst = _worse(held.worst, f.severity)
    listed: dict[tuple[str, str], list[Package]] = defaultdict(list)
    for p in r.packages if r.format != "grype" else []:
        listed[p.ecosystem, p.name].append(p)
    told = r.says.get("configured") is True and not r.says.get("exclude")
    return _Scan(
        coverage.of_report(source, r),
        holes,
        dict(listed),
        told,
        release=_release(r.image.distro),
        gaps=_of_report(source, r, "").gaps,
    )


def _release(distro: tuple[str, str] | None) -> tuple[str, str]:
    name, version = distro or ("", "")
    parts = version.split(".")
    return (name, ".".join(parts[: 2 if name in _BY_TWO else 1])) if name and version else ("", "")


@dataclass
class _Revision:
    number: int
    name: str  # of the ReplicaSet or ControllerRevision
    images: dict[str, str]  # by container
    volumes: list[str]  # images that are mounted
    replicas: int


@dataclass(frozen=True)
class _Now:
    """An image that a container has now."""

    image: str
    ids: frozenset[str] = frozenset()
    platform: str = ""


@dataclass
class _Work:
    kind: str
    who: str
    now: dict[str, set[_Now]]
    earlier: list[_Revision] = field(default_factory=list)  # the last one first
    unknown: list[str] = field(default_factory=list)
    undo: bool = True  # the first of them is the one that a plain `rollout undo` takes
    paused: bool = False
    volumes: list[str] = field(default_factory=list)  # images its template mounts
    behind: list[str] = field(default_factory=list)  # images that pods run and the template does not name


def _images_of(template: Any) -> tuple[dict[str, str], list[str]] | None:
    """The images of a pod's template by container, and those of its volumes. None when it cannot be read."""
    spec = running._sub(template, "spec")
    out: dict[str, str] = {}
    for key in ("initContainers", "containers"):
        held = running._sub(spec, key)
        if held is None and key == "initContainers":
            continue
        if not isinstance(held, list):
            return None
        for c in held:
            name, image = running._sub(c, "name"), running._sub(c, "image")
            if not isinstance(name, str) or not isinstance(image, str) or not image:
                return None
            out[name] = image
    volumes = running._sub(spec, "volumes")
    refs = [running._sub(v, "image", "reference") for v in volumes] if isinstance(volumes, list) else []
    return (out, [r for r in refs if isinstance(r, str)]) if out else None


def _number(value: Any) -> int:
    text = str(value)
    return int(text) if text.isascii() and text.isdigit() and len(text) < 19 else 0


def _who(o: Obj) -> tuple[str, str]:
    return str(running._sub(o, "metadata", "namespace") or "default"), str(running._sub(o, "metadata", "name"))


def _owner(o: Obj) -> Obj | None:
    refs = running._sub(o, "metadata", "ownerReferences")
    held = [r for r in refs if isinstance(r, dict) and r.get("controller") is True] if isinstance(refs, list) else []
    return held[0] if held else None


def _pods(objects: Sequence[Obj]) -> dict[tuple[str, str, str], dict[str, set[_Now]]]:
    """What the containers of the pods run, by the kind, namespace and name of the workload."""
    sets = {_who(o): _owner(o) for o in objects if o.get("kind") == "ReplicaSet"}
    of: dict[str, tuple[str, str, str]] = {}
    for o in objects:
        if o.get("kind") != "Pod" or not (owner := _owner(o)):
            continue
        if running._sub(o, "metadata", "deletionTimestamp"):
            continue  # it is on its way out
        space, name = _who(o)
        kind, made = str(owner.get("kind")), str(owner.get("name"))
        if kind == "ReplicaSet":
            above = sets.get((space, made))
            mark = running._sub(o, "metadata", "labels", "pod-template-hash")
            if above:
                kind, made = str(above.get("kind")), str(above.get("name"))
            elif isinstance(mark, str) and mark:
                kind, made = "Deployment", made.removesuffix(f"-{mark}")
        of[f"{space}/{name}"] = (kind, space, made)
    out: dict[tuple[str, str, str], dict[str, set[_Now]]] = defaultdict(lambda: defaultdict(set))
    for b in running.boxes([o for o in objects if o.get("kind") in ("Pod", "Node")], running._Report())[0]:
        if b.pod in of:
            ids = coverage._hashes([b.ran]) | (coverage._hashes(b.given) if b.platform else frozenset())
            out[of[b.pod]][b.name].add(_Now(b.asked, ids, b.platform))
    return out


def _works(objects: Sequence[Obj], left: running._Report) -> list[_Work]:
    kept: dict[tuple[str, str, str, str], list[Obj]] = defaultdict(list)
    for o in objects:
        if o.get("kind") in _KEPT and (owner := _owner(o)):
            kept[_who(o)[0], str(o["kind"]), str(owner.get("kind")), str(owner.get("name"))].append(o)
    runs, out, seen = _pods(objects), [], set()
    # Without a pod it is every platform there is.
    nodes = {running._Node(o).platform for o in objects if o.get("kind") == "Node"} or {""}
    for o in objects:
        kind = str(o.get("kind"))
        if kind not in _KINDS or str(o.get("apiVersion")).partition("/")[0] != "apps":
            continue
        space, name = _who(o)
        if (kind, space, name) in seen:
            left.open("a workload that is in the files twice is read once", f"{space}/{name}")
            continue
        seen.add((kind, space, name))
        mine = kept.pop((space, _KINDS[kind], kind, name), [])
        out.append(_work(o, kind, f"{space}/{name}", mine, runs.get((kind, space, name), {}), nodes))
    for (space, _, kind, name), held in kept.items():
        what = "is not in the files" if kind in _KINDS else "is of a kind that is not read here"
        left.open(
            f"{kind} {name} {what}, and {len(held)} revisions of it are kept", f"{space}/{name}", f"other={kind}/{name}"
        )
    return out


def _work(o: Obj, kind: str, who: str, kept: Sequence[Obj], runs: dict[str, set[_Now]], nodes: set[str]) -> _Work:
    template = _images_of(running._sub(o, "spec", "template"))
    if template is None:
        return _Work(kind, who, {}, unknown=["the images of its template could not be read"])
    # A container that has not started yet has no image in its status: what it is asked to run is the template's.
    now = dict(runs)
    for box, image in template[0].items():
        now.setdefault(box, {_Now(image, platform=x) for x in nodes})
    work = _Work(kind, who, now, volumes=template[1])
    asked = set(template[0].values())
    work.behind = sorted({x.image for held in runs.values() for x in held if not any(_same(x.image, i) for i in asked)})
    work.paused = running._sub(o, "spec", "paused") is True
    deployed, uid, found, numbers = kind == "Deployment", running._sub(o, "metadata", "uid"), [], []
    mine = [k for k in kept if not uid or not (_owner(k) or {}).get("uid") or (_owner(k) or {}).get("uid") == uid]
    for k in mine:
        held = _images_of(
            running._sub(k, "spec", "template") if deployed else running._sub(k, "data", "spec", "template")
        )
        number = _number(running._sub(k, "metadata", "annotations", _NUMBER) if deployed else k.get("revision"))
        numbers.append(number or 10**19)
        name = _who(k)[1]
        if held is None or not number:
            work.unknown.append(f"its revision {name} could not be read")
            continue
        size = max(_number(running._sub(k, "spec", "replicas")), _number(running._sub(k, "status", "replicas")))
        found.append(_Revision(number, name, *held, size))
    if not mine:
        things = "replicasets" if deployed else "controllerrevisions"
        work.unknown.append(f"the files hold no revision of it: export {things} too")
    # kubectl takes the second highest, for each of the three kinds.
    numbers.sort(reverse=True)
    at = _number(running._sub(o, "metadata", "annotations", _NUMBER)) if deployed else 0
    if at and numbers and max((r.number for r in found), default=0) > at:
        work.unknown.append("it has a revision that is later than its own number: export all objects at one moment")
    top = max((r.number for r in found), default=0)
    work.earlier = sorted((r for r in found if r.number != (at or top)), key=lambda r: -r.number)
    work.undo = bool(work.earlier) and len(numbers) > 1 and work.earlier[0].number == numbers[1]
    return work


@dataclass
class _Back:
    """What one revision brings back."""

    returns: dict[str, _Hole] = field(default_factory=dict)
    why: dict[str, str] = field(default_factory=dict)  # what is not known, with what has to stay so to be accepted
    reports: set[str] = field(default_factory=set)

    def open(self, what: str, of: str = "") -> None:
        self.why[what] = of

    def add(self, other: _Back) -> None:
        for cve, hole in other.returns.items():
            held = self.returns.setdefault(cve, _Hole({}))
            held.packages |= hole.packages
            held.worst = _worse(held.worst, hole.worst)
        self.why |= other.why
        self.reports |= other.reports

    @cached_property
    def key(self) -> str:
        return digest_of({c: h.worst for c, h in sorted(self.returns.items())})


def _same(a: str, b: str) -> bool:
    x, y = parse_ref(a), parse_ref(b)
    if x.digest or y.digest:
        return x.digest == y.digest
    return (x.registry, x.repository, x.tag or "latest") == (y.registry, y.repository, y.tag or "latest")


class _Judge:
    """Holds images to the reports, each pair of images once."""

    def __init__(self, scans: Iterable[_Scan], q: Asked, now: datetime) -> None:
        self.by_digest: dict[str, list[_Scan]] = defaultdict(list)
        self.by_tag: dict[str, list[_Scan]] = defaultdict(list)
        for s in scans:
            for d in s.of.digests:
                self.by_digest[d].append(s)
            for t in s.of.names:
                self.by_tag[t].append(s)
        self.q, self.now = q, now
        self.seen: dict[tuple[str, frozenset[_Now]], _Back] = {}

    def of(self, x: _Now) -> tuple[list[_Scan], str]:
        """The reports of an image, by its digest where it has one and else by its tag, and why they do not count."""
        ids = x.ids or coverage._hashes([], [x.image])
        if ids:
            held = list({id(s): s for i in sorted(ids) for s in self.by_digest.get(i, [])}.values())
        else:
            held = self.by_tag.get(coverage._tag(x.image), [])
        if not held:
            return [], f"no report is of {x.image}" + (f", which runs as {min(x.ids)}" if x.ids else "")
        good = [s for s in held if not (s.of.sbom or s.of.blind or s.of.unsure)]
        if not good:
            s = held[0].of
            sbom = "it is an SBOM, or a scan in that format: give the scanner's own JSON"
            return [], f"{s.source}: {s.blind or s.unsure or sbom}"
        return good, ""

    def revision(self, work: _Work, r: _Revision) -> _Back:
        everything = {x for held in work.now.values() for x in held}
        parts = []
        for box, image in sorted(r.images.items()):
            today = frozenset(work.now.get(box) or everything)  # one that is gone or has another name: hold it to all
            if any(_same(image, x.image) for x in today):
                continue
            if (image, today) not in self.seen:
                self.seen[image, today] = self.pair(image, today)
            parts.append(self.seen[image, today])
        volumes = [v for v in r.volumes if v not in work.volumes]
        if len(parts) == 1 and not volumes:
            return parts[0]
        out = _Back()
        for part in parts:
            out.add(part)
        for ref in volumes:
            out.open(f"it mounts the image {ref}, which is not compared")
        return out

    def pair(self, image: str, today: frozenset[_Now]) -> _Back:
        out = _Back()
        old, why = self.of(_Now(image))
        if why:
            out.open(why)
        if not old:
            return out
        if not coverage._hashes([], [image]) and not self.q.fixed_tags:
            out.open(f"{image} is a tag, which can stand for another image by now (--fixed-tags)")
        for x in today:
            held, why = self.of(x)
            if not held:
                out.open(f"{why}, and it runs now")
                return out
            if not x.ids and not coverage._hashes([], [x.image]) and not self.q.fixed_tags:
                out.open(f"{x.image} is a tag, and the files hold no pod that says which image runs (--fixed-tags)")
                return out
        platforms = {x.platform for x in today if x.platform}
        if any(not x.platform for x in today):
            out.open("the files do not say which platform it runs on: export the Node objects too")
            platforms |= {s.platform for s in old}
        for platform in sorted(platforms):
            of_it = [s for s in old if s.platform == platform]
            if not of_it:
                out.open(f"no report of {image} is of the image for {platform}, which its pods run on")
                continue
            there = [x for x in today if x.platform in ("", platform)]
            fresh = False
            for tool in sorted({s.of.tool for s in of_it}):
                was = max((s for s in of_it if s.of.tool == tool), key=self._when)
                fresh |= self._current(out, was, image)
                here = []
                for x in there:
                    mine = [s for s in self.of(x)[0] if s.of.tool == tool and s.platform == platform]
                    if mine:
                        here.append(max(mine, key=self._when))
                    else:
                        out.open(f"no {tool} report for {platform} is of {x.image}, which runs now")
                if len(here) == len(there):
                    self._hold(out, was, here, image)
            if not fresh:
                out.open(f"no report of {image} for {platform} is of the last {self.q.max_age} days: scan it again")
        return out

    @staticmethod
    def _when(s: _Scan) -> float:
        return (s.known or coverage._LONG_AGO).timestamp()

    def _current(self, out: _Back, was: _Scan, image: str) -> bool:
        if not was.told and not self.q.unfiltered:
            out.open(f"the report of {image} may leave something out, as with Trivy's --severity (--unfiltered)")
        for gap in was.gaps:
            out.open(f"{was.of.source}, the report of {image}: {gap}")
        if was.of.ended:
            out.open(
                f"the system of {image}, {was.of.ended}, gets no more advisories, so new holes are not in its report"
            )
        if was.known and was.known > self.now + _DAY:
            out.open(f"{was.of.source} was made in the future, so one of the two clocks is wrong")
        return was.known is not None and self.now - was.known <= self.q.max_age * _DAY

    def _hold(self, out: _Back, was: _Scan, here: Sequence[_Scan], image: str) -> None:
        later = all(s.known and was.known and s.known >= was.known for s in here)
        whole = all((self.q.unfiltered or s.told) and not s.gaps for s in here)
        unsure = _Back()
        for cve, hole in was.holes.items():
            if any(cve in s.holes for s in here):
                continue
            states = {self._today(was, s, p, fixed, whole) for s in here for p, fixed in hole.packages.values()}
            if "same" in states:
                continue  # the very package is in what runs now: whatever is said of it holds for both
            if states != {"better"} and not (later and whole):
                unsure.returns[cve] = hole
                continue
            held = out.returns.setdefault(cve, _Hole({}))
            held.packages |= hole.packages
            held.worst = _worse(held.worst, hole.worst)
            out.reports.add(was.of.source)
        if unsure.returns:
            gap = next((f"is not whole: {g}" for s in here for g in s.gaps), "may leave something out (--unfiltered)")
            how = "is the older one: scan it again" if not later else gap
            some = running._some(_listed(unsure))
            out.open(
                f"{some} of {image} for {was.platform}: not in the {was.of.tool} report of what runs now. It {how}",
                unsure.key,
            )

    @staticmethod
    def _today(was: _Scan, s: _Scan, p: Package, fixed: tuple[str, ...], whole: bool) -> str:
        """What today's image has of a package: the same version, better (none, or one with the fix), or unknown."""
        if not s.packages:
            return "unknown"
        held = s.packages.get((p.ecosystem, p.name), [])
        if any(x.version == p.version for x in held):
            return "same"
        if p.ecosystem in _SYSTEMS and (not was.release[0] or was.release != s.release):
            return "unknown"  # another release has other versions with the fix, and other names
        if held:
            if any(".module" in x.version and x.version.split(".")[:2] != p.version.split(".")[:2] for x in held):
                return "unknown"  # another module stream of RHEL, with a fix of its own
            return "better" if fixed and {_older(x, fixed)[0] for x in held} == {"clean"} else "unknown"
        made = p.source or p.name
        if p.ecosystem in _SYSTEMS and any(made in (x.source, x.name) for x in s.all_of(p.ecosystem)):
            return "unknown"
        return "better" if whole or s.all_of(p.ecosystem) else "unknown"


def _listed(back: _Back) -> list[str]:
    def rank(cve: str) -> tuple[int, str]:
        worst = back.returns[cve].worst
        return _WORST.index(worst) if worst else len(_WORST), cve

    out = []
    for cve in sorted(back.returns, key=rank):
        hole = back.returns[cve]
        _, name, version = min(hole.packages)
        out.append(f"{cve} ({f'{hole.worst}, ' if hole.worst else ''}{name} {version})")
    return out


def _finding(w: _Work, worse: Sequence[tuple[_Revision, _Back]]) -> Obj:
    label, space = f"{w.kind} {w.who}", w.who.partition("/")[0]
    first, back = worse[0]
    some = _listed(back)
    seen = [[r.number, r.images, b.key] for r, b in worse]
    now = {b: sorted(x.image for x in held) for b, held in w.now.items()}
    severity = "high" if {h.worst for h in back.returns.values()} & {"critical", "high"} else "medium"
    plain = w.undo and first is w.earlier[0]
    how = "`kubectl rollout undo`" if plain else f"`kubectl rollout undo --to-revision={first.number}`"
    many = f"{len(some)} holes" if len(some) != 1 else "a hole"
    starts = sorted(set(first.images.values()) - {x.image for held in w.now.values() for x in held})
    detail = f"Revision {first.number} ({first.name}) starts {running._some(starts)}. {running._some(some)}."
    if more := [f"revision {r.number}: {len(b.returns)}" for r, b in worse[1:]]:
        detail += f" Older ones do it too: {running._some(more)}."
    if w.paused:
        detail += " It is paused, so kubectl asks for `rollout resume` first."
    fix = "Build the old version again on a patched base before you need it"
    if w.kind == "Deployment" and not first.replicas:
        fix += f", or take the revision away: kubectl delete rs {first.name} -n {space}"
    elif w.kind != "Deployment":
        fix += ", or keep fewer revisions (revisionHistoryLimit)"
    title = f"{how} of {label} brings back {many} that it does not have now"
    key = f"returns={label}@{digest_of([seen, now])[7:19]}"
    return running._finding("returns", severity, title, detail, f"{fix}.", [], key) | {
        "workload": w.who, "kind": w.kind, "revision": first.number, "count": len(some), "holes": some[:_SHOWN],
        "reports": sorted(back.reports),
    }  # fmt: skip


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    given: Sequence[tuple[str, ScanReport | Exception]],
    q: Asked = Asked(),
    accepted: Iterable[str] = (),
    now: datetime | None = None,
) -> Obj:
    from kube_noob.sanitize import visible

    at = now or datetime.now(UTC)
    left = running._Report()
    objects = list(running._objects(files, left))
    scans = []
    for name, r in given:
        if isinstance(r, Exception):
            left.open(f"a report that could not be read: {str(r)[:200]}", name)
        elif not (s := _scan(name, r)).of.other:
            scans.append(s)
    judge, works = _Judge(scans, q, at), _works(objects, left)
    if not works:
        left.open("no Deployment, StatefulSet or DaemonSet could be read from the files", "-")
    notes: list[str] = []
    found, counts = [], dict.fromkeys(("returns", "clean", "open", "none"), 0)
    for w in works:
        backs = [(r, judge.revision(w, r)) for r in w.earlier]
        worse = [(r, b) for r, b in backs if b.returns]
        why = dict.fromkeys(w.unknown, "")
        for _, b in backs:
            why |= b.why
        counts["returns" if worse else "open" if why else "clean" if backs else "none"] += 1
        label = f"{w.kind} {w.who}"
        for x, of in sorted(why.items()):
            left.open(f"what {label} brings back: {x}", w.who, f"open={label}@{digest_of([x, of])[7:19]}")
        if w.behind:
            notes.append(f"pods of {label} run {running._some(w.behind)}, which its template does not name")
        if worse:
            found.append(_finding(w, worse))
    known = {f["acceptAs"] for f in found} | {key for _, key in left.unsettled if key}
    asked = {str(a) for a in accepted}
    for x in sorted(asked - known):
        left.open(f"nothing here is accepted as {x}: give it exactly as the report prints it", "-")
    take = asked & known
    open_ = {k: who for k, who in left.unsettled.items() if k[1] not in take}
    counted = [f for f in found if f["acceptAs"] not in take]
    found.sort(key=lambda f: (f["acceptAs"] in take, f["severity"] != "high", f["workload"]))
    return {
        "verdict": "returns" if counted else "not-determined" if open_ else "nothing-returns",
        "at": f"{at:%Y-%m-%dT%H:%M:%SZ}",
        "workloads": len(works),
        "counts": counts,
        "findings": [
            {k: [visible(str(x)) for x in v] if isinstance(v, list) else visible(v) if isinstance(v, str) else v
             for k, v in f.items() if k != "containers"} | {"accepted": f["acceptAs"] in take}
            for f in found
        ],
        "notDetermined": running._rows(open_, visible),
        "acceptedUndetermined": running._rows({k: v for k, v in left.unsettled.items() if k[1] in take}, visible),
        "notes": [visible(n) for n in notes],
        "limits": _LIMITS,
    }  # fmt: skip


def exit_code(r: Obj) -> int:
    return {"nothing-returns": 0, "returns": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    c = r["counts"]
    lines = [
        f"kube-noob vuln rollback: {r['verdict']}",
        f"{r['workloads']} workloads: {c['returns']} would get holes back, {c['clean']} would not, {c['none']} keep no "
        f"earlier revision, {c['open']} not determined",
    ]
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines.append(f"  {f['detail']}")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  looked into and fine? --accept {shlex.quote(f['acceptAs'])}"]
    for title, rows in (
        ("not determined", r["notDetermined"]),
        ("not determined, accepted with --accept and not counted", r["acceptedUndetermined"]),
    ):
        if rows:
            lines.append(f"{title}:")
        for x in rows:
            lines.append(f"  - {x['what']}")
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])

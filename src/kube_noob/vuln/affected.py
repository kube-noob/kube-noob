"""``kube-noob vuln affected``: which running workloads have this one hole, and for which nobody can say (G670).

On the day a hole gets known everybody asks the same question, and a search in a scanner's list answers another one:
which of the images it looked at had it when it looked. An image nobody scanned is not in the list, and neither is a
hole that was found after the scan. This holds one hole to every image that runs, and gives each one of three answers:

- it has it, because a report of this very image lists it, also where the report sets it aside by a rule or VEX;
- it does not, because a report that could have listed it does not. For that somebody has to say since when the hole is
  known, as no report does, and that nothing was left out, as most scanners do not say what they were told to leave
  out;
- nobody can say, with the reason.

On the first day no scanner knows the hole, and the name of the package is all there is. ``--package`` and ``--below``
look for it in the lists of packages, SBOMs among them. A distribution takes a fix into an older version, so an older
version of one of its packages is not called a hole.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from kube_noob import running
from kube_noob.receipt import digest_of
from kube_noob.vuln import coverage
from kube_noob.vuln.reports import MAX_PACKAGES, Finding, Package, ScanReport, parse_purl
from kube_noob.vuln.sbom_diff import compare
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_EVER = timedelta(days=36_500)  # how old a scan is does not matter here, only whether it is older than the hole
_SYSTEMS = {"deb", "rpm", "apk"}
_KIND = "distribution"  # what --ecosystem calls the three: one name is one source in each of them
#: The systems Grype has advisories for, by the names its reports use
_GRYPE_SYSTEMS = {
    "alpine", "almalinux", "alma", "amzn", "amazonlinux", "arch", "azurelinux", "centos", "chainguard", "debian",
    "echo", "mariner", "minimos", "ol", "oraclelinux", "rhel", "rocky", "rockylinux", "sles", "ubuntu", "wolfi",
}  # fmt: skip
#: Ids that are no vendor's name for a set of holes. A report that lists any other one without its CVE, as Trivy does
#: for SUSE and Grype can for Amazon Linux, may have the hole under that name.
_OWN_NAME = re.compile(r"(?:CVE|GHSA|GO|PYSEC|RUSTSEC|MAL|TEMP|NSWG|GMS|OSV)-", re.IGNORECASE)
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")

_LIMITS = [
    "A report is taken at its word: a scanner finds a package by the files that name it, and not a copy that was "
    "compiled into a program or packed into another archive.",
    "--known-since and --unfiltered are your word. A scanner's data can have a hole for one distribution days before "
    "the next one.",
    "A Trivy report does not say how old its data were, so its own time is taken for theirs.",
    "Grype's report does not say that a system has ended, which Trivy's does, and one made from an SBOM does not "
    "say what the SBOM left out.",
    "A hole that a report lists under an id without a CVE, as GHSA- and Debian's TEMP-, is taken to be another one.",
    "With --below, a version counts as fixed when it is not older than any version given, or than any given of its own "
    "line (1.24.x). Give each version the fix went into, and the highest for a line that has several.",
    "Having the package is not being open to attack: `vuln report` weighs that.",
    "A pod that is done is not looked at, and neither is a workload without a running pod.",
]


@dataclass(frozen=True)
class Asked:
    """The question."""

    cve: str = ""
    since: datetime | None = None  # the first moment at which a scanner's data can have had it
    package: str = ""
    below: tuple[str, ...] = ()  # the versions that have the fix, one for each line
    unfiltered: bool = False
    ecosystem: str = ""


@dataclass
class _Hit:
    package: Package
    fixed: tuple[str, ...] = ()
    severity: str = ""
    aside: bool = False  # the report has it and does not count it


@dataclass
class _Held:
    """One report, as far as the question goes."""

    scan: coverage.Scan
    hits: list[_Hit]
    packages: list[Package]
    whole: str = ""  # why its list of packages is not the image's
    gaps: list[str] = field(default_factory=list)  # why a hole it does not list may be there
    told: bool = False  # it says itself what it was told to leave out
    system: bool = False  # it lists packages of the distribution
    sources: bool = True  # it names the source package of a library, as openssl for libssl3


def since(text: str) -> datetime:
    """The end of a day, or a moment: what was built before it cannot have had the hole."""
    if re.fullmatch(r"\d{4}-\d\d-\d\d", text):
        try:
            return datetime.fromisoformat(text).replace(tzinfo=UTC) + timedelta(days=1)
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"{text} is no day") from exc
    if (at := coverage.moment(text)) is None:
        raise ValueError(f"{text[:60]!r} is neither a day (2026-12-20) nor a time (2026-12-20T14:00:00Z)")
    return at


def called(p: Package, name: str) -> bool:
    """Whether a package has this name: its own, that of its source package, or with the group it is in."""
    asked = name.strip().lower()
    if p.ecosystem == "pypi":  # PEP 503
        return re.sub(r"[-_.]+", "-", asked) == re.sub(r"[-_.]+", "-", p.name.lower())
    held = {p.name, p.source}
    u = parse_purl(p.purl) if p.purl and p.ecosystem not in _SYSTEMS else None
    # Syft writes the name of the jar for a group it does not know.
    if u and u.namespace and not (p.ecosystem == "maven" and u.namespace == u.name):
        mark = ":" if p.ecosystem == "maven" else "/"
        # core of @babel is no package of the name core
        held = {f"{u.namespace}{mark}{u.name}", *(n for n in held if mark in n)}
    if p.ecosystem in {"maven", "generic"}:
        if not any(":" in n for n in held):  # RHACS gives a jar without its group, so it may be the one
            asked = asked.rpartition(":")[2]
        held |= {n.rpartition(":")[2] for n in held} | {n.replace(":", "/") for n in held if p.ecosystem == "generic"}
    return asked in {n.lower() for n in held if n}


def _asked_for(p: Package, q: Asked) -> bool:
    kind = _KIND if p.ecosystem in _SYSTEMS else p.ecosystem
    return (not q.ecosystem or kind in {q.ecosystem, "generic"}) and called(p, q.package)


def _same_hole(cve: str, ids: Iterable[str]) -> bool:
    return cve in {i.strip().upper() for i in ids}


def _gaps(ids: Iterable[Sequence[str]], unread: int, incomplete: Sequence[str]) -> list[str]:
    out = []
    other = sorted({i[0] for i in ids if not _OWN_NAME.match(i[0]) and not any(_CVE.match(x.upper()) for x in i)})
    if other:
        out.append(f"it lists {len(other)} under a vendor's own name and without a CVE, such as {other[0]}")
    if unread:
        out.append(f"{unread} of its entries could not be read")
    if incomplete:
        out.append("its author does not call it complete")
    return out


def _of_report(source: str, r: ScanReport, cve: str) -> _Held:
    def ids(f: Finding) -> list[str]:
        return [f.vuln_id, f.cve, *f.aliases]

    hits = [
        _Hit(f.package, f.fix_versions, f.severity, any(n.startswith("the report's own analysis") for n in f.notes))
        for f in r.findings
        if cve and _same_hole(cve, ids(f))
    ]
    hits += [_Hit(f.package, aside=True) for f in r.suppressed if cve and _same_hole(cve, ids(f))]
    lost = r.unread + int(r.says.get("lost") or 0)
    whole = ""
    if r.format == "grype":
        whole = "Grype lists only the packages it has a finding for: give it an SBOM (syft) or a Trivy report"
    elif not r.packages:
        whole = "it has no list of packages (trivy image -f json --list-all-pkgs)"
    elif r.incomplete:
        whole = "its author does not call it complete"
    elif lost:
        whole = f"{lost} of its entries could not be read"
    elif len(r.packages) >= MAX_PACKAGES:
        whole = f"its list was read up to {MAX_PACKAGES} packages"
    packages = [*r.packages, *(f.package for f in (*r.findings, *r.suppressed))]
    gaps = _gaps(map(ids, [*r.findings, *r.suppressed]), lost, r.incomplete)
    told = False
    if r.format == "grype":
        if left_out := r.says.get("exclude"):
            gaps.append(f"it was told to leave out paths of the image ({str(left_out)[:80]})")
        name = (r.image.distro or ("", ""))[0]
        if name and name not in _GRYPE_SYSTEMS:
            gaps.append(f"the image's system is {name}, for which Grype is not known here to have advisories")
        # Without a system it held no package of a distribution to anything, and that is right for an image without any.
        told = r.says.get("configured") is True and bool(name)
    held = _Held(coverage.of_report(source, r), hits, packages, whole, gaps, told)
    system = [p for p in r.packages if p.ecosystem in _SYSTEMS]
    held.system = bool(system) or r.says.get("system") is True  # RHACS lists them, and names no source
    held.sources = not held.system or any(p.source for p in system)
    return held


def _of_object(o: Obj, scan: coverage.Scan, cve: str) -> _Held:
    listed = running._sub(o, "report", "vulnerabilities")
    rows = listed if isinstance(listed, list) else []
    good = [v for v in rows if isinstance(v, dict) and isinstance(v.get("vulnerabilityID"), str)]
    held = []
    for v in good:
        name, version, fix = (str(v.get(k) or "")[:300] for k in ("resource", "installedVersion", "fixedVersion"))
        purl = str(v.get("packagePURL") or "")[:2000]
        u = parse_purl(purl) if purl else None
        p = Package(name, version, u.type if u else "generic", purl)
        hit = _Hit(p, tuple(x.strip() for x in fix.split(",") if x.strip()), str(v.get("severity") or "").lower()[:20])
        held.append((str(v["vulnerabilityID"])[:80], hit))
    gaps = _gaps(([i] for i, _ in held), len(rows) - len(good), ())
    if not isinstance(listed, list):
        gaps.append("it has no list of holes")
    hits = [h for i, h in held if cve and _same_hole(cve, [i])]
    return _Held(scan, hits, [h.package for _, h in held], "it lists only the packages it has a finding for", gaps)


@dataclass
class _Answer:
    kind: str  # affected | aside | open | clean
    why: str = ""
    found: list[str] = field(default_factory=list)  # the packages
    fixed: list[str] = field(default_factory=list)
    of: list[str] = field(default_factory=list)  # the reports
    severity: str = ""
    by_name: bool = False  # it is the package that was found, and not the hole
    doubt: int = 0  # 1 for a version that may have the fix, 2 for a hit in the image of another platform


_RANK = {"affected": 0, "aside": 1, "open": 2, "clean": 3}
_SEVERITY = ("critical", "high", "medium", "low")


def _shown(p: Package) -> str:
    version = p.version or "of an unknown version"
    return f"{p.name} {version}" + (f" ({p.ecosystem})" if p.ecosystem != "generic" else "")


def _by_cve(image: coverage._Image, h: _Held, q: Asked, now: datetime) -> _Answer:
    """What one report of this image says of the hole."""
    s = h.scan
    elsewhere = coverage.of_another(image, s)
    if h.hits:
        kind = "affected" if any(not x.aside for x in h.hits) else "aside"
        said = [x for x in h.hits if not x.aside] or h.hits
        found, fixed = sorted({_shown(x.package) for x in said}), sorted({v for x in said for v in x.fixed})
        if elsewhere and image.platform:
            return _Answer("open", f"a report of the same digest lists {q.cve} in {found[0]}, and {elsewhere}", doubt=2)
        worst = next((v for v in _SEVERITY if v in {x.severity for x in said}), "")
        return _Answer(kind, elsewhere, found, fixed, [s.source], worst)
    worth = coverage._worth(image, s, now, _EVER, image.label, _EVER.days)
    if worth.kind != "covered":
        return _Answer("open", worth.detail)
    known = s.data or s.made
    if q.since and known and known < q.since:
        return _Answer(
            "open", f"{s.source} does not list {q.cve}, and its data are of {known:%Y-%m-%d %H:%M} UTC, before it was "
            "known: scan the image again",
        )  # fmt: skip
    if s.ended:
        return _Answer("open", f"{s.source} does not list {q.cve}, and {s.ended} gets no more advisories")
    if h.gaps:
        return _Answer("open", f"{s.source} does not list {q.cve}, and {h.gaps[0]}")
    if not _CVE.match(q.cve):
        return _Answer(
            "open", f"{s.source} does not list {q.cve}, and lists a hole by its CVE where it has one: ask for that"
        )
    lacks = []
    if not q.since:
        lacks.append("since when it is known, which no report says (--known-since DAY)")
    if not h.told and not q.unfiltered:
        lacks.append(
            "that nothing was left out, as with Trivy's --severity, --ignore-unfixed, --pkg-types and .trivyignore, or "
            "a hole that is snoozed in RHACS, which the report does not say (--unfiltered)"
        )
    if lacks:
        return _Answer("open", f"{s.source} does not list {q.cve}. For a no, say {', and '.join(lacks)}")
    return _Answer("clean", of=[s.source])


def _line(version: str) -> str:
    m = re.match(r"(?:\d+:)?(?:v|go)?(\d+\.\d+)", version)
    return m[1] if m else ""


def _older(p: Package, below: Sequence[str]) -> tuple[str, str]:
    """Whether a package is one that is asked for: affected, open with the reason, or clean."""
    if not below:
        return "affected", ""
    orders = []
    for b in below:
        ours = p.version
        if p.ecosystem in _SYSTEMS and ":" not in b:
            ours = re.sub(r"\A\d+:", "", ours)  # an epoch says nothing of the version of the one who wrote it
        against = f"v{b}" if p.ecosystem == "golang" and ours.startswith("v") and b[:1].isdigit() else b
        orders.append(compare(p.ecosystem, ours, against))
    if p.ecosystem in _SYSTEMS and "really" in p.version:
        return "open", f"{_shown(p)} is another version than it says"
    if any(o is None for o in orders):
        return "open", f"nothing says whether {_shown(p)} is older than {' or '.join(below)}"
    if min(o or 0 for o in orders) >= 0:
        return "clean", ""
    line = _line(p.version)
    own = [(o or 0) >= 0 for o, b in zip(orders, below, strict=True) if line and _line(b) == line]
    if own and False not in own:  # not older than any one given of its own line
        return "clean", ""
    if p.ecosystem in _SYSTEMS:
        why = f"{_shown(p)} is older than {' and '.join(below)}, and a distribution takes a fix into an older version"
        return "open", f"{why}: its advisory says which one has it"
    return "affected", ""


def _by_package(image: coverage._Image, h: _Held, q: Asked, kinds: Sequence[str]) -> _Answer:
    """What one report of this image says of the package."""
    s = h.scan
    mine = list({p.key: p for p in h.packages if _asked_for(p, q)}.values())
    told = [(p, *_older(p, q.below)) for p in mine]
    elsewhere = coverage.of_another(image, s)
    if q.below and len(kinds) > 1 and any(kind != "clean" for _, kind, _ in told):
        also = f"{q.package} is the name of packages of several kinds ({', '.join(kinds)}) with versions of their own"
        return _Answer("open", f"it has {_shown(mine[0])}, and {also}: say which with --ecosystem", doubt=1)
    if hit := sorted({_shown(p) for p, kind, _ in told if kind == "affected"}):
        if elsewhere and image.platform:
            return _Answer("open", f"a report of the same digest lists {hit[0]}, and {elsewhere}", doubt=2)
        return _Answer("affected", elsewhere, hit, [], [s.source], by_name=True)
    if why := sorted({w for _, kind, w in told if kind == "open"}):
        return _Answer("open", why[0] + (f", and {len(why) - 1} more like it" if len(why) > 1 else ""), doubt=1)
    if elsewhere:
        return _Answer("open", elsewhere)
    if h.whole:
        return _Answer("open", f"{s.source} does not say whether it has {q.package}: {h.whole}")
    if s.blind or s.unsure:
        return _Answer("open", f"{s.source}: {s.blind or s.unsure}")
    if not h.sources and q.ecosystem in {"", _KIND} and not any(p.ecosystem in _SYSTEMS for p in mine):
        return _Answer(
            "open", f"{s.source} does not list {q.package}, and does not say from which source a package of the "
            "distribution was built, so it may be there under another name (--ecosystem, if it is of a language)",
        )  # fmt: skip
    if not q.unfiltered:
        return _Answer(
            "open", f"{s.source} {'lists' if mine else 'does not list'} {q.package}"
            f"{' only in a version that has the fix' if mine else ''}. For a no, say that its list is of the whole "
            "image, without --pkg-types, --skip-dirs or --exclude (--unfiltered)",
        )  # fmt: skip
    return _Answer("clean", of=[s.source])


def _best(answers: Sequence[_Answer], outweighs: int) -> _Answer:
    """One yes is a yes, whatever another report says, and it rests on every report that says so. A no settles what a
    report leaves open, but for a doubt of ``outweighs`` or more."""
    first = min(answers, key=lambda a: (_RANK[a.kind], -a.doubt))
    if first.kind in {"clean", "open"}:
        clean = next((a for a in answers if a.kind == "clean"), None)
        return clean if clean and first.doubt < outweighs else first
    same = [a for a in answers if a.kind == first.kind]
    return _Answer(
        first.kind, next((a.why for a in same if a.why), ""), sorted({p for a in same for p in a.found}),
        sorted({v for a in same for v in a.fixed}), sorted({s for a in same for s in a.of}),
        next((v for v in _SEVERITY if v in {a.severity for a in same}), ""), first.by_name,
    )  # fmt: skip


def _judge(
    image: coverage._Image,
    index: coverage._Scans,
    held: dict[int, _Held],
    q: Asked,
    kinds: Sequence[str],
    now: datetime,
) -> _Answer:
    mine = [held[id(s)] for s in index.of(image.ids)]
    if mine:
        each = []
        if q.cve:
            said = _best([_by_cve(image, h, q, now) for h in mine], 1)
            ended = next((h.scan for h in mine if h.scan.ended), None)
            if said.kind == "clean" and ended:  # a fact of the image, whichever scanner says so
                why = f"{ended.source} says that {ended.ended} gets no more advisories"
                said = _Answer("open", f"{said.of[0]} does not list {q.cve}, and {why}")
            each.append(said)
        if q.package:
            told = [_by_package(image, h, q, kinds) for h in mine]
            if q.ecosystem in {"", _KIND} and any(h.system for h in mine):
                why = f"it lists no package of the distribution, and another report does, so {q.package} may be there"
                told = [
                    _Answer("open", f"{h.scan.source}: {why}") if a.kind == "clean" and not h.system else a
                    for a, h in zip(told, mine, strict=True)
                ]
            each.append(_best(told, 1))
        # A scanner that knows the hole and does not list it has looked at what the distribution's version holds.
        return _best(each, 2)
    near = [held[id(s)] for s in (index.of(image.asked) or index.named(image.names))]
    what = q.cve or q.package
    if near:
        by = "the digest the pod asks for" if index.of(image.asked) else "its tag"
        has = any(h.hits or (q.package and any(_asked_for(p, q) for p in h.packages)) for h in near)
        return _Answer(
            "open", f"{near[0].scan.source} is of {by} and not of what the node says that runs. It "
            f"{'lists' if has else 'does not list'} {what}: scan {image.digest}",
        )  # fmt: skip
    return _Answer("open", f"no report is of it: scan {image.digest}")


def _workloads(objects: Iterable[Obj]) -> dict[str, str]:
    """The name of what made each pod, without the hash a Deployment gives its ReplicaSets."""
    out = {}
    for o in objects:
        if o.get("kind") != "Pod":
            continue
        space, name = (running._sub(o, "metadata", k) for k in ("namespace", "name"))
        refs = running._sub(o, "metadata", "ownerReferences")
        rows = refs if isinstance(refs, list) else []
        owner = next((r for r in rows if isinstance(r, dict) and r.get("controller") is True), None)
        if owner and owner.get("kind") == "Node":  # a pod from a file on the node
            owner = None
        made = str(owner.get("name")) if owner else str(name)
        mark = running._sub(o, "metadata", "labels", "pod-template-hash")
        if owner and owner.get("kind") == "ReplicaSet" and isinstance(mark, str) and mark:
            made = made.removesuffix(f"-{mark}")
        out[f"{space or 'default'}/{name}"] = f"{space or 'default'}/{made}"
    return out


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    reports: Sequence[tuple[str, ScanReport | Exception]],
    q: Asked,
    accepted: Iterable[str] = (),
    now: datetime | None = None,
) -> Obj:
    from kube_noob.sanitize import visible

    at = now or datetime.now(UTC)
    left = running._Report()
    objects = list(running._objects(files, left))
    boxes, pods = running.boxes(objects, left)
    if not pods:
        left.open("no running pod could be read from the files: export them with `kubectl get pods -A -o yaml`", "-")
    elif not boxes and not left.unsettled:
        left.open("the pods have no container", "-")
    held = [_of_object(o, s, q.cve) for o in objects if (s := coverage.of_object(o))]
    for name, r in reports:
        if isinstance(r, Exception):
            left.open(f"a report that could not be read: {str(r)[:200]}", name)
        else:
            held.append(_of_report(name, r, q.cve))
    held = [h for h in held if not h.scan.other]
    what = q.cve or q.package
    notes = []
    systems = sorted({p.ecosystem for h in held for p in h.packages if q.package and _asked_for(p, q)})
    kinds = sorted({_KIND if x in _SYSTEMS else x for x in systems if x != "generic"})
    if kinds:
        notes.append(f"{q.package} is in these reports as a package of this kind: {', '.join(kinds)}")
    others = {p.ecosystem for h in held for p in h.packages if q.ecosystem and called(p, q.package)} - set(systems)
    if others:
        notes.append(f"{q.package} is also there as {', '.join(sorted(others))}, which was not asked for")
    if q.package and held and not systems:
        left.open(
            f"no report has a package called {q.package}, so nothing shows that this is its name there", "-",
            f"name={q.package}",
        )  # fmt: skip
    first = min((t for h in held if h.hits and (t := h.scan.data or h.scan.made)), default=None)
    if q.cve and not any(h.hits for h in held):
        notes.append(f"no report here lists {q.cve}: is the number right?")
    elif first and not q.since:
        notes.append(f"the first report that lists {q.cve} has data of {first:%Y-%m-%d}: it was known by then")
    if q.cve and q.since and first and first < q.since - timedelta(days=1):
        left.open(
            f"--known-since is later than a report that lists {q.cve} already ({first:%Y-%m-%d %H:%M} UTC), so one of "
            "the two is wrong", "-", "known-since",
        )  # fmt: skip
    for o in objects:
        done = running._sub(o, "status", "phase") in ("Succeeded", "Failed")
        volumes = running._sub(o, "spec", "volumes") if o.get("kind") == "Pod" and not done else None
        for v in volumes if isinstance(volumes, list) else []:
            if isinstance(ref := running._sub(v, "image", "reference"), str):
                who = f"{running._sub(o, 'metadata', 'namespace') or 'default'}/{running._sub(o, 'metadata', 'name')}"
                left.open(f"a volume of the image {ref}, for which no status says a digest", who, f"volume={ref}")
    images, index = coverage._images(boxes), coverage._Scans(h.scan for h in held)
    by_scan, made = {id(h.scan): h for h in held}, _workloads(objects)
    counts = dict.fromkeys(("affected", "aside", "open", "clean"), 0)
    found, clean = [], []
    for image in images:
        a = _judge(image, index, by_scan, q, kinds, at)
        counts[a.kind] += 1
        if a.kind == "clean":
            clean.append({"image": visible(image.label), "digest": image.digest})
            continue
        rests_on = digest_of(
            [sorted(image.ids), image.platform, a.kind, q.cve, q.package, q.ecosystem, list(q.below), a.found, a.why]
        )
        key = f"{a.kind}={image.label}@{rests_on[7:19]}"
        if a.kind == "open":
            for w in image.where:
                left.open(f"whether {image.label} has {what}: {a.why}", w, key)
            continue
        some = running._some(a.found)
        if a.kind == "aside":
            title = f"{image.label} has {what}, and the report sets it aside"
            why = "A rule, VEX or a decision in the scanner says that it does not count, which is no patch."
            detail = f"{running._some(a.of)}: {some}. {why}"
            fix = "Look whether what it says holds for this image."
        else:
            title = f"{image.label} has {some if a.by_name else what}"
            detail = f"{running._some(a.of)}: {some}" + (f", {a.severity} there." if a.severity else ".")
            if a.fixed:
                fix = f"Move to an image with {' or '.join(a.fixed[:4])}."
            else:
                fix = (
                    f"Move to an image with {' or '.join(q.below)}, or later."
                    if q.below
                    else "Move to an image without it."
                )
        if a.why:
            detail += f" {a.why[:1].upper()}{a.why[1:]}."
        row = running._finding(a.kind, "high" if a.kind == "affected" else "medium", title, detail, fix, [], key)
        found.append(row | {
            "containers": sorted(image.where), "digest": image.digest, "packages": a.found,
            "workloads": sorted({made.get(w.rpartition("[")[0], w) for w in image.where}),
        })  # fmt: skip
    notes += [f"{w}: {running._some(sorted(set(who)))}" for w, who in sorted(left.notes.items())]
    known = {f["acceptAs"] for f in found} | {key for _, key in left.unsettled if key}
    asked = {str(a) for a in accepted}
    for x in sorted(asked - known):
        left.open(f"nothing here is accepted as {x}: give it exactly as the report prints it", "-")
    take = asked & known
    open_ = {k: who for k, who in left.unsettled.items() if k[1] not in take}
    counted = [f for f in found if f["acceptAs"] not in take]
    found.sort(key=lambda f: (f["acceptAs"] in take, f["severity"] != "high", f["title"]))
    return {
        "verdict": "affected" if counted else "not-determined" if open_ else "not-affected",
        "asked": {
            "cve": q.cve or None, "knownSince": f"{q.since:%Y-%m-%dT%H:%M:%SZ}" if q.since else None,
            "package": visible(q.package) or None, "below": [visible(b) for b in q.below],
            "ecosystem": visible(q.ecosystem) or None, "unfiltered": q.unfiltered,
        },
        "at": f"{at:%Y-%m-%dT%H:%M:%SZ}",
        "pods": pods,
        "images": len(images),
        "counts": counts,
        "findings": [
            {k: [visible(str(x)) for x in v] if isinstance(v, list) else visible(str(v)) for k, v in f.items()}
            | {"accepted": f["acceptAs"] in take}
            for f in found
        ],
        "notDetermined": running._rows(open_, visible),
        "acceptedUndetermined": running._rows({k: w for k, w in left.unsettled.items() if k[1] in take}, visible),
        "without": clean,
        "notes": [visible(n) for n in notes],
        "limits": _LIMITS,
    }  # fmt: skip


def exit_code(r: Obj) -> int:
    return {"not-affected": 0, "affected": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    import shlex

    c, q = r["counts"], r["asked"]
    kind = f" ({q['ecosystem']})" if q["ecosystem"] else ""
    package = f"{q['package']}{kind} below {' or '.join(q['below'])}" if q["below"] else f"{q['package'] or ''}{kind}"
    what = " and ".join(x for x in (q["cve"], package) if x)
    lines = [
        f"kube-noob vuln affected: {r['verdict']}",
        f"{what}: of {r['images']} images in {r['pods']} pods, {c['affected']} have it, {c['aside']} have it set "
        f"aside, {c['clean']} do not, {c['open']} not determined",
    ]
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines.append(f"  workloads: {running._some(f['workloads'])}")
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
            lines.append(f"  - {x['what']}" + (f" [{running._some(x['containers'])}]" if x["containers"] else ""))
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])

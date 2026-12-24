"""``kube-noob vuln compare``: why two scanners disagree about one image (G621).

Two scanners rarely agree, and neither says why. Most of the difference is not about vulnerabilities at all: one did
not see the package, read another version, named it on the source package instead of the binary, or left out what has no
fix. This takes two reports that `vuln report` reads and gives each difference the reason the reports themselves show.
What is left, where both saw the same package at the same version and only one names the vulnerability, is where their
data disagree, and is the part worth a person's time.

A reason is only given when the reports prove it. A Grype report lists only the packages it found something in, and a
Trivy report lists its packages only when it was asked to, so "it did not see the package" is then not known.

The same package has several spellings: Maven's and npm's group is in the name for one scanner and beside it for the
other, Python's and Go's names are case-insensitive, and Go's versions come with ``v``, ``go`` or neither. `_package`
writes them one way, from the package URL where there is one. An advisory can cover several CVEs, so `_holes` takes a
finding apart into one hole for each: two findings that share an advisory are not one hole.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from kube_noob.vuln import reports
from kube_noob.vuln.reports import SEVERITY_RANK, Finding, ImageInfo, Package, ReportError, ScanReport

#: reason -> (whether it settles the difference, what it says; {other} is the scanner that does not name the hole)
_REASONS: dict[str, tuple[bool, str]] = {
    "their data disagree": (True, "{other} read the same package at the same version and does not name the hole"),
    "another version": (True, "{other} read another version of the package"),
    "not seen": (True, "{other} does not list the package"),
    "no such packages": (True, "{other} lists no package of this kind at all"),
    "no fix": (True, "{other} read the package, and names no hole without a fix anywhere in its report"),
    "left out": (True, "{other} found it and left it out, by its own analysis or a rule it was given"),
    "another id": (
        False,
        "one of the two uses an id that is no CVE, for a hole of the same package: it may be the same one. "
        "grype --by-cve writes the CVE",
    ),
    "not known": (False, "{other} does not say which packages it read"),
    "another package": (True, "{other} names the same hole on another package of the same source and version"),
}
_ORDER = tuple(_REASONS)

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")

Key = tuple[str, str]  # ecosystem, name
Place = tuple[Key, str]  # the package, and its version


def _package(p: Package) -> tuple[Key, str]:
    """((ecosystem, name), version) in one spelling."""
    name, version = p.name, p.version
    purl = reports.parse_purl(p.purl) if p.purl else None
    kind = purl.type if purl else p.ecosystem
    if purl and purl.namespace and kind in {"maven", "npm", "golang", "composer"}:
        name = f"{purl.namespace}/{purl.name}"
    if kind in {"maven", "java"}:
        name = name.replace(":", "/")
    elif kind in {"pypi", "python"}:
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif kind in {"nuget", "composer"}:
        name = name.lower()
    if kind in {"golang", "go", "gomod"}:  # a package URL has them in lower case, a go.mod as they are written
        name = name.lower()
        version = re.sub(r"^(?:go|v)(?=\d)", "", version)
    return (p.ecosystem, name), version


@dataclass
class _Hole:
    """One vulnerability on one package at one version, from every entry of a report that names it."""

    id: str
    place: Place
    source: str  # the source package, where the report states one
    shown: str  # the id as the report writes it
    severity: str = "unknown"
    fixes: set[str] = field(default_factory=set)
    #: Its other ids. An advisory is another name of a CVE only when it covers no second one.
    names: set[str] = field(default_factory=set)

    @property
    def is_cve(self) -> bool:
        return self.id.startswith("CVE-")

    @property
    def built_from(self) -> tuple[str, str, str]:
        (kind, name), version = self.place
        return kind, self.source or name, version


def _holes(f: Finding) -> tuple[str, ...]:
    """The CVEs a finding is about, or its own id when the report names none for it."""
    own = f.vuln_id.upper()
    if own.startswith("CVE-"):
        return (own,)
    return tuple(sorted({i.upper() for i in (f.cve, *f.aliases) if i.upper().startswith("CVE-")})) or (own,)


@dataclass
class _Side:
    name: str
    report: ScanReport
    holes: dict[tuple[Place, str], _Hole] = field(default_factory=dict)
    #: (the package at its version, any name of a hole) -> the hole
    named: dict[tuple[Place, str], _Hole] = field(default_factory=dict)
    #: package -> the versions it read
    versions: dict[Key, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: (what it was built from, id) -> whether a report states that source for one of them
    by_source: dict[tuple[tuple[str, str, str], str], bool] = field(default_factory=dict)
    left_out: set[tuple[Place, str]] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    #: Whether the report lists every package it read.
    lists: bool = False
    #: Nothing it names lacks a fix, over enough holes for that to be a setting and not luck.
    leaves_out_unfixed: bool = False

    def __post_init__(self) -> None:
        # Two components can be one package at one version, and an analysis is of one component.
        of_key = Counter(f.key for f in self.report.findings)
        analysed = Counter(tuple(held["key"]) for held in self.report.own_vex)
        ruled_out = {k for k, n in analysed.items() if n >= of_key[k]}
        for f in self.report.suppressed:
            place = _package(f.package)
            self.left_out |= {(place, i) for i in _holes(f)}
        for f in self.report.findings:
            place = _package(f.package)
            self.versions[place[0]].add(place[1])
            if f.key in ruled_out:
                self.left_out |= {(place, i) for i in _holes(f)}
                continue
            ids = _holes(f)
            for i in ids:
                h = self.holes.setdefault((place, i), _Hole(i, place, "", i if i != f.vuln_id.upper() else f.vuln_id))
                h.source = h.source or f.package.source
                h.severity = max(h.severity, f.severity, key=lambda s: SEVERITY_RANK[s])
                h.fixes |= set(f.fix_versions)
                h.names |= {i, *([f.vuln_id.upper()] if len(ids) == 1 else [])}
                if not h.is_cve:
                    h.names |= {x.upper() for x in f.aliases if x}
        for h in self.holes.values():
            self.named.update({(h.place, n): h for n in h.names})
            at = (h.built_from, h.id)
            self.by_source[at] = self.by_source.get(at, False) or bool(h.source)
        for p in self.report.packages:
            key, version = _package(p)
            self.versions[key].add(version)
        self.kinds = {k[0] for k in self.versions}
        self.lists = self.report.format != "grype" and bool(self.report.packages) and not self.report.incomplete
        unfixed = [h for h in self.holes.values() if not h.fixes]
        self.leaves_out_unfixed = len(self.holes) >= 10 and not unfixed

    def same(self, h: _Hole) -> _Hole | None:
        """The other side's hole, in this report: one of the two is called by the other's own id. An id that is only
        beside both, such as the advisory that fixed them, does not make them one."""
        if held := self.holes.get((h.place, h.id)):
            return held
        if held := self.named.get((h.place, h.id)):
            return held
        return next((self.holes[h.place, n] for n in sorted(h.names) if (h.place, n) in self.holes), None)


def _same_image(a: ImageInfo, b: ImageInfo) -> str:
    """Why it is not known that both reports are of one image, or "" when it is.

    One image has several digests: its index, the manifest of each platform and its config, and two scanners need not
    write the same one. So a digest they share says it is one image, unless the image ids they give beside it differ,
    which is how two platforms of one index look; and digests that differ prove nothing."""
    da, db = ({x for d in i.digests if _DIGEST.match(x := d.rpartition("@")[2])} for i in (a, b))
    ia, ib = (i.image_id if _DIGEST.match(i.image_id) else "" for i in (a, b))
    if ia and ia == ib:
        return ""
    if ia and ib and da & db:
        return "they share a digest and give different image ids, as two platforms of one image do"
    if da & db or ia in db or ib in da:
        return ""
    return "they share no digest and no image id"


#: Packages that hold the kernel's headers and no kernel.
_HEADERS = re.compile(r"kernel-headers\Z|linux-libc-dev\Z|linux-.*headers.*|linux-headers\Z")


def _worth_knowing(left: list[_Hole]) -> list[str]:
    """What explains many differences at once, and is a fact about the packages and ids and not about a scanner."""
    notes = []
    if headers := {h.id for h in left if _HEADERS.match(h.place[0][1])}:
        notes.append(
            f"{len(headers)} of these are holes of the kernel counted on a package of its headers. That package holds "
            "no kernel, and a container runs the kernel of its node"
        )
    if temporary := {h.id for h in left if h.id.startswith("TEMP-")}:
        notes.append(
            f"{len(temporary)} are TEMP- ids, which Debian gives a hole that has no CVE yet: a scanner that names "
            "holes by CVE cannot name them"
        )
    return notes


def _two_ids(a: ImageInfo, b: ImageInfo) -> bool:
    return a.image_id != b.image_id and all(_DIGEST.match(i.image_id) for i in (a, b))


def _why(h: _Hole, other: _Side, loose: set[tuple[Place, bool]]) -> str:
    """``loose`` is where the other names a hole this one does not, and whether by a CVE."""
    key, version = h.place
    if any((h.place, i) in other.left_out for i in {h.id, *(() if h.is_cve else h.names)}):
        return "left out"
    versions = other.versions.get(key, set())
    if version in versions:
        # A Grype report has the package only because it names another hole of it: it read it all the same.
        if (h.place, not h.is_cve) in loose:
            return "another id"
        return "no fix" if not h.fixes and other.leaves_out_unfixed else "their data disagree"
    at = (h.built_from, h.id)
    if at in other.by_source and (h.source or other.by_source[at]):
        return "another package"
    if not other.lists:
        return "not known"
    if versions:
        return "another version"
    return "not seen" if key[0] in other.kinds else "no such packages"


def _rows(mine: list[_Hole], theirs: list[_Hole], other: _Side) -> list[dict[str, Any]]:
    loose = {(g.place, g.is_cve) for g in theirs}
    groups: dict[tuple[str, Place], list[_Hole]] = defaultdict(list)
    for h in mine:
        groups[_why(h, other, loose), h.place].append(h)
    rows: list[dict[str, Any]] = []
    for (why, ((kind, name), version)), held in groups.items():
        settled, what = _REASONS[why]
        others = sorted(other.versions.get((kind, name), set()) - {version})
        rows.append(
            {
                "reason": why,
                "settled": settled,
                "what": what.format(other=other.name),
                "package": name,
                "version": version,
                "ecosystem": kind,
                "ids": sorted(h.shown for h in held),
                "fixes": sorted({v for h in held for v in h.fixes}),
                **({"otherVersions": others} if others and why in {"another version", "not known"} else {}),
            }
        )
    rows.sort(key=lambda r: (_ORDER.index(str(r["reason"])), -len(r["ids"]), r["package"], r["version"]))
    return rows


def compare(given: Iterable[tuple[str, ScanReport]], same_image: bool = False) -> dict[str, Any]:
    """The answer for exactly two (name, report). ``same_image`` is the word of whoever made both scans, for the reports
    that do not show it; it does not stand against image ids that differ."""
    pair = [(reports._s(name.rstrip("/").rsplit("/", 1)[-1], 100), r) for name, r in given]
    if len(pair) != 2:
        raise ReportError(f"two reports are compared, and {len(pair)} were given")
    for name, r in pair:
        if r.sbom:
            raise ReportError(f"{name} is a list of packages and not a scan: it names no vulnerability")
    names = [r.format for _, r in pair]
    if names[0] == names[1]:
        names = [name for name, _ in pair] if pair[0][0] != pair[1][0] else [f"{names[0]} 1", f"{names[0]} 2"]
    a, b = (_Side(n, r) for n, (_, r) in zip(names, pair, strict=True))
    ia, ib = a.report.image, b.report.image
    open_: list[str] = []
    notes = [f"{s.name}: {n}" for s in (a, b) for n in (*s.report.notes, *s.report.incomplete)]
    unsure = _same_image(ia, ib)
    if unsure and same_image and not _two_ids(ia, ib):
        notes.append(f"that both are of one image is your word: {unsure}")
    elif unsure:
        open_.append(
            f"whether both are of one image: {a.name} says {ia.label} and {b.name} says {ib.label}, and {unsure}"
        )
    if ia.distro and ib.distro and not _one_system(ia.distro, ib.distro):
        open_.append(
            f"which operating system it is: {' '.join(ia.distro)} for {a.name}, {' '.join(ib.distro)} for {b.name}. "
            "That alone can explain every difference in its packages"
        )
    for s in (a, b):
        if s.report.unread:
            open_.append(f"{s.report.unread} entries of {s.name}'s report could not be read")
        if not s.versions:
            open_.append(f"{s.name} names no hole and no package, so whether it read anything is not known")
        elif s.report.format == "cyclonedx" and not s.report.findings:
            open_.append(f"{s.name} names no hole, and a list of packages nobody scanned looks the same")
        elif not s.lists:
            how = {"grype": "-o cyclonedx-json", "trivy": "--list-all-pkgs"}.get(s.report.format, "")
            notes.append(
                f"{s.name} does not list the packages it read, so what it did not see is not known"
                + (f": run it with {how}" if how else "")
            )
    mine, theirs = ([h for h in x.holes.values() if y.same(h) is None] for x, y in ((a, b), (b, a)))
    only = {a.name: _rows(mine, theirs, b), b.name: _rows(theirs, mine, a)}
    differ = [r for held in only.values() for r in held]
    notes += _worth_knowing([*mine, *theirs])
    unsettled = [r for r in differ if not r["settled"]]
    both = [(h, g) for h in a.holes.values() if (g := b.same(h)) is not None]
    return {
        "verdict": "not-determined" if open_ or unsettled else "differ" if differ else "ok",
        "reports": [
            {
                "name": s.name,
                "format": s.report.format,
                "image": s.report.image.as_dict(),
                "ids": len({h.id for h in s.holes.values()}),
            }
            for s in (a, b)
        ],
        "both": len({h.id for h, _ in both}),
        "only": only,
        "severityDiffers": _ratings(both, a.name, b.name),
        "notDetermined": open_,
        "notes": notes,
    }


def _ratings(both: list[tuple[_Hole, _Hole]], a: str, b: str) -> list[dict[str, Any]]:
    """What both name and rate differently on some package, with the highest rating each gives it there."""
    held: dict[str, tuple[str, str]] = {}
    for h, g in both:
        if h.severity != g.severity:
            x, y = held.get(h.id, (h.severity, g.severity))
            held[h.id] = (
                max(x, h.severity, key=lambda s: SEVERITY_RANK[s]),
                max(y, g.severity, key=lambda s: SEVERITY_RANK[s]),
            )
    return [{"id": i, "ratings": {a: x, b: y}} for i, (x, y) in sorted(held.items()) if x != y]


def _one_system(a: tuple[str, str], b: tuple[str, str]) -> bool:
    """Whether two reports mean one release: "9" is what some write for "9.4"."""
    short, long = sorted((a[1], b[1]), key=len)
    return a[0] == b[0] and (long == short or not short or long.startswith(f"{short}."))


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "differ": 1}.get(str(r["verdict"]), 5)


def _some(names: list[str], most: int = 4) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def text(r: dict[str, Any], most: int = 10) -> str:
    one, two = r["reports"]
    lines = [
        f"kube-noob vuln compare: {r['verdict']}",
        f"{one['name']} names {one['ids']} holes, {two['name']} {two['ids']}; "
        f"both name {r['both']} on the same package",
    ]
    lines += [f"not determined: {x}" for x in r["notDetermined"]]
    for name, held in r["only"].items():
        if not held:
            continue
        lines.append(f"{name} names, and the other does not on that package:")
        for why in _ORDER:
            rows = [x for x in held if x["reason"] == why]
            if not rows:
                continue
            lines.append(f"  {why}: {rows[0]['what']} ({len({i for x in rows for i in x['ids']})})")
            for x in rows[:most]:
                other = f"; the other read {_some(x['otherVersions'], 2)}" if "otherVersions" in x else ""
                fix = f"; fixed in {_some(x['fixes'], 2)}" if x["fixes"] else "; no fix named"
                lines.append(f"    {x['package']} {x['version']}: {_some(x['ids'])}{fix}{other}")
            if len(rows) > most:
                lines.append(f"    and {len(rows) - most} more packages: --format json has them all")
    if r["severityDiffers"]:
        lines.append(f"both name {len(r['severityDiffers'])} and rate them differently:")
        for x in r["severityDiffers"][:most]:
            lines.append(f"  {x['id']}: " + ", ".join(f"{n} {s}" for n, s in x["ratings"].items()))
        if len(r["severityDiffers"]) > most:
            lines.append(f"  and {len(r['severityDiffers']) - most} more")
    lines += [f"worth knowing: {x}" for x in r["notes"]]
    return "\n".join(lines)

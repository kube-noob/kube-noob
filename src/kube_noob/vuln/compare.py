"""``kube-noob vuln compare``: why two scanners disagree about one image (G621).

Two scanners rarely agree, and neither says why. Most of the difference is not about vulnerabilities at all: one did
not see the package, read another version, named it on the source package instead of the binary, or left out what has no
fix. This takes two reports that `vuln report` reads and gives each difference the reason the reports themselves show.
What is left, where both saw the same package at the same version and only one names the vulnerability, is where their
data disagree, and is the part worth a person's time.

A reason is only given when the reports prove it. A Grype report lists only the packages it found something in, and a
Trivy report lists its packages only when it was asked to, so "it did not see the package" is then not known.

The same package has several spellings: Maven's and npm's group is in the name for one scanner and beside it for the
other, Python's names are case-insensitive, and Go's versions come with ``v``, ``go`` or neither. `_package` writes
them one way, from the package URL where there is one. An advisory can cover several CVEs, so a finding is matched by
every id its report gives it.
"""

from __future__ import annotations

import re
from collections import defaultdict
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
        "one of the two uses an id that is no CVE, for a hole of the same package: it may be the same",
    ),
    "not known": (False, "{other} does not say which packages it read"),
    "another package": (True, "{other} names the same hole on another package built from the same source"),
}
_ORDER = tuple(_REASONS)

Key = tuple[str, str]  # ecosystem, name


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
    if kind in {"golang", "go", "gomod"}:
        version = re.sub(r"^(?:go|v)(?=\d)", "", version)
    return (p.ecosystem, name), version


def _ids(f: Finding) -> frozenset[str]:
    return frozenset(i.upper() for i in (f.vuln_id, f.cve, *f.aliases) if i)


def _is_cve(f: Finding) -> bool:
    return any(i.startswith("CVE-") for i in _ids(f))


@dataclass
class _Side:
    name: str
    report: ScanReport
    findings: list[Finding] = field(default_factory=list)
    #: (package, version) -> the findings on it
    at: dict[tuple[Key, str], list[Finding]] = field(default_factory=lambda: defaultdict(list))
    #: package -> the versions it read
    versions: dict[Key, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: (ecosystem, source package) -> the ids it names on a package built from it
    by_source: dict[Key, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: (package, version) -> the ids it found and left out
    left_out: dict[tuple[Key, str], set[str]] = field(default_factory=lambda: defaultdict(set))
    kinds: set[str] = field(default_factory=set)
    #: Whether the report lists every package it read.
    lists: bool = False

    def __post_init__(self) -> None:
        ruled_out = {tuple(held["key"]) for held in self.report.own_vex}
        for f in self.report.suppressed:
            self.left_out[_package(f.package)] |= _ids(f)
        for f in self.report.findings:
            key, version = _package(f.package)
            self.versions[key].add(version)
            if f.key in ruled_out:
                self.left_out[key, version] |= _ids(f)
                continue
            self.findings.append(f)
            self.at[key, version].append(f)
            self.by_source[key[0], f.package.source or f.package.name] |= _ids(f)
        for p in self.report.packages:
            key, version = _package(p)
            self.versions[key].add(version)
        self.kinds = {k[0] for k in self.versions}
        self.lists = self.report.format != "grype" and bool(self.report.packages) and not self.report.incomplete
        named = self.findings
        #: Nothing it names lacks a fix, over enough holes for that to be a setting and not luck.
        self.leaves_out_unfixed = len(named) >= 10 and all(f.fix_versions for f in named)


def _same_image(a: ImageInfo, b: ImageInfo) -> str:
    """Why it is not known that both reports are of one image, or "" when it is.

    One image has several digests: its index, the manifest of each platform and its config, and two scanners need not
    write the same one. So a digest they share says it is one image, unless the image ids they give beside it differ,
    which is how two platforms of one index look; and digests that differ prove nothing."""
    da, db = ({d.rpartition("@")[2] for d in i.digests if "sha256:" in d} for i in (a, b))
    if a.image_id and a.image_id == b.image_id:
        return ""
    if a.image_id and b.image_id and da & db:
        return "they share a digest and give different image ids, as two platforms of one image do"
    if da & db or a.image_id in db or b.image_id in da:
        return ""
    return "they share no digest and no image id"


def _why(f: Finding, other: _Side, loose: dict[tuple[Key, str], list[Finding]]) -> str:
    """``loose`` is what the other names and this one does not, by package."""
    key, version = _package(f.package)
    ids = _ids(f)
    if ids & other.left_out.get((key, version), set()):
        return "left out"
    versions = other.versions.get(key, set())
    if versions and version not in versions:
        return "another version"
    if [g for g in loose.get((key, version), []) if _is_cve(g) is not _is_cve(f)]:
        return "another id"
    if versions:
        if not f.fix_versions and other.leaves_out_unfixed:
            return "no fix"
        # A Grype report has the package only because it names another hole of it: it read it all the same.
        return "their data disagree"
    if ids & other.by_source.get((key[0], f.package.source or f.package.name), set()):
        return "another package"
    if not other.lists:
        return "not known"
    return "not seen" if key[0] in other.kinds else "no such packages"


def _unmatched(side: _Side, other: _Side) -> list[Finding]:
    out = []
    for f in {(*_package(f.package), _ids(f)): f for f in side.findings}.values():
        ids = _ids(f)
        if not [g for g in other.at.get(_package(f.package), []) if ids & _ids(g)]:
            out.append(f)
    return out


def _rows(mine: list[Finding], theirs: list[Finding], other: _Side) -> list[dict[str, Any]]:
    loose: dict[tuple[Key, str], list[Finding]] = defaultdict(list)
    for g in theirs:
        loose[_package(g.package)].append(g)
    groups: dict[tuple[str, Key, str], list[Finding]] = defaultdict(list)
    for f in mine:
        key, version = _package(f.package)
        groups[_why(f, other, loose), key, version].append(f)
    rows: list[dict[str, Any]] = []
    for (why, (kind, name), version), held in groups.items():
        settled, what = _REASONS[why]
        rows.append(
            {
                "reason": why,
                "settled": settled,
                "what": what.format(other=other.name),
                "package": name,
                "version": version,
                "ecosystem": kind,
                "ids": sorted({f.cve for f in held}),
                "fixes": sorted({v for f in held for v in f.fix_versions}),
                **({"otherVersions": sorted(other.versions[kind, name])} if why == "another version" else {}),
            }
        )
    rows.sort(key=lambda r: (_ORDER.index(str(r["reason"])), -len(r["ids"]), r["package"], r["version"]))
    return rows


def compare(given: Iterable[tuple[str, ScanReport]]) -> dict[str, Any]:
    """The answer for exactly two (name, report)."""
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
    if unsure := _same_image(ia, ib):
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
    mine, theirs = _unmatched(a, b), _unmatched(b, a)
    only = {a.name: _rows(mine, theirs, b), b.name: _rows(theirs, mine, a)}
    differ = [r for held in only.values() for r in held if r["reason"] != "another package"]
    unsettled = [r for r in differ if not r["settled"]]
    left = {id(f) for f in mine}
    both = [f for f in a.findings if id(f) not in left]
    rated = _ratings(both, a, b)
    return {
        "verdict": "not-determined" if open_ or unsettled else "differ" if differ else "ok",
        "reports": [
            {
                "name": s.name,
                "format": s.report.format,
                "image": s.report.image.as_dict(),
                "ids": len({f.cve for f in s.findings}),
            }
            for s in (a, b)
        ],
        "both": len({f.cve for f in both}),
        "only": only,
        "severityDiffers": rated,
        "notDetermined": open_,
        "notes": notes,
    }


def _ratings(both: list[Finding], a: _Side, b: _Side) -> list[dict[str, Any]]:
    held: dict[str, dict[str, str]] = {}
    for f in both:
        for g in b.at.get(_package(f.package), []):
            if _ids(f) & _ids(g) and f.severity != g.severity:
                now = held.setdefault(f.cve, {a.name: f.severity, b.name: g.severity})
                for name, severity in ((a.name, f.severity), (b.name, g.severity)):
                    now[name] = max(now[name], severity, key=lambda s: SEVERITY_RANK[s])
    return [{"id": i, "ratings": r} for i, r in sorted(held.items()) if len(set(r.values())) > 1]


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

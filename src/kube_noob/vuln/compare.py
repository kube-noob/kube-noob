"""``kube-noob vuln compare``: why two scanners disagree about one image (G621).

Two scanners rarely agree, and neither says why. Most of the difference is not about vulnerabilities at all: one did
not see the package, read another version, counted the source package instead of the binary, or left out what has no
fix. This takes two reports that `vuln report` reads and gives each difference the reason the reports themselves show.
What is left, where both saw the same package at the same version and only one names the vulnerability, is where their
data disagree, and is the part worth a person's time.

A reason is only given when the reports prove it. A Grype report lists only the packages it found something in, and a
Trivy report lists its packages only when it was asked to, so "it did not see the package" is then not known.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from kube_noob.vuln.reports import Finding, ImageInfo, Package, ReportError, ScanReport

#: reason -> (whether it settles the difference, what it says; {other} is the scanner that does not name the hole)
_REASONS: dict[str, tuple[bool, str]] = {
    "their data disagree": (True, "{other} read the same package at the same version and does not name the hole"),
    "another version": (True, "{other} read another version of the package"),
    "not seen": (True, "{other} does not list the package"),
    "no such packages": (True, "{other} lists no package of this kind at all"),
    "no fix": (True, "{other} read the package, and names no hole without a fix anywhere in its report"),
    "its own analysis": (True, "{other} names it and says itself that the image is not affected"),
    "another name": (False, "{other} names a hole of the same package under an id that is no CVE: it may be the same"),
    "not known": (False, "{other} does not say which packages it read"),
}
_ORDER = tuple(_REASONS)
_OS_PACKAGES = frozenset({"rpm", "deb", "apk"})


@dataclass
class _Side:
    name: str
    report: ScanReport
    by_cve: dict[str, list[Finding]] = field(default_factory=lambda: defaultdict(list))
    #: (kind, name) -> the versions it read, and (kind, source package) -> the same
    packages: dict[tuple[str, str], set[str]] = field(default_factory=lambda: defaultdict(set))
    sources: dict[tuple[str, str], set[str]] = field(default_factory=lambda: defaultdict(set))
    #: Whether the report lists every package it read.
    lists: bool = False
    ruled_out: set[tuple[str, str]] = field(default_factory=set)

    def __post_init__(self) -> None:
        for held in self.report.own_vex:
            _, name, _, cve = held["key"]
            self.ruled_out.add((name, cve))
        for f in self.report.findings:
            if (f.package.name, f.cve) not in self.ruled_out:
                self.by_cve[f.cve].append(f)
        for p in (*self.report.packages, *(f.package for f in self.report.findings)):
            self.packages[p.ecosystem, p.name].add(p.version)
            self.sources[p.ecosystem, _source(p)].add(p.version)
        self.lists = self.report.format != "grype" and bool(self.report.packages) and not self.report.incomplete

    @property
    def leaves_out_unfixed(self) -> bool:
        """Nothing it names lacks a fix, over enough holes for that to be a setting and not luck."""
        named = self.report.findings
        return len(named) >= 10 and all(f.fix_versions for f in named)


def _source(p: Package) -> str:
    return p.source or p.name


def _ids(image: ImageInfo) -> tuple[set[str], str]:
    return {d.rpartition("@")[2] for d in image.digests if "sha256:" in d}, image.image_id


def _same_image(a: ImageInfo, b: ImageInfo) -> bool | None:
    """Whether both reports are of one image; None when they do not carry what would say so."""
    (da, ia), (db, ib) = _ids(a), _ids(b)
    if da & db or (ia and ia == ib) or ia in db or ib in da:
        return True
    if (ia and ib) or (da and db):
        return False
    return None


def _why(f: Finding, other: _Side) -> str:
    p = f.package
    if (p.name, f.cve) in other.ruled_out:
        return "its own analysis"
    versions = other.packages.get((p.ecosystem, p.name)) or other.sources.get((p.ecosystem, _source(p)))
    if versions and p.version not in versions:
        return "another version"
    named = [g for g in other.report.findings if (g.package.ecosystem, g.package.name) == (p.ecosystem, p.name)]
    if [g for g in named if g.cve.startswith("CVE-") is not f.cve.startswith("CVE-")]:
        return "another name"
    if versions:
        return "no fix" if not f.fix_versions and other.leaves_out_unfixed else "their data disagree"
    if not other.lists:
        return "not known"
    return "not seen" if [k for k in other.packages if k[0] == p.ecosystem] else "no such packages"


def _only(side: _Side, other: _Side) -> tuple[list[dict[str, Any]], set[str]]:
    """(what only ``side`` names, by reason and package; the holes the other names on a sibling package)."""
    groups: dict[tuple[str, tuple[str, str, str]], list[Finding]] = defaultdict(list)
    siblings = set()
    for cve, findings in side.by_cve.items():
        theirs = [g.package for g in other.by_cve.get(cve, [])]
        exact, named = {p.key for p in theirs}, {p.key[:2] for p in theirs}
        built = {(p.ecosystem, _source(p)) for p in theirs} | named
        for f in {f.key: f for f in findings}.values():
            p = f.package
            if p.key in exact:
                continue
            if p.key[:2] not in named and built & {(p.ecosystem, _source(p)), p.key[:2]}:
                siblings.add(cve)  # the same hole, on another binary of one source package
                continue
            groups[_why(f, other), p.key].append(f)
    rows: list[dict[str, Any]] = []
    for (why, (kind, name, version)), held in groups.items():
        settled, what = _REASONS[why]
        seen = other.packages.get((kind, name)) or other.sources.get((kind, _source(held[0].package))) or set()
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
                **({"otherVersions": sorted(seen)} if why == "another version" else {}),
            }
        )
    rows.sort(key=lambda r: (_ORDER.index(str(r["reason"])), -len(r["ids"]), r["package"], r["version"]))
    return rows, siblings


def compare(reports: Iterable[tuple[str, ScanReport]]) -> dict[str, Any]:
    """The answer for exactly two (name, report)."""
    pair = list(reports)
    if len(pair) != 2:
        raise ReportError(f"two reports are compared, and {len(pair)} were given")
    for name, r in pair:
        if r.sbom:
            raise ReportError(f"{name} is a list of packages and not a scan: it names no vulnerability")
    pair = [(name.rsplit("/", 1)[-1], r) for name, r in pair]
    names = [r.format for _, r in pair]
    if names[0] == names[1]:
        names = [name for name, _ in pair] if pair[0][0] != pair[1][0] else [f"{names[0]} 1", f"{names[0]} 2"]
    a, b = (_Side(n, r) for n, (_, r) in zip(names, pair, strict=True))
    same = _same_image(a.report.image, b.report.image)
    rows = {}
    siblings: set[str] = set()
    for side, other in ((a, b), (b, a)):
        rows[side.name], more = _only(side, other)
        siblings |= more
    open_: list[str] = []
    notes = [f"{s.name}: {n}" for s in (a, b) for n in (*s.report.notes, *s.report.incomplete)]
    if same is None:
        open_.append(
            f"whether both are of one image: {a.name} says {a.report.image.label} and {b.name} says "
            f"{b.report.image.label}, and they share no digest"
        )
    if not a.packages or not b.packages:
        empty = " and ".join(s.name for s in (a, b) if not s.packages)
        open_.append(f"{empty} names no hole and no package, so whether it read anything is not known")
    da, db = a.report.image.distro, b.report.image.distro
    if da and db and not _one_system(da, db):
        notes.append(
            f"they do not agree on the operating system: {' '.join(da)} for {a.name}, {' '.join(db)} for {b.name}. That "
            "alone can explain every difference in its packages"
        )
    for s in (a, b):
        if not s.lists:
            how = {"grype": "-o cyclonedx-json", "trivy": "--list-all-pkgs"}.get(s.report.format, "")
            notes.append(
                f"{s.name} does not list the packages it read, so what it did not see is not known"
                + (f": run it with {how}" if how else "")
            )
    both = a.by_cve.keys() & b.by_cve.keys()
    unsettled = [r for held in rows.values() for r in held if not r["settled"]]
    differ = [r for held in rows.values() for r in held]
    severities = [
        {"id": c, a.name: _worst(a.by_cve[c]), b.name: _worst(b.by_cve[c])}
        for c in sorted(both)
        if _worst(a.by_cve[c]) != _worst(b.by_cve[c])
    ]
    verdict = "different-images" if same is False else "not-determined" if open_ or unsettled else "ok"
    if verdict == "ok" and differ:
        verdict = "differ"
    return {
        "verdict": verdict,
        "reports": [
            {"name": s.name, "format": s.report.format, "image": s.report.image.as_dict(), "ids": len(s.by_cve)}
            for s in (a, b)
        ],
        "both": len(both),
        "onAnotherPackageOfTheSameSource": len(siblings),
        "only": rows if same is not False else {},
        "severityDiffers": severities if same is not False else [],
        "notDetermined": open_,
        "notes": notes,
    }


def _one_system(a: tuple[str, str], b: tuple[str, str]) -> bool:
    """Whether two reports mean one release: "9" is what some write for "9.4"."""
    short, long = sorted((a[1], b[1]), key=len)
    return a[0] == b[0] and (long == short or long.startswith(f"{short}."))


def _worst(findings: list[Finding]) -> str:
    from kube_noob.vuln.reports import SEVERITY_RANK

    return max((f.severity for f in findings), key=lambda s: SEVERITY_RANK[s])


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "differ": 1}.get(str(r["verdict"]), 5)


def _some(names: list[str], most: int = 4) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def text(r: dict[str, Any], most: int = 10) -> str:
    one, two = r["reports"]
    lines = [f"kube-noob vuln compare: {r['verdict']}"]
    if r["verdict"] == "different-images":
        lines.append(f"{one['name']} scanned {_image(one)} and {two['name']} scanned {_image(two)}: nothing to compare")
        return "\n".join(lines)
    lines.append(f"{one['name']} names {one['ids']} holes, {two['name']} {two['ids']}; both name {r['both']}")
    if r["onAnotherPackageOfTheSameSource"]:
        lines.append(
            f"{r['onAnotherPackageOfTheSameSource']} they name on different packages built from one source: the same"
        )
    for name, held in r["only"].items():
        if not held:
            continue
        lines.append(f"only {name} names {len({i for x in held for i in x['ids']})}:")
        for why in _ORDER:
            rows = [x for x in held if x["reason"] == why]
            if not rows:
                continue
            lines.append(f"  {why}: {rows[0]['what']} ({len({i for x in rows for i in x['ids']})})")
            for x in rows[:most]:
                other = f"; the other read {_some(x['otherVersions'], 2)}" if "otherVersions" in x else ""
                fix = f"; fixed in {_some(x['fixes'], 2)}" if x["fixes"] else "; no fix"
                lines.append(f"    {x['package']} {x['version']}: {_some(x['ids'])}{fix}{other}")
            if len(rows) > most:
                lines.append(f"    and {len(rows) - most} more packages: --format json has them all")
    if r["severityDiffers"]:
        lines.append(f"both name {len(r['severityDiffers'])} and rate them differently:")
        for x in r["severityDiffers"][:most]:
            lines.append(f"  {x['id']}: {one['name']} {x[one['name']]}, {two['name']} {x[two['name']]}")
        if len(r["severityDiffers"]) > most:
            lines.append(f"  and {len(r['severityDiffers']) - most} more")
    lines += [f"not determined: {x}" for x in r["notDetermined"]]
    lines += [f"worth knowing: {x}" for x in r["notes"]]
    return "\n".join(lines)


def _image(report: dict[str, Any]) -> str:
    image = report["image"]
    ids = [*image.get("digests", []), image.get("imageId", "")]
    return f"{image['name']} ({ids[0]})" if ids[0] else str(image["name"])

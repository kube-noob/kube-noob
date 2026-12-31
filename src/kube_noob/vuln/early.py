"""``kube-noob vuln early``: which CVEs of the CVE List touch an image, before its scanner says so (G696).

A CVE is public the moment it is in the CVE List (https://github.com/CVEProject/cvelistV5, a file for each record, no
account needed). A scanner says it when its own data have it, which can be days later, and the national database rates
only some of them. This reads the records as the CVE Program gives them out (the hourly archive of what changed today,
a clone's folder, single files) and holds each to the packages of an image, from a scanner's report or an SBOM.

A record is written by whoever assigned it, and says what is affected in one of these ways, best first:

- by a package URL, or a package's name and its registry;
- by a repository on GitHub, which is the name of a Go module;
- by Red Hat, in its own part of the record (``redhat-SADP``), with the builds that have the fix for each release;
- by the name of a product. That is a name and no package: what has it is asked about, and never called affected.

Offline: the archive is fetched by whoever runs this.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.vuln import affected, coverage, vex
from kube_noob.vuln.reports import (
    ECOSYSTEM_BY_PURL,
    SEVERITY_RANK,
    Package,
    ScanReport,
    _list,
    _s,
    _score,
    parse_purl,
    severity,
)
from kube_noob.vuln.reports import _dict as _d
from kube_noob.vuln.reports import _dicts as _ds
from kube_noob.vuln.sbom_diff import compare

Obj = dict[str, Any]

MAX_RECORDS = 100_000
MAX_RECORD = 16_000_000  # bytes of one record; the largest there are hold a few
MAX_TOTAL = 4_000_000_000  # bytes of an archive once unpacked
_FILE = re.compile(r"CVE-\d{4}-\d{4,19}\.json\Z")
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
_SYSTEMS = {"deb", "rpm", "apk"}
_RED_HAT = ("redhat-SADP", "redhat")
_REGISTRY = {
    "pypi.org": "pypi", "pypi.python.org": "pypi", "www.npmjs.com": "npm", "npmjs.com": "npm",
    "registry.npmjs.org": "npm", "repo.maven.apache.org": "maven", "repo1.maven.org": "maven",
    "central.sonatype.com": "maven", "pkg.go.dev": "golang", "rubygems.org": "gem", "crates.io": "cargo",
    "www.nuget.org": "nuget", "nuget.org": "nuget", "packagist.org": "composer", "repo.hex.pm": "hex", "hex.pm": "hex",
}  # fmt: skip
_BOUND = re.compile(r"(<=|>=|<|>|={0,2})\s*v?([0-9][^\s,<>=]*)")
_GITHUB = re.compile(r"(?:https?://|git\+https://|git://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+)", re.IGNORECASE)
_NO_NAME = {"", "n/a", "na", "unknown", "unspecified", "-"}
_YES, _NO, _OPEN = "affected", "clean", "open"

LIMITS = [
    "A record says what its author wrote. One that names only a product is looked for by that name, so a package that "
    "goes by another name is missed.",
    "A name that is the same is not the same package: such a match is for you to check, and is not called affected.",
    "A distribution takes a fix into an older version, so its package is only called affected where Red Hat says which "
    "build has the fix.",
    "Whether the code that has the hole is used is not looked at.",
    "The Linux kernel is left out: a container runs on the kernel of its node.",
]


class EarlyError(ValueError):
    """An input that cannot be read as records of the CVE List."""


# ---------------------------------------------------------------------------------------------------------------------
# Reading the records


@dataclass
class Records:
    """Texts of records, one after another: a day's archive unpacks to more than is good to hold at once."""

    unread: list[str] = field(default_factory=list)
    files: int = 0

    def _count(self) -> None:
        self.files += 1
        if self.files > MAX_RECORDS:
            raise EarlyError(
                f"more than {MAX_RECORDS} records: give the archive of a day (..._delta_CVEs_at_...Z.zip) or the "
                "folder of a year, and not the whole list"
            )

    def _zip(self, path: Path) -> Iterator[tuple[str, bytes]]:
        try:
            with zipfile.ZipFile(path) as z:
                inside = [i for i in z.infolist() if not i.is_dir()]
                mine = [i for i in inside if _FILE.fullmatch(i.filename.rpartition("/")[2])]
                if not mine and any(i.filename.endswith(".zip") for i in inside):
                    raise EarlyError(f"{path.name}: an archive in an archive, which is the whole list: unpack it first")
                if sum(i.file_size for i in mine) > MAX_TOTAL:
                    raise EarlyError(f"{path.name}: unpacks to more than {MAX_TOTAL} bytes")
                for i in mine:
                    self._count()
                    if i.file_size > MAX_RECORD:
                        self.unread.append(f"{_s(i.filename, 80)}: larger than {MAX_RECORD} bytes")
                        continue
                    with z.open(i) as f:
                        yield i.filename, f.read(MAX_RECORD)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError) as exc:
            raise EarlyError(f"{path.name}: not a zip archive that can be read: {str(exc)[:120]}") from exc

    def of(self, path: Path) -> Iterator[tuple[str, bytes]]:
        before = self.files
        if path.is_dir():
            for p in sorted(path.rglob("CVE-*.json")):
                if not _FILE.fullmatch(p.name) or p.is_symlink() or not p.is_file():
                    continue
                self._count()
                if p.stat().st_size > MAX_RECORD:
                    self.unread.append(f"{_s(p.name, 80)}: larger than {MAX_RECORD} bytes")
                    continue
                yield p.name, p.read_bytes()
        elif not path.is_file():
            raise EarlyError(f"{path}: no such file or folder")
        elif zipfile.is_zipfile(path):
            yield from self._zip(path)
        else:
            self._count()
            if path.stat().st_size > MAX_RECORD:
                raise EarlyError(f"{path.name}: larger than {MAX_RECORD} bytes")
            yield path.name, path.read_bytes()
        if self.files == before:
            raise EarlyError(f"{path.name or path}: holds no record of the CVE List (CVE-2026-1234.json)")


def record(raw: bytes) -> Obj | None:
    """A record of the CVE List in format 5, or None."""
    try:
        doc = sanitize.loads_bounded(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("containers"), dict):
        return None
    meta = doc.get("cveMetadata")
    if not isinstance(meta, dict) or not _CVE.fullmatch(str(meta.get("cveId", ""))):
        return None
    if meta.get("state") not in {"PUBLISHED", "REJECTED"} or not isinstance(doc["containers"].get("cna"), dict):
        return None
    return doc


# ---------------------------------------------------------------------------------------------------------------------
# Versions


def _order(eco: str, a: str, b: str) -> int | None:
    if eco in {"npm", "cargo", "golang", "nuget"} and (m := re.fullmatch(r"(v?\d+)(\.\d+)?", b)):
        b = f"{m[1]}{m[2] or '.0'}.0"  # "before 9.0" is written for 9.0.0
    if eco == "golang":
        a, b = (x if x.startswith("v") else f"v{x}" for x in (a, b))
    elif eco != "generic":
        b = re.sub(r"\Av(?=\d)", "", b)
    return compare(eco, a, b)


def _within(eco: str, ours: str, bounds: Sequence[tuple[str, str]]) -> bool | None:
    """Whether a version is inside every bound; None where one cannot be told and no other rules it out."""
    known = True
    for op, bound in bounds:
        o = _order(eco, ours, bound)
        if o is None:
            known = False
        elif not {"<": o < 0, "<=": o <= 0, ">": o > 0, ">=": o >= 0}.get(op, o == 0):
            return False
    return True if known else None


def _bounds(v: Obj) -> list[tuple[str, str]] | None:
    """The bounds of an entry of `versions`: what the format has fields for, or what GitHub writes into one of them
    (">= 1.0, < 1.2"). None for one that is not understood."""
    if v.get("versionType") in {"git", "original_commit_for_fix"}:
        return None
    start = _s(v.get("version"), 200).strip()
    out: list[tuple[str, str]] = []
    if any(c in start for c in "<>=") or "," in start:
        rest = _BOUND.sub("", start).replace(",", "").strip()
        out = [(op or "=", b) for op, b in _BOUND.findall(start)]
        if rest or not out:
            return None
        return out
    for key, op in (("lessThan", "<"), ("lessThanOrEqual", "<=")):
        if key in v:
            end = _s(v.get(key), 200).strip()
            low = [] if start in {"", "0", "*", "unspecified"} else [(">=", start)]
            if end == "*":
                return low
            if end.endswith(".*") or not re.search(r"\d", end):
                return None
            return [*low, (op, end)]
    if start == "*":
        return []
    return [("=", start)] if re.search(r"\d", start) else None


def held(eco: str, ours: str, entry: Obj) -> tuple[str, str]:
    """What an entry of `affected` says of a version: affected, clean or open; and the version with the fix."""
    if not ours:
        return _OPEN, ""
    said: set[str] = set()
    fix = ""
    unclear = False
    for v in _ds(entry.get("versions")):
        bounds = _bounds(v)
        inside = None if bounds is None else _within(eco, ours, bounds)
        status = _s(v.get("status"), 20)
        if inside is None:
            unclear = True
        elif inside:
            changes = _ds(v.get("changes"))
            for c in changes:  # from this version on it is something else
                o = _order(eco, ours, _s(c.get("at"), 200))
                if o is None:
                    unclear = True
                elif o >= 0:
                    status = _s(c.get("status"), 20)
            said.add(status)
            if status == "affected":
                ends = [b for op, b in bounds or [] if op == "<"]
                ends += [_s(c.get("at"), 200) for c in changes if c.get("status") == "unaffected"]
                fix = fix or (ends[0] if ends else "")
    if said == {"affected"} or ("affected" in said and "unaffected" not in said):
        return _YES, fix
    if said == {"unaffected"}:
        return _NO, ""
    if said or unclear:
        return _OPEN, ""
    default = _s(entry.get("defaultStatus"), 20)
    listed = {_s(v.get("status"), 20) for v in _ds(entry.get("versions"))}
    if default == "affected":
        return _YES, ""
    # GitHub and many others give only the versions that are affected, and no word on the others.
    return (_NO, "") if default == "unaffected" or listed == {"affected"} else (_OPEN, "")


# ---------------------------------------------------------------------------------------------------------------------
# Packages


def _plain(eco: str, name: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if eco == "pypi" else name


def _full(p: Package) -> str:
    u = parse_purl(p.purl) if p.purl else None
    if u and u.namespace and p.ecosystem not in _SYSTEMS:
        return _plain(p.ecosystem, f"{u.namespace}{':' if p.ecosystem == 'maven' else '/'}{u.name}")
    return _plain(p.ecosystem, p.name)


@dataclass
class _Shelf:
    """The packages of one image, by the names a record can call them."""

    report: ScanReport
    exact: dict[tuple[str, str], list[Package]] = field(default_factory=dict)
    loose: dict[str, list[Package]] = field(default_factory=dict)
    repos: dict[str, list[Package]] = field(default_factory=dict)
    listed: dict[tuple[str, str], str] = field(default_factory=dict)  # (CVE, package) -> the scanner's severity
    cves: set[str] = field(default_factory=set)

    @classmethod
    def of(cls, r: ScanReport) -> _Shelf:
        s = cls(r)
        for p in {q.key: q for q in [*r.packages, *(f.package for f in (*r.findings, *r.suppressed))]}.values():
            full = _full(p)
            s.exact.setdefault((p.ecosystem, full), []).append(p)
            for name in {n.lower() for n in (p.name, p.source) if n}:
                s.loose.setdefault(name, []).append(p)
            if p.ecosystem == "golang" and full.startswith("github.com/") and full.count("/") >= 2:
                s.repos.setdefault("/".join(full.split("/")[1:3]), []).append(p)
        for f in (*r.findings, *r.suppressed):
            for i in {f.cve, f.vuln_id, *f.aliases}:
                s.listed[(i.upper(), f.package.name)] = f.severity
                s.cves.add(i.upper())
        return s


@dataclass(frozen=True)
class _Hit:
    package: Package
    answer: str
    how: str
    why: str
    fix: str = ""


def _named(entry: Obj) -> tuple[str, str] | None:
    """The package an entry names beyond doubt: its kind and full name."""
    u = parse_purl(entry.get("packageURL") or "") if isinstance(entry.get("packageURL"), str) else None
    if u and u.type in ECOSYSTEM_BY_PURL and u.type not in _SYSTEMS:
        eco = ECOSYSTEM_BY_PURL[u.type]
        return eco, _plain(eco, f"{u.namespace}{':' if eco == 'maven' else '/'}{u.name}" if u.namespace else u.name)
    m = re.match(r"https?://([\w.-]+)", str(entry.get("collectionURL") or ""))
    name = _s(entry.get("packageName"), 300)
    if m and name and (kind := _REGISTRY.get(m[1].lower())):
        if kind == "golang" and _s(entry.get("vendor")) == "Go standard library":
            return kind, "stdlib"
        return kind, _plain(kind, name.replace("/", ":") if kind == "maven" and ":" not in name else name)
    return None


def _repository(entry: Obj, cna: Obj) -> str:
    """owner/name of the repository on GitHub that an entry is about."""
    u = parse_purl(entry.get("packageURL") or "") if isinstance(entry.get("packageURL"), str) else None
    if u and u.type == "github":
        return f"{u.namespace}/{u.name}".lower()
    if m := _GITHUB.match(str(entry.get("repo") or "")):
        return f"{m[1]}/{m[2].removesuffix('.git')}".lower()
    # GitHub, who assigns most of them, writes the owner as the vendor and the repository as the product.
    guess = f"{_s(entry.get('vendor'))}/{_s(entry.get('product'))}".lower()
    for r in _ds(cna.get("references")):
        if (m := _GITHUB.match(str(r.get("url") or ""))) and f"{m[1]}/{m[2]}".lower() == guess:
            return guess
    return ""


def _of_module(repo: str, p: Package, entry: Obj) -> _Hit | None:
    rest = _full(p).removeprefix(f"github.com/{repo}").strip("/")
    answer, fix = held(p.ecosystem, p.version, entry)
    if answer == _NO:
        return None
    if rest and not re.fullmatch(r"v\d+", rest):
        why = f"the repository is {repo}, and this is a module inside it with versions of its own"
        return _Hit(p, _OPEN, "repository", why)
    why = "" if answer == _YES else "the record does not say it in a way that can be compared with this version"
    return _Hit(p, answer, "repository", why, fix)


def _by_name(shelf: _Shelf, entry: Obj) -> Iterator[_Hit]:
    names = {_s(entry.get(k), 200).strip().lower() for k in ("product", "packageName")} - _NO_NAME
    seen: set[tuple[str, str, str]] = set()
    for p in (p for n in sorted(names) for p in shelf.loose.get(n, [])):
        if p.key in seen:
            continue
        seen.add(p.key)
        ours = p.version
        if p.ecosystem in _SYSTEMS:  # the author counts his own versions, without the distribution's build
            ours = re.sub(r"\A\d+:", "", ours)
            ours = ours.rpartition("-")[0] or ours
        answer, fix = held(p.ecosystem, ours, entry)
        if answer == _NO:
            continue
        if p.ecosystem in _SYSTEMS:
            why = "the record names a product of this name, and the distribution may have the fix in this build"
        else:
            why = "the record names a product of this name and not which package it is"
        if answer == _OPEN:
            why += "; whether this version is affected cannot be told"
        yield _Hit(p, _OPEN, "name", why, fix)


def _red_hat(shelf: _Shelf, cve: str, part: Obj) -> tuple[list[_Hit], set[tuple[str, str, str]]]:
    """What Red Hat says of its own packages, and which ones it speaks of."""
    products = vex.rhel_products(shelf.report.image.distro)
    said: dict[str, list[vex.Statement]] = {}
    for e in _ds(part.get("affected")) if products else []:
        cpes = [c for c in _list(e.get("cpes")) if isinstance(c, str)]
        cpe = next((c for c in cpes if any(re.match(re.escape(q) + r"(?:[.:]|\Z)", c) for q in products)), "")
        name = _s(e.get("packageName"), 200)
        if not cpe or not name or "catalog.redhat.com" in str(e.get("collectionURL")):
            continue
        stream, slash, component = name.rpartition("/")
        if (":" in name and not slash) or (slash and ":" not in stream):
            continue  # a whole module by its build number, or an image
        builds = [_s(v.get("version"), 200) for v in _ds(e.get("versions")) if v.get("status") == "unaffected"]
        status = {"unaffected": "known_not_affected", "affected": "known_affected"}.get(
            _s(e.get("defaultStatus"), 20), "under_investigation"
        )
        for b in builds or [""]:
            epoch, colon, rest = b.partition(":")
            purl = f"pkg:rpm/redhat/{component}@{rest if colon else b}?epoch={epoch if colon else 0}" if b else ""
            said.setdefault(component.lower(), []).append(
                vex.Statement(cve, "fixed" if b else status, _s(e.get("product")), cpe, component, purl, stream=stream)
            )
    out: list[_Hit] = []
    spoken: set[tuple[str, str, str]] = set()
    for p in {q.key: q for n in said for q in shelf.loose.get(n, [])}.values():
        if not vex._red_hat_rpm(p):
            continue
        d = vex.decide(p, [s for n in vex._names(p) for s in said.get(n.lower(), [])])
        if d.drop:
            spoken.add(p.key)
        elif d.state in {"fixed", "not-fixed", "wont-fix"} and not d.note:
            spoken.add(p.key)
            if any(s.status == "under_investigation" for s in d.cited) and d.state != "fixed":
                out.append(_Hit(p, _OPEN, "Red Hat", "Red Hat has not said yet whether it is affected"))
            else:
                out.append(_Hit(p, _YES, "Red Hat", "" if d.fix else "Red Hat has no build with a fix", d.fix or ""))
        elif d.note:
            spoken.add(p.key)
            out.append(_Hit(p, _OPEN, "Red Hat", d.note))
    return out, spoken


def _red_hat_part(doc: Obj) -> Obj | None:
    """Red Hat's words in a record: its own part, or the record itself where Red Hat assigned it."""
    parts = [*_ds(doc["containers"].get("adp")), doc["containers"]["cna"]]
    return next((x for x in parts if _d(x.get("providerMetadata")).get("shortName") in _RED_HAT), None)


def _kernel(entry: Obj) -> bool:
    names = {_s(entry.get(k)).lower() for k in ("product", "packageName", "vendor")}
    return "linux" in names and names <= {"linux", "linux kernel", "kernel", ""}


def hits(shelf: _Shelf, cve: str, doc: Obj) -> list[_Hit]:
    cna = doc["containers"]["cna"]
    out: dict[tuple[str, str, str], _Hit] = {}
    red_hat = _red_hat_part(doc)
    spoken: set[tuple[str, str, str]] = set()
    if red_hat:
        found, spoken = _red_hat(shelf, cve, red_hat)
        out = {h.package.key: h for h in found}
    for e in _ds(cna.get("affected")):
        if _kernel(e):
            continue
        new: list[_Hit] = []
        if known := _named(e):
            for p in shelf.exact.get(known, []):
                answer, fix = held(p.ecosystem, p.version, e)
                why = "" if answer == _YES else "the versions in the record cannot be compared with this one"
                if answer != _NO:
                    new.append(_Hit(p, answer, "package", why, fix))
        else:
            repo = _repository(e, cna)
            new += [h for p in shelf.repos.get(repo, []) if repo and (h := _of_module(repo, p, e))]
        if not known or known[1] != "stdlib":
            of_kind = known[0] if known else ""
            new += [h for h in _by_name(shelf, e) if not of_kind or h.package.ecosystem in _SYSTEMS]
        for h in new:
            old = out.get(h.package.key)
            if h.package.key not in spoken and (old is None or (old.answer == _OPEN and h.answer == _YES)):
                out[h.package.key] = h
    return list(out.values())


# ---------------------------------------------------------------------------------------------------------------------
# What else the record says


def _ratings(doc: Obj) -> list[Obj]:
    out = []
    parts = [doc["containers"]["cna"], *_ds(doc["containers"].get("adp"))]
    for part in parts:
        by = _s(_d(part.get("providerMetadata")).get("shortName"), 60) or "unknown"
        best: Obj | None = None
        for m in _ds(part.get("metrics")):
            for key, value in m.items():
                if not key.startswith("cvss") or not isinstance(value, dict):
                    continue
                score = _score(value.get("baseScore"))
                got = {"by": by, "severity": severity(value.get("baseSeverity")), "score": score}
                if best is None or (score or 0) > (best["score"] or 0):
                    best = got
        if best:
            out.append(best)
    return out


def _known(doc: Obj) -> tuple[str, str]:
    """What CISA says of its use: active, poc, none, or nothing; and since when it is on CISA's list."""
    said = listed = ""
    for part in _ds(doc["containers"].get("adp")):
        if _d(part.get("providerMetadata")).get("shortName") != "CISA-ADP":
            continue
        for m in _ds(part.get("metrics")):
            other = _d(m.get("other"))
            content = _d(other.get("content"))
            if other.get("type") == "kev":
                listed = _s(content.get("dateAdded"), 10) or "yes"
            elif other.get("type") == "ssvc":
                for o in _ds(content.get("options")):
                    said = _s(o.get("Exploitation"), 20).lower() or said
    return said, listed


def _red_hat_knew(doc: Obj) -> str:
    for t in _ds((_red_hat_part(doc) or {}).get("timeline")):
        if _s(t.get("value")).startswith("Reported to Red Hat"):
            return _s(t.get("time"), 40)
    return ""


def _about(cve: str, doc: Obj) -> Obj:
    meta, cna = doc["cveMetadata"], doc["containers"]["cna"]
    ratings = _ratings(doc)
    used, listed = _known(doc)
    title = _s(cna.get("title"), 200)
    if not title:
        texts = [_s(x.get("value"), 200) for x in _ds(cna.get("descriptions")) if _s(x.get("lang")).startswith("en")]
        title = texts[0] if texts else ""
    top = max((r["severity"] for r in ratings), key=lambda s: SEVERITY_RANK[s], default="unknown")
    return {
        "cve": cve,
        "title": title,
        "severity": top,
        "ratings": ratings,
        "exploited": bool(listed) or used == "active",
        "exploitPublic": used == "poc",
        "published": _s(meta.get("datePublished"), 40),
        "changed": _s(meta.get("dateUpdated"), 40),
        "assignedBy": _s(meta.get("assignerShortName"), 60),
        "reportedToRedHat": _red_hat_knew(doc) or None,
        "url": f"https://www.cve.org/CVERecord?id={cve}",
    }


# ---------------------------------------------------------------------------------------------------------------------
# The answer


@dataclass
class _Kept:
    changed: str
    rejected: bool
    about: Obj
    rows: list[Obj]
    named: bool


def _look(shelves: Sequence[_Shelf], cve: str, doc: Obj) -> _Kept:
    changed = _s(doc["cveMetadata"].get("dateUpdated"), 40)
    if doc["cveMetadata"]["state"] == "REJECTED":
        return _Kept(changed, True, {}, [], True)
    entries = _ds(doc["containers"]["cna"].get("affected"))
    named = any(_s(e.get(k)).strip().lower() not in _NO_NAME for e in entries for k in ("product", "packageName"))
    rows: list[Obj] = []
    for s in shelves:
        for h in hits(s, cve, doc):
            p = h.package
            rows.append(
                {
                    "image": s.report.image.label,
                    "package": p.name,
                    "installed": p.version,
                    "ecosystem": p.ecosystem,
                    "answer": h.answer,
                    "matchedBy": h.how,
                    "why": h.why,
                    "fixedIn": h.fix or None,
                    "scanner": s.listed.get((cve, p.name)),
                    "known": cve in s.cves,
                }
            )
    return _Kept(changed, False, _about(cve, doc) if rows else {}, rows, named or any(r["answer"] for r in rows))


def report(reports: Sequence[tuple[str, ScanReport]], paths: Iterable[Path], since: datetime | None = None) -> Obj:
    shelves = [_Shelf.of(r) for _, r in reports]
    source = Records()
    kept: dict[str, _Kept] = {}
    old = undated = 0
    for path in paths:
        for name, raw in source.of(path):
            doc = record(raw)
            if doc is None:
                source.unread.append(f"{_s(name, 80)}: not a record of the CVE List in format 5")
                continue
            cve = doc["cveMetadata"]["cveId"]
            if since and doc["cveMetadata"]["state"] == "PUBLISHED":
                at = coverage.moment(doc["cveMetadata"].get("datePublished"))
                if at is None:
                    undated += 1  # looked at: it may be a new one
                elif at < since:
                    old += 1
                    continue
            before = kept.get(cve)
            if before is None or _s(doc["cveMetadata"].get("dateUpdated"), 40) > before.changed:
                kept[cve] = _look(shelves, cve, doc)
    early: list[Obj] = []
    known = 0
    unrated: list[Obj] = []
    for k in kept.values():
        new = []
        for r in k.rows:
            row = {x: v for x, v in r.items() if x not in {"scanner", "known"}}
            if not r["known"]:
                new.append(row)
                continue
            known += 1
            if r["scanner"] == "unknown" and k.about["severity"] != "unknown":
                unrated.append({**{x: k.about[x] for x in ("cve", "severity", "ratings")}, **row})
        if new:
            sure = any(r["answer"] == _YES for r in new)
            early.append({**k.about, "answer": _YES if sure else _OPEN, "where": new})
    early.sort(key=lambda e: (e["answer"] != _YES, not e["exploited"], -SEVERITY_RANK[e["severity"]], e["cve"]))
    unrated.sort(key=lambda u: (-SEVERITY_RANK[u["severity"]], u["cve"], u["image"], u["package"]))
    withdrawn = sorted(
        (
            {"cve": c, "image": s.report.image.label}
            for c, k in kept.items()
            if k.rejected
            for s in shelves
            if c in s.cves
        ),
        key=lambda w: (w["cve"], w["image"]),
    )
    gaps = [f"{len(source.unread)} files could not be read, such as {source.unread[0]}"] if source.unread else []
    for (where, scan), s in zip(reports, shelves, strict=True):
        if whole := affected._of_report(where, scan, "").whole:
            gaps.append(f"{s.report.image.label}: {whole}")
    nameless = sum(not k.named for k in kept.values())
    hit = sum(e["answer"] == _YES for e in early)
    return {
        "command": "vuln early",
        "images": [
            {"image": s.report.image.label, "packages": len({p.key for ps in s.loose.values() for p in ps})}
            for s in shelves
        ],
        "summary": {
            "records": len(kept),
            "olderThanAsked": old,
            "affected": hit,
            "toCheck": len(early) - hit,
            "exploited": sum(e["exploited"] for e in early),
            "alreadyListed": known,
            "withoutName": nameless,
            "withoutDate": undated,
        },
        "early": early,
        "unrated": unrated,
        "withdrawn": withdrawn,
        "notDetermined": gaps,
        "limits": LIMITS,
    }


def exit_code(r: Obj) -> int:
    if r["summary"]["affected"]:
        return 1
    return 5 if r["summary"]["toCheck"] or r["notDetermined"] or not r["summary"]["records"] else 0


def _entry(e: Obj, most: int) -> list[str]:
    by = ", ".join(f"{x['by']} {x['score'] or x['severity']}" for x in e["ratings"]) or "nobody has rated it"
    use = ", used in attacks" if e["exploited"] else ", an exploit is public" if e["exploitPublic"] else ""
    out = [f"{e['cve']} {e['severity']} ({by}){use}, public since {e['published'][:16].replace('T', ' ') or '?'}"]
    if e["title"]:
        out.append(f"    {e['title']}")
    for w in e["where"][:most]:
        fix = f", fixed in {w['fixedIn']}" if w["fixedIn"] else ""
        why = f" ({w['why']})" if w["why"] else ""
        out.append(f"    {w['image']}: {w['package']} {w['installed']}{fix}{why}")
    if len(e["where"]) > most:
        out.append(f"    and {len(e['where']) - most} more packages")
    return out


def text(r: Obj, most: int = 5) -> str:
    s = r["summary"]
    out = [
        f"{s['affected']} CVEs affect these images and are not in the scanner's report, {s['toCheck']} more are to "
        f"check, of {s['records']} records and {sum(i['packages'] for i in r['images'])} packages",
    ]
    for answer, head in ((_YES, "Affected:"), (_OPEN, "To check:")):
        if some := [e for e in r["early"] if e["answer"] == answer]:
            out += [head, *(line for e in some for line in _entry(e, most))]
    if r["unrated"]:
        out.append("Listed by the scanner without a severity, and rated in the record:")
        out += [f"    {u['cve']} {u['severity']}: {u['package']} in {u['image']}" for u in r["unrated"]]
    if r["withdrawn"]:
        out.append("Listed by the scanner, and withdrawn since:")
        out += [f"    {w['cve']} in {w['image']}" for w in r["withdrawn"]]
    if s["withoutName"]:
        out.append(f"note: {s['withoutName']} records do not name what they are about, and nothing could be looked for")
    out += [f"not determined: {x}" for x in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("    " if x.startswith("    ") else "") + sanitize.one_line(x) for x in out)

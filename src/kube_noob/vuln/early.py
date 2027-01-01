"""``kube-noob vuln early``: which CVEs of the CVE List touch an image, before its scanner says so (G696).

A CVE is public the moment it is in the CVE List (https://github.com/CVEProject/cvelistV5, a file for each record, no
account needed). A scanner says it when its own data have it, which can be days later, and the national database rates
only some of them. This reads the records as the CVE Program gives them out (the hourly archive of what changed today,
a clone's folder, single files) and holds each to the packages of an image, from a scanner's report or an SBOM.

A record is written by whoever assigned it, and says what is affected in one of these ways, best first:

- by a package URL, or a package's name and its registry;
- by a repository on GitHub, which is the name of a Go module;
- by Red Hat, in its own part of the record (``redhat-SADP``), with the builds that have the fix for each release;
- by Red Hat again, with the build of its own images that has the fix;
- by the name of a product. That is a name and no package: what has it is asked about, and never called affected.
  Earlier CVEs show which package many of those names mean (`kube_noob.vuln.names`).

A record about Go names the package and often the functions, and a program says which of them it holds. With the image
itself, or a report of ``vuln scan``, what no program holds is left out.

Offline: the archive is fetched by whoever runs this.
"""

from __future__ import annotations

import re
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cmp_to_key
from pathlib import Path
from statistics import median
from typing import Any

from kube_noob import sanitize
from kube_noob.build import lang
from kube_noob.vuln import affected, coverage, names, rpmver, vex
from kube_noob.vuln.ledger import Image, Ledger, update
from kube_noob.vuln.reports import (
    ECOSYSTEM_BY_PURL,
    SEVERITY_RANK,
    ImageInfo,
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
from kube_noob.vuln.scan import reached

Obj = dict[str, Any]

MAX_RECORDS = 100_000
MAX_RECORD = 16_000_000  # bytes of one record; the largest there are hold a few
MAX_TOTAL = 4_000_000_000  # bytes of an archive once unpacked
_FILE = re.compile(r"CVE-\d{4}-\d{4,19}\.json\Z", re.IGNORECASE)
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
_SYSTEMS = {"deb", "rpm", "apk"}
_RED_HAT = ("redhat-SADP", "redhat")
_REGISTRY = {
    "pypi.org": "pypi", "pypi.python.org": "pypi", "www.npmjs.com": "npm", "npmjs.com": "npm",
    "registry.npmjs.org": "npm", "repo.maven.apache.org": "maven", "repo1.maven.org": "maven",
    "central.sonatype.com": "maven", "pkg.go.dev": "golang", "rubygems.org": "gem", "crates.io": "cargo",
    "www.nuget.org": "nuget", "nuget.org": "nuget", "packagist.org": "composer", "repo.hex.pm": "hex", "hex.pm": "hex",
}  # fmt: skip
_BOUND = re.compile(r"(<=|>=|<|>|==?)\s*v?([0-9][^\s,<>=]*)")
_GITHUB = re.compile(
    r"(?:https?://|git\+https://|git://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+)(/[\w.-]+)?", re.IGNORECASE
)
_NO_NAME = {"", "n/a", "na", "unknown", "unspecified", "-"}
_YES, _NO, _OPEN = "affected", "clean", "open"

LIMITS = [
    "A record says what its author wrote. One that names only a product is looked for by that name, so a package that "
    "goes by another name is missed, unless an earlier CVE showed it.",
    "A name that is the same is not the same package: such a match is for you to check, and is not called affected.",
    "A distribution takes a fix into an older version, so its package is only called affected where Red Hat says which "
    "build has the fix.",
    "Whether the code that has the hole is used is not looked at, but for Go: with --image, a hole in a package or "
    "function that no program holds is left out.",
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
                    try:
                        with z.open(i) as f:
                            raw = f.read(MAX_RECORD)
                    except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError) as exc:
                        self.unread.append(f"{_s(i.filename, 80)}: {_s(str(exc), 80)}")
                        continue
                    yield i.filename, raw
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError) as exc:
            raise EarlyError(f"{path.name}: not a zip archive that can be read: {str(exc)[:120]}") from exc

    def of(self, path: Path) -> Iterator[tuple[str, bytes]]:
        before = self.files
        if path.is_dir():
            for p in sorted(path.rglob("*.[jJ][sS][oO][nN]")):
                if not _FILE.fullmatch(p.name):
                    continue
                self._count()
                if p.is_symlink() or not p.is_file():
                    self.unread.append(f"{_s(p.name, 80)}: a link or a folder, which is not followed")
                    continue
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
    if _s(meta.get("state")) not in {"PUBLISHED", "REJECTED"} or not isinstance(doc["containers"].get("cna"), dict):
        return None
    return doc


# ---------------------------------------------------------------------------------------------------------------------
# Versions


_SHORT = re.compile(r"(v?\d+)(\.\d+)?")
#: What stands where a version is not known: yarn's own workspace, Go's local build.
_NO_VERSION = re.compile(r"0\.0\.0-use\.local|\(?devel\)?|unknown|n/a|v?0\.0\.0", re.IGNORECASE)


def _order(eco: str, a: str, b: str) -> int | None:
    if eco == "golang":
        a, b = (re.sub(r"\A(?:go|v)(?=\d)", "", x).removesuffix("+incompatible") for x in (a, b))
    elif eco != "generic":
        b = re.sub(r"\Av(?=\d)", "", b)
    if eco in {"npm", "cargo", "golang", "nuget"} and (m := _SHORT.fullmatch(b)):
        b = f"{m[1]}{m[2] or '.0'}.0"  # "before 9.0" is written for 9.0.0
    if eco == "golang":
        a, b = f"v{a}", f"v{b}"
    if eco == "pypi" and "+" not in b:  # PEP 440: a bound without a local part says nothing about ours
        a = a.partition("+")[0]
    return compare(eco, a, b)


def _within(eco: str, ours: str, bounds: Sequence[tuple[str, str]]) -> bool | None:
    """Whether a version is inside every bound; None where one cannot be told and no other rules it out."""
    known = True
    for op, bound in bounds:
        o = _order(eco, ours, bound)
        short = op in {"=", "==", "<=", ">"} and _SHORT.fullmatch(bound)
        if o is None or (short and re.match(rf"(?:v|go)?{re.escape(bound.lstrip('v'))}\.", ours) and o != 0):
            known = False  # 1.2.3 against "up to 1.2": it depends on what the author means
        elif not {"<": o < 0, "<=": o <= 0, ">": o > 0, ">=": o >= 0}.get(op, o == 0):
            return False
    return True if known else None


def _bounds(v: Obj) -> list[list[tuple[str, str]]] | None:
    """The ranges of an entry of `versions`, any of which will do: what the format has fields for, or what authors
    write into one of them (">= 1.0, < 1.2", or a list of versions). None for one that is not understood."""
    if _s(v.get("versionType")) in {"git", "original_commit_for_fix"}:
        return None
    start = _s(v.get("version"), 20_000).strip()
    if any(c in start for c in "<>="):
        found = _BOUND.findall(start)
        return None if _BOUND.sub("", start).replace(",", "").strip() or not found else [found]
    for key, op in (("lessThan", "<"), ("lessThanOrEqual", "<=")):
        if key in v:
            end = _s(v.get(key), 200).strip()
            low = [] if start in {"", "0", "*", "unspecified"} else [(">=", start)]
            if end == "*":
                return [low]
            if end.endswith(".*") or not re.search(r"\d", end):
                return None
            return [[*low, (op, end)]]
    if start == "*":
        return [[]]
    each = [x.strip() for x in start.split(",")]
    # A 0 alone is a range somebody did not finish.
    return None if start == "0" or not all(re.search(r"\d", x) for x in each) else [[("=", x)] for x in each]


def _any(eco: str, ours: str, ranges: list[list[tuple[str, str]]] | None) -> tuple[bool | None, str]:
    """Whether a version is in one of the ranges, and where that one ends."""
    told = [(_within(eco, ours, r), r) for r in ranges or []]
    for inside, r in told:
        if inside:
            return True, next((b for op, b in r if op == "<"), "")
    return (None if ranges is None or any(i is None for i, _ in told) else False), ""


def held(eco: str, ours: str, entry: Obj) -> tuple[str, str]:
    """What an entry of `affected` says of a version: affected, clean or open; and the version with the fix."""
    if not ours or _NO_VERSION.fullmatch(ours):
        return _OPEN, ""
    said: set[str] = set()
    fix = ""
    unclear = False
    for v in _ds(entry.get("versions")):
        inside, end = _any(eco, ours, _bounds(v))
        status = _s(v.get("status"), 20)
        if inside is None:
            unclear = True
        elif inside:
            last = ""  # from some version on it is something else, and they need not be in order
            for c in _ds(v.get("changes")):
                at, then = _s(c.get("at"), 200), _s(c.get("status"), 20)
                o = _order(eco, ours, at)
                if o is None:
                    unclear = True
                elif o >= 0:
                    newer = _order(eco, at, last) if last else 1
                    if newer is None:
                        unclear = True
                    elif newer >= 0:
                        last, status = at, then
                elif then == "unaffected" and (not end or (_order(eco, at, end) or 0) < 0):
                    end = at
            said.add(status)
            if status == "affected":
                fix = fix or end
    if unclear and said != {"affected"}:
        return _OPEN, ""
    if "affected" in said and "unaffected" not in said:
        return _YES, fix
    if said == {"unaffected"}:
        return _NO, ""
    if said:
        return _OPEN, ""
    default = _s(entry.get("defaultStatus"), 20)
    listed = {_s(v.get("status"), 20) for v in _ds(entry.get("versions"))}
    if default == "affected":
        return _YES, ""
    # GitHub and many others give only the versions that are affected, and no word on the others. One that says that
    # the others are unknown is taken at its word.
    return (_NO, "") if default == "unaffected" or (not default and listed == {"affected"}) else (_OPEN, "")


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
    #: CVEs of Go code that no program of the image holds
    left: set[str] = field(default_factory=set, init=False)
    exact: dict[tuple[str, str], list[Package]] = field(default_factory=dict)
    loose: dict[str, list[Package]] = field(default_factory=dict)
    repos: dict[str, list[Package]] = field(default_factory=dict)
    modules: dict[str, list[Package]] = field(default_factory=dict)  # Go: without the /v2 of a later line
    listed: dict[tuple[str, str], str] = field(default_factory=dict)  # (CVE, package) -> the scanner's severity
    cves: set[str] = field(default_factory=set)
    programs: lang.Languages | None = None  # what the image's Go programs hold, where the image was given
    known: names.Names = field(default_factory=names.Names)

    @classmethod
    def of(cls, r: ScanReport, programs: lang.Languages | None = None, known: names.Names | None = None) -> _Shelf:
        s = cls(r, programs=programs, known=known or names.Names())
        for p in {q.key: q for q in [*r.packages, *(f.package for f in (*r.findings, *r.suppressed))]}.values():
            full = _full(p)
            s.exact.setdefault((p.ecosystem, full), []).append(p)
            for name in {n.lower() for n in (p.name, p.source) if n}:
                s.loose.setdefault(name, []).append(p)
            if p.ecosystem == "golang":
                s.modules.setdefault(re.sub(r"/v\d+\Z", "", full), []).append(p)
            if p.ecosystem == "golang" and full.split("/")[0] == "github.com" and full.count("/") >= 2:
                s.repos.setdefault("/".join(full.split("/")[1:3]), []).append(p)
        for f in (*r.findings, *r.suppressed):
            for i in {f.cve, f.vuln_id, *f.aliases}:
                for name in {f.package.name, f.package.source} - {""}:
                    s.listed[(i.upper(), name)] = f.severity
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


def _links(cna: Obj) -> set[str]:
    """The repositories on GitHub that a record links to."""
    found = (_GITHUB.match(str(r.get("url") or "")) for r in _ds(cna.get("references")))
    return {f"{m[1]}/{m[2]}".lower() for m in found if m}


def _repository(entry: Obj, links: set[str]) -> tuple[str, bool]:
    """owner/name of the repository on GitHub that an entry is about, and whether it is about a part of it only."""
    u = parse_purl(entry.get("packageURL") or "") if isinstance(entry.get("packageURL"), str) else None
    if u and u.type == "github":
        return f"{u.namespace}/{u.name}".lower(), False
    if m := _GITHUB.match(str(entry.get("repo") or "")):
        return f"{m[1]}/{m[2].removesuffix('.git')}".lower(), bool(m[3])
    # GitHub, who assigns most of them, writes the owner as the vendor and the repository as the product.
    guess = f"{_s(entry.get('vendor'))}/{_s(entry.get('product'))}".lower()
    return (guess if guess in links else ""), False


def _in_a_program(shelf: _Shelf, known: tuple[str, str], e: Obj) -> bool:
    """Whether a Go program of the image holds what the record is about, True where that is not known."""
    if known[0] != "golang" or shelf.programs is None or not shelf.programs.holds:
        return True
    package = _s(e.get("packageName"), 300)
    functions = [_s(f.get("name"), 300) for f in _ds(e.get("programRoutines")) if f.get("name")]
    # Where the name is the module's, all of it can be meant, and that says nothing of a package.
    if not package or (known[1] in shelf.modules and known[1] != "stdlib"):
        return True
    return reached(shelf.programs, shelf.programs.holds, package, functions)


def _majors(entry: Obj) -> int:
    """The highest first number of a version that an entry speaks of."""
    ends = [b for v in _ds(entry.get("versions")) for r in _bounds(v) or [] for _, b in r]
    return max((int(m[0]) for b in ends if (m := re.match(r"\d{1,9}", b.lstrip("v")))), default=0)


def _of_module(repo: str, part: bool, p: Package, entry: Obj) -> _Hit | None:
    rest = _full(p).removeprefix(f"github.com/{repo}").strip("/")
    answer, fix = held(p.ecosystem, p.version, entry)
    why = ""
    if rest and not re.fullmatch(r"v\d+", rest):
        why = f"the repository is {repo}, and this is a module inside it with versions of its own"
    elif part:
        why = f"the record is about a part of the repository {repo}"
    elif re.match(r"v?0\.", p.version) and _majors(entry) >= 2:
        why = "the record counts the product's versions, and the Go module has others"
    if why:
        return _Hit(p, _OPEN, "repository", why)
    if answer == _OPEN:
        why = "the record does not say it in a way that can be compared with this version"
    return _Hit(p, answer, "repository", why, fix)


def _by_name(shelf: _Shelf, entry: Obj, known: str = "") -> Iterator[_Hit]:
    names = {_s(entry.get(k), 200).strip().lower() for k in ("product", "packageName")}
    names = (names | {re.split(r"[/:]", known)[-1]}) - _NO_NAME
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
        elif fix:
            why += f"; the product has the fix in {fix}"
        yield _Hit(p, _OPEN, "name", why)


def _by_meaning(shelf: _Shelf, entry: Obj, cve: str) -> Iterator[_Hit]:
    """The packages that an earlier CVE of this vendor and product was about."""
    vendor, product = _s(entry.get("vendor"), 200), _s(entry.get("product"), 200)
    for n in shelf.known.meant(vendor, product):
        for p in shelf.exact.get((n.kind, _plain(n.kind, n.package)), []):
            answer, fix = held(p.ecosystem, p.version, entry)
            if answer == _NO:
                continue
            if n.cve == cve and answer == _YES:
                yield _Hit(p, _YES, "known name", "", fix)
                continue
            times = f"{n.seen} earlier CVEs, such as {n.cve}, were" if n.seen > 1 else f"an earlier CVE, {n.cve}, was"
            why = f"the record names {vendor} {product}, and {times} about this package under that name"
            if answer == _OPEN:
                why += "; whether this version is affected cannot be told"
            yield _Hit(p, _OPEN, "known name", why, fix)


# Red Hat's own images: catalog.redhat.com is the collection, and the name is that of the repository.
_IMAGE = re.compile(
    r"(?:(?P<host>localhost|[^/]*[.:][^/]*)/)?(?P<path>[^@]+?)(?::(?P<tag>[\w][\w.-]*))?(?:@sha256:[0-9a-f]+)?\Z"
)
_BUILD = re.compile(r"v?(\d+)\.(\d+)(?:\.[\w.]+)?-\w[\w.]*\Z")
_HOSTS = ("registry.redhat.io", "registry.access.redhat.com", "registry.connect.redhat.com")


def _line(version: str) -> str:
    m = re.match(r"v?(\d+)\.(\d+)", version)
    return f"{m[1]}.{m[2]}" if m else ""


def _images(shelf: _Shelf, part: Obj) -> Iterator[_Hit]:
    """What Red Hat says of this very image, by the repository's name and the build in its tag."""
    refs = [m for n in (*shelf.report.image.names, *shelf.report.image.digests) if (m := _IMAGE.match(n))]
    for path in dict.fromkeys(m["path"] for m in refs):
        mine = [m for m in refs if m["path"] == path]
        entries = [
            e
            for e in _ds(part.get("affected"))
            if "/" in (name := _s(e.get("packageName"), 200).lower())
            and ":" not in name
            and "/containers" in _s(e.get("collectionURL"))
            and f"/{path.lower()}".endswith(f"/{name}")
        ]
        if not entries:
            continue
        tag = next((m["tag"] for m in mine if m["tag"]), "")
        build = tag.lstrip("v") if _BUILD.match(tag) else ""
        p = Package(path, tag or "no tag", "image")
        yield _of_image(p, build, tag, entries, any(m["host"] in _HOSTS for m in mine))


def _lines(entry: Obj) -> set[str]:
    """The releases of a product, as in 4.16, that an entry is for."""
    found = (re.search(r":(\d+\.\d+)(?::|\Z)", str(c)) for c in _list(entry.get("cpes")))
    return {m[1] for m in found if m}


def _of_image(p: Package, build: str, tag: str, entries: list[Obj], red_hats: bool) -> _Hit:
    def builds(rows: list[Obj]) -> list[str]:
        told = (v for e in rows for v in _ds(e.get("versions")) if v.get("status") == "unaffected")
        return [_s(v.get("version"), 200).lstrip("v") for v in told if v.get("version")]

    def hurt(e: Obj) -> bool:
        return e.get("defaultStatus") != "unaffected" or any(
            v.get("status") == "affected" for v in _ds(e.get("versions"))
        )

    if not any(hurt(e) for e in entries):
        return _Hit(p, _NO, "Red Hat", "")
    line, fixes = _line(tag), builds([e for e in entries if hurt(e)])
    said = "Red Hat has no build with a fix"
    if fixes:
        said = (
            f"Red Hat has the fix in {', '.join(sorted([f for f in fixes if _line(f) == line and line] or fixes)[:4])}"
        )
    if not red_hats:
        return _Hit(p, _OPEN, "Red Hat", f"an image of Red Hat has this name, and this is another registry; {said}")
    if not line:
        return _Hit(p, _OPEN, "Red Hat", f"which build this is cannot be told from its name; {said}")
    mine = [e for e in entries if not _lines(e) or line in _lines(e) or any(_line(f) == line for f in builds([e]))]
    if not mine:
        return _Hit(p, _OPEN, "Red Hat", f"Red Hat does not speak of the release {line}; {said}")
    if not any(hurt(e) for e in mine):
        return _Hit(p, _NO, "Red Hat", "")
    if (
        any(v.get("status") == "affected" for e in mine for v in _ds(e.get("versions")))
        or len({e.get("defaultStatus") for e in mine}) > 1
    ):
        return _Hit(p, _OPEN, "Red Hat", f"Red Hat says more than one thing of the release {line}; {said}")
    same = [f for f in builds(mine) if _line(f) == line]
    if not builds(mine):
        sure = any(e.get("defaultStatus") == "affected" for e in mine)
        return _Hit(p, _YES if sure else _OPEN, "Red Hat", said)
    if not build or not same:
        return _Hit(p, _OPEN, "Red Hat", f"which build this is cannot be told from its name; {said}")
    orders = [compare("rpm", build, f) for f in same]
    if any(o is not None and o >= 0 for o in orders):
        return _Hit(p, _NO, "Red Hat", "")
    first = sorted(same, key=cmp_to_key(_rpm))[0]
    return _Hit(p, _OPEN if None in orders else _YES, "Red Hat", "", first)


def _rpm(a: str, b: str) -> int:
    return compare("rpm", a, b) or 0


_REBUILDS = {"rocky", "rockylinux", "alma", "almalinux", "centos", "ol", "oracle", "oraclelinux"}
_TAG = re.compile(r"\.el(\d+)(?:_(\d+))?")
_SUPPORT = re.compile(r"cpe:/[ao]:redhat:rhel_(?:eus|e4s|aus|tus|els|eus_long_life):(\d+)(?:\.(\d+))?(?::|\Z)")
_MODULE = re.compile(r"[\w.+-]+:[\w.+-]+")


@dataclass
class _Said:
    """What Red Hat says of one release of RHEL in a record."""

    packages: dict[str, list[vex.Statement]] = field(default_factory=dict)
    later: dict[str, list[str]] = field(default_factory=dict)  # builds for a release that is supported for longer
    modules: dict[str, list[str]] = field(default_factory=dict)  # a module, and the builds of it that have the fix


def _statements(cve: str, part: Obj, major: str) -> _Said:
    out = _Said()
    products = vex.rhel_products(("rhel", major))
    for e in _ds(part.get("affected")):
        cpes = [c for c in _list(e.get("cpes")) if isinstance(c, str)]
        cpe = next((c for c in cpes if any(re.match(re.escape(q) + r"(?:[.:]|\Z)", c) for q in products)), "")
        longer = any((m := _SUPPORT.match(c)) and m[1] == major for c in cpes)
        name = _s(e.get("packageName"), 200)
        if not (cpe or longer) or not name:
            continue
        stream, slash, component = name.rpartition("/")
        builds = [_s(v.get("version"), 200) for v in _ds(e.get("versions")) if v.get("status") == "unaffected"]
        if not slash and _MODULE.fullmatch(name):
            if e.get("defaultStatus") == "affected":
                out.modules.setdefault(name.lower(), []).extend(builds)
            continue
        if (":" in name and not slash) or (slash and ":" not in stream):
            continue  # a build written as a name, or an image
        if not cpe:
            out.later.setdefault(component.lower(), []).extend(builds)
            continue
        status = {"unaffected": "known_not_affected", "affected": "known_affected"}.get(
            _s(e.get("defaultStatus"), 20), "under_investigation"
        )
        for b in builds or [""]:
            epoch, colon, rest = b.partition(":")
            purl = f"pkg:rpm/redhat/{component}@{rest if colon else b}?epoch={epoch if colon else 0}" if b else ""
            out.packages.setdefault(component.lower(), []).append(
                vex.Statement(cve, "fixed" if b else status, _s(e.get("product")), cpe, component, purl, stream=stream)
            )
    return out


def _module_of(p: Package) -> tuple[str, str]:
    """name:stream of the module a package is of, and the version of that module's build."""
    u = parse_purl(p.purl) if p.purl else None
    label = (u.qualifiers.get("rpmmod") or u.qualifiers.get("modularitylabel") or "") if u else ""
    parts = label.split(":")
    return (":".join(parts[:2]).lower(), parts[2] if len(parts) > 2 else "") if len(parts) > 1 else ("", "")


def _of_red_hat(p: Package, said: _Said) -> _Hit | None:
    stmts = [s for n in vex._names(p) for s in said.packages.get(n.lower(), [])]
    longer = [b for n in vex._names(p) for b in said.later.get(n.lower(), [])]
    module, build = _module_of(p)
    if module in said.modules and not any(s.stream.lower() == module for s in stmts):
        fixed = [b.partition(".")[0] for b in said.modules[module]]
        done = [b for b in fixed if b.isdigit()]
        if build.isdigit() and done and int(build) >= max(map(int, done)):
            return _Hit(p, _NO, "Red Hat", "")
        have = f"has the fix in build {max(done, key=int)} of" if done else "has no build with a fix of"
        why = f"Red Hat {have} the module {module}, and does not say which of its packages has the hole"
        return _Hit(p, _OPEN, "Red Hat", why)
    if not stmts:
        return None
    builds = [s.fixed_version for s in stmts if s.status == "fixed" and s.fixed_version] + longer
    # A fix goes into each minor release that is supported, with a build of its own: ours is held to that one.
    mine = [] if "module" in p.version else vex.same_line(p.version, builds)
    orders = [compare("rpm", p.version, b) for b in mine]
    if any(o is not None and o >= 0 for o in orders):
        return _Hit(p, _NO, "Red Hat", "")
    d = vex.decide(p, stmts)
    if d.drop:
        return _Hit(p, _NO, "Red Hat", "")
    if d.note or d.state not in {"fixed", "not-fixed", "wont-fix"}:
        return _Hit(p, _OPEN, "Red Hat", d.note or "what Red Hat says does not settle it")
    if d.state != "fixed" and any(s.status == "under_investigation" for s in d.cited):
        return _Hit(p, _OPEN, "Red Hat", "Red Hat has not said yet whether it is affected")
    if d.fix:
        return _Hit(p, _YES, "Red Hat", "", rpmver.normalise(mine[0]) if mine else d.fix)
    return _Hit(p, _YES, "Red Hat", "Red Hat has no build with a fix")


def _red_hat(shelf: _Shelf, cve: str, part: Obj) -> list[_Hit]:
    """What Red Hat says of its own packages in this image, those without the hole included."""
    distro = shelf.report.image.distro or ("", "")
    major = distro[1].split(".")[0]
    rebuilt = distro[0].lower() in _REBUILDS
    if not major.isdigit() or not (rebuilt or distro[0] == "rhel"):
        return []
    said = _statements(cve, part, major)
    mine = {q.key: q for n in said.packages for q in shelf.loose.get(n, [])}
    if said.modules:
        mine |= {q.key: q for qs in shelf.loose.values() for q in qs if _module_of(q)[0] in said.modules}
    out = []
    for p in mine.values():
        if p.ecosystem != "rpm" or not (_TAG.search(p.version) if rebuilt else vex._red_hat_rpm(p)):
            continue
        h = _of_red_hat(p, said)
        if h and rebuilt:
            if h.answer == _NO:
                continue
            why = f"Red Hat says so of its own build, and {distro[0]} rebuilds it"
            h = _Hit(p, _OPEN, "Red Hat", why + (f"; Red Hat has the fix in {h.fix}" if h.fix else ""))
        if h:
            out.append(h)
    return out


def _red_hat_part(doc: Obj) -> Obj | None:
    """Red Hat's words in a record: its own part, or the record itself where Red Hat assigned it."""
    parts = [*_ds(doc["containers"].get("adp")), doc["containers"]["cna"]]
    return next((x for x in parts if _d(x.get("providerMetadata")).get("shortName") in _RED_HAT), None)


def _kernel(entry: Obj) -> bool:
    names = {_s(entry.get(k)).lower() for k in ("product", "packageName", "vendor")}
    return "linux" in names and names <= {"linux", "linux kernel", "kernel", ""}


def _exact(shelf: _Shelf, known: tuple[str, str], e: Obj) -> Iterator[_Hit]:
    """The packages that an entry names beyond doubt."""
    eco, name = known
    found = [(p, "") for p in shelf.exact.get(known, [])]
    if eco == "golang" and not found:
        # The record can name a package inside a module, or a module without the /v2 of a later line.
        owner = _s(e.get("vendor")).strip().lower()
        while name and not found:
            other = (
                "" if name in {known[1], owner} else f"the record names {known[1]}, which can be a module of its own"
            )
            found = [(p, other) for p in shelf.exact.get((eco, name), []) or shelf.modules.get(name, [])]
            name = name.rpartition("/")[0]
    for p, other in found:
        answer, fix = held(p.ecosystem, p.version, e)
        if other and answer != _NO:
            yield _Hit(p, _OPEN, "package", other)
        else:
            why = "the versions in the record cannot be compared with this one" if answer == _OPEN else ""
            yield _Hit(p, answer, "package", why, fix)


def hits(shelf: _Shelf, cve: str, doc: Obj) -> list[_Hit]:
    cna = doc["containers"]["cna"]
    links = _links(cna)
    red_hat = _red_hat_part(doc)
    out = {h.package.key: h for h in _red_hat(shelf, cve, red_hat)} if red_hat else {}
    settled = set(out)  # what Red Hat says of its build goes before what others say of the product
    out |= {h.package.key: h for h in (_images(shelf, red_hat) if red_hat else [])}
    by_name: list[_Hit] = []
    others = [x for x in _ds(doc["containers"].get("adp")) if x is not red_hat]
    for e in (e for x in [cna, *others] for e in _ds(x.get("affected"))):
        if _kernel(e):
            continue
        new: list[_Hit] = []
        if known := _named(e):
            new = list(_exact(shelf, known, e))
            if new and not _in_a_program(shelf, known, e):
                shelf.left |= {cve} if any(h.answer != _NO for h in new) else set()
                new = []
        else:
            repo, part = _repository(e, links)
            new = [h for p in shelf.repos.get(repo, []) if repo and (h := _of_module(repo, part, p, e))]
        if not known or known[1] != "stdlib":
            kinds = {*_SYSTEMS, "generic"} if known else set()
            found = _by_name(shelf, e, known[1] if known else "")
            by_name += [h for h in found if not kinds or h.package.ecosystem in kinds]
        if not known:
            by_name = [*_by_meaning(shelf, e, cve), *by_name]
        rank = {_NO: 0, _OPEN: 1, _YES: 2}
        for h in new:
            old = out.get(h.package.key)
            if h.package.key not in settled and (old is None or rank[h.answer] > rank[old.answer]):
                out[h.package.key] = h
    for h in by_name:
        out.setdefault(h.package.key, h)
    return [h for h in out.values() if h.answer != _NO]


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
                got = {"by": by, "severity": severity(value.get("baseSeverity")), "score": score,
                       "vector": _s(value.get("vectorString"), 200)}  # fmt: skip
                if best is None or (score or 0) > (best["score"] or 0):
                    best = got
        if best:
            out.append(best)
    return out


_METRICS = {
    "AV": (
        "how near the attacker has to be",
        {"N": "network", "A": "the same network", "L": "local", "P": "at the device"},
    ),
    "AC": ("how hard it is", {"L": "easy", "H": "hard"}),
    "PR": ("the rights it needs", {"N": "none", "L": "some", "H": "many"}),
    "UI": ("whether somebody has to help", {"N": "no", "R": "yes", "P": "yes", "A": "yes"}),
    "S": ("whether it reaches beyond the program", {"U": "no", "C": "yes"}),
    "C": ("what can be read", {"N": "nothing", "L": "some", "H": "all"}),
    "I": ("what can be changed", {"N": "nothing", "L": "some", "H": "all"}),
    "A": ("what can be stopped", {"N": "nothing", "L": "some", "H": "all"}),
}


def _dispute(ratings: list[Obj]) -> list[Obj]:
    """Where those who rated a hole do not agree, and on which question. Empty when they give it one severity."""
    if len({r["severity"] for r in ratings if r["severity"] != "unknown"}) < 2:
        return []
    said: dict[str, dict[str, str]] = {}
    versions = set()
    for r in ratings:
        head, *rest = r["vector"].split("/")
        if not head.startswith("CVSS:3"):
            versions.add(head or "?")
            continue
        for k, _, v in (x.partition(":") for x in rest):
            if k in _METRICS and v in _METRICS[k][1]:
                said.setdefault(k, {})[r["by"]] = _METRICS[k][1][v]
    out: list[Obj] = [
        {"question": _METRICS[k][0], "answers": said[k]} for k in _METRICS if len(set(said.get(k, {}).values())) > 1
    ]
    return out or [{"question": "the severity", "answers": {r["by"]: r["severity"] for r in ratings}}]


def _in_use(doc: Obj) -> tuple[str, str]:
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
    used, listed = _in_use(doc)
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
        "dispute": _dispute(ratings),
        "exploited": bool(listed) or used == "active",
        "exploitPublic": used == "poc",
        "published": _s(meta.get("datePublished"), 40),
        "changed": _s(meta.get("dateUpdated"), 40),
        "assignedBy": _s(meta.get("assignerShortName"), 60),
        "reportedToRedHat": _red_hat_knew(doc) or None,
        # The GCVE counts the CVE Program as its number 0, so this one follows from the CVE id.
        "ids": [f"GCVE-0-{cve.removeprefix('CVE-')}"],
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
    shown: list[tuple[str, str, str, str]] = field(default_factory=list)


def _look(shelves: Sequence[_Shelf], cve: str, doc: Obj) -> _Kept:
    changed = _s(doc["cveMetadata"].get("dateUpdated"), 40)
    if doc["cveMetadata"]["state"] == "REJECTED":
        return _Kept(changed, True, {}, [], True)
    parts = [doc["containers"]["cna"], *_ds(doc["containers"].get("adp"))]
    named = any(
        _s(e.get(k)).strip().lower() not in _NO_NAME
        for x in parts
        for e in _ds(x.get("affected"))
        for k in ("product", "packageName", "packageURL", "repo")
    )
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
                    "scanner": s.listed.get((cve, p.name)) or s.listed.get((cve, p.source)),
                }
            )
    shown = [x for s in shelves if cve in s.cves for x in _shows(s, cve, doc)]
    about = _about(cve, doc) if rows else {}
    return _Kept(changed, False, about, rows, named or any(r["answer"] for r in rows), list(dict.fromkeys(shown)))


def _shows(shelf: _Shelf, cve: str, doc: Obj) -> Iterator[tuple[str, str, str, str]]:
    """What a scanner's finding teaches: the record has one product and no package, the scanner names one package of a
    language for the same CVE, and both name the same version with the fix."""
    entries = [e for e in _ds(doc["containers"]["cna"].get("affected")) if not _named(e)]
    called = {(_s(e.get("vendor"), 200).strip().lower(), _s(e.get("product"), 200).strip().lower()) for e in entries}
    found = [f for f in shelf.report.findings if cve in {f.cve, f.vuln_id, *f.aliases}]
    packages = {(f.package.ecosystem, _full(f.package)) for f in found}
    if len(called) != 1 or len(packages) != 1:
        return
    (vendor, product), (kind, package) = next(iter(called)), next(iter(packages))
    ends = {b.lstrip("v") for e in entries for v in _ds(e.get("versions")) for r in _bounds(v) or [] for _, b in r}
    fixes = {x.lstrip("v") for f in found for x in f.fix_versions}
    plain = not any(map(sanitize.has_invisible, (vendor, product, package))) and not {vendor, product} & _NO_NAME
    if kind in names.KINDS and plain and ends & fixes:
        yield vendor, product, kind, package


def euvd_ids(lines: Iterable[str]) -> dict[str, list[str]]:
    """The European ids of CVEs, from ENISA's list: any text that has both on one line."""
    out: dict[str, list[str]] = {}
    for line in lines:
        ours, theirs = (
            re.findall(r"CVE-\d{4}-\d{4,19}", line[:10_000]),
            re.findall(r"EUVD-\d{4}-\d{1,19}", line[:10_000]),
        )
        if len(set(ours)) == 1 and len(set(theirs)) == 1 and theirs[0] not in out.setdefault(ours[0], []):
            out[ours[0]].append(theirs[0])
    return out


@dataclass
class _Running:
    """The images that run, for what Red Hat says of its own. They have no list of packages."""

    refs: Sequence[tuple[str, str, str]] = ()  # as the pod asks for it, the digest, the container

    def shelves(self, reports: Sequence[tuple[str, ScanReport]]) -> tuple[list[_Shelf], list[str]]:
        known = {x.rpartition("@")[2] for _, r in reports for x in r.image.digests} | {
            x for _, r in reports for x in r.image.names
        }
        out: dict[str, _Shelf] = {}
        where: dict[str, list[str]] = {}
        for ref, digest, who in self.refs:
            name = ref if "@" in ref or not digest else f"{ref.partition('@')[0]}@{digest}"
            if digest in known or ref in known:
                continue
            where.setdefault(ref, []).append(who)
            image = ImageInfo(names=[ref], digests=[name] if "@" in name else [])
            out.setdefault(ref, _Shelf.of(ScanReport("pods", image, [], [], sbom=False)))
        return list(out.values()), sorted(where)


def report(
    reports: Sequence[tuple[str, ScanReport]],
    paths: Iterable[Path],
    since: datetime | None = None,
    *,
    programs: Sequence[lang.Languages | None] = (),
    running: Sequence[tuple[str, str, str]] = (),
    euvd: dict[str, list[str]] | None = None,
    ledger: Ledger | None = None,
    now: datetime | None = None,
) -> Obj:
    now = now or datetime.now(UTC)
    known_names = names.Names.of(names.shipped(), ledger.names() if ledger else ())
    held_by = list(programs) or [None] * len(reports)
    scanned = [_Shelf.of(r, p, known_names) for (_, r), p in zip(reports, held_by, strict=True)]
    bare, unscanned = _Running(running).shelves(reports)
    shelves = [*scanned, *bare]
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
    for cve, k in kept.items():
        if k.about:
            k.about["ids"] += (euvd or {}).get(cve, [])
    early: list[Obj] = []
    known = 0
    unrated: list[Obj] = []
    for k in kept.values():
        new = []
        for r in k.rows:
            row = {x: v for x, v in r.items() if x != "scanner"}
            if r["scanner"] is None:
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
    rejected = [c for c, k in kept.items() if k.rejected]
    withdrawn = sorted(
        ({"cve": c, "image": s.report.image.label} for c in rejected for s in shelves if c in s.cves),
        key=lambda w: (w["cve"], w["image"]),
    )
    gaps = [f"{len(source.unread)} files could not be read, such as {source.unread[0]}"] if source.unread else []
    images = []
    for (where, scan), s in zip(reports, scanned, strict=True):
        whole = affected._of_report(where, scan, "").whole
        if whole:
            gaps.append(f"{s.report.image.label}: {whole}")
        elif any(p.ecosystem in {"deb", "rpm"} for p in scan.packages) and not any(p.source for p in scan.packages):
            gaps.append(
                f"{s.report.image.label}: it does not say from which source its packages were built, and records name "
                "the source"
            )
        look = coverage.of_report(where, scan)
        packages = frozenset((p.name, p.version) for ps in s.loose.values() for p in ps)
        tool = "" if scan.sbom else "kube-noob" if scan.says.get("own") else look.tool
        images.append(Image(s.report.image.label, tool, look.made, frozenset(s.cves), packages, not whole))
    if unscanned:
        gaps.append(
            f"{len(unscanned)} images run and have no report here, such as {unscanned[0]}: only what Red Hat says of "
            "its own images was looked for"
        )
    nameless = sum(not k.named for k in kept.values())
    if nameless and nameless == len(kept):
        gaps.append("no record says what it is about")
    hit = sum(e["answer"] == _YES for e in early)
    out: Obj = {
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
            "notInAnyProgram": sum(len(s.left) for s in shelves),
            "ratedByNobody": sum(not e["ratings"] for e in early),
            "ratedDifferently": sum(bool(e["dispute"]) for e in early),
        },
        "early": early,
        "unrated": unrated,
        "withdrawn": withdrawn,
        "notDetermined": gaps,
        "limits": LIMITS,
    }
    if ledger is not None:
        entries = {c: {**k.about, "answer": _best(k.rows), "where": k.rows} for c, k in kept.items() if k.rows}
        out |= update(ledger, now, images, entries, rejected)
        for cve, k in kept.items():
            for what in k.shown:
                ledger.learn(*what, cve)
    return out


def _best(rows: list[Obj]) -> str:
    return _YES if any(r["answer"] == _YES for r in rows) else _OPEN


def hold_to_kev(r: Obj, listed: Any, feeds: list[Obj]) -> None:
    """Hold what was found to CISA's own list, which is ahead of the records, and say how old each list is (G720)."""
    for e in r["early"]:
        entry = listed.get(e["cve"])
        if entry is not None:
            e["exploited"] = True
            e["exploitedSince"] = entry.date_added
            e["fixDue"] = entry.due_date
    r["early"].sort(key=lambda e: (e["answer"] != _YES, not e["exploited"], -SEVERITY_RANK[e["severity"]], e["cve"]))
    r["summary"]["exploited"] = sum(e["exploited"] for e in r["early"])
    r["lists"] = feeds
    for f in feeds:
        if f.get("problem"):
            r["notDetermined"].append(
                f"{f['name']} could not be fetched ({f['problem']}): one from {f['ageMinutes']} minutes ago was used, "
                "and what is newer is not in it"
            )
    if not any(f["name"] == "cve-today" for f in feeds):
        r["notDetermined"].append("today's records are not out yet: the newest here are yesterday's")
    if not listed.entries:
        r["notDetermined"].append("CISA's list of holes used in attacks was read and is empty")


def exit_code(r: Obj) -> int:
    if r["summary"]["affected"]:
        return 1
    return 5 if r["summary"]["toCheck"] or r["notDetermined"] or not r["summary"]["records"] else 0


def _entry(e: Obj, most: int) -> list[str]:
    by = ", ".join(f"{x['by']} {x['score'] or x['severity']}" for x in e["ratings"]) or "nobody has rated it yet"
    due = f" (fix due {e['fixDue']})" if e.get("fixDue") else ""
    use = f", used in attacks{due}" if e["exploited"] else ", an exploit is public" if e["exploitPublic"] else ""
    ids = [i for i in e["ids"] if i.startswith("EUVD-")]
    also = f" ({', '.join(ids)})" if ids else ""
    public = e["published"][:16].replace("T", " ") or "?"
    out = [f"{e['cve']}{also} {e['severity']} ({by}){use}, public since {public}"]
    if e["title"]:
        out.append(f"    {e['title']}")
    same: dict[tuple[str, str, str, str], list[str]] = {}
    for w in e["where"]:
        same.setdefault((w["image"], w["installed"], w["fixedIn"] or "", w["why"]), []).append(w["package"])
    for (image, version, fixed, why), packages in list(same.items())[:most]:
        more = f" and {len(packages) - most} more" if len(packages) > most else ""
        out.append(
            f"    {image}: {', '.join(packages[:most])}{more} {version}" + (f", fixed in {fixed}" if fixed else "")
        )
        out += [f"        {why}"] if why else []
    if len(same) > most:
        out.append(f"    and {len(same) - most} more")
    for d in e["dispute"][:3]:
        out.append(
            f"    they do not agree on {d['question']}: {', '.join(f'{b} {v}' for b, v in d['answers'].items())}"
        )
    return out


def _since(r: Obj) -> list[str]:
    s = r["since"]
    if not s["last"]:
        return ["The ledger is new: the next run says what is different."]
    rows = [f"    new: {x['cve']} {x['severity']}" + (f" in {x['in']}" if "in" in x else "") for x in s["new"]]
    rows += [f"    rated anew: {x['cve']} was {x['was']} and is {x['is']}" for x in s["rated"]]
    rows += [f"    gone: {x['cve']}, {x['image']} no longer has {x['package']} {x['was']}" for x in s["gone"]]
    rows += [f"    {x['scanner']} has it now: {x['cve']}" for x in s["listed"]]
    rows += [f"    withdrawn: {x['cve']}" for x in s["withdrawn"]]
    return [f"Since {s['last'][:16].replace('T', ' ')}:", *(rows[:30] or ["    nothing is different"])] + (
        [f"    and {len(rows) - 30} more"] if len(rows) > 30 else []
    )


def _lead(r: Obj) -> list[str]:
    by: dict[str, list[float]] = {}
    for a in r["ahead"]:
        for s in a["scanners"]:
            missed = s["notYetAfterHours"]
            if s["hadItAfterHours"] is not None and missed is not None and missed >= a["toldHereAfterHours"]:
                by.setdefault(s["scanner"], []).append(s["hadItAfterHours"] - a["toldHereAfterHours"])
    return [
        f"{len(late)} of them were told here first, and {tool} had them at most {median(late):.0f} hours later (median)"
        for tool, all_ in sorted(by.items())
        if (late := [x for x in all_ if x > 0])
    ]


def text(r: Obj, most: int = 5) -> str:
    s = r["summary"]
    one, few = s["affected"] == 1, sum(i["packages"] for i in r["images"])
    out = [
        f"{s['affected']} {'CVE affects' if one else 'CVEs affect'} these images and {'is' if one else 'are'} not in a "
        f"scanner's report here, {s['toCheck']} more to check, of {s['records']} records and {few} packages",
    ]
    if "since" in r:
        out += [*_since(r), *_lead(r)]
    if "lists" in r:
        ages = ", ".join(f"{f['name']} {f['ageMinutes']} min{' (kept)' if f['fromCache'] else ''}" for f in r["lists"])
        out.append(f"Lists and their age: {ages}. --fresh fetches them again")
    for answer, head in ((_YES, "Affected:"), (_OPEN, "To check:")):
        if some := [e for e in r["early"] if e["answer"] == answer]:
            out += [head, *(line for e in some for line in _entry(e, most))]
    if some := [e["cve"] for e in r["early"] if not e["ratings"]]:
        out.append(f"Rated by nobody yet, so a gate on severity lets them through: {', '.join(some[:20])}")
    if r["unrated"]:
        out.append("Listed by the scanner without a severity, and rated in the record:")
        out += [f"    {u['cve']} {u['severity']}: {u['package']} in {u['image']}" for u in r["unrated"]]
    if r["withdrawn"]:
        out.append("Listed by the scanner, and withdrawn since:")
        out += [f"    {w['cve']} in {w['image']}" for w in r["withdrawn"]]
    if s["withoutName"]:
        out.append(f"note: {s['withoutName']} records do not name what they are about, and nothing could be looked for")
    if s["notInAnyProgram"]:
        out.append(f"note: {s['notInAnyProgram']} CVEs of Go code are left out: no program here holds it")
    out += [f"not determined: {x}" for x in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(" " * (len(x) - len(x.lstrip(" "))) + sanitize.one_line(x.lstrip(" ")) for x in out)

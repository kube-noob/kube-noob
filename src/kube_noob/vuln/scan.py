"""``kube-noob vuln scan``: look for known holes in an image on disk, and say how far the look reached (G697).

It reads the final filesystem of an image from an OCI layout, takes the packages of the operating system from its own
records and those of programming languages from the files they leave, and asks advisories in the OSV format
(`vuln.osv`) about each. Whoever runs it fetched both; nothing is downloaded, extracted or run.

A scanner's zero means one of two things: nothing is wrong, or nothing was looked at. Every way to the second one is
an answer of its own here, and none of them exits 0:

- there are no package records, they were cut, or they are of a kind that is not read;
- the data hold nothing for this operating system or this language, or they are old;
- a program or a jar says nothing of what it is made of;
- a version cannot be compared with what an advisory says;
- an advisory is about a package inside a module, and which of them a program holds is not known.

An operating system's package is judged by that system's advisories alone, because a distribution takes fixes into old
versions, and so are the Python or Node packages its own packages carry. The report can be written in Trivy's format,
which the rest of kube-noob and many other tools read.
"""

from __future__ import annotations

import contextlib
import fnmatch
import re
import tarfile
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cmp_to_key
from itertools import zip_longest
from pathlib import Path
from typing import Any
from urllib.parse import quote

from kube_noob import sanitize
from kube_noob.build import contents, inventory, lang, oci
from kube_noob.vuln import coverage, jars, osv, rpmver, sbom_diff
from kube_noob.vuln.kev import Kev
from kube_noob.vuln.reports import SEVERITY_RANK

Obj = dict[str, Any]
_KIND = {"dpkg": "deb", "apk": "apk", "rpm": "rpm"}
_TRIVY = {
    "pypi": ("Python", "python-pkg"), "npm": ("Node.js", "node-pkg"), "maven": ("Java", "jar"),
    "gem": ("Ruby", "gemspec"), "golang": ("Go", "gobinary"), "cargo": ("Rust", "rustbinary"),
    "composer": ("PHP", "composer"), "nuget": (".NET", "dotnet-core"),
}  # fmt: skip
_NEEDS = {v: k for k, v in osv.KIND.items() if v not in {"deb", "rpm", "apk"}}
MAX_TAR = 40_000_000_000
LIMITS = [
    "It finds what somebody wrote an advisory about and the data you gave hold. Nobody has listed the others.",
    "Whether the program ever runs the code with the hole is not looked at.",
    "The kernel is the node's and not the image's.",
    "Code that was copied into a program (C libraries built in, scripts packed into one file) leaves no trace to find.",
]


class ScanError(ValueError):
    """An image or data that cannot be scanned at all."""


# -- versions ----------------------------------------------------------------------------------------------------------

_MAVEN = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}  # where a number follows
_SAME = {"ga": "", "final": "", "release": "", "cr": "rc"}


def _maven(text: str) -> list[Any]:
    """A version as Maven's ComparableVersion reads it: numbers, words by their rank, and lists for what is behind a
    hyphen or where digits and letters meet."""
    top: list[Any] = []
    now, lists = top, [top]

    def deeper() -> None:
        nonlocal now
        if now:
            now.append([])
            now = now[-1]
            lists.append(now)

    pieces = re.findall(r"\d+|[^\d.-]+|[.-]", text.lower())
    for i, p in enumerate(pieces):
        after = pieces[i + 1] if i + 1 < len(pieces) else ""
        if p in ".-":
            if i == 0 or pieces[i - 1] in ".-":
                now.append(0)
            if p == "-":
                deeper()
            continue
        if p.isdigit():
            now.append(int(p))
        else:
            if i and pieces[i - 1] == ".":  # 1.x is 1-x
                deeper()
            word = _SHORT.get(p, p) if after.isdigit() else p
            word = _SAME.get(word, word)
            now.append(str(_MAVEN.index(word)) if word in _MAVEN else f"{len(_MAVEN)}-{word}")
        if after and after not in ".-":
            deeper()
    for one in reversed(lists):
        for k in range(len(one) - 1, -1, -1):
            if one[k] in (0, "5", []):
                del one[k]
            elif not isinstance(one[k], list):
                break
    return top


def _maven_order(a: Any, b: Any) -> int:
    """Maven's own order of two parts, None for one that is not there."""
    if a is None:
        return 0 if b is None else -_maven_order(b, None)
    if isinstance(a, list):
        if b is None:
            return next((o for x in a if (o := _maven_order(x, None))), 0)
        if not isinstance(b, list):
            return -1 if isinstance(b, int) else 1
        return next((o for x, y in zip_longest(a, b) if (o := _maven_order(x, y))), 0)
    if isinstance(a, int):
        if b is None:
            return int(a != 0)
        return int(a > b) - int(a < b) if isinstance(b, int) else 1
    if b is None or isinstance(b, str):
        other = "5" if b is None else b
        return int(a > other) - int(a < other)
    return -1


def _gem(text: str) -> list[tuple[int, int, str]]:
    """RubyGems: a part with letters comes before its release."""
    parts = [(1, int(p), "") if p.isdigit() else (0, 0, p) for p in re.findall(r"\d+|[a-zA-Z]+", text)]
    while parts and parts[-1] == (1, 0, ""):
        parts.pop()
    return parts


def order(kind: str, a: str, b: str) -> int | None:
    """1 when ``a`` is newer, -1 when ``b`` is, 0 when they are the same, None when that is not known."""
    if a == b:
        return 0
    if kind in {"maven", "gem"}:
        if not re.match(r"\d", a) or not re.match(r"\d", b) or max(len(a), len(b)) > 200:
            return None
        if kind == "maven":
            return _maven_order(_maven(a), _maven(b))
        x, y = _gem(a), _gem(b)
        size, end = max(len(x), len(y)), (1, 0, "")
        x, y = x + [end] * (size - len(x)), y + [end] * (size - len(y))
        return (x > y) - (x < y)
    if kind == "golang":
        a, b = (re.sub(r"\A(?:go|v)(?=\d)", "", v).removesuffix("+incompatible") for v in (a, b))
        a, b = (f"{v}.0" if re.fullmatch(r"\d+\.\d+", v) else v for v in (a, b))
    if kind == "composer":
        a, b = (v.removeprefix("v") for v in (a, b))
    if kind == "pypi" and "+" not in b:
        a = a.partition("+")[0]
    got = sbom_diff.compare(kind, a, b)
    if got is None and kind in {"npm", "cargo", "golang", "nuget"}:
        # What follows a + has no order, and to an advisory it is the same version.
        got = sbom_diff.compare(kind, a.partition("+")[0], b.partition("+")[0])
    return got


def _sorted(kind: str) -> Any:
    def both(a: str, b: str) -> int:
        return order(kind, a, b) or 0

    return cmp_to_key(both)


def speaks(kind: str, ours: str, adv: osv.Advisory) -> tuple[bool | None, str]:
    """Whether an advisory's ranges hold a version, None when that cannot be told; and the version that has the fix."""
    inside = ours in adv.versions
    unclear = False
    if not inside:  # 2.0 is 2.0.0, and v1.0 is 1.0
        listed = [order(kind, ours, v) for v in adv.versions]
        inside = 0 in listed
        unclear = None in listed
    fixes: list[str] = []
    for r in adv.ranges:
        if r["type"] == "GIT":
            continue
        held: dict[str, list[str]] = {"introduced": [], "fixed": [], "last_affected": [], "limit": []}
        for e in r["events"]:
            for key, v in e.items():
                if key in held and isinstance(v, str):
                    held[key].append(v)
        ends = [(v, order(kind, ours, v)) for v in held["fixed"]]
        last = [(v, order(kind, ours, v)) for v in held["last_affected"]]
        limits = [order(kind, ours, v) for v in held["limit"] if v != "*"]
        fixes += [v for v, o in ends if o is not None and o < 0]
        if any(o is not None and o >= 0 for o in limits):
            continue
        unclear = unclear or not held["introduced"]
        for start in held["introduced"]:
            began = 1 if start == "0" else order(kind, ours, start)
            if began is None:
                unclear = True
                continue
            if began < 0:
                continue
            # A fix or a last version between the start of this range and ours ends it.
            over: bool | None = False
            for v, o in [(v, None if o is None else o >= 0) for v, o in ends] + [
                (v, None if o is None else o > 0) for v, o in last
            ]:
                since = 1 if start == "0" else order(kind, v, start)
                if o and since is not None and since >= 0:
                    over = True
                    break
                if o is None or since is None:
                    over = None
            if over is None:
                unclear = True
            elif not over:
                inside = True
    fix = min(fixes, key=_sorted(kind), default="")
    if inside:
        return True, fix
    if unclear:
        return None, fix
    told = bool(adv.versions) or any(r["type"] != "GIT" for r in adv.ranges)
    return (False, "") if told else (None, "")


# -- what the image is -------------------------------------------------------------------------------------------------


def ecosystems(system: dict[str, str], known: Iterable[str]) -> tuple[list[str], str]:
    """How OSV writes this operating system, of the names the data hold; and what it was looked for as."""
    name, version = system.get("ID", "").lower(), system.get("VERSION_ID", "")
    major = version.split(".")[0]
    two = ".".join(version.split(".")[:2])
    exact = {
        "debian": [f"Debian:{major}"],
        "ubuntu": [f"Ubuntu:{version}", f"Ubuntu:{version}:LTS"],
        "alpine": [f"Alpine:v{two}"],
        "wolfi": ["Wolfi"],
        "chainguard": ["Chainguard", "Wolfi"],
        "rocky": [f"Rocky Linux:{major}"],
        "almalinux": [f"AlmaLinux:{major}"],
        "rhel": [f"Red Hat:enterprise_linux:{major}", f"Red Hat:enterprise_linux:{two}"],
        "opensuse-leap": [f"openSUSE:Leap {version}"],
        "opensuse-tumbleweed": ["openSUSE:Tumbleweed"],
        "azurelinux": [f"Azure Linux:{major}"],
        "mariner": [f"Azure Linux:{major}"],
        "photon": [f"Photon OS:{two}"],
        "mageia": [f"Mageia:{major}"],
        "openeuler": [f"openEuler:{version}"],
    }.get(name, [])
    if name == "sles" and version:
        service = f" SP{version.split('.')[1]}" if "." in version else ""
        shape = re.compile(rf"SUSE:Linux Enterprise .*\b{re.escape(major)}{service}(?![\d ]*SP\d)(?:-LTSS)?\Z")
        return [e for e in known if shape.match(e)], f"SUSE:Linux Enterprise ... {major}{service}"
    held = [e for e in known if any(e == x or (name == "rhel" and e.startswith(f"{x}::")) for x in exact)]
    return held, exact[0] if exact else ""


@dataclass
class Row:
    """One package, wherever in the image it is found."""

    kind: str
    name: str
    version: str
    purl: str
    source: str = ""
    arch: str = ""
    layer: int = 0
    paths: list[str] = field(default_factory=list)
    headers: bool = False  # it has the header files of a kernel and nothing else
    built: str = ""  # the version of the source, which an advisory about the source counts by


@dataclass
class Image:
    fs: oci.ImageFiles
    label: str
    system: dict[str, str]
    rows: list[Row] = field(default_factory=list)
    languages: lang.Languages = field(default_factory=lang.Languages)
    gaps: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    kind: str = ""


def _keep(path: str) -> Any:
    return contents.records(path) or lang.reader(path) or False


def _since(fs: oci.ImageFiles, kind: str) -> dict[tuple[str, str], int]:
    """The layer in which each version of a dpkg or apk package first stands in the records."""
    out: dict[tuple[str, str], int] = {}
    for texts in fs.was.values():
        for li, _size, raw in texts:
            text = raw.decode("utf-8", "replace")
            pairs = (
                re.findall(r"^Package: (\S+)\n(?:[^\n]+\n)*?Version: (\S+)$", text, re.MULTILINE)
                if kind == "dpkg"
                else [
                    (n[1], v[1])
                    for s in text.split("\n\n")
                    if (n := re.search(r"^P:(\S+)$", s, re.MULTILINE))
                    and (v := re.search(r"^V:(\S+)$", s, re.MULTILINE))
                ]
            )
            for key in pairs:
                out[key] = min(out.get(key, li), li)
    return out


def _grouped(found: Iterable[lang.Found]) -> Iterable[Row]:
    """One row for each package and version, with every file that it is in."""
    grouped: dict[tuple[str, str, str], Row] = {}
    for f in found:
        at = f"{f.path}!{f.inside}" if f.inside else f.path
        one = grouped.setdefault((f.ecosystem, f.name, f.version), Row(f.ecosystem, f.name, f.version, f.purl))
        one.paths.append(at)
        one.layer = min(one.layer or f.layer, f.layer)
    return grouped.values()


def _name_jars(image: Image, data: osv.Data) -> None:
    """The jars without Maven coordinates that are known all the same, and are no longer told as unknown."""
    held = image.languages
    if not any(held.clues.values()):
        return
    libraries = jars.Libraries(data.java())
    found: list[lang.Found] = []
    for path, clues in sorted(held.clues.items()):
        named = [(c, libraries.of(c)) for c in clues if c]
        layer = image.fs.layer_of.get(path, 0)
        found += [lang.Found("maven", n, c.version, path, layer, c.inside) for c, n in named if n]
        if sum(bool(n) for _, n in named) == len(clues):  # every one in it
            held.unnamed.pop(path, None)
    if not found:
        return
    for row in _grouped(found):
        same = next((r for r in image.rows if (r.kind, r.name, r.version) == (row.kind, row.name, row.version)), None)
        if same is None:
            image.rows.append(row)
        else:
            same.paths += row.paths
            same.layer = min(same.layer, row.layer)
    image.notes.append(
        f"{len(found)} jars have no Maven coordinates, and are known by what they say of themselves: "
        + _brief(sorted({f.name for f in found}))
    )


def _of_others(image: Image, data: osv.Data) -> set[str]:
    """The files of packages that no advisory of the distribution speaks of. A vendor's own package looks like the
    distribution's in the records, and nobody there looks after the jars and modules that it brings."""
    owned = image.languages.owned
    known = {by: data.speaks_of(image.kind, by) for by in set(owned.values())}
    return {path for path, by in owned.items() if not known[by]}


_SCRIPT = re.compile(r"var/lib/dpkg/info/([a-z0-9][a-z0-9+.-]+?)(?::[a-z0-9-]+)?\.(?:pre|post)(?:inst|rm)\Z")


def read(fs: oci.ImageFiles, label: str) -> Image:
    system = contents._os(fs)
    if system.get("ID") in {"redhat"}:
        system["ID"] = "rhel"
    out = Image(fs, label, system)
    said = contents._Report()
    contents._judge_records(fs, system, said)
    held = inventory.read(fs)
    if held is not None:
        out.kind = _KIND[held.kind]
        first = _since(fs, held.kind) if held.kind != "rpm" else {}
        where = {"dpkg": (contents._DPKG,), "apk": contents._APK, "rpm": contents._RPM}[held.kind]
        last = max((fs.layer_of.get(at, 0) for p in where if (at := fs.resolve(p))), default=0)
        spaces = {"apk": system.get("ID", "alpine"), "deb": system.get("ID", "debian")}
        space = spaces.get(out.kind, {"rhel": "redhat"}.get(system.get("ID", ""), system.get("ID", "")))
        files_of: dict[inventory.Package, list[str]] = {}
        for path, whose in held.recorded.items():
            for p in whose:
                if _HEADERS.fullmatch(p.name):
                    files_of.setdefault(p, []).append(path)
        for p in held.packages:
            version = rpmver.normalise(p.version) if out.kind == "rpm" else p.version
            epoch, colon, rest = version.partition(":") if out.kind == "rpm" else ("", "", version)
            query = [f"arch={quote(p.arch)}"] if p.arch else []
            query += [f"distro={quote(system.get('ID', ''))}-{quote(system.get('VERSION_ID', ''))}"] if system else []
            query += [f"epoch={epoch}"] if colon else []
            made = f"{p.source}@{p.built}" if p.built and out.kind == "deb" else p.source
            query += [f"upstream={quote(made)}"] if p.source and made != p.name else []
            purl = f"pkg:{out.kind}/{quote(space)}/{quote(p.name)}@{quote(rest if colon else version, safe='+~')}"
            at_layer = first.get((p.name, p.version), last)
            row = Row(
                out.kind, p.name, version, "?".join([purl, "&".join(query)] if query else [purl]), p.source or p.name
            )
            row.arch, row.layer, row.built = p.arch, at_layer, p.built
            row.headers = _HEADERS.fullmatch(p.name) is not None and _only_headers(
                p.name, row.source, files_of.get(p, ())
            )
            out.rows.append(row)
    owners = held.owner if held else None
    by_name = {p.name: p for p in held.packages} if held is not None and held.kind == "dpkg" else {}

    def owner(path: str) -> str:
        by = owners.get(path) if owners else None
        if by is None and (m := _SCRIPT.fullmatch(path)):
            # dpkg keeps what a package runs when it is installed beside its records, and Debian 11's bash has a
            # compiled one. No package lists it, and it is that package's all the same (G734).
            by = by_name.get(m[1])
        return (by.source or by.name) if by else ""

    out.languages = lang.collect(fs, owner)
    out.rows += _grouped(f for f in out.languages.packages if f.path not in out.languages.owned)
    # A program from nowhere but Go modules is what an image without a system is made of, and it says what it holds.
    whole = bool(out.languages.packages) and not system and held is None
    out.gaps += [f["title"] + ": " + f["detail"] for f in said.findings]
    out.gaps += [u["what"] for u in said.unsettled if not (whole and u["key"] == "no-system")]
    if owners is None and held is not None:
        out.gaps.append(
            "the package records do not say which files are theirs, so a language's package may be the system's own"
        )
    out.gaps += [f"not read: {x}" for x in fs.not_read]
    support = contents._Report()
    contents._judge_support(system, None, support, datetime.now(UTC).date())
    # What is found in it since then is in no list, so what is listed is not all there is.
    out.gaps += [f"{f['title']}. {f['detail']}" for f in support.findings]
    return out


# -- asking the data ---------------------------------------------------------------------------------------------------


@dataclass
class Hit:
    row: Row
    advisories: list[osv.Advisory]
    fix: str
    cve: str
    severity: str
    score: float | None
    exploited: bool = False
    rated: str = ""  # the advisory of somebody else that the severity is from

    @property
    def id(self) -> str:
        return self.cve or self.advisories[0].id

    @property
    def headers(self) -> bool:
        """Of the Linux kernel, and told for a package that has only its header files. The kernel that runs is the
        node's, and nothing of it is in the image."""
        return self.row.headers


_HEADERS = re.compile(
    r"linux-libc-dev(?:-[a-z0-9]+-cross)?|linux-headers(?:-[\w.+-]+)?|kernel(?:-uek|-rt|-64k)?-headers"
)
_KERNELS = {"linux", "kernel", "linux-headers", "kernel-headers", "linux-glibc-devel", "linux-kernel-headers"}
_ONLY = ("usr/include/", "usr/src/", "usr/share/doc/", "usr/share/man/", "usr/share/lintian/", "lib/modules/",
         "usr/lib/modules/", "usr/lib/linux/")  # fmt: skip


def _only_headers(name: str, source: str, files: Iterable[str]) -> bool:
    """By its name, by who made it, and by every file it has: a program in it is a program."""
    held = [f.strip("/") for f in files]
    return (
        _HEADERS.fullmatch(name) is not None
        and source in _KERNELS
        and any(f.startswith(_ONLY) for f in held)
        and not [f for f in held if f and not f.startswith(_ONLY) and not any(o.startswith(f"{f}/") for o in _ONLY)]
        and not [f for f in held if f.endswith((".ko", ".ko.xz", ".ko.zst", ".so")) or "/vmlinu" in f]
    )


_EL = re.compile(r"\.el(\d+)(?:_(\d+))?")


def _same_minor(ours: str, theirs: str) -> bool:
    a, b = _EL.search(ours), _EL.search(theirs)
    return bool(a and b and a.groups() == b.groups())


def _applies(row: Row, adv: osv.Advisory) -> bool:
    """Whether an advisory that was found under the name of the source is about this binary package."""
    return not adv.binaries or row.name in adv.binaries or row.name == row.source


def _counted(row: Row, adv: osv.Advisory, own: bool) -> str:
    """The version of ours that an advisory counts by: the package's where it names the package, else the source's.

    An rpm does not say the epoch of its source: it is taken for the one that the advisory has, as httpd has none and
    its mod_ssl has 1. A fix without an epoch says nothing of it, and does not say that ours is newer.
    """
    if row.kind != "rpm":
        return row.version if own or not row.built else row.built
    told = [v for r in adv.ranges for e in r["events"] for v in e.values() if isinstance(v, str) and ":" in v]
    epoch = told[0].partition(":")[0] if told else ""
    if own or not row.built:
        return row.version if told else row.version.rpartition(":")[2]
    return rpmver.normalise(f"{epoch or 0}:{row.built}")


def ask(row: Row, data: osv.Data, ecos: Sequence[str], longer: Sequence[str] = ()) -> tuple[list[Hit], list[str]]:
    found: dict[str, list[tuple[osv.Advisory, str]]] = {}
    unsure: list[str] = []

    def about(where: Sequence[str]) -> Iterator[tuple[osv.Advisory, str]]:
        other = bool(row.source) and osv.plain(row.kind, row.source) != osv.plain(row.kind, row.name)
        if row.kind == "deb":
            # Debian and Ubuntu name sources. One that is called as our package and is not its source is another one.
            for a in data.about(row.kind, [row.source or row.name], where):
                yield a, row.built or row.version
            return
        named = list(data.about(row.kind, [row.name], where))
        yield from ((a, _counted(row, a, True)) for a in named)
        if other:
            # One that names both says of each what it has to say.
            mine = {(a.id, a.ecosystem) for a in named}
            others = (a for a in data.about(row.kind, [row.source], where) if (a.id, a.ecosystem) not in mine)
            yield from ((a, _counted(row, a, False)) for a in others)

    modular = ".module" in row.version
    held_by: set[str] = set()
    if longer:  # a release that is supported for longer has builds of its own with the same fixes
        for a, ours in about(longer):
            fixes = [e["fixed"] for r in a.ranges for e in r["events"] if isinstance(e.get("fixed"), str)]
            if any(_same_minor(ours, f) and (order("rpm", ours, f) or 0) >= 0 for f in fixes):
                held_by |= {a.id, *a.cves}
    clean: set[str] = set()
    for a, ours in about(ecos):
        if not _applies(row, a):
            continue
        fixes = [e["fixed"] for r in a.ranges for e in r["events"] if isinstance(e.get("fixed"), str)]
        if row.kind == "rpm" and fixes and all((".module" in f) != modular for f in fixes):
            continue  # a build of a module and one outside of it count apart
        inside, fix = speaks(row.kind, ours, a)
        keys = a.cves or (a.id,)
        if row.kind == "rpm" and any(_same_minor(ours, f) and (order("rpm", ours, f) or 0) >= 0 for f in fixes):
            clean |= set(keys)
        if inside is None:
            unsure.append(f"{row.name} {row.version}: {a.id} does not say it in a way this can compare")
        elif inside:
            for key in keys:
                found.setdefault(key, []).append((a, fix))
    out = []
    for key, rows in found.items():
        if key in held_by or key in clean:
            continue
        best = [a for a, _ in rows]
        fixes = [f for _, f in rows if f]
        fix = min(fixes, key=_sorted(row.kind), default="")
        severity = osv.worst(a.severity for a in best)
        cve = key if key.startswith("CVE-") else ""
        out.append(Hit(row, best, fix, cve, severity, max((a.score or 0 for a in best), default=0) or None))
    return _once(out), unsure


def _once(hits: list[Hit]) -> list[Hit]:
    """One hole told by several advisories, some of which name no CVE, is one."""
    named = {i for h in hits if h.cve for a in h.advisories for i in (a.id, *a.aliases)}
    out: list[Hit] = []
    seen: set[str] = set()
    one: dict[str, Hit] = {}
    for h in hits:
        if h.id in one:
            same = one[h.id]
            same.advisories += [a for a in h.advisories if a not in same.advisories]
            same.severity = osv.worst((same.severity, h.severity))
            same.score = max(same.score or 0, h.score or 0) or None
        else:
            one[h.id] = h
    hits = list(one.values())
    for h in sorted(hits, key=lambda h: (not h.cve, h.id)):
        ids = {i for a in h.advisories for i in (a.id, *a.aliases)}
        if not h.cve and (ids & named or ids & seen):
            continue
        seen |= ids if not h.cve else set()
        out.append(h)
    return out


_NAME = re.compile(r"\w+(?:\.\w+)?\Z")


def _spelled(package: str, function: str) -> list[str]:
    """The ways to read how a record writes a function: Framer.ReadFrame, (*Framer).ReadFrame, http2.ConfigureServer(),
    with the whole path in front. None of them when it is no name."""
    text = re.sub(r"\(\s*\*?\s*(\w+)\s*\)", r"\1", function.strip().removesuffix("()")).replace("::", ".").lstrip("*")
    text = text.rpartition("/")[2]
    ways = [text]
    if text.startswith(f"{package.rpartition('/')[2]}."):
        ways.append(text.partition(".")[2])
    return [w for w in ways if _NAME.match(w)]


def reached(held: lang.Languages, paths: Iterable[str], package: str, functions: Sequence[str]) -> bool:
    """Whether one of the Go programs holds the package, and one of the functions where they are named."""
    package = package.rstrip("/")
    low = osv.plain("golang", package)
    ways = [_spelled(package, f) for f in functions]
    # A name that cannot be read can be any function.
    names = [w for way in ways for w in way] if all(ways) else []
    for path in paths:
        packages, calls = held.holds.get(path), held.calls.get(path)
        if packages is None:
            return True
        if any(osv.plain("golang", x) == low for x in packages) and (
            not names or calls is None or any(lang.mark(package, f) in calls for f in names)
        ):
            return True
    return False


def _go(row: Row, hits: list[Hit], data: osv.Data, held_by: lang.Languages) -> tuple[list[Hit], int, list[str]]:
    """What of a Go module's holes is in the programs: a module is named whole, and a program holds the packages of it
    that it uses. The names of its functions say which. Returns the hits, how many are in code that no program holds,
    and what cannot be told."""
    tables = [held_by.holds.get(p) for p in row.paths]
    known = [t for t in tables if t is not None]
    held = {osv.plain("golang", x) for t in known for x in t}
    whole = len(known) == len(tables)
    kept, absent = [], 0
    for h in hits:
        named = [i for a in h.advisories for i in a.imports] if all(a.imports for a in h.advisories) else []
        if named and whole and not any(reached(held_by, row.paths, i, f) for i, f in named):
            absent += 1
        else:
            kept.append(h)
    unsure = []
    if row.name != "stdlib":
        low = osv.plain("golang", row.name)
        for name in data.inside(row.name):
            if re.match(r"v\d+(?:/|\Z)", name[len(low) + 1 :]):
                continue  # another major version, which is another module
            for a in data.about("golang", [name], ["Go"]):
                if speaks("golang", row.version, a)[0] is not True:
                    continue
                if not whole:
                    what = f"{a.id} is about {name}, and whether a program holds it is not known"
                    unsure.append(f"{row.name} {row.version}: {what}")
                elif name in held:
                    fix = speaks("golang", row.version, a)[1]
                    kept.append(Hit(row, [a], fix, a.cves[0] if a.cves else "", a.severity, a.score))
                else:
                    absent += 1
    return _once(kept), absent, unsure


# -- the scan ----------------------------------------------------------------------------------------------------------


@contextlib.contextmanager
def layout(path: Path) -> Iterator[Path]:
    """The OCI layout at a path, or in the archive that `docker save` (25 and later) or `skopeo copy` writes."""
    if path.is_dir():
        yield path
        return
    if not path.is_file():
        raise ScanError(f"{path}: no such file or folder")
    wanted = re.compile(r"(?:\./)?(oci-layout|index\.json|blobs/sha256/[0-9a-f]{64})\Z")
    with tempfile.TemporaryDirectory(prefix="kube-noob-") as tmp:
        left = MAX_TAR
        try:
            with tarfile.open(path) as tar:
                for m in tar:
                    name = wanted.match(m.name)
                    if not name or not m.isfile():
                        continue
                    left -= m.size
                    if left < 0:
                        raise ScanError(f"{path.name}: larger than can be read")
                    body = tar.extractfile(m)
                    target = Path(tmp, name[1])
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("wb") as f:
                        while body is not None and (piece := body.read(1 << 20)):
                            f.write(piece)
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise ScanError(f"{path.name}: not an archive that can be read: {str(exc)[:100]}") from exc
        if not Path(tmp, "index.json").is_file():
            raise ScanError(
                f"{path.name}: holds no OCI layout. Write one with `skopeo copy docker-daemon:NAME:TAG oci:FOLDER` or "
                "`podman save --format oci-archive`"
            )
        yield Path(tmp)


@dataclass
class Result:
    image: Image
    hits: list[Hit]
    gaps: list[str]
    accepted: list[str]
    config: Obj
    manifest: Obj
    #: Of the gaps, those about files that do not say what they are made of. The system's packages are all known.
    unnamed: list[str] = field(default_factory=list)


def _brief(rows: list[str], most: int = 5) -> str:
    return ", ".join(rows[:most]) + (f" and {len(rows) - most} more" if len(rows) > most else "")


def judge(
    image: Image,
    data: osv.Data,
    now: datetime,
    max_age: timedelta,
    accept: Sequence[str] = (),
    kev: Kev | None = None,
) -> Result:
    gaps = list(image.gaps)
    accepted: list[str] = []
    ecos, looked = ecosystems(image.system, data.ecosystems)
    longer: list[str] = []
    major = image.system.get("VERSION_ID", "").split(".")[0]
    if image.system.get("ID") == "rhel":
        shape = re.compile(rf"Red Hat:rhel_(?:eus|e4s|aus|tus|els)(?:_long_life)?:{re.escape(major)}(?:\.\d+)?(?::|\Z)")
        longer = [e for e in data.ecosystems if shape.match(e)]
    asked: set[str] = set()
    if image.kind:
        name = image.system.get("PRETTY_NAME") or image.system.get("ID") or "this system"
        if not ecos:
            gaps.append(f"the data hold no advisories for {name}" + (f" (looked for {looked})" if looked else ""))
        else:
            asked |= {e.partition(":")[0] for e in ecos}
            image.notes += [
                f"the advisories of {b} come with a fix, so a hole that {b} has not fixed is in none of them"
                for b in sorted(asked & osv.FIXED_ONLY)
            ]
    _name_jars(image, data)
    others = _of_others(image, data)
    if others:
        image.rows += _grouped(f for f in image.languages.packages if f.path in others)
    left = sum(f.path in image.languages.owned and f.path not in others for f in image.languages.packages)
    if left:
        image.notes.append(f"{left} packages of a language are in files of the system's packages, and judged as those")
    std = any(r.name == "stdlib" and r.kind == "golang" for r in image.rows)
    if std and "Go" in data.ecosystems and not data.speaks_of("golang", "stdlib"):
        gaps.append(
            "the data hold no advisories for Go's standard library, which GitHub's do not have. Go's own are in "
            "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip"
        )
    kinds = {r.kind for r in image.rows} - {"deb", "rpm", "apk"}
    for kind in sorted(kinds):
        if _NEEDS[kind] in data.ecosystems:
            asked.add(_NEEDS[kind])
        else:
            n = sum(r.kind == kind for r in image.rows)
            gaps.append(f"the data hold no advisories for {_NEEDS[kind]}, and {n} packages of the image are from there")
    for base in sorted(asked):
        at = coverage.moment(data.newest.get(base))
        if at is None or now - at > max_age:
            days = f"{(now - at).days} days old" if at else "of no known age"
            gaps.append(f"the newest advisory for {base} in the data is {days}: what was found since is not in there")
    if data.unread:
        gaps.append(f"{data.unread} files could not be read when the data were made")
    hits: list[Hit] = []
    unsure: list[str] = []
    absent = 0
    for row in image.rows:
        if row.kind == image.kind:
            if not ecos:
                continue
            got, open_ = ask(row, data, ecos, longer)
        elif _NEEDS[row.kind] in data.ecosystems:
            got, open_ = ask(row, data, [_NEEDS[row.kind]])
            if row.kind == "golang":
                got, gone, more = _go(row, got, data, image.languages)
                absent += gone
                open_ += more
        else:
            continue
        hits += got
        unsure += open_
    other = data.rated(h.cve for h in hits if h.severity == "unknown" and h.cve)
    for h in hits:
        if h.severity == "unknown" and h.cve in other:
            h.severity, h.score, h.rated = other[h.cve]
    if borrowed := sum(bool(h.rated) for h in hits):
        image.notes.append(
            f"{borrowed} have no severity from who made the package: theirs is the highest that another advisory "
            "gives the same CVE, and is named beside it"
        )
    if absent:
        image.notes.append(
            f"{absent} advisories are left out: they are about Go packages or functions that no program here holds, "
            "going by the names of its functions"
        )
    for h in hits:
        entry = kev.get(h.cve) if kev and h.cve else None
        h.exploited = entry is not None

    def taken(path: str) -> bool:
        ok = any(fnmatch.fnmatchcase(path, a.lstrip("/")) for a in accept)
        if ok:
            accepted.append(path)
        return ok

    before = len(gaps)
    by_what: dict[str, list[str]] = {}
    for path, what in sorted(image.languages.unnamed.items()):
        if not taken(path):
            by_what.setdefault(re.sub(r" \(.*", "", what), []).append(f"/{path}")
    for what, paths in sorted(by_what.items()):
        why = " of no package, which does not say what it is made of" if what in {"a program", "a library"} else ""
        gaps.append(f"{what}{why}: {_brief(paths)}")
    for path, names in sorted(image.languages.versionless.items()):
        if path in image.languages.owned and path not in others:
            continue
        spoken = [n for n in names if data.speaks_of("golang", n)]
        if spoken and not taken(path):
            gaps.append(
                f"/{path} was built from a folder, so {_brief(spoken, 3)} in it has no version, and there are "
                "advisories about it"
            )
    unnamed = gaps[before:]
    broken = [f"/{p} ({what})" for p, what in sorted(image.languages.broken.items()) if not taken(p)]
    if broken:
        gaps.append(f"could not be read: {_brief(broken)}")
    if unsure:
        gaps.append(f"{len(unsure)} answers are open: {'; '.join(unsure[:5])}" + ("; ..." if len(unsure) > 5 else ""))
    hits.sort(key=lambda h: (not h.exploited, -SEVERITY_RANK[h.severity], h.row.name, h.id))
    return Result(image, hits, list(dict.fromkeys(gaps)), accepted, {}, {}, unnamed)


def scan(
    path: Path,
    data: osv.Data,
    *,
    name: str = "",
    platform: str | None = None,
    now: datetime | None = None,
    max_age: timedelta = timedelta(days=7),
    accept: Sequence[str] = (),
    kev: Kev | None = None,
) -> list[Result]:
    out = []
    with layout(path) as root:
        trace = {contents._DPKG, *contents._APK}
        for fs in oci.each(root, keep=_keep, platform=platform, absent=[], trace=trace.__contains__):
            label = name or fs.annotations.get("io.containerd.image.name") or path.name
            result = judge(read(fs, label), data, now or datetime.now(UTC), max_age, accept, kev)
            with contextlib.suppress(oci.LayoutError):
                result.manifest = oci._json(oci._small_blob(root, fs.manifest), "manifest")
                config = result.manifest.get("config")
                digest = config.get("digest") if isinstance(config, dict) else None
                result.config = {**oci._json(oci._small_blob(root, digest), "image config"), "digest": digest}
            fs.kept, fs.was = {}, {}
            out.append(result)
    if not out:
        raise ScanError(f"{path}: holds no image for {platform or 'Linux'}")
    return out


# -- what is written ---------------------------------------------------------------------------------------------------


def _layer(result: Result, li: int) -> Obj:
    layers = result.manifest.get("layers")
    digest = ""
    if isinstance(layers, list) and 0 < li <= len(layers) and isinstance(layers[li - 1], dict):
        digest = str(layers[li - 1].get("digest") or "")
    diffs = result.image.fs.diff_ids
    held = {"Digest": digest, "DiffID": diffs[li - 1] if 0 < li <= len(diffs) else ""}
    return {k: v for k, v in held.items() if v}


def trivy(result: Result, made: datetime) -> Obj:
    """The scan as Trivy writes one (schema 2), with what was not determined beside it under a name of its own."""
    image = result.image
    fs = image.fs
    name, _, _tag = image.label.partition("@")
    os_ = {"rhel": "redhat"}.get(image.system.get("ID", ""), image.system.get("ID", ""))
    config = {k: v for k, v in result.config.items() if k in {"architecture", "os", "created", "history", "rootfs"}}
    meta: Obj = {
        "ImageID": result.config.get("digest") or "",
        "DiffIDs": list(fs.diff_ids),
        "RepoTags": [name] if ":" in name.rpartition("/")[2] else [],
        # A pod can name the image or the list of its platforms, and both are this image.
        "RepoDigests": sorted(
            f"{re.sub(r':[^:/]+$', '', name)}@{d}" for d in fs.digests - {result.config.get("digest")}
        ),
        "ImageConfig": config,
    }
    if os_:
        meta["OS"] = {"Family": os_, "Name": image.system.get("VERSION_ID", "")}
    by: dict[str, list[Hit]] = {}
    for h in result.hits:
        by.setdefault(h.row.kind, []).append(h)
    results = []
    for kind in sorted({r.kind for r in image.rows}, key=lambda k: (k != image.kind, k)):
        rows = [r for r in image.rows if r.kind == kind]
        target, type_ = (
            (f"{image.label} ({os_} {image.system.get('VERSION_ID', '')})", os_) if kind == image.kind else _TRIVY[kind]
        )
        held: Obj = {"Target": target, "Class": "os-pkgs" if kind == image.kind else "lang-pkgs", "Type": type_}
        held["Packages"] = [
            {
                "Name": r.name,
                "Identifier": {"PURL": r.purl},
                "Version": r.version,
                **({"Arch": r.arch} if r.arch else {}),
                **({"SrcName": r.source} if r.source else {}),
                **({"SrcVersion": r.built} if r.built else {}),
                **({"FilePath": r.paths[0]} if r.paths else {}),
                "Layer": _layer(result, r.layer),
            }
            for r in rows
        ]
        held["Vulnerabilities"] = [_hit(result, h) for h in by.get(kind, [])]
        results.append(held)
    return {
        "SchemaVersion": 2,
        "CreatedAt": made.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ArtifactName": image.label,
        "ArtifactType": "container_image",
        "Metadata": meta,
        "Results": results,
        "KubeNoob": {
            "scanner": "kube-noob vuln scan",
            "notDetermined": result.gaps,
            "unnamed": result.unnamed,
            "kernelHeaders": sorted({r.name for r in image.rows if r.headers}),
            "accepted": result.accepted,
        },
    }


def _hit(result: Result, h: Hit) -> Obj:
    first = h.advisories[0]
    score = {"CVSS": {"ghsa": {"V3Score": h.score}}} if h.score else {}
    return {
        "VulnerabilityID": h.id,
        "VendorIDs": sorted({a.id for a in h.advisories} - {h.id}),
        "PkgName": h.row.name,
        "PkgIdentifier": {"PURL": h.row.purl},
        "InstalledVersion": h.row.version,
        **({"PkgPath": h.row.paths[0]} if h.row.paths else {}),
        **({"FixedVersion": h.fix, "Status": "fixed"} if h.fix else {"Status": "affected"}),
        "Severity": {"negligible": "LOW"}.get(h.severity, h.severity.upper()),
        "Title": first.title,
        "Layer": _layer(result, h.row.layer),
        "SeveritySource": "ghsa",
        **score,
    }


def over(h: Hit, fail_on: str) -> bool:
    """Whether a hole makes the scan exit 1. One that nobody rated is not a low one."""
    return (
        fail_on != "never"
        and not h.headers
        and (h.exploited or SEVERITY_RANK[h.severity] >= SEVERITY_RANK[fail_on] or h.severity == "unknown")
    )


def report(results: Sequence[Result], data: osv.Data, fail_on: str = "high") -> Obj:

    images = []
    for r in results:
        live = [h for h in r.hits if not h.headers]
        count = {s: sum(h.severity == s for h in live) for s in SEVERITY_RANK}
        images.append(
            {
                "image": r.image.label,
                "digest": r.image.fs.manifest,
                "platform": r.image.fs.platform,
                "system": r.image.system.get("PRETTY_NAME", ""),
                "packages": len(r.image.rows),
                "bySystem": sum(x.kind == r.image.kind for x in r.image.rows),
                "count": {k: v for k, v in count.items() if v},
                "exploited": sum(h.exploited for h in live),
                "fixable": sum(bool(h.fix) for h in live),
                "kernelHeaders": len(r.hits) - len(live),
                "over": sum(over(h, fail_on) for h in r.hits),
                "findings": [_said(h) for h in r.hits],
                "notDetermined": r.gaps,
                "accepted": r.accepted,
                "notes": r.image.notes,
            }
        )
    return {
        "command": "vuln scan",
        "failOn": fail_on,
        "data": {"ecosystems": len(data.ecosystems), "newest": max(data.newest.values(), default="")},
        "images": images,
        "limits": LIMITS,
    }


def _said(h: Hit) -> Obj:
    return {
        "id": h.id,
        "advisories": [a.id for a in h.advisories],
        "severity": h.severity,
        "severityFrom": h.rated or None,
        "score": h.score,
        "exploited": h.exploited,
        "package": h.row.name,
        "installed": h.row.version,
        "kind": h.row.kind,
        "fixedIn": h.fix or None,
        "layer": h.row.layer,
        "where": h.row.paths[:10],
        "title": h.advisories[0].title,
        "kernelHeaders": h.headers,
    }


def exit_code(r: Obj) -> int:
    if any(i["over"] for i in r["images"]):
        return 1
    return 5 if any(i["notDetermined"] for i in r["images"]) else 0


def text(r: Obj, most: int = 20) -> str:
    out: list[str] = []
    for i in r["images"]:
        count = ", ".join(f"{n} {s}" for s, n in i["count"].items()) or "none known"
        place = f" ({i['platform']})" if i["platform"] else ""
        rows = [f for f in i["findings"] if not f["kernelHeaders"]]
        out.append(f"{i['image']}{place}: {len(rows)} vulnerabilities in {i['packages']} packages: {count}")
        if aside := i["kernelHeaders"]:
            what = ", ".join(sorted({f["package"] for f in i["findings"] if f["kernelHeaders"]}))
            out.append(f"  and {aside} of the Linux kernel, told for {what}, which has only its header files. No "
                       "kernel runs from an image, so they do not count for --fail-on")  # fmt: skip
        if rows:
            out.append(f"  {i['fixable']} have a fix, {i['exploited']} are used in attacks")
        for f in rows[:most]:
            fix = f"fixed in {f['fixedIn']}" if f["fixedIn"] else "no fix"
            use = ", used in attacks" if f["exploited"] else ""
            at = f", /{f['where'][0]}" if f["where"] else ""
            rated = f"{f['severity']} by {f['severityFrom']}" if f["severityFrom"] else f["severity"]
            out.append(f"  {rated}: {f['id']} {f['package']} {f['installed']}, {fix}{use} (layer {f['layer']}{at})")
        if len(rows) > most:
            out.append(f"  and {len(rows) - most} more, which -o or --format json has")
        out += [f"  not determined: {g}" for g in i["notDetermined"]]
        out += [f"  note: {n}" for n in i["notes"]]
        if i["accepted"]:
            out.append(f"  accepted by you without a look: {_brief(['/' + p for p in i['accepted']])}")
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("  " if x.startswith("  ") else "") + sanitize.one_line(x) for x in out)

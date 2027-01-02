"""The packages of an image, with their versions and files, and which of two versions is newer (G657).

`contents` asks whether the records are there and whole. This reads what they say: dpkg (``var/lib/dpkg/status`` with
the lists beside it, or distroless's ``status.d``), apk (``lib/apk/db/installed``) and rpm's database.

Three systems compare versions in three ways. rpm's is `vuln.rpmver`. dpkg's is written after deb-version(7), and
apk's after the version format its manual gives, apk-package(5). The tests in CI ask ``dpkg`` and ``apk`` themselves.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Any

from kube_noob.build import contents, oci, rpmdb
from kube_noob.vuln import rpmver


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    arch: str = ""
    source: str = ""
    #: The version of the source, where the records say that it is another one: bsdutils 1:2.38.1-5 is made from
    #: util-linux 2.38.1-5, and what is said of util-linux counts from there. With rpm it has no epoch.
    built: str = ""


@dataclass
class Inventory:
    kind: str  # dpkg | apk | rpm
    packages: list[Package]
    #: Each file of a package that the records name -> that package. None when the records name no files.
    owner: dict[str, Package] | None
    #: The packages of dpkg whose files are named nowhere: each has a list, an empty package too
    silent: list[str] = field(default_factory=list)
    #: Each file as the records name it -> its packages, which may be several. The folder may be a link in the image,
    #: and another one later.
    recorded: dict[str, frozenset[Package]] = field(default_factory=dict)

    def named(self) -> dict[tuple[str, str], list[Package]]:
        """By name and architecture. Several versions of one package may be installed beside each other with rpm."""
        out: dict[tuple[str, str], list[Package]] = {}
        for p in self.packages:
            out.setdefault((p.name, p.arch), []).append(p)
        return out


def read(fs: oci.ImageFiles) -> Inventory | None:
    """What the package records of an image say, None when there are none this can read."""
    family = contents._family(contents._os(fs))
    readers = {"dpkg": _dpkg, "apk": _apk, "rpm": _rpm}
    if family:
        return readers[family](fs)
    return next((held for r in readers.values() if (held := r(fs)) and held.packages), None)


def _fields(stanza: str) -> dict[str, str]:
    held: dict[str, str] = {}
    for line in stanza.splitlines():
        key, colon, value = line.partition(":")
        if colon and not line.startswith((" ", "\t")):
            held.setdefault(key.lower(), value.strip())
    return held


def _source(field_: str) -> tuple[str, str]:
    """``util-linux (2.38.1-5)``: the source, and its version where it is not the package's own."""
    name, _, rest = field_.partition(" ")
    return name, rest.strip().removeprefix("(").removesuffix(")").strip()


def _owners(
    fs: oci.ImageFiles, rows: Iterator[tuple[Package, list[str]]] | list[tuple[Package, list[str]]]
) -> dict[str, Package]:
    out: dict[str, Package] = {}
    folders: dict[str, str | None] = {}
    for package, paths in rows:
        for p in paths:
            folder, _, name = p.strip("/").rpartition("/")
            if folder not in folders:
                folders[folder] = fs.resolve(folder)
            at = folders[folder]
            if at is not None and name and name != ".":
                out[f"{at}/{name}".lstrip("/")] = package
    return out


def _recorded(rows: list[tuple[Package, list[str]]]) -> dict[str, frozenset[Package]]:
    out: dict[str, frozenset[Package]] = {}
    for p, paths in rows:
        one = frozenset({p})
        for x in paths:
            if (at := x.strip("/")) not in ("", "."):
                out[at] = out[at] | one if at in out else one
    return out


def _dpkg(fs: oci.ImageFiles) -> Inventory | None:
    status = contents._read(fs, contents._DPKG)
    parts = sorted(p for p in fs.kept if p.startswith(contents._DPKG_D) and p in fs.files)
    if status is None and not parts:
        return None
    rows: list[tuple[Package, list[str]]] = []
    for stanza in (status or "").split("\n\n"):
        f = _fields(stanza)
        if f.get("package") and f.get("status", "").split()[-1:] == ["installed"]:
            one = Package(f["package"], f.get("version", ""), f.get("architecture", ""), *_source(f.get("source", "")))
            names = (one.name, f"{one.name}:{one.arch}")
            held = [contents._read(fs, f"{contents._DPKG_LISTS}{n}.list") or "" for n in names]
            rows.append((one, "\n".join(held).split("\n")))
    for p in parts:
        if p.endswith(".md5sums"):
            continue
        f = _fields(fs.kept[p].decode("utf-8", "replace"))
        if f.get("package"):
            sums = fs.kept.get(f"{p}.md5sums", b"") if f"{p}.md5sums" in fs.files else b""
            files = [line.partition("  ")[2] for line in sums.decode("utf-8", "replace").splitlines()]
            source = _source(f.get("source", ""))
            rows.append((Package(f["package"], f.get("version", ""), f.get("architecture", ""), *source), files))
    # A diversion is three lines: the path, where the file of every other package goes in its place, and who asked.
    moved = (contents._read(fs, contents._DIVERSIONS) or "").splitlines()
    away = {a: (b, c) for a, b, c in zip(moved[::3], moved[1::3], moved[2::3], strict=False)}
    if away:
        rows = [(p, [away[f][0] if f in away and away[f][1] != p.name else f for f in files]) for p, files in rows]
    silent = sorted({p.name for p, files in rows if not any(files)})
    named = [r for r in rows if any(r[1])]
    return Inventory("dpkg", [p for p, _ in rows], _owners(fs, named) if named else None, silent, _recorded(rows))


def _apk(fs: oci.ImageFiles) -> Inventory | None:
    text = next((t for p in contents._APK if (t := contents._read(fs, p)) is not None), None)
    if text is None:
        return None
    rows: list[tuple[Package, list[str]]] = []
    for stanza in text.split("\n\n"):
        held: dict[str, str] = {}
        files, folder = [], ""
        for line in stanza.splitlines():
            key, value = line[:2], line[2:]
            if key == "F:":
                folder = value
            elif key == "R:":
                files.append(f"{folder}/{value}")
            elif len(key) == 2 and key[1] == ":":
                held.setdefault(key, value)
        if held.get("P:"):
            rows.append((Package(held["P:"], held.get("V:", ""), held.get("A:", ""), held.get("o:", "")), files))
    return Inventory("apk", [p for p, _ in rows], _owners(fs, rows), [], _recorded(rows))


def _rpm(fs: oci.ImageFiles) -> Inventory | None:
    for p in contents._RPM:
        held = contents._bytes(fs, p)
        if held is None or not rpmdb.known(held) or contents._bytes_size(fs, f"{p}-wal"):
            continue
        headers = rpmdb.headers(held)
        if headers is None:
            return None
        rows = []
        for h in headers:
            if h.name == "gpg-pubkey":  # a key, which rpm keeps as if it were a package
                continue
            version = f"{h.version}-{h.release}"
            made = re.fullmatch(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm", h.source)
            source, built = (made[1], made[2]) if made else (h.source, "")
            one = Package(h.name, f"{h.epoch}:{version}" if h.epoch else version, h.arch, source, built)
            rows.append((one, h.files))
        return Inventory("rpm", [p for p, _ in rows], _owners(fs, rows), [], _recorded(rows))
    return None


# -- which version is newer --------------------------------------------------------------------------------------------


def compare(kind: str, a: str, b: str) -> int | None:
    """1 when ``a`` is newer, -1 when ``b`` is, 0 for the same; None when one is no version of this system."""
    if a == b:
        return 0
    try:
        return {"dpkg": _compare_deb, "apk": _compare_apk, "rpm": rpmver.compare_evr}[kind](a, b)
    except ValueError:
        return None


_DEB = re.compile(r"(?:(\d{1,10}):)?([A-Za-z0-9.+~-]*?|(?<=:)[A-Za-z0-9.+:~-]*?)(?:-([A-Za-z0-9.+~]+))?")


def _compare_deb(a: str, b: str) -> int:
    held = []
    for v in (a, b):
        m = _DEB.fullmatch(v) if len(v) <= rpmver.MAX_LEN else None
        if not m or not m[2] or v.endswith("-"):
            raise ValueError(v[:60])
        held.append((int(m[1] or 0), _deb_key(m[2]), _deb_key(m[3] or "0")))
    return (held[0] > held[1]) - (held[0] < held[1])


def _deb_key(part: str) -> tuple[tuple[tuple[int, ...], int], ...]:
    """What is no digit and what is one by turns: ~ before the end, letters before the rest, and numbers by value. The
    end of a text counts as 0, between ~ and the letters."""
    out = []
    for text, number in re.findall(r"([^0-9]*)([0-9]*)", part):
        if text or number:
            order = (*(-1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256 for c in text), 0)
            out.append((order, int(number or 0)))
    return (*out, ((0,), 0))


_APK = re.compile(
    r"(?P<first>\d+)(?P<rest>(?:\.\d+)*)(?P<letter>[a-z]?)"
    r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~(?P<commit>[0-9a-f]+))?(?:-r(?P<build>\d+))?"
)
_EARLIER = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1}
_LATER = {"cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _compare_apk(a: str, b: str) -> int:
    x, y = (_APK.fullmatch(v) if len(v) <= rpmver.MAX_LEN else None for v in (a, b))
    if not x or not y:
        raise ValueError(f"{a[:60]} or {b[:60]}")

    def sign(p: Any, q: Any) -> int:
        return int(p > q) - int(p < q)

    if got := sign(int(x["first"]), int(y["first"])):
        return got
    for p, q in zip_longest(x["rest"].split(".")[1:], y["rest"].split(".")[1:]):
        if p is None or q is None:
            return 1 if q is None else -1
        # A part with a leading zero is compared as text, as a fraction would be.
        if got := sign(p, q) if "0" in (p[0], q[0]) else sign(int(p), int(q)):
            return got
    if got := sign(x["letter"], y["letter"]):
        return got
    ranks = {**_EARLIER, **_LATER}
    for p, q in zip_longest(*(re.findall(r"_([a-z]+)(\d*)", m["suffixes"]) for m in (x, y))):
        if p is None or q is None:  # an _rc comes before the version it leads to, and a _p after it
            return (1 if q is None else -1) * (1 if (p or q)[0] in _LATER else -1)
        if got := sign((ranks[p[0]], int(p[1] or 0)), (ranks[q[0]], int(q[1] or 0))):
            return got
    if got := sign(x["commit"] or "", y["commit"] or ""):
        return got
    return sign(int(x["build"] or -1), int(y["build"] or -1))

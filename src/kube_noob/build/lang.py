"""The packages of programming languages in an image, and the programs nobody can name (G697).

An operating system keeps records of its packages. Everything else is found by the files each language leaves where it
installs: Python's ``METADATA``, the ``package.json`` of a module, the build information Go and cargo-auditable write
into a program, ``pom.properties`` in a jar, a gemspec, Composer's ``installed.json`` and .NET's ``deps.json``.

What matters as much is what could **not** be named: a program that is of no package and says nothing of itself, a jar
without coordinates, a Go program built before Go wrote them down. A scan that is silent about these is what makes an
empty report look clean, so each is told.

The bytes come from an image nobody vouches for. Nothing is run or written out, each file is read up to a bound, and
jars are opened in memory to a fixed depth.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from typing import IO, Any
from urllib.parse import quote, unquote

from kube_noob import sanitize

MAX_TEXT = 4_000_000
MAX_PROGRAM = 512 * 1_048_576  # bytes of one program that are looked through
MAX_JAR = 256 * 1_048_576
MAX_INSIDE = 64 * 1_048_576  # bytes of one jar in a jar
MAX_JARS = 3_000  # jars opened in one file
_DEPTH = 3
_CHUNK = 1 << 20
_GO = b"\xff Go buildinf:"
_EDGE = 16  # bytes that stand around the module list


@dataclass(frozen=True)
class Found:
    """One package of a language."""

    ecosystem: str  # as a purl has it: pypi, npm, golang, cargo, maven, gem, composer, nuget
    name: str
    version: str
    path: str = ""
    layer: int = 0
    #: Where inside of the file: a jar in a jar
    inside: str = ""

    @property
    def purl(self) -> str:
        name = quote(self.name.lower() if self.ecosystem == "pypi" else self.name, safe="/")
        if self.ecosystem == "maven":
            name = "/".join(quote(p, safe="") for p in self.name.split(":", 1))
        return f"pkg:{self.ecosystem}/{name}@{quote(self.version, safe='+')}"


@dataclass(frozen=True)
class Clue:
    """What a jar without Maven coordinates says of itself. Gradle writes none, and neither does Tomcat's build."""

    inside: str
    version: str
    bundle: str  # the symbolic name of its OSGi bundle, which has the group in it
    names: tuple[str, ...]  # what it is called: its file, its title
    group: str
    folders: tuple[str, ...]  # of its classes, two to four deep


@dataclass
class Languages:
    packages: list[Found] = field(default_factory=list)
    #: path -> what it is and why no package can be named for it
    unnamed: dict[str, str] = field(default_factory=dict)
    #: A jar -> of each in it that has no Maven coordinates, itself among them, what it says of itself, if it does
    clues: dict[str, list[Clue | None]] = field(default_factory=dict)
    #: Files that say what they are and could not be read
    broken: dict[str, str] = field(default_factory=dict)
    #: path -> the package of the operating system that its records say it is from. What is in there is the
    #: distribution's to judge, where the distribution knows that package at all.
    owned: dict[str, str] = field(default_factory=dict)
    #: A Go program -> its modules that were built from a folder, itself among them, and so have no version
    versionless: dict[str, list[str]] = field(default_factory=dict)
    #: A Go program -> the packages whose functions it holds, None where its table of functions was not found
    holds: dict[str, frozenset[str] | None] = field(default_factory=dict)
    #: A Go program -> `mark` of each function that it holds
    calls: dict[str, frozenset[str]] = field(default_factory=dict)


Row = list[str]  # ecosystem, name, version, inside


def _answer(
    rows: Iterable[Row] = (),
    unnamed: str = "",
    broken: str = "",
    go: tuple[list[str], list[str]] | None = None,
    own: Iterable[str] = (),
    jars: list[list[Any] | None] | None = None,
) -> bytes:
    held: dict[str, Any] = {"p": list(rows)}
    if jars:
        held["j"] = jars
    if go is not None:
        held["g"], held["f"] = go
    if own:
        held["o"] = sorted(set(own))
    if unnamed:
        held["u"] = unnamed
    if broken:
        held["b"] = broken
    return json.dumps(held).encode() if held["p"] or unnamed or broken or own else b""


def _json(raw: bytes) -> Any:
    try:
        return sanitize.loads_bounded(raw.decode("utf-8-sig"), sanitize.MAX_JSON_DEPTH_FILE)
    except (ValueError, RecursionError):
        return None


def _whole(f: IO[bytes], most: int) -> bytes | None:
    raw = f.read(most + 1)
    return None if len(raw) > most else raw


# -- Python, Node, Ruby, PHP, .NET ----------------------------------------------------------------------------------


def _python(f: IO[bytes]) -> bytes:
    head = f.read(65_536).decode("utf-8", "replace").replace("\r\n", "\n").partition("\n\n")[0]
    said: dict[str, str] = {}
    for line in head.split("\n"):
        key, _, value = line.partition(":")
        if key in ("Name", "Version") and value.strip():
            said.setdefault(key, value.strip())
    if len(said) != 2:
        return _answer(broken="a Python package that does not say its name and version")
    return _answer([["pypi", said["Name"], said["Version"], ""]])


def _node(f: IO[bytes]) -> bytes:
    raw = _whole(f, MAX_TEXT)
    doc = _json(raw) if raw is not None else None
    if not isinstance(doc, dict):
        return _answer(broken="a package.json that cannot be read")
    name, version = doc.get("name"), doc.get("version")
    if isinstance(name, str) and isinstance(version, str) and name and version:
        return _answer([["npm", name, version.removeprefix("v"), ""]])
    return b""  # a folder of a package that only says how to load it


def _composer(f: IO[bytes]) -> bytes:
    raw = _whole(f, 4 * MAX_TEXT)
    doc = _json(raw) if raw is not None else None
    rows = doc.get("packages") if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        return _answer(broken="Composer's list of packages cannot be read")
    held = [(r.get("name"), r.get("version")) for r in rows if isinstance(r, dict)]
    return _answer(
        ["composer", n, v.removeprefix("v"), ""] for n, v in held if isinstance(n, str) and isinstance(v, str)
    )


def _dotnet(f: IO[bytes]) -> bytes:
    raw = _whole(f, 4 * MAX_TEXT)
    doc = _json(raw) if raw is not None else None
    held = doc.get("libraries") if isinstance(doc, dict) else None
    if not isinstance(held, dict):
        return _answer(broken="a deps.json that cannot be read")
    names = [k.partition("/") for k, v in held.items() if isinstance(v, dict) and v.get("type") == "package"]
    return _answer(["nuget", n, v, ""] for n, slash, v in names if slash and v)


_GEM = re.compile(
    r"(?P<name>[\w.-]+?)-(?P<version>\d[\w.]*?)(?:-(?:x86|x64|aarch64|arm|java|universal|mingw)[\w.-]*)?\.gemspec\Z"
)


# -- jars --------------------------------------------------------------------------------------------------------------

_JAR = re.compile(r"\.(?:jar|war|ear|jpi|hpi)\Z", re.IGNORECASE)
_BY_NAME = re.compile(r"(?P<name>[A-Za-z][\w.-]*?)-(?P<version>\d[\w.+-]*)\.(?:jar|war|ear|jpi|hpi)\Z", re.IGNORECASE)


def _properties(raw: bytes) -> dict[str, str]:
    lines = (x.partition("=") for x in raw.decode("utf-8", "replace").splitlines() if not x.startswith("#"))
    return {k.strip(): v.strip() for k, eq, v in lines if eq}


def _manifest(raw: bytes) -> dict[str, str]:
    """The main part of a jar's manifest. A line that begins with a space goes on with the one before."""
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n").replace("\n ", "")
    rows = (line.partition(":") for line in text.split("\n\n", 1)[0].split("\n"))
    return {k.strip().lower(): v.strip()[:300] for k, colon, v in rows if colon}


#: A version, and not the name of a part that follows it: 3.4.0-test is kafka's tests
_VERSION = re.compile(
    r"\d{1,9}(?:\.\d{1,9}){0,6}(?:[-.]?(?:alpha|beta|milestone|m|rc|cr|snapshot|ga|final|release|sp|jre|android|"
    r"incubating|redhat|v)[-.]?\d{0,9}(?:[-.]\d{1,9}){0,2}){0,3}",
    re.IGNORECASE,
)
_CLUES = 2 * 1_048_576  # characters of folders kept of all the jars in one file


def _numbers(version: str) -> list[int]:
    """What two ways to write a version have in common: 1.68 is the bundle 1.68.0, and 2.0-rc1 is 2.0.0.rc1."""
    m = re.match(r"\d{1,9}(?:\.\d{1,9}){0,6}", version)
    out = [int(x) for x in m[0].split(".")] if m else []
    while out and not out[-1]:
        out.pop()
    return out


def _clue(z: zipfile.ZipFile, members: list[zipfile.ZipInfo], name: str, inside: str) -> list[Any] | None:
    """What a jar says of itself: nothing when its name and its manifest name two versions, or none.

    The version of an OSGi bundle alone is none: Derby writes 10.14.2000000.1828579 there for 10.14.2.0.
    """
    if len(name) > 200 or any(m.filename.startswith("BOOT-INF/") for m in members):
        return None  # the second is somebody's program, with Spring's loader in it
    held = next((m for m in members if m.filename.upper() == "META-INF/MANIFEST.MF"), None)
    said = _manifest(_unzip(z, held, 1_048_576) or b"") if held else {}
    by_name = _BY_NAME.fullmatch(name)
    # Lucene writes the commit and the day behind it.
    told = [
        v for v in (by_name["version"] if by_name else "", *said.get("implementation-version", "").split()[:1]) if v
    ]
    bundled = said.get("bundle-version", "")
    if not told or len(set(told)) > 1 or not _VERSION.fullmatch(told[0]):
        return None
    if bundled and _numbers(bundled) != _numbers(told[0]):
        return None
    names = [by_name["name"] if by_name else _JAR.sub("", name), said.get("implementation-title", "")]
    bundle = said.get("bundle-symbolicname", "").partition(";")[0].strip()
    folders = set()
    for m in members:
        if m.filename.endswith(".class") and len(m.filename) <= 300:
            parts = m.filename.split("/")[:-1]
            folders |= {at for n in (2, 3, 4) if len(parts) >= n and len(at := "/".join(parts[:n])) <= 100}
    return [inside, told[0], bundle, [n for n in dict.fromkeys(names) if n], said.get("implementation-vendor-id", ""),
            sorted(folders)[:300]]  # fmt: skip


def _unzip(z: zipfile.ZipFile, info: zipfile.ZipInfo, most: int) -> bytes | None:
    if info.file_size > most:
        return None
    with z.open(info) as f:
        raw = f.read(most + 1)
    return None if len(raw) > most else raw


@dataclass
class _Jars:
    rows: list[Row] = field(default_factory=list)
    unnamed: list[str] = field(default_factory=list)
    #: What each of them says of itself
    clues: list[list[Any] | None] = field(default_factory=list)
    left: int = _CLUES
    broken: list[str] = field(default_factory=list)
    opened: int = 0
    room: int = 1024 * 1_048_576

    def read(self, data: bytes, name: str, inside: str, depth: int) -> None:
        self.opened += 1
        where = inside or name
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                members = z.infolist()
                own = 0
                for m in members:
                    if re.fullmatch(r"META-INF/maven/[^/]+/[^/]+/pom\.properties", m.filename):
                        said = _properties(_unzip(z, m, 65_536) or b"")
                        if said.get("groupId") and said.get("artifactId") and said.get("version"):
                            row = ["maven", f"{said['groupId']}:{said['artifactId']}", said["version"], inside]
                            self.rows.append(row)
                            own += 1
                nested = [m for m in members if _JAR.search(m.filename) and not m.is_dir()]
                classes = any(m.filename.endswith(".class") for m in members)
                if not own and classes and (not nested or not inside):
                    self.unnamed.append(where)
                    clue = _clue(z, members, name, inside) if self.left > 0 else None
                    self.clues.append(clue)
                    self.left -= sum(map(len, clue[5])) if clue else 0
                for m in nested:
                    at = f"{inside}!{m.filename}" if inside else m.filename
                    if depth >= _DEPTH or self.opened >= MAX_JARS or m.file_size > self.room:
                        self.broken.append(f"{at} was not opened")
                        continue
                    self.room -= m.file_size
                    raw = _unzip(z, m, MAX_INSIDE)
                    if raw is None:
                        self.broken.append(f"{at} is too large")
                    else:
                        self.read(raw, m.filename.rpartition("/")[2], at, depth + 1)
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError, OSError, ValueError):
            self.broken.append(f"{where} is no jar that can be read")


def _jar(name: str) -> Callable[[IO[bytes]], bytes]:
    def read(f: IO[bytes]) -> bytes:
        data = _whole(f, MAX_JAR)
        if data is None:
            return _answer(broken="a jar that is too large to be opened")
        held = _Jars()
        held.read(data, name, "", 0)

        def some(names: list[str]) -> str:
            shown = ", ".join(n.rpartition("/")[2] or name for n in names[:5])
            return shown + (f" and {len(names) - 5} more" if len(names) > 5 else "")

        gone = f"a jar without Maven coordinates ({some(held.unnamed)})" if held.unnamed else ""
        return _answer(held.rows, gone, some(held.broken) if held.broken else "", jars=held.clues)

    return read


# -- programs ----------------------------------------------------------------------------------------------------------


def _varint(data: bytes, at: int) -> tuple[bytes, int] | None:
    size = shift = 0
    while at < len(data) and shift < 35:
        byte = data[at]
        at += 1
        size |= (byte & 0x7F) << shift
        if byte < 0x80:
            return (data[at : at + size], at + size) if at + size <= len(data) else None
        shift += 7
    return None


def _go(data: bytes) -> tuple[str, str] | None:
    """The version of Go and the list of modules behind the mark, as debug/buildinfo reads them. None where the
    program keeps pointers to them, as Go did before 1.18."""
    if len(data) < 32 or not data[15] & 2:
        return None
    first = _varint(data, 32)
    second = _varint(data, first[1]) if first else None
    if not first or not second:
        return None
    mods = second[0]
    if len(mods) >= 2 * _EDGE + 1 and mods[-_EDGE - 1 : -_EDGE] == b"\n":
        mods = mods[_EDGE:-_EDGE]
    return first[0].decode("utf-8", "replace"), mods.decode("utf-8", "replace")


#: What the table of functions begins with, as Go 1.18 and 1.20 write it, in both orders of bytes
_TABLE = re.compile(rb"(?:[\xf0\xf1]\xff\xff\xff|\xff\xff\xff[\xf0\xf1])\x00\x00[\x01\x02\x04][\x04\x08]")
_TABLES = 100  # beginnings that are tried: a program has one, and a made-up file can have a million
_FUNCTION = re.compile(rb"(?:[\w.~%+-]+/)*[\w~%+-]+(?=\.)")


def mark(package: str, function: str) -> str:
    """A function under a short name: a program holds a hundred thousand. Two that share one read as being there."""
    return hashlib.sha256(f"{package.lower()}\0{function}".encode()).hexdigest()[:12]


def _marks(names: Iterable[bytes]) -> Iterator[str]:
    """What the linker calls net/http.(*Server).Serve.func1 is in Go's advisories Server.Serve. Both that and Server
    are kept, since T.Method and Function.func1 look alike: one too many is held to be there, and never one too few."""
    for n in names:
        m = _FUNCTION.match(n)
        if not m:
            continue
        package = unquote(m[0].decode("ascii", "replace"))
        rest = re.sub(r"\[.*\]", "", n[m.end() + 1 :].decode("utf-8", "replace")).replace("(*", "").replace(")", "")
        parts = rest.removesuffix("-fm").split(".")
        yield mark(package, parts[0])
        if len(parts) > 1:
            yield mark(package, f"{parts[0]}.{parts[1]}")
            yield mark(package, parts[1])  # some write a method without its type


def _packages(data: bytes) -> tuple[list[str], list[str]] | None:
    """The packages whose functions a Go program holds, and the functions. The runtime needs the names to print a
    stack, so they stay when a program is stripped, and what the linker left out is not among them. None where the
    table is not found."""
    for m in islice(_TABLE.finditer(data), _TABLES):
        at = m.start()
        end, wide = ("<" if data[at] in (0xF0, 0xF1) else ">"), data[at + 7]
        try:
            said = struct.unpack_from(f"{end}5{'Q' if wide == 8 else 'I'}", data, at + 8)
        except struct.error:
            continue
        first, last = said[3], said[4]  # after the number of functions and of files, and the start of the code
        if not 0 < first < last <= len(data) - at or last - first > 100_000_000:
            continue
        if data.find(b"\0runtime.", at + first, at + last) < 0:
            continue
        names = data[at + first : at + last].split(b"\0")
        held = {f[0] for n in names if (f := _FUNCTION.match(n))}
        return sorted(unquote(x.decode("ascii", "replace")) for x in held), sorted(set(_marks(names)))
    return None


def _modules(version: str, mods: str) -> tuple[list[Row], str, list[str]]:
    rows: list[Row] = []
    unnamed = ""
    m = re.match(r"(?:devel )?go(\d+(?:\.\d+)*(?:(?:rc|beta)\d+)?)", version)
    if m:
        rows.append(["golang", "stdlib", f"v{m[1]}", ""])
    else:
        unnamed = f"a Go program built with {version[:60] or 'an unknown Go'}, whose standard library has no version"
    folders: list[str] = []
    last: Row | None = None
    for line in mods.splitlines():
        kind, *rest = line.split("\t")
        if kind in ("mod", "dep") and len(rest) >= 2:
            last = ["golang", rest[0], rest[1], ""]
            if kind == "mod" and rest[1] in ("(devel)", ""):
                last = None  # the program's own code
                folders.append(rest[0])
                continue
            rows.append(last)
            if rest[1] == "(devel)":
                rows.remove(last)
                folders.append(rest[0])
        elif kind == "=>" and len(rest) >= 2 and last is not None:  # what was built in its place
            was = last[1]
            last[1], last[2] = rest[0], rest[1]
            if rest[1] in ("", "(devel)"):
                rows.remove(last)
                folders.append(was)
            last = None
    return rows, unnamed, folders


def _auditable(data: bytes) -> list[Row] | None:
    """What cargo-auditable writes into the section .dep-v0: a list of packages, packed with zlib."""
    try:
        wide = data[4] == 2
        end = "<" if data[5] == 1 else ">"
        table, size, count, names = (
            (*struct.unpack_from(f"{end}Q", data, 40), *struct.unpack_from(f"{end}HHH", data, 58))
            if wide
            else (*struct.unpack_from(f"{end}I", data, 32), *struct.unpack_from(f"{end}HHH", data, 46))
        )

        def section(i: int) -> tuple[int, int, int]:
            at = table + i * size
            if wide:
                return (struct.unpack_from(f"{end}I", data, at)[0], *struct.unpack_from(f"{end}QQ", data, at + 24))
            return (struct.unpack_from(f"{end}I", data, at)[0], *struct.unpack_from(f"{end}II", data, at + 16))

        _, texts, long = section(names)
        for i in range(min(count, 10_000)):
            name, at, much = section(i)
            if name < long and data[texts + name : texts + name + 8] == b".dep-v0\0":
                doc = _json(zlib.decompressobj().decompress(data[at : at + much], MAX_TEXT))
                held = doc.get("packages") if isinstance(doc, dict) else None
                if not isinstance(held, list):
                    return None
                pairs = [
                    (p.get("name"), p.get("version"), p.get("kind"), p.get("root")) for p in held if isinstance(p, dict)
                ]
                return [
                    ["cargo", n, v, ""]
                    for n, v, kind, root in pairs
                    if isinstance(n, str) and isinstance(v, str) and kind != "build" and not root
                ]
    except (struct.error, IndexError, zlib.error):
        return None
    return None


def _program(f: IO[bytes]) -> bytes:
    head = f.read(64)
    if head[:4] != b"\x7fELF" or len(head) < 52:
        return b""
    data = head + f.read(MAX_PROGRAM - len(head))
    at = data.find(_GO)
    while at >= 0 and at % 16:  # it stands on a multiple of 16; the words can be in a text too
        at = data.find(_GO, at + 1)
    if at >= 0:
        held = _go(data[at : at + 8_000_000])
        if held is None:
            return _answer(unnamed="a Go program from before Go 1.18, or one that hides what it was built from")
        rows, unnamed, folders = _modules(*held)
        return _answer(rows, unnamed, go=_packages(data), own=folders)
    cargo = _auditable(data)
    if cargo is not None:
        return _answer(cargo)
    kind = struct.unpack_from("<H" if data[5] == 1 else ">H", data, 16)[0]
    starts = kind == 2 or b"/ld-" in data[:8192]  # what a program is loaded by, which a library does not name
    return _answer(unnamed="a program" if starts else "a library")


# -- all of them -------------------------------------------------------------------------------------------------------

_TEXTS = re.compile(
    r"\.(?:py|pyc|pyi|js|mjs|cjs|ts|map|json|html?|css|md|rst|txt|xml|ya?ml|toml|ini|cfg|conf|h|hpp|c|cc|rb|pl|pm|php|"
    r"sh|png|jpe?g|gif|svg|ico|woff2?|ttf|gz|bz2|xz|zst|mo|po|pem|crt|list|md5sums|lua|java|class|go|rs|dll|exe)\Z",
    re.IGNORECASE,
)


def reader(path: str) -> Callable[[IO[bytes]], bytes] | None:
    """What of the file at a path is kept, None for nothing. Asked for each file of each layer."""
    folder, _, name = path.rpartition("/")
    if name == "METADATA" and folder.endswith(".dist-info"):
        return _python
    if (name == "PKG-INFO" and folder.endswith(".egg-info")) or name.endswith(".egg-info"):
        return _python
    if name == "package.json":
        up = folder.rpartition("/")
        scoped = (
            up[2] and up[0].rpartition("/")[2].startswith("@") and up[0].rpartition("/")[0].endswith("node_modules")
        )
        return _node if up[0].endswith("node_modules") or scoped else None
    if name.endswith(".gemspec") and folder.endswith(("/specifications", "/specifications/default")):
        m = _GEM.fullmatch(name)
        gone = _answer(broken="a gemspec whose name holds no version")
        said = _answer([["gem", m["name"], m["version"], ""]]) if m else gone
        return lambda _f: said
    if name == "installed.json" and folder.endswith("vendor/composer"):
        return _composer
    if name.endswith(".deps.json"):
        return _dotnet
    if _JAR.search(name):
        return _jar(name)
    if _TEXTS.search(name) or path.startswith(("proc/", "sys/", "dev/")):
        return None
    return _program


def collect(fs: Any, owner: Callable[[str], str]) -> Languages:
    """The packages in the final filesystem of an image. ``owner`` says of a path which package of the operating system
    it is from, by the system's own records, and nothing where none is."""
    out = Languages()
    for path in sorted(fs.files):
        raw = fs.kept.get(path)
        if not raw or not raw.startswith(b'{"p"') or reader(path) is None:
            continue
        held = sanitize.loads_bounded(raw)
        if by := owner(path):
            out.owned[path] = by
        layer = fs.layer_of.get(path, 0)
        out.packages += [Found(e, n, v, path, layer, inside) for e, n, v, inside in held["p"]]
        if any(e == "golang" for e, *_ in held["p"]):
            out.holds[path] = frozenset(held["g"]) if held.get("g") is not None else None
            if held.get("f") is not None:
                out.calls[path] = frozenset(held["f"])
        if held.get("o"):
            out.versionless[path] = held["o"]
        if by:
            continue
        if held.get("u"):
            out.unnamed[path] = held["u"]
            if jars := held.get("j"):
                out.clues[path] = [Clue(c[0], c[1], c[2], tuple(c[3]), c[4], tuple(c[5])) if c else None for c in jars]
        if held.get("b"):
            out.broken[path] = held["b"]
    return out

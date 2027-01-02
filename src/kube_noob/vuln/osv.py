"""Advisories in the OSV format (https://ossf.github.io/osv-schema/), kept in one file to be asked offline (G697).

Whoever runs this fetches the data: the archive of each ecosystem that osv.dev gives out, the GitHub Advisory Database,
or a folder of such files. `build` reads them once into an SQLite file, and `Data` answers which advisories speak of a
package. It keeps what is needed to know how far the answer reaches: which ecosystems are there, how new the newest
advisory of each is, and whether that ecosystem lists holes that have no fix yet.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.vuln.reports import SEVERITY_RANK, _dict, _dicts, _list, _s

Obj = dict[str, Any]
FORMAT = 3
MAX_RECORD = 32_000_000
MAX_RECORDS = 2_000_000
MAX_TOTAL = 40_000_000_000

#: The ecosystem as OSV writes it (without what follows the colon) -> the package type of a purl
KIND = {
    "Go": "golang", "npm": "npm", "PyPI": "pypi", "Maven": "maven", "RubyGems": "gem", "crates.io": "cargo",
    "NuGet": "nuget", "Packagist": "composer", "Debian": "deb", "Ubuntu": "deb", "Echo": "deb", "Alpine": "apk",
    "Wolfi": "apk", "Chainguard": "apk", "MinimOS": "apk", "Alpaquita": "apk", "Red Hat": "rpm", "Rocky Linux": "rpm",
    "AlmaLinux": "rpm", "SUSE": "rpm", "openSUSE": "rpm", "Mageia": "rpm", "openEuler": "rpm", "Azure Linux": "rpm",
    "Photon OS": "rpm",
}  # fmt: skip
#: Systems whose advisories come with a fix only: a hole they have not fixed is in none of them.
FIXED_ONLY = frozenset(
    {"Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "SUSE", "openSUSE", "Wolfi", "Chainguard", "Azure Linux",
     "Mageia",
     "Photon OS", "openEuler", "MinimOS", "Alpaquita"}
)  # fmt: skip


class OsvError(ValueError):
    """Data that cannot be read or built."""


# -- severity ----------------------------------------------------------------------------------------------------------

_V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def score(vector: Any) -> float | None:
    """The base score of a CVSS 3 vector (FIRST, CVSS v3.1 specification, section 7.1). None for anything else."""
    if not isinstance(vector, str) or not re.match(r"CVSS:3\.[01]/", vector):
        return None
    said = dict(p.partition(":")[::2] for p in vector.split("/")[1:])
    try:
        n = {k: table[said[k]] for k, table in _V3.items()}
        changed = {"U": False, "C": True}[said["S"]]
        rights = _PR[said["S"]][said["PR"]]
    except KeyError:
        return None
    lost = 1 - (1 - n["C"]) * (1 - n["I"]) * (1 - n["A"])
    impact = 7.52 * (lost - 0.029) - 3.25 * (lost - 0.02) ** 15 if changed else 6.42 * lost
    if impact <= 0:
        return 0.0
    total = min((1.08 if changed else 1) * (impact + 8.22 * n["AV"] * n["AC"] * rights * n["UI"]), 10)
    whole = round(total * 100_000)
    return whole / 100_000 if whole % 10_000 == 0 else (math.floor(whole / 10_000) + 1) / 10


def _band(value: float) -> str:
    return "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"


_WORDS = {
    "critical": "critical", "high": "high", "important": "high", "moderate": "medium", "medium": "medium", "low": "low",
    "negligible": "negligible", "unimportant": "negligible",
}  # fmt: skip


def rating(doc: Obj, entry: Obj) -> tuple[str, float | None]:
    """The severity an advisory gives, the one for this package first; and the score, where there is a CVSS 3 vector."""
    rows = [*_dicts(entry.get("severity")), *_dicts(doc.get("severity"))]
    value = next((v for r in rows if (v := score(r.get("score"))) is not None), None)
    places = [
        _dict(entry.get("ecosystem_specific")).get("urgency"),
        _dict(entry.get("ecosystem_specific")).get("severity"),
        *(r.get("score") for r in rows),
        _dict(entry.get("database_specific")).get("severity"),
        _dict(doc.get("database_specific")).get("severity"),
    ]
    word = next((_WORDS[w] for p in places if isinstance(p, str) and (w := p.strip().lower()) in _WORDS), "")
    return word or (_band(value) if value else "unknown"), value


# -- building ----------------------------------------------------------------------------------------------------------


def _files(path: Path, unread: list[str]) -> Iterator[bytes]:
    """Each file that may be an advisory."""
    if path.is_dir():
        for p in sorted(path.rglob("*.json")):
            if p.is_symlink() or not p.is_file():
                unread.append(f"{p.name}: a link, which is not followed")
            elif p.stat().st_size > MAX_RECORD:
                unread.append(f"{p.name}: too large")
            else:
                yield p.read_bytes()
        return
    if not path.is_file():
        raise OsvError(f"{path}: no such file or folder")
    if not zipfile.is_zipfile(path):
        if path.stat().st_size > MAX_RECORD:
            raise OsvError(f"{path.name}: too large for one advisory")
        yield path.read_bytes()
        return
    try:
        with zipfile.ZipFile(path) as z:
            rows = [i for i in z.infolist() if i.filename.endswith(".json") and not i.is_dir()]
            if len(rows) > MAX_RECORDS or sum(i.file_size for i in rows) > MAX_TOTAL:
                raise OsvError(f"{path.name}: more than can be read")
            for i in rows:
                if i.file_size > MAX_RECORD:
                    unread.append(f"{i.filename}: too large")
                    continue
                try:
                    with z.open(i) as f:
                        raw = f.read(MAX_RECORD)
                except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError) as exc:
                    unread.append(f"{i.filename}: {str(exc)[:80]}")
                    continue
                yield raw
    except (zipfile.BadZipFile, OSError) as exc:
        raise OsvError(f"{path.name}: not a zip archive that can be read: {str(exc)[:100]}") from exc


def _when(text: Any) -> str:
    """A time as it can be compared as a text."""
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ""


def plain(kind: str, name: str) -> str:
    """The name of a package as two spellings of it are the same."""
    name = name.strip()
    if kind == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if kind in {"npm", "nuget", "composer", "golang"} else name


_ID = re.compile(r"[A-Za-z][\w:.-]{2,99}\Z")
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}")


def _cves(doc: Obj) -> list[str]:
    """The CVEs an advisory is about. A distribution's says it in `upstream`; `related` are others."""
    said = [doc.get("id"), *_list(doc.get("aliases")), *_list(doc.get("upstream"))]
    found = [m[0] for x in said if isinstance(x, str) and (m := _CVE.search(x[:200]))]
    return list(dict.fromkeys(found))[:200]


def _here(entry: Obj, ecosystem: str) -> list[str] | None:
    """A notice of Ubuntu is about several releases, and says at each which of its CVEs are of that one.

    Nothing where it does not say, or says it in a way that cannot be read to the end: then all of them are.
    """
    told = _dict(_dict(entry.get("database_specific")).get("cves_map"))
    rows = _list(told.get("cves"))
    ids = [x["id"] for x in rows if isinstance(x, dict) and isinstance(x.get("id"), str) and _CVE.fullmatch(x["id"])]
    if not rows or len(ids) != len(rows) or told.get("ecosystem") != ecosystem:
        return None
    return list(dict.fromkeys(ids))


def _packed(value: Obj) -> bytes:
    """Ubuntu lists every version there ever was, for each release and each hole: as it stands that is gigabytes."""
    return zlib.compress(json.dumps(value).encode(), 1)


def _unpacked(held: bytes) -> Obj:
    took = zlib.decompressobj()
    try:
        body = took.decompress(held, MAX_RECORD * 2)
    except (zlib.error, TypeError) as exc:
        raise OsvError("the data are damaged: make them again with `vuln db`") from exc
    if took.unconsumed_tail:
        raise OsvError("an entry of the data is larger than one can be")
    out: Obj = sanitize.loads_bounded(body, sanitize.MAX_JSON_DEPTH_FILE)
    return out


def _wanted(only: Iterable[str]) -> list[str]:
    """``Ubuntu:22.04`` for a release, ``npm`` for all of it."""
    out = [x.strip() for x in only]
    for name in out:
        if name.partition(":")[0] not in KIND:
            raise OsvError(f"{name!r} is no ecosystem that this knows ({', '.join(sorted(KIND))})")
    return out


def build(paths: Iterable[Path], target: Path, only: Iterable[str] = ()) -> Obj:
    """Read advisories and write the file that `Data` opens. What cannot be read is counted and named."""
    wanted = _wanted(only)
    marks = [w.encode() for w in wanted]
    unread: list[str] = []
    count = skipped = 0
    newest: dict[str, str] = {}
    held: dict[str, int] = {}
    fresh = target.with_name(f"{target.name}.new")
    fresh.unlink(missing_ok=True)
    fresh.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(fresh)) as db:
        db.executescript(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE advisory(id TEXT PRIMARY KEY, modified TEXT, body TEXT);"
            "CREATE TABLE affected(kind TEXT, name TEXT, ecosystem TEXT, id TEXT, body BLOB);"
            "CREATE TABLE cve(cve TEXT, id TEXT);"
        )
        for path in paths:
            for raw in _files(path, unread):
                # Without one of the names in it, it is about nothing that was asked for: it is not even read.
                if marks and not any(m in raw for m in marks):
                    count, skipped = count + 1, skipped + 1
                    continue
                try:
                    doc = sanitize.loads_bounded(raw, sanitize.MAX_JSON_DEPTH_FILE)
                except (ValueError, RecursionError):
                    doc = None
                if not isinstance(doc, dict) or not _ID.match(str(doc.get("id", ""))) or "modified" not in doc:
                    unread.append(f"{path.name}: a file that is no advisory in the OSV format")
                    continue
                count += 1
                if count > MAX_RECORDS:
                    raise OsvError(f"more than {MAX_RECORDS} advisories")
                changed = _when(doc.get("modified"))
                entries = []
                for e in _dicts(doc.get("affected")):
                    package = _dict(e.get("package"))
                    eco = _s(package.get("ecosystem"), 200)
                    kind = KIND.get(eco.partition(":")[0])
                    if wanted and not any(eco == w or eco.startswith(f"{w}:") for w in wanted):
                        continue
                    if kind and (name := _s(package.get("name"), 500)):
                        entries.append((kind, plain(kind, name), eco, e))
                if not entries:
                    skipped += 1
                    continue
                old = db.execute("SELECT modified FROM advisory WHERE id=?", (doc["id"],)).fetchone()
                if old and old[0] >= changed:
                    continue
                if old:
                    db.execute("DELETE FROM affected WHERE id=?", (doc["id"],))
                    db.execute("DELETE FROM cve WHERE id=?", (doc["id"],))
                body = {
                    "cves": _cves(doc),
                    "aliases": [a for a in _list(doc.get("aliases")) if isinstance(a, str)][:50],
                    "title": _s(doc.get("summary") or doc.get("details"), 200),
                    "withdrawn": _when(doc.get("withdrawn")),
                }
                db.execute("INSERT OR REPLACE INTO advisory VALUES(?,?,?)", (doc["id"], changed, json.dumps(body)))
                db.executemany("INSERT INTO cve VALUES(?,?)", ((c, doc["id"]) for c in body["cves"]))
                for kind, name, eco, e in entries:
                    severity, value = rating(doc, e)
                    keep = {
                        "ranges": [
                            {"type": _s(r.get("type"), 20), "events": _dicts(r.get("events"))}
                            for r in _dicts(e.get("ranges"))
                        ],
                        "versions": [v for v in _list(e.get("versions")) if isinstance(v, str)],
                        "severity": severity,
                        "score": value,
                        "binaries": _binaries(e),
                        "imports": _imports(e),
                        "cves": _here(e, eco),
                    }
                    db.execute("INSERT INTO affected VALUES(?,?,?,?,?)", (kind, name, eco, doc["id"], _packed(keep)))
                    base = eco.partition(":")[0]
                    if not body["withdrawn"]:
                        held[eco] = held.get(eco, 0) + 1
                    newest[base] = max(newest.get(base, ""), changed)
        if not newest:
            fresh.unlink(missing_ok=True)
            raise OsvError("no advisory for a package that this knows in what was given")
        if none := [w for w in wanted if not any(e == w or e.startswith(f"{w}:") for e in held)]:
            fresh.unlink(missing_ok=True)
            raise OsvError(f"no advisory for {', '.join(none)} in what was given")
        said = {"format": FORMAT, "ecosystems": held, "newest": newest,
                "advisories": count - skipped, "unread": len(unread)}  # fmt: skip
        db.execute("INSERT INTO meta VALUES('about', ?)", (json.dumps(said),))
        db.execute("CREATE INDEX by_name ON affected(kind, name)")
        db.execute("CREATE INDEX by_id ON affected(id)")
        db.execute("CREATE INDEX by_cve ON cve(cve)")
        db.commit()
    fresh.replace(target)
    return {**said, "file": str(target), "unreadFiles": unread[:20], "otherEcosystems": skipped}


def _imports(entry: Obj) -> list[list[Any]]:
    """The Go packages the hole is in and the functions of each, which Go's own database names."""
    rows = _dicts(_dict(entry.get("ecosystem_specific")).get("imports"))
    out: dict[str, set[str] | None] = {}
    for r in rows:
        if not isinstance(path := r.get("path"), str) or not path:
            continue
        symbols = {x for x in _list(r.get("symbols")) if isinstance(x, str) and x}
        # A package that is named without a function is in it as a whole, whatever another entry says.
        whole = not symbols or (path in out and out[path] is None)
        out[path] = None if whole else (out.get(path) or set()) | symbols
    return [[p, sorted(f or ())[:2000]] for p, f in sorted(out.items())][:500]


def _binaries(entry: Obj) -> list[str]:
    """Ubuntu says which binary packages of a source hold the hole."""
    rows = _dict(entry.get("ecosystem_specific")).get("binaries")
    out: set[str] = set()
    for r in _dicts(rows):
        out |= {str(r["binary_name"])} if "binary_name" in r else {k for k in r if isinstance(k, str)}
    return sorted(out)[:2000]


# -- asking ------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Advisory:
    id: str
    ecosystem: str
    cves: tuple[str, ...]
    aliases: tuple[str, ...]
    title: str
    severity: str
    score: float | None
    ranges: tuple[Obj, ...]
    versions: tuple[str, ...]
    binaries: tuple[str, ...]
    imports: tuple[tuple[str, tuple[str, ...]], ...]  # a Go package, and its functions where they are named


@dataclass
class Data:
    path: Path
    ecosystems: dict[str, int] = field(default_factory=dict)
    newest: dict[str, str] = field(default_factory=dict)
    unread: int = 0
    _db: sqlite3.Connection | None = None

    @classmethod
    def open(cls, path: Path) -> Data:
        if not path.is_file():
            raise OsvError(f"{path}: no such file. `kube-noob vuln db` makes it from advisories in the OSV format")
        try:
            db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
            about = sanitize.loads_bounded(db.execute("SELECT value FROM meta WHERE key='about'").fetchone()[0])
            if about["format"] != FORMAT:
                raise OsvError(f"{path.name}: made by another version of kube-noob. Make it again with `vuln db`")
            return cls(path, dict(about["ecosystems"]), dict(about["newest"]), int(about["unread"]), db)
        except (sqlite3.Error, ValueError, TypeError, KeyError) as exc:
            if isinstance(exc, OsvError):
                raise
            raise OsvError(f"{path.name}: not a file that `kube-noob vuln db` made") from exc

    def about(self, kind: str, names: Iterable[str], ecosystems: Iterable[str]) -> Iterator[Advisory]:
        """The advisories for a package under any of its names, in these ecosystems as OSV writes them."""
        if self._db is None:
            return
        wanted = set(ecosystems)
        seen: set[tuple[str, str, str]] = set()
        for name in dict.fromkeys(plain(kind, n) for n in names if n):
            rows = self._db.execute(
                "SELECT a.id, f.ecosystem, a.body, f.body FROM affected f JOIN advisory a ON a.id=f.id "
                "WHERE f.kind=? AND f.name=? ORDER BY a.id",
                (kind, name),
            )
            for ident, eco, about, entry in rows:
                if eco not in wanted or (ident, eco, entry) in seen:
                    continue
                seen.add((ident, eco, entry))
                b, e = sanitize.loads_bounded(about), _unpacked(entry)
                if b["withdrawn"]:
                    continue
                cves = [c for c in b["cves"] if c in (e["cves"] or ())] or b["cves"]
                yield Advisory(
                    ident, eco, tuple(cves), tuple(b["aliases"]), b["title"], e["severity"], e["score"],
                    tuple(e["ranges"]), tuple(e["versions"]), tuple(e["binaries"]),
                    tuple((p, tuple(f)) for p, f in e["imports"]),
                )  # fmt: skip

    def speaks_of(self, kind: str, name: str) -> bool:
        """Whether any advisory is about a package of this name, or for Go about one inside of it."""
        if self._db is None:
            return True
        row = self._db.execute("SELECT 1 FROM affected WHERE kind=? AND name=? LIMIT 1", (kind, plain(kind, name)))
        return row.fetchone() is not None or (kind == "golang" and bool(self.inside(name)))

    def rated(self, cves: Iterable[str]) -> dict[str, tuple[str, float | None, str]]:
        """How severe other advisories call these CVEs at worst, and which one says so: a distribution often rates
        nothing itself."""
        best = dict[str, tuple[str, float | None, str]]()
        if self._db is None:
            return best
        for cve in sorted(set(cves)):
            rows = self._db.execute(
                "SELECT DISTINCT a.id, a.body FROM cve c JOIN advisory a ON a.id=c.id WHERE c.cve=? ORDER BY a.id",
                (cve,),
            )
            for ident, about in rows:
                if sanitize.loads_bounded(about)["withdrawn"]:
                    continue
                for (entry,) in self._db.execute("SELECT body FROM affected WHERE id=?", (ident,)):
                    e = _unpacked(entry)
                    if SEVERITY_RANK.get(e["severity"], 0) > SEVERITY_RANK[best.get(cve, ("unknown",))[0]]:
                        best[cve] = e["severity"], e["score"], ident
        return best

    def inside(self, name: str) -> list[str]:
        """The names below a Go module that advisories use: a package in it, or another module."""
        low = plain("golang", name)
        if self._db is None:
            return []
        rows = self._db.execute(
            "SELECT DISTINCT name FROM affected WHERE kind='golang' AND name > ? AND name < ?", (f"{low}/", f"{low}0")
        )
        return [n for (n,) in rows]

    def java(self) -> list[str]:
        """Every ``group:artifact`` that an advisory is about."""
        rows = self._db.execute("SELECT DISTINCT name FROM affected WHERE kind='maven'") if self._db else ()
        return sorted(n for (n,) in rows if n.count(":") == 1)

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None


def worst(severities: Iterable[str]) -> str:
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0), default="unknown")

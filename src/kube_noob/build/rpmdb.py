"""The files each package of an rpm SQLite database owns, read from bytes (G620).

rpm keeps one header per package in ``Packages(hnum, blob)``. A header is two counts (index entries, data bytes), the
entries (tag, type, offset, count, each four bytes, big endian) and the data (rpm.org, "RPM V4 header format"). File
names are three tags: BASENAMES, and for each of them in DIRINDEXES a place in DIRNAMES.

The bytes come from an image nobody vouches for. They are opened in memory and read-only, the table is read only if it
is a table and not a view, and the query stops after a fixed amount of work.
"""

from __future__ import annotations

import sqlite3
import struct
from dataclasses import dataclass

_VERSION, _RELEASE, _EPOCH, _ARCH, _SOURCE = 1001, 1002, 1003, 1022, 1044
_NAME, _DIRINDEXES, _BASENAMES, _DIRNAMES = 1000, 1116, 1117, 1118
_INT32, _STRING, _STRING_ARRAY = 4, 6, 8
MAX_PACKAGES = 50_000
MAX_ENTRIES = 2_000
MAX_HEADER = 32 * 1_048_576  # bytes of one value SQLite may make
_STEPS = 2_000  # times 10,000 instructions of SQLite's machine


@dataclass(frozen=True)
class Header:
    """One package as rpm keeps it."""

    name: str
    epoch: int
    version: str
    release: str
    arch: str
    source: str
    files: list[str]


def packages(data: bytes) -> list[list[str]] | None:
    """The files of each package, or None when this is not a database it can read."""
    held = headers(data)
    return None if held is None else [h.files for h in held]


def headers(data: bytes) -> list[Header] | None:
    """Each package, or None when this is not a database it can read."""
    # rpm leaves the file in write-ahead mode, which a copy in memory cannot open. Bytes 18 and 19 say so.
    plain = bytearray(data)
    if plain[18:20] == b"\x02\x02":
        plain[18:20] = b"\x01\x01"
    work = [0]
    seen = 0
    out: list[Header] = []

    def enough() -> int:
        work[0] += 1
        return int(work[0] > _STEPS)

    db = sqlite3.connect(":memory:")
    try:
        db.deserialize(bytes(plain))
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA query_only = ON")
        db.set_progress_handler(enough, 10_000)
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_HEADER)
        kind = db.execute("SELECT type FROM sqlite_master WHERE name = 'Packages'").fetchone()
        # The last field of a column is not 0 when its value is computed, which is not what rpm writes.
        columns = {(row[1], row[6]) for row in db.execute("PRAGMA table_xinfo(Packages)")}
        if kind != ("table",) or columns != {("hnum", 0), ("blob", 0)}:
            return None
        for (blob,) in db.execute("SELECT blob FROM Packages LIMIT ?", (MAX_PACKAGES + 1,)):
            seen += len(blob) if isinstance(blob, bytes) else 0
            if seen > len(data):
                return None  # more than the file can hold
            out.append(_header(blob))
    except (sqlite3.Error, ValueError, struct.error, MemoryError):
        return None
    finally:
        db.close()
    return None if len(out) > MAX_PACKAGES else out


def _header(blob: object) -> Header:
    if not isinstance(blob, bytes):
        raise ValueError("a package header is not bytes")
    entries, size = struct.unpack_from(">II", blob)
    start = 8 + entries * 16
    if entries > MAX_ENTRIES or start + size > len(blob):
        raise ValueError("a package header is not one")
    held = {}
    for n in range(entries):
        tag, kind, offset, count = struct.unpack_from(">IIII", blob, 8 + n * 16)
        if offset > size or count > size:
            raise ValueError("a package header points outside itself")
        held[tag] = (kind, start + offset, count)
    if _NAME not in held:
        raise ValueError("a package without a name")

    def text(tag: int) -> str:
        return _strings(blob, held[tag])[0] if tag in held and held[tag][2] == 1 else ""

    epoch = held.get(_EPOCH)
    number = struct.unpack_from(">I", blob, epoch[1])[0] if epoch and epoch[0] == _INT32 and epoch[2] == 1 else 0
    files = _files(blob, held)
    return Header(text(_NAME), number, text(_VERSION), text(_RELEASE), text(_ARCH), text(_SOURCE), files)


def _files(blob: bytes, held: dict[int, tuple[int, int, int]]) -> list[str]:
    if _BASENAMES not in held:
        return []
    names, folders = _strings(blob, held[_BASENAMES]), _strings(blob, held.get(_DIRNAMES))
    kind, at, count = held.get(_DIRINDEXES, (0, 0, 0))
    if kind != _INT32 or count != len(names):
        raise ValueError("a package header does not say where its files are")
    places = struct.unpack_from(f">{count}I", blob, at)
    if [p for p in places if p >= len(folders)]:
        raise ValueError("a package header points outside its folders")
    return [folders[p] + n for p, n in zip(places, names, strict=True)]


def _strings(blob: bytes, entry: tuple[int, int, int] | None) -> list[str]:
    if entry is None or entry[0] not in (_STRING, _STRING_ARRAY):
        raise ValueError("a package header holds something else where names belong")
    _, at, count = entry
    parts = blob[at:].split(b"\x00", count)
    if len(parts) <= count:
        raise ValueError("a package header ends inside a name")
    return [p.decode("utf-8", "replace") for p in parts[:count]]

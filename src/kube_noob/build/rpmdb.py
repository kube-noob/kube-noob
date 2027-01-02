"""The packages in an rpm database and the files of each, read from bytes (G620, G736).

rpm keeps one header per package, and has done so in three ways. Since RHEL 9 and Fedora 33 it is the table
``Packages(hnum, blob)`` of an SQLite file. RHEL 8 and before have a hash file of Berkeley DB (``Packages``), and SUSE
has rpm's own format (``Packages.db``, "NDB"). A header is two counts (index entries, data bytes), the
entries (tag, type, offset, count, each four bytes, big endian) and the data (rpm.org, "RPM V4 header format"). File
names are three tags: BASENAMES, and for each of them in DIRINDEXES a place in DIRNAMES.

The bytes come from an image nobody vouches for. They are opened in memory and read-only, the table is read only if it
is a table and not a view, and the query stops after a fixed amount of work. In the older two every page is read at
most once, and a database that does not add up is not read at all: half of the packages is no answer.
"""

from __future__ import annotations

import sqlite3
import struct
from dataclasses import dataclass

_VERSION, _RELEASE, _EPOCH, _ARCH, _SOURCE = 1001, 1002, 1003, 1022, 1044
_NAME, _DIRINDEXES, _BASENAMES, _DIRNAMES = 1000, 1116, 1117, 1118
_INT32, _STRING, _STRING_ARRAY = 4, 6, 8
_SQLITE, _NDB = b"SQLite format 3\x00", b"RpmP"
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


def known(data: bytes) -> bool:
    """Whether this is a database of one of the three kinds, whole or not."""
    return data.startswith((_SQLITE, _NDB)) or _order(data) != ""


def packages(data: bytes) -> list[list[str]] | None:
    """The files of each package, or None when this is not a database it can read."""
    held = headers(data)
    return None if held is None else [h.files for h in held]


def headers(data: bytes) -> list[Header] | None:
    """Each package, or None when this is not a database it can read."""
    if not data.startswith(_SQLITE):
        try:
            return [_header(b) for b in (_ndb(data) if data.startswith(_NDB) else _bdb(data))]
        except (ValueError, struct.error, MemoryError):
            return None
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


# -- Berkeley DB ------------------------------------------------------------------------------------------------------

_HASH_MAGIC, _PAGE = 0x00061561, 26  # bytes before what a page holds
_META, _HASH, _HASH_UNSORTED, _OVERFLOW = 8, 13, 2, 7
_INLINE, _OFFPAGE = 1, 3


def _order(data: bytes) -> str:
    """The byte order of a hash file of Berkeley DB, "" when it is none."""
    return next((o for o in "<>" if len(data) >= 512 and struct.unpack_from(f"{o}I", data, 12)[0] == _HASH_MAGIC), "")


def _bdb(data: bytes) -> list[bytes]:
    """The value of each record (db_page.h of Berkeley DB 4 and 5). A page of the hash holds its items from the end, and
    a table of where each begins: a key, its value, the next key. A value that is too long for a page is on a chain of
    pages of its own, which is every package. The record with the number 0 is rpm's own and holds the next number."""
    o = _order(data)
    if not o:
        raise ValueError("not a hash file")
    size, kind = struct.unpack_from(f"{o}I", data, 20)[0], data[25]
    if size < 512 or size > 65536 or size & (size - 1) or kind != _META or data[24] or len(data) % size:
        raise ValueError("the first page is not one")
    out: list[bytes] = []
    chained: set[int] = set()  # pages that hold a part of a value
    empty, parts = set(), set()
    for n in range(1, len(data) // size):
        at = n * size
        kind = data[at + 25]
        if kind == _OVERFLOW:
            parts.add(n)
        elif kind == 0:
            empty.add(n)
        elif kind not in (_HASH, _HASH_UNSORTED):
            raise ValueError("a page of a kind that a hash file has none of")
        if kind not in (_HASH, _HASH_UNSORTED):
            continue
        count = struct.unpack_from(f"{o}H", data, at + 20)[0]
        if count % 2 or _PAGE + 2 * count > size:
            raise ValueError("a page with a key and no value")
        places = struct.unpack_from(f"{o}{count}H", data, at + _PAGE)
        for i in range(0, count, 2):
            key, value = (_item(data, o, size, at, places, j, chained) for j in (i, i + 1))
            if len(key) != 4:
                raise ValueError("a key that is no number")
            if key != b"\0\0\0\0":
                out.append(value)
            elif len(value) != 4:
                raise ValueError("a package without a number")
            if len(out) > MAX_PACKAGES:
                raise ValueError("too many packages")
    # Every page has to be accounted for, or packages can be missing without a word: one with a part of a value is on
    # some chain, and one of no kind is on the list of free pages or was never written.
    free, page = set(), struct.unpack_from(f"{o}I", data, 28)[0]
    while page and page in empty and page not in free:
        free.add(page)
        page = struct.unpack_from(f"{o}I", data, page * size + 16)[0]
    if page or parts != chained or [n for n in empty - free if any(data[n * size : n * size + _PAGE])]:
        raise ValueError("pages that nothing leads to")
    return out


def _item(data: bytes, o: str, size: int, at: int, places: tuple[int, ...], n: int, seen: set[int]) -> bytes:
    begin, end = places[n], places[n - 1] if n else size
    if not _PAGE + 2 * len(places) <= begin < end <= size:
        raise ValueError("an item outside its page")
    kind = data[at + begin]
    if kind == _INLINE:
        return data[at + begin + 1 : at + end]
    if kind != _OFFPAGE or end - begin < 12:
        raise ValueError("an item of a kind that rpm does not write")
    page, length = struct.unpack_from(f"{o}II", data, at + begin + 4)
    out = bytearray()
    while page:
        here = page * size
        if page in seen or here + size > len(data) or data[here + 25] != _OVERFLOW:
            raise ValueError("a chain of pages that leads nowhere, or to one that is another's")
        seen.add(page)
        held = struct.unpack_from(f"{o}H", data, here + 22)[0]
        if held > size - _PAGE:
            raise ValueError("a page that holds more than it can")
        out += data[here + _PAGE : here + _PAGE + held]
        page = struct.unpack_from(f"{o}I", data, here + 16)[0]
    if len(out) != length:
        raise ValueError("a value of another length")
    return bytes(out)


# -- rpm's own format --------------------------------------------------------------------------------------------------


def _ndb(data: bytes) -> list[bytes]:
    """The value of each record (lib/backend/ndb/rpmpkg.c). The first pages are a table of where each package is, in
    blocks of 16 bytes, and there it has a head and a tail of its own."""
    version, _generation, pages = struct.unpack_from("<III", data, 4)
    if version != 0 or not 0 < pages <= 2048 or pages * 4096 > len(data):
        raise ValueError("the head is not one")
    held: dict[int, tuple[int, int, int]] = {}  # the number of a package -> where its blocks are, and its length
    for at in range(32, pages * 4096, 16):
        mark, index, block, blocks = struct.unpack_from("<4sIII", data, at)
        if mark != b"Slot":
            raise ValueError("a slot that is none")
        if index == 0:
            continue
        begin = block * 16
        head, number, _generation, length = struct.unpack_from("<4sIII", data, begin)
        # the head, the value, what fills its last block up, and a tail of 12 bytes
        if head != b"BlbS" or number != index or (length + 16 + 12 + 15) // 16 != blocks or index in held:
            raise ValueError("a package that is not where the table says")
        held[index] = (begin, begin + blocks * 16, length)
    # One that is taken away is overwritten with zeros. So what is left of the file holds no package, and no two share
    # a place.
    out, end = [], pages * 4096
    for begin, until, length in [*sorted(held.values()), (len(data), len(data), 0)]:
        if begin < end or until > len(data) or any(data[end:begin]):
            raise ValueError("packages that share a place, or one that the table leaves out")
        if length:
            out.append(data[begin + 16 : begin + 16 + length])
        end = until
    return out


# -- one package ------------------------------------------------------------------------------------------------------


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

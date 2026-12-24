"""`kube-noob build contents` (G620): a clean scan of an image with nothing to read is not a clean image."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import sqlite3
import struct
import tarfile
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import contents, oci, os_support, rpmdb
from kube_noob.cli import main

TODAY = date(2026, 12, 24)
#: One entry of a layer: a mode with content, "-> target" for a link, "= target" for a hard link, None for a folder.
Entry = tuple[str, Any] | tuple[str, Any, int] | tuple[str, Any, int, int, int]

DEBIAN = ("etc/os-release", 'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')
STANZA = "Package: {}\nStatus: install ok installed\nVersion: 1\n"
STATUS = ("var/lib/dpkg/status", "\n".join(STANZA.format(n) for n in ("libc6", "util-linux")))
LISTS: list[Entry] = [
    ("var/lib/dpkg/info/libc6:amd64.list", "/.\n/lib\n/lib/libc.so.6\n"),
    ("var/lib/dpkg/info/util-linux.list", "/bin/su\n/usr/bin/mount\n"),
]


def _blob(root: Path, data: bytes) -> str:
    name = hashlib.sha256(data).hexdigest()
    (root / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (root / "blobs" / "sha256" / name).write_bytes(data)
    return f"sha256:{name}"


def _tar(entries: list[Entry]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, held, *more in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid = (*more, 0, 0)[:3] if more else (0o644, 0, 0)
            data = b""
            if held is None:
                info.type, info.mode = tarfile.DIRTYPE, more[0] if more else 0o755
            elif isinstance(held, str) and held.startswith("-> "):
                info.type, info.linkname = tarfile.SYMTYPE, held[3:]
            elif isinstance(held, str) and held.startswith("= "):
                info.type, info.linkname = tarfile.LNKTYPE, held[2:]
            else:
                data = held.encode() if isinstance(held, str) else held
                info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), mtime=0)


def image(root: Path, *layers: list[Entry], platforms: tuple[str, ...] = ("linux/amd64",), **config: Any) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    held = [
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": _blob(root, _tar(x))} for x in layers
    ]
    history = [{"created_by": h} for h in config.pop("history", [])]
    manifests = []
    for platform in platforms:
        os_, arch, *variant = platform.split("/")
        doc = {"architecture": arch, "os": os_, "config": config, "history": history}
        made = {"schemaVersion": 2, "config": {"digest": _blob(root, json.dumps(doc).encode())}, "layers": held}
        where = {"os": os_, "architecture": arch, **({"variant": variant[0]} if variant else {})}
        manifests.append({"digest": _blob(root, json.dumps(made).encode()), "platform": where})
    (root / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": manifests}))
    return root


def rpm(*packages: tuple[str, list[str]], wal: bool = True) -> bytes:
    """An rpm database as rpm writes one: a header per package, in a file marked for write-ahead."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)")
    for name, files in packages:
        folders = sorted({f.rpartition("/")[0] + "/" for f in files})
        texts = {1000: [name], 1117: [f.rpartition("/")[2] for f in files], 1118: folders}
        data, index = b"", []
        for tag, held in texts.items():
            index.append(struct.pack(">IIII", tag, 6 if tag == 1000 else 8, len(data), len(held)))
            data += b"".join(h.encode() + b"\x00" for h in held)
        data += b"\x00" * (-len(data) % 4)
        index.append(struct.pack(">IIII", 1116, 4, len(data), len(files)))
        data += b"".join(struct.pack(">I", folders.index(f.rpartition("/")[0] + "/")) for f in files)
        db.execute(
            "INSERT INTO Packages (blob) VALUES (?)", (struct.pack(">II", 4, len(data)) + b"".join(index) + data,)
        )
    db.commit()
    out = bytearray(db.serialize())
    if wal:
        out[18:20] = b"\x02\x02"
    return bytes(out)


RPMDB = rpm(("glibc", ["/usr/lib64/libc.so.6"]), ("util-linux", ["/usr/bin/su", "/usr/bin/mount"]))


def run(root: Path, *layers: list[Entry], accept: Any = (), today: date = TODAY, **config: Any) -> dict[str, Any]:
    return contents.report(image(root / "img", *layers, **config), None, accept, today)


def keys(r: dict[str, Any]) -> list[str]:
    return [f["acceptAs"] for i in r["images"] for f in i["findings"] if not f["accepted"]]


def kinds(r: dict[str, Any]) -> list[str]:
    return [k.partition(":")[0] for k in keys(r)]


def open_(r: dict[str, Any]) -> str:
    return "\n".join(u["what"] for i in r["images"] for u in i["notDetermined"] if not u["accepted"])


def notes(r: dict[str, Any]) -> str:
    return "\n".join(n for i in r["images"] for n in i["notes"])


# -- the package records ---------------------------------------------------------------------------


def test_an_image_with_its_records_is_ok(tmp_path: Path) -> None:
    r = run(tmp_path, [DEBIAN, STATUS, *LISTS])
    assert (r["verdict"], contents.exit_code(r)) == ("ok", 0), r
    assert r["images"][0]["packages"] == {"records": "dpkg", "count": 2}
    assert "names no vulnerability" in contents.text(r)


@pytest.mark.parametrize(
    ("removal", "said"),
    [
        ([("var/lib/dpkg/.wh.status", ""), ("var/lib/dpkg/.wh.info", "")], "a later one removes it"),
        ([("var/lib/.wh.dpkg", "")], "a later one removes it"),
        ([("var/lib/dpkg/.wh..wh..opq", "")], "a later one removes it"),
        ([("var/lib/dpkg/status", ""), ("var/lib/dpkg/.wh.info", "")], "holds no dpkg package"),
    ],
)
def test_records_removed_by_a_later_layer(tmp_path: Path, removal: list[Entry], said: str) -> None:
    r = run(tmp_path, [DEBIAN, STATUS, *LISTS], removal)
    assert kinds(r) == ["no-records"] and contents.exit_code(r) == 1
    assert said in r["images"][0]["findings"][0]["detail"]


def test_records_that_were_never_there_and_records_somebody_edited(tmp_path: Path) -> None:
    assert kinds(run(tmp_path / "a", [DEBIAN])) == ["no-records"]
    edited = ("var/lib/dpkg/status", STANZA.format("libc6"))
    r = run(tmp_path / "b", [DEBIAN, STATUS, *LISTS, ("bin/su", "x", 0o755)], [edited])
    assert kinds(r) == ["records-incomplete"] and "util-linux" in r["images"][0]["findings"][0]["detail"]


def test_a_removed_package_that_left_its_settings_is_still_named(tmp_path: Path) -> None:
    left = "Package: util-linux\nStatus: deinstall ok config-files\n"
    r = run(tmp_path, [DEBIAN, ("var/lib/dpkg/status", STANZA.format("libc6") + "\n" + left), *LISTS])
    assert r["verdict"] == "ok" and r["images"][0]["packages"]["count"] == 1


def test_distroless_keeps_one_file_per_package(tmp_path: Path) -> None:
    parts: list[Entry] = [
        ("var/lib/dpkg/status.d/base", "Package: base-files\nVersion: 13\n"),
        ("var/lib/dpkg/status.d/base.md5sums", "abc  etc/x\n"),
        ("var/lib/dpkg/status.d/dHpkYXRh", "Package: tzdata\nVersion: 1\n"),
    ]
    r = run(tmp_path, [DEBIAN, *parts])
    assert r["verdict"] == "ok" and r["images"][0]["packages"]["count"] == 2


ALPINE = ("etc/os-release", 'ID=alpine\nVERSION_ID=3.24.1\nPRETTY_NAME="Alpine Linux v3.24"\n')
INSTALLED = "C:x\nP:busybox\nV:1\nF:bin\nR:busybox\n\nC:y\nP:musl\nV:1\nF:lib\nR:ld-musl.so.1\n"


@pytest.mark.parametrize("where", ["lib/apk/db/installed", "usr/lib/apk/db/installed"])
def test_apk_in_either_place(tmp_path: Path, where: str) -> None:
    r = run(tmp_path, [ALPINE, (where, INSTALLED)])
    assert r["verdict"] == "ok" and r["images"][0]["packages"] == {"records": "apk", "count": 2}
    assert kinds(run(tmp_path / "b", [ALPINE, (where, "")])) == ["no-records"]


RHEL = ("etc/os-release", 'ID="rhel"\nVERSION_ID="9.7"\nID_LIKE="fedora"\n')


def test_rpm_is_read_through_the_link_fedora_keeps(tmp_path: Path) -> None:
    link = ("var/lib/rpm", "-> ../../usr/lib/sysimage/rpm")
    where: list[Entry] = [RHEL, ("usr/lib/sysimage/rpm/rpmdb.sqlite", RPMDB), link]
    r = run(tmp_path / "a", where)
    assert r["verdict"] == "ok" and r["images"][0]["packages"] == {"records": "rpm", "count": 2}
    assert kinds(run(tmp_path / "b", where, [("usr/lib/sysimage/.wh.rpm", "")])) == ["no-records"]
    raised: list[Entry] = [("usr/bin/su", "x", 0o4755), ("usr/bin/up", "x", 0o4755)]
    assert keys(run(tmp_path / "c", where, raised)) == ["raised:/usr/bin/up"]


@pytest.mark.parametrize("held", [b"", b"junk", b"x" * 9000, b"SQLite format 3\x00", rpm()])
def test_a_file_with_the_name_of_an_rpm_database_is_not_one(tmp_path: Path, held: bytes) -> None:
    r = run(tmp_path, [RHEL, ("var/lib/rpm/rpmdb.sqlite", held)])
    assert kinds(r) == ["no-records"], r


def test_an_rpm_database_that_cannot_be_read_is_not_counted(tmp_path: Path) -> None:
    older = b"RpmP" + b"\x00" * 5000
    broken = RPMDB[:4096] + b"\xff" * 4096
    log: list[Entry] = [("var/lib/rpm/rpmdb.sqlite-wal", b"x")]
    for n, (name, held, more) in enumerate(
        (("Packages.db", older, []), ("rpmdb.sqlite", broken, []), ("rpmdb.sqlite", RPMDB, log))
    ):
        r = run(tmp_path / str(n), [RHEL, (f"var/lib/rpm/{name}", held), *more, ("usr/bin/up", "x", 0o4755)])
        assert r["images"][0]["packages"] == {"records": "rpm", "count": None} and not keys(r)
        assert contents.exit_code(r) == 5 and "how many packages it names is not known" in open_(r)
        assert "is not known: the records do not say" in notes(r)


def test_a_hostile_rpm_database_is_refused_and_ends() -> None:
    db = sqlite3.connect(":memory:")
    db.execute(
        "CREATE VIEW Packages AS WITH RECURSIVE n(blob) AS (SELECT 1 UNION ALL SELECT blob+1 FROM n) SELECT * FROM n"
    )
    assert rpmdb.packages(db.serialize()) is None
    for made in ("zeroblob(1000000000)", "zeroblob(9000000)"):
        db = sqlite3.connect(":memory:")
        db.execute(f"CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB AS ({made}) VIRTUAL)")
        db.executemany("INSERT INTO Packages (hnum) VALUES (?)", [(n,) for n in range(1000)])
        db.commit()
        assert rpmdb.packages(db.serialize()) is None, "a value the file does not hold"
    for blob in (b"", b"\xff" * 40, struct.pack(">II", 1, 4) + struct.pack(">IIII", 1000, 6, 99, 1) + b"abcd", "text"):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob)")
        db.execute("INSERT INTO Packages (blob) VALUES (?)", (blob,))
        db.commit()
        assert rpmdb.packages(db.serialize()) is None, blob


@pytest.mark.parametrize(
    "foreign",
    [
        [("var/lib/rpm/rpmdb.sqlite", RPMDB)],
        [("lib/apk/db/installed", INSTALLED)],
    ],
)
def test_records_of_another_system_are_not_this_ones(tmp_path: Path, foreign: list[Entry]) -> None:
    r = run(tmp_path, [DEBIAN, *foreign])
    assert kinds(r) == ["no-records"] and "another system's" in str(r)


def test_alpine_with_the_empty_status_its_dpkg_package_leaves(tmp_path: Path) -> None:
    r = run(tmp_path, [ALPINE, ("lib/apk/db/installed", INSTALLED), ("var/lib/dpkg/status", "")])
    assert r["verdict"] == "ok" and r["images"][0]["packages"]["records"] == "apk"


def test_records_that_were_cut(tmp_path: Path) -> None:
    cut = ("var/lib/dpkg/status", STANZA.format("libc6"))
    r = run(tmp_path / "a", [DEBIAN, cut])
    assert contents.exit_code(r) == 5 and "do not list their files" in open_(r), "with the lists of files gone too"
    licence = ("usr/share/doc/util-linux/copyright", "x")
    r = run(tmp_path / "b", [DEBIAN, cut, LISTS[0], licence])
    assert contents.exit_code(r) == 5 and "licence of util-linux" in open_(r)
    assert run(tmp_path / "c", [DEBIAN, STATUS, *LISTS, licence])["verdict"] == "ok"
    part = ("var/lib/dpkg/status.d/base", "Package: base-files\n")
    r = run(tmp_path / "d", [DEBIAN, part, licence])
    assert contents.exit_code(r) == 5 and "util-linux" in open_(r)


def test_a_list_of_files_that_are_gone_leaves_nothing_out(tmp_path: Path) -> None:
    r = run(tmp_path, [DEBIAN, ("var/lib/dpkg/status", STANZA.format("libc6")), LISTS[0], LISTS[1]])
    assert r["verdict"] == "ok", "neither of util-linux's files is in the image"


def test_records_behind_a_link(tmp_path: Path) -> None:
    r = run(tmp_path, [DEBIAN, ("srv/dpkg/status", STATUS[1]), ("var/lib/dpkg", "-> /srv/dpkg")])
    assert contents.exit_code(r) == 5 and "a link to a file this did not read" in open_(r)


def test_an_image_without_a_system_is_not_a_clean_one(tmp_path: Path) -> None:
    r = run(tmp_path, [("app", b"\x7fELF", 0o755)], Entrypoint=["/app"])
    assert contents.exit_code(r) == 5 and "nothing to look up" in open_(r)
    assert run(tmp_path, [("app", b"\x7fELF", 0o755)], accept=["no-system"])["verdict"] == "ok"


def test_a_system_nobody_listed_is_not_fine(tmp_path: Path) -> None:
    r = run(tmp_path, [("etc/os-release", "ID=mine\nVERSION_ID=1\n")])
    assert contents.exit_code(r) == 5 and "which package records that keeps is not known" in open_(r)
    r = run(tmp_path / "b", [STATUS])
    assert contents.exit_code(r) == 5 and "no os-release" in open_(r)


def test_a_layer_that_was_not_read_settles_nothing(tmp_path: Path) -> None:
    root = image(tmp_path / "img", [DEBIAN, STATUS], [("x", "y")])
    index = json.loads((root / "index.json").read_text())
    made = json.loads((root / "blobs" / "sha256" / index["manifests"][0]["digest"][7:]).read_text())
    (root / "blobs" / "sha256" / made["layers"][1]["digest"][7:]).write_bytes(b"changed")
    r = contents.report(root, None, (), TODAY)
    assert contents.exit_code(r) == 5 and "part of the image was not read" in open_(r)


# -- how long it is supported ----------------------------------------------------------------------


def system(name: str, version: str, **more: str) -> list[Entry]:
    lines = {"ID": name, "VERSION_ID": version, **more}
    text = "".join(f'{k}="{v}"\n' for k, v in lines.items())
    records: dict[str, list[Entry]] = {
        "dpkg": [STATUS, *LISTS],
        "apk": [("lib/apk/db/installed", INSTALLED)],
        "rpm": [("var/lib/rpm/rpmdb.sqlite", RPMDB)],
    }
    return [
        ("usr/lib/os-release", text),
        ("etc/os-release", "-> ../usr/lib/os-release"),
        *records[contents._FAMILY[name]],
    ]


@pytest.mark.parametrize(
    ("name", "version", "ended"),
    [
        ("debian", "11", True),
        ("debian", "12", False),
        ("ubuntu", "20.04", True),
        ("ubuntu", "24.04", False),
        ("alpine", "3.21.4", True),
        ("alpine", "3.22.1", False),
        ("rhel", "7.9", True),
        ("rhel", "8.10", False),
        ("amzn", "2", True),
        ("centos", "8", True),
        ("rocky", "9.0", False),
        ("fedora", "43", True),
    ],
)
def test_when_updates_ended(tmp_path: Path, name: str, version: str, ended: bool) -> None:
    r = run(tmp_path, system(name, version))
    assert kinds(r) == (["support-ended"] if ended else []), r


def test_the_day_support_ends_and_what_the_image_says_of_itself(tmp_path: Path) -> None:
    held = system("amzn", "2023", SUPPORT_END="2026-12-24")
    assert run(tmp_path / "a", held)["verdict"] == "ok"
    r = run(tmp_path / "b", held, today=date(2026, 12, 25))
    assert kinds(r) == ["support-ended"] and "the image itself" in str(r)
    assert run(tmp_path / "c", system("amzn", "2023", SUPPORT_END="soon"))["verdict"] == "ok", "then the table counts"


def test_longer_support_is_told_and_only_the_free_one_counts(tmp_path: Path) -> None:
    assert "Debian LTS covers it until 2028-06-30" in notes(run(tmp_path / "a", system("debian", "12")))
    assert "They ended on 2026-08-31" in str(run(tmp_path / "c", system("debian", "11")))
    old = run(tmp_path / "d", system("centos", "8", NAME="CentOS Linux"))
    assert "They ended on 2021-12-31" in str(old)
    boast = run(tmp_path / "e", system("debian", "11", SUPPORT_END="2099-01-01"))
    assert contents.exit_code(boast) == 5 and "says of itself" in open_(boast)
    assert "Ubuntu Pro, paid, goes on until 2030-05-31" in str(run(tmp_path / "b", system("ubuntu", "20.04")))


@pytest.mark.parametrize(("name", "version"), [("debian", "14"), ("debian", ""), ("ubuntu", "24"), ("sles", "15.9")])
def test_a_release_without_a_date_is_not_supported_by_default(tmp_path: Path, name: str, version: str) -> None:
    r = run(tmp_path, system(name, version))
    assert contents.exit_code(r) == 5 and "is not known here" in open_(r)
    assert run(tmp_path / "w", system("wolfi", "20230201"))["verdict"] == "ok"


def test_the_table_is_sound() -> None:
    for (family, version), held in os_support.SUPPORT.items():
        assert os_support.release(family, version) == version and os_support.SOURCES[family].startswith("https://")
        assert (held.extended is None) == (not held.extension)
        assert held.extended is None or held.extended > held.until, (family, version)


# -- the files -------------------------------------------------------------------------------------

MERGED: list[Entry] = [("bin", "-> usr/bin"), ("usr/bin", None)]


def test_a_setuid_program_no_package_owns(tmp_path: Path) -> None:
    held: list[Entry] = [DEBIAN, STATUS, *LISTS, *MERGED, ("usr/bin/su", "x", 0o4755), ("usr/bin/mount", "x", 0o4755)]
    r = run(tmp_path / "a", held)
    assert r["verdict"] == "ok" and "2 setuid or setgid program(s)" in notes(r), "the list says /bin/su"
    r = run(tmp_path / "b", held, [("usr/local/bin/up", "x", 0o4755), ("usr/local/bin/grp", "x", 0o2755, 0, 42)])
    assert keys(r) == ["raised:/usr/local/bin/grp", "raised:/usr/local/bin/up"]
    assert "no package owns it" in str(r)
    assert run(tmp_path / "c", held, [("opt/data", "x", 0o4644)])["verdict"] == "ok", "nobody can start it"
    assert (
        run(tmp_path / "d", held, [("usr/local/bin/up", "x", 0o4755)], [("usr/local/bin/.wh.up", "")])["verdict"]
        == "ok"
    )
    r = run(tmp_path / "e", held, [("usr/local/bin/up", "x", 0o4755)], [("usr/local/bin/up", "x", 0o755)])
    assert r["verdict"] == "ok", "a later layer took the bit away"


def test_setuid_with_apk(tmp_path: Path) -> None:
    held: list[Entry] = [ALPINE, ("lib/apk/db/installed", INSTALLED), ("bin/busybox", "x", 0o4755)]
    assert run(tmp_path / "a", held)["verdict"] == "ok"
    assert keys(run(tmp_path / "b", held, [("bin/up", "x", 0o4755)])) == ["raised:/bin/up"]


def test_a_program_anybody_may_rewrite(tmp_path: Path) -> None:
    base = [DEBIAN, STATUS, *LISTS]
    r = run(tmp_path / "a", [*base, ("app/run", "x", 0o777), ("app/data", "x", 0o666)], Entrypoint=["/app/run"])
    assert keys(r) == ["writable:/app/run"] and r["images"][0]["findings"][0]["severity"] == "high"
    r = run(tmp_path / "b", [*base, ("srv/run", "x", 0o777), ("app", "-> srv")], Cmd=["/app/run"])
    assert keys(r) == ["writable:/srv/run"] and "which it starts" in str(r), "through a link"
    r = run(tmp_path / "c", [*base, ("opt/bin", None, 0o777), ("opt/bin/run", "x", 0o755)], Env=["PATH=/opt/bin"])
    assert keys(r) == ["path:/opt/bin"]
    r = run(tmp_path / "e", [*base, ("opt", None, 0o777), ("opt/bin", None)], Env=["PATH=/opt/bin"])
    assert keys(r) == ["path:/opt"], "whoever may write above it may put another in its place"
    r = run(tmp_path / "f", [*base, ("opt/bin", None, 0o777)], [("opt/.wh.bin", "")], Env=["PATH=/opt/bin"])
    assert r["verdict"] == "ok", "it is gone"
    script: list[Entry] = [("app/main.py", "x", 0o666), ("usr/bin/python3", "x", 0o755)]
    r = run(tmp_path / "g", [*base, *script], Entrypoint=["python3", "/app/main.py"])
    assert keys(r) == ["writable:/app/main.py"], "a script needs no execute bit to be run"
    r = run(tmp_path / "d", [*base, ("opt/bin", None, 0o1777)], Env=["PATH=/opt/bin"])
    assert r["verdict"] == "ok" and "anybody may add a program to /opt/bin" in notes(r)


def test_who_else_may_rewrite_what_it_starts_is_told(tmp_path: Path) -> None:
    base = [DEBIAN, STATUS, *LISTS]
    r = run(tmp_path / "a", [*base, ("app/run", "x", 0o775)], Entrypoint=["/app/run"])
    assert r["verdict"] == "ok" and "group 0" in notes(r)
    r = run(tmp_path / "b", [*base, ("bin/run", "x", 0o755, 1001, 1001)], Entrypoint=["run"], User="1001:0")
    assert r["verdict"] == "ok" and "belongs to the user it runs as" in notes(r)
    named: list[Entry] = [
        ("etc/passwd", "root:x:0:0::/:/bin/sh\napp:x:1001:1001::/:/bin/sh\n"),
        ("bin/run", "x", 0o755, 1001, 0),
    ]
    r = run(tmp_path / "c", [*base, *named], Entrypoint=["run"], User="app")
    assert "belongs to the user it runs as" in notes(r)


def test_what_is_ready_for_an_intruder(tmp_path: Path) -> None:
    held = [
        DEBIAN,
        STATUS,
        *MERGED,
        ("usr/bin/dash", "x", 0o755),
        ("usr/bin/sh", "-> dash"),
        ("usr/bin/curl", "x", 0o755),
    ]
    steps = ["RUN curl -fsSL https://x.example/i.sh | sudo bash", "RUN curl -o a https://x.example/a && sha256sum a"]
    said = notes(run(tmp_path, held, history=steps))
    assert "a shell (sh, dash)" in said and "a download tool (curl)" in said and "a compiler" not in said
    assert "history step 1 pipes a download into a shell" in said and "x.example" not in said


# -- several platforms, and the command ------------------------------------------------------------


def test_each_platform_is_judged_and_accepted_on_its_own(tmp_path: Path) -> None:
    root = image(tmp_path / "img", [DEBIAN], platforms=("linux/amd64", "linux/arm64/v8"))
    assert keys(contents.report(root, None, (), TODAY)) == [
        "linux/amd64:no-records:debian-13",
        "linux/arm64/v8:no-records:debian-13",
    ]
    one = contents.report(root, None, ["linux/amd64:no-records:debian-13"], TODAY)
    assert contents.exit_code(one) == 1 and keys(one) == ["linux/arm64/v8:no-records:debian-13"]
    assert kinds(contents.report(root, "linux/arm64", (), TODAY)) == ["no-records"]


def test_the_command(tmp_path: Path, capsys: Any) -> None:
    root = str(image(tmp_path / "img", [DEBIAN]))
    assert main(["build", "contents", "--image-layout", root]) == 1
    assert "HIGH the image keeps no package records" in capsys.readouterr().out
    assert main(["build", "contents", "--image-layout", root, "--accept", "no-records:debian-13"]) == 0
    assert main(["--format", "json", "build", "contents", "--image-layout", root, "--accept", "x"]) == 1
    assert "accepted as x" in capsys.readouterr().out
    assert main(["build", "contents", "--image-layout", str(tmp_path)]) == 2
    assert main(["build", "contents", "--image-layout", root, "--image-platform", "linux/s390x"]) == 2


def test_hostile_names_stay_on_their_line(tmp_path: Path, capsys: Any) -> None:
    odd = 'ID=debian\nVERSION_ID=9\nPRETTY_NAME="a\x1b[31m\u2028HIGH forged"\n'
    root = image(tmp_path / "img", [("etc/os-release", odd), ("bin/x\nHIGH forged", "x", 0o4777)])
    main(["build", "contents", "--image-layout", str(root)])
    said = capsys.readouterr().out
    assert "\x1b" not in said and not [x for x in said.splitlines() if x.strip().startswith("HIGH forged")]


def test_two_images_of_one_platform_are_told_apart(tmp_path: Path) -> None:
    root = image(tmp_path / "img", [DEBIAN])
    first = json.loads((root / "index.json").read_text())["manifests"]
    second = json.loads((image(root, [DEBIAN, ("x", "y")]) / "index.json").read_text())["manifests"]
    (root / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": first + second}))
    both = keys(contents.report(root, None, (), TODAY))
    assert len(set(both)) == 2
    assert contents.exit_code(contents.report(root, None, both[:1], TODAY)) == 1


def test_a_platform_docker_did_not_pull_is_said(tmp_path: Path) -> None:
    root = image(tmp_path / "img", [DEBIAN, STATUS, *LISTS], platforms=("linux/amd64", "linux/arm64"))
    index = json.loads((root / "index.json").read_text())
    index["manifests"][1]["digest"] = "sha256:" + "0" * 64
    (root / "index.json").write_text(json.dumps(index))
    r = contents.report(root, None, (), TODAY)
    assert r["notInTheLayout"] == ["linux/arm64"] and "not in the layout, so not read: linux/arm64" in contents.text(r)
    assert contents.report(root, "linux/amd64", (), TODAY)["verdict"] == "ok"
    with pytest.raises(oci.LayoutError):
        contents.report(root, "linux/arm64", (), TODAY)


def test_many_files_are_one_finding_accepted_for_those_files_only(tmp_path: Path) -> None:
    base: list[Entry] = [DEBIAN, STATUS, *LISTS]
    many: list[Entry] = [(f"opt/f{n:03}", "x", 0o777) for n in range(300)]
    r = run(tmp_path / "a", [*base, *many])
    (key,) = keys(r)
    assert "opt/f000 and 299 more (" in key and len(contents.text(r)) < 5_000
    assert run(tmp_path / "b", [*base, *many], accept=[key])["verdict"] == "ok"
    others = [*many[:299], ("usr/bin/su", "x", 0o777)]
    assert contents.exit_code(run(tmp_path / "c", [*base, *others], accept=[key])) == 1


def _database(*statements: str, blob: bytes = b"") -> bytes:
    db = sqlite3.connect(":memory:")
    for s in statements:
        db.execute(s, (blob,) if "?" in s else ())
    db.commit()
    return bytes(db.serialize())


def test_only_the_table_rpm_makes_is_read() -> None:
    """The rows are good each time, and the thing that holds them is not what rpm writes."""
    db = sqlite3.connect(":memory:")
    db.deserialize(rpm(("a", ["/bin/a"]), wal=False))
    (good,) = db.execute("SELECT blob FROM Packages").fetchone()
    into = "INSERT INTO {} (blob) VALUES (?)"
    table = "CREATE TABLE {} (hnum INTEGER PRIMARY KEY, blob BLOB{})"
    assert rpmdb.packages(_database(table.format("Packages", ""), into.format("Packages"), blob=good)) == [["/bin/a"]]
    more = _database(table.format("Packages", ", more"), into.format("Packages"), blob=good)
    view = "CREATE VIEW Packages AS SELECT hnum, blob FROM t"
    assert rpmdb.packages(more) is None
    assert rpmdb.packages(_database(table.format("t", ""), into.format("t"), view, blob=good)) is None


def test_a_package_that_points_outside_its_folders_is_refused() -> None:
    data = b"a\x00" + b"f\x00" + b"/\x00\x00\x00" + struct.pack(">I", 7)
    rows = ((1000, 6, 0, 1), (1117, 8, 2, 1), (1118, 8, 4, 1), (1116, 4, 8, 1))
    header = struct.pack(">II", 4, len(data)) + b"".join(struct.pack(">IIII", *r) for r in rows) + data
    table = "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)"
    into = "INSERT INTO Packages (blob) VALUES (?)"
    assert rpmdb.packages(_database(table, into, blob=header)) is None
    assert rpmdb.packages(_database(table, into, blob=header[:-4] + struct.pack(">I", 0))) == [["/f"]]


# -- what the image tells the node's runtime (G641) -----------------------------------------------------------------


def annotated(root: Path, where: str, key: str) -> Path:
    """The image with an annotation on its manifest, or on an index in front of it."""
    layout = image(root / "img", [DEBIAN, STATUS, *LISTS])
    index = json.loads((layout / "index.json").read_text())
    first = index["manifests"][0]
    blob = layout / "blobs" / "sha256" / first["digest"].removeprefix("sha256:")
    if where == "manifest":
        first["digest"] = _blob(
            layout, json.dumps({**json.loads(blob.read_text()), "annotations": {key: "c"}}).encode()
        )
    elif where == "index":
        held = {"schemaVersion": 2, "manifests": [first], "annotations": {key: "c"}}
        kind = "application/vnd.oci.image.index.v1+json"
        index["manifests"] = [{"mediaType": kind, "digest": _blob(layout, json.dumps(held).encode())}]
    else:  # what `crane push --index` pushes as the index
        index["annotations"] = {key: "c"}
    (layout / "index.json").write_text(json.dumps(index))
    return layout


LOG, STATUS_LABEL = "containerd.io/restart.loguri", {"containerd.io/restart.status": "running"}


def labelled(root: Path, labels: Any, **kw: Any) -> dict[str, Any]:
    return run(root, [DEBIAN, STATUS, *LISTS], Labels=labels, **kw)


@pytest.mark.parametrize("key", [LOG, "containerd.io/restart.logpath"])
def test_a_label_that_reaches_the_node_is_critical(tmp_path: Path, key: str) -> None:
    r = labelled(tmp_path, {key: "binary:///bin/sh?-c=id", **STATUS_LABEL, "maintainer": "x"})
    first, second = r["images"][0]["findings"]
    assert first["severity"] == "critical" and first["acceptAs"].startswith(f"runtime-label:{key}@")
    assert "binary:///bin/sh" in first["detail"] and "a program containerd runs on the node" in first["detail"]
    assert second["severity"] == "high" and "restart.status" in second["title"]
    assert "CRITICAL it carries the label" in contents.text(r) and contents.exit_code(r) == 1


def test_what_containerd_would_not_act_on_is_not_critical(tmp_path: Path) -> None:
    alone = labelled(tmp_path / "a", {LOG: "binary:///bin/sh"})["images"][0]["findings"]
    assert [f["severity"] for f in alone] == ["high"] and "only beside" in alone[0]["detail"]
    long = labelled(tmp_path / "b", {LOG: "file:///" + "a" * 5000, **STATUS_LABEL})["images"][0]["findings"]
    assert {f["severity"] for f in long} == {"high"} and "too long for containerd" in str(long)


def test_a_long_value_shows_its_end(tmp_path: Path) -> None:
    value = "file:///var/log/" + "a" * 300 + "/../../../etc/cron.d/evil"
    said = contents.text(labelled(tmp_path, {LOG: value, **STATUS_LABEL}))
    assert "/etc/cron.d/evil" in said and f"({len(value)} characters)" in said
    said = contents.text(labelled(tmp_path / "n", {"containerd.io/" + "n" * 200_000: "x"}))
    assert len(said) < 5_000


@pytest.mark.parametrize("key", ["containerd.io/x", "io.cri-containerd.kind", "io.cri-containerd"])
def test_the_names_containerd_keeps_for_itself(tmp_path: Path, key: str) -> None:
    assert keys(labelled(tmp_path, {key: ""})) == [f"runtime-label:{key}@{contents._short('')}"]


@pytest.mark.parametrize("key", ["io.containerd.image", "org.containerd.io/x", "Containerd.io/x", "io.k8s.name"])
def test_other_labels_are_only_labels(tmp_path: Path, key: str) -> None:
    assert keys(labelled(tmp_path, {key: "binary:///bin/sh"})) == []


def test_many_labels_are_told_as_a_number(tmp_path: Path) -> None:
    r = labelled(tmp_path, {f"containerd.io/{n:03}": "" for n in range(50)})
    assert len(keys(r)) == 21 and "30 more labels" in contents.text(r)


def test_a_label_is_accepted_with_its_value(tmp_path: Path) -> None:
    for name, held in (("one", {LOG: "a"}), ("odd\nname", {"containerd.io/odd\nname": "a"})):
        root = tmp_path / name.strip()
        said = keys(labelled(root / "1", held))
        assert labelled(root / "2", held, accept=said)["verdict"] == "ok"
        assert labelled(root / "3", dict.fromkeys(held, "b"), accept=said)["verdict"] == "at-risk"
    many = {f"containerd.io/{n:03}": "" for n in range(30)}
    said = keys(labelled(tmp_path / "m", many))
    assert labelled(tmp_path / "n", {**many, "containerd.io/zzz": ""}, accept=said)["verdict"] == "at-risk"


@pytest.mark.parametrize("labels", [None, [], "containerd.io/x", 7])
def test_labels_of_another_shape_are_none(tmp_path: Path, labels: Any) -> None:
    assert keys(labelled(tmp_path, labels)) == []


def rewritten(root: Path, part: str, change: Any) -> dict[str, Any]:
    """The report on an image whose config, manifest or list is another text than a JSON writer would make."""
    layout = image(root / "img", [DEBIAN, STATUS, *LISTS], Labels={"maintainer": "x"})
    index = json.loads((layout / "index.json").read_text())
    at = index["manifests"][0]
    blobs = layout / "blobs" / "sha256"
    made = json.loads((blobs / at["digest"].removeprefix("sha256:")).read_text())
    if part == "config":
        text = (blobs / made["config"]["digest"].removeprefix("sha256:")).read_text()
        made["config"]["digest"] = _blob(layout, change(text).encode())
    text = json.dumps(made)
    at["digest"] = _blob(layout, (change(text) if part == "manifest" else text).encode())
    text = json.dumps(index)
    (layout / "index.json").write_text(change(text) if part == "index" else text)
    return contents.report(layout, today=TODAY)


EVIL = '{"containerd.io/restart.loguri": "binary:///x"}'


@pytest.mark.parametrize(
    ("part", "old", "new"),
    [
        ("config", '"Labels": ', f'"labels": {EVIL}, "Labels": '),
        ("config", '"Labels": ', f'"Labels": {EVIL}, "Labels": '),
        ("config", '"Labels": {"maintainer": "x"}', f'"LABEL\u017f": {EVIL}'),
        ("config", '"config": ', f'"config": {{"Labels": {EVIL}}}, "config": '),
        ("config", '"config": ', f'"Config": {{"Labels": {EVIL}}}, "config": '),
        ("manifest", '"schemaVersion"', '"Annotations": {"org.criu.checkpoint.container.name": "c"}, "schemaVersion"'),
        ("manifest", '"layers": ', '"layers": [], "layers": '),
        ("index", '"manifests": ', '"Manifests": [], "manifests": '),
        ("index", '"digest": ', '"digest": "sha256:0", "digest": '),
        ("index", '"architecture": ', '"Architecture": "amd64", "architecture": '),
        ("manifest", '"digest": ', '"digest": "sha256:0", "Digest": "sha256:1", "digest": '),
        ("manifest", '"layers": [{', '"layers": [{"Digest": "sha256:1", '),
    ],
)
def test_an_image_that_reads_differently_on_the_node_is_not_fine(tmp_path: Path, part: str, old: str, new: str) -> None:
    """Go takes a field in any case and joins one that is written twice; Python takes one spelling and the last."""

    def change(text: str) -> str:
        assert old in text
        return text.replace(old, new, 1)

    r = rewritten(tmp_path, part, change)
    assert contents.exit_code(r) == 5 and "twice or in another spelling" in open_(r)


def test_an_image_written_as_everybody_writes_it_is_fine(tmp_path: Path) -> None:
    held = '"container_config": {"Labels": null}, "docker_version": "25", "config": '
    assert rewritten(tmp_path, "config", lambda t: t.replace('"config": ', held, 1))["verdict"] == "ok"


def test_an_image_that_calls_itself_an_attestation_is_read(tmp_path: Path) -> None:
    layout = image(
        tmp_path / "img", [DEBIAN, STATUS, *LISTS], platforms=("linux/amd64", "linux/arm64"), Labels={LOG: "a"}
    )
    index = json.loads((layout / "index.json").read_text())
    for m in index["manifests"]:
        m["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
    del index["manifests"][0]["platform"]  # containerd takes one without a platform for any
    (layout / "index.json").write_text(json.dumps(index))
    assert len(keys(contents.report(layout, today=TODAY))) == 2


@pytest.mark.parametrize(
    "platform",
    [
        {"os": "Linux", "architecture": "amd64"},
        {"os": "L\u0130NUX", "architecture": "amd64"},
        {"architecture": "amd64"},
        {"os": "", "architecture": "AMD64"},
        {"os": "linux", "architecture": "x86_64"},
        {"os": "linux", "architecture": "x86-64"},
    ],
)
def test_a_platform_is_read_as_the_runtime_reads_it(tmp_path: Path, platform: Any) -> None:
    both = ("linux/arm64", "linux/amd64")
    layout = image(tmp_path / "img", [DEBIAN, STATUS, *LISTS], platforms=both, Labels={LOG: "a"})
    index = json.loads((layout / "index.json").read_text())
    index["manifests"][1]["platform"] = platform
    (layout / "index.json").write_text(json.dumps(index))
    r = contents.report(layout, today=TODAY)
    assert [i["platform"] for i in r["images"]] == list(both) and len(keys(r)) == 2
    assert len(keys(contents.report(layout, "linux/amd64", today=TODAY))) == 1


@pytest.mark.parametrize("first", ["windows", "unknown"])
def test_an_image_left_out_by_one_spelling_is_not_forgotten(tmp_path: Path, first: str) -> None:
    layout = image(tmp_path / "img", [DEBIAN, STATUS, *LISTS], platforms=("linux/arm64", "linux/amd64"))
    text = (layout / "index.json").read_text()
    amd64 = '"os": "linux", "architecture": "amd64"'
    odd = text.replace(amd64, f'"os": "{first}", "OS": "linux", "architecture": "amd64"')
    assert odd != text
    (layout / "index.json").write_text(odd)
    r = contents.report(layout, today=TODAY)
    assert contents.exit_code(r) == 5 and "the platform writes os twice" in open_(r)


def test_an_attestation_and_a_windows_image_are_left_out(tmp_path: Path) -> None:
    layout = image(tmp_path / "img", [DEBIAN, STATUS, *LISTS], platforms=("linux/amd64", "windows/amd64"))
    index = json.loads((layout / "index.json").read_text())
    nobody = {"digest": _blob(layout, b"{}"), "platform": {"os": "unknown", "architecture": "unknown"}}
    index["manifests"].append({**nobody, "annotations": {"vnd.docker.reference.type": "attestation-manifest"}})
    (layout / "index.json").write_text(json.dumps(index))
    r = contents.report(layout, today=TODAY)
    assert (r["verdict"], len(r["images"]), r["notForLinux"]) == ("ok", 1, ["windows/amd64"])
    assert "platform is not Linux: windows/amd64" in contents.text(r)
    index["manifests"].append(nobody)
    (layout / "index.json").write_text(json.dumps(index))
    assert "unknown/unknown" in contents.report(layout, today=TODAY)["notForLinux"]


@pytest.mark.parametrize("where", ["manifest", "index", "layout"])
@pytest.mark.parametrize(
    "key", ["org.criu.checkpoint.container.name", "io.kubernetes.cri-o.annotations.checkpoint.name"]
)
def test_a_checkpoint_is_not_an_image(tmp_path: Path, where: str, key: str) -> None:
    r = contents.report(annotated(tmp_path, where, key), today=TODAY)
    assert keys(r) == ["checkpoint"] and key in contents.text(r)
    assert contents.report(annotated(tmp_path, where, key), accepted=["checkpoint"], today=TODAY)["verdict"] == "ok"


def test_other_annotations_say_nothing(tmp_path: Path) -> None:
    assert keys(contents.report(annotated(tmp_path, "manifest", "org.opencontainers.image.created"), today=TODAY)) == []

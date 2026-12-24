"""`kube-noob build contents` (G620): a clean scan of an image with nothing to read is not a clean image."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import contents, os_support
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


def run(root: Path, *layers: list[Entry], accept: Any = (), today: date = TODAY, **config: Any) -> dict[str, Any]:
    return contents.report(image(root / "img", *layers, **config), None, accept, today)


def keys(r: dict[str, Any]) -> list[str]:
    return [f["acceptAs"] for i in r["images"] for f in i["findings"] if not f["accepted"]]


def open_(r: dict[str, Any]) -> str:
    return "\n".join(u["what"] for i in r["images"] for u in i["notDetermined"] if not u["accepted"])


def notes(r: dict[str, Any]) -> str:
    return "\n".join(n for i in r["images"] for n in i["notes"])


# -- the package records ------------------------------------------------------------------------------------------------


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
    assert keys(r) == ["no-records"] and contents.exit_code(r) == 1
    assert said in r["images"][0]["findings"][0]["detail"]


def test_records_that_were_never_there_and_records_somebody_edited(tmp_path: Path) -> None:
    assert keys(run(tmp_path / "a", [DEBIAN])) == ["no-records"]
    edited = ("var/lib/dpkg/status", STANZA.format("libc6"))
    r = run(tmp_path / "b", [DEBIAN, STATUS, *LISTS], [edited])
    assert keys(r) == ["records-incomplete"] and "util-linux" in r["images"][0]["findings"][0]["detail"]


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
    assert keys(run(tmp_path / "b", [ALPINE, (where, "")])) == ["no-records"]


def test_rpm_through_the_link_fedora_keeps(tmp_path: Path) -> None:
    system = ("etc/os-release", 'ID="rhel"\nVERSION_ID="9.7"\nID_LIKE="fedora"\n')
    where: list[Entry] = [
        ("usr/lib/sysimage/rpm/rpmdb.sqlite", b"\x00"),
        ("var/lib/rpm", "-> ../../usr/lib/sysimage/rpm"),
    ]
    assert run(tmp_path / "a", [system, *where])["verdict"] == "ok"
    assert run(tmp_path / "b", [system, ("var/lib/rpm/Packages.db", b"\x00")])["verdict"] == "ok"
    assert keys(run(tmp_path / "c", [system, *where], [("usr/lib/sysimage/.wh.rpm", "")])) == ["no-records"]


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


# -- how long it is supported -------------------------------------------------------------------------------------------


def system(name: str, version: str, **more: str) -> list[Entry]:
    lines = {"ID": name, "VERSION_ID": version, **more}
    text = "".join(f'{k}="{v}"\n' for k, v in lines.items())
    return [("usr/lib/os-release", text), ("etc/os-release", "-> ../usr/lib/os-release"), STATUS]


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
    assert keys(r) == (["support-ended"] if ended else []), r


def test_the_day_support_ends_and_what_the_image_says_of_itself(tmp_path: Path) -> None:
    held = system("amzn", "2023", SUPPORT_END="2026-12-24")
    assert run(tmp_path / "a", held)["verdict"] == "ok"
    r = run(tmp_path / "b", held, today=date(2026, 12, 25))
    assert keys(r) == ["support-ended"] and "the image itself" in str(r)
    assert run(tmp_path / "c", system("amzn", "2023", SUPPORT_END="soon"))["verdict"] == "ok", "then the table counts"


def test_longer_support_is_told_and_only_the_free_one_counts(tmp_path: Path) -> None:
    assert "Debian LTS covers it until 2028-06-30" in notes(run(tmp_path / "a", system("debian", "12")))
    assert "Ubuntu Pro, paid, goes on until 2030-05-31" in str(run(tmp_path / "b", system("ubuntu", "20.04")))


@pytest.mark.parametrize(("name", "version"), [("debian", "14"), ("debian", ""), ("ubuntu", "24"), ("sles", "15.7")])
def test_a_release_without_a_date_is_not_supported_by_default(tmp_path: Path, name: str, version: str) -> None:
    r = run(tmp_path, system(name, version))
    assert contents.exit_code(r) == 5 and "is not known here" in open_(r)
    assert run(tmp_path / "w", [*system("wolfi", "20230201")])["verdict"] == "ok"


def test_the_table_is_sound() -> None:
    for (family, version), held in os_support.SUPPORT.items():
        assert os_support.release(family, version) == version and os_support.SOURCES[family].startswith("https://")
        assert (held.extended is None) == (not held.extension)
        assert held.extended is None or held.extended > held.until, (family, version)


# -- the files ----------------------------------------------------------------------------------------------------------

MERGED: list[Entry] = [("bin", "-> usr/bin"), ("usr/bin", None)]


def test_a_setuid_program_no_package_owns(tmp_path: Path) -> None:
    held: list[Entry] = [DEBIAN, STATUS, *LISTS, *MERGED, ("usr/bin/su", "x", 0o4755), ("usr/bin/mount", "x", 0o4755)]
    r = run(tmp_path / "a", held)
    assert r["verdict"] == "ok" and "2 setuid or setgid program(s)" in notes(r), "the list says /bin/su"
    r = run(tmp_path / "b", held, [("usr/local/bin/up", "x", 0o4755), ("usr/local/bin/grp", "x", 0o2755, 0, 42)])
    assert keys(r) == ["raised:/usr/local/bin/grp", "raised:/usr/local/bin/up"]
    assert "group 42" in str(r) and "user 0" in str(r)
    assert run(tmp_path / "c", held, [("opt/data", "x", 0o4644)])["verdict"] == "ok", "nobody can start it"
    assert (
        run(tmp_path / "d", held, [("usr/local/bin/up", "x", 0o4755)], [("usr/local/bin/.wh.up", "")])["verdict"]
        == "ok"
    )
    r = run(tmp_path / "e", held, [("usr/local/bin/up", "x", 0o4755)], [("usr/local/bin/up", "x", 0o755)])
    assert r["verdict"] == "ok", "a later layer took the bit away"


def test_setuid_with_apk_and_with_records_that_name_no_files(tmp_path: Path) -> None:
    held: list[Entry] = [ALPINE, ("lib/apk/db/installed", INSTALLED), ("bin/busybox", "x", 0o4755)]
    assert run(tmp_path / "a", held)["verdict"] == "ok"
    assert keys(run(tmp_path / "b", held, [("bin/up", "x", 0o4755)])) == ["raised:/bin/up"]
    rpm: list[Entry] = [("var/lib/rpm/rpmdb.sqlite", b"\x00"), ("usr/bin/su", "x", 0o4755)]
    r = run(tmp_path / "c", [("etc/os-release", "ID=rhel\nVERSION_ID=9.7\n"), *rpm])
    assert r["verdict"] == "ok" and "/usr/bin/su" in notes(r) and "listed and not judged" in contents.text(r)


def test_a_program_anybody_may_rewrite(tmp_path: Path) -> None:
    base = [DEBIAN, STATUS]
    r = run(tmp_path / "a", [*base, ("app/run", "x", 0o777), ("app/data", "x", 0o666)], Entrypoint=["/app/run"])
    assert keys(r) == ["writable:/app/run"] and r["images"][0]["findings"][0]["severity"] == "high"
    r = run(tmp_path / "b", [*base, ("srv/run", "x", 0o777), ("app", "-> srv")], Cmd=["/app/run"])
    assert "the program it starts" in str(r), "through a link"
    r = run(tmp_path / "c", [*base, ("opt/bin", None, 0o777), ("opt/bin/run", "x", 0o755)], Env=["PATH=/opt/bin"])
    assert keys(r) == ["writable:/opt/bin/"]
    r = run(tmp_path / "d", [*base, ("opt/bin", None, 0o1777)], Env=["PATH=/opt/bin"])
    assert r["verdict"] == "ok", "with the sticky bit nobody replaces another's file"


def test_who_else_may_rewrite_what_it_starts_is_told(tmp_path: Path) -> None:
    base = [DEBIAN, STATUS]
    r = run(tmp_path / "a", [*base, ("app/run", "x", 0o775)], Entrypoint=["/app/run"])
    assert r["verdict"] == "ok" and "group 0" in notes(r)
    r = run(tmp_path / "b", [*base, ("bin/run", "x", 0o755, 1001, 1001)], Entrypoint=["run"], User="1001:0")
    assert r["verdict"] == "ok" and "belongs to the user it runs as" in notes(r)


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


# -- several platforms, and the command ---------------------------------------------------------------------------------


def test_each_platform_is_judged_and_accepted_on_its_own(tmp_path: Path) -> None:
    root = image(tmp_path / "img", [DEBIAN], platforms=("linux/amd64", "linux/arm64/v8"))
    assert keys(contents.report(root, None, (), TODAY)) == ["linux/amd64:no-records", "linux/arm64/v8:no-records"]
    one = contents.report(root, None, ["linux/amd64:no-records"], TODAY)
    assert contents.exit_code(one) == 1 and keys(one) == ["linux/arm64/v8:no-records"]
    assert keys(contents.report(root, "linux/arm64", (), TODAY)) == ["no-records"]


def test_the_command(tmp_path: Path, capsys: Any) -> None:
    root = str(image(tmp_path / "img", [DEBIAN]))
    assert main(["build", "contents", "--image-layout", root]) == 1
    assert "HIGH the image keeps no package records" in capsys.readouterr().out
    assert main(["build", "contents", "--image-layout", root, "--accept", "no-records"]) == 0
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

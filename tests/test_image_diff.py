"""`kube-noob build diff` and the package list of `build contents` (G657): what a new version of an image brings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import diff, inventory, oci
from kube_noob.cli import main
from tests.test_image_contents import TODAY, Capable, Entry, image, rpm

SYSTEM: Entry = ("etc/os-release", 'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')


def dpkg(*held: tuple[str, str, list[str]]) -> list[Entry]:
    """The records of some packages: name, version and files."""
    rows = [f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v}\n" for n, v, _ in held]
    lists: list[Entry] = [(f"var/lib/dpkg/info/{n}.list", "\n".join(f)) for n, _, f in held]
    return [("var/lib/dpkg/status", "\n".join(rows)), *lists]


BASE: list[Entry] = [
    SYSTEM, *dpkg(("libssl3", "3.0.15-1", ["/usr/lib/libssl.so.3"]), ("curl", "8.5.0-2", ["/usr/bin/curl"])),
    ("usr/lib/libssl.so.3", "ssl"), ("usr/bin/curl", "curl", 0o755), ("etc/passwd", "app:x:1000:1000::/:/x\n"),
]  # fmt: skip


def ask(tmp_path: Path, old: list[list[Entry]], new: list[list[Entry]], base: Any = None, accept: Any = (),
        was: Any = None, now: Any = None) -> Any:  # fmt: skip
    a, b = image(tmp_path / "old", *old, **(was or {})), image(tmp_path / "new", *new, **(now or {}))
    return diff.report(a, b, image(tmp_path / "base", *base) if base else None, None, accept, TODAY)


def keys(r: Any) -> list[str]:
    return [f["acceptAs"].partition("@")[0] for i in r["images"] for f in i["findings"] if not f["accepted"]]


def open_(r: Any) -> list[str]:
    return [u["acceptAs"].partition("@")[0] for i in r["images"] for u in i["notDetermined"] if not u["accepted"]]


def test_the_same_image_brings_nothing(tmp_path: Path) -> None:
    r = ask(tmp_path, [BASE], [BASE])
    assert (r["verdict"], diff.exit_code(r)) == ("ok", 0), r
    assert "the same image" in str(r["images"][0]["notes"]) and r["images"][0]["layers"]["inCommon"] == 1


def test_what_happened_to_the_packages(tmp_path: Path) -> None:
    new = [SYSTEM, *dpkg(("libssl3", "3.0.11-1", []), ("curl", "8.5.0-10", []), ("jq", "1.7", [])), BASE[-1]]
    old = [SYSTEM, *dpkg(("libssl3", "3.0.15-1", []), ("curl", "8.5.0-2", []), ("less", "1", [])), BASE[-1]]
    r = ask(tmp_path, [old], [new])
    held = r["images"][0]["packages"]
    assert [p["name"] for k in ("added", "removed", "newer", "older") for p in held[k]] == [
        "jq",
        "less",
        "curl",
        "libssl3",
    ]
    assert keys(r) == ["older"] and "libssl3 3.0.15-1 -> 3.0.11-1" in r["images"][0]["findings"][0]["detail"]
    key = r["images"][0]["findings"][0]["acceptAs"]
    assert ask(tmp_path / "2", [old], [new], accept=[key])["verdict"] == "ok"
    assert "< libssl3 3.0.15-1 -> 3.0.11-1" in diff.text(r)


def test_a_file_that_its_package_did_not_change(tmp_path: Path) -> None:
    for path, content, found in (
        ("usr/lib/libssl.so.3", "bad", True), ("usr/bin/curl", "bad", True), ("usr/lib/libssl.so.3", "ssl", False),
    ):  # fmt: skip
        r = ask(tmp_path / path / content, [BASE], [BASE, [(path, content, 0o755)]])
        assert keys(r) == ["changed"] * found, (path, content)
    settings = [*BASE, ("usr/share/x", "a"), ("etc/x", "a", 0o755)]
    settings[3] = ("var/lib/dpkg/info/curl.list", "/usr/share/x\n/etc/x\n/usr/bin/curl")
    r = ask(tmp_path / "s", [settings], [settings, [("usr/share/x", "b"), ("etc/x", "b", 0o755)]])
    assert r["verdict"] == "ok"  # a text or a setting may be written over


def test_a_link_has_the_content_of_its_file(tmp_path: Path) -> None:
    linked = [*BASE, ("usr/bin/first", "x", 0o755), ("usr/bin/second", "= usr/bin/first", 0o755)]
    fs = next(oci.each(image(tmp_path / "i", linked), lambda p: False, hashed=True))
    assert fs.hashes["usr/bin/first"] == fs.hashes["usr/bin/second"] and fs.layer_of["usr/bin/curl"] == 1


def test_new_programs_rights_ports_and_user(tmp_path: Path) -> None:
    raw = bytes.fromhex("0100000280000000000000000000000000000000")
    more: list[Entry] = [
        ("usr/local/bin/agent", "x", 0o755), ("opt/app/run", "x", 0o755), ("usr/bin/bash", "x", 0o755),
        ("usr/local/bin/up", "x", 0o4755), ("usr/local/bin/net", Capable(b"x", raw), 0o755),
    ]  # fmt: skip
    was = {"User": "app", "ExposedPorts": {"80/tcp": {}}, "Cmd": ["/usr/bin/curl"]}
    now = {"ExposedPorts": {"80/tcp": {}, "22/tcp": {}}, "Cmd": ["/opt/app/run"], "Env": ["TOKEN=S3cr3t"]}
    r = ask(tmp_path, [BASE], [BASE, more], was=was, now=now)
    found = set(keys(r))
    assert {"program", "tools", "user:root", "port", "raised:/usr/local/bin/up"} <= found
    assert any("net" in k for k in found) and "S3cr3t" not in json.dumps(r) + diff.text(r)
    notes = str(r["images"][0]["notes"])
    assert "new variables: TOKEN" in notes and "/opt/app/run" in notes and "outside PATH" in notes
    # What the old one had as well is no news.
    r = ask(tmp_path / "2", [BASE, more], [BASE, more, [("x", "y")]], was=now, now=now)
    assert r["verdict"] == "ok"


def test_where_it_came_from(tmp_path: Path) -> None:
    newer: list[Entry] = [
        SYSTEM, *dpkg(("libssl3", "3.0.11-1", ["/usr/lib/libssl.so.3"]), ("curl", "8.5.0-2", ["/usr/bin/curl"])),
        *BASE[-3:], ("usr/local/bin/frombase", "x", 0o755),
    ]  # fmt: skip
    app: list[Entry] = [("usr/local/bin/mine", "x", 0o755)]
    r = ask(tmp_path, [BASE], [newer], base=[newer])
    assert {f["acceptAs"].partition("@")[0]: f["from"] for f in r["images"][0]["findings"]} == {
        "older": "base",
        "program": "base",
    }
    assert "another one than the old one" in str(r["images"][0]["notes"])
    r = ask(tmp_path / "2", [BASE], [BASE, app], base=[BASE])
    assert [f["from"] for f in r["images"][0]["findings"]] == ["app"] and "(added above the base image)" in diff.text(r)
    r = ask(tmp_path / "3", [BASE], [BASE], base=[newer])
    assert open_(r) == ["base"]


def test_what_cannot_be_compared_is_open(tmp_path: Path) -> None:
    empty: list[Entry] = [("app", "x", 0o755)]
    assert "packages" in open_(ask(tmp_path, [BASE], [empty]))
    root = image(tmp_path / "broken", BASE, [("x", "y")])
    layer = json.loads((root / "index.json").read_text())["manifests"][0]["digest"].split(":")[1]
    blob = json.loads((root / "blobs/sha256" / layer).read_text())["layers"][1]["digest"].split(":")[1]
    (root / "blobs/sha256" / blob).write_bytes(b"no layer")
    r = diff.report(image(tmp_path / "whole", BASE), root, today=TODAY)
    assert r["verdict"] == "not-determined" and "not-read:new:layer 2" in open_(r)
    two = image(tmp_path / "two", BASE, platforms=("linux/amd64", "linux/arm64"))
    one = image(tmp_path / "one", BASE)
    r = diff.report(one, two, today=TODAY)
    assert r["verdict"] == "not-determined" and "no old image for linux/arm64" in str(r["notCompared"])
    assert diff.report(one, two, platform="linux/amd64", today=TODAY)["verdict"] == "ok"
    assert diff.report(two, two, today=TODAY)["verdict"] == "ok"


# -- the records -------------------------------------------------------------------------------------------------------


def packages(tmp_path: Path, *layers: list[Entry]) -> list[tuple[str, str]]:
    from kube_noob.build import contents

    held = inventory.read(next(oci.each(image(tmp_path, *layers), contents._wanted)))
    assert held is not None
    return sorted((p.name, p.version) for p in held.packages)


def test_the_package_records_of_each_system(tmp_path: Path) -> None:
    gone = ("var/lib/dpkg/status", "Package: a\nStatus: deinstall ok config-files\nVersion: 1\n\n"
            "Package: b\nStatus: install ok installed\nVersion: 2\n")  # fmt: skip
    assert packages(tmp_path / "deb", [SYSTEM, gone]) == [("b", "2")]
    less: list[Entry] = [SYSTEM, ("var/lib/dpkg/status.d/base", "Package: base-files\nVersion: 12\n"),
                         ("var/lib/dpkg/status.d/base.md5sums", "aa  usr/lib/x\n")]  # fmt: skip
    assert packages(tmp_path / "distroless", less) == [("base-files", "12")]
    alpine: list[Entry] = [
        ("etc/os-release", "ID=alpine\n"),
        ("lib/apk/db/installed", "C:x\nP:musl\nV:1.2.5-r0\nF:lib\nR:ld.so\n\nP:zlib\nV:1.3\n"),
    ]
    assert packages(tmp_path / "apk", alpine) == [("musl", "1.2.5-r0"), ("zlib", "1.3")]
    fedora: list[Entry] = [
        ("etc/os-release", "ID=fedora\n"),
        ("usr/lib/sysimage/rpm/rpmdb.sqlite", rpm(("glibc", ["/x/y"]))),
    ]
    assert [n for n, _ in packages(tmp_path / "rpm", fedora)] == ["glibc"]


@pytest.mark.parametrize(
    ("kind", "older", "newer"),
    [
        ("dpkg", "1.0~rc1-1", "1.0-1"), ("dpkg", "1.9", "1.10"), ("dpkg", "9.9", "1:0.1"),
        ("dpkg", "1.0-1", "1.0-1+b1"),
        ("dpkg", "3.0.15-1~deb12u1", "3.0.15-1"), ("dpkg", "1.0a", "1.0+"), ("rpm", "1.0-1.el9", "1.0-2.el9"),
        ("rpm", "9-1", "1:1-1"), ("apk", "1.2.3-r1", "1.2.3-r10"), ("apk", "1.2_rc1", "1.2"), ("apk", "1.2", "1.2_p1"),
        ("apk", "1.2_alpha2", "1.2_beta1"), ("apk", "1.2", "1.2a"), ("apk", "1.2", "1.2.1"), ("apk", "1.05", "1.1"),
        ("apk", "1.2-r1", "1.2~abc-r0"),
    ],
)  # fmt: skip
def test_which_version_is_newer(kind: str, older: str, newer: str) -> None:
    assert (inventory.compare(kind, newer, older), inventory.compare(kind, older, newer)) == (1, -1)
    assert inventory.compare(kind, older, older) == 0


def test_a_version_that_is_none() -> None:
    assert inventory.compare("apk", "one", "2") is None and inventory.compare("dpkg", "", "2") is None
    assert inventory.compare("dpkg", "1" * 500, "2") is None


# -- the command -------------------------------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old, new = image(tmp_path / "a", BASE), image(tmp_path / "b", BASE, [("usr/local/bin/x", "x", 0o755)])
    given = ["build", "diff", "--before", str(old), "--after", str(new)]
    assert main(given) == 1 and "/usr/local/bin/x" in capsys.readouterr().out
    assert main(["--format", "json", *given, "--base", str(old)]) == 1
    assert json.loads(capsys.readouterr().out)["images"][0]["findings"][0]["from"] == "app"
    assert main(["build", "diff", "--before", str(tmp_path), "--after", str(new)]) == 2
    capsys.readouterr()
    main(["build", "contents", "--image-layout", str(old), "--packages"])
    assert "    curl 8.5.0-2 amd64" in capsys.readouterr().out
    main(["--format", "json", "build", "contents", "--image-layout", str(old)])
    assert "inventory" not in capsys.readouterr().out

"""`kube-noob build diff` and the package list of `build contents` (G657): what a new version of an image brings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import diff, inventory, oci
from kube_noob.cli import main
from tests.test_image_contents import TODAY, Capable, Entry, _blob, image, rpm

SYSTEM: Entry = ("etc/os-release", 'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')


def dpkg(*held: tuple[str, str, list[str]]) -> list[Entry]:
    """The records of some packages: name, version and files."""
    rows = [f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v}\n" for n, v, _ in held]
    lists: list[Entry] = [(f"var/lib/dpkg/info/{n}.list", "\n".join(["/.", *f])) for n, _, f in held]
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


def test_the_ways_to_write_over_a_file(tmp_path: Path) -> None:
    merged = [*BASE, ("bin", "-> usr/bin"), ("lib", "-> usr/lib"), ("usr/lib/libssl.so", "-> libssl.so.3")]
    merged[2] = ("var/lib/dpkg/info/libssl3.list", "/usr/lib/libssl.so.3\n/usr/lib/libssl.so")
    for n, (over, found) in enumerate((
        (("usr/bin/curl", "-> /opt/evil"), ["changed"]), (("bin/curl", "bad", 0o755), ["changed"]),
        (("lib/libssl.so.3", "bad"), ["changed"]), (("usr/lib/libssl.so", "-> /opt/evil"), ["changed"]),
        (("bin/new", "x", 0o755), ["program"]), (("usr/bin/curl", "= opt/evil", 0o755), ["changed"]),
        (("lib/libssl.so.3", "ssl"), []), (("usr/lib/libssl.so", "-> libssl.so.3"), []),
    )):  # fmt: skip
        r = ask(tmp_path / str(n), [merged], [merged, [("opt/evil", "bad", 0o755), over]])
        assert keys(r) == found, over
    r = ask(tmp_path / "link", [merged], [merged, [("opt/x", "x", 0o755), ("usr/local/bin/x", "-> /opt/x")]])
    assert keys(r) == ["program"] and "/usr/local/bin/x (a link to /opt/x)" in str(r["images"][0]["findings"])
    r = ask(tmp_path / "gone", [merged], [merged, [("usr/bin/.wh.curl", "")]])
    notes = str(r["images"][0]["notes"])
    assert r["verdict"] == "ok" and "1 programs or libraries of packages are no longer there" in notes


def test_a_member_goes_where_the_links_of_its_folder_lead(tmp_path: Path) -> None:
    first: list[Entry] = [("bin", "-> usr/bin"), ("usr/bin/a", "old", 0o755), ("usr/bin/b", "b", 0o755)]
    second: list[Entry] = [
        ("bin/a", "new", 0o755), ("bin/.wh.b", ""), ("x", "-> /usr/bin"), ("x/c", "c", 0o755),
        ("bin/d", "= bin/a", 0o755),
    ]  # fmt: skip
    fs = next(oci.each(image(tmp_path / "1", first, second), lambda p: True))
    assert (
        set(fs.files) == {"usr/bin/a", "usr/bin/c", "usr/bin/d"}
        and fs.kept["usr/bin/a"] == b"new" == fs.kept["usr/bin/d"]
    )
    # A folder that takes the place of the link is one from then on.
    fs = next(oci.each(image(tmp_path / "2", first, [("bin", None), ("bin/a", "new", 0o755)]), lambda p: True))
    assert {"bin/a", "usr/bin/a"} <= set(fs.files) and "bin" not in fs.links
    fs = next(oci.each(image(tmp_path / "3", first, [(".wh.bin", ""), ("bin/a", "new", 0o755)]), lambda p: True))
    assert {"bin/a", "usr/bin/a"} <= set(fs.files)
    loop: list[Entry] = [("a", "-> b"), ("b", "-> a"), ("a/x", "x")]
    assert "have no end" in str(next(oci.each(image(tmp_path / "4", loop), lambda p: True)).not_read)
    # A runtime follows more links while it unpacks than the kernel does later.
    chain: list[Entry] = [(f"c{n}", f"-> c{n + 1}") for n in range(60)]
    long: list[Entry] = [*chain, ("c60", "-> usr/bin"), ("c0/a", "new", 0o755)]
    assert next(oci.each(image(tmp_path / "5", first, long), lambda p: True)).kept["usr/bin/a"] == b"new"
    rooted: list[Entry] = [("r", "-> /"), ("r/.wh.usr", ""), ("r/x", "x")]
    assert set(next(oci.each(image(tmp_path / "6", first, rooted), lambda p: True)).files) == {"x"}
    # One name for two things in one layer: the last one counts, and what was under a folder is not followed.
    fs = next(oci.each(image(tmp_path / "7", first, [("x", "-> /usr/bin"), ("x", None), ("x/a", "x")]), lambda p: True))
    assert "x/a" in fs.files and fs.kept["usr/bin/a"] == b"old" and not fs.not_read
    fs = next(oci.each(image(tmp_path / "8", first, [("x", None), ("x", "-> /usr/bin")]), lambda p: True))
    assert "then something else" in str(fs.not_read)


def test_links_that_take_long_to_follow(tmp_path: Path) -> None:
    chain: list[Entry] = [(f"c{n}", "-> " + "z/../" * 800 + f"c{n + 1}") for n in range(250)]
    through: list[Entry] = [(f"c0/x{n}", "-> y") for n in range(2000)]
    fs = next(oci.each(image(tmp_path / "0", [("c250", None), *chain, *through]), lambda p: True))
    assert not fs.not_read and "c250/x7" in fs.links  # one folder, which is followed once
    apart: list[Entry] = [x for n in range(50) for x in ((f"l{n}", "-> c1"), (f"l{n}/x", "x"))]
    fs = next(oci.each(image(tmp_path / "1", [("c250", None), *chain, *apart]), lambda p: True))
    assert "take too long to follow" in str(fs.not_read)
    fs = next(oci.each(image(tmp_path / "2", [("a", "-> " + "z/../" * 900 + "b")]), lambda p: True))
    assert "longer than a path can be" in str(fs.not_read) and not fs.links


def test_records_that_take_long_to_follow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    chain: list[Entry] = [(f"c{n}", "-> " + "z/../" * 800 + f"c{n + 1}") for n in range(39)]
    many = [SYSTEM, *dpkg(("a", "1", [f"/c0/d{n}/x" for n in range(5000)])), ("c39", None), *chain, BASE[-1]]
    root = image(tmp_path / "1", many)  # one folder, so it is followed once
    assert diff.report(root, root, today=TODAY)["verdict"] == "ok"
    each = [(f"l{n}", "-> " + "z/../" * 800 + "c0") for n in range(400)]
    many = [SYSTEM, *dpkg(("a", "1", [f"/l{n}/x" for n in range(400)])), ("c39", None), *chain, *each, BASE[-1]]
    root = image(tmp_path / "2", many)
    assert main(["build", "diff", "--before", str(root), "--after", str(root)]) == 2
    assert "take too long to follow" in capsys.readouterr().err


def test_a_file_of_two_packages(tmp_path: Path) -> None:
    def of(version: str, content: str) -> list[list[Entry]]:
        held = dpkg(("a", version, ["/usr/bin/x"]), ("b", "1", ["/usr/bin/x"]))
        return [[SYSTEM, *held, ("usr/bin/x", content, 0o755), BASE[-1]]]

    assert ask(tmp_path, of("1", "old"), of("2", "new"))["verdict"] == "ok"
    assert keys(ask(tmp_path / "2", of("1", "old"), of("1", "new"))) == ["changed"]


def test_a_folder_that_now_leads_elsewhere(tmp_path: Path) -> None:
    for n, (folder, name) in enumerate((("usr/lib", "libssl.so.3"), ("usr/bin", "curl"))):
        moved: list[Entry] = [(f"opt/e/{name}", "bad", 0o755), (folder, "-> /opt/e")]
        assert keys(ask(tmp_path / str(n), [BASE], [BASE, moved])) == ["changed"]
    same: list[Entry] = [("opt/e/libssl.so.3", "ssl"), ("usr/lib", "-> /opt/e")]
    assert ask(tmp_path / "same", [BASE], [BASE, same])["verdict"] == "ok"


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
    assert "new variables: TOKEN" in notes and "it starts /opt/app/run" in notes and "outside PATH" in notes
    # What the old one had as well is no news.
    r = ask(tmp_path / "2", [BASE, more], [BASE, more, [("x", "y")]], was=now, now=now)
    assert r["verdict"] == "ok"


def test_what_is_accepted_is_one_thing(tmp_path: Path) -> None:
    def tool(content: str) -> list[Entry]:
        return [("usr/local/bin/tool", content, 0o755)]

    key = ask(tmp_path, [BASE], [BASE, tool("good")])["images"][0]["findings"][0]["acceptAs"]
    assert ask(tmp_path / "2", [BASE], [BASE, tool("good")], accept=[key])["verdict"] == "ok"
    assert keys(ask(tmp_path / "3", [BASE], [BASE, tool("evil")], accept=[key])) == ["program"]
    for hidden in ("/opt/s\x1bZ", "/opt/s\x07"):
        r = ask(
            tmp_path / hidden[-2:].encode().hex(),
            [BASE],
            [BASE, [(hidden, "x", 0o4755)]],
            accept=["raised:/opt/s", "raised:/opt/s "],
        )
        held = r["images"][0]["findings"][0]
        assert not held["accepted"] and "#" in held["acceptAs"]


def test_other_files_of_the_same_kind_are_news(tmp_path: Path) -> None:
    def raised(name: str) -> list[Entry]:
        return [(f"opt/{name}{n}", "x", 0o4755) for n in range(21)]

    r = ask(tmp_path, [BASE, raised("a")], [BASE, raised("b")])
    assert [k.partition(":")[0] for k in keys(r)] == ["raised"]
    old: list[Entry] = [("etc/os-release", 'ID=debian\nVERSION_ID="10"\n'), *BASE[1:]]
    older: list[Entry] = [("etc/os-release", 'ID=debian\nVERSION_ID="9"\n'), *BASE[1:]]
    assert ask(tmp_path / "2", [older], [old])["verdict"] == "ok"  # the old one got no updates either


@pytest.mark.parametrize(
    ("before", "after", "found", "left"),
    [
        (["5.0", "6.0"], ["4.0", "6.0"], ["older"], []), (["5.0", "6.0"], ["5.1", "6.0"], [], []),
        (["5.0"], ["5.0", "6.0"], [], []), (["5.0", "6.0"], ["6.0"], [], []), (["2.0_1"], ["1.0_1"], [], ["order"]),
    ],
)  # fmt: skip
def test_versions_beside_each_other(tmp_path: Path, before: Any, after: Any, found: Any, left: Any) -> None:
    def of(held: list[str]) -> list[list[Entry]]:
        return [[SYSTEM, *dpkg(*(("k", v, []) for v in held)), BASE[-1]]]

    r = ask(tmp_path, of(before), of(after))
    assert (keys(r), open_(r)) == (found, left)


def test_the_same_package_for_another_processor(tmp_path: Path) -> None:
    def of(version: str, arch: str) -> list[list[Entry]]:
        held = dpkg(("foo", version, []))
        return [[SYSTEM, (held[0][0], str(held[0][1]).replace("amd64", arch)), *held[1:], BASE[-1]]]

    assert keys(ask(tmp_path, of("2.0", "amd64"), of("1.0", "all"))) == ["older"]
    assert ask(tmp_path / "2", of("2.0", "amd64"), of("2.0", "all"))["verdict"] == "ok"


def test_records_that_do_not_say_whose_a_file_is(tmp_path: Path) -> None:
    bare = [e for e in BASE if not str(e[0]).endswith(".list")]
    changed: list[Entry] = [("usr/bin/curl", "bad", 0o755)]
    r = ask(tmp_path, [bare], [bare, changed])
    assert open_(r) == ["files:old", "files:new"] and "whose package is not known" in str(r["images"][0]["notes"])
    assert "program" in open_(ask(tmp_path / "2", [bare], [bare, [("usr/bin/new", "x", 0o755)]]))
    cut: list[Entry] = [("var/lib/dpkg/info/curl.list", "")]
    assert "files:new" in open_(ask(tmp_path / "3", [BASE], [BASE, cut, changed]))


def test_a_file_that_another_package_diverts(tmp_path: Path) -> None:
    a, b = ("a", "1", ["/usr/bin/x"]), ("b", "1", ["/usr/bin/x"])
    old: list[Entry] = [SYSTEM, *dpkg(a), ("usr/bin/x", "a", 0o755), BASE[-1]]
    for n, order in enumerate(((a, b), (b, a))):
        new: list[Entry] = [
            SYSTEM, *dpkg(*order), ("var/lib/dpkg/diversions", "/usr/bin/x\n/usr/bin/x.distrib\nb\n"),
            ("usr/bin/x", "b", 0o755), ("usr/bin/x.distrib", "a", 0o755), BASE[-1],
        ]  # fmt: skip
        assert ask(tmp_path / str(n), [old], [new])["verdict"] == "ok"
        assert ask(tmp_path / f"back{n}", [new], [old])["verdict"] == "ok"


@pytest.mark.parametrize(("user", "root"), [("00", True), ("+0", True), ("0:0", True), ("root", True), ("", True),
                                            ("app", False), ("2000", False)])  # fmt: skip
def test_who_is_root(tmp_path: Path, user: str, root: bool) -> None:
    r = ask(tmp_path, [BASE], [BASE], was={"User": "1000"}, now={"User": user})
    assert keys(r) == ["user:root"] * root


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
    old, other = image(tmp_path / "x", BASE), image(tmp_path / "y", BASE, platforms=("linux/arm64",))
    assert open_(diff.report(old, old, other, today=TODAY)) == ["base"]


def test_a_config_that_names_another_layer(tmp_path: Path) -> None:
    base, new = image(tmp_path / "base", BASE), image(tmp_path / "new", BASE, [("usr/local/bin/door", "x", 0o755)])

    def blob(digest: str) -> Path:
        return Path(new / "blobs" / "sha256" / digest.partition(":")[2])

    index = json.loads((new / "index.json").read_text())
    made = json.loads(blob(index["manifests"][0]["digest"]).read_text())
    config = json.loads(blob(made["config"]["digest"]).read_text())
    made["layers"] = made["layers"][1:]  # the added layer alone, and a config that calls it the base's
    config["rootfs"]["diff_ids"] = config["rootfs"]["diff_ids"][:1]
    made["config"]["digest"] = _blob(new, json.dumps(config).encode())
    index["manifests"][0]["digest"] = _blob(new, json.dumps(made).encode())
    (new / "index.json").write_text(json.dumps(index))
    r = diff.report(base, new, base, today=TODAY)
    assert {"not-read:new:layer 1", "base"} <= set(open_(r)) and "a runtime refuses it" in str(
        r["images"][0]["notDetermined"]
    )


def test_what_cannot_be_compared_is_open(tmp_path: Path) -> None:
    empty: list[Entry] = [("app", "x", 0o755)]
    assert "packages" in open_(ask(tmp_path, [BASE], [empty]))
    r = diff.report(
        image(tmp_path / "p", BASE, platforms=("linux/amd64", "linux/arm64")), image(tmp_path / "q", BASE), today=TODAY
    )
    assert r["verdict"] == "not-determined" and "no new image for linux/arm64" in str(r["notCompared"])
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
    assert inventory.compare("dpkg", "1" * 500, "2") is None and inventory.compare("dpkg", "8-", "2") is None
    assert inventory.compare("dpkg", "a:1", "2") is None and inventory.compare("dpkg", "1:1:1", "2") == 1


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

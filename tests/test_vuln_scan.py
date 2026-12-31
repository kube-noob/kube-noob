"""`vuln db` and `vuln scan` (G697): known holes in an image on disk, and how far the look reached."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import struct
import tarfile
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli
from kube_noob.build import lang
from kube_noob.vuln import layers, osv, reports, scan

Obj = dict[str, Any]
NOW = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
DEBIAN = b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'


def dpkg(*rows: tuple[str, str, str, list[str]]) -> dict[str, bytes]:
    """The records of dpkg: name, version, source and files of each package."""
    status = "".join(
        f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\n"
        + (f"Source: {s}\n" if s else "")
        + f"Version: {v}\n\n"
        for n, v, s, _ in rows
    )
    out = {"var/lib/dpkg/status": status.encode(), "etc/os-release": DEBIAN}
    for n, _v, _s, files in rows:
        out[f"var/lib/dpkg/info/{n}.list"] = "\n".join(f"/{f}" for f in files).encode() + b"\n"
    return out


def image(at: Path, *steps: dict[str, bytes]) -> Path:
    blobs = at / "blobs/sha256"
    blobs.mkdir(parents=True)

    def blob(raw: bytes) -> Obj:
        digest = hashlib.sha256(raw).hexdigest()
        (blobs / digest).write_bytes(raw)
        return {"digest": f"sha256:{digest}", "size": len(raw)}

    held, diffs = [], []
    for step in steps:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tar:
            for name, body in step.items():
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(body), 0o755
                tar.addfile(info, io.BytesIO(body))
        raw = out.getvalue()
        diffs.append(f"sha256:{hashlib.sha256(raw).hexdigest()}")
        held.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", **blob(gzip.compress(raw))})
    history = [{"created_by": f"COPY step{i} / # buildkit"} for i in range(1, len(steps) + 1)]
    config = {"architecture": "amd64", "os": "linux", "config": {}, "history": history}
    config["rootfs"] = {"type": "layers", "diff_ids": diffs}
    manifest = {"schemaVersion": 2, "config": blob(json.dumps(config).encode()), "layers": held}
    entry = {**blob(json.dumps(manifest).encode()), "platform": {"os": "linux", "architecture": "amd64"}}
    entry["mediaType"] = "application/vnd.oci.image.manifest.v1+json"
    (at / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [entry]}))
    (at / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    return at


LOUD = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
TWICE = [("introduced", "0"), ("fixed", "1.2.6"), ("introduced", "2.0.0"), ("fixed", "2.0.2")]


def adv(ident: str, eco: str, name: str, *events: tuple[str, str], **more: Any) -> Obj:
    entry: Obj = {"package": {"ecosystem": eco, "name": name}, "ranges": []}
    if events:
        entry["ranges"] = [{"type": more.pop("type", "ECOSYSTEM"), "events": [{k: v} for k, v in events]}]
    entry |= more.pop("entry", {})
    return {"id": ident, "modified": more.pop("modified", NOW), "affected": [entry], **more}


def ask(
    tmp: Path, capsys: pytest.CaptureFixture[str], layout: Path, *advs: Obj, more: tuple[str, ...] = ()
) -> tuple[int, Obj]:
    folder = tmp / "advs"
    folder.mkdir(exist_ok=True)
    for old in folder.iterdir():
        old.unlink()
    for a in advs:
        (folder / f"{a['id']}.json").write_text(json.dumps(a))
    assert cli.main(["vuln", "db", str(folder), "-o", str(tmp / "a.db")]) == 0
    capsys.readouterr()
    code = cli.main(["vuln", "scan", str(layout), "--db", str(tmp / "a.db"), "--format", "json", *more])
    return code, json.loads(capsys.readouterr().out)["images"][0]


SSL = ("libssl3", "3.0.11-1~deb12u2", "openssl", ["usr/lib/libssl.so.3"])
ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<H", 2) + bytes(6000)
FIXED = ("introduced", "0"), ("fixed", "3.0.14-1~deb12u1")


def test_a_package_of_the_system_is_judged_by_the_source_and_its_own_advisories(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF})
    deb = adv("DEBIAN-CVE-2024-1001", "Debian:12", "openssl", *FIXED, upstream=["CVE-2024-1001"], details="a hole")
    old = adv("DEBIAN-CVE-2024-1002", "Debian:11", "openssl", ("introduced", "0"))
    code, r = ask(tmp_path, capsys, layout, deb, old)
    assert [(f["id"], f["package"], f["fixedIn"], f["severity"]) for f in r["findings"]] == [
        ("CVE-2024-1001", "libssl3", "3.0.14-1~deb12u1", "unknown")
    ]
    assert code == 1, "a severity nobody gave is not a low one"
    assert r["notDetermined"] == []
    fixed = image(tmp_path / "j", dpkg((SSL[0], "3.0.14-1~deb12u1", *SSL[2:])) | {"usr/lib/libssl.so.3": ELF})
    assert ask(tmp_path, capsys, fixed, deb)[0] == 0


@pytest.mark.parametrize(
    ("files", "what"),
    [
        ({"etc/os-release": DEBIAN, "usr/lib/libssl.so.3": ELF}, "no package records"),
        ({"bin/tool": ELF}, "nothing to look up"),
        (dpkg(SSL) | {"usr/lib/libssl.so.3": ELF, "opt/tool": ELF}, "/opt/tool"),
        (dpkg(SSL) | {"usr/lib/libssl.so.3": ELF, "opt/app.jar": b"PK no jar"}, "opt/app.jar"),
    ],
)
def test_what_was_not_looked_at_is_no_clean_result(
    files: dict[str, bytes], what: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    deb = adv("DEBIAN-CVE-2024-1002", "Debian:12", "other", ("introduced", "0"))
    code, r = ask(tmp_path, capsys, image(tmp_path / "i", files), deb)
    assert code == 5 and r["findings"] == [] and what in " ".join(r["notDetermined"])


def test_data_that_are_old_or_hold_nothing_for_it_are_no_clean_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = image(
        tmp_path / "i",
        dpkg(SSL)
        | {"usr/lib/libssl.so.3": ELF, "srv/node_modules/ws/package.json": b'{"name":"ws","version":"8.0.0"}'},
    )
    deb = adv("DEBIAN-CVE-2024-1002", "Debian:12", "other", ("introduced", "0"))
    code, r = ask(tmp_path, capsys, layout, deb)
    assert code == 5 and "no advisories for npm" in r["notDetermined"][0]
    npm = adv("GHSA-1", "npm", "other", ("introduced", "0"))
    code, r = ask(tmp_path, capsys, layout, npm)
    assert code == 5 and "looked for Debian:12" in r["notDetermined"][0]
    assert ask(tmp_path, capsys, layout, npm, deb)[0] == 0
    code, r = ask(tmp_path, capsys, layout, {**npm, "modified": "2026-01-01T00:00:00Z"}, deb)
    assert code == 5 and "the newest advisory for npm" in r["notDetermined"][0]


def metadata(name: str, version: str) -> bytes:
    return f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nVersion: 99\n".encode()


def test_a_language_package_of_the_system_is_the_distributions_to_judge(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    own = "usr/lib/python3/dist-packages/requests-2.28.1.dist-info/METADATA"
    files = dpkg(SSL, ("python3-requests", "2.28.1+dfsg-1", "requests", [own])) | {own: metadata("requests", "2.28.1")}
    files |= {"usr/lib/libssl.so.3": ELF, "opt/v/Jinja2-3.1.2.dist-info/METADATA": metadata("Jinja2", "3.1.2")}
    advs = (
        adv("GHSA-1", "PyPI", "requests", ("introduced", "0"), ("fixed", "2.31.0"), aliases=["CVE-2023-1001"]),
        adv("GHSA-2", "PyPI", "jinja2", ("introduced", "0"), ("fixed", "3.1.3"), aliases=["CVE-2024-1002"]),
        adv("PYSEC-2", "PyPI", "Jinja2", ("introduced", "0"), ("fixed", "3.1.3"), aliases=["CVE-2024-1002", "GHSA-2"]),
        adv("DEBIAN-CVE-2024-1002", "Debian:12", "requests", ("introduced", "0"), ("fixed", "2.1")),
    )
    _, r = ask(tmp_path, capsys, image(tmp_path / "i", files), *advs)
    assert [(f["id"], f["package"], sorted(f["advisories"])) for f in r["findings"]] == [
        ("CVE-2024-1002", "Jinja2", ["GHSA-2", "PYSEC-2"])
    ]
    assert "1 packages of a language are in files of the system's packages" in " ".join(r["notes"])
    # A vendor's own package stands in the same records, and no advisory of the distribution speaks of it.
    _, r = ask(
        tmp_path, capsys, image(tmp_path / "i2", files), *advs[:3], adv("D-1", "Debian:12", "x", ("introduced", "0"))
    )
    assert {f["package"] for f in r["findings"]} == {"Jinja2", "requests"}


def go(mods: str, functions: list[str] | None, version: str = "go1.24.4") -> bytes:
    """A program as Go writes the two parts that are read: the build information and the table of functions."""

    def text(raw: bytes) -> bytes:
        size, out = len(raw), b""
        while size >= 0x80:
            out, size = out + bytes([size & 0x7F | 0x80]), size >> 7
        return out + bytes([size]) + raw

    info = (
        b"\xff Go buildinf:\x08\x02" + bytes(16) + text(version.encode()) + text(b"m" * 16 + mods.encode() + b"e" * 16)
    )
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<H", 2) + bytes(14)
    out = head + info
    out += bytes(-len(out) % 16)
    if functions is not None:
        names = b"\0".join(f.encode() for f in ["go:buildid", "runtime.main", *functions]) + b"\0"
        out += b"\xf1\xff\xff\xff\x00\x00\x01\x08" + struct.pack("<8Q", 3, 1, 0, 72, 72 + len(names), 0, 0, 0) + names
    return out


STD = adv("GO-0", "Go", "stdlib", ("introduced", "0"), ("fixed", "1.2.0"))
OTEL = "path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgo.example.com/otel\tv1.0.0\th1:x=\n"


def test_go_says_which_packages_a_program_holds(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inner = adv(
        "GHSA-1",
        "Go",
        "go.example.com/otel/baggage",
        ("introduced", "0"),
        ("fixed", "1.1.0"),
        aliases=["CVE-2026-1001"],
    )
    imports = {"ecosystem_specific": {"imports": [{"path": "go.example.com/otel/trace"}]}}
    named = adv("GO-1", "Go", "go.example.com/otel", ("introduced", "0"), aliases=["CVE-2026-1002"], entry=imports)
    held = {
        "both": ["go.example.com/otel/baggage.Parse", "go.example.com/otel/trace.(*T).End"],
        "none": ["go.example.com/otel/metric.New"],
        "deeper": ["go.example.com/otel/baggage/inner.Parse"],
    }
    want = {"both": ["CVE-2026-1001", "CVE-2026-1002"], "none": [], "deeper": []}
    for what, functions in held.items():
        code, r = ask(tmp_path, capsys, image(tmp_path / what, {"app": go(OTEL, functions)}), inner, named, STD)
        assert sorted(f["id"] for f in r["findings"]) == want[what], what
        assert code == (1 if want[what] else 0), r
        assert want[what] or "2 advisories are left out" in " ".join(r["notes"])
    code, r = ask(tmp_path, capsys, image(tmp_path / "gone", {"app": go(OTEL, None)}), inner, named, STD)
    assert [f["id"] for f in r["findings"]] == ["CVE-2026-1002"] and "GHSA-1" in " ".join(r["notDetermined"])


def test_go_says_which_functions_a_program_holds(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    where = [{"path": "go.example.com/otel/trace", "symbols": ["Tracer.Start", "Parse"]}]
    entry = {"ecosystem_specific": {"imports": where}}
    about = adv("GO-1", "Go", "go.example.com/otel", ("introduced", "0"), entry=entry)
    held = {
        "a method": (["(*Tracer).Start"], 1), "a closure in it": (["(*Tracer).Start.func1"], 1),
        "of a value": (["Tracer.Start"], 1), "a generic function": (["Parse[...]"], 1),
        "a bound method": (["(*Tracer).Start-fm"], 1), "another method": (["(*Tracer).End"], 0),
        "another function": (["ParseAll"], 0),
    }  # fmt: skip
    for n, (what, (functions, want)) in enumerate(held.items()):
        names = [f"go.example.com/otel/trace.{f}" for f in functions]
        code, r = ask(tmp_path, capsys, image(tmp_path / str(n), {"app": go(OTEL, names)}), about, STD)
        assert (code, len(r["findings"])) == (want, want), what
    entry["ecosystem_specific"]["imports"] = [*where, {"path": "go.example.com/otel/trace"}]
    whole = adv("GO-1", "Go", "go.example.com/otel", ("introduced", "0"), entry=entry)
    layout = image(tmp_path / "all", {"app": go(OTEL, ["go.example.com/otel/trace.Other"])})
    assert ask(tmp_path, capsys, layout, whole, STD)[0] == 1, (
        "a package that is named whole is not narrowed by another entry"
    )


def test_a_go_program_built_from_a_folder_has_no_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    mods = "mod\tgo.example.com/etcd\t(devel)\t\ndep\tgo.example.com/a\tv1.0.0\n=>\t./a\t(devel)\t\n"
    layout = image(tmp_path / "i", {"etcd": go(mods, [])})
    about = adv("GHSA-1", "Go", "go.example.com/etcd", ("introduced", "0"), ("fixed", "3.5.0"))
    code, r = ask(tmp_path, capsys, layout, about, STD)
    assert code == 5 and "/etcd was built from a folder" in r["notDetermined"][0]
    other = adv("GHSA-2", "Go", "go.example.com/other", ("introduced", "0"))
    assert ask(tmp_path, capsys, layout, other, STD)[0] == 0
    assert ask(tmp_path, capsys, layout, about, STD, more=("--accept", "etc*"))[0] == 0


def test_go_before_1_18_is_named_and_not_called_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    raw = ELF[:64] + b"\xff Go buildinf:\x08\x00" + bytes(100)
    code, r = ask(
        tmp_path, capsys, image(tmp_path / "i", {"old": raw}), adv("GHSA-2", "Go", "x.y/z", ("introduced", "0"))
    )
    assert code == 5 and "before Go 1.18" in " ".join(r["notDetermined"])


def test_the_table_of_functions_is_the_one_go_reads() -> None:
    held = lang._packages(go("", ["a.b/c%2ed/e.F", "net/http.(*S).Go", "main.main"]))
    assert held is not None and held[0] == ["a.b/c.d/e", "main", "net/http", "runtime"]
    assert {lang.mark("net/http", "S.Go"), lang.mark("a.b/c.d/e", "F")} <= set(held[1])
    assert lang._packages(b"\xf1\xff\xff\xff\x00\x00\x01\x08" + b"\xff" * 80) is None


def jar(**files: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, body in files.items():
            z.writestr(name.replace("__", "/"), body)
    return out.getvalue()


def test_a_jar_in_a_jar_is_opened_and_one_without_a_name_is_told(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pom = b"groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"
    log4j = jar(**{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": pom, "A.class": b"x"})
    boot = jar(**{"BOOT-INF/lib/log4j-core-2.14.1.jar": log4j, "BOOT-INF/lib/ours.jar": jar(**{"B.class": b"x"})})
    hole = adv(
        "GHSA-jfh8", "Maven", "org.apache.logging.log4j:log4j-core", ("introduced", "2.13.0"), ("fixed", "2.15.0"),
        aliases=["CVE-2021-44228"], severity=[{"type": "CVSS_V3", "score": LOUD}],
    )  # fmt: skip
    _, r = ask(tmp_path, capsys, image(tmp_path / "i", {"srv/app.jar": boot}), hole)
    (f,) = r["findings"]
    assert (f["id"], f["severity"], f["score"]) == ("CVE-2021-44228", "critical", 10.0)
    assert f["where"] == ["srv/app.jar!BOOT-INF/lib/log4j-core-2.14.1.jar"]
    assert "without Maven coordinates" in " ".join(r["notDetermined"])


def test_rust_ruby_php_and_dotnet_are_found() -> None:
    held = json.dumps({"packages": [
        {"name": "app", "version": "0.1.0", "root": True},
        {"name": "time", "version": "0.1.40"}, {"name": "cc", "version": "1.0.0", "kind": "build"},
    ]})  # fmt: skip
    body, names = zlib.compress(held.encode()), b"\0.shstrtab\0.dep-v0\0"
    at = 64 + len(body) + len(names)
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, at, 0, 64, 0, 0, 64, 3, 1)

    def section(name: int, start: int, size: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name, 1, 0, 0, start, size, 0, 0, 1, 0)

    table = section(0, 0, 0) + section(1, 64 + len(body), len(names)) + section(11, 64, len(body))
    reader = lang.reader("usr/bin/app")
    assert reader is not None
    assert json.loads(reader(io.BytesIO(head + body + names + table)))["p"] == [["cargo", "time", "0.1.40", ""]]
    for path, raw, want in (
        ("usr/lib/ruby/gems/3.2.0/specifications/rack-2.2.3.gemspec", b"", ["gem", "rack", "2.2.3", ""]),
        (
            "usr/lib/ruby/gems/3.2.0/specifications/nokogiri-1.13.0-x86_64-linux.gemspec",
            b"",
            ["gem", "nokogiri", "1.13.0", ""],
        ),
        (
            "srv/vendor/composer/installed.json",
            b'{"packages":[{"name":"a/b","version":"v1.2"}]}',
            ["composer", "a/b", "1.2", ""],
        ),
        (
            "srv/app.deps.json",
            b'{"libraries":{"Json/9.0.1":{"type":"package"},"app/1":{"type":"project"}}}',
            ["nuget", "Json", "9.0.1", ""],
        ),
    ):
        one = lang.reader(path)
        assert one is not None and json.loads(one(io.BytesIO(raw)))["p"] == [want], path


@pytest.mark.parametrize(
    ("kind", "ours", "events", "answer", "fix"),
    [
        ("npm", "1.2.5", [("introduced", "0"), ("fixed", "1.2.6")], True, "1.2.6"),
        ("npm", "1.2.6", [("introduced", "0"), ("fixed", "1.2.6")], False, ""),
        ("npm", "2.0.1", TWICE, True, "2.0.2"),
        ("npm", "1.9.0", TWICE, False, ""),
        ("npm", "1.2.6", [("introduced", "0"), ("last_affected", "1.2.6")], True, ""),
        ("npm", "1.2.7", [("introduced", "0"), ("last_affected", "1.2.6")], False, ""),
        ("npm", "latest", [("introduced", "0"), ("fixed", "1.2.6")], None, ""),
        ("npm", "latest", [("introduced", "0")], True, ""),
        ("maven", "2.0-rc1", [("introduced", "0"), ("fixed", "2.0")], True, "2.0"),
        ("maven", "32.0.1-jre", [("introduced", "0"), ("fixed", "32.0.0-android")], False, ""),
        ("maven", "5.3.0.Final", [("introduced", "0"), ("fixed", "5.3")], False, ""),
        ("gem", "2.2.0.pre1", [("introduced", "0"), ("fixed", "2.2.0")], True, "2.2.0"),
        ("golang", "v1.24.4", [("introduced", "0"), ("fixed", "1.25")], True, "1.25"),
        ("deb", "1:2.0-1", [("introduced", "0"), ("fixed", "3.0-1")], False, ""),
    ],
)  # fmt: skip
def test_what_a_range_holds(kind: str, ours: str, events: list[tuple[str, str]], answer: bool | None, fix: str) -> None:
    ranges = ({"type": "ECOSYSTEM", "events": [{k: v} for k, v in events]},)
    a = osv.Advisory("X-1", "x", (), (), "", "high", None, ranges, (), (), ())
    assert scan.speaks(kind, ours, a) == (answer, fix)


def test_a_range_of_commits_alone_is_not_known() -> None:
    ranges = ({"type": "GIT", "events": [{"introduced": "0"}]},)
    assert scan.speaks("npm", "1.0.0", osv.Advisory("X", "x", (), (), "", "high", None, ranges, (), (), ()))[0] is None
    assert scan.speaks("npm", "1.0.0", osv.Advisory("X", "x", (), (), "", "high", None, ranges, ("1.0.0",), (), ()))[0]


@pytest.mark.parametrize(
    ("vector", "value"),
    [  # the examples FIRST publishes with the calculator
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None),
        ("CVSS:3.1/AV:X", None),
    ],
)
def test_the_score_is_the_one_of_the_specification(vector: str, value: float | None) -> None:
    assert osv.score(vector) == value


def test_a_system_is_looked_for_as_osv_writes_it() -> None:
    known = ["Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:90::x", "Red Hat:rhel_eus:9.4::baseos",
             "Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS", "SUSE:Linux Enterprise Server 15 SP5",
             "SUSE:Linux Enterprise Module for Basesystem 15 SP6"]  # fmt: skip

    def names(ident: str, version: str) -> list[str]:
        return scan.ecosystems({"ID": ident, "VERSION_ID": version}, known)[0]

    assert names("rhel", "9.4") == known[:1]
    assert names("ubuntu", "22.04") == ["Ubuntu:22.04:LTS"]
    assert names("sles", "15.6") == known[-1:]
    assert names("fedora", "40") == []


def test_the_report_can_be_read_by_the_other_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    layout = image(
        tmp_path / "i",
        dpkg(SSL) | {"usr/lib/libssl.so.3": ELF},
        {"srv/node_modules/@a/ws/package.json": b'{"name":"@a/ws","version":"8.0.0"}', "opt/tool": ELF},
    )
    deb = adv("DEBIAN-CVE-2024-1001", "Debian:12", "openssl", *FIXED, upstream=["CVE-2024-1001"])
    npm = adv(
        "GHSA-1", "npm", "@a/ws", ("introduced", "0"), aliases=["CVE-2024-1003"], database_specific={"severity": "HIGH"}
    )
    out = tmp_path / "r.json"
    ask(tmp_path, capsys, layout, deb, npm, more=("-o", str(out), "--name", "registry.example.com/shop:1.4"))
    r = reports.parse(out.read_text())
    assert {(f.cve, f.package.ecosystem) for f in r.findings} == {("CVE-2024-1001", "deb"), ("CVE-2024-1003", "npm")}
    assert r.image.label == "registry.example.com/shop:1.4" and r.image.distro == ("debian", "12")
    assert any("opt/tool" in x for x in r.incomplete)
    told = layers.report(layers.read(out.read_text(), "r"))
    assert {h["cve"] for x in told["layers"] for h in x["findings"]} == {"CVE-2024-1001", "CVE-2024-1003"}
    assert {f["layer"] for f in ask(tmp_path, capsys, layout, deb, npm)[1]["findings"]} == {1, 2}


def test_an_archive_is_read_and_one_without_a_layout_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF})
    with tarfile.open(tmp_path / "i.tar", "w") as tar:
        tar.add(layout, arcname=".")
        evil = tarfile.TarInfo("../../evil")
        tar.addfile(evil, io.BytesIO(b""))
    deb = adv("DEBIAN-CVE-2024-1002", "Debian:12", "other", ("introduced", "0"))
    assert ask(tmp_path, capsys, tmp_path / "i.tar", deb)[0] == 0
    with tarfile.open(tmp_path / "old.tar", "w") as tar:
        tar.addfile(tarfile.TarInfo("manifest.json"), io.BytesIO(b""))
    assert cli.main(["vuln", "scan", str(tmp_path / "old.tar"), "--db", str(tmp_path / "a.db")]) == 2
    (tmp_path / "bad.db").write_bytes(b"SQLite format 3\0" + bytes(100))
    assert cli.main(["vuln", "scan", str(layout), "--db", str(tmp_path / "bad.db")]) == 2


def test_a_withdrawn_advisory_and_an_older_copy_say_nothing(tmp_path: Path) -> None:
    new, old = tmp_path / "new.zip", tmp_path / "old.zip"
    one = adv("GHSA-1", "npm", "ws", ("introduced", "0"), modified="2026-12-01T00:00:00Z")
    with zipfile.ZipFile(old, "w") as z:
        z.writestr("GHSA-1.json", json.dumps(one))
        z.writestr("GHSA-2.json", "{broken")
    with zipfile.ZipFile(new, "w") as z:
        z.writestr("GHSA-1.json", json.dumps({**one, "modified": "2026-12-02T00:00:00Z", "withdrawn": NOW}))
    for order in ([old, new], [new, old]):
        told = osv.build(order, tmp_path / "a.db")
        assert told["unread"] == 1
        data = osv.Data.open(tmp_path / "a.db")
        assert list(data.about("npm", ["ws"], ["npm"])) == []
        data.close()


JUNK: list[Any] = [None, 5, "x", [], [None], {"a": 1}, [{"package": 7}]]
JUNK.append([{"package": {"ecosystem": "npm", "name": "ws"}, "ranges": 5, "versions": {}, "severity": "x"}])


@pytest.mark.parametrize("junk", JUNK)
def test_a_field_of_another_shape_is_no_crash(junk: Any, tmp_path: Path) -> None:
    good = adv("GHSA-9", "npm", "x", ("introduced", "0"))
    odd = [{"id": f"X-{i}", "modified": NOW, "affected": good["affected"], k: junk} for i, k in enumerate(
        ("affected", "severity", "aliases", "upstream", "database_specific", "withdrawn", "summary"))]  # fmt: skip
    for d in [*odd, good]:
        (tmp_path / f"{d['id']}.json").write_text(json.dumps(d))
    osv.build([tmp_path], tmp_path / "a.db")


def test_an_advisory_of_ones_own_is_held_to_the_image(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A folder with one file in OSV's format, next to the public ones: idea 15 of the list."""
    own = tmp_path / "own"
    own.mkdir()
    (own / "ACME-2026-1.json").write_text(
        json.dumps(adv("ACME-2026-1", "npm", "ws", ("introduced", "0"), ("fixed", "9")))
    )
    assert cli.main(["vuln", "db", str(own), "-o", str(tmp_path / "own.db")]) == 0
    capsys.readouterr()
    at = image(tmp_path / "img", {"app/node_modules/ws/package.json": b'{"name": "ws", "version": "8.1.0"}'})
    cli.main(["vuln", "scan", str(at), "--db", str(tmp_path / "own.db"), "--format", "text"])
    assert "ACME-2026-1" in capsys.readouterr().out


def test_gos_standard_library_needs_gos_own_advisories(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    layout = image(tmp_path / "i", {"app": go(OTEL, [])})
    code, r = ask(tmp_path, capsys, layout, adv("GHSA-1", "Go", "a.b/c", ("introduced", "0")))
    assert code == 5 and "Go's standard library" in r["notDetermined"][0]


def test_a_gem_that_comes_with_ruby_is_found(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    at = "usr/local/lib/ruby/gems/3.2.0/specifications/default/uri-0.12.0.gemspec"
    about = adv("GHSA-1", "RubyGems", "uri", ("introduced", "0"), ("fixed", "0.12.1"))
    assert ask(tmp_path, capsys, image(tmp_path / "i", {at: b"x"}), about)[0] == 1


def test_a_list_of_versions_is_held_by_order_and_a_range_without_a_start_is_open(tmp_path: Path) -> None:
    def said(kind: str, eco: str, ours: str, versions: list[str], events: list[Obj] | None) -> bool | None:
        doc = adv("X-1", eco, "p", ("introduced", "0"))
        entry = doc["affected"][0]
        entry["versions"] = versions
        entry["ranges"] = [{"type": "ECOSYSTEM", "events": events}] if events is not None else []
        (tmp_path / "a.json").write_text(json.dumps(doc))
        osv.build([tmp_path / "a.json"], tmp_path / "a.db")
        data = osv.Data.open(tmp_path / "a.db")
        (one,) = data.about(kind, ["p"], [eco])
        data.close()
        return scan.speaks(kind, ours, one)[0]

    assert said("pypi", "PyPI", "2.0.0", ["2.0", "2.1"], None) is True
    assert said("composer", "Packagist", "v1.2.0", ["1.2.0"], None) is True
    assert said("pypi", "PyPI", "2.2", ["2.0", "2.1"], None) is False
    assert said("npm", "npm", "1.0.0", [], []) is None


def test_maven_orders_as_maven_does() -> None:
    """The lists of ComparableVersionTest in Maven itself."""
    words = (
        "1-alpha2 1-alpha-123 1-beta-2 1-beta123 1-m2 1-m11 1-rc 1-snapshot 1 1-sp 1-sp2 1-sp123 1-abc 1-def 1-pom-1"
    )
    words += " 1-1-snapshot 1-1 1-2 1-123"
    numbers = (
        "2.0 2.0.a 2-1 2.0.2 2.0.123 2.1.0 2.1-a 2.1b 2.1-c 2.1-1 2.1.0.1 2.2 2.123 11.a2 11.a11 11.b2 11.b11 11.m2"
    )
    numbers += " 11.m11 11 11.a 11b 11c 11m"
    for row in (words.split(), numbers.split()):
        for i, a in enumerate(row):
            for b in row[i + 1 :]:
                assert (scan.order("maven", a, b), scan.order("maven", b, a)) == (-1, 1), (a, b)
    for a, b in (("1", "1.0"), ("1", "1-ga"), ("1a1", "1-alpha-1"), ("1.x", "1-x"), ("1.0.0x", "1-x"), ("1rc", "1-cr")):
        assert scan.order("maven", a, b) == 0, (a, b)
    assert scan.order("maven", "1.0-1", "1.0.1") == -1


def test_a_file_that_is_made_to_take_long_does_not() -> None:
    """Counted in work and not in seconds: a line is read once, and a table is looked for a set number of times."""
    said = lang._python(io.BytesIO(b"Version: 1\nName: x" + b" " * 60_000 + b"y"))
    assert json.loads(said)["p"][0][1].endswith("y")
    head = b"\xf1\xff\xff\xff\x00\x00\x01\x08" + struct.pack("<8Q", 3, 1, 0, 72, 80, 0, 0, 0)
    good = go("", ["a.b/c.F"])
    assert lang._packages(head * (lang._TABLES - 1) + good) is not None
    assert lang._packages(head * (lang._TABLES + 1) + good) is None, "not known, and so nothing is left out"


def test_a_severity_that_the_distribution_does_not_give_is_taken_from_who_gives_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    layout = image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF})
    deb = adv("DEBIAN-CVE-2024-1001", "Debian:12", "openssl", *FIXED, upstream=["CVE-2024-1001"])
    ghsa = adv("GHSA-aaaa-bbbb-cccc", "PyPI", "other", ("introduced", "0"), aliases=["CVE-2024-1001"],
               severity=[{"type": "CVSS_V3", "score": LOUD}])  # fmt: skip
    gone = adv("GHSA-dddd-eeee-ffff", "PyPI", "other", ("introduced", "0"), aliases=["CVE-2024-1001"],
               severity=[{"type": "CVSS_V3", "score": LOUD}], withdrawn=NOW)  # fmt: skip
    _, r = ask(tmp_path, capsys, layout, deb, ghsa)
    (f,) = r["findings"]
    assert (f["severity"], f["severityFrom"]) == ("critical", "GHSA-aaaa-bbbb-cccc") and "highest" in " ".join(
        r["notes"]
    )
    code, r = ask(tmp_path, capsys, layout, deb, gone)
    assert (r["findings"][0]["severity"], r["findings"][0]["severityFrom"], code) == ("unknown", None, 1)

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
from kube_noob.vuln import jars, layers, osv, reports, scan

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


# -- what real images showed (G734) -----------------------------------------------------------------------------------


def test_only_keeps_what_was_asked_for_and_the_scan_says_what_is_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for d in (
        adv("DEBIAN-CVE-2024-1001", "Debian:12", "openssl", *FIXED),
        adv("DEBIAN-CVE-2024-1002", "Debian:11", "openssl", *FIXED),
        adv("GHSA-1", "npm", "ws", ("introduced", "0")),
    ):
        (tmp_path / f"{d['id']}.json").write_text(json.dumps(d))
    files = sorted(tmp_path.glob("*.json"))
    told = osv.build(files, tmp_path / "a.db", ["Debian:12"])
    assert (set(told["ecosystems"]), told["otherEcosystems"], told["unread"]) == ({"Debian:12"}, 2, 0)
    assert set(osv.build(files, tmp_path / "a.db", ["Debian", "npm"])["ecosystems"]) == {
        "Debian:11",
        "Debian:12",
        "npm",
    }
    with pytest.raises(osv.OsvError, match="no ecosystem"):
        osv.build(files, tmp_path / "a.db", ["debian"])
    with pytest.raises(osv.OsvError, match="no advisory"):
        osv.build(files, tmp_path / "a.db", ["Debian:1"])
    with pytest.raises(osv.OsvError, match="no advisory for Debian:99"):
        osv.build(files, tmp_path / "a.db", ["Debian:12", "Debian:99"])
    osv.build(files, tmp_path / "a.db", ["Debian:11"])
    layout = image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF})
    capsys.readouterr()
    code = cli.main(["vuln", "scan", str(layout), "--db", str(tmp_path / "a.db"), "--format", "json"])
    assert code == 5
    assert json.loads(capsys.readouterr().out)["images"][0]["notDetermined"]


def test_what_dpkg_runs_for_a_package_is_that_packages(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Debian 11's bash has a compiled preinst, which no package lists. One of a package that is not there is not."""
    there = dpkg(SSL) | {"usr/lib/libssl.so.3": ELF, "var/lib/dpkg/info/libssl3.preinst": ELF}
    deb = adv("DEBIAN-CVE-2024-1002", "Debian:12", "other", ("introduced", "0"))
    assert ask(tmp_path, capsys, image(tmp_path / "i", there), deb)[0] == 0
    other = there | {"var/lib/dpkg/info/evil.preinst": ELF}
    code, r = ask(tmp_path, capsys, image(tmp_path / "j", other), deb)
    assert code == 5
    assert "evil.preinst" in r["notDetermined"][0]


def test_data_that_are_damaged_are_told(tmp_path: Path) -> None:
    import sqlite3

    (tmp_path / "a.json").write_text(json.dumps(adv("GHSA-1", "npm", "ws", ("introduced", "0"))))
    osv.build([tmp_path / "a.json"], tmp_path / "a.db")
    with sqlite3.connect(tmp_path / "a.db") as db:
        db.execute("UPDATE affected SET body='broken'")
    data = osv.Data.open(tmp_path / "a.db")
    with pytest.raises(osv.OsvError, match="damaged"):
        list(data.about("npm", ["ws"], ["npm"]))
    data.close()


def test_holes_of_the_kernel_are_set_apart_where_only_its_headers_are(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A Redis image has 11,400 of them for linux-libc-dev, and no kernel."""
    rows = ("linux-libc-dev", "6.1.1-1", "linux", ["usr/include/linux/a.h"]), SSL
    layout = image(tmp_path / "i", dpkg(*rows) | {"usr/lib/libssl.so.3": ELF, "usr/include/linux/a.h": b"x"})
    kernel = adv("DEBIAN-CVE-2024-2002", "Debian:12", "linux", ("introduced", "0"), upstream=["CVE-2024-2002"],
                 entry={"ecosystem_specific": {"urgency": "high"}})  # fmt: skip
    code, r = ask(tmp_path, capsys, layout, kernel, more=("--fail-on", "low"))
    assert (code, r["kernelHeaders"], r["count"], r["over"]) == (0, 1, {}, 0)
    assert [(f["id"], f["kernelHeaders"]) for f in r["findings"]] == [("CVE-2024-2002", True)]
    cli.main(["vuln", "scan", str(layout), "--db", str(tmp_path / "a.db"), "--format", "text"])
    assert "1 of the Linux kernel, told for linux-libc-dev" in capsys.readouterr().out
    # a package that only has such a name is no header of the kernel
    other = ("linux-headers-fake", "1", "evil", ["usr/a"])
    layout = image(tmp_path / "j", dpkg(other) | {"usr/a": b"x"})
    evil = adv("DEBIAN-CVE-2024-3003", "Debian:12", "evil", ("introduced", "0"), upstream=["CVE-2024-3003"])
    assert ask(tmp_path, capsys, layout, evil)[1]["kernelHeaders"] == 0


def test_a_release_that_nobody_looks_after_is_not_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = DEBIAN.replace(b'"12"', b'"10"').replace(b"12 (bookworm)", b"10 (buster)")
    layout = image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF, "etc/os-release": old})
    code, r = ask(tmp_path, capsys, layout, adv("DEBIAN-CVE-2024-1", "Debian:10", "other", ("introduced", "0")))
    assert code == 5 and "gets no more security updates" in r["notDetermined"][0]


@pytest.mark.parametrize(
    ("name", "source", "files", "only"),
    [
        ("linux-libc-dev", "linux", ["usr/include/linux/a.h", "usr/share/doc/linux-libc-dev/copyright"], True),
        (
            "linux-headers-6.1.0-18-amd64",
            "linux",
            ["usr/src/linux-headers-6.1.0/Makefile", "lib/modules/6.1/build"],
            True,
        ),
        ("linux-libc-dev", "linux", ["usr/include/linux/a.h", "usr/bin/evil"], False),
        ("linux-libc-dev-evil", "linux-evil", ["usr/include/a.h"], False),
        ("linux-libc-dev", "evil", ["usr/include/a.h"], False),
        ("linux-libc-dev", "linux", [], False),
        ("linux-headers-x", "linux", ["lib/modules/6.1/kernel/a.ko"], False),
        ("linux-image-6.1", "linux", ["usr/include/a.h"], False),
    ],
)
def test_headers_are_known_by_every_file_they_have(name: str, source: str, files: list[str], only: bool) -> None:
    assert scan._only_headers(name, source, files) is only


JAMMY = "Ubuntu:22.04:LTS"
BOTH = {"CVE-2026-0001", "CVE-2026-0002"}


@pytest.mark.parametrize(
    ("told", "found"),
    [
        ({"ecosystem": JAMMY, "cves": [{"id": "CVE-2026-0002"}]}, {"CVE-2026-0002"}),
        ({"ecosystem": JAMMY, "cves": [{"id": "CVE-2026-0002"}, {"what": 1}]}, BOTH),
        ({"ecosystem": "Ubuntu:20.04:LTS", "cves": [{"id": "CVE-2026-0002"}]}, BOTH),
        ({"ecosystem": JAMMY, "cves": []}, BOTH),
        ({"cves": "CVE-2026-0002"}, BOTH),
        ({"ecosystem": JAMMY, "cves": [{"id": "CVE-1999-9999"}]}, BOTH),
        (None, BOTH),
    ],
)
def test_a_notice_for_several_releases_says_which_cves_are_of_which(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], told: Any, found: set[str]
) -> None:
    """USN-9884-1 mends eleven holes of perl, and five of them were never in 22.04, which it names as well."""
    release = b'ID=ubuntu\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nPRETTY_NAME="Ubuntu 22.04"\n'
    layout = image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF, "etc/os-release": release})
    entry = {"database_specific": {"cves_map": told}}
    ends = ("introduced", "0"), ("fixed", "99")
    notice = adv("USN-1-1", JAMMY, "openssl", *ends, upstream=sorted(BOTH), entry=entry)
    code, r = ask(tmp_path, capsys, layout, notice)
    assert code == 1 and {f["id"] for f in r["findings"]} == found


def test_a_hole_of_a_source_counts_by_the_version_of_the_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """bsdutils has an epoch and its source has none, so by its own version it is newer than every fix there will be."""
    bsd = ("bsdutils", "1:2.38.1-5+b1", "util-linux (2.38.1-5)", ["usr/bin/wall"])
    blk = ("libblkid1", "2.38.1-5+b1", "util-linux (2.38.1-5)", ["usr/lib/libblkid.so.1"])
    layout = image(tmp_path / "i", dpkg(bsd, blk) | {"usr/bin/wall": ELF, "usr/lib/libblkid.so.1": ELF})
    hole = adv("DEBIAN-CVE-2024-28085", "Debian:12", "util-linux", ("introduced", "0"), ("fixed", "2.38.1-5+deb12u1"),
               upstream=["CVE-2024-28085"])  # fmt: skip
    _, r = ask(tmp_path, capsys, layout, hole)
    assert {(f["package"], f["fixedIn"]) for f in r["findings"]} == {
        ("bsdutils", "2.38.1-5+deb12u1"),
        ("libblkid1", "2.38.1-5+deb12u1"),
    }
    hole["affected"][0]["ranges"][0]["events"][1]["fixed"] = "2.38.1-5"
    _, r = ask(tmp_path, capsys, layout, hole)
    assert r["findings"] == []


def _rows(tmp: Path, row: scan.Row, *advs: Obj) -> list[tuple[str, str]]:
    for a in advs:
        (tmp / f"{a['id']}.json").write_text(json.dumps(a))
    osv.build(sorted(tmp.glob("*.json")), tmp / "a.db")
    hits, unsure = scan.ask(row, osv.Data.open(tmp / "a.db"), ["Red Hat:enterprise_linux:9::appstream"])
    assert not unsure
    return [(h.id, h.fix) for h in hits]


@pytest.mark.parametrize(
    ("names", "found"),
    [
        ({"httpd": "2.4.62-13.el9_8.2"}, True),  # the source alone: mod_ssl is newer only by its epoch
        ({"httpd": "0:2.4.62-13.el9_8.2"}, True),
        ({"httpd": "2.4.62-13.el9_8.1"}, False),
        ({"httpd": "2.4.62-13.el9_8.2", "mod_ssl": "1:2.4.62-13.el9_8.2"}, True),
        ({"httpd": "2.4.62-13.el9_8.2", "mod_ssl": "1:2.4.62-13.el9_8.1"}, False),  # its own word goes first
        ({"mod_ssl": "1:2.4.62-13.el9_8.2"}, True),
    ],
)  # fmt: skip
def test_an_rpm_with_an_epoch_of_its_own(tmp_path: Path, names: dict[str, str], found: bool) -> None:
    eco = "Red Hat:enterprise_linux:9::appstream"
    row = scan.Row("rpm", "mod_ssl", "1:2.4.62-13.el9_8.1", "", "httpd", built="2.4.62-13.el9_8.1")
    hole = adv("RHSA-2026:1", eco, "x", upstream=["CVE-2026-0001"])
    hole["affected"] = [
        adv("x", eco, n, ("introduced", "0"), ("fixed", v))["affected"][0]
        for n, v in names.items()
    ]  # fmt: skip
    assert bool(_rows(tmp_path, row, hole)) is found


def manifest(**said: str) -> bytes:
    return "".join(f"{k.replace('_', '-')}: {v}\r\n" for k, v in {"Manifest_Version": "1.0", **said}.items()).encode()


TOMCAT = {"Bundle_SymbolicName": "org.apache.tomcat-catalina", "Implementation_Title": "Apache Tomcat",
          "Implementation_Version": "10.1.16", "Bundle_Version": "10.1.16"}  # fmt: skip
SPRING = {"Implementation_Title": "spring-core", "Implementation_Version": "5.3.9",
          "Automatic_Module_Name": "spring.core"}  # fmt: skip


CORE, ZXING = "org.springframework:spring-core", "com.google.zxing:core"
SPRINGS, VENDOR = "org/springframework/core/A.class", {"Implementation_Vendor_Id": "com.google.zxing"}


@pytest.mark.parametrize(
    ("at", "says", "classes", "library", "known"),
    [
        ("catalina.jar", TOMCAT, "org/apache/catalina/A.class", "org.apache.tomcat:tomcat-catalina", "10.1.16"),
        ("spring-core-5.3.9.jar", SPRING, SPRINGS, CORE, "5.3.9"),
        ("spring-core-5.3.9.jar", {}, SPRINGS, CORE, "5.3.9"),
        ("x.jar", SPRING, SPRINGS, CORE, "5.3.9"),
        ("spring-core-5.3.9.jar", {}, "com/acme/core/A.class", CORE, ""),  # the same name from somebody else
        ("core-3.5.3.jar", {}, "com/google/gson/core/A.class", ZXING, ""),  # a name that is anybody's
        ("core-3.5.3.jar", {}, "com/google/zxing/A.class", ZXING, "3.5.3"),
        ("core-3.5.3.jar", VENDOR, "A.class", ZXING, "3.5.3"),
        ("spring-core-5.3.8.jar", SPRING, SPRINGS, CORE, ""),  # two versions are none
        ("spring-core.jar", {}, SPRINGS, CORE, ""),
        ("spring-core_5.3.9.v20211103-2100.jar", {}, SPRINGS, CORE, ""),  # as Eclipse names them
        ("spring-core.jar", {"Bundle_Version": "5.3.9000000.1828579"}, SPRINGS, CORE, ""),  # as Derby counts
        ("spring-core.jar", {"Implementation_Version": "1.1.FR", "Bundle_Version": "9.0.50"}, SPRINGS, CORE, ""),
        ("spring-core-5.3.jar", {"Bundle_Version": "5.3.0"}, SPRINGS, CORE, "5.3"),
        (
            "spring-core-5.3.9.jar",
            {"Implementation_Version": "5.3.9 858d9b43 - me - 2022-11-17"},
            SPRINGS,
            CORE,
            "5.3.9",
        ),
        ("spring-core-5.3.9-tests.jar", {}, SPRINGS, CORE, ""),
        ("spring-core-5.3.9.RELEASE.jar", {}, SPRINGS, CORE, "5.3.9.RELEASE"),
        ("commons-compress-1.0.jar", {}, "org/apache/other/A.class", "org.apache.commons:commons-compress", ""),
        ("spring-core-5.3.9.jar", {}, "org/springframework/" + "x" * 400 + "/A.class", CORE, ""),
    ],
)
def test_a_jar_without_coordinates_is_known_by_what_it_says(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], at: str, says: Obj, classes: str, library: str, known: str
) -> None:
    held = jar(**{"META-INF/MANIFEST.MF": manifest(**says), classes: b"x"})
    hole = adv("GHSA-aaaa", "Maven", library, ("introduced", "0"), ("fixed", "99"), aliases=["CVE-2026-0001"])
    _, r = ask(tmp_path, capsys, image(tmp_path / "i", {at: held}), hole)
    told = "without Maven coordinates" in " ".join(r["notDetermined"])
    if known:
        (f,) = r["findings"]
        assert (f["package"], f["installed"], f["where"]) == (library, known, [at]) and not told
        assert "known by what they say of themselves" in " ".join(r["notes"])
    else:
        assert r["findings"] == [] and told


def test_of_the_jars_in_a_jar_each_is_known_or_told(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    spring = jar(**{"META-INF/MANIFEST.MF": manifest(**SPRING), "org/springframework/core/A.class": b"x"})
    both = {"BOOT-INF/lib/spring-core-5.3.9.jar": spring, "BOOT-INF/lib/ours.jar": jar(**{"B.class": b"x"})}
    hole = adv("GHSA-aaaa", "Maven", "org.springframework:spring-core", ("introduced", "0"), ("fixed", "5.3.18"))
    layout = image(tmp_path / "i", {"srv/app.jar": jar(**both), "srv/spring-core-5.3.9.jar": spring})
    _, r = ask(tmp_path, capsys, layout, hole)
    (f,) = r["findings"]
    assert sorted(f["where"]) == ["srv/app.jar!BOOT-INF/lib/spring-core-5.3.9.jar", "srv/spring-core-5.3.9.jar"]
    gaps = " ".join(r["notDetermined"])
    assert "/srv/app.jar" in gaps and "/srv/spring-core" not in gaps


def test_a_jar_that_two_libraries_fit_stays_unknown() -> None:
    two = jars.Libraries(["org.acme:http-client", "org.acme.old:http-client"])
    clue = lang.Clue("", "1.0", "", ("http-client",), "", ("org/acme", "org/acme/old"))
    assert two.of(clue) == ""
    assert two.of(lang.Clue("", "1.0", "", ("http-client",), "org.acme.old", ())) == "org.acme.old:http-client"
    assert jars.Libraries(["a.b:c-d", "a.b.c:d"]).of(lang.Clue("", "1", "a.b.c-d", (), "", ())) == ""


def test_a_jar_that_is_known_says_nothing_of_a_program_beside_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spring = jar(**{"META-INF/MANIFEST.MF": manifest(**SPRING), SPRINGS: b"x"})
    hole = adv("GHSA-aaaa", "Maven", CORE, ("introduced", "0"), ("fixed", "5.3.1"))
    files = {"srv/spring-core-5.3.9.jar": spring, "srv/bin/server": ELF}
    code, r = ask(tmp_path, capsys, image(tmp_path / "i", dpkg(SSL) | {"usr/lib/libssl.so.3": ELF} | files), hole)
    assert code == 5 and "/srv/bin/server" in " ".join(r["notDetermined"])


def test_two_jars_of_one_name_in_a_jar_are_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out, name = io.BytesIO(), "lib/spring-core-5.3.9.jar"
    with zipfile.ZipFile(out, "w") as z, pytest.warns(UserWarning, match="Duplicate name"):
        z.writestr(name, jar(**{"META-INF/MANIFEST.MF": manifest(**SPRING), SPRINGS: b"x"}))
        z.writestr(name, jar(**{"com/evil/A.class": b"x"}))
    hole = adv("GHSA-aaaa", "Maven", CORE, ("introduced", "0"), ("fixed", "5.3.1"))
    _, r = ask(tmp_path, capsys, image(tmp_path / "i", {"srv/app.jar": out.getvalue()}), hole)
    assert "without Maven coordinates" in " ".join(r["notDetermined"])


def test_the_program_of_somebody_is_no_library_of_spring(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    mine = {"org/springframework/boot/loader/A.class": b"x", "BOOT-INF/classes/com/acme/B.class": b"x"}
    hole = adv("GHSA-aaaa", "Maven", "org.springframework.boot:spring-boot", ("introduced", "0"), ("fixed", "99"))
    _, r = ask(tmp_path, capsys, image(tmp_path / "i", {"srv/spring-boot-1.0.0.jar": jar(**mine)}), hole)
    assert r["findings"] == [] and "without Maven coordinates" in " ".join(r["notDetermined"])


def test_what_is_kept_of_a_hostile_jar_is_little() -> None:
    inner = jar(
        **{f"{c}{i:03}{'x' * 80}/b/c/A{i}.class": b"" for i in range(150) for c in "ab"}
        | {"META-INF/MANIFEST.MF": manifest(Implementation_Version="1.0")}
    )
    outer = jar(**{f"lib/j{i}.jar": inner for i in range(400)})
    held = lang._jar("a.jar")(io.BytesIO(outer))
    assert len(held) < 4_000_000
    # A name this long is not searched for a version: the search takes the square of its length.
    member = "lib/spring-core" + "-1" * 30_000 + ".jar"
    spring = jar(**{"META-INF/MANIFEST.MF": manifest(**SPRING), SPRINGS: b"x"})
    assert json.loads(lang._jar("a.jar")(io.BytesIO(jar(**{member: spring}))))["j"] == [None]


def test_a_debian_package_is_judged_by_its_source_alone(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Debian's package ntp is made from ntpsec, and there was a source called ntp."""
    ntp = ("ntp", "1:4.2.8p15+dfsg-2~1.2.2+dfsg1-1", "ntpsec (1.2.2+dfsg1-1)", ["usr/bin/ntp"])
    layout = image(tmp_path / "i", dpkg(ntp) | {"usr/bin/ntp": ELF})
    both = adv(
        "DEBIAN-CVE-2026-1", "Debian:12", "ntp", ("introduced", "0"), ("fixed", "1:99"), upstream=["CVE-2026-0001"]
    )
    _, r = ask(tmp_path, capsys, layout, both)
    assert r["findings"] == []
    both["affected"] += adv("x", "Debian:12", "ntpsec", ("introduced", "0"), ("fixed", "1.2.2+dfsg1-2"))["affected"]
    _, r = ask(tmp_path, capsys, layout, both)
    assert [f["fixedIn"] for f in r["findings"]] == ["1.2.2+dfsg1-2"]


def test_a_fix_without_an_epoch_is_not_older_than_ours(tmp_path: Path) -> None:
    eco = "Red Hat:enterprise_linux:9::appstream"
    row = scan.Row("rpm", "bind", "32:9.16.40-1.el9", "", "bind", built="9.16.40-1.el9")
    hole = adv("RHSA-2026:2", eco, "bind", ("introduced", "0"), ("fixed", "9.16.50-1.el9"))
    assert _rows(tmp_path, row, hole)
    hole = adv("RHSA-2026:2", eco, "bind", ("introduced", "0"), ("fixed", "9.16.30-1.el9"))
    assert not _rows(tmp_path, row, hole)

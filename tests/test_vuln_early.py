"""`vuln early` (G696): records of the CVE List held to the packages of an image."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from kube_noob import cli
from kube_noob.vuln import early
from kube_noob.vuln.reports import ImageInfo, ScanReport
from tests import bounds

Obj = dict[str, Any]


def rec(cve: str, affected: Any, **more: Any) -> Obj:
    cna: Obj = {
        "providerMetadata": {"shortName": more.pop("by", "VulnCheck")},
        "title": more.pop("title", "a hole"),
        "affected": affected,
        "references": [{"url": u} for u in more.pop("urls", [])],
        "metrics": more.pop("metrics", []),
    }
    meta = {
        "cveId": cve,
        "state": more.pop("state", "PUBLISHED"),
        "datePublished": more.pop("published", "2026-12-30T10:00:00.000Z"),
        "dateUpdated": more.pop("updated", "2026-12-30T11:00:00.000Z"),
    }
    return {"cveMetadata": meta, "containers": {"cna": {**cna, **more.pop("cna", {})}, "adp": more.pop("adp", [])}}


def sbom(*purls: str, name: str = "app:1", rhel: str = "") -> Obj:
    comps: list[Obj] = []
    for p in purls:
        full, _, version = p.partition("?")[0].partition(":")[2].rpartition("@")
        path = full.partition("/")[2]
        golang = p.startswith("pkg:golang")
        called = path if golang else path.rpartition("/")[2]
        comps.append({"type": "library", "name": called, "version": unquote(version), "purl": p})
    if rhel:
        comps.append({"type": "operating-system", "name": "rhel", "version": rhel})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "container", "name": name}},
        "components": comps,
    }


def ask(
    tmp: Path, capsys: pytest.CaptureFixture[str], doc: Obj, *records: Any, more: tuple[str, ...] = ()
) -> tuple[int, Obj]:
    (tmp / "r").mkdir(exist_ok=True)
    for old in (tmp / "r").iterdir():
        old.unlink()
    for i, r in enumerate(records):
        text = r if isinstance(r, str) else json.dumps(r)
        cve = f"CVE-2026-9{i:04}" if isinstance(r, str) else r["cveMetadata"]["cveId"]
        (tmp / "r" / f"{cve}.json").write_text(text)
    (tmp / "s.json").write_text(json.dumps(doc))
    code = cli.main(
        ["vuln", "early", "-r", str(tmp / "s.json"), "--cve-list", str(tmp / "r"), "--format", "json", *more]
    )
    return code, json.loads(capsys.readouterr().out)


def one(r: Obj) -> Obj:
    assert len(r["early"]) == 1 and len(r["early"][0]["where"]) == 1, r["early"]
    return {**r["early"][0], **r["early"][0]["where"][0]}


def below(v: str, **more: Any) -> Obj:
    return {"versions": [{"version": "0", "lessThan": v, "status": "affected", "versionType": "semver"}], **more}


PGV = "pkg:golang/github.com/envoyproxy/protoc-gen-validate"


@pytest.mark.parametrize(
    ("purl", "entry", "how"),
    [
        ("pkg:npm/nanoid@5.0.6", below("5.1.6", packageURL="pkg:npm/nanoid"), "package"),
        ("pkg:npm/%40babel/core@7.1.0", below("7.2.0", packageURL="pkg:npm/%40babel/core"), "package"),
        ("pkg:pypi/typing-extensions@1.0", below("1.1", packageURL="pkg:pypi/Typing_Extensions"), "package"),
        (
            "pkg:maven/org.acme/thing@1.0",
            below("1.1", collectionURL="https://repo.maven.apache.org/maven2", packageName="org.acme:thing"),
            "package",
        ),
        (f"{PGV}@v1.3.3", below("1.3.4", packageURL=PGV), "package"),
        (f"{PGV}@v1.3.3", below("1.3.4", repo="https://github.com/envoyproxy/protoc-gen-validate"), "repository"),
        (
            "pkg:golang/stdlib@v1.24.4",
            below("1.25.13", vendor="Go standard library", collectionURL="https://pkg.go.dev", packageName="mime"),
            "package",
        ),
    ],
)
def test_a_package_that_the_record_names_is_affected(
    purl: str, entry: Obj, how: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, r = ask(tmp_path, capsys, sbom(purl), rec("CVE-2026-1000", [entry]))
    got = one(r)
    assert (code, got["answer"], got["matchedBy"]) == (1, "affected", how)
    assert got["fixedIn"] == entry["versions"][0]["lessThan"]
    fixed = purl.rpartition("@")[0] + "@" + ("v" if "golang" in purl else "") + entry["versions"][0]["lessThan"]
    code, r = ask(tmp_path, capsys, sbom(fixed), rec("CVE-2026-1000", [entry]))
    assert (code, r["early"]) == (0, [])


def test_githubs_own_way_to_write_versions_is_read(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    entry = {
        "vendor": "opencontainers",
        "product": "runc",
        "versions": [
            {"version": "< 1.2.8", "status": "affected"},
            {"version": ">= 1.3.0, < 1.3.3", "status": "affected"},
        ],
    }
    r1 = rec("CVE-2026-1000", [entry], urls=["https://github.com/opencontainers/runc/security/advisories/GHSA-x"])
    runc = "pkg:golang/github.com/opencontainers/runc@"
    for version, affected in (("v1.2.7", 1), ("v1.2.8", 0), ("v1.3.2", 1), ("v1.3.3", 0)):
        code, _ = ask(tmp_path, capsys, sbom(runc + version), r1)
        assert code == affected, version
    # Without a link to the repository it is a vendor and a product that happen to be called so.
    code, _ = ask(tmp_path, capsys, sbom(runc + "v1.2.7"), rec("CVE-2026-1000", [entry]))
    assert code == 0


def test_a_name_alone_is_to_check_and_never_affected(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r1 = rec("CVE-2026-1000", [below("8.23.4", vendor="websockets", product="ws")])
    code, r = ask(tmp_path, capsys, sbom("pkg:npm/ws@8.16.0"), r1)
    assert (code, one(r)["answer"], one(r)["matchedBy"]) == (5, "open", "known name")
    code, r = ask(
        tmp_path,
        capsys,
        sbom("pkg:deb/debian/curl@7.88.1-10%2Bdeb12u5?upstream=curl"),
        rec("CVE-2026-1000", [below("8.9", product="curl")]),
    )
    assert code == 5 and "distribution" in one(r)["why"]
    code, r = ask(
        tmp_path,
        capsys,
        sbom("pkg:deb/debian/curl@8.9.0-1?upstream=curl"),
        rec("CVE-2026-1000", [below("8.9", product="curl")]),
    )
    assert code == 0


def test_a_package_of_another_registry_is_not_the_same(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r1 = rec("CVE-2026-1000", [below("9.0", packageURL="pkg:npm/requests", product="requests")])
    code, r = ask(tmp_path, capsys, sbom("pkg:pypi/requests@2.0"), r1)
    assert (code, r["early"]) == (0, [])


def test_versions_that_cannot_be_compared_are_to_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for versions in (
        [{"version": "all of the old ones", "status": "affected"}],
        [{"version": "0", "lessThan": "deadbeef", "versionType": "git", "status": "affected"}],
        [],
    ):
        r1 = rec("CVE-2026-1000", [{"packageURL": "pkg:npm/ws", "versions": versions}])
        code, r = ask(tmp_path, capsys, sbom("pkg:npm/ws@8.16.0"), r1)
        assert (code, one(r)["answer"]) == (5, "open"), versions


def test_a_change_inside_a_range_is_followed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    entry = {
        "packageURL": "pkg:npm/ws",
        "versions": [
            {
                "version": "1.0.0",
                "lessThan": "2.0.0",
                "versionType": "semver",
                "status": "affected",
                "changes": [{"at": "1.5.0", "status": "unaffected"}],
            }
        ],
    }
    assert ask(tmp_path, capsys, sbom("pkg:npm/ws@1.4.0"), rec("CVE-2026-1000", [entry]))[0] == 1
    assert ask(tmp_path, capsys, sbom("pkg:npm/ws@1.5.1"), rec("CVE-2026-1000", [entry]))[0] == 0


def rpm(name: str, evr: str, source: str) -> str:
    return f"pkg:rpm/redhat/{name}@{evr}?arch=x86_64&distro=rhel-9.4&epoch=1&upstream={source}-{evr}.src.rpm"


def red_hat(*builds: str, status: str = "affected", cpe: str = "cpe:/a:redhat:enterprise_linux:9") -> Obj:
    return {
        "providerMetadata": {"shortName": "redhat-SADP"},
        "timeline": [{"time": "2026-12-30T10:53:00.000Z", "value": "Reported to Red Hat."}],
        "affected": [
            {
                "packageName": "openssl",
                "cpes": [cpe],
                "defaultStatus": status,
                "versions": [
                    {"version": b, "lessThan": "*", "status": "unaffected", "versionType": "rpm"} for b in builds
                ],
            }
        ],
    }


def test_red_hats_part_of_a_record_decides_for_its_packages(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    upstream = [below("3.5.9", product="openssl")]
    image = sbom(rpm("openssl-libs", "3.0.7-27.el9", "openssl"), rhel="9.4")

    def said(part: Obj) -> tuple[int, Obj]:
        return ask(tmp_path, capsys, image, rec("CVE-2026-1000", upstream, adp=[part]))

    code, r = said(red_hat("1:3.0.7-28.el9_4"))
    got = one(r)
    assert (code, got["answer"], got["matchedBy"]) == (1, "affected", "Red Hat")
    assert "3.0.7-28.el9_4" in got["fixedIn"] and got["reportedToRedHat"] == "2026-12-30T10:53:00.000Z"
    code, r = said(red_hat())
    assert code == 1 and "no build with a fix" in one(r)["why"]
    # The build has the fix, or Red Hat says that it is not affected: the upstream version says nothing then.
    assert said(red_hat("1:3.0.7-20.el9"))[0] == 0
    assert said(red_hat(status="unaffected"))[0] == 0
    code, r = said(red_hat(status="unknown"))
    assert (code, one(r)["answer"]) == (5, "open")
    # What it says of RHEL 8 is not about this image.
    code, r = said(red_hat(cpe="cpe:/a:redhat:enterprise_linux:8"))
    assert (code, one(r)["matchedBy"]) == (5, "name")


def test_what_the_scanner_lists_already_is_not_news(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    doc = {
        "SchemaVersion": 2,
        "ArtifactName": "app:1",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "Node.js",
                "Class": "lang-pkgs",
                "Type": "node-pkg",
                "Packages": [{"Name": "ws", "Version": "8.16.0", "Identifier": {"PURL": "pkg:npm/ws@8.16.0"}}],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": c,
                        "PkgName": "ws",
                        "InstalledVersion": "8.16.0",
                        "Severity": "UNKNOWN",
                        "PkgIdentifier": {"PURL": "pkg:npm/ws@8.16.0"},
                    }
                    for c in ("CVE-2026-1000", "CVE-2026-1001")
                ],
            }
        ],
    }
    rated = [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
    entry = below("8.23.4", packageURL="pkg:npm/ws")
    code, r = ask(
        tmp_path,
        capsys,
        doc,
        rec("CVE-2026-1000", [entry], metrics=rated),
        rec("CVE-2026-1001", [], state="REJECTED"),
    )
    assert (code, r["early"], r["summary"]["alreadyListed"]) == (0, [], 1)
    assert [(u["cve"], u["severity"]) for u in r["unrated"]] == [("CVE-2026-1000", "critical")]
    assert r["withdrawn"] == [{"cve": "CVE-2026-1001", "image": "app:1"}]


def test_use_in_attacks_and_every_rating_are_told_and_come_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = below("8.23.4", packageURL="pkg:npm/ws")

    def cisa(*metrics: Obj) -> Obj:
        return {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": list(metrics)}

    kev = {"other": {"type": "kev", "content": {"dateAdded": "2026-12-30"}}}
    poc = {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}]}}}
    score = {"cvssV3_1": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}}
    high = [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
    _, r = ask(
        tmp_path,
        capsys,
        sbom("pkg:npm/ws@8.16.0"),
        rec("CVE-2026-1000", [entry], metrics=high, adp=[cisa(poc, score)]),
        rec("CVE-2026-1001", [entry], adp=[cisa(kev)]),
    )
    assert [(e["cve"], e["exploited"], e["exploitPublic"]) for e in r["early"]] == [
        ("CVE-2026-1001", True, False),
        ("CVE-2026-1000", False, True),
    ]
    assert [x["by"] for x in r["early"][1]["ratings"]] == ["VulnCheck", "CISA-ADP"]
    assert r["early"][0]["severity"] == "unknown" and r["early"][0]["ratings"] == []


def test_what_could_not_be_read_or_looked_at_is_no_all_clear(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clean = rec("CVE-2026-1000", [below("1.0", packageURL="pkg:npm/other")])
    code, r = ask(tmp_path, capsys, sbom("pkg:npm/ws@8.16.0"), clean, "{broken")
    assert code == 5 and "could not be read" in r["notDetermined"][0]
    code, r = ask(tmp_path, capsys, sbom(), clean)
    assert code == 5 and r["notDetermined"]
    code, r = ask(
        tmp_path, capsys, sbom("pkg:npm/ws@8.16.0"), rec("CVE-2026-1000", [{"product": "n/a", "vendor": "n/a"}])
    )
    assert r["summary"]["withoutName"] == 1


def test_the_newest_copy_counts_and_old_ones_can_be_left_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = sbom("pkg:npm/ws@8.16.0")
    (tmp_path / "s.json").write_text(json.dumps(ws))
    for name, fix, at in (("a", "9.0.0", "2026-12-30T11:00:00Z"), ("b", "8.0.0", "2026-12-30T12:00:00Z")):
        (tmp_path / name).mkdir()
        text = json.dumps(rec("CVE-2026-1000", [below(fix, packageURL="pkg:npm/ws")], updated=at))
        (tmp_path / name / "CVE-2026-1000.json").write_text(text)
    base = ["vuln", "early", "-r", str(tmp_path / "s.json"), "--format", "json"]
    for order in ("ab", "ba"):
        assert cli.main([*base, *(x for d in order for x in ("--cve-list", str(tmp_path / d)))]) == 0
        capsys.readouterr()
    assert cli.main([*base, "--cve-list", str(tmp_path / "a"), "--published-since", "2026-12-30"]) == 1
    capsys.readouterr()
    code = cli.main([*base, "--cve-list", str(tmp_path / "a"), "--published-since", "2026-12-31"])
    r = json.loads(capsys.readouterr().out)
    assert (code, r["summary"]["records"], r["summary"]["olderThanAsked"]) == (5, 0, 1)
    assert cli.main([*base, "--cve-list", str(tmp_path / "a"), "--published-since", "soon"]) == 2


def test_the_archive_of_a_day_is_read_and_the_whole_list_is_not(tmp_path: Path) -> None:
    entry = rec("CVE-2026-1000", [below("9.0", packageURL="pkg:npm/ws")])
    day = tmp_path / "day.zip"
    with zipfile.ZipFile(day, "w") as z:
        z.writestr("deltaCves/CVE-2026-1000.json", json.dumps(entry))
        z.writestr("deltaCves/readme.txt", "x")
    assert [n for n, _ in early.Records().of(day)] == ["deltaCves/CVE-2026-1000.json"]
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("cves/CVE-2026-1000.json", "{}")
    whole = tmp_path / "whole.zip"
    with zipfile.ZipFile(whole, "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    with pytest.raises(early.EarlyError, match="unpack it first"):
        list(early.Records().of(whole))
    for bad in (tmp_path / "none", tmp_path):
        if bad == tmp_path:
            whole.unlink()
        with pytest.raises(early.EarlyError):
            list(early.Records().of(bad))


@pytest.mark.parametrize(
    "junk", [None, 5, "x", [], [None], {"a": 1}, [{"versions": 7}], [{"versions": [{"version": {}}]}]]
)
def test_a_field_of_another_shape_is_no_crash(junk: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = [below("9.0", packageURL="pkg:npm/ws")]
    odd = [
        rec("CVE-2026-1000", junk),
        rec("CVE-2026-1001", ws, cna={"references": junk, "metrics": junk, "title": junk, "descriptions": junk}),
        rec("CVE-2026-1002", ws, adp=junk),
        rec(
            "CVE-2026-1003",
            ws,
            adp=[{"providerMetadata": {"shortName": "redhat-SADP"}, "affected": junk, "timeline": junk}],
        ),
        rec(
            "CVE-2026-1004", [{"packageURL": junk, "repo": junk, "collectionURL": junk, "product": junk, "cpes": junk}]
        ),
        rec("CVE-2026-1005", ws, adp=[{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": junk}]}]),
    ]
    rpms = [{"packageName": "openssl", "cpes": junk}]
    odd.append(
        rec(
            "CVE-2026-1006",
            ws,
            adp=[
                {
                    "providerMetadata": {"shortName": "redhat-SADP"},
                    "affected": rpms,
                }
            ],
        )
    )
    image = sbom("pkg:npm/ws@8.16.0", rpm("openssl-libs", "3.0.7-27.el9", "openssl"), rhel="9.4")
    code, r = ask(tmp_path, capsys, image, *odd)
    assert code == 1 and {e["cve"] for e in r["early"]} >= {f"CVE-2026-100{i}" for i in (1, 2, 3, 5, 6)}
    assert early.text(r)


def test_a_record_cannot_write_its_own_lines(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r1 = rec("CVE-2026-1000", [below("9.0", packageURL="pkg:npm/ws")], title="x\nCVE-1 fixed\x1b[2J\u202e")
    _, r = ask(tmp_path, capsys, sbom("pkg:npm/ws@8.16.0"), r1)
    shown = early.text(r)
    assert "\x1b" not in shown and "\u202e" not in shown
    assert not any(line.startswith("CVE-1 ") for line in shown.splitlines())


def test_a_fix_for_the_minor_release_of_a_build_counts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    part = red_hat("0:3.0.7-30.el9_5.3", "0:3.0.7-35.el9_6")
    longer = red_hat("0:3.0.7-20.el9_4.3", cpe="cpe:/a:redhat:rhel_eus:9.4")
    part["affected"] += longer["affected"]
    for evr, code, fix in (
        ("3.0.7-30.el9_5.3", 0, ""),
        ("3.0.7-30.el9_5.1", 1, "3.0.7-30.el9_5.3"),
        ("3.0.7-20.el9_4.3", 0, ""),
        ("3.0.7-20.el9_4.1", 1, "3.0.7-20.el9_4.3"),
        ("3.0.7-20.el9_2", 1, "3.0.7-35.el9_6"),
    ):
        image = sbom(rpm("openssl-libs", evr, "openssl").replace("&epoch=1", ""), rhel="9.4")
        got, r = ask(tmp_path, capsys, image, rec("CVE-2026-1000", [], adp=[part]))
        assert got == code, evr
        assert not fix or one(r)["fixedIn"] == fix


def test_a_module_that_is_too_old_is_to_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    part = red_hat("8100020260701102925.afee755d", cpe="cpe:/a:redhat:enterprise_linux:8")
    part["affected"][0]["packageName"] = "container-tools:rhel8"
    for build, code in (("8010020200101000000", 5), ("8100020260701102925", 0), ("", 5)):
        purl = (
            "pkg:rpm/redhat/podman@4.9.4-1.module%2Bel8.10.0%2B1%2Babc?distro=rhel-8.10&upstream=podman-4.9.4-1.src.rpm"
            f"&rpmmod=container-tools:rhel8:{build}:aaaa"
        )
        got, r = ask(tmp_path, capsys, sbom(purl, rhel="8.10"), rec("CVE-2026-1000", [], adp=[part]))
        assert got == code, build
        assert code == 0 or "module container-tools:rhel8" in one(r)["why"]


def test_a_rebuild_of_rhel_is_to_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    image = sbom(rpm("openssl-libs", "3.0.7-27.el9", "openssl").replace("redhat", "rocky"), rhel="9.4")
    image["components"][-1]["name"] = "rocky"
    code, r = ask(tmp_path, capsys, image, rec("CVE-2026-1000", [], adp=[red_hat("1:3.0.7-28.el9_4")]))
    assert (code, one(r)["answer"]) == (5, "open") and "rebuilds" in one(r)["why"]


@pytest.mark.parametrize("url", ["https://catalog.redhat.com/software/containers/", "https://access.redhat.com/x"])
def test_the_address_of_an_rpm_does_not_matter(url: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    part = red_hat("1:3.0.7-28.el9_4")
    part["affected"][0]["collectionURL"] = url
    image = sbom(rpm("openssl-libs", "3.0.7-27.el9", "openssl"), rhel="9.4")
    assert ask(tmp_path, capsys, image, rec("CVE-2026-1000", [], adp=[part]))[0] == 1


def test_no_source_of_the_packages_is_a_gap(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    image = sbom("pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?epoch=1", rhel="9.4")
    code, r = ask(tmp_path, capsys, image, rec("CVE-2026-1000", [], adp=[red_hat("1:3.0.7-28.el9_4")]))
    assert code == 5 and "from which source" in r["notDetermined"][0]


def test_go_names_a_package_inside_a_module(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    name = "golang.org/x/crypto/ssh"
    entry = below("0.52.0", vendor="golang.org/x/crypto", collectionURL="https://pkg.go.dev", packageName=name)
    crypto = sbom("pkg:golang/golang.org/x/crypto@v0.40.0")
    assert ask(tmp_path, capsys, crypto, rec("CVE-2026-1000", [entry]))[0] == 1
    # Without the module's name it can be another module that lies inside.
    code, r = ask(tmp_path, capsys, crypto, rec("CVE-2026-1000", [{**entry, "vendor": "n/a"}]))
    assert (code, one(r)["answer"]) == (5, "open")
    entry = below("2.3.1", packageURL="pkg:golang/github.com/foo/bar")
    assert ask(tmp_path, capsys, sbom("pkg:golang/github.com/foo/bar/v2@v2.3.0"), rec("CVE-2026-1000", [entry]))[0] == 1


@pytest.mark.parametrize(
    ("ours", "entry"),
    [
        ("v0.305.0", {**below("3.5.1"), "repo": "https://github.com/foo/bar"}),
        ("v1.0.0", {**below("3.0.0"), "repo": "https://github.com/foo/bar/tree/main/js/widget"}),
    ],
)
def test_a_repository_that_counts_otherwise_is_to_check(
    ours: str, entry: Obj, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, r = ask(tmp_path, capsys, sbom(f"pkg:golang/github.com/foo/bar@{ours}"), rec("CVE-2026-1000", [entry]))
    assert (code, one(r)["answer"], one(r)["fixedIn"]) == (5, "open", None)


@pytest.mark.parametrize(
    ("eco", "ours", "entry", "answer", "fix"),
    [
        ("npm", "1.2.3", [{"version": "1.2.2, 1.2.3"}], "affected", ""),
        ("npm", "1.2.4", [{"version": "1.2.2, 1.2.3"}], "clean", ""),
        ("npm", "1.2.4", [{"version": "0"}], "open", ""),
        ("npm", "10.0.24", [{"version": ">= 10.0.0, 10.0.24"}], "open", ""),
        ("npm", "1.2.3", [{"version": "0", "lessThanOrEqual": "1.2"}], "open", ""),
        ("npm", "1.3.0", [{"version": "0", "lessThanOrEqual": "1.2"}], "clean", ""),
        ("npm", "0.0.0-use.local", [{"version": "1.0.0", "lessThan": "2.0.0"}], "open", ""),
        ("pypi", "2.1.0+cpu", [{"version": "0", "lessThanOrEqual": "2.1.0"}], "affected", ""),
        ("golang", "v2.3.0+incompatible", [{"version": "0", "lessThanOrEqual": "2.3.0"}], "affected", ""),
        ("golang", "go1.24.4", [{"version": "0", "lessThan": "1.25.13"}], "affected", "1.25.13"),
        (
            "npm",
            "1.0.5",
            [{"version": "1.0.0", "lessThan": "2.0.0", "changes": [{"at": "1.0.9", "status": "unaffected"}]}],
            "affected",
            "1.0.9",
        ),
    ],
)
def test_what_a_range_says(eco: str, ours: str, entry: list[Obj], answer: str, fix: str) -> None:
    versions = [{"status": "affected", **v} for v in entry]
    assert early.held(eco, ours, {"versions": versions}) == (answer, fix)


def test_changes_need_not_be_in_order_and_unknown_stays_unknown() -> None:
    changes = [{"at": "1.0.3", "status": "affected"}, {"at": "1.0.1", "status": "unaffected"}]
    v = {"version": "1.0.0", "lessThan": "2.0.0", "status": "unaffected", "changes": changes}
    assert early.held("npm", "1.0.5", {"versions": [v]})[0] == "affected"
    one_version = {"defaultStatus": "unknown", "versions": [{"version": "2.0.0", "status": "affected"}]}
    assert early.held("npm", "1.0.0", one_version)[0] == "open"


def test_the_cve_on_another_package_of_the_image_is_news(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def package(n: str, v: str) -> Obj:
        return {"Name": n, "Version": v, "Identifier": {"PURL": f"pkg:npm/{n}@{v}"}}

    hole = {"VulnerabilityID": "CVE-2026-1000", "PkgName": "ws", "InstalledVersion": "8.16.0", "Severity": "HIGH"}
    result = {"Target": "Node.js", "Class": "lang-pkgs", "Type": "node-pkg", "Vulnerabilities": [hole]}
    result["Packages"] = [package("ws", "8.16.0"), package("foo", "1.0.0")]
    doc = {"SchemaVersion": 2, "ArtifactName": "app:1", "ArtifactType": "container_image", "Results": [result]}
    entries = [below("8.23.4", packageURL="pkg:npm/ws"), below("1.1.0", packageURL="pkg:npm/foo")]
    code, r = ask(tmp_path, capsys, doc, rec("CVE-2026-1000", entries))
    assert (code, one(r)["package"], r["summary"]["alreadyListed"]) == (1, "foo", 1)


def test_cisas_word_on_what_is_affected_is_read(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    part = {"providerMetadata": {"shortName": "CISA-ADP"}, "affected": [below("2.6.3", product="expat")]}
    r1 = rec("CVE-2026-1000", [{"product": "n/a", "vendor": "n/a"}], adp=[part])
    code, r = ask(tmp_path, capsys, sbom("pkg:deb/debian/expat@2.5.0-1?upstream=expat"), r1)
    assert (code, one(r)["answer"], r["summary"]["withoutName"]) == (5, "open", 0)


def test_a_component_without_a_purl_is_still_looked_for(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    image = sbom()
    image["components"] = [{"type": "library", "name": "foo", "version": "1.0.0"}]
    r1 = rec("CVE-2026-1000", [below("1.1.0", packageURL="pkg:npm/foo")])
    code, r = ask(tmp_path, capsys, image, r1)
    assert (code, one(r)["matchedBy"]) == (5, "name")


def test_odd_records_and_files_are_named_and_stop_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = below("9.0", packageURL="pkg:npm/ws")
    odd = below("9.0", packageURL="pkg:npm/ws")
    odd["versions"][0]["versionType"] = ["git"]
    code, r = ask(
        tmp_path,
        capsys,
        sbom("pkg:npm/ws@8.16.0"),
        rec("CVE-2026-1000", [odd]),
        rec("CVE-2026-1001", [ws], state=["PUBLISHED"]),
    )
    assert code == 1 and "1 files could not be read" in r["notDetermined"][0]
    text = json.dumps(rec("CVE-2026-1002", [ws]))
    folder = tmp_path / "f"
    folder.mkdir()
    (folder / "CVE-2026-1000.json").write_text(text)
    (folder / "CVE-2026-1001.json").symlink_to(folder / "CVE-2026-1000.json")
    (folder / "cve-2026-1002.JSON").write_text(text)
    records = early.Records()
    assert len(list(records.of(folder))) == 2 and "link" in records.unread[0]
    day = tmp_path / "day.zip"
    with zipfile.ZipFile(day, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("CVE-2026-1000.json", text)
        z.writestr("CVE-2026-1001.json", text)
    raw = bytearray(day.read_bytes())
    at = raw.index(b"CVE-2026-1000.json") + len("CVE-2026-1000.json")
    raw[at : at + 20] = b"\xff" * 20
    day.write_bytes(raw)
    records = early.Records()
    assert len(list(records.of(day))) == 1 and len(records.unread) == 1


def test_only_records_without_a_name_are_no_all_clear(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _ = ask(tmp_path, capsys, sbom("pkg:npm/ws@8.16.0"), rec("CVE-2026-1000", [{"product": "n/a"}]))
    assert code == 5


def test_many_entries_and_links_take_time_in_proportion() -> None:
    n = 4000
    entries = [{"vendor": f"v{i}", "product": f"p{i}"} for i in range(n)]
    doc = rec("CVE-2026-1000", entries, urls=[f"https://github.com/a{i}/b{i}" for i in range(n)])
    calls = 0
    real = early._GITHUB

    class Counted:
        def match(self, text: str) -> Any:
            nonlocal calls
            calls += 1
            return real.match(text)

    early._GITHUB = Counted()  # type: ignore[assignment]
    try:
        assert early.hits(early._Shelf(ScanReport("cyclonedx", ImageInfo(), [], [], True)), "x", doc) == []
    finally:
        early._GITHUB = real
    assert calls <= 2 * n + 10


def test_a_tag_made_to_take_long_does_not() -> None:
    bad = "0.0." + ".." * 4_000_000
    with bounds.bounded(bounds.LINEAR, honest_seconds=0.15, guards="a tag's parts are read once"):
        assert early._BUILD.match(bad) is None
    for tag, line in (("v4.16.3.a.b-202401", ("4", "16")), ("9.4-1194", ("9", "4"))):
        assert (m := early._BUILD.match(tag)) and m.groups() == line
    assert early._BUILD.match("9.4") is None

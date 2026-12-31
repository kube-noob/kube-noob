"""`vuln early` (G696): records of the CVE List held to the packages of an image."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli
from kube_noob.vuln import early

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
        comps.append(
            {"type": "library", "name": path if golang else path.rpartition("/")[2], "version": version, "purl": p}
        )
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
    assert (code, one(r)["answer"], one(r)["matchedBy"]) == (5, "open", "name")
    code, r = ask(
        tmp_path,
        capsys,
        sbom("pkg:deb/debian/curl@7.88.1-10%2Bdeb12u5"),
        rec("CVE-2026-1000", [below("8.9", product="curl")]),
    )
    assert code == 5 and "distribution" in one(r)["why"]
    code, r = ask(
        tmp_path, capsys, sbom("pkg:deb/debian/curl@8.9.0-1"), rec("CVE-2026-1000", [below("8.9", product="curl")])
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

"""`vuln early` beyond one look: names that earlier CVEs showed (G699), the ledger (G700), Red Hat's images, Go."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli
from kube_noob.vuln import early, ledger, names
from tests.test_vuln_early import ask, below, one, rec, sbom
from tests.test_vuln_scan import go, image

Obj = dict[str, Any]
CVE = "CVE-2026-1000"


# -- names -------------------------------------------------------------------------------------------------------------


def test_the_names_that_come_with_it_are_in_order_and_each_shows_a_cve() -> None:
    """What the community adds goes through here."""
    held = names.shipped()
    keys = [(n.vendor, n.product, f"{n.kind}/{n.package}") for n in held]
    assert len(held) > 1500 and keys == sorted(set(keys)), "sorted by vendor, product and package, and each once"
    file = Path(names.__file__).parents[1] / "data" / "product_names.tsv"
    lines = [x for x in file.read_text(encoding="utf-8").splitlines() if not x.startswith("#")]
    assert [x for x in lines if x.split("\t")[:2] != [y.lower() for y in x.split("\t")[:2]]] == []
    assert not {n.vendor for n in held} & early._NO_NAME


@pytest.mark.parametrize(
    "line",
    ["a\tb\tnpm/x\t1", "a\tb\tdeb/x\t1\tCVE-2026-1000", "a\tb\tnpm/x\t0\tCVE-2026-1000", "a\tb\tnpm/x\t1\tGHSA-1",
     "a\tb\tnpm\t1\tCVE-2026-1000", "a \tb\tnpm/x\t1\tCVE-2026-1000", "\tb\tnpm/x\t1\tCVE-2026-1000"],
)  # fmt: skip
def test_a_line_that_shows_nothing_is_refused(line: str) -> None:
    with pytest.raises(names.NamesError, match="line 1"):
        list(names.read(line, "x"))


def test_a_known_name_finds_a_package_that_is_called_otherwise(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    entry = below("7.5.4", vendor="isaacs", product="node-tar")
    code, r = ask(tmp_path, capsys, sbom("pkg:npm/tar@7.5.3"), rec("CVE-2027-1000", [entry]))
    got = one(r)
    assert (code, got["answer"], got["matchedBy"], got["fixedIn"]) == (5, "open", "known name", "7.5.4")
    assert "earlier CVE" in got["why"]
    assert ask(tmp_path, capsys, sbom("pkg:npm/tar@7.5.4"), rec("CVE-2027-1000", [entry]))[0] == 0
    other = below("7.5.4", vendor="somebody", product="node-tar")
    assert ask(tmp_path, capsys, sbom("pkg:npm/tar@7.5.3"), rec("CVE-2027-1000", [other]))[0] == 0


# -- the ledger --------------------------------------------------------------------------------------------------------


def trivy(at: Path, version: str, *cves: str, made: str) -> str:
    holes = [
        {
            "VulnerabilityID": c,
            "PkgName": "wsx",
            "InstalledVersion": version,
            "FixedVersion": "8.23.4",
            "Severity": "LOW",
        }
        for c in cves
    ]
    packages = [{"Name": "wsx", "Version": version, "Identifier": {"PURL": f"pkg:npm/wsx@{version}"}}]
    result = {"Target": "x", "Class": "lang-pkgs", "Type": "node-pkg", "Packages": packages, "Vulnerabilities": holes}
    doc = {"SchemaVersion": 2, "CreatedAt": made, "ArtifactName": "app:1", "ArtifactType": "container_image"}
    at.write_text(json.dumps({**doc, "Metadata": {"RepoTags": ["app:1"]}, "Results": [result]}))
    return str(at)


def run(tmp: Path, capsys: pytest.CaptureFixture[str], report: str, *records: Obj) -> Obj:
    folder = tmp / "r"
    folder.mkdir(exist_ok=True)
    for old in folder.iterdir():
        old.unlink()
    for r in records:
        (folder / f"{r['cveMetadata']['cveId']}.json").write_text(json.dumps(r))
    argv = ["vuln", "early", "-r", report, "--cve-list", str(folder), "--ledger", str(tmp / "l.json")]
    assert cli.main([*argv, "--format", "text"]) in (0, 1, 5)
    capsys.readouterr()
    (tmp / "l2.json").write_bytes((tmp / "l.json").read_bytes())
    argv[-1] = str(tmp / "l2.json")
    cli.main([*argv, "--format", "json"])
    capsys.readouterr()
    out: Obj = json.loads((tmp / "l.json").read_text())
    return out


def named(cve: str = CVE, **more: Any) -> Obj:
    return rec(cve, [below("8.23.4", packageURL="pkg:npm/wsx", vendor="acme", product="sockets")], **more)


def tell(book: ledger.Ledger, now: str, images: list[ledger.Image], entries: Obj, *gone: str) -> Obj:
    return ledger.update(book, datetime.fromisoformat(now), images, entries, gone)


def entry(severity: str = "high", version: str = "1") -> Obj:
    where = [{"image": "app:1", "package": "ws", "installed": version}]
    return {"published": "2026-12-30T10:00:00Z", "reportedToRedHat": "2026-12-28T10:00:00Z", "severity": severity,
            "answer": "affected", "where": where}  # fmt: skip


def look(at: str, *cves: str, version: str = "1", whole: bool = True) -> ledger.Image:
    packages = frozenset({("ws", version)})
    return ledger.Image("app:1", "trivy", datetime.fromisoformat(at), frozenset(cves), packages, whole)


def test_the_ledger_says_how_far_ahead_it_was_and_what_is_different() -> None:
    book = ledger.Ledger()
    first = tell(book, "2026-12-30T12:00:00+00:00", [look("2026-12-30T12:00:00+00:00")], {CVE: entry()})
    assert first["since"]["last"] is None and [x["cve"] for x in first["since"]["new"]] == [CVE]
    assert first["ahead"][0]["scanners"] == [{"scanner": "trivy", "notYetAfterHours": 2.0, "hadItAfterHours": None}]
    # The record is not in the next day's archive, and the scanner has it.
    second = tell(book, "2026-12-31T12:00:00+00:00", [look("2026-12-31T10:00:00+00:00", CVE)], {})
    assert second["since"]["listed"] == [{"cve": CVE, "scanner": "trivy"}] and not second["since"]["new"]
    (lead,) = second["ahead"]
    assert (lead["toldHereAfterHours"], lead["redHatKnewHoursBefore"]) == (2.0, 48.0)
    assert lead["scanners"] == [{"scanner": "trivy", "notYetAfterHours": 2.0, "hadItAfterHours": 24.0}]
    third = tell(book, "2027-01-01T12:00:00+00:00", [look("2027-01-01T10:00:00+00:00", CVE)], {CVE: entry("critical")})
    assert third["since"]["rated"] == [{"cve": CVE, "was": "high", "is": "critical"}] and not third["since"]["listed"]
    fourth = tell(book, "2027-01-02T12:00:00+00:00", [look("2027-01-02T10:00:00+00:00", version="2")], {}, CVE)
    assert fourth["since"]["gone"] == [{"cve": CVE, "image": "app:1", "package": "ws", "was": "1"}]
    assert fourth["since"]["withdrawn"] == [{"cve": CVE}]


def test_an_image_without_a_whole_list_of_packages_is_not_told_as_mended() -> None:
    book = ledger.Ledger()
    tell(book, "2026-12-30T12:00:00+00:00", [look("2026-12-30T12:00:00+00:00")], {CVE: entry()})
    got = tell(book, "2026-12-31T12:00:00+00:00", [look("2026-12-31T12:00:00+00:00", version="2", whole=False)], {})
    assert got["since"]["gone"] == []
    assert tell(book, "2026-12-31T13:00:00+00:00", [], {})["since"]["gone"] == [], "an image that was not looked at"


def test_the_ledger_is_kept_and_learns_names(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The record names acme sockets. The scanner says for the same CVE that it is npm's wsx, with the same fix."""
    said = rec(CVE, [below("8.23.4", vendor="Acme", product="Sockets")])
    report = trivy(tmp_path / "t.json", "8.16.0", CVE, made="2026-12-31T00:00:00Z")
    book = run(tmp_path, capsys, report, said)
    assert book["names"] == [["acme", "sockets", "npm", "wsx", [CVE]]]
    assert run(tmp_path, capsys, report, said)["names"] == book["names"], "one CVE counts once"
    clean = trivy(tmp_path / "t.json", "8.16.0", made="2026-12-31T00:00:00Z")
    argv = ["vuln", "early", "-r", clean, "--cve-list", str(tmp_path / "r"), "--ledger", str(tmp_path / "l.json")]
    (tmp_path / "r" / f"{CVE}.json").unlink()
    later = rec("CVE-2026-1001", [below("8.23.9", vendor="Acme", product="Sockets")])
    (tmp_path / "r" / "CVE-2026-1001.json").write_text(json.dumps(later))
    assert cli.main([*argv, "--format", "json"]) == 5
    got = one(json.loads(capsys.readouterr().out))
    assert (got["package"], got["matchedBy"]) == ("wsx", "known name") and CVE in got["why"]


def test_another_fix_teaches_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    said = rec(CVE, [below("2.0", vendor="Acme", product="Sockets")])
    report = trivy(tmp_path / "t.json", "8.16.0", CVE, made="2026-12-31T00:00:00Z")
    assert run(tmp_path, capsys, report, said)["names"] == []


ENTRY: Obj = {"published": "x", "told": "2026-12-30T12:00:00Z", "severity": "", "answer": "", "where": []}
REST = '"names": [], "last": ""}'
BROKEN = ["", "[]", "{}", f'{{"format": 2, "cves": {{}}, {REST}', f'{{"format": 1, "cves": {{"x": 1}}, {REST}']
BROKEN += [f'{{"format": 1, "cves": {{"CVE-2026-1000": {{}}}}, {REST}']
BAD = {**ENTRY, "scanners": {"trivy": {"with": 5}}}
BROKEN += [json.dumps({"format": 1, "cves": {"CVE-2026-1000": BAD}, "names": [], "last": ""})]
BROKEN += ['{"format": 1, "cves": {}, "names": [["a"]], "last": ""}']


@pytest.mark.parametrize("text", BROKEN)
def test_a_ledger_that_cannot_be_read_is_no_first_run(
    text: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "l.json").write_text(text)
    report = trivy(tmp_path / "t.json", "1", made="2026-12-31T00:00:00Z")
    (tmp_path / f"{CVE}.json").write_text(json.dumps(named()))
    argv = ["vuln", "early", "-r", report, "--cve-list", str(tmp_path / f"{CVE}.json"), "--ledger"]
    assert cli.main([*argv, str(tmp_path / "l.json")]) == 2
    assert "l.json" in capsys.readouterr().err and (tmp_path / "l.json").read_text() == text


# -- ratings, other ids ------------------------------------------------------------------------------------------------


def rated(vector: str, score: float, severity: str) -> list[Obj]:
    return [{"cvssV3_1": {"vectorString": f"CVSS:3.1/{vector}", "baseScore": score, "baseSeverity": severity}}]


def test_who_rates_it_otherwise_and_on_which_question(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cisa = {
        "providerMetadata": {"shortName": "CISA-ADP"},
        "metrics": rated("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL"),
    }
    ours = rated("AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.4, "HIGH")
    _, r = ask(tmp_path, capsys, sbom("pkg:npm/wsx@8.16.0"), named(metrics=ours, adp=[cisa]))
    who = {"VulnCheck": "local", "CISA-ADP": "network"}
    assert r["early"][0]["dispute"] == [{"question": "how near the attacker has to be", "answers": who}]
    assert r["summary"]["ratedDifferently"] == 1 and r["summary"]["ratedByNobody"] == 0
    _, r = ask(tmp_path, capsys, sbom("pkg:npm/wsx@8.16.0"), named())
    assert r["early"][0]["dispute"] == [] and r["summary"]["ratedByNobody"] == 1
    assert f"Rated by nobody yet, so a gate on severity lets them through: {CVE}" in early.text(r)


def test_the_european_id_stands_beside_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "euvd.csv").write_text(
        f"euvd_id,cve_id\nEUVD-2026-7,{CVE}\nEUVD-2026-7,{CVE}\nEUVD-2026-8,CVE-2026-1001\n"
    )
    more = ("--euvd", str(tmp_path / "euvd.csv"))
    _, r = ask(tmp_path, capsys, sbom("pkg:npm/wsx@8.16.0"), named(), more=more)
    assert r["early"][0]["ids"] == ["GCVE-0-2026-1000", "EUVD-2026-7"]
    (tmp_path / "euvd.csv").write_text("nothing\n")
    argv = ["vuln", "early", "-r", str(tmp_path / "s.json"), "--cve-list", str(tmp_path / "r"), *more]
    assert cli.main(argv) == 2


# -- Red Hat's images --------------------------------------------------------------------------------------------------

ACS = "registry.redhat.io/advanced-cluster-security/rhacs-main-rhel8"


def pods(at: Path, *images: str) -> str:
    items = [
        {
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": f"p{i}", "namespace": "acs"},
            "spec": {"containers": [{"name": "c", "image": x}]},
            "status": {"phase": "Running", "containerStatuses": [
                {"name": "c", "image": x, "imageID": f"{re.sub(r'(:[^/:]+)?(@.*)?$', '', x)}@sha256:{i:064x}",
                 "state": {"running": {}}}]},
        }
        for i, x in enumerate(images)
    ]  # fmt: skip
    at.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}))
    return str(at)


@pytest.mark.parametrize(
    ("image_", "fixes", "status", "answer"),
    [
        (f"{ACS}:4.4.5-3", ["4.4.5-4", "4.5.2-2"], "affected", "affected"),
        (f"{ACS}:v4.4.5-4", ["4.4.5-4", "4.5.2-2"], "affected", None),
        (f"{ACS}:4.4.10-1", ["4.4.5-4"], "affected", None),
        (f"{ACS}:4.3.1-1", ["4.4.5-4"], "affected", "open"),
        (f"{ACS}:latest", ["4.4.5-4"], "affected", "open"),
        (f"{ACS}@sha256:{'c' * 64}", ["4.4.5-4"], "affected", "open"),
        (f"{ACS}:4.4.5-3", [], "affected", "affected"),
        (f"{ACS}:4.3.5-3", [], "affected", "open"),
        (f"{ACS}:4.4.5-3", [], "unaffected", None),
        ("quay.example.com/m/advanced-cluster-security/rhacs-main-rhel8:4.4.5-3", ["4.4.5-4"], "affected", "open"),
        ("registry.redhat.io/other/rhacs-main-rhel8:4.4.5-3", ["4.4.5-4"], "affected", None),
    ],
)
def test_red_hats_own_images_are_held_to_what_it_says_of_them(
    image_: str, fixes: list[str], status: str, answer: str | None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    versions = [{"version": f, "lessThan": "*", "status": "unaffected", "versionType": "rpm"} for f in fixes]
    entries = [{
        "vendor": "Red Hat", "product": "ACS", "packageName": "advanced-cluster-security/rhacs-main-rhel8",
        "collectionURL": "https://catalog.redhat.com/software/containers/", "defaultStatus": status,
        "versions": [v], "cpes": ["cpe:/a:redhat:advanced_cluster_security:4.4::el8"],
    } for v in versions or [{}]]  # fmt: skip
    part = {"providerMetadata": {"shortName": "redhat-SADP"}, "affected": entries}
    (tmp_path / f"{CVE}.json").write_text(json.dumps(rec(CVE, [{"vendor": "x", "product": "y"}], adp=[part])))
    argv = [
        "vuln",
        "early",
        "--running",
        pods(tmp_path / "p.json", image_),
        "--cve-list",
        str(tmp_path / f"{CVE}.json"),
    ]
    code = cli.main([*argv, "--format", "json"])
    r = json.loads(capsys.readouterr().out)
    assert [w["answer"] for e in r["early"] for w in e["where"]] == ([answer] if answer else [])
    assert code == (1 if answer == "affected" else 5), "an image without a report is no all-clear"


# -- Go ----------------------------------------------------------------------------------------------------------------


def test_go_is_only_told_what_a_program_holds(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    std = {"vendor": "Go standard library", "product": "crypto/x509", "collectionURL": "https://pkg.go.dev",
           "packageName": "crypto/x509", "programRoutines": [{"name": "Certificate.Verify"}]}  # fmt: skip
    (tmp_path / f"{CVE}.json").write_text(json.dumps(rec(CVE, [below("1.25.13", **std)])))
    mods = "path\ta.b/c\nmod\ta.b/c\tv1.0.0\t\n"
    held = {
        "it": (["crypto/x509.(*Certificate).Verify"], 1), "another function": (["crypto/x509.ParseCertificate"], 0),
        "another package": (["mime.Parse"], 0), "not known": (None, 1),
    }  # fmt: skip
    for n, (what, (functions, want)) in enumerate(held.items()):
        layout = image(tmp_path / str(n), {"app": go(mods, functions)})
        argv = [
            "vuln",
            "early",
            "--image",
            str(layout),
            "--cve-list",
            str(tmp_path / f"{CVE}.json"),
            "--format",
            "json",
        ]
        code = cli.main(argv)
        r = json.loads(capsys.readouterr().out)
        assert (code == 1, len(r["early"])) == (bool(want), want), (what, r["notDetermined"])


def test_an_image_is_asked_for(tmp_path: Path) -> None:
    (tmp_path / f"{CVE}.json").write_text(json.dumps(named()))
    assert cli.main(["vuln", "early", "--cve-list", str(tmp_path / f"{CVE}.json")]) == 2


def test_the_clock_of_the_ledger_is_utc() -> None:
    assert ledger._z(datetime(2026, 12, 31, 1, 2, 3, tzinfo=UTC)) == "2026-12-31T01:02:03Z"


def test_a_build_for_an_older_minor_release_is_held_to_that_releases_fix() -> None:
    """`vuln report` called 1.el9_2.7 affected because the fix for 9.4 has a higher number."""
    from kube_noob.vuln import vex
    from kube_noob.vuln.reports import Package

    def said(version: str) -> str:
        purl = "pkg:rpm/redhat/ssl@{}?epoch=0"
        fixes = [
            vex.Statement(CVE, "fixed", "RHEL", "cpe:/o:redhat:enterprise_linux:9", "ssl", purl.format(v))
            for v in ("3.0.7-16.el9_2.7", "3.0.7-28.el9_4")
        ]
        d = vex.decide(Package("ssl", version, "rpm"), fixes)
        return "has it" if d.drop else d.state

    asked = ("16.el9_2.7", "16.el9_2.6", "28.el9_4", "27.el9_4", "20.el9", "30.el9_5", "40.el9_3")
    assert [said(f"3.0.7-{v}") for v in asked] == [
        "has it", "fixed", "has it", "fixed", "fixed", "has it", "fixed",
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("name", "held"),
    [
        ("Framer.ReadFrame", True), ("(*Framer).ReadFrame", True), ("*Framer.ReadFrame", True), ("ReadFrame", True),
        ("Framer::ReadFrame", True), ("http2.Framer.ReadFrame()", True),
        ("golang.org/x/net/http2.Framer.ReadFrame", True),
        ("ConfigureServer()", True), ("http2.ConfigureServer", True), ("any function that parses", True),
        ("Framer.WriteData", False), ("http2.Other", False), ("(*Framer).WriteData", False),
    ],
)  # fmt: skip
def test_a_function_is_known_however_a_record_writes_it(name: str, held: bool) -> None:
    from kube_noob.build import lang
    from kube_noob.vuln import scan

    names = [b"golang.org/x/net/http2.(*Framer).ReadFrame", b"golang.org/x/net/http2.ConfigureServer"]
    has = lang.Languages(holds={"a": frozenset({"golang.org/x/net/http2"})}, calls={"a": frozenset(lang._marks(names))})
    for package in ("golang.org/x/net/http2", "golang.org/x/net/http2/"):
        assert scan.reached(has, ["a"], package, [name]) is held


def test_a_release_that_red_hat_calls_unaffected_is_not_taken_for_the_next(tmp_path: Path) -> None:
    def entry(line: str, status: str, *versions: Obj) -> Obj:
        return {"packageName": "openshift4/ose-cli", "defaultStatus": status, "versions": list(versions),
                "collectionURL": "https://catalog.redhat.com/software/containers/",
                "cpes": [f"cpe:/a:redhat:openshift:{line}::el9"]}  # fmt: skip

    def said(image_: str, *entries: Obj) -> str:
        shelf = early._Shelf.of(early.ScanReport("pods", early.ImageInfo(names=[image_]), [], [], sbom=False))
        return next((h.answer for h in early._images(shelf, {"affected": list(entries)})), "none")

    image_ = "registry.redhat.io/openshift4/ose-cli:v4.{}.0-202501010000.p0.g1.assembly.stream.el9"
    two = (entry("4.16", "unaffected"), entry("4.17", "affected"))
    assert [said(image_.format(n), *two) for n in (15, 16, 17)] == ["open", "clean", "affected"]
    ranged = entry("4.16", "unaffected", {"version": "0", "lessThan": "v4.16.0-2099", "status": "affected"})
    assert said(image_.format(16), ranged) == "open"
    assert said("openshift4/ose-cli:v4.17.0-2025", two[1]) == "open", "a name without a registry"
    fixed = entry("4.17", "affected", {"version": "v4.17.0-202506010000.p0.g2.el9", "status": "unaffected"})
    assert [said(image_.format(17).replace("2025", y), fixed) for y in ("2025", "2026")] == ["affected", "clean"]


def test_what_is_still_there_is_not_told_as_gone() -> None:
    book = ledger.Ledger()
    a, b = look("2026-12-30T12:00:00+00:00"), look("2026-12-30T12:00:00+00:00", version="2")
    for hour in ("12", "13"):
        got = tell(book, f"2026-12-30T{hour}:00:00+00:00", [a, b], {CVE: entry()})
        assert got["since"]["gone"] == [], "two reports of one image, each of a part of it"
    row = {"image": "x", "package": "openshift4/ose-cli", "installed": "v4", "ecosystem": "image"}
    whole = ledger.Image("x", "trivy", None, frozenset(), frozenset(), True)
    got = tell(ledger.Ledger(), "2026-12-30T12:00:00+00:00", [whole], {CVE: {**entry(), "where": [row]}})
    assert got["since"]["gone"] == [] and [n["cve"] for n in got["since"]["new"]] == [CVE]


def test_a_report_from_before_the_cve_is_no_sign_that_the_scanner_was_late() -> None:
    book = ledger.Ledger()
    tell(book, "2026-12-30T12:00:00+00:00", [look("2026-12-23T12:00:00+00:00")], {CVE: entry()})
    got = tell(book, "2027-01-06T12:00:00+00:00", [look("2027-01-06T10:00:00+00:00", CVE)], {})
    assert got["ahead"][0]["scanners"] == [{"scanner": "trivy", "notYetAfterHours": None, "hadItAfterHours": 168.0}]
    assert early._lead(got) == []

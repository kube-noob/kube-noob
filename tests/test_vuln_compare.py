"""`kube-noob vuln compare` (G621): a difference gets a reason only when the reports prove it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import compare, reports
from tests import bounds

DIGEST, OTHER = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def trivy(
    *found: tuple[str, str, str, str],
    packages: Any = (),
    digest: str = DIGEST,
    system: tuple[str, str] = ("debian", "13.1"),
    severity: str = "HIGH",
) -> dict[str, Any]:
    """``found`` is (id, package, version, fix); ``packages`` is (name, version, source)."""
    rows = [
        {
            "VulnerabilityID": i,
            "PkgName": n,
            "InstalledVersion": v,
            "Severity": severity,
            **({"FixedVersion": f} if f else {}),
        }
        for i, n, v, f in found
    ]
    listed = [{"Name": n, "Version": v, "SrcName": s} for n, v, s in packages]
    result = {"Type": "debian", "Class": "os-pkgs", "Vulnerabilities": rows, **({"Packages": listed} if listed else {})}
    meta = {"OS": {"Family": system[0], "Name": system[1]}, "RepoDigests": [f"x/web@{digest}"] if digest else []}
    return {"SchemaVersion": 2, "ArtifactName": "x/web:1", "Metadata": meta, "Results": [result]}


def grype(*found: tuple[str, str, str, str], source: str = "", digest: str = DIGEST) -> dict[str, Any]:
    matches = []
    for i, n, v, f in found:
        fix = {"versions": [f], "state": "fixed"} if f else {"versions": [], "state": "not-fixed"}
        artifact = {"name": n, "version": v, "type": "deb", "upstreams": [{"name": source}] if source else []}
        matches.append({"vulnerability": {"id": i, "severity": "High", "fix": fix}, "artifact": artifact})
    target = {"userInput": "x/web:1", "repoDigests": [f"x/web@{digest}"] if digest else []}
    return {
        "matches": matches,
        "source": {"type": "image", "target": target},
        "distro": {"name": "debian", "version": "13"},
        "descriptor": {"name": "grype"},
    }


def run(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    return compare.compare((n, reports.parse(json.dumps(d), n)) for n, d in (("a.json", a), ("b.json", b)))


def why(r: dict[str, Any], side: str) -> dict[str, str]:
    return {i: x["reason"] for x in r["only"][side] for i in x["ids"]}


A, B, C = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"
SSL = ("libssl3", "3.0.1", "openssl")


def test_two_that_agree() -> None:
    r = run(trivy((A, "libssl3", "3.0.1", "3.0.2")), grype((A, "libssl3", "3.0.1", "3.0.2")))
    assert (r["verdict"], compare.exit_code(r), r["both"]) == ("ok", 0, 1) and not r["only"]["trivy"]


@pytest.mark.parametrize(
    ("packages", "reason", "code"),
    [
        ([SSL], "their data disagree", 1),
        ([("libssl3", "3.0.9", "openssl")], "another version", 1),
        ([("zlib1g", "1.3", "zlib")], "not seen", 1),
        ([], "not known", 5),
    ],
)
def test_why_the_other_does_not_name_it(packages: Any, reason: str, code: int) -> None:
    r = run(trivy(packages=packages), grype((A, "libssl3", "3.0.1", "3.0.2")))
    assert why(r, "grype") == {A: reason}
    assert compare.exit_code(r) == code, r


def test_no_package_of_that_kind_at_all() -> None:
    both = trivy(packages=[SSL])
    npm = {"VulnerabilityID": B, "PkgName": "left-pad", "InstalledVersion": "1.0.0", "FixedVersion": "1.1.0"}
    more = {**both, "Results": [*both["Results"], {"Type": "node-pkg", "Class": "lang-pkgs", "Vulnerabilities": [npm]}]}
    r = run(more, trivy(packages=[SSL]))
    assert why(r, "a.json") == {B: "no such packages"} and "lists no package of this kind" in compare.text(r)


def test_one_that_leaves_out_what_has_no_fix() -> None:
    fixed = [(f"CVE-2099-1{n:03}", "zlib1g", "1.3", "1.4") for n in range(10)]
    with_all = [*fixed, (A, "libssl3", "3.0.1", ""), (B, "libssl3", "3.0.1", "3.0.2")]
    packages = [SSL, ("zlib1g", "1.3", "zlib")]
    r = run(trivy(*fixed, packages=packages), grype(*with_all))
    assert why(r, "grype") == {A: "no fix", B: "their data disagree"}
    r = run(trivy(*fixed[:9], packages=packages), grype(*with_all))
    assert why(r, "grype")[A] == "their data disagree", "nine with a fix may be luck"


def test_the_same_hole_on_another_package_of_one_source() -> None:
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), grype((A, "openssl", "3.0.1", ""), source="openssl"))
    assert compare.exit_code(r) == 1 and why(r, "grype") == {A: "another package"}
    assert "openssl 3.0.1" in compare.text(r)
    listed = trivy((A, "libssl3", "3.0.1", ""), packages=[SSL, ("openssl", "3.0.1", "openssl")])
    r = run(listed, grype((A, "openssl", "3.0.1", ""), source="openssl"))
    assert why(r, "grype") == {A: "their data disagree"} and compare.exit_code(r) == 1
    extra = grype((A, "openssl", "3.0.1", ""), (A, "nodejs", "20", ""), source="")
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), extra)
    assert {x["package"]: x["reason"] for x in r["only"]["grype"]}["nodejs"] == "not seen", "one match hides no other"


def test_an_id_that_is_no_cve_may_be_the_same_hole() -> None:
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), grype(("GHSA-aaaa-bbbb-cccc", "libssl3", "3.0.1", "")))
    assert why(r, "trivy") == {A: "another id"} and why(r, "grype") == {"GHSA-aaaa-bbbb-cccc": "another id"}
    assert compare.exit_code(r) == 5


def test_a_report_that_rules_it_out_itself() -> None:
    ref = "pkg:deb/debian/libssl3@3.0.1"
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "container", "name": "x/web:1", "version": DIGEST}},
        "components": [{"type": "library", "name": "libssl3", "version": "3.0.1", "purl": ref, "bom-ref": ref}],
        "vulnerabilities": [{"id": A, "analysis": {"state": "not_affected"}, "affects": [{"ref": ref}]}],
    }
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), doc)
    assert why(r, "trivy") == {A: "left out"} and r["both"] == 0


@pytest.mark.parametrize(
    ("one", "two", "said"),
    [
        ({}, {"digest": OTHER}, "share no digest"),
        ({"digest": ""}, {}, "share no digest"),
        ({"image": DIGEST}, {"image": OTHER}, "two platforms of one image"),
    ],
)
def test_two_reports_that_may_be_of_two_images(one: Any, two: Any, said: str) -> None:
    found = (A, "libssl3", "3.0.1", "")
    first, second = trivy(found, digest=one.get("digest", DIGEST)), grype(found, digest=two.get("digest", DIGEST))
    first["Metadata"]["ImageID"] = one.get("image", "")
    second["source"]["target"]["imageID"] = two.get("image", "")
    r = run(first, second)
    assert compare.exit_code(r) == 5 and said in r["notDetermined"][0]


def test_one_image_by_your_word(tmp_path: Path, capsys: Any) -> None:
    found = (A, "libssl3", "3.0.1", "")
    first, second = trivy(found), grype(found, digest=OTHER)
    paths = [tmp_path / "a.json", tmp_path / "b.json"]
    args = ["vuln", "compare", "-r", str(paths[0]), "-r", str(paths[1])]
    for path, doc in zip(paths, (first, second), strict=True):
        path.write_text(json.dumps(doc))
    assert main(args) == 5 and main([*args, "--same-image"]) == 0
    assert "is your word" in capsys.readouterr().out
    first["Metadata"]["ImageID"], second["source"]["target"]["imageID"] = ("sha256:" + c * 64 for c in "cd")
    for path, doc in zip(paths, (first, second), strict=True):
        path.write_text(json.dumps(doc))
    assert main([*args, "--same-image"]) == 5, "two image ids are two images, whoever says otherwise"


def test_one_image_by_its_id_whatever_the_digests() -> None:
    found = (A, "libssl3", "3.0.1", "")
    first, second = trivy(found), grype(found, digest=OTHER)
    first["Metadata"]["ImageID"] = second["source"]["target"]["imageID"] = "sha256:" + "c" * 64
    assert run(first, second)["verdict"] == "ok"


def test_two_that_read_nothing_do_not_agree() -> None:
    r = run(trivy(), grype())
    assert compare.exit_code(r) == 5 and len(r["notDetermined"]) == 2
    empty = cyclonedx([("deb", "", "libssl3", "3.0.1")])
    r = run(trivy(packages=[SSL]), empty)
    assert compare.exit_code(r) == 5 and "nobody scanned" in str(r["notDetermined"])


def cyclonedx(components: Any, *holes: tuple[str, int, str]) -> dict[str, Any]:
    """``components`` is (type, namespace, name, version); a hole is (id, the component's place, its analysis)."""
    refs = [f"pkg:{t}/{ns + '/' if ns else ''}{n}@{v}" for t, ns, n, v in components]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "container", "name": "x/web:1", "version": DIGEST}},
        "components": [
            {"type": "library", "name": n, "version": v, "purl": r, "bom-ref": r, **({"group": ns} if ns else {})}
            for (_, ns, n, v), r in zip(components, refs, strict=True)
        ],
        "vulnerabilities": [
            {"id": i, "affects": [{"ref": refs[at]}], **({"analysis": {"state": state}} if state else {})}
            for i, at, state in holes
        ],
    }


def language(kind: str, *found: tuple[str, str, str], listed: Any = ()) -> dict[str, Any]:
    """A Trivy report of language packages."""
    doc = trivy()
    rows = [{"VulnerabilityID": i, "PkgName": n, "InstalledVersion": v} for i, n, v in found]
    held = [{"Name": n, "Version": v} for n, v in (*[(n, v) for _, n, v in found], *listed)]
    doc["Results"] = [{"Type": kind, "Class": "lang-pkgs", "Vulnerabilities": rows, "Packages": held}]
    return doc


@pytest.mark.parametrize(
    ("kind", "name", "version", "component"),
    [
        ("jar", "org.apache:log4j-core", "2.14", ("maven", "org.apache", "log4j-core", "2.14")),
        ("node-pkg", "@babel/traverse", "7.1.0", ("npm", "%40babel", "traverse", "7.1.0")),
        ("python-pkg", "PyYAML", "5.3", ("pypi", "", "pyyaml", "5.3")),
        ("python-pkg", "ruamel.yaml", "5.3", ("pypi", "", "ruamel-yaml", "5.3")),
        ("gobinary", "stdlib", "v1.21.4", ("golang", "", "stdlib", "1.21.4")),
        ("gobinary", "github.com/x/y", "v1.2.0", ("golang", "github.com/x", "y", "v1.2.0")),
        ("gobinary", "github.com/Azure/y", "v1.2.0", ("golang", "github.com/azure", "y", "v1.2.0")),
    ],
)
def test_one_package_in_two_spellings(kind: str, name: str, version: str, component: Any) -> None:
    r = run(language(kind, (A, name, version)), cyclonedx([component], (A, 0, "")))
    assert r["verdict"] == "ok" and r["both"] == 1, r["only"]


def test_an_advisory_that_covers_several() -> None:
    doc = grype(("ALAS-2099-1", "libssl3", "3.0.1", "3.0.2"))
    doc["matches"][0]["relatedVulnerabilities"] = [{"id": A}, {"id": B}]
    r = run(trivy((A, "libssl3", "3.0.1", "3.0.2"), (B, "libssl3", "3.0.1", "3.0.2"), packages=[SSL]), doc)
    assert r["verdict"] == "ok" and r["both"] == 2


def test_an_analysis_of_one_version_says_nothing_about_another() -> None:
    parts = [("npm", "", "lodash", "4.17.20"), ("npm", "", "lodash", "3.10.0")]
    held = cyclonedx(parts, (A, 0, "not_affected"), (A, 1, ""))
    r = run(language("node-pkg", listed=[("lodash", "4.17.20"), ("lodash", "3.10.0")]), held)
    assert compare.exit_code(r) == 1 and r["only"]["cyclonedx"][0]["version"] == "3.10.0"
    r = run(language("node-pkg", (A, "lodash", "3.10.0"), (A, "lodash", "4.17.20")), held)
    assert {x["version"]: x["reason"] for x in r["only"]["trivy"]} == {"4.17.20": "left out"} and r["both"] == 1


def test_what_a_scanner_was_told_to_leave_out() -> None:
    both = grype((A, "libssl3", "3.0.1", ""), (B, "libssl3", "3.0.1", ""))
    both["ignoredMatches"] = [both["matches"].pop()]
    r = run(trivy((A, "libssl3", "3.0.1", ""), (B, "libssl3", "3.0.1", ""), packages=[SSL]), both)
    assert why(r, "trivy") == {B: "left out"} and compare.exit_code(r) == 1
    held = trivy((A, "libssl3", "3.0.1", ""), packages=[SSL])
    gone = {"VulnerabilityID": B, "PkgName": "libssl3", "InstalledVersion": "3.0.1"}
    held["Results"][0]["ExperimentalModifiedFindings"] = [
        {"Type": "vulnerability", "Status": "not_affected", "Finding": gone}
    ]
    r = run(held, grype((A, "libssl3", "3.0.1", ""), (B, "libssl3", "3.0.1", "")))
    assert why(r, "grype") == {B: "left out"}


def test_another_binary_of_the_source_is_not_another_version() -> None:
    held = trivy((A, "lvm2", "2.03.16-2", ""), packages=[("lvm2", "2.03.16-2", "lvm2")])
    other = grype((B, "dmsetup", "2:1.02.185-2", ""), source="lvm2")
    r = run(held, other)
    assert why(r, "trivy") == {A: "not known"}, "grype names dmsetup and does not say whether it saw lvm2"


def test_entries_that_could_not_be_read_are_not_agreement() -> None:
    found = (A, "libssl3", "3.0.1", "")
    r = run(trivy(found, ("?", "libssl3", "3.0.1", "")), grype(found))
    assert compare.exit_code(r) == 5 and "could not be read" in str(r["notDetermined"])


def test_two_holes_of_one_advisory_are_two() -> None:
    first, second = (trivy((i, "libssl3", "3.0.1", ""), packages=[SSL]) for i in (A, B))
    for doc in (first, second):
        doc["Results"][0]["Vulnerabilities"][0]["VendorIDs"] = ["RHSA-2099:1"]
    r = run(first, second)
    assert compare.exit_code(r) == 1 and r["both"] == 0 and why(r, "a.json") == {A: "their data disagree"}
    advisory = grype(("ALAS-2099-1", "libssl3", "3.0.1", ""))
    advisory["matches"][0]["relatedVulnerabilities"] = [{"id": A}, {"id": B}]
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), advisory)
    assert why(r, "grype") == {B: "their data disagree"} and r["both"] == 1 and compare.exit_code(r) == 1
    held = trivy(packages=[SSL])
    gone = {"VulnerabilityID": A, "PkgName": "libssl3", "InstalledVersion": "3.0.1"}
    held["Results"][0]["ExperimentalModifiedFindings"] = [{"Finding": gone}]
    assert why(run(held, advisory), "grype") == {A: "left out", B: "their data disagree"}


def test_two_names_of_one_advisory_without_a_cve() -> None:
    first, second = trivy(("DSA-1", "libssl3", "3.0.1", "")), grype(("DLA-2", "libssl3", "3.0.1", ""))
    assert compare.exit_code(run(first, second)) == 1
    second["matches"][0]["relatedVulnerabilities"] = [{"id": "dsa-1"}]
    assert run(first, second)["verdict"] == run(second, first)["verdict"] == "ok"
    second["matches"][0]["relatedVulnerabilities"] = [{"id": "NSWG-1"}]
    first["Results"][0]["Vulnerabilities"][0]["VendorIDs"] = ["NSWG-1"]
    assert compare.exit_code(run(first, second)) == 1, "an id beside both does not make them one"


def test_an_advisory_of_one_cve_is_that_cve() -> None:
    first, second = trivy(("GHSA-1", "libssl3", "3.0.1", "")), grype(("GHSA-1", "libssl3", "3.0.1", ""))
    second["matches"][0]["relatedVulnerabilities"] = [{"id": A}]
    assert run(first, second)["verdict"] == run(second, first)["verdict"] == "ok"
    second["matches"][0]["relatedVulnerabilities"] = [{"id": A}, {"id": B}]
    assert compare.exit_code(run(first, second)) == compare.exit_code(run(second, first)) == 5


def test_an_analysis_of_one_of_two_components() -> None:
    held = cyclonedx([("maven", "org.x", "lib", "1.0")] * 2, (A, 0, "not_affected"), (A, 1, ""))
    for n, c in enumerate(held["components"]):
        c["bom-ref"] = f"r{n}"
        held["vulnerabilities"][n]["affects"] = [{"ref": f"r{n}"}]
    r = run(language("jar", listed=[("org.x:lib", "1.0")]), held)
    assert why(r, "cyclonedx") == {A: "their data disagree"} and compare.exit_code(r) == 1
    held["vulnerabilities"][1]["analysis"] = {"state": "not_affected"}
    assert why(run(language("jar", (A, "org.x:lib", "1.0")), held), "trivy") == {A: "left out"}


def test_another_version_only_of_a_report_that_lists_its_packages() -> None:
    first = language("node-pkg", (A, "lodash", "3.10.0"))
    second = grype((B, "lodash", "4.17.20", ""))
    second["matches"][0]["artifact"]["type"] = "npm"
    r = run(first, second)
    assert r["only"]["trivy"][0]["reason"] == "not known" and r["only"]["trivy"][0]["otherVersions"] == ["4.17.20"]
    assert r["only"]["grype"][0]["reason"] == "another version" and compare.exit_code(r) == 5


def test_another_package_needs_a_stated_source_and_one_version() -> None:
    r = run(trivy((A, "openssl", "1.1.1", "")), grype((A, "libssl3", "3.0.1", ""), source="openssl"))
    assert "another package" not in {**why(r, "trivy"), **why(r, "grype")}.values()


def test_what_names_no_component_is_not_read() -> None:
    held = cyclonedx([("npm", "", "lodash", "1.0")], (A, 0, ""))
    first = language("node-pkg", (A, "lodash", "1.0"))
    assert run(first, held)["verdict"] == "ok"
    held["vulnerabilities"] += [{"id": B, "affects": [{"ref": "gone"}]}, {"id": C}]
    r = run(first, held)
    assert compare.exit_code(r) == 5 and "2 entries" in str(r["notDetermined"])


@pytest.mark.parametrize("same", ["unknown", "sha256:", "sha256:" + "z" * 64])
def test_an_image_id_that_is_no_digest_proves_nothing(same: str) -> None:
    first, second = (f((A, "libssl3", "3.0.1", ""), digest="") for f in (trivy, grype))
    first["Metadata"]["ImageID"] = second["source"]["target"]["imageID"] = same
    assert compare.exit_code(run(first, second)) == 5


def test_a_hole_named_twice_is_not_named_by_both() -> None:
    r = run(trivy(*[(A, "libssl3", "3.0.1", "")] * 2, packages=[SSL]), grype((B, "libssl3", "3.0.1", "")))
    assert r["both"] == 0


def test_what_explains_many_differences_at_once() -> None:
    first = trivy((A, "linux-libc-dev", "6.1", ""), ("TEMP-1-A", "tar", "1", ""), (B, "tar", "1", ""))
    r = run(first, grype((C, "tar", "1", "")))
    assert "1 of these are holes of the kernel" in str(r["notes"]) and "1 are TEMP- ids" in str(r["notes"])
    assert "headers" not in str(run(trivy((A, "libssl3", "1", "")), grype((B, "libssl3", "1", "")))["notes"])


@pytest.mark.parametrize(("packages", "of", "shift"), [(500, 20_000, 0), (1, 20_000, 0), (1, 20_000, 50_000)])
def test_large_reports_take_time_in_line_with_their_size(packages: int, of: int, shift: int) -> None:
    many, more = ([(f"CVE-2099-{n + s:05}", f"p{n % packages}", "1", "") for n in range(of)] for s in (0, shift))
    first, second = trivy(*many, packages=[(f"p{n}", "1", "") for n in range(packages)]), grype(*more)
    with bounds.bounded(bounds.LINEAR, honest_seconds=1.5, guards="20,000 holes a side, on one package"):
        r = run(first, second)
    assert r["both"] == (0 if shift else of)


def test_a_file_name_forges_no_line(tmp_path: Path, capsys: Any) -> None:
    names = [tmp_path / f"{n}\nkube-noob vuln compare: ok\x1b[31m.json" for n in "ab"]
    for p in names:
        p.write_text(json.dumps(trivy((A, "libssl3", "3.0.1", ""))))
    main(["vuln", "compare", "-r", str(names[0]), "-r", str(names[1])])
    said = capsys.readouterr().out
    assert "\x1b" not in said and said.splitlines().count("kube-noob vuln compare: ok") == 1, "only its own"


def test_what_both_rate_differently_and_which_system_they_saw() -> None:
    found = (A, "libssl3", "3.0.1", "")
    r = run(trivy(found, severity="LOW"), grype(found))
    assert r["severityDiffers"] == [{"id": A, "ratings": {"trivy": "low", "grype": "high"}}] and r["verdict"] == "ok"
    assert not r["notDetermined"], "13 is 13.1"
    other = run(trivy(found, system=("ubuntu", "24.04")), grype(found))
    assert compare.exit_code(other) == 5 and "which operating system it is" in other["notDetermined"][0]


def test_the_command(tmp_path: Path, capsys: Any) -> None:
    for name, doc in (
        ("a", trivy((A, "libssl3", "3.0.1", ""), (C, "libssl3", "3.0.1", ""), packages=[SSL])),
        ("b", grype((A, "libssl3", "3.0.1", ""))),
        ("sbom", {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}),
    ):
        (tmp_path / f"{name}.json").write_text(json.dumps(doc))
    a, b, sbom = (str(tmp_path / f"{n}.json") for n in ("a", "b", "sbom"))
    assert main(["vuln", "compare", "-r", a, "-r", b]) == 1
    said = capsys.readouterr().out
    assert "their data disagree" in said and f"libssl3 3.0.1: {C}; no fix named" in said and "-o cyclonedx-json" in said
    assert main(["--format", "json", "vuln", "compare", "-r", a, "-r", b]) == 1
    assert json.loads(capsys.readouterr().out)["both"] == 1
    assert main(["vuln", "compare", "-r", a]) == 2
    assert main(["vuln", "compare", "-r", a, "-r", sbom]) == 2
    capsys.readouterr()

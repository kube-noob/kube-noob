"""`kube-noob vuln compare` (G621): a difference gets a reason only when the reports prove it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import compare, reports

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
    assert r["verdict"] == "ok" and r["onAnotherPackageOfTheSameSource"] == 1
    extra = grype((A, "openssl", "3.0.1", ""), (A, "nodejs", "20", ""), source="")
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), extra)
    assert [x["package"] for x in r["only"]["grype"]] == ["nodejs"], "one match does not hide the rest of a hole"


def test_an_id_that_is_no_cve_may_be_the_same_hole() -> None:
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), grype(("GHSA-aaaa-bbbb-cccc", "libssl3", "3.0.1", "")))
    assert why(r, "trivy") == {A: "another name"} and why(r, "grype") == {"GHSA-aaaa-bbbb-cccc": "another name"}
    assert compare.exit_code(r) == 5


def test_a_report_that_rules_it_out_itself() -> None:
    ref = "pkg:deb/debian/libssl3@3.0.1"
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "container", "name": "x/web:1", "purl": f"pkg:oci/web@{DIGEST}"}},
        "components": [{"type": "library", "name": "libssl3", "version": "3.0.1", "purl": ref, "bom-ref": ref}],
        "vulnerabilities": [{"id": A, "analysis": {"state": "not_affected"}, "affects": [{"ref": ref}]}],
    }
    r = run(trivy((A, "libssl3", "3.0.1", ""), packages=[SSL]), doc)
    assert why(r, "trivy") == {A: "its own analysis"} and r["both"] == 0


def test_two_images_are_not_compared() -> None:
    r = run(trivy((A, "libssl3", "3.0.1", "")), grype((A, "libssl3", "3.0.1", ""), digest=OTHER))
    assert compare.exit_code(r) == 5 and r["only"] == {} and "nothing to compare" in compare.text(r)
    r = run(trivy((A, "libssl3", "3.0.1", ""), digest=""), grype((A, "libssl3", "3.0.1", "")))
    assert compare.exit_code(r) == 5 and "share no digest" in r["notDetermined"][0]


def test_two_that_read_nothing_do_not_agree() -> None:
    r = run(trivy(), grype())
    assert compare.exit_code(r) == 5 and "trivy and grype names no hole" in r["notDetermined"][0]


def test_what_both_rate_differently_and_which_system_they_saw() -> None:
    found = (A, "libssl3", "3.0.1", "")
    r = run(trivy(found, severity="LOW"), grype(found))
    assert r["severityDiffers"] == [{"id": A, "trivy": "low", "grype": "high"}] and r["verdict"] == "ok"
    assert "operating system" not in str(r["notes"]), "13 is 13.1"
    assert "operating system" in str(run(trivy(found, system=("ubuntu", "24.04")), grype(found))["notes"])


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
    assert "only trivy names 1:" in said and f"libssl3 3.0.1: {C}; no fix" in said and "-o cyclonedx-json" in said
    assert main(["--format", "json", "vuln", "compare", "-r", a, "-r", b]) == 1
    assert json.loads(capsys.readouterr().out)["both"] == 1
    assert main(["vuln", "compare", "-r", a]) == 2
    assert main(["vuln", "compare", "-r", a, "-r", sbom]) == 2
    capsys.readouterr()

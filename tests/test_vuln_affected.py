"""`kube-noob vuln affected` (G670): which running workloads have one hole, and for which nobody can say."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import affected, reports
from kube_noob.yamlio import load_documents
from tests.test_vuln_coverage import NOW, WEB, A, B, Obj, ago, node, pod, trivy
from tests.test_vuln_coverage import grype as scanned

CVE = "CVE-2026-1234"
KNOWN = affected.since("2026-12-20")


def grype(digest: str = A, **more: Any) -> Obj:
    doc = scanned(digest, **more)
    doc["descriptor"]["configuration"] = {"exclude": [], "only-fixed": False}
    return doc


def hole(cve: str = CVE, name: str = "openssl", version: str = "3.0.11-1", **more: Any) -> Obj:
    return {"VulnerabilityID": cve, "PkgName": name, "InstalledVersion": version, "Severity": "HIGH", **more}


def found(*holes: Obj, packages: Any = (), kind: str = "os-pkgs", of: str = "debian") -> list[Obj]:
    return [{"Target": "x", "Class": kind, "Type": of, "Vulnerabilities": list(holes), "Packages": list(packages)}]


def ask(
    objects: list[Obj], *docs: Any, cve: str = CVE, since: Any = KNOWN, package: str = "", below: Any = (),
    unfiltered: bool = True, accept: Any = (), ecosystem: str = "",
) -> Obj:  # fmt: skip
    if not any(o.get("kind") == "Node" for o in objects):
        objects = [*objects, node("n1", "amd64")]
    files = [("export.json", load_documents(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects})))]
    held = [(f"r{i}.json", reports.parse(json.dumps(d), f"r{i}.json")) for i, d in enumerate(docs)]
    q = affected.Asked(
        cve,
        since if cve else None,
        package,
        (below,) if isinstance(below, str) and below else tuple(below),
        unfiltered,
        ecosystem,
    )
    return affected.report(files, held, q, accept, NOW)


def why(r: Obj) -> str:
    return " | ".join(x["what"] for x in r["notDetermined"])


# -- yes ---------------------------------------------------------------------------------------------------------------


def test_a_report_of_the_very_image_that_lists_it_is_a_yes_however_old() -> None:
    r = ask([pod()], trivy(Results=found(hole(FixedVersion="3.0.13-1")), days=400))
    assert r["verdict"] == "affected"
    f = r["findings"][0]
    assert f["packages"] == ["openssl 3.0.11-1 (deb)"]
    assert "3.0.13-1" in f["fix"]
    assert affected.exit_code(r) == 1


def test_the_workload_is_named_without_the_hash_of_its_replicaset() -> None:
    p = pod(name="web-5d9c7b-x2x")
    made_by = {"kind": "ReplicaSet", "name": "web-5d9c7b", "controller": True}
    p["metadata"] |= {"labels": {"pod-template-hash": "5d9c7b"}, "ownerReferences": [made_by]}
    r = ask([p], trivy(Results=found(hole())))
    assert r["findings"][0]["workloads"] == ["shop/web"]


def test_another_id_of_the_hole_counts() -> None:
    match = {"vulnerability": {"id": "GHSA-aaaa-bbbb-cccc", "severity": "High"}, "artifact": {"name": "x",
             "version": "1", "type": "npm"}, "relatedVulnerabilities": [{"id": CVE}]}  # fmt: skip
    assert ask([pod()], grype(matches=[match]))["verdict"] == "affected"
    assert ask([pod()], grype(matches=[match]), cve="GHSA-AAAA-BBBB-CCCC")["verdict"] == "affected"


def test_one_yes_is_not_outvoted() -> None:
    r = ask([pod()], trivy(Results=found(hole())), grype())
    assert r["verdict"] == "affected"
    assert "r0.json" in r["findings"][0]["detail"] and "r1.json" not in r["findings"][0]["detail"]


def test_a_hole_that_is_set_aside_is_a_finding() -> None:
    match = {"vulnerability": {"id": CVE}, "artifact": {"name": "x", "version": "1", "type": "npm"}}
    r = ask([pod()], grype(ignoredMatches=[match]))
    assert [f["id"] for f in r["findings"]] == ["aside"]
    assert affected.exit_code(r) == 1


def test_an_object_of_the_trivy_operator_is_read() -> None:
    o = {"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
         "metadata": {"name": "r", "namespace": "shop"},
         "report": {"artifact": {"repository": "web", "tag": "1.4", "digest": A}, "os": {"family": "debian"},
                    "registry": {"server": "registry.example.com"}, "updateTimestamp": ago(1),
                    "vulnerabilities": [{"vulnerabilityID": CVE, "resource": "openssl",
                                         "installedVersion": "3.0.11-1", "fixedVersion": "3.0.13-1"}]}}  # fmt: skip
    assert ask([pod(), o])["verdict"] == "affected"
    o["report"]["vulnerabilities"] = []  # type: ignore[index]
    assert ask([pod(), o])["verdict"] == "not-affected"
    assert ask([pod(), o], unfiltered=False)["verdict"] == "not-determined"


# -- no ----------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("doc", [trivy(), grype()])
def test_a_report_that_could_have_listed_it_is_a_no(doc: Obj) -> None:
    r = ask([pod()], doc)
    assert r["verdict"] == "not-affected"
    assert affected.exit_code(r) == 0
    assert r["without"][0]["digest"] == A


def test_grype_says_itself_what_it_left_out() -> None:
    assert ask([pod()], grype(), unfiltered=False)["verdict"] == "not-affected"


# -- nobody can say ----------------------------------------------------------------------------------------------------

SUSE = hole("SUSE-SU-2026:1-1")


@pytest.mark.parametrize(
    ("doc", "more", "said"),
    [
        (trivy(), {"since": None}, "--known-since"),
        (trivy(), {"unfiltered": False}, "--unfiltered"),
        (trivy(days=5.3), {}, "before it was known"),  # the day itself is not over
        (grype(days=1, data=6), {}, "before it was known"),
        (trivy(Results=found(SUSE)), {}, "SUSE-SU-2026:1-1"),
        (trivy(Results=[]), {}, "system"),
        (trivy(digest=B), {}, "is of its tag"),
        (grype(source={"type": "image", "target": {"manifestDigest": A, "architecture": "arm64"}}), {}, "arm64"),
        (trivy(), {"cve": "GHSA-aaaa-bbbb-cccc"}, "by its CVE"),
        ({"bomFormat": "CycloneDX", "metadata": {"component": {"name": "w", "version": A}}}, {}, "SBOM"),
    ],
)  # fmt: skip
def test_what_does_not_list_it_and_could_have_missed_it_is_no_no(doc: Obj, more: Obj, said: str) -> None:
    r = ask([pod()], doc, **more)
    assert r["verdict"] == "not-determined"
    assert said in why(r)
    assert affected.exit_code(r) == 5


def test_an_image_without_a_report_is_named() -> None:
    r = ask([pod(), pod("db", "registry.example.com/db:1", B)], trivy())
    assert r["verdict"] == "not-determined"
    assert "registry.example.com/db:1" in why(r)
    assert r["counts"] == {"affected": 0, "aside": 0, "open": 1, "clean": 1}


def test_a_system_without_advisories_is_no_no() -> None:
    doc = trivy()
    doc["Metadata"]["OS"]["EOSL"] = True
    assert "gets no more advisories" in why(ask([pod()], doc))


def test_a_hit_in_the_image_of_another_platform_is_not_outweighed() -> None:
    other = grype(source={"type": "image", "target": {"manifestDigest": A, "architecture": "arm64"}},
                  matches=[{"vulnerability": {"id": CVE}, "artifact": {"name": "x", "version": "1"}}])  # fmt: skip
    r = ask([pod()], other, trivy())
    assert r["verdict"] == "not-determined"
    assert "linux/arm64" in why(r)


def test_a_day_that_a_report_contradicts() -> None:
    r = ask([pod(), pod("db", "registry.example.com/db:1", B)], trivy(Results=found(hole()), days=20), trivy(digest=B))
    assert "--known-since is later" in why(r)
    same_day = ask([pod()], trivy(Results=found(hole()), days=5.1))
    assert "--known-since is later" not in why(same_day)


def test_a_number_no_report_knows_is_said() -> None:
    assert "is the number right" in str(ask([pod()], trivy())["notes"])


# -- by the package ----------------------------------------------------------------------------------------------------


def jar(version: str, name: str = "org.apache.logging.log4j:log4j-core") -> Obj:
    return {"Name": name, "Version": version, "Identifier": {
        "PURL": f"pkg:maven/org.apache.logging.log4j/log4j-core@{version}"}}  # fmt: skip


def java(*packages: Obj, digest: str = A) -> Obj:
    return trivy(digest=digest, Results=[*found(), *found(packages=packages, kind="lang-pkgs", of="jar")])


@pytest.mark.parametrize("name", ["log4j-core", "org.apache.logging.log4j:log4j-core", "Log4j-Core"])
def test_a_package_is_found_by_its_name(name: str) -> None:
    r = ask([pod()], java(jar("2.14.1")), cve="", package=name, below="2.17.1")
    assert r["verdict"] == "affected"
    assert "log4j-core 2.14.1" in r["findings"][0]["title"]
    assert ask([pod()], java(jar("2.17.1")), cve="", package=name, below="2.17.1")["verdict"] == "not-affected"


def test_a_name_no_report_has_is_no_no() -> None:
    r = ask([pod()], java(jar("2.14.1")), cve="", package="log4jcore")
    assert r["verdict"] == "not-determined"
    assert "nothing shows that this is its name" in why(r)
    assert ask([pod()], java(jar("2.14.1")), cve="", package="log4jcore", accept=["name=log4jcore"])["verdict"] == (
        "not-affected"
    )


def test_a_package_of_a_scope_is_not_one_of_the_bare_name() -> None:
    p = reports.make_package("core", "7.1.0", "", "pkg:npm/%40babel/core@7.1.0")
    assert affected.called(p, "@babel/core")
    assert not affected.called(p, "core")
    assert not affected.called(reports.make_package("lodash.merge", "4", "npm"), "lodash-merge")
    assert affected.called(reports.make_package("Foo_Bar", "4", "pypi"), "foo-bar")
    assert affected.called(reports.make_package("libssl3", "3", "deb", "", "openssl"), "openssl")
    assert affected.called(reports.make_package("log4j-core", "2", "maven"), "org.apache.logging.log4j:log4j-core")


@pytest.mark.parametrize(
    ("version", "verdict"),
    [
        ("3.0.11-1~deb12u2", "not-determined"), ("3.0.13-1", "not-affected"), ("1:3.0.11-1", "not-determined"),
        ("1:3.0.14-1", "not-affected"), ("3.1+really3.0.9-1", "not-determined"),
    ],
)  # fmt: skip
def test_an_older_version_of_a_distribution_may_have_the_fix(version: str, verdict: str) -> None:
    doc = trivy(Results=found(packages=[{"Name": "openssl", "Version": version}]))
    r = ask([pod()], doc, cve="", package="openssl", below="3.0.13")
    assert r["verdict"] == verdict
    # A scanner that knows the hole and does not list it settles it.
    assert ask([pod()], doc, package="openssl", below="3.0.13")["verdict"] == "not-affected"


def test_a_list_of_findings_is_no_list_of_packages() -> None:
    other = {"vulnerability": {"id": "CVE-2020-1111"}, "artifact": {"name": "zlib", "version": "1", "type": "deb"}}
    r = ask([pod(), pod("db", "registry.example.com/db:1", B)], grype(matches=[other]),
            java(jar("2.14.1"), digest=B), cve="", package="log4j-core")  # fmt: skip
    assert r["verdict"] == "affected"
    assert "Grype lists only the packages" in why(r)


def test_an_sbom_answers_for_a_package() -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": WEB, "version": A}},
           "components": [{"type": "library", "name": "requests", "version": "2.1", "purl": "pkg:pypi/requests@2.1"},
                          ]}  # fmt: skip
    assert ask([pod()], doc, cve="", package="requests", below="2.2")["verdict"] == "affected"
    assert ask([pod()], doc, cve="", package="requests", below="2.0")["verdict"] == "not-affected"


def sbom(*components: Obj, digest: str = A, arch: str = "") -> Obj:
    about = {"name": WEB, "version": digest, "purl": f"pkg:oci/web@{digest}?arch={arch}" if arch else ""}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": about}, "components": [
        {"type": "library", **c} for c in components]}  # fmt: skip


DB = pod("db", "registry.example.com/db:1", B)
FIXED = java(jar("2.17.1"), digest=B)


def test_a_list_of_packages_is_the_whole_one_only_when_somebody_says_so() -> None:
    only_system = trivy(Results=found(packages=[{"Name": "bash", "Version": "5", "SrcName": "bash"}]))
    given: Obj = {"package": "log4j-core", "below": "2.17.1", "unfiltered": False}
    r = ask([pod(), DB], only_system, FIXED, cve="", **given)
    assert r["verdict"] == "not-determined" and "--unfiltered" in why(r)
    assert ask([pod(), DB], only_system, FIXED, since=None, **given)["verdict"] == "not-determined"
    assert ask([pod(), DB], only_system, FIXED, cve="", **given | {"unfiltered": True})["verdict"] == "not-affected"


@pytest.mark.parametrize(
    "purl",
    ["pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl", "pkg:apk/alpine/libssl3@3.0.11-r1?upstream=openssl%403"],
)
def test_the_source_of_a_library_is_read_from_an_sbom(purl: str) -> None:
    r = ask([pod()], sbom({"name": "libssl3", "purl": purl}), cve="", package="openssl", below="3.0.13")
    assert r["verdict"] == "not-determined" and "libssl3 3.0.11" in why(r)


def test_the_source_of_a_library_in_an_spdx_list_of_trivy() -> None:
    named = {"referenceType": "purl", "referenceLocator": "pkg:deb/debian/libssl3@3.0.11-1"}
    held = {"name": "libssl3", "versionInfo": "3.0.11-1", "sourceInfo": "built package from: openssl 3.0.11-1",
            "externalRefs": [named]}  # fmt: skip
    parsed = reports.parse(json.dumps({"spdxVersion": "SPDX-2.3", "name": "w", "packages": [held]}))
    assert parsed.packages[0].source == "openssl"


def test_a_list_that_names_no_source_is_no_no_for_a_package_of_a_distribution() -> None:
    lib = sbom({"name": "libssl3", "purl": "pkg:deb/debian/libssl3@3.0.11-1"})
    other = trivy(digest=B, Results=found(packages=[{"Name": "openssl", "Version": "3.0.17-1", "SrcName": "openssl"}]))
    r = ask([pod(), DB], lib, other, cve="", package="openssl", below="3.0.13")
    assert r["verdict"] == "not-determined" and "under another name" in why(r)


def test_the_platform_an_sbom_names_counts() -> None:
    doc = sbom({"name": "requests", "purl": "pkg:pypi/requests@2.1"}, arch="arm64")
    r = ask([pod()], doc, cve="", package="requests", below="2.0")
    assert "linux/arm64" in why(r)
    r = ask([pod(), node("n1", "arm64")], doc, cve="", package="requests", below="2.0")
    assert r["verdict"] == "not-affected"


@pytest.mark.parametrize("group", ["log4j-core/", ""])
def test_a_jar_whose_group_the_scanner_does_not_know_may_be_the_one(group: str) -> None:
    doc = sbom({"name": "log4j-core", "purl": f"pkg:maven/{group}log4j-core@2.14.1"})
    r = ask([pod()], doc, cve="", package="org.apache.logging.log4j:log4j-core", below="2.17.1")
    assert r["verdict"] == "affected"
    bare = sbom({"name": "log4j-core", "group": "org.apache.logging.log4j", "version": "2.14.1"})
    r = ask([pod()], bare, cve="", package="org.apache.logging.log4j:log4j-core", below="2.17.1")
    assert r["verdict"] == "affected"


def test_one_name_in_two_ecosystems_is_not_mixed() -> None:
    gem = sbom({"name": "openssl", "purl": "pkg:gem/openssl@3.1.0"})
    deb = trivy(digest=B, Results=found(packages=[{"Name": "openssl", "Version": "3.1.9-1", "SrcName": "openssl"}]))
    r = ask([pod(), DB], gem, deb, cve="", package="openssl", below="3.1.8")
    assert r["verdict"] == "not-determined" and "--ecosystem" in why(r)
    r = ask([pod(), DB], gem, deb, cve="", package="openssl", below="3.1.8", ecosystem="gem")
    assert r["verdict"] == "affected"
    r = ask([pod(), DB], gem, deb, cve="", package="openssl", below="3.1.8", ecosystem="distribution")
    assert r["verdict"] == "not-affected"


@pytest.mark.parametrize(
    ("version", "verdict"),
    [("1.25.1", "affected"), ("1.24.8", "not-affected"), ("1.24.7", "affected"), ("1.25.2", "not-affected"),
     ("1.26.0", "not-affected"), ("1.23.9", "affected")],
)  # fmt: skip
def test_a_fix_that_went_into_two_lines(version: str, verdict: str) -> None:
    doc = sbom({"name": "stdlib", "purl": f"pkg:golang/stdlib@{version}"})
    assert ask([pod()], doc, cve="", package="stdlib", below=("1.24.8", "1.25.2"))["verdict"] == verdict


@pytest.mark.parametrize(
    ("purl", "below", "verdict"),
    [
        ("pkg:maven/org.apache.struts/struts2-core@2.3.28", ("2.3.20.3", "2.3.24.3", "2.3.28.1"), "affected"),
        ("pkg:maven/org.apache.struts/struts2-core@2.3.28.1", ("2.3.20.3", "2.3.24.3", "2.3.28.1"), "not-affected"),
        ("pkg:maven/org.apache.struts/struts2-core@6", ("5", "7"), "affected"),
        ("pkg:pypi/struts2-core@1!2.0", ("1!1.0", "1!3.0"), "affected"),
        ("pkg:deb/debian/struts2-core@1.1.1-1", ("1.1.0j", "1.1.1a"), "not-determined"),
    ],
)
def test_two_fixes_in_one_line_do_not_clear_what_is_between(purl: str, below: Any, verdict: str) -> None:
    doc = sbom({"name": "struts2-core", "purl": purl})
    assert ask([pod()], doc, cve="", package="struts2-core", below=below)["verdict"] == verdict


def test_a_gem_does_not_hide_a_library_whose_source_nobody_says() -> None:
    parts = [{"name": "libssl3", "version": "3.0.11-1~deb12u2", "source": "OS"},
             {"name": "openssl", "version": "3.2.0", "source": "RUBY"}]  # fmt: skip
    doc = {"id": A, "name": {"fullName": WEB},
           "scan": {"scanTime": ago(1), "operatingSystem": "debian:12", "components": parts}}  # fmt: skip
    r = ask([pod()], doc, cve="", package="openssl", below="3.0.13")
    assert r["verdict"] == "not-determined" and "under another name" in why(r)
    assert ask([pod()], doc, cve="", package="openssl", below="3.0.13", ecosystem="gem")["verdict"] == "not-affected"
    # A list that names the sources settles it.
    full = trivy(Results=found(packages=[{"Name": "bash", "Version": "5", "SrcName": "bash"}]))
    assert ask([pod()], doc, full, cve="", package="openssl", below="3.0.13")["verdict"] == "not-affected"


def test_a_distribution_is_every_kind_of_one() -> None:
    made = "upstream=openssl-3.0.1-1.el9.src.rpm"
    ubi = sbom({"name": "openssl-libs", "purl": f"pkg:rpm/redhat/openssl-libs@3.0.1-1.el9?{made}"})
    deb = trivy(digest=B, Results=found(packages=[{"Name": "openssl", "Version": "3.0.17-1", "SrcName": "openssl"}]))
    r = ask([pod(), DB], ubi, deb, cve="", package="openssl", below="3.0.13", ecosystem="distribution")
    assert r["verdict"] == "not-determined" and "openssl-libs 3.0.1" in why(r)


@pytest.mark.parametrize("system", ["sles:15.5", "wolfi:2023", "azurelinux:3.0", "photon:5.0", "something:1"])
def test_rhacs_names_no_source_on_any_system(system: str) -> None:
    lib = {"name": "libopenssl3", "version": "3.0.8-1", "source": "OS"}
    doc = {"id": A, "name": {"fullName": WEB},
           "scan": {"scanTime": ago(1), "operatingSystem": system, "components": [lib]}}  # fmt: skip
    deb = trivy(digest=B, Results=found(packages=[{"Name": "openssl", "Version": "3.0.17-1", "SrcName": "openssl"}]))
    r = ask([pod(), DB], doc, deb, cve="", package="openssl", below="3.0.13")
    assert r["verdict"] == "not-determined" and "under another name" in why(r)
    # A list of the application alone does not settle it.
    app = sbom({"name": "x", "purl": "pkg:npm/x@1"})
    assert ask([pod(), DB], doc, app, deb, cve="", package="openssl", below="3.0.13")["verdict"] == "not-determined"


def test_a_kind_that_is_left_out_is_said_and_can_be_asked_for() -> None:
    first = sbom({"name": "nginx", "purl": "pkg:bitnami/nginx@1.25.0"})
    deb = trivy(digest=B, Results=found(packages=[{"Name": "nginx", "Version": "1.28.0-1", "SrcName": "nginx"}]))
    given: Obj = {"cve": "", "package": "nginx", "below": "1.27.4"}
    r = ask([pod(), DB], first, deb, **given, ecosystem="distribution")
    assert "also there as bitnami" in str(r["notes"]) and "nginx (distribution) below 1.27.4" in affected.text(r)
    assert ask([pod(), DB], first, deb, **given, ecosystem="bitnami")["verdict"] == "affected"


@pytest.mark.parametrize(("group", "name"), [("symfony", "http-kernel"), ("golang.org/x", "net")])
def test_a_group_without_a_purl_is_joined_either_way(group: str, name: str) -> None:
    doc = sbom({"name": name, "group": group, "version": "1.0"})
    assert ask([pod()], doc, cve="", package=f"{group}/{name}")["verdict"] == "affected"


JAR = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"


@pytest.mark.parametrize(
    "part",
    [
        {"name": "log4j-core.jar", "type": "file", "purl": JAR}, {"purl": JAR}, {"type": "platform", "purl": JAR},
        {"name": "@babel/traverse", "version": "1"}, {"name": "traverse", "group": "@babel", "version": "1"},
    ],
)  # fmt: skip
def test_a_component_in_another_form_is_read(part: Obj) -> None:
    name, below = ("log4j-core", "2.17.1") if part.get("purl") else ("@babel/traverse", "7.23.2")
    assert ask([pod()], sbom(part), cve="", package=name, below=below)["verdict"] == "affected"


def test_a_component_nobody_can_name_takes_the_no_away() -> None:
    r = ask(
        [pod(), DB],
        sbom({"version": "1"}, {"name": "x", "purl": "pkg:npm/x@1"}),
        FIXED,
        cve="",
        package="log4j-core",
        below="2.17.1",
    )
    assert "could not be read" in why(r)
    r = ask([pod(), DB], sbom({"type": "file", "name": "/etc/x"}, {"name": "x", "purl": "pkg:npm/x@1"}), FIXED,
            cve="", package="log4j-core", below="2.17.1")  # fmt: skip
    assert r["verdict"] == "not-affected"


def test_an_ignored_secret_is_no_entry_that_was_not_read() -> None:
    held = found()
    held[0]["ExperimentalModifiedFindings"] = [{"Type": "secret", "Status": "ignored", "Finding": {"RuleID": "x"}}]
    assert ask([pod()], trivy(Results=held))["verdict"] == "not-affected"


def test_a_list_that_has_only_the_fixed_version_is_said_to_have_it() -> None:
    r = ask([pod()], java(jar("2.17.1")), cve="", package="log4j-core", below="2.17.1", unfiltered=False)
    assert "lists log4j-core only in a version that has the fix" in why(r)


def test_grype_without_a_system_does_not_say_what_it_missed() -> None:
    doc = grype(distro={})
    doc["matches"] = [{"vulnerability": {"id": "CVE-2020-1"}, "artifact": {"name": "x", "version": "1", "type": "npm"}}]
    assert ask([pod()], doc, unfiltered=False)["verdict"] == "not-determined"


def test_a_report_with_too_many_ids_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reports, "MAX_IDS", 3)
    match = {"vulnerability": {"id": "ELSA-2026-1"}, "artifact": {"name": "k", "version": "5-1"},
             "relatedVulnerabilities": [{"id": f"CVE-2026-{n}"} for n in range(1000, 1004)]}  # fmt: skip
    with pytest.raises(reports.ReportError, match="other ids"):
        reports.parse(json.dumps(grype(matches=[match])))


# -- what a report hides -----------------------------------------------------------------------------------------------


def test_every_hole_of_a_long_advisory_is_found() -> None:
    ids = [{"id": f"CVE-2026-{n}"} for n in range(1000, 1400)]
    match = {"vulnerability": {"id": "ELSA-2026-1"}, "artifact": {"name": "kernel-headers", "version": "5-1"},
             "relatedVulnerabilities": ids}  # fmt: skip
    assert ask([pod()], grype(matches=[match]), cve="CVE-2026-1399")["verdict"] == "affected"
    assert [f["id"] for f in ask([pod()], grype(ignoredMatches=[match]), cve="CVE-2026-1399")["findings"]] == ["aside"]


def test_an_ended_system_is_no_no_whoever_says_so() -> None:
    doc = trivy()
    doc["Metadata"]["OS"]["EOSL"] = True
    assert "gets no more advisories" in why(ask([pod()], doc, grype()))
    r = ask([pod()], grype(distro={"name": "openEuler", "version": "24.03"}))
    assert "openeuler" in why(r)


def test_grype_that_was_told_to_leave_out_a_path_is_no_no() -> None:
    doc = grype()
    doc["descriptor"]["configuration"]["exclude"] = ["/usr/**"]
    assert "/usr/**" in why(ask([pod()], doc))
    assert ask([pod()], scanned(), unfiltered=False)["verdict"] == "not-determined"  # it does not say


@pytest.mark.parametrize("more", [{"suppressed": True}, {"state": "DEFERRED"}, {"state": "FALSE_POSITIVE"}])
def test_a_hole_that_rhacs_was_told_to_forget_is_set_aside(more: Obj) -> None:
    part = {"name": "openssl", "version": "3.0.11-1", "source": "OS", "vulns": [{"cve": CVE, **more}]}
    doc = {"id": A, "name": {"fullName": WEB},
           "scan": {"scanTime": ago(1), "operatingSystem": "debian:12", "components": [part]}}  # fmt: skip
    assert [f["id"] for f in ask([pod()], doc)["findings"]] == ["aside"]
    del part["vulns"][0][next(iter(more))]  # type: ignore[index]
    assert [f["id"] for f in ask([pod()], doc)["findings"]] == ["affected"]


@pytest.mark.parametrize(
    "doc",
    [
        trivy(Results=[{"Class": "os-pkgs", "Type": "debian", "Vulnerabilities": {"0": hole()}}]),
        grype(matches=["x"]), grype(ignoredMatches={"0": 1}),
        grype(ignoredMatches=[{"vulnerability": {"id": CVE}, "artifact": {}}]),
    ],
)  # fmt: skip
def test_an_entry_that_is_not_read_takes_the_no_away(doc: Obj) -> None:
    assert "could not be read" in why(ask([pod()], doc))


def test_parts_that_lie_too_deep_are_counted() -> None:
    part: Obj = {"type": "library", "name": "log4j-core", "purl": "pkg:maven/a/log4j-core@2.14.1"}
    for n in range(20):
        part = {"type": "library", "name": f"p{n}", "purl": f"pkg:maven/a/p{n}@1", "components": [part]}
    r = ask([pod(), DB], sbom(part), FIXED, cve="", package="log4j-core", below="2.17.1")
    assert r["verdict"] == "not-determined" and "could not be read" in why(r)


def test_a_volume_from_an_image_is_named() -> None:
    p = pod()
    p["spec"]["volumes"] = [{"name": "v", "image": {"reference": "registry.example.com/data:1"}}]
    r = ask([p], trivy())
    assert "registry.example.com/data:1" in why(r)
    assert ask([p], trivy(), accept=["volume=registry.example.com/data:1"])["verdict"] == "not-affected"


def test_a_pod_from_a_file_on_a_node_has_its_own_name() -> None:
    p = pod(name="etcd-cp1")
    p["metadata"]["ownerReferences"] = [{"kind": "Node", "name": "cp1", "controller": True}]
    assert ask([p], trivy(Results=found(hole())))["findings"][0]["workloads"] == ["shop/etcd-cp1"]


# -- the rest ----------------------------------------------------------------------------------------------------------


def test_what_is_accepted_is_what_was_seen() -> None:
    first = ask([pod()], trivy(Results=found(hole())))
    key = first["findings"][0]["acceptAs"]
    assert ask([pod()], trivy(Results=found(hole())), accept=[key])["verdict"] == "not-affected"
    r = ask([pod()], trivy(Results=found(hole(version="3.0.12-1"))), accept=[key])
    assert r["verdict"] == "affected" and "nothing here is accepted" in why(r)


def test_no_pod_is_no_answer() -> None:
    assert ask([node("n1", "amd64")], trivy())["verdict"] == "not-determined"


def test_a_name_from_a_report_cannot_write_to_the_terminal() -> None:
    r = ask([pod()], trivy(Results=found(hole(name="a\x1b[2Jb", version="1\n2"))))
    assert "\x1b" not in affected.text(r) and "\n2" not in affected.text(r)


@pytest.mark.parametrize("day", ["2026-13-01", "yesterday", "", "2026-02-30T00:00:00Z", "9999-12-31"])
def test_a_day_that_is_none(day: str) -> None:
    with pytest.raises(ValueError, match="day"):
        affected.since(day)


def files(tmp_path: Path, *docs: Obj) -> list[str]:
    (tmp_path / "scans").mkdir()
    for i, d in enumerate(docs):
        (tmp_path / "scans" / f"{i}.json").write_text(json.dumps(d))
    items = {"apiVersion": "v1", "kind": "List", "items": [pod(), node("n1", "amd64")]}
    (tmp_path / "export.json").write_text(json.dumps(items))
    return ["-f", str(tmp_path / "export.json"), "-r", str(tmp_path / "scans")]


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    given = files(tmp_path, trivy(Results=found(hole())))
    assert main(["vuln", "affected", CVE.lower(), *given, "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["asked"]["cve"] == CVE
    assert main(["vuln", "affected", "CVE-2026-9999", *given, "--format", "text"]) == 5
    assert "--known-since" in capsys.readouterr().out
    assert main(["vuln", "affected", "CVE-2026-9999", *given, "--known-since", "2020-01-01", "--unfiltered"]) == 0


@pytest.mark.parametrize(
    "more",
    [
        [],
        ["a b"],
        ["--package", "x", "--known-since", "2026-12-20"],
        [CVE, "--ecosystem", "npm"],
        ["--package", "x", "--ecosystem", "deb"],
        [CVE, "--below", "1"],
        [CVE, "--known-since", "soon"],
    ],
)
def test_a_question_that_is_none(tmp_path: Path, more: list[str]) -> None:
    assert main(["vuln", "affected", *more, *files(tmp_path, trivy())]) == 2

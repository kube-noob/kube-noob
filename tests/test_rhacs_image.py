"""What a scanner's report says of an image, held to RHACS's policies (G726), and Go's path patterns (G729)."""

from __future__ import annotations

import base64
import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, doublestar, rhacs_enforce, rhacs_image, rhacs_run
from kube_noob import rhacs_engine as eng
from tests.test_rhacs_run import policy, workload

Obj = dict[str, Any]
NOW = dt.datetime(2027, 1, 1, tzinfo=dt.UTC)
DIGEST = "sha256:" + "a" * 64


def config(**more: Any) -> Obj:
    return {
        "created": more.pop("created", "2026-12-01T00:00:00Z"),
        "config": {"User": more.pop("user", ""), "Labels": more.pop("labels", None)},
        "history": [{"created_by": x} for x in more.pop("lines", ['/bin/sh -c #(nop)  CMD ["app"]'])],
        "rootfs": {"type": "layers", "diff_ids": []},
    }


def hole(cve: str = "CVE-2026-1", **more: Any) -> Obj:
    return {"VulnerabilityID": cve, "PkgName": "openssl", "InstalledVersion": "3.0", "Severity": "HIGH", **more}


def trivy(
    *holes: Obj, packages: Any = ("openssl",), image: Any = "default", name: str = "nginx:1.27", **more: Any
) -> Obj:
    res: Obj = {"Target": "x", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": list(holes)}
    if packages:
        res["Packages"] = [{"Name": p, "Version": "3.0"} for p in packages]
    meta: Obj = {"OS": {"Family": "debian", "Name": "12.5"}, "RepoTags": [name], "RepoDigests": [f"nginx@{DIGEST}"]}
    if image:
        meta["ImageConfig"] = config() if image == "default" else image
    return {
        "SchemaVersion": 2,
        "CreatedAt": "2026-12-31T00:00:00Z",
        "ArtifactName": name,
        "ArtifactType": "container_image",
        "Metadata": meta,
        "Results": [res],
        **more,
    }


def facts(doc: Any, **more: Any) -> rhacs_image.Facts:
    return rhacs_image.read(json.dumps(doc), "r.json", NOW, **more)


def check(p: Obj, *docs: Any, objects: Any = None, **more: Any) -> Obj:
    held = rhacs_run.read_policies([p])
    assert not held.refused, held.refused
    return rhacs_run.check(held, objects or [workload()], facts=[facts(d, **more) for d in docs], now=NOW)


def word(p: Obj, *docs: Any, **more: Any) -> str:
    s = check(p, *docs, **more)["summary"]
    return "violated" if s["violated"] else "undetermined" if s["undetermined"] else "passed"


def deploy(**criteria: Any) -> Obj:
    return policy("p", {k.replace("_", " "): v for k, v in criteria.items()}, stage="DEPLOY")


FIXABLE = policy("p", {"Fixed By": ".*", "Severity": ">= IMPORTANT"}, stage="DEPLOY")


def test_a_fixable_important_hole_is_a_violation_and_names_the_worst_first() -> None:
    got = check(FIXABLE, trivy(hole(FixedVersion="3.1"), hole("CVE-2026-2", FixedVersion="3.1", Severity="CRITICAL")))
    [row] = got["results"]
    assert row["result"] == "violated" and "CVE-2026-2" in row["matched"][0] and "CVE-2026-1" in row["matched"][1]


def test_both_criteria_have_to_meet_in_one_hole() -> None:
    assert (
        word(FIXABLE, trivy(hole(FixedVersion=""), hole("CVE-2026-2", FixedVersion="3.1", Severity="LOW"))) == "passed"
    )


@pytest.mark.parametrize(
    ("doc", "said"),
    [
        (trivy(), "passed"),
        (trivy(packages=()), "passed"),  # It looked at the packages of the system and names none with a hole
        (trivy(Results=[]), "undetermined"),  # It knows the system and did not look at its packages
        (trivy(hole(FixedVersion="3.1", Severity="UNKNOWN")), "undetermined"),
        (trivy(hole(FixedVersion="3.1", Severity="UNKNOWN", CVSS={"nvd": {"V3Score": 9.8}})), "violated"),
        (trivy(hole(FixedVersion="3.1", Severity="UNKNOWN", CVSS={"nvd": {"V3Score": 3.1}})), "passed"),
    ],
)
def test_what_a_report_does_not_say_is_no_pass(doc: Obj, said: str) -> None:
    assert word(FIXABLE, doc) == said


def test_a_workload_without_a_report_of_its_image_is_not_determined() -> None:
    got = check(FIXABLE, trivy(name="redis:7"), objects=[workload()])
    assert got["summary"]["undetermined"] == 1 and got["images"]["withoutReport"] == ["docker.io/library/nginx:1.27"]
    assert got["images"]["reportsOfOtherImages"] == ["r.json"] and rhacs_run.exit_code(got) == 5


def test_a_digest_is_held_to_the_digest_and_not_to_the_tag() -> None:
    pinned = workload(containers=[{"name": "app", "image": "nginx:1.27@sha256:" + "b" * 64}])
    assert word(FIXABLE, trivy(hole(FixedVersion="3.1")), objects=[pinned]) == "undetermined"
    pinned = workload(containers=[{"name": "app", "image": f"nginx@{DIGEST}"}])
    assert word(FIXABLE, trivy(hole(FixedVersion="3.1")), objects=[pinned]) == "violated"


def test_an_older_report_of_the_same_image_still_counts() -> None:
    """A newer report can be made with a filter, and does not say so: what an older one found is not gone by it."""
    old = trivy(hole(FixedVersion="3.1"), CreatedAt="2026-01-01T00:00:00Z")
    assert word(FIXABLE, old, trivy()) == word(FIXABLE, trivy(), old) == "violated"
    new = trivy(hole(FixedVersion="3.1", Severity="LOW"))
    assert word(FIXABLE, old, new) == word(FIXABLE, new, old) == "passed"  # It knows the hole, and grades it lower


def test_two_scanners_that_rate_a_hole_differently_are_both_heard() -> None:
    grype = {
        "matches": [{
            "vulnerability": {"id": "CVE-2026-1", "severity": "Negligible",
                              "fix": {"versions": [], "state": "wont-fix"}},
            "artifact": {"name": "openssl", "version": "3.0", "type": "deb"},
        }],
        "source": {"type": "image", "target": {"userInput": "nginx:1.27", "repoDigests": [f"nginx@{DIGEST}"]}},
        "descriptor": {"name": "grype", "timestamp": "2027-01-01T00:00:00Z"},
    }  # fmt: skip
    first = trivy(hole(FixedVersion="3.1"))
    pinned = workload(containers=[{"name": "app", "image": f"nginx@{DIGEST}"}])
    assert word(FIXABLE, first, objects=[pinned]) == "violated"
    assert word(FIXABLE, first, grype, objects=[pinned]) == word(FIXABLE, grype, first, objects=[pinned]) == "violated"


def test_reports_of_two_images_with_one_tag_settle_nothing() -> None:
    """One tag for two kinds of machine: the clean one says nothing of the other."""
    other = trivy(hole(FixedVersion="3.1"), CreatedAt="2026-01-01T00:00:00Z")
    other["Metadata"]["RepoDigests"] = ["nginx@sha256:" + "c" * 64]
    assert word(FIXABLE, other, trivy()) == word(FIXABLE, trivy(), other) == "undetermined"
    user = policy("p", {"Image User": "root"}, stage="DEPLOY")
    assert word(user, trivy()) == "violated" and word(user, trivy(), other) == "undetermined"
    pinned = workload(containers=[{"name": "app", "image": f"nginx@{DIGEST}"}])
    assert word(FIXABLE, other, trivy(), objects=[pinned]) == "passed"


def test_an_advisory_without_its_cve_does_not_pass_for_another_hole() -> None:
    log4j = policy("p", {"CVE": "CVE-2021-44228"}, stage="DEPLOY")
    assert word(log4j, trivy(hole("GHSA-jfh8-c2jp-5v3q"))) == "undetermined"
    assert word(log4j, trivy(hole("CVE-2021-44229"))) == "passed"
    by_name = policy("p", {"CVE": "GHSA-jfh8.*"}, stage="DEPLOY")
    assert word(by_name, trivy(hole("GHSA-jfh8-c2jp-5v3q"))) == "violated"
    [row] = check(FIXABLE, trivy(hole("GHSA-jfh8-c2jp-5v3q", FixedVersion="3.1")))["results"]
    assert row["result"] == "violated" and "CVE=GHSA-jfh8-c2jp-5v3q" in row["matched"][0]
    assert "Unseen" not in json.dumps(row)


def test_an_image_part_and_a_workload_part_have_to_be_the_same_container() -> None:
    p = policy("p", {"Privileged Container": "true", "Fixed By": ".*"}, stage="DEPLOY")
    boxes = [
        {"name": "a", "image": "nginx:1.27"},
        {"name": "b", "image": "redis:7", "securityContext": {"privileged": True}},
    ]
    bad, good = trivy(hole(FixedVersion="3.1")), trivy(name="redis:7")
    good["Metadata"]["RepoDigests"] = []
    assert word(p, bad, good, objects=[workload(containers=boxes)]) == "passed"
    assert word(p, bad, objects=[workload(containers=boxes)]) == "undetermined"  # nobody scanned the privileged one
    boxes[0]["securityContext"] = {"privileged": True}
    assert word(p, bad, good, objects=[workload(containers=boxes)]) == "violated"


@pytest.mark.parametrize(
    ("criterion", "value", "image", "said"),
    [
        ("Image User", "0|root", config(), "violated"),
        ("Image User", "0|root", config(user="1000"), "passed"),
        ("Image Age", "90", config(), "passed"),
        ("Image Age", "30", config(), "violated"),
        ("Image Age", "31", config(), "passed"),  # 31 days to the second are not more than 31
        ("Image Age", "30", config(created="0001-01-01T00:00:00Z"), "undetermined"),
        ("Required Image Label", "owner=.+", config(), "violated"),
        ("Required Image Label", "owner=.+", config(labels={"owner": "a"}), "passed"),
        ("Disallowed Image Label", "debug=.*", config(labels={"debug": "1"}), "violated"),
        ("Image User", "0|root", None, "undetermined"),
        ("Image OS", "debian:12", config(), "violated"),
        ("Image Scan Age", "30", config(), "passed"),
        ("Unscanned Image", "true", config(), "passed"),
        ("Image Component", "openssl=3.*", config(), "violated"),
        ("Image Component", "curl=", config(), "passed"),
    ],
)
def test_the_criteria_on_the_image_itself(criterion: str, value: str, image: Any, said: str) -> None:
    assert word(policy("p", {criterion: value}, stage="DEPLOY"), trivy(image=image)) == said


def test_packages_that_are_not_listed_are_not_known_to_be_missing() -> None:
    p = policy("p", {"Image Component": "curl="}, stage="DEPLOY")
    got = check(p, trivy(hole(), packages=()))
    assert "--list-all-pkgs" in got["results"][0]["missing"][0]


def test_a_signature_is_only_known_from_central() -> None:
    who = "io.stackrox.signatureintegration.12a37a37-760e-4388-9e79-d62726c075b2"
    p = policy("p", {"Image Signature Verified By": who}, stage="DEPLOY")
    assert word(p, trivy()) == "undetermined"

    def central(**more: Any) -> Obj:
        return {
            "id": DIGEST,
            "name": {"fullName": "docker.io/library/nginx:1.27"},
            "metadata": {"v1": {"user": "root"}},
            "scan": {"components": [{"name": "a", "version": "1"}]},
            **more,
        }

    def verified(name: str, status: str = "VERIFIED") -> Obj:
        return {"results": [{"verifierId": who, "status": status, "verifiedImageReferences": [name]}]}

    assert word(p, central()) == "violated"
    assert word(p, central(signatureVerificationData=verified("docker.io/library/nginx:1.27"))) == "passed"
    assert word(p, central(signatureVerificationData=verified("docker.io/library/nginx:1.26"))) == "violated"
    bad = verified("docker.io/library/nginx:1.27", "FAILED_VERIFICATION")
    assert word(p, central(signatureVerificationData=bad)) == "violated"


def test_a_signed_image_passes_in_a_build_and_is_not_kept_out_by_its_digest() -> None:
    who = "io.stackrox.signatureintegration." + "-".join("a" * n for n in (8, 4, 4, 4, 12))
    name = "docker.io/library/nginx:1.27"
    signed = {"results": [{"verifierId": who, "status": "VERIFIED", "verifiedImageReferences": [name]}]}
    for data, violated in ((signed, 0), ({"results": []}, 1)):
        f = facts(central(signatureVerificationData=data))
        held = rhacs_run.read_policies([policy("p", {"Image Signature Verified By": who}, stage="BUILD")])
        assert rhacs_run.images(held, [f], NOW)["summary"]["violated"] == violated
        raw = policy("p", {"Image Signature Verified By": who}, stage="DEPLOY")
        done, left = rhacs_enforce.compile_all([eng.read_policy(raw)], facts=[f])
        assert (len(done), "none of the images" in str(left)) == ((1, False) if violated else (0, True))


def test_a_hole_that_central_deferred_is_none_for_its_policies() -> None:
    def central(**vuln: Any) -> Obj:
        return {
            "id": DIGEST,
            "name": {"fullName": "docker.io/library/nginx:1.27"},
            "scan": {
                "components": [
                    {
                        "name": "a",
                        "version": "1",
                        "vulns": [
                            {
                                "cve": "CVE-2026-1",
                                "severity": "IMPORTANT_VULNERABILITY_SEVERITY",
                                "fixedBy": "2",
                                **vuln,
                            }
                        ],
                    }
                ]
            },
        }

    assert word(FIXABLE, central()) == "violated"
    assert word(FIXABLE, central(state="DEFERRED")) == word(FIXABLE, central(suppressed=True)) == "passed"


@pytest.mark.parametrize("aside", [{"state": "DEFERRED"}, {"suppressed": True}])
def test_the_days_of_a_hole_are_counted_also_when_it_was_put_aside(aside: Obj) -> None:
    """StackRox's engine says so (``ForDays`` has no ``wrapForVulnMgmt``), whatever one would expect."""
    old = central({"cve": "CVE-2026-1", "cvss": 9.8, "publishedOn": "2026-01-01T00:00:00Z", **aside})
    days = policy("p", {"Days Since CVE Was Published": "30"}, stage="DEPLOY")
    assert word(days, old) == "violated"
    both = policy("p", {"Days Since CVE Was Published": "30", "CVSS": ">= 7"}, stage="DEPLOY")
    assert word(both, old) == "passed"


def test_grype_gives_epss_known_exploits_and_the_configuration() -> None:
    grype = {
        "matches": [
            {
                "vulnerability": {
                    "id": "GHSA-1",
                    "severity": "High",
                    "fix": {"versions": ["2"], "state": "fixed"},
                    "epss": [{"cve": "CVE-2026-0001", "epss": 0.91}],
                    "knownExploited": [{"cve": "x"}],
                },
                "relatedVulnerabilities": [{"id": "CVE-2026-0001", "namespace": "nvd:cpe"}],
                "artifact": {"name": "a", "version": "1", "type": "npm"},
            }
        ],
        "source": {
            "type": "image",
            "target": {
                "userInput": "nginx:1.27",
                "tags": ["nginx:1.27"],
                "config": base64.b64encode(json.dumps(config()).encode()).decode(),
            },
        },
        "distro": {"name": "debian", "version": "12"},
        "descriptor": {"name": "grype", "timestamp": "2026-12-31T00:00:00Z"},
    }
    for criterion, value, said in (
        ("EPSS", ">= 90", "violated"),
        ("EPSS", "> 91", "passed"),
        ("CISA KEV", "true", "violated"),
        ("CVE", "CVE-2026-0001", "violated"),
        ("Image User", "root", "violated"),
        ("Image Component", "curl=", "undetermined"),
    ):
        assert word(policy("p", {criterion: value}, stage="DEPLOY"), grype) == said, criterion


def test_a_report_without_epss_or_exploits_says_neither() -> None:
    doc = trivy(hole())
    assert word(policy("p", {"EPSS": ">= 1"}, stage="DEPLOY"), doc) == "undetermined"
    assert word(policy("p", {"CISA KEV": "true"}, stage="DEPLOY"), doc) == "undetermined"


def test_a_list_of_packages_is_no_scan() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "container", "name": "nginx:1.27"}},
        "components": [{"type": "library", "name": "curl", "version": "8", "purl": "pkg:deb/debian/curl@8"}],
    }
    assert word(FIXABLE, sbom) == "undetermined"
    assert word(policy("p", {"Image Component": "curl="}, stage="DEPLOY"), sbom) == "violated"
    assert word(policy("p", {"Image Component": "wget="}, stage="DEPLOY"), sbom) == "passed"


# -- what BuildKit writes otherwise


UPDATE = policy("p", {"Dockerfile Line": r"RUN=(/bin/sh -c)?\s*apt-get update\s*"}, stage="DEPLOY")
SSH = policy("p", {"Dockerfile Line": r"EXPOSE=(22/tcp|\s+22/tcp)"}, stage="DEPLOY")


@pytest.mark.parametrize(
    ("p", "old", "new"),
    [
        (UPDATE, "/bin/sh -c apt-get update", "RUN /bin/sh -c apt-get update # buildkit"),
        (UPDATE, "/bin/sh -c apt-get update", "RUN |1 A=b /bin/sh -c apt-get update # buildkit"),
        (SSH, "/bin/sh -c #(nop)  EXPOSE 22/tcp", "EXPOSE map[22/tcp:{}]"),
        (SSH, "/bin/sh -c #(nop)  EXPOSE 22/tcp", "EXPOSE map[22/tcp:{} 80/tcp:{}]"),
    ],
)
def test_a_line_that_buildkit_writes_otherwise_is_missed_by_central_and_named(p: Obj, old: str, new: str) -> None:
    assert word(p, trivy(image=config(lines=[old]))) == "violated"
    got = check(p, trivy(image=config(lines=[new])))
    assert got["summary"]["violated"] == 0 and got["summary"]["centralMisses"] == 1 and got["summary"]["passed"] == 0
    assert rhacs_run.exit_code(got) == 1 and "Central misses" in rhacs_run.text(got)
    got = check(p, trivy(image=config(lines=["RUN /bin/sh -c make # buildkit", "EXPOSE map[80/tcp:{}]"])))
    assert got["centralMisses"] == [] and rhacs_run.exit_code(got) == 0


def test_a_secret_in_a_line_is_not_printed() -> None:
    p = policy("p", {"Dockerfile Line": "RUN=.*"}, stage="DEPLOY")
    got = check(p, trivy(image=config(lines=["/bin/sh -c curl -u me:hunter2hunter2 https://x"])))
    assert "hunter2" not in json.dumps(got) and "hunter2" not in rhacs_run.text(got)


# -- layers of the base image


def test_layers_that_a_policy_leaves_out_need_the_base_image() -> None:
    p = policy("p", {"Fixed By": ".*"}, stage="DEPLOY", evaluationFilter={"skipImageLayers": "SKIP_BASE"})
    assert word(p, trivy(hole(FixedVersion="3.1"))) == "undetermined" and word(p, trivy()) == "passed"

    def central(layer: int) -> Obj:
        return {
            "id": DIGEST,
            "name": {"fullName": "docker.io/library/nginx:1.27"},
            "baseImageInfo": [{"maxLayerIndex": 2}],
            "metadata": {"v1": {"layers": [{"instruction": "RUN", "value": "x"}]}},
            "scan": {
                "components": [
                    {"name": "a", "version": "1", "layerIndex": layer, "vulns": [{"cve": "CVE-2026-1", "fixedBy": "2"}]}
                ]
            },
        }

    assert word(p, central(2)) == "passed" and word(p, central(3)) == "violated"
    p["evaluationFilter"] = {"skipImageLayers": "SKIP_APP"}
    assert word(p, central(2)) == "violated" and word(p, central(3)) == "passed"


# -- the image alone, as roxctl image check


def test_the_build_policies_are_asked_about_the_image_alone(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "r.json").write_text(json.dumps(trivy(hole(FixedVersion="3.1"))), encoding="utf-8")
    assert cli.main(["rhacs", "image", "-r", str(tmp_path / "r.json"), "--format", "json"]) == 1
    got = json.loads(capsys.readouterr().out)
    names = {r["policy"]: r for r in got["results"] if r["result"] == "violated"}
    assert (
        "Fixable Severity at least Important" in names
        and "Docker CIS 4.1: Ensure That a User for the Container Has Been Created" in names
    )
    assert got["summary"]["images"] == 1


def test_a_report_of_something_else_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "r.json").write_text(json.dumps({**trivy(), "ArtifactType": "filesystem"}), encoding="utf-8")
    assert cli.main(["rhacs", "image", "-r", str(tmp_path / "r.json")]) == 2
    (tmp_path / "r.json").write_text("{", encoding="utf-8")
    assert cli.main(["rhacs", "image", "-r", str(tmp_path / "r.json")]) == 2
    assert "Traceback" not in capsys.readouterr().err


# -- unseen parts in the engine


def test_an_unseen_part_satisfies_nothing_and_rules_nothing_out() -> None:
    p = eng.read_policy(policy("p", {"CVE": "CVE-1", "Severity": ">= IMPORTANT"}, stage="DEPLOY"))
    vuln = {"Cve": "CVE-1", "Severity": eng.Unseen("x"), "Cvss": 1.0, "Suppressed": False, "State": 0}
    image = {
        "Id": "",
        "Scan": {"Components": [{"ComponentAndVersion": {"ComponentAndVersion": "a\t1"}, "Vulns": [vuln]}]},
    }
    o = {"Containers": [{"Name": "c", "Image": image}]}
    a = eng.decide(p, o)
    assert a.word == eng.UNKNOWN and a.missing == ["Severity: x"]
    vuln["Cve"] = "CVE-2"
    assert eng.decide(p, o).word == eng.NO


def test_path_patterns_are_held_to_the_library() -> None:
    told = json.loads(
        (Path(__file__).parent / "data" / "rhacs" / "doublestar_answers.json").read_text(encoding="utf-8")
    )
    count = {"yes": 0, "no": 0, "refused": 0, "open": 0}
    for pattern, name, valid, hit in told:
        try:
            doublestar.compiled(pattern)
        except doublestar.BadPattern:
            assert not valid, pattern
            count["refused"] += 1
            continue
        assert valid, pattern
        try:
            assert doublestar.match(pattern, name) is hit, (pattern, name)
            count["yes" if hit else "no"] += 1
        except doublestar.TooMany:
            count["open"] += 1
    assert count["yes"] > 100 and count["no"] > 500 and count["refused"] > 20 and count["open"] < 40


def central(component: Any = None, **more: Any) -> Obj:
    part = {"name": "a", "version": "1", "vulns": [component]} if component else {"name": "a", "version": "1"}
    return {
        "id": DIGEST,
        "name": {"fullName": "docker.io/library/nginx:1.27"},
        "metadata": {"v1": {"user": "root", "layers": [{"instruction": "RUN", "value": "x"}] * 3}},
        "scan": {"components": [part], "operatingSystem": "debian:12"},
        **more,
    }


@pytest.mark.parametrize(
    ("more", "criterion", "value", "said"),
    [
        ({"cvss": "9.8"}, "CVSS", ">= 7", "violated"),
        ({"cvss": 9.8}, "CVSS", ">= 7", "violated"),
        ({"cvss": {"v3": 9.8}}, "CVSS", ">= 7", "undetermined"),
        ({"cvss": "high"}, "CVSS", ">= 7", "undetermined"),
        ({}, "CVSS", ">= 7", "passed"),
        ({"severity": "4"}, "Severity", "CRITICAL", "violated"),
        ({"severity": 4}, "Severity", "CRITICAL", "violated"),
        ({"severity": "WORST"}, "Severity", "CRITICAL", "undetermined"),
        ({"severity": 4, "state": 1}, "Severity", "CRITICAL", "passed"),
        ({"severity": 4, "state": "0"}, "Severity", "CRITICAL", "violated"),
        ({"severity": 4, "state": "ODD"}, "Severity", "CRITICAL", "undetermined"),
    ],
)
def test_a_number_of_centrals_that_is_none_is_no_zero(more: Obj, criterion: str, value: str, said: str) -> None:
    p = policy("p", {criterion: value}, stage="DEPLOY")
    assert word(p, central({"cve": "CVE-2026-1", **more})) == said


@pytest.mark.parametrize("vulns", [{"0": {"cve": "CVE-2026-1"}}, ["CVE-2026-1"], "CVE-2026-1"])
def test_a_list_of_holes_in_another_form_is_no_empty_list(vulns: Any) -> None:
    doc = central()
    doc["scan"]["components"][0]["vulns"] = vulns
    assert word(FIXABLE, doc) == "undetermined"
    doc["scan"]["components"][0] = {"name": "a", "version": "1", "vulns": None, "vulnerabilities": [{"cve": "x"}]}
    assert word(FIXABLE, doc) == "undetermined"
    doc["scan"]["components"] = ["openssl"]
    assert word(FIXABLE, doc) == "undetermined"
    del doc["scan"]["components"]  # Nothing is in it, which is what an empty list is without
    assert word(FIXABLE, doc) == "passed"


@pytest.mark.parametrize("note", ["PARTIAL_SCAN_DATA", 2, "OS_CVES_UNAVAILABLE"])
def test_a_scan_that_central_says_is_partial_is_no_pass(note: Any) -> None:
    doc = central()
    doc["scan"]["notes"] = [note]
    assert word(FIXABLE, central()) == "passed" and word(FIXABLE, doc) == "undetermined"
    doc["scan"]["notes"] = ["UNSET"]
    assert word(FIXABLE, doc) == "passed"


def test_an_image_that_central_has_not_scanned() -> None:
    never = policy("p", {"Unscanned Image": "true"}, stage="DEPLOY")
    for doc in (central(scan=None), {k: v for k, v in central().items() if k != "scan"}):
        assert word(never, doc) == "violated" and word(FIXABLE, doc) == "undetermined"
    assert word(never, central()) == "passed"


@pytest.mark.parametrize("base", [{"maxLayerIndex": "0"}, {"maxLayerIndex": 0, "maxHistoryIndex": "1"}])
@pytest.mark.parametrize("meta", [{}, {"metadata": None}])
def test_the_layers_of_the_base_image_are_left_out_whatever_form_they_have(base: Obj, meta: Obj) -> None:
    p = policy("p", {"CVE": "CVE-2026-1"}, stage="DEPLOY")
    p["evaluationFilter"] = {"skipImageLayers": "SKIP_BASE"}
    for layer, said in (("0", "passed"), (0, "passed"), ("1", "violated"), (1, "violated")):
        doc = central({"cve": "CVE-2026-1"}, baseImageInfo=[base], **meta)
        doc["scan"]["components"][0]["layerIndex"] = layer
        assert word(p, doc) == said
    assert word(p, central({"cve": "CVE-2026-1"}, baseImageInfo=[{"maxLayerIndex": "x"}])) == "undetermined"


def test_a_build_is_held_to_no_policy_that_excludes_its_image() -> None:
    p = policy("p", {"Fixed By": ".*"}, stage="BUILD")
    doc = trivy(hole(FixedVersion="3.1"))

    def counted(**exclusion: Any) -> Obj:
        held = rhacs_run.read_policies([{**p, "exclusions": [{"name": "x", **exclusion}]}])
        got: Obj = rhacs_run.images(held, [facts(doc)], NOW)["summary"]
        return got

    assert counted(image={"name": "docker.io/library/ng"})["excluded"] == 1
    assert counted(image={"name": "library/nginx"})["violated"] == 1
    assert counted(image={"name": "docker.io/"}, expiration="2026-01-01T00:00:00Z")["violated"] == 1
    # StackRox does not hold a workload to it
    at_deploy = {**policy("p", {"Fixed By": ".*"}, stage="DEPLOY"), "exclusions": [{"image": {"name": "docker.io/"}}]}
    assert word(at_deploy, doc) == "violated"

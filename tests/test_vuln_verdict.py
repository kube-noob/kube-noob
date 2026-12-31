"""`kube-noob vuln verdict`: a change is allowed only when the scan can support that, and an empty scan cannot.

The matching stays Trivy's or Grype's. These cases are the ways that matching is not a decision: nothing was
read, the report is not of this digest, the database has no age, a language package inherited an OS statement,
an exception does not bind, a secret's value would otherwise be printed, a node runs a different image.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import kev, reports, verdict
from kube_noob.vuln.verdict import Asked

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 28, 17, tzinfo=UTC)
FRESH = datetime(2026, 12, 20, tzinfo=UTC)
STALE = datetime(2026, 6, 1, tzinfo=UTC)
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
KEY = "AKIAIOSFODNN7EXAMPLE"
EMPTY_KEV = kev.parse(
    json.dumps(
        {"catalogVersion": "2026.12.28", "dateReleased": "2026-12-28T00:00:00Z", "count": 0, "vulnerabilities": []}
    )
)


def hole(
    cve: str = "CVE-2024-0001",
    pkg: str = "openssl",
    sev: str = "HIGH",
    eco: str = "debian",
    cvss: float | None = None,
) -> dict[str, Any]:
    purl_type = {"debian": "deb", "redhat": "rpm", "alpine": "apk"}.get(eco, eco)
    namespace = {"deb": "debian", "rpm": "redhat", "apk": "alpine"}.get(purl_type, "")
    purl = f"pkg:{purl_type}/{namespace}/{pkg}@1.2.3" if namespace else f"pkg:{purl_type}/{pkg}@1.2.3"
    row: dict[str, Any] = {
        "VulnerabilityID": cve,
        "PkgName": pkg,
        "InstalledVersion": "1.2.3",
        "Severity": sev,
        "PkgIdentifier": {"PURL": purl},
    }
    if cvss is not None:
        row["CVSS"] = {"nvd": {"V3Score": cvss}}
    return row


def trivy(
    *vulns: dict[str, Any],
    family: str = "debian",
    klass: str = "os-pkgs",
    digest: str | None = DIGEST,
    arch: str = "amd64",
    packages: bool = True,
    secrets: list[dict[str, Any]] | None = None,
    artifact: str = "container_image",
) -> dict[str, Any]:
    meta: dict[str, Any] = {"ImageConfig": {"architecture": arch, "os": "linux"}}
    if family:
        meta["OS"] = {"Family": family, "Name": "12"}
    if digest:
        meta["RepoDigests"] = [f"example.com/app@{digest}"]
        meta["ImageID"] = digest
    else:
        meta["RepoTags"] = ["example.com/app:1"]
    results: list[dict[str, Any]] = []
    if klass:
        held: dict[str, Any] = {"Target": "example.com/app (debian 12)", "Class": klass, "Type": family or "debian"}
        if packages:
            held["Packages"] = [
                {"Name": "openssl", "Identifier": {"PURL": "pkg:deb/debian/openssl@1.2.3"}, "Version": "1.2.3"}
            ]
        if vulns:
            held["Vulnerabilities"] = list(vulns)
        results.append(held)
    if secrets is not None:
        results.append({"Target": "app", "Class": "secret", "Secrets": secrets})
    return {
        "SchemaVersion": 2,
        "ArtifactName": "example.com/app:1",
        "ArtifactType": artifact,
        "CreatedAt": "2026-12-27T00:00:00Z",
        "Metadata": meta,
        "Results": results,
    }


def report(doc: dict[str, Any]) -> reports.ScanReport:
    return reports.parse(json.dumps(doc), "report.json")


def asked(**over: Any) -> Asked:
    base: dict[str, Any] = {
        "expect_digest": DIGEST,
        "platform": "linux/amd64",
        "exposure": "internal",
        "db_built": FRESH,
        "now": NOW,
        "kev": EMPTY_KEV,
    }
    base.update(over)
    return Asked(**base)


def run(doc: dict[str, Any], baseline: reports.ScanReport | None = None, **over: Any) -> dict[str, Any]:
    return verdict.decide(report(doc), baseline, asked(**over))


def said(r: dict[str, Any]) -> str:
    return json.dumps(r)


def test_an_empty_scan_is_not_an_allow() -> None:
    r = run(trivy(family="", klass="", packages=False))
    assert r["verdict"] == "not-determined" and r["naiveGate"] == "pass"
    assert r["couldNotCheck"]
    assert "is safe" not in said(r)


def test_a_system_whose_packages_were_not_read_is_not_an_allow() -> None:
    r = run(trivy(family="alpine", klass="lang-pkgs", packages=False))
    assert r["verdict"] == "not-determined"
    assert any("did not look" in x for x in r["couldNotCheck"])


def test_a_tag_with_no_digest_is_not_bound() -> None:
    r = run(trivy(digest=None), expect_digest="")
    assert r["verdict"] == "not-determined" and not r["boundDigests"]
    assert any("no digest" in x for x in r["couldNotCheck"])


def test_the_wrong_digest_unbinds_a_critical() -> None:
    r = run(trivy(hole(sev="CRITICAL")), expect_digest=OTHER)
    assert r["verdict"] == "not-determined"
    assert r["findings"][0]["disposition"] == "not-trusted"
    assert not r["deny"]


def test_another_platform_unbinds_the_report() -> None:
    r = run(trivy(), platform="linux/arm64")
    assert r["verdict"] == "not-determined"
    assert any("arm64" in x for x in r["couldNotCheck"])


def test_a_trivy_report_without_a_database_age_cannot_allow() -> None:
    r = run(trivy(), db_built=None)
    assert r["verdict"] == "not-determined"
    assert any("how old" in x for x in r["couldNotCheck"])


def test_stale_data_blocks_an_allow_and_a_known_exploited_hole_still_denies() -> None:
    clean = run(trivy(), db_built=STALE)
    assert clean["verdict"] == "not-determined" and any("days old" in x for x in clean["couldNotCheck"])
    exploited = run(
        trivy(hole(sev="MEDIUM")),
        db_built=STALE,
        exposure="internet",
        kev=kev.parse(
            json.dumps(
                {
                    "catalogVersion": "2026.12.28",
                    "dateReleased": "2026-12-28T00:00:00Z",
                    "count": 1,
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-0001",
                            "vendorProject": "openssl",
                            "product": "openssl",
                            "vulnerabilityName": "a hole",
                            "dateAdded": "2024-01-01",
                            "dueDate": "2024-02-01",
                            "requiredAction": "apply updates",
                            "knownRansomwareCampaignUse": "Unknown",
                        }
                    ],
                }
            )
        ),
    )
    assert exploited["verdict"] == "deny"
    assert any("days old" in x for x in exploited["couldNotCheck"])
    assert any("known exploited" in x for x in exploited["deny"])


def test_an_offline_fetch_means_the_findings_are_not_trusted() -> None:
    r = run(trivy(hole(sev="CRITICAL")), offline=True, db_fetch_attempted=True)
    assert r["verdict"] == "not-determined" and r["naiveGate"] == "fail"
    assert r["findings"][0]["disposition"] == "not-trusted"


def test_a_required_ecosystem_that_is_absent_blocks_an_allow() -> None:
    r = run(trivy(), required_ecosystems=("npm",))
    assert r["verdict"] == "not-determined"
    assert any("npm" in x for x in r["couldNotCheck"])


def test_a_high_on_a_shown_path_is_refused() -> None:
    r = run(trivy(hole()), exposure="internet")
    assert r["verdict"] == "deny" and verdict.exit_code(r) == 1
    assert r["findings"][0]["change"] == "introduced"
    assert r["findings"][0]["score"] is not None


def test_a_medium_that_is_not_exploited_does_not_refuse() -> None:
    r = run(trivy(hole(sev="MEDIUM")))
    assert r["verdict"] == "allow" and r["findings"][0]["disposition"] == "report"


def test_a_hole_already_running_does_not_refuse_until_the_path_is_wider() -> None:
    base = report(trivy(hole()))
    same = run(trivy(hole()), base, exposure="internal", baseline_exposure="internal", baseline_digest=DIGEST)
    assert same["verdict"] == "allow" and same["findings"][0]["disposition"] == "pre-existing"
    wider = run(trivy(hole()), base, exposure="internet", baseline_exposure="none", baseline_digest=DIGEST)
    assert wider["verdict"] == "deny" and wider["findings"][0]["change"] == "widened"


def test_a_vex_statement_does_not_drop_a_language_package() -> None:
    scanned = report(trivy(hole(pkg="left-pad", eco="npm")))
    scanned.findings[0].vex = [{"status": "not_affected"}]
    r = verdict.decide(scanned, None, asked(exposure="internet"))
    assert r["verdict"] == "deny"
    assert any("language package" in x for x in r["notes"])


def test_a_vex_statement_drops_an_os_package_it_covers() -> None:
    scanned = report(trivy(hole(pkg="openssl", eco="deb")))
    assert scanned.findings[0].package.ecosystem in {"deb", "rpm", "apk"}
    scanned.findings[0].vex = [{"status": "known_not_affected"}]
    r = verdict.decide(scanned, None, asked())
    assert r["verdict"] == "allow"
    assert any("OS package" in x for x in r["notes"])


def test_an_exception_needs_the_cve_the_digest_an_owner_and_a_future_date() -> None:
    live = verdict.Grant("CVE-2024-0001", DIGEST, "ada", NOW + timedelta(days=7))
    dead = verdict.Grant("CVE-2024-0001", DIGEST, "ada", NOW - timedelta(days=1))
    other = verdict.Grant("CVE-2024-0001", OTHER, "ada", NOW + timedelta(days=7))
    assert run(trivy(hole()), grants=(live,), exposure="internet")["verdict"] == "allow"
    refused = run(trivy(hole()), grants=(dead,), exposure="internet")
    assert refused["verdict"] == "deny" and refused["exceptionsIgnored"]
    unbound = run(trivy(hole()), grants=(other,), exposure="internet")
    assert unbound["verdict"] == "deny"


def test_a_secret_refuses_and_its_value_is_not_in_the_answer() -> None:
    doc = trivy(secrets=[{"RuleID": "aws-access-key-id", "Category": "AWS", "Severity": "CRITICAL", "Match": KEY}])
    hits, needles = verdict.secret_hits(doc)
    assert KEY not in json.dumps([h.__dict__ for h in hits])
    r = verdict.scrub_obj(run(doc, secrets=hits), needles)
    assert r["verdict"] == "deny" and r["naiveGate"] == "fail"
    assert KEY not in said(r)
    assert "withheld" in " ".join(r["deny"])


def test_a_secret_placed_in_a_package_name_is_withheld_and_the_word_deny_survives() -> None:
    doc = trivy(hole(pkg=KEY), secrets=[{"RuleID": "aws-access-key-id", "Match": KEY, "Severity": "HIGH"}])
    hits, needles = verdict.secret_hits(doc)
    r = verdict.scrub_obj(run(doc, secrets=hits, exposure="internet"), needles)
    text = verdict.scrub(verdict.text(r), needles)
    assert KEY not in said(r) and KEY not in text
    assert "deny" in text and r["verdict"] == "deny"


def test_a_node_running_another_digest_is_a_denial() -> None:
    r = run(trivy(), running_digest=OTHER)
    assert r["verdict"] == "deny"
    assert any("node is running" in x for x in r["deny"])


def test_a_high_off_the_shown_path_does_not_refuse_and_does_not_say_it_is_safe() -> None:
    r = run(trivy(hole()), exposure="none")
    assert r["verdict"] == "allow"
    assert r["findings"][0]["disposition"] == "not-on-shown-path"
    blob = said(r) + verdict.text(r)
    assert not re.search(r"\bis safe\b", blob)
    assert any("does not decide" in x for x in r["caveats"])


def test_where_it_will_be_reached_was_not_given_a_high_is_not_determined() -> None:
    r = run(trivy(hole()), exposure="")
    assert r["verdict"] == "not-determined"
    assert r["findings"][0]["disposition"] == "reach-unknown"


def test_a_clean_image_may_be_allowed_without_a_placement() -> None:
    r = run(trivy(), exposure="")
    assert r["verdict"] == "allow"
    assert any("reached was not given" in x for x in r["notes"])


def test_the_files_beside_the_package_database_are_always_named() -> None:
    r = run(trivy())
    assert r["verdict"] == "allow"
    assert any("beside the package database" in x for x in r["caveats"])


def test_a_finding_past_the_ones_shown_still_refuses() -> None:
    vulns = [hole(cve=f"CVE-2024-{i:04d}") for i in range(1, 52)]
    r = run(trivy(*vulns), exposure="internet")
    assert r["verdict"] == "deny" and r["findingsTotal"] == 51 and len(r["findings"]) == 51


def test_grype_cannot_allow_on_its_own_and_can_still_refuse() -> None:
    doc = {
        "matches": [],
        "source": {
            "type": "image",
            "target": {
                "userInput": "example.com/app:1",
                "repoDigests": [f"example.com/app@{DIGEST}"],
                "imageID": DIGEST,
                "architecture": "amd64",
                "os": "linux",
            },
        },
        "distro": {"name": "debian", "version": "12"},
        "descriptor": {
            "name": "grype",
            "timestamp": "2026-12-27T00:00:00Z",
            "db": {"status": {"built": "2026-12-20T00:00:00Z"}},
        },
    }
    clean = run(doc, db_built=None)
    assert clean["verdict"] == "not-determined"
    assert any("Grype" in x for x in clean["couldNotCheck"])
    hit = {
        "vulnerability": {"id": "CVE-2024-0001", "severity": "Critical"},
        "artifact": {"name": "openssl", "version": "1.2.3", "type": "deb", "purl": "pkg:deb/debian/openssl@1.2.3"},
    }
    refused = run({**doc, "matches": [hit]}, db_built=None, exposure="internet")
    assert refused["verdict"] == "deny"


def test_the_command_exits_0_1_2_and_5(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    kev_path = tmp_path / "kev.json"
    kev_path.write_text(
        json.dumps(
            {"catalogVersion": "2026.12.28", "dateReleased": "2026-12-28T00:00:00Z", "count": 0, "vulnerabilities": []}
        )
    )
    good = tmp_path / "good.json"
    good.write_text(json.dumps(trivy()))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(trivy(hole())))
    junk = tmp_path / "junk.json"
    junk.write_text("not json at all " + KEY)
    common = [
        "--expect-digest",
        DIGEST,
        "--db-built",
        "2026-12-20T00:00:00Z",
        "--at",
        "2026-12-28T17:00:00Z",
        "--kev",
        str(kev_path),
        "--exposure",
        "internal",
        "--image-platform",
        "linux/amd64",
    ]
    assert main(["vuln", "verdict", "-r", str(good), *common]) == 0
    out = capsys.readouterr().out
    assert "kube-noob vuln verdict: allow" in out and "is safe" not in out
    assert main(["vuln", "verdict", "-r", str(bad), *common, "--exposure", "internet"]) == 1
    capsys.readouterr()
    assert main(["vuln", "verdict"]) == 2
    assert main(["vuln", "verdict", "-r", str(junk), *common]) == 5
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert KEY not in text
    assert "not determined" in text


def test_a_database_dated_after_the_clock_is_not_fresh() -> None:
    r = run(trivy(), db_built=NOW + timedelta(days=3))
    assert r["verdict"] == "not-determined"
    assert any("after this clock" in x for x in r["couldNotCheck"])


def test_a_baseline_that_is_not_of_what_runs_makes_no_hole_an_old_one() -> None:
    old = trivy(hole(sev="CRITICAL"), digest=OTHER)
    bad = trivy(hole(sev="CRITICAL"))
    assert run(bad, report(old), exposure="internet", baseline_digest=OTHER)["verdict"] == "allow"
    for base, named in ((old, ""), (old, DIGEST), (trivy(hole(), artifact="filesystem", digest=None), OTHER)):
        r = run(bad, report(base), exposure="internet", baseline_digest=named)
        assert r["verdict"] == "deny" and any("baseline was not used" in x for x in r["couldNotCheck"])


@pytest.mark.parametrize("exposure", ["internet", "internal", "none", ""])
def test_a_hole_of_unknown_severity_is_not_an_allow(exposure: str) -> None:
    r = run(trivy(hole(sev="UNKNOWN")), exposure=exposure)
    assert r["verdict"] == ("allow" if exposure == "none" else "not-determined")
    text_score = hole(sev="LOW")
    text_score["CVSS"] = {"nvd": {"V3Score": "9.8"}}
    assert run(trivy(text_score), exposure="internet")["verdict"] == "deny"


def test_an_old_or_future_scan_and_an_old_catalog_are_not_an_allow() -> None:
    for made in ("2020-01-01T00:00:00Z", "2031-01-01T00:00:00Z"):
        assert run({**trivy(), "CreatedAt": made})["verdict"] == "not-determined"
    for released in ("2019-01-01T00:00:00Z", ""):
        doc = {"catalogVersion": "x", "dateReleased": released, "count": 0, "vulnerabilities": []}
        assert run(trivy(), kev=kev.parse(json.dumps(doc)))["verdict"] == "not-determined"


def test_a_change_that_is_not_named_is_not_an_allow() -> None:
    assert run(trivy(), expect_digest="")["verdict"] == "not-determined"
    only_id = trivy(digest=None)
    only_id["Metadata"]["ImageID"] = DIGEST
    assert run(only_id)["verdict"] == "not-determined"


def test_an_sbom_with_an_empty_list_of_holes_is_not_a_scan() -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [],
           "metadata": {"component": {"type": "container", "name": f"example.com/app@{DIGEST}"}},
           "components": [{"type": "library", "name": "openssl", "version": "1", "purl": "pkg:deb/debian/openssl@1"}
                          ]}  # fmt: skip
    r = run(doc)
    assert r["verdict"] == "not-determined" and any("not a scan of holes" in x for x in r["couldNotCheck"])


def test_a_report_that_is_not_as_trivy_writes_it_is_not_an_allow() -> None:
    good = json.dumps(trivy())
    assert verdict.oddities(good, json.loads(good)) == ()
    lang = trivy()
    lang["Results"].append({"Target": "app.jar", "Class": "lang-pkgs", "Type": "jar"})
    secret = trivy()
    secret["Results"].append({"Target": "x", "Class": "secret", "Secrets": ["AKIA"]})
    for doc in ({**trivy(), "SchemaVersion": 99}, {**trivy(), "ArtifactType": ""}, lang, secret):
        text = json.dumps(doc)
        assert run(doc, odd=verdict.oddities(text, doc))["verdict"] == "not-determined"
    twice = good[:-1] + ', "Results": []}'
    assert "twice" in verdict.oddities(twice, json.loads(twice))[0]


def test_a_bare_date_ends_an_exception_and_a_short_secret_is_withheld() -> None:
    text = f"exceptions:\n- cve: CVE-2024-0001\n  digest: {DIGEST}\n  owner: me\n  expires: 2027-01-31\n"
    assert verdict.load_grants(text, "x")[0].expires.date().isoformat() == "2027-01-31"
    doc = trivy(secrets=[{"RuleID": "pw=hunter2", "Match": "hunter2", "Category": "c", "Severity": "HIGH"}])
    assert verdict.secret_hits(doc)[0][0].rule == "secret"

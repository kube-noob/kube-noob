"""One memory for every scanner's findings (G733). The rule under test: silence is not a fix."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import random
from pathlib import Path
from typing import Any

import pytest

from kube_noob import findings, findings_page, findings_read
from kube_noob.audit.exceptions import ExceptionsError
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
DAY0 = dt.datetime(2027, 1, 1, 12, tzinfo=dt.UTC)


def day(n: int) -> dt.datetime:
    return DAY0 + dt.timedelta(days=n)


def z(n: int) -> str:
    return day(n).strftime("%Y-%m-%dT%H:%M:%SZ")


def trivy(image: str, *cves: str, at: int = 0, system: str | None = "debian", fix: str = "", **more: Any) -> str:
    vulns = [
        {"VulnerabilityID": c, "PkgName": "openssl", "InstalledVersion": "3.0.1", "Severity": "HIGH"}
        | ({"FixedVersion": fix} if fix else {})
        for c in cves
    ]
    return json.dumps(
        {
            "SchemaVersion": 2, "CreatedAt": z(at), "ArtifactName": image, "ArtifactType": "container_image",
            "Metadata": {"OS": {"Family": system, "Name": "12"} if system else {}, "RepoTags": [image]},
            "Results": [{"Target": image, "Class": "os-pkgs", "Type": system or "", "Vulnerabilities": vulns}],
        }
        | more
    )  # fmt: skip


def grype(image: str, *cves: str, at: int = 0) -> str:
    return json.dumps(
        {
            "matches": [
                {
                    "vulnerability": {"id": c, "severity": "Critical", "fix": {"versions": [], "state": "not-fixed"}},
                    "relatedVulnerabilities": [],
                    "artifact": {
                        "name": "openssl",
                        "version": "3.0.1",
                        "type": "deb",
                        "purl": "pkg:deb/debian/openssl@3.0.1",
                    },
                }
                for c in cves
            ],
            "distro": {"name": "debian", "version": "12"},
            "source": {"type": "image", "target": {"userInput": image, "tags": [image], "repoDigests": []}},
            "descriptor": {"name": "grype", "version": "0.121.0", "timestamp": z(at)},
        }
    )


def sarif(
    *hits: tuple[str, str], rules: tuple[str, ...] = (), at: int | None = None, ok: bool | None = True, **more: Any
) -> str:
    run: Obj = {
        "tool": {"driver": {"name": "Checker", "rules": [{"id": r} for r in rules]}},
        "results": [
            {
                "ruleId": r, "level": "error", "message": {"text": "x"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f}, "region": {"startLine": 7}}}],
            }
            for r, f in hits
        ],
    }  # fmt: skip
    if ok is not None:
        run["invocations"] = [{"executionSuccessful": ok} | ({"endTimeUtc": z(at)} if at is not None else {})]
    return json.dumps({"version": "2.1.0", "runs": [run | more]})


def polr(*rows: tuple[str, str, str], kind: str = "Deployment") -> str:
    """(policy, object, result)"""
    items = [
        {
            "apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
            "metadata": {"name": f"r{i}", "namespace": "shop"},
            "scope": {"kind": kind, "namespace": "shop", "name": on},
            "results": [{"policy": p, "rule": "r", "result": res, "severity": "high", "source": "kyverno"}],
        }
        for i, (p, on, res) in enumerate(rows)
    ]  # fmt: skip
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


class Memory:
    def __init__(self, path: Path) -> None:
        self.path = path / "findings.json"
        self.n = 0

    def run(self, *texts: str, at: int | None = None, complete: bool = False, accept: str = "", **how: Any) -> Obj:
        now = day(self.n if at is None else at)
        self.n += 1
        store = findings.Store.load(self.path)
        looks = [x for t in texts for x in findings_read.read(t, "report")]
        run = findings.update(store, looks, now, complete)
        store.save(self.path)
        entries = findings.accepted(accept, now.date()) if accept else []
        return findings.report(store, run, now, entries=entries, **how)


@pytest.fixture
def memory(tmp_path: Path) -> Memory:
    return Memory(tmp_path)


def states(r: Obj) -> dict[str, str]:
    return {x["id"]: x["state"] for x in r["findings"]}


def changes(r: Obj) -> dict[str, str]:
    return {x["id"]: x["change"] for x in r["findings"] if x["change"]}


def one(r: Obj) -> Obj:
    assert len(r["findings"]) == 1, r["findings"]
    row: Obj = r["findings"][0]
    return row


# -- what is new, fixed and back --------------------------------------------------------------------------------------


def test_new_then_still_there_then_fixed_then_back(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    assert changes(memory.run(trivy(web, "CVE-2026-0001", at=0))) == {"CVE-2026-0001": "new"}
    assert changes(memory.run(trivy(web, "CVE-2026-0001", at=1))) == {}
    gone = memory.run(trivy(web, at=2))
    assert (one(gone)["state"], one(gone)["change"], one(gone)["closed"], one(gone)["days"]) == (
        "fixed",
        "closed",
        z(2),
        2,
    )
    back = one(memory.run(trivy(web, "CVE-2026-0001", at=3)))
    assert (back["state"], back["change"], back["timesBack"], back["firstSeen"]) == ("open", "back", 1, z(0))


def test_the_same_report_again_changes_nothing(memory: Memory) -> None:
    web = trivy("r.example/shop/web:1", "CVE-2026-0001")
    memory.run(web)
    before = memory.path.read_text()
    assert changes(memory.run(web, at=0)) == {}
    assert memory.path.read_text() == before


def test_the_day_a_fix_came_is_kept(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    memory.run(trivy(web, "CVE-2026-0001", at=0))
    memory.run(trivy(web, "CVE-2026-0001", at=1, fix="3.0.2"))
    row = one(memory.run(trivy(web, "CVE-2026-0001", at=2, fix="3.0.2")))
    assert (row["fix"], row["fixSince"]) == ("3.0.2", z(1))


# -- silence is not a fix ---------------------------------------------------------------------------------------------


def test_another_scanner_that_does_not_list_it_closes_nothing(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    memory.run(trivy(web, "CVE-2026-0001", at=0))
    row = one(memory.run(grype(web, at=1)))
    assert (row["state"], row["tools"]) == ("open", ["trivy"])
    assert row["notLookedAt"] is True


def test_it_is_open_until_the_last_scanner_no_longer_has_it(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    first = one(memory.run(trivy(web, "CVE-2026-0001", at=0), grype(web, "CVE-2026-0001", at=0)))
    assert (first["tools"], first["severity"]) == (["grype", "trivy"], "critical")
    half = one(memory.run(grype(web, at=1)))
    assert (half["state"], half["tools"], half["severity"]) == ("open", ["trivy"], "high")
    assert one(memory.run(trivy(web, at=2)))["state"] == "fixed"


@pytest.mark.parametrize(
    "silent",
    [
        trivy("r.example/shop/web:1", at=1, system=None),
        trivy("r.example/shop/web:1", at=1, system="haiku"),
        trivy("r.example/shop/web:1", at=1, Results=[]),
        trivy("r.example/shop/web:1", at=1, Results=[{"Class": "os-pkgs", "Vulnerabilities": [{"nothing": 1}]}]),
    ],
    ids=["no system", "a system without advisories", "no package read", "an entry that cannot be read"],
)
def test_a_scan_that_could_not_see_it_closes_nothing(memory: Memory, silent: str) -> None:
    memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=0))
    r = memory.run(silent, fail_on="never")
    assert one(r)["state"] == "open"
    assert r["closedNothing"]
    assert findings.exit_code(r) == 5


def test_a_finding_the_scanner_was_told_to_ignore_is_not_fixed(memory: Memory) -> None:
    ignored = {"Type": "vulnerability", "Status": "ignored", "Source": ".trivyignore"}
    vuln = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "openssl", "InstalledVersion": "3.0.1", "Severity": "HIGH"}
    hidden = [{"Class": "os-pkgs", "Type": "debian", "ExperimentalModifiedFindings": [{**ignored, "Finding": vuln}]}]
    memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=0))
    row = one(memory.run(trivy("r.example/shop/web:1", at=1, Results=hidden)))
    assert row["state"] == "open"
    assert "leaves it out" in row["unsure"][0]
    # and in a new build of it
    row = one(memory.run(trivy("r.example/shop/web:2", at=2, Results=hidden)))
    assert (row["state"], row["in"]) == ("open", ["2"])


def test_a_report_older_than_the_last_one_is_not_read(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    memory.run(trivy(web, "CVE-2026-0001", at=5), at=5)
    r = memory.run(trivy(web, at=1), at=6)
    assert one(r)["state"] == "open"
    assert "before the last one" in r["notRead"][0]["why"]


def test_a_report_from_a_day_to_come_is_not_read(memory: Memory) -> None:
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=900), at=0)
    assert not r["findings"]
    assert "has not been yet" in r["notRead"][0]["why"]


# -- which image ------------------------------------------------------------------------------------------------------


def test_a_new_build_takes_the_place_of_the_only_one(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", "CVE-2026-0002", at=0))
    r = memory.run(trivy("r.example/shop/web:2", "CVE-2026-0002", at=1))
    assert states(r) == {"CVE-2026-0001": "fixed", "CVE-2026-0002": "open"}
    assert [x["in"] for x in r["findings"] if x["state"] == "open"] == [["2"]]


def test_one_of_several_tags_says_nothing_of_the_others(memory: Memory) -> None:
    memory.run(
        trivy("r.example/shop/web:1", "CVE-2026-0001", at=0), trivy("r.example/shop/web:2", "CVE-2026-0001", at=0)
    )
    row = one(memory.run(trivy("r.example/shop/web:2", at=1)))
    assert (row["state"], row["in"]) == ("open", ["1"])
    assert one(memory.run(trivy("r.example/shop/web:1", at=2)))["state"] == "fixed"


def test_a_scan_that_saw_nothing_does_not_take_the_place_of_a_build(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=0))
    row = one(memory.run(trivy("r.example/shop/web:2", at=1, system=None)))
    assert (row["state"], row["in"]) == ("open", ["1"])


def test_another_repository_is_another_finding(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=0))
    r = memory.run(trivy("r.example/shop/api:1", at=1))
    assert one(r)["state"] == "open"


def test_complete_says_what_is_gone_and_not_that_it_was_fixed(memory: Memory) -> None:
    memory.run(
        trivy("r.example/shop/web:1", "CVE-2026-0001", at=0), trivy("r.example/shop/api:1", "CVE-2026-0002", at=0)
    )
    r = memory.run(trivy("r.example/shop/api:1", "CVE-2026-0002", at=1), complete=True)
    assert states(r) == {"CVE-2026-0001": "gone", "CVE-2026-0002": "open"}


def test_complete_with_a_report_that_is_not_whole_takes_nothing_for_gone(memory: Memory) -> None:
    memory.run(
        trivy("r.example/shop/web:1", "CVE-2026-0001", at=0), trivy("r.example/shop/api:1", "CVE-2026-0002", at=0)
    )
    r = memory.run(trivy("r.example/shop/api:1", at=1, system=None), complete=True)
    assert set(states(r).values()) == {"open"}


# -- SARIF ------------------------------------------------------------------------------------------------------------


def test_sarif_is_known_by_rule_and_file_and_not_by_line(memory: Memory) -> None:
    memory.run(sarif(("R1", "./a.yaml"), ("R1", "b.yaml"), rules=("R1", "R2"), at=0))
    r = memory.run(sarif(("R1", "a.yaml"), rules=("R1", "R2"), at=1).replace('"startLine": 7', '"startLine": 99'))
    assert {x["on"]: x["state"] for x in r["findings"]} == {"a.yaml": "open", "b.yaml": "fixed"}


@pytest.mark.parametrize(
    "silent",
    [
        sarif(ok=None),
        sarif(ok=False, rules=("R1", "R2")),
        sarif(rules=("R1", "R2"), results=None),
        sarif(
            rules=("R1",),
            invocations=[{"executionSuccessful": True, "toolExecutionNotifications": [{"level": "error"}]}],
        ),
        sarif(rules=("R2", "R3")),
    ],
    ids=["empty without a word", "a failed run", "no results at all", "errors of the run", "the rule is not asked"],
)
def test_a_sarif_run_that_could_not_say_closes_nothing(memory: Memory, silent: str) -> None:
    memory.run(sarif(("R1", "a.yaml"), rules=("R1", "R2")))
    row = one(memory.run(silent))
    assert row["state"] == "open"


def test_a_tool_that_lists_a_rule_or_two_without_a_result_does_not_list_all(memory: Memory) -> None:
    """Kubescape names a control it could not place in the file, and no control that passed."""
    memory.run(sarif(("R1", "a.yaml"), ("R2", "a.yaml"), ("R3", "a.yaml"), rules=("R1", "R2", "R3", "odd")))
    r = memory.run(sarif(("R2", "a.yaml"), ("R3", "a.yaml"), rules=("R2", "R3", "odd")))
    assert states(r) == {"R1": "fixed", "R2": "open", "R3": "open"}


def test_a_sarif_run_that_ended_well_closes(memory: Memory) -> None:
    memory.run(sarif(("R1", "a.yaml"), rules=("R1", "R2")))
    assert one(memory.run(sarif(rules=("R1", "R2"))))["state"] == "fixed"


def test_a_suppressed_result_is_not_new_and_does_not_close(memory: Memory) -> None:
    hit = sarif(("R1", "a.yaml"))
    hidden = hit.replace('"level": "error"', '"level": "error", "suppressions": [{"kind": "external"}]')
    asked = hit.replace(
        '"level": "error"', '"level": "error", "suppressions": [{"kind": "external", "status": "rejected"}]'
    )
    assert not memory.run(hidden)["findings"]
    assert one(memory.run(asked))["state"] == "open"
    assert one(memory.run(hidden))["state"] == "open"


def test_two_runs_of_one_tool_are_told_apart_by_name(memory: Memory) -> None:
    def read(text: str, name: str) -> list[findings_read.Look]:
        return findings_read.read(text, "out.sarif", name)

    store = findings.Store()
    findings.update(store, read(sarif(("R1", "a.yaml")), "web") + read(sarif(("R1", "a.yaml")), "api"), day(0))
    findings.update(store, read(sarif(), "web"), day(1))
    assert {k.scope: v.state for k, v in store.kept.items()} == {"web": "fixed", "api": "open"}


# -- PolicyReports and alerts -----------------------------------------------------------------------------------------


def test_a_policy_report_closes_only_what_it_says_passed(memory: Memory) -> None:
    memory.run(polr(("p1", "web", "fail"), ("p2", "web", "fail"), ("p3", "web", "fail"), ("p4", "web", "warn")))
    r = memory.run(polr(("p1", "web", "pass"), ("p2", "web", "skip"), ("p3", "web", "error")))
    assert states(r) == {"p1/r": "fixed", "p2/r": "open", "p3/r": "open", "p4/r": "open"}
    why = {x["id"]: x.get("unsure") for x in r["findings"]}
    assert "skipped" in why["p2/r"][0]
    assert "could not say" in why["p3/r"][0]


def test_every_kind_of_policy_of_kyverno_is_kyvernos(memory: Memory) -> None:
    newer = polr(("p", "web", "fail")).replace('"source": "kyverno"', '"source": "KyvernoValidatingPolicy"')
    assert one(memory.run(newer))["tools"] == ["kyverno"]


def test_the_next_pod_of_a_deployment_is_the_same_thing(memory: Memory) -> None:
    memory.run(polr(("p", "web-7d9f8c6b5d-x2x4z", "fail"), kind="Pod"))
    both = memory.run(polr(("p", "web-7d9f8c6b5d-x2x4z", "fail"), ("p", "web-6c5b4d7f8f-bbbbb", "pass"), kind="Pod"))
    assert one(both)["state"] == "open"
    assert one(memory.run(polr(("p", "web-6c5b4d7f8f-bbbbb", "pass"), kind="Pod")))["state"] == "fixed"


@pytest.mark.parametrize("name", ["web", "web-0", "nginx-proxy", "my-app-tools", "web-7d9f8c6b5d-aaaaa", "db-12345"])
def test_a_name_that_kubernetes_did_not_make_up_is_kept(name: str) -> None:
    assert findings_read.workload("Pod", name) == ("Pod", name)


def test_an_error_of_a_policy_is_no_finding_and_no_pass(memory: Memory) -> None:
    r = memory.run(polr(("p", "web", "error")))
    assert not r["findings"]
    assert findings.exit_code(r) == 5


def alert(policy: str, on: str, state: str = "ACTIVE") -> Obj:
    return {
        "id": "x", "state": state, "policy": {"name": policy, "severity": "CRITICAL_SEVERITY"},
        "commonEntityInfo": {"clusterName": "prod", "namespace": "shop", "resourceType": "DEPLOYMENT"},
        "deployment": {"name": on, "deploymentType": "StatefulSet"},
    }  # fmt: skip


def test_rhacs_alerts_close_when_central_says_resolved(memory: Memory) -> None:
    r = memory.run(json.dumps({"alerts": [alert("A", "db"), alert("B", "db"), alert("C", "db", "ATTEMPTED")]}))
    assert {(x["id"], x["on"], x["severity"]) for x in r["findings"]} == {
        ("A", "StatefulSet/shop/db", "critical"),
        ("B", "StatefulSet/shop/db", "critical"),
    }
    assert r["notes"] == ["1 attempt that RHACS stopped left nothing to fix"]
    r = memory.run(json.dumps({"alerts": [alert("A", "db", "RESOLVED")]}))
    assert states(r) == {"A": "fixed", "B": "open"}


# -- what is accepted -------------------------------------------------------------------------------------------------


def accept(**entry: Any) -> str:
    base = {
        "id": "A1", "finding": "CVE-2026-0001", "on": "r.example/shop/web", "as": "risk-accepted", "owner": "team-web",
        "reason": "not reachable from outside", "expires": "2027-06-30",
    } | entry  # fmt: skip
    doc = {
        "apiVersion": "kube-noob.io/v1",
        "kind": "AcceptedFindings",
        "accepted": [{k: v for k, v in base.items() if v != ""}],
    }
    return json.dumps(doc)


def test_one_finding_is_accepted_in_one_place(memory: Memory) -> None:
    r = memory.run(
        trivy("r.example/shop/web:1", "CVE-2026-0001", "CVE-2026-0002"),
        trivy("r.example/shop/api:1", "CVE-2026-0001"),
        accept=accept(),
    )
    assert [(x["id"], x["on"]) for x in r["findings"] if "accepted" in x] == [("CVE-2026-0001", "r.example/shop/web")]
    assert (r["counts"]["open"], r["counts"]["accepted"], r["failing"]) == (2, 1, 2)


def test_an_acceptance_ends_on_its_day_and_when_a_fix_is_there(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    held = memory.run(trivy(web, "CVE-2026-0001", at=0), accept=accept(untilFix=True))
    assert held["counts"]["accepted"] == 1
    fixed = memory.run(trivy(web, "CVE-2026-0001", at=1, fix="3.0.2"), accept=accept(untilFix=True))
    assert "there is a fix" in one(fixed)["acceptanceEnded"]
    late = memory.run(trivy(web, "CVE-2026-0001", at=200), at=200, accept=accept())
    assert "ended on 2027-06-30" in one(late)["acceptanceEnded"]
    assert late["acceptance"]["wrong"][0]["status"] == "expired"


@pytest.mark.parametrize(
    "entry",
    [
        {"on": "*"}, {"on": "r.example/*"}, {"on": "Deployment/*"}, {"on": "web*"}, {"on": "r.example/shop/w?b"},
        {"finding": "CVE-*"}, {"owner": ""}, {"reason": "why not"}, {"expires": "2029-01-01"}, {"expires": ""},
        {"namespace": "shop"}, {"as": "whatever"},
    ],
    ids=str,
)  # fmt: skip
def test_an_entry_that_is_wrong_covers_nothing_and_is_told(memory: Memory, entry: Obj) -> None:
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001"), accept=accept(**entry), fail_on="never")
    assert r["counts"]["accepted"] == 0
    assert r["acceptance"]["wrong"][0]["status"] == "refused"
    assert findings.exit_code(r) == 1


@pytest.mark.parametrize(
    "entry", [{"on": "r.example/shop/*"}, {"on": "*", "as": "false-positive", "package": "openssl"}], ids=str
)
def test_an_entry_can_be_as_wide_as_a_folder_or_one_package(memory: Memory, entry: Obj) -> None:
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001"), accept=accept(**entry))
    assert r["counts"]["accepted"] == 1


@pytest.mark.parametrize("word", ["exceptions", "Accepted", "acceptd"])
def test_a_misspelled_word_on_top_is_refused(word: str) -> None:
    with pytest.raises(ExceptionsError, match="unknown field"):
        findings.accepted(accept().replace('"accepted"', f'"{word}"'), DAY0.date())


def test_an_acceptance_that_nothing_needs_is_named(memory: Memory) -> None:
    r = memory.run(trivy("r.example/shop/web:1"), accept=accept())
    assert r["acceptance"]["unused"] == ["A1"]


# -- the verdict ------------------------------------------------------------------------------------------------------


def test_only_new_lets_what_was_there_pass(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    assert findings.exit_code(memory.run(trivy(web, "CVE-2026-0001", at=0), only_new=True)) == 1
    assert findings.exit_code(memory.run(trivy(web, "CVE-2026-0001", at=1), only_new=True)) == 0
    assert findings.exit_code(memory.run(trivy(web, "CVE-2026-0001", at=2))) == 1


def test_a_severity_nobody_gave_is_not_a_low_one(memory: Memory) -> None:
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001").replace('"HIGH"', '"UNKNOWN"'), fail_on="critical")
    assert one(r)["severity"] == "unknown"
    assert r["failing"] == 1


def test_late_is_from_the_first_day_it_was_seen(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    within = findings.days(["high=7"])
    assert not one(memory.run(trivy(web, "CVE-2026-0001", at=0), within=within, at=0))["late"]
    r = memory.run(trivy(web, "CVE-2026-0001", at=8), within=within, fail_on="never", at=8)
    assert (one(r)["late"], one(r)["due"], findings.exit_code(r)) == (True, z(7), 1)


@pytest.mark.parametrize("given", ["high", "high=", "high=-1", "grave=3", "high=٣"])
def test_within_is_a_severity_and_days(given: str) -> None:
    with pytest.raises(ConfigError, match="--within"):
        findings.days([given])


# -- the file ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("body", ["", "{}", "[]", '{"kube-noob findings": 2}', "not json", '{"kube-noob findings": 1}'])
def test_a_memory_that_cannot_be_read_is_not_begun_again(tmp_path: Path, body: str) -> None:
    path = tmp_path / "f.json"
    path.write_text(body)
    with pytest.raises(ConfigError, match="is not replaced"):
        findings.Store.load(path)
    assert path.read_text() == body


def test_the_file_reads_back_as_it_was(memory: Memory) -> None:
    memory.run(
        trivy("r.example/shop/web:1", "CVE-2026-0001", fix="3.0.2"), polr(("p", "web", "fail")), sarif(("R", "a"))
    )
    text = memory.path.read_text()
    assert findings.Store.load(memory.path).dump() == text
    assert sum("CVE-2026-0001" in line for line in text.splitlines()) == 1


def test_a_report_that_is_none_is_refused() -> None:
    for text in ("{}", "kind: Pod\napiVersion: v1\n", "hello", '{"version": "2.1.0", "runs": []}', ""):
        with pytest.raises(ConfigError):
            findings_read.read(text, "f")


def test_an_sbom_is_no_scan() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": "a", "version": "1"}],
    }
    with pytest.raises(ConfigError, match="list of packages"):
        findings_read.read(json.dumps(sbom), "f")


# -- the page and the table -------------------------------------------------------------------------------------------


def test_the_table_has_a_row_for_every_finding_and_no_formula(memory: Memory) -> None:
    r = memory.run(sarif(("=1+1", "<b>a.yaml</b>"), ("R2", "b.yaml")), accept=accept(finding="R2", on="b.yaml"))
    rows = list(csv.DictReader(io.StringIO(findings_page.table(r))))
    assert {(x["state"], x["id"]) for x in rows} == {("open", "'=1+1"), ("accepted", "R2")}
    made = findings_page.html(r, "1")
    assert "<b>a.yaml</b>" not in made
    assert "&lt;b&gt;a.yaml" in made


# -- what a red team broke -------------------------------------------------------------------------------------------


def part(kind: str, cve: str | None, name: str = "log4j-core") -> Obj:
    hit = {"VulnerabilityID": cve, "PkgName": name, "InstalledVersion": "2.14", "Severity": "CRITICAL"}
    return {"Class": kind, "Type": "debian" if kind == "os-pkgs" else "jar", "Vulnerabilities": [hit] if cve else []}


def test_a_report_without_a_part_for_a_class_does_not_close_what_is_in_it(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    both = [part("os-pkgs", "CVE-2026-0001", "openssl"), part("lang-pkgs", "CVE-2021-44228")]
    memory.run(trivy(web, at=0, Results=both))
    only_os = trivy("r.example/shop/web:2", at=1, Results=[part("os-pkgs", None)])
    r = memory.run(only_os, fail_on="never")
    assert states(r) == {"CVE-2026-0001": "fixed", "CVE-2021-44228": "open"}
    assert findings.exit_code(r) == 5
    assert [x["in"] for x in r["findings"] if x["state"] == "open"] == [["2"]]
    assert "--unfiltered" in next(x["unsure"][0] for x in r["findings"] if x["state"] == "open")
    store = findings.Store.load(memory.path)
    findings.update(store, findings_read.read(only_os, "r"), day(2), unfiltered=True)
    assert {k.id: v.state for k, v in store.kept.items()}["CVE-2021-44228"] == "fixed"


def arm(text: str) -> str:
    doc = json.loads(text)
    doc["Metadata"]["ImageConfig"] = {"architecture": "arm64", "os": "linux"}
    return json.dumps(doc)


def test_an_image_for_another_processor_does_not_take_the_place_of_one(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    memory.run(trivy(web, "CVE-2026-0001", at=0))
    assert one(memory.run(arm(trivy(web, at=1))))["state"] == "open"
    both = memory.run(arm(trivy("r.example/shop/web:2", "CVE-2026-0001", at=2)))
    assert one(both)["in"] == ["1", "2 (linux/arm64)"]


@pytest.mark.parametrize("when", [None, "2026-11-01 10:00:00 PST"])
def test_a_scan_without_a_time_closes_nothing(memory: Memory, when: str | None) -> None:
    web = "r.example/shop/web:1"
    memory.run(trivy(web, "CVE-2026-0001", at=0))
    r = memory.run(trivy(web, CreatedAt=when))
    assert one(r)["state"] == "open"
    assert "when it was made" in r["closedNothing"][0]["why"]


def test_complete_with_a_report_that_was_not_read_takes_nothing_for_gone(memory: Memory) -> None:
    a, b = "r.example/shop/a:1", "r.example/shop/b:1"
    memory.run(trivy(a, "CVE-2026-0001", at=3), trivy(b, "CVE-2026-0002", at=3), at=3)
    r = memory.run(trivy(a, "CVE-2026-0001", at=1), trivy(b, "CVE-2026-0002", at=4), at=4, complete=True)
    assert set(states(r).values()) == {"open"}
    assert r["notes"]


def test_the_acceptance_of_the_documentation_works_as_it_is_written(memory: Memory) -> None:
    text = (Path(__file__).resolve().parent.parent / "docs/use-cases.md").read_text()
    shown = text[text.index("apiVersion: kube-noob.io/v1\nkind: AcceptedFindings") :].split("```")[0]
    (entry,) = findings.accepted(shown, dt.date(2027, 1, 2))
    assert (entry.status, entry.entry and entry.entry.on) == ("active", "registry.example.com/shop/*")


def test_a_key_that_is_given_twice_is_refused() -> None:
    text = accept().replace('"finding": "CVE-2026-0001"', '"finding": "CVE-2026-0009", "finding": "CVE-2026-0001"')
    with pytest.raises(ExceptionsError, match="given twice"):
        findings.accepted(text, DAY0.date())


@pytest.mark.parametrize("kind", ["notApplicable", "informational"])
def test_a_rule_that_did_not_apply_has_not_passed(memory: Memory, kind: str) -> None:
    hit = sarif(("R1", "a.yaml"))
    memory.run(hit)
    row = one(memory.run(hit.replace('"level": "error"', f'"level": "none", "kind": "{kind}"')))
    assert row["state"] == "open"
    assert one(memory.run(hit.replace('"level": "error"', '"level": "none", "kind": "pass"')))["state"] == "fixed"


def test_a_name_does_not_make_one_image_another() -> None:
    web = trivy("r.example/shop/web:1")
    assert findings_read.read(web, "f", "shop/web")[0].scope == "r.example/shop/web"
    with pytest.raises(ConfigError, match="was given the name"):
        findings_read.read(web, "f", "prod")
    nameless = json.loads(web) | {"ArtifactName": ""}
    nameless["Metadata"].pop("RepoTags")
    with pytest.raises(ConfigError, match="which image"):
        findings_read.read(json.dumps(nameless), "f")
    assert findings_read.read(json.dumps(nameless), "f", "r.example/shop/web:3")[0].ref == "3"


def test_an_old_alert_that_was_resolved_does_not_close_the_one_that_is_open(memory: Memory) -> None:
    now, old, later = alert("A", "db"), alert("A", "db", "RESOLVED"), alert("A", "db")
    old["id"], later["id"] = "last-year", "next"
    memory.run(json.dumps({"alerts": [now]}))
    assert one(memory.run(json.dumps({"alerts": [old]})))["state"] == "open"
    assert one(memory.run(json.dumps({"alerts": [later]})))["state"] == "open"
    assert one(memory.run(json.dumps({"alerts": [{**later, "state": "RESOLVED"}]})))["state"] == "fixed"


def ghsa(image: str, at: int, cve: str = "") -> str:
    doc = json.loads(grype(image, "GHSA-jfh8-c2jp-5v3q", at=at))
    if cve:
        doc["matches"][0]["relatedVulnerabilities"] = [{"id": cve}]
    return json.dumps(doc)


def test_an_advisory_that_gets_its_cve_is_the_same_finding(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    held = accept(finding="GHSA-jfh8-c2jp-5v3q")
    memory.run(ghsa(web, 0))
    r = memory.run(ghsa(web, 1, "CVE-2021-44228"), accept=held)
    row = one(r)
    assert (row["id"], row["firstSeen"], row["change"], row["aliases"]) == (
        "CVE-2021-44228", z(0), "", ["GHSA-jfh8-c2jp-5v3q"],
    )  # fmt: skip
    assert row["accepted"]["id"] == "A1"
    # and when the report that comes next no longer says it
    assert one(memory.run(ghsa(web, 2)))["id"] == "CVE-2021-44228"


def test_two_scanners_that_name_a_hole_differently_become_one(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    memory.run(ghsa(web, 0))
    assert len(memory.run(trivy(web, "CVE-2021-44228", at=1))["findings"]) == 2
    row = one(memory.run(ghsa(web, 2, "CVE-2021-44228")))
    assert (row["tools"], row["firstSeen"]) == (["grype", "trivy"], z(0))


def test_a_jar_is_one_package_to_both_scanners() -> None:
    purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14"
    t = json.loads(trivy("r.example/a/b:1", Results=[part("lang-pkgs", "CVE-2021-44228")]))
    t["Results"][0]["Vulnerabilities"][0] |= {
        "PkgName": "org.apache.logging.log4j:log4j-core", "PkgIdentifier": {"PURL": purl},
    }  # fmt: skip
    g = json.loads(grype("r.example/a/b:1", "CVE-2021-44228"))
    g["matches"][0]["artifact"] |= {"name": "log4j-core", "type": "java-archive", "purl": purl}
    keys = [{k for k, _ in findings_read.read(json.dumps(x), "f")[0].told} for x in (t, g)]
    assert keys[0] == keys[1]


def test_an_acceptance_can_be_for_one_cluster() -> None:
    store = findings.Store()
    text = polr(("p", "web", "fail"))
    looks = findings_read.read(text, "f", "dev") + findings_read.read(text, "f", "prod")
    run = findings.update(store, looks, day(0))
    entries = findings.accepted(accept(finding="p/r", on="Deployment/shop/web", scope="dev"), DAY0.date())
    r = findings.report(store, run, day(0), entries=entries)
    assert {x["scope"]: "accepted" in x for x in r["findings"]} == {"dev": True, "prod": False}


def test_an_acceptance_for_one_scanner_covers_what_it_tells_of(memory: Memory) -> None:
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001"), accept=accept(tool="trivy"))
    assert r["counts"]["accepted"] == 1
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001"), at=0, accept=accept(tool="grype"))
    assert r["counts"]["accepted"] == 0


def test_an_older_image_can_be_looked_at_after_a_newer_one(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/web:3", "CVE-2026-0003", at=5), at=5)
    r = memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=4), at=6)
    assert not r["notRead"]
    assert states(r) == {"CVE-2026-0003": "open", "CVE-2026-0001": "open"}


def test_an_image_nobody_looks_at_any_more_is_told(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/web:1", "CVE-2026-0001", at=0), trivy("r.example/shop/web:2", at=0))
    assert one(memory.run(trivy("r.example/shop/web:2", at=1)))["notLookedAt"] is True


def test_two_reports_of_one_image_are_read_in_their_order(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    memory.run(trivy(web, "CVE-2026-0001", at=0), at=0)
    assert one(memory.run(trivy(web, at=2), trivy(web, "CVE-2026-0001", at=1), at=2))["state"] == "fixed"


@pytest.mark.parametrize(
    ("kind", "before", "after"),
    [
        ("Pod", "fluentd-x7k2p", "fluentd-bbbbb"), ("Job", "backup-28391040", "backup-28391100"),
        ("Pod", "backup-28391040-x7k2p", "backup-28391100-zzzzz"), ("ReplicaSet", "web-7d9f8c6b5d", "web-6c5b4d7f8f"),
    ],
)  # fmt: skip
def test_what_a_controller_makes_again_is_the_same_thing(memory: Memory, kind: str, before: str, after: str) -> None:
    memory.run(polr(("p", before, "fail"), kind=kind))
    assert one(memory.run(polr(("p", after, "pass"), kind=kind)))["state"] == "fixed"


def test_a_report_that_is_never_whole_is_no_alarm_where_it_closes_nothing(memory: Memory) -> None:
    """CycloneDX says nothing of what its maker could not read. That matters when something is missing from it."""
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"timestamp": z(0), "component": {"type": "container", "name": "r.example/shop/web:1"}},
        "components": [{"type": "library", "name": "ws", "version": "1", "purl": "pkg:npm/ws@1", "bom-ref": "a"}],
        "vulnerabilities": [{"id": "CVE-2026-0001", "ratings": [{"severity": "high"}], "affects": [{"ref": "a"}]}],
    }  # fmt: skip
    assert findings.exit_code(memory.run(json.dumps(bom), fail_on="never")) == 0
    r = memory.run(
        json.dumps(bom | {"vulnerabilities": [{**bom["vulnerabilities"][0], "id": "CVE-2026-0002"}]}), fail_on="never"
    )  # type: ignore[index]
    assert states(r) == {"CVE-2026-0001": "open", "CVE-2026-0002": "open"}
    assert findings.exit_code(r) == 5


def test_what_somebody_else_saved_meanwhile_is_not_lost(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/a:1", "CVE-2026-0001"))
    mine, theirs = findings.Store.load(memory.path), findings.Store.load(memory.path)
    for store, image in ((theirs, "b"), (mine, "c")):
        findings.update(store, findings_read.read(trivy(f"r.example/shop/{image}:1", "CVE-2026-0001"), "f"), day(1))
    theirs.save(memory.path)
    with pytest.raises(ConfigError, match="somebody else"):
        mine.save(memory.path)
    assert len(findings.Store.load(memory.path).kept) == 2


def test_the_file_keeps_its_mode(memory: Memory) -> None:
    memory.run(trivy("r.example/shop/a:1"))
    memory.path.chmod(0o664)
    memory.run(trivy("r.example/shop/a:1", at=1))
    assert memory.path.stat().st_mode & 0o777 == 0o664


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("first", "2027-01-01T00:00:00"), ("first", "9999-01-01T00:00:00Z"), ("back", 1e400), ("back", -1),
        ("by", {}), ("by", {"trivy": {"refs": [1], "severity": "high", "at": z(0)}}), ("state", "ok"), ("closed", 5),
        ("by", {"trivy": {"refs": ["1"], "severity": "high"}}), ("key", ["a"]), ("severity", "x"), ("aliases", 5),
    ],
)  # fmt: skip
def test_a_file_that_somebody_edited_is_refused_and_kept(memory: Memory, field: str, value: Any) -> None:
    memory.run(trivy("r.example/shop/a:1", "CVE-2026-0001"))
    doc = json.loads(memory.path.read_text())
    doc["findings"][0][field] = value
    memory.path.write_text(text := json.dumps(doc))
    with pytest.raises(ConfigError, match="is not replaced"):
        findings.Store.load(memory.path)
    assert memory.path.read_text() == text


@pytest.mark.parametrize("out", ["--csv", "--html"])
@pytest.mark.parametrize("onto", ["s.json", "t.json", "a.yaml", "link", "twice"])
def test_nothing_is_written_over_what_is_read(tmp_path: Path, out: str, onto: str) -> None:
    from kube_noob.cli import main

    (tmp_path / "t.json").write_text(trivy("r.example/shop/web:1", at=-400))
    (tmp_path / "a.yaml").write_text(accept(finding="CVE-1", expires=str(dt.datetime.now(dt.UTC).date())))
    args = ["findings", "-s", str(tmp_path / "s.json"), "-r", str(tmp_path / "t.json")]
    assert main(args) == 0
    (tmp_path / "link").symlink_to(tmp_path / "s.json")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    more = [out, str(tmp_path / onto)]
    if onto == "twice":
        more = ["--csv", str(tmp_path / onto), "--html", str(tmp_path / onto)]
    assert main([*args, "--dry-run", "--accept", str(tmp_path / "a.yaml"), *more]) == 2
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_a_list_whose_items_are_none_and_bytes_that_are_no_text(tmp_path: Path) -> None:
    from kube_noob.cli import main

    with pytest.raises(ConfigError, match="items are no list"):
        findings_read.read('{"apiVersion": "v1", "kind": "List", "items": 1}', "f")
    (tmp_path / "b").write_bytes(b"\xff\xfe{}")
    assert main(["findings", "-s", str(tmp_path / "s"), "-r", str(tmp_path / "b")]) == 2


def several(image: str, at: int, *cves: str) -> str:
    doc = json.loads(grype(image, "ALAS-2026-7", at=at))
    doc["matches"][0]["relatedVulnerabilities"] = [{"id": c} for c in cves]
    return json.dumps(doc)


def test_two_cves_are_never_one_finding(memory: Memory) -> None:
    web, both = "r.example/shop/web:1", ("CVE-2026-0001", "CVE-2026-0002")
    memory.run(trivy(web, *both, at=0))
    r = memory.run(several(web, 1, *both), accept=accept(finding=both[0]))
    assert states(r) == dict.fromkeys(both, "open")
    assert [x["id"] for x in r["findings"] if "accepted" in x] == [both[0]]
    memory.run(several(web, 2))
    assert states(memory.run(trivy(web, both[1], at=3)))[both[1]] == "open"


def test_builds_that_follow_each_other_close_what_was_mended(memory: Memory) -> None:
    """One look that was not whole, or a second tag beside each build, must not keep a finding open for ever."""

    def web(tag: str) -> str:
        return f"r.example/shop/web:{tag}"

    memory.run(trivy(web("a"), "CVE-2026-0001", at=0))
    cut = part("os-pkgs", "CVE-2026-0002")
    cut["Vulnerabilities"].append({"what": "an entry that cannot be read"})
    both = {"CVE-2026-0001": "open", "CVE-2026-0002": "open"}
    assert states(memory.run(trivy(web("b"), at=1, Results=[cut]), fail_on="never")) == both
    assert states(memory.run(trivy(web("c"), at=2))) == dict.fromkeys(both, "fixed")


def test_a_tag_that_moves_beside_one_that_does_not(memory: Memory) -> None:
    def web(tag: str, *cves: str, at: int) -> str:
        return trivy(f"r.example/shop/web:{tag}", *cves, at=at)

    memory.run(web("1", "CVE-2026-0001", at=0), web("latest", "CVE-2026-0001", at=0))
    r = memory.run(web("2", at=1), web("latest", at=1))
    assert states(r) == {"CVE-2026-0001": "fixed"}


def test_an_alert_without_an_id_that_was_resolved_closes_nothing(memory: Memory) -> None:
    now, old = alert("A", "db"), alert("A", "db", "RESOLVED")
    now.pop("id"), old.pop("id")
    memory.run(json.dumps({"alerts": [now]}))
    assert one(memory.run(json.dumps({"alerts": [old]})))["state"] == "open"


def test_two_reports_of_one_moment_are_one_look(memory: Memory) -> None:
    web = "r.example/shop/web:1"
    full, none = trivy(web, "CVE-2026-0001", at=0), trivy(web, at=0)
    assert one(memory.run(full, none, at=0))["state"] == "open"
    assert one(memory.run(none, full, at=0))["state"] == "open"
    system = trivy(web, at=1, Results=[part("os-pkgs", None)])
    jars = trivy(web, at=1, Results=[part("lang-pkgs", None)])
    assert one(memory.run(system, jars, at=1))["state"] == "fixed"


@pytest.mark.parametrize(
    ("gaps", "unnamed", "system", "language"),
    [
        (["a program of no package: /a"], ["a program of no package: /a"], "fixed", "open"),
        (["a program of no package: /a", "not read: /b"], ["a program of no package: /a"], "open", "open"),
        (["not read: /b"], [], "open", "open"),
        (["a program of no package: /a"], None, "open", "open"),  # written by an older version
        ([], [], "fixed", "fixed"),
    ],
)
def test_a_file_that_nobody_knows_keeps_no_hole_of_the_system_open(
    memory: Memory, gaps: list[str], unnamed: list[str] | None, system: str, language: str
) -> None:
    """Nearly every image has one. Otherwise nothing that `vuln scan` told would ever be fixed."""

    def own(at: int, **more: Any) -> str:
        doc = json.loads(trivy("r.example/shop/web:1", at=at, **more))
        doc["KubeNoob"] = {"scanner": "kube-noob vuln scan", "notDetermined": gaps}
        if unnamed is not None:
            doc["KubeNoob"]["unnamed"] = unnamed
        return json.dumps(doc)

    full = [part("os-pkgs", "CVE-2026-0001"), part("lang-pkgs", "CVE-2026-0002")]
    memory.run(own(0, Results=full), fail_on="never")
    r = memory.run(own(1, Results=[part("os-pkgs", None), part("lang-pkgs", None)]), fail_on="never")
    assert states(r) == {"CVE-2026-0001": system, "CVE-2026-0002": language}


def test_the_holes_of_a_kernel_that_is_not_there_are_counted_and_left_out(memory: Memory) -> None:
    both = [part("os-pkgs", "CVE-2026-0001", "openssl"), part("os-pkgs", "CVE-2026-0002", "linux-libc-dev")]
    doc = json.loads(trivy("r.example/shop/web:1", at=0, Results=both))
    assert len(states(memory.run(json.dumps(doc), fail_on="never"))) == 2, "another scanner does not say what is in it"
    doc["KubeNoob"] = {"notDetermined": [], "kernelHeaders": ["linux-libc-dev"]}
    memory.path.unlink()
    r = memory.run(json.dumps(doc), fail_on="never")
    assert states(r) == {"CVE-2026-0001": "open"} and "1 hole of the Linux kernel" in " ".join(r["notes"])


# -- against a plain model --------------------------------------------------------------------------------------------


def test_any_order_of_scans_agrees_with_a_plain_model(tmp_path: Path) -> None:
    """Two scanners and two images, over many days, some scans blind: open is what the last whole look of any scanner
    still has."""
    rng = random.Random(733)
    for case in range(60):
        memory = Memory(tmp_path)
        memory.path = tmp_path / f"{case}.json"
        last: dict[tuple[str, str], set[str]] = {}
        for n in range(8):
            image = rng.choice(["r.example/a/x:1", "r.example/a/y:1"])
            which = rng.choice(["trivy", "grype"])
            cves = {c for c in ("CVE-2026-0001", "CVE-2026-0002") if rng.random() < 0.5}
            blind = which == "trivy" and rng.random() < 0.3
            if which == "grype":
                text = grype(image, *cves, at=n)
            else:
                text = trivy(image, *(() if blind else cves), at=n, system=None if blind else "debian")
            if not blind:
                last[which, image] = cves
            r = memory.run(text)
            want = {(i.rpartition(":")[0], c) for (_, i), held in last.items() for c in held}
            assert {(x["on"], x["id"]) for x in r["findings"] if x["state"] == "open"} == want, (case, n)


# -- the command ------------------------------------------------------------------------------------------------------


def test_the_command_keeps_shows_and_writes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main

    scan, store = tmp_path / "t.json", tmp_path / "s.json"
    scan.write_text(trivy("r.example/shop/web:1", "CVE-2026-0001", at=-400))
    args = ["findings", "-s", str(store)]
    assert main(args) == 2
    assert main([*args, "-r", str(scan), "--dry-run"]) == 1
    assert not store.exists()
    out = ["--csv", str(tmp_path / "f.csv"), "--html", str(tmp_path / "f.html")]
    assert main([*args, "-r", str(scan), *out, "--format", "text"]) == 1
    assert "CVE-2026-0001 in other/openssl" in capsys.readouterr().out.replace("deb/", "other/")
    assert main([*args, "--fail-on", "never", "--format", "json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["counts"]["open"] == 1
    assert (tmp_path / "f.html").read_text().startswith("<!doctype html>")

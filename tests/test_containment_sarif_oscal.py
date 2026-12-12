"""The containment verdict as SARIF 2.1.0 and OSCAL, with the NIST mapping (G518).

`posture contain --format sarif` was offered by the shared `--format` and refused, and the verdict had no OSCAL at
all, so the one report an authorization package asks about could not enter one. Both are views of the dict the
command already prints. What these tests hold is the rule the product exists for, one hop further out: a workload
objective that is undetermined leaves the export as its own result, never as an absence and never as a pass; an
empty result list is read beside a stated verdict; OSCAL says `satisfied` only on evidence; and every renderer of one
report counts the same rows.

The NIST SP 800-53 ids and titles are held to rows vendored from NIST's OSCAL catalogue (5.2.0). SP 800-190 was not
reachable when this was written, so its sections are in the catalogue marked unchecked and are cited in no evidence
document; a test holds that until somebody checks them and sets the day.
"""

from __future__ import annotations

import copy
import io
import json
import re
import shutil
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from kube_noob import cli, controls, oscal
from kube_noob.containment import assess, export, html, profile
from kube_noob.containment.model import KNOWN_OBJECTIVES
from tests.test_containment_runtime import OPENING, _event
from tests.test_containment_sideways import ALL, BASE, RESTRICTED, _dep

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
SARIF_SCHEMA = FIX / "sarif" / "sarif-schema-2.1.0.json"
OSCAL_SCHEMA = FIX / "oscal" / "oscal_assessment-results_schema.json"
VALIDATOR = ROOT / "scripts" / "json_schema_validate.mjs"
IDS = json.loads((FIX / "oscal" / "nist-800-53-rev5-containment-ids.json").read_text(encoding="utf-8"))
WHEN = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
Doc = dict[str, Any]

WEB, BAD = "Deployment/shop/web", "Deployment/shop/bad"
PRIVILEGED = {"securityContext": {**RESTRICTED, "privileged": True}}
#: A contained workload beside one with a proven path out.
MIXED = [_dep(), _dep("bad", container=PRIVILEGED), *BASE]
#: A document that is not an object: the input refuses it, and no workload's own verdict changes.
NOT_AN_OBJECT: Any = "a line of text where a manifest should be"


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _files(tmp_path: Path, docs: list[Doc], accepted: frozenset[str] | None = ALL) -> list[str]:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy(docs)), encoding="utf-8")
    argv = ["-f", str(m)]
    if accepted is not None:
        p = tmp_path / "profile.yaml"
        body = {
            "apiVersion": profile.API_VERSION,
            "kind": "ContainmentProfile",
            "spec": {"acceptedAssumptions": sorted(accepted)},
        }
        p.write_text(yaml.safe_dump(body), encoding="utf-8")
        argv += ["--profile", str(p)]
    return argv


def _report(docs: list[Doc], accepted: frozenset[str] = ALL, **more: Any) -> Doc:
    return assess.assess_documents(
        copy.deepcopy(docs), profile.Profile(accepted), input_digest="d" * 64, keep_edges=True, **more
    )


def _sarif(tmp_path: Path, docs: list[Doc], accepted: frozenset[str] | None = ALL) -> tuple[int, Doc]:
    rc, out, err = _run(["posture", "contain", *_files(tmp_path, docs, accepted), "--format", "sarif"])
    assert err == "", err
    doc: Doc = json.loads(out)
    return rc, doc["runs"][0]


def _oscal(tmp_path: Path, docs: list[Doc], accepted: frozenset[str] | None = ALL) -> tuple[int, Doc]:
    rc, out, err = _run(["posture", "contain", *_files(tmp_path, docs, accepted), "--oscal"])
    assert err == "", err
    doc: Doc = json.loads(out)
    return rc, doc["assessment-results"]["results"][0]


def _props(entry: Doc, name: str) -> list[str]:
    return [p["value"] for p in entry.get("props") or [] if p["name"] == name]


# -- SARIF: what survives the export -----------------------------------------------------------------------------


def test_the_negative_control_a_contained_report_has_no_result_and_states_its_verdicts(tmp_path: Path) -> None:
    """Zero results is only an answer beside the verdict: the invocation says contained, exit 0, workload by
    workload, so "nothing found" cannot be mistaken for "nothing looked"."""
    rc, run = _sarif(tmp_path, [_dep(), *BASE])
    assert rc == 0
    assert run["results"] == []
    (inv,) = run["invocations"]
    assert inv["exitCode"] == 0 and inv["executionSuccessful"] is True
    assert inv["toolExecutionNotifications"] == []
    said = inv["properties"]
    assert said["verdict"] == "contained" and said["exitCode"] == 0
    (w,) = said["workloads"]
    assert w["workload"] == WEB and w["verdict"] == "contained"
    assert set(w["objectives"].values()) == {"contained"}
    assert said["workloadObjectives"] == {"contained": len(w["objectives"])}
    assert export.UNDETERMINED_RULE not in [r["id"] for r in run["tool"]["driver"]["rules"]]


def test_an_undetermined_workload_objective_is_its_own_result_marked_as_such(tmp_path: Path) -> None:
    """No assumption accepted: RC-2 to RC-5 are undetermined. Each is a result a consumer of `results` sees, with
    the report's own word in `properties.state`. It is an `error` with `kind: fail` (rt24 M5): SARIF allows a level
    other than `none` only with `fail`, and a check that reads levels stayed green on this exit-5 bundle while the
    results were warnings. `classification` and the message say it is a gap, not a proven path."""
    rc, run = _sarif(tmp_path, [_dep(), *BASE], accepted=frozenset())
    assert rc == 5
    found = {r["ruleId"]: r for r in run["results"]}
    assert set(found) == {"RC-2", "RC-3", "RC-4", "RC-5"}
    for oid, r in found.items():
        assert r["level"] == "error" and r["kind"] == "fail", oid
        assert r["properties"]["state"] == "undetermined" and r["properties"]["workload"] == WEB
        assert r["properties"]["classification"] == "evidence-gap"
        assert r["message"]["text"].startswith("Undetermined: ") and r["properties"]["reasons"], oid
        assert "relatedLocations" not in r and "paths" not in r["properties"], "no path was proven"
    (inv,) = run["invocations"]
    assert inv["exitCode"] == 5 and inv["properties"]["verdict"] == "undetermined"
    assert inv["properties"]["workloadObjectives"]["undetermined"] == 4


def test_a_proven_path_out_is_an_error_that_names_each_path_and_its_field(tmp_path: Path) -> None:
    rc, run = _sarif(tmp_path, MIXED)
    assert rc == 1
    by_rule = {(r["properties"]["workload"], r["ruleId"]): r for r in run["results"]}
    assert set(by_rule) == {(BAD, "RC-1"), (BAD, "RC-7")}, "the contained workload wrote no result"
    r = by_rule[(BAD, "RC-1")]
    assert r["level"] == "error" and r["kind"] == "fail" and r["properties"]["state"] == "not-contained"
    assert r["properties"]["classification"] == "deficiency" and not r["message"]["text"].startswith("Undetermined")
    (path,) = r["properties"]["paths"]
    assert path["field"] == "spec.template.spec.containers[0].securityContext.privileged"
    (related,) = r["relatedLocations"]
    assert related["message"]["text"].startswith("path out: ") and path["field"] in json.dumps(related)
    said = run["invocations"][0]["properties"]
    assert {w["workload"]: w["verdict"] for w in said["workloads"]} == {BAD: "not-contained", WEB: "contained"}


def test_a_result_points_at_the_manifest_file_and_the_line_its_document_starts_on(tmp_path: Path) -> None:
    _, run = _sarif(tmp_path, MIXED)
    r = next(r for r in run["results"] if r["ruleId"] == "RC-1")
    (loc,) = r["locations"]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == (tmp_path / "m.yaml").as_uri()
    text = (tmp_path / "m.yaml").read_text(encoding="utf-8").splitlines()
    line = loc["physicalLocation"]["region"]["startLine"]
    assert r["properties"]["document"] == 1 and line > 1
    assert "name: bad" in "\n".join(text[line - 1 : line + 6]), "the second document, not the first"
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == BAD


def test_what_leaves_the_whole_report_undetermined_is_a_result_too(tmp_path: Path) -> None:
    """No workload in the input is undetermined, and belongs to no workload row: without a result of its own the
    document would be an empty list under exit 5."""
    rc, run = _sarif(tmp_path, [BASE[0]])
    assert rc == 5
    (r,) = run["results"]
    assert r["ruleId"] == export.UNDETERMINED_RULE and r["level"] == "error" and r["kind"] == "fail"
    assert r["properties"]["state"] == "undetermined" and "no workload" in r["message"]["text"]
    assert r["properties"]["classification"] == "evidence-gap" and r["message"]["text"].startswith("Undetermined: ")
    assert run["invocations"][0]["properties"]["verdict"] == "undetermined"
    assert run["invocations"][0]["toolExecutionNotifications"]


def test_a_refused_document_beside_a_contained_workload_is_a_result() -> None:
    report = _report([_dep(), NOT_AN_OBJECT, *BASE])
    assert report["verdict"] == "undetermined"
    assert [w["verdict"] for w in report["workloads"]] == ["contained"]
    run = export.sarif(report)["runs"][0]
    assert [r["ruleId"] for r in run["results"]] == [export.UNDETERMINED_RULE]
    assert "refused" in run["results"][0]["message"]["text"]


@pytest.mark.parametrize("word", ["contradicted", "not evaluated", "a word nobody wrote down", ""])
def test_a_state_the_export_has_no_word_for_is_a_result_never_a_pass(word: str) -> None:
    report = _report([_dep(), *BASE])
    report["workloads"][0]["objectives"]["RC-4"] = word
    run = export.sarif(report)["runs"][0]
    (r,) = [r for r in run["results"] if r["ruleId"] == "RC-4"]
    assert r["level"] == "error" and r["kind"] == "fail" and r["properties"]["state"] == word
    assert r["properties"]["classification"] == "evidence-gap" and r["message"]["text"].startswith("Undetermined: ")
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    satisfied = [f["title"].split(" ")[0] for f in result.get("findings", [])]
    for cid in ("SC-7", "SC-7(5)", "AC-4"):
        assert cid not in satisfied, f"{cid} is RC-4's and RC-4 is {word!r}"


def test_a_report_that_is_not_contained_and_names_nothing_still_writes_a_result() -> None:
    """A section a later release adds may make the report undetermined without this module knowing its name."""
    report = _report([_dep(), *BASE])
    report["verdict"], report["exitCode"] = "undetermined", 5
    run = export.sarif(report)["runs"][0]
    assert [r["ruleId"] for r in run["results"]] == [export.UNDETERMINED_RULE]
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    assert "findings" not in result


# -- why, which run, and deficiency or gap -------------------------------------------------------------------------


def test_an_undetermined_result_carries_its_reasons_as_records_with_the_source_and_its_digest(tmp_path: Path) -> None:
    """Not a bare status and not only a sentence: the kind, the path, the assumption nobody accepted, and where it
    was read -- the locator and the SHA-256 of that input, which is the manifests' own digest."""
    files = _files(tmp_path, [_dep(), *BASE], frozenset())
    _, out, _ = _run(["posture", "contain", *files, "--format", "sarif"])
    _, as_json, _ = _run(["posture", "contain", *files, "--format", "json"])
    digest = json.loads(as_json)["inputDigest"]
    run = json.loads(out)["runs"][0]
    kinds = {k for _prefix, k in export.REASON_KINDS} | {"assumption-not-accepted", "other"}
    for r in run["results"]:
        details = r["properties"]["reasonDetails"]
        assert details and len(details) == len(r["properties"]["reasons"]), r["ruleId"]
        for d in details:
            assert d["kind"] in kinds and d["text"]
            assert d["kind"] == "assumption-not-accepted" and d["assumptions"] and d["path"], d
            assert d["source"]["sha256"] == digest and d["source"]["locator"] and d["source"]["kind"] == "manifest"
        assert r["properties"]["inputDigest"] == digest
    rc2 = next(r for r in run["results"] if r["ruleId"] == "RC-2")
    assert rc2["properties"]["reasonDetails"][0]["assumptions"] == ["rbac-input-complete"]
    _, result = _oscal(tmp_path, [_dep(), *BASE], accepted=frozenset())
    assert _props(result, "input-digest") == [digest]
    for o in result["observations"]:
        if _props(o, "state") == ["undetermined"]:
            assert set(_props(o, "reason")) == {"assumption-not-accepted"} and _props(o, "assumption-not-accepted")
            assert _props(o, "input-digest") == [digest]
            assert [p for p in o["props"] if p["name"] == "reason" and digest in p.get("remarks", "")]


@pytest.mark.parametrize(
    ("reason", "kind"),
    [
        ("path out: workload:a can b", "path-out"),
        ("not determined: workload:a can b", "evidence-undetermined"),
        ("not determined: workload:a can b (assumption not accepted: x, y)", "assumption-not-accepted"),
        ("readings disagree about workload:a can b", "readings-disagree"),
        ("path not followed: a NetworkPolicy named twice", "path-not-followed"),
        ("no path was followed, so nothing shows the boundary holds", "no-path-followed"),
        ("not evaluated", "not-evaluated"),
        ("a sentence a later release writes", "other"),
    ],
)
def test_every_sentence_the_verdict_writes_has_a_kind_and_an_unknown_one_is_kept(reason: str, kind: str) -> None:
    d = export._detail(reason, {}, {})
    assert d["kind"] == kind and d["text"] == reason
    assert d.get("assumptions", []) == (["x", "y"] if kind == "assumption-not-accepted" else [])


def test_the_kinds_are_the_sentences_the_model_writes() -> None:
    """Held to the model: a reworded sentence there would turn every reason here into `other`."""
    from kube_noob.containment.model import Edge, ObjectiveResult, Source, decide

    src = Source("manifest", "d" * 64, "spec")
    v = decide(
        [
            ObjectiveResult("RC-1", (Edge("workload:a", "node:b", "reaches", "holds", src, "t"),)),
            ObjectiveResult("RC-2", (Edge("workload:a", "x:c", "can", "undetermined", src, "t"),), ("p",)),
            ObjectiveResult("RC-3", (Edge("workload:a", "x:d", "can", "absent", src, "t", ("rbac-input-complete",)),)),
            ObjectiveResult("RC-4", ()),
        ],
        accepted=(),
    )
    got = {export._detail(r.split(": ", 1)[1], {}, {})["kind"] for r in v.reasons}
    assert got == {
        "path-out",
        "evidence-undetermined",
        "path-not-followed",
        "assumption-not-accepted",
        "no-path-followed",
        "not-evaluated",
    }


def test_a_deficiency_and_an_evidence_gap_are_told_apart_in_both_documents() -> None:
    """A proven path out is a failed control; an undetermined objective is evidence that was not there. An
    assessor must not have to open a POA&M item for the second."""
    report = _report(MIXED, accepted=frozenset())
    run = export.sarif(report)["runs"][0]
    seen = {
        (r["properties"]["state"], r["properties"]["classification"], r["level"], r["kind"]) for r in run["results"]
    }
    assert seen == {
        ("not-contained", "deficiency", "error", "fail"),
        ("undetermined", "evidence-gap", "error", "fail"),
    }
    starts = {
        r["properties"]["classification"]: r["message"]["text"].startswith("Undetermined: ") for r in run["results"]
    }
    assert starts == {"deficiency": False, "evidence-gap": True}
    said = run["invocations"][0]["properties"]
    assert said["deficiencies"] == 2 and said["evidenceGaps"] == 8
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    by_state: dict[str, set[str]] = {}
    for o in result["observations"]:
        by_state.setdefault(_props(o, "state")[0], set()).update(_props(o, "classification"))
    assert by_state == {"not-contained": {"deficiency"}, "undetermined": {"evidence-gap"}, "contained": {"none"}}
    # Only a deficiency is a finding against a control; a gap is an exclusion.
    assert {f["target"]["status"]["state"] for f in result["findings"]} == {"not-satisfied"}
    gap_only = {"SC-7", "SC-7(5)", "AC-4", "CM-5"}  # RC-4 and RC-5: undetermined on both workloads, proven on none
    assert gap_only.isdisjoint(f["title"].split(" ")[0] for f in result["findings"])


def test_the_run_id_is_derived_from_what_was_read_and_nothing_else(tmp_path: Path) -> None:
    report = _report(MIXED)
    rid = export.run_id(report)
    assert rid == export.run_id(_report(MIXED)) and re.fullmatch(r"[0-9a-f-]{36}", rid) and rid[14] == "5"
    run = export.sarif(report)["runs"][0]
    assert run["automationDetails"] == {"id": f"kube-noob/posture-contain/{rid}", "guid": rid}
    assert run["invocations"][0]["properties"]["runId"] == rid
    assert run["invocations"][0]["properties"]["digests"] == {"manifests": "d" * 64}
    assert {r["properties"]["runId"] for r in run["results"]} == {rid}
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    assert _props(result, "run-id") == [rid]
    other = copy.deepcopy(report)
    other["inputDigest"] = "e" * 64
    assert export.run_id(other) != rid, "other manifests, another run"
    fewer = copy.deepcopy(report)
    fewer["profile"]["accepted"] = fewer["profile"]["accepted"][1:]
    assert export.run_id(fewer) != rid, "other assumptions, another run"
    text = json.dumps(export.sarif(report))
    assert not re.search(r"20\d\d-\d\d-\d\dT", text), "no clock in the SARIF document"


def test_an_evidence_reading_names_its_own_digest_not_the_manifests() -> None:
    from kube_noob.containment import runtime

    events = [OPENING, _event("create", "pods", "web-5d8f-x7k2q", sub="exec")]
    log = runtime.read([json.dumps(e) for e in events], since="2026-12-08T10:00:00Z")
    report = _report([_dep(), *BASE], log=log)
    run = export.sarif(report)["runs"][0]
    assert run["invocations"][0]["properties"]["digests"]["audit-log"] == log.digest != "d" * 64
    details = [d for r in run["results"] for d in r["properties"]["reasonDetails"] if d.get("runtimeControl")]
    assert details and {d["runtimeControl"] for d in details} == {"RUN-AUDIT"}
    assert {d["source"]["sha256"] for d in details} == {log.digest} and {d["source"]["kind"] for d in details} == {
        "export"
    }
    assert export.run_id(report) != export.run_id(_report([_dep(), *BASE])), "other evidence, another run"


# -- red team rt24 ---------------------------------------------------------------------------------------------------


def _many() -> list[Doc]:
    """One workload with a host namespace (RC-1 and RC-7 proven) and forty rights: more reasons than the cap."""
    from tests.test_containment_sideways import _grant

    rules = [{"apiGroups": [f"g{i}.example.com"], "resources": [f"things{i}"], "verbs": ["create"]} for i in range(40)]
    d = _dep(spec={"automountServiceAccountToken": True, "hostPID": True})
    return [d, *BASE, *_grant(rules)]


def test_no_objective_loses_its_reasons_to_the_reports_cap(tmp_path: Path) -> None:
    """The report lists 50 reasons per workload. Split by objective afterwards, RC-5 was a result with no reason and
    no path, RC-7 an error saying "the report gives no reason", RC-3 had 9 of its 40 (rt24 H1)."""
    rc, run = _sarif(tmp_path, _many())
    assert rc == 1
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert set(by_rule) >= {"RC-1", "RC-2", "RC-3", "RC-5", "RC-7"}
    for oid, r in by_rule.items():
        props = r["properties"]
        assert props["reasons"] and "the report gives no reason" not in r["message"]["text"], oid
        assert len(props["reasonDetails"]) == len(props["reasons"]), oid
        assert [d for d in props["reasonDetails"] if d["kind"] == "reasons-withheld"] == [], oid
    assert len(by_rule["RC-3"]["properties"]["reasons"]) == 40
    assert by_rule["RC-7"]["properties"]["paths"] and by_rule["RC-7"]["properties"]["classification"] == "deficiency"
    _, result = _oscal(tmp_path, _many())
    for o in result["observations"]:
        if _props(o, "state") != ["contained"]:
            assert _props(o, "reason"), o["title"]
            assert "the report gives no reason" not in o["description"]


def test_a_capped_report_says_how_many_reasons_it_withheld_and_so_does_each_open_row() -> None:
    """A caller that hands the export a report without every reason (the JSON a pipeline kept): the report states
    the count it cut, and every open row carries that as a reason of its own, never as silence."""
    capped = assess.assess_documents(copy.deepcopy(_many()), profile.Profile(ALL), input_digest="d" * 64)
    (w,) = capped["workloads"]
    assert len(w["reasons"]) == assess.LEDGER_CAP and w["reasonsWithheld"] > 0 and "everyReason" not in w
    quiet = assess.assess_documents(copy.deepcopy([_dep(), *BASE]), profile.Profile(ALL), input_digest="d" * 64)
    assert "reasonsWithheld" not in quiet["workloads"][0], "the negative control: nothing cut, nothing said"
    run = export.sarif(capped)["runs"][0]
    assert len(run["results"]) >= 5
    for r in run["results"]:
        (note,) = [d for d in r["properties"]["reasonDetails"] if d["kind"] == "reasons-withheld"]
        assert note["withheld"] == w["reasonsWithheld"] and note["text"] in r["properties"]["reasons"]
        assert "the report gives no reason" not in r["message"]["text"]
    full = _report(_many())
    assert len(full["workloads"][0]["everyReason"]) == len(w["reasons"]) + w["reasonsWithheld"]


def test_a_workload_named_twice_across_a_directory_and_a_file_is_located_in_neither(tmp_path: Path) -> None:
    """`-f dir -f file`: the privileged `bad` in the directory was anchored at line 1 of the file that also held a
    `bad`, because only the named files were counted (rt24 H3). A name that is not unique has no location."""
    d = tmp_path / "k8s"
    d.mkdir()
    (d / "a.yaml").write_text(yaml.safe_dump_all([_dep("bad", container=PRIVILEGED), *BASE]), encoding="utf-8")
    (d / "b.yaml").write_text(yaml.safe_dump_all([_dep("only")]), encoding="utf-8")
    other = tmp_path / "c.yaml"
    other.write_text(yaml.safe_dump_all([_dep(), _dep("bad")]), encoding="utf-8")
    places = cli._workload_places([str(d), str(other)])
    assert "Deployment/shop/bad" not in places
    assert places[WEB] == {"uri": str(other), "line": 1, "document": 0}
    assert places["Deployment/shop/only"]["uri"] == str(d / "b.yaml"), "a file inside the directory is a location"
    rc, out, _ = _run(["posture", "contain", "-f", str(d), "-f", str(other), "--format", "sarif"])
    assert rc in {1, 5}
    for r in json.loads(out)["runs"][0]["results"]:
        if str(r["properties"].get("workload", "")).startswith("Deployment/shop/bad"):
            (loc,) = r["locations"]
            assert loc["physicalLocation"] == {"artifactLocation": {"uri": "manifests", "uriBaseId": "%SRCROOT%"}}
            assert "document" not in r["properties"]
    assert cli._workload_places(["-", str(other)]) == {}, "standard input has no path, and may hold any name"


def test_two_runs_that_reach_different_verdicts_never_share_a_run_id() -> None:
    """A profile's `boundary` flipped undetermined to contained under one `automationDetails.guid` (rt24 M1)."""
    from tests.test_containment_sideways import P8080, _np

    docs = [_dep(), *BASE, _np([{"to": [{"ipBlock": {"cidr": "10.9.9.9/32"}}], "ports": P8080}], "x")]
    without = assess.assess_documents(copy.deepcopy(docs), profile.Profile(ALL), input_digest="d" * 64)
    within = assess.assess_documents(
        copy.deepcopy(docs), profile.Profile(ALL, boundary=("cidr 10.9.9.9/32",)), input_digest="d" * 64
    )
    assert (without["verdict"], within["verdict"]) == ("undetermined", "contained")
    assert without["profile"]["accepted"] == within["profile"]["accepted"]
    assert export.run_id(without) != export.run_id(within)
    base = _report(MIXED)
    seen = {export.run_id(base)}
    for key, value in (
        ("collectedAt", "2026-12-08T10:00:00Z"),
        ("cloudClusters", ["prod"]),
        ("canary", "abc123"),
        ("imageDigests", ["sha256:" + "a" * 64]),
        ("auditPolicySha256", "b" * 64),
    ):
        other = copy.deepcopy(base)
        other["run"] = {key: value}
        seen.add(export.run_id(other))
    cni = copy.deepcopy(base)
    cni["profile"]["cni"] = "calico"
    flipped = copy.deepcopy(base)
    flipped["workloads"][0]["objectives"]["RC-4"] = "undetermined"
    seen |= {export.run_id(cni), export.run_id(flipped)}
    assert len(seen) == 8, "each of these is another run"
    assert export.run_id(copy.deepcopy(base)) == export.run_id(base)


def test_the_command_puts_what_it_was_told_about_the_run_into_its_id(tmp_path: Path) -> None:
    files = _files(tmp_path, MIXED)
    ids = []
    for at in ("2026-12-08T10:00:00Z", "2026-12-09T10:00:00Z"):
        _, out, err = _run(["posture", "contain", *files, "--oscal", "--collected-at", at])
        assert err == ""
        ids.append(_props(json.loads(out)["assessment-results"]["results"][0], "run-id")[0])
    assert ids[0] != ids[1]


def test_a_newline_in_a_workload_name_leaves_every_oscal_title_one_line(tmp_path: Path) -> None:
    """An observation's title is a single-line field in the schema; `web\nx` made the document invalid (rt24 M2)."""
    odd = _dep()
    odd["metadata"]["name"] = "web\nx\ty"
    report = _report([odd, *BASE], accepted=frozenset())
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    assert any("web x y" in o["title"] for o in result["observations"])
    for o in result["observations"]:
        for field in ("title", "description"):
            assert not re.search(r"[\n\r\t]", o[field]), o[field]
        for p in o["props"]:
            assert not re.search(r"[\n\r\t]", p["value"] + p.get("remarks", "")), p
    assert not re.search(r"[\n\r\t]", result["title"] + result.get("remarks", ""))


def test_two_documents_refused_for_the_same_reason_are_two_results_with_two_ids() -> None:
    """Two strings where manifests should be: one sentence twice. They shared an observation uuid and a
    fingerprint, so a store keyed on either held one of them (rt24 M4)."""
    report = _report([_dep(), NOT_AN_OBJECT, NOT_AN_OBJECT, *BASE])
    refused = report["input"]["refused"]
    assert len(refused) == 2 and refused[0] == refused[1]
    run = export.sarif(report)["runs"][0]
    prints = [r["partialFingerprints"]["kubeNoob/v1"] for r in run["results"]]
    assert len(prints) == 2 == len(set(prints))
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    ids = [o["uuid"] for o in result["observations"]]
    assert len(ids) == len(set(ids))
    assert len([o for o in result["observations"] if _props(o, "scope") == ["report"]]) == 2


def test_no_result_pairs_a_level_with_a_kind_sarif_forbids_and_every_rule_has_a_severity() -> None:
    """SARIF 2.1.0 3.27.10: with a `kind` other than `fail`, `level` may only be `none`. And GitHub shows a result
    as a security alert only when its rule carries `security-severity` (rt24 M5)."""
    for name, report in _cases().items():
        run = export.sarif(report)["runs"][0]
        for r in run["results"]:
            assert r["kind"] == "fail" and r["level"] == "error", name
        for rule in run["tool"]["driver"]["rules"]:
            assert rule["properties"]["security-severity"] == "8.0", (name, rule["id"])
            assert rule["defaultConfiguration"]["level"] == "error", (name, rule["id"])
        if report["exitCode"] != 0:
            assert run["results"], f"{name}: exit {report['exitCode']} with nothing a check would fail on"


def test_the_oscal_document_is_dated_by_when_the_manifests_were_collected_or_says_it_read_the_clock(
    tmp_path: Path,
) -> None:
    """Every timestamp was the wall clock, so no two runs wrote the same bytes (rt24 L2)."""
    files = _files(tmp_path, MIXED)
    argv = ["posture", "contain", *files, "--oscal", "--collected-at", "2026-12-08T10:00:00Z"]
    first, second = _run(argv), _run(argv)
    assert first == second and first[2] == "" and first[0] == 1
    ar = json.loads(first[1])["assessment-results"]
    result = ar["results"][0]
    stamps = {ar["metadata"]["last-modified"], result["start"], result["end"]}
    stamps |= {o["collected"] for o in result["observations"]}
    assert stamps == {"2026-12-08T10:00:00Z"} and _props(result, "clock") == ["collected-at"]
    _, out, _ = _run(["posture", "contain", *files, "--oscal"])
    assert _props(json.loads(out)["assessment-results"]["results"][0], "clock") == ["wall"]
    rc, out, err = _run(["posture", "contain", *files, "--oscal", "--collected-at", "yesterday"])
    assert rc == 2 and out == "" and "not a time with a zone" in err
    rc, out, err = _run(["posture", "contain", *files, "--collected-at", "2026-12-08T10:00:00Z"])
    assert rc == 2 and "--collected-at" in err, "still refused where nothing reads it"


@pytest.mark.parametrize("verdict", ["undetermined", "not-contained", "contradicted"])
def test_a_workload_that_is_not_contained_and_has_no_objective_to_say_why_is_a_result(verdict: str) -> None:
    """A workload with an empty `objectives` has no row, and had no result (rt24 L3)."""
    report = _report([_dep(), _dep("api"), *BASE])
    report["workloads"][0]["objectives"] = {}
    report["workloads"][0]["verdict"] = verdict
    ref = report["workloads"][0]["workload"]
    run = export.sarif(report, where={ref: {"uri": "k8s/api.yaml", "line": 4, "document": 1}})["runs"][0]
    (r,) = [r for r in run["results"] if r["properties"].get("workload") == ref]
    assert r["ruleId"] == export.UNDETERMINED_RULE and r["level"] == "error" and verdict in r["message"]["text"]
    assert r["locations"][0]["physicalLocation"]["region"] == {"startLine": 4}
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    (o,) = [o for o in result["observations"] if _props(o, "scope") == ["workload"]]
    assert _props(o, "workload") == [ref]
    assert "satisfied" not in [f["target"]["status"]["state"] for f in result.get("findings", [])]


def test_the_red_teams_invariants_hold_on_every_case() -> None:
    """rt24's checker, as it ran over every report the suite builds: here over this file's cases, the capped one
    included."""
    cases = _cases()
    cases["capped"] = assess.assess_documents(copy.deepcopy(_many()), profile.Profile(ALL), input_digest="d" * 64)
    cases["refused-twice"] = _report([_dep(), NOT_AN_OBJECT, NOT_AN_OBJECT, *BASE])
    for name, report in cases.items():
        run = export.sarif(report)["runs"][0]
        result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
        results = run["results"]
        assert (report["verdict"] == "contained") == (results == []), name
        named = {r["properties"].get("workload") for r in results}
        for w in report["workloads"]:
            assert w["verdict"] == "contained" or w["workload"] in named, (name, w["workload"])
        said = " ".join(r["message"]["text"] for r in results)
        for key in ("runtime", "sensors", "cloud", "evidence"):
            for why in (report.get(key) or {}).get("reasons") or []:
                assert str(why)[:200] in said, (name, key)
        for r in results:
            assert r["properties"]["reasons"] or r["properties"].get("paths"), (name, r["ruleId"])
        ids = [o["uuid"] for o in result["observations"]]
        assert len(ids) == len(set(ids)), name
        satisfied = [f for f in result.get("findings", []) if f["target"]["status"]["state"] == "satisfied"]
        assert report["verdict"] != "undetermined" or satisfied == [], name


# -- the rules come from the catalogue -----------------------------------------------------------------------------


def test_there_is_one_rule_per_objective_with_the_catalogues_question_attack_and_nist_ids(tmp_path: Path) -> None:
    _, run = _sarif(tmp_path, [_dep(), *BASE])
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert list(rules) == list(KNOWN_OBJECTIVES)
    cat = {c["id"]: c for c in controls.catalogue()["controls"]}
    for oid, rule in rules.items():
        assert rule["fullDescription"]["text"] == cat[oid]["question"]
        assert rule["shortDescription"]["text"] == cat[oid]["title"]
        want = [n["id"] for n in cat[oid]["nist"]["800-53"]]
        assert rule["properties"]["nist-800-53"] == want
        tags = rule["properties"]["tags"]
        assert [t for t in tags if t.startswith("NIST-800-53/")] == [f"NIST-800-53/{n}" for n in want]
        assert [t for t in tags if t.startswith("attack/")] == [f"attack/{t['id']}" for t in cat[oid]["attack"]]
        assert [t["id"] for t in rule["properties"].get("attack", [])] == [t["id"] for t in cat[oid]["attack"]]


def test_a_runtime_control_whose_evidence_wrote_an_edge_is_a_rule_and_is_named_on_the_result() -> None:
    from kube_noob.containment import runtime

    events = [OPENING, _event("create", "pods", "web-5d8f-x7k2q", sub="exec")]
    log = runtime.read([json.dumps(e) for e in events], since="2026-12-08T10:00:00Z")
    report = _report([_dep(), *BASE], log=log)
    assert report["verdict"] == "undetermined", report["workloads"][0]["reasons"]
    run = export.sarif(report)["runs"][0]
    rules = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert "RUN-AUDIT" in rules and rules[: len(KNOWN_OBJECTIVES)] == list(KNOWN_OBJECTIVES)
    audit = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "RUN-AUDIT")
    assert audit["properties"]["nist-800-53"] == ["AU-6", "SI-4"]
    named = [r for r in run["results"] if "RUN-AUDIT" in r["properties"].get("runtimeControls", [])]
    assert named and {r["properties"]["state"] for r in named} == {"undetermined"}
    # The negative control: with no log there is no runtime rule and no result names one.
    quiet = export.sarif(_report([_dep(), *BASE]))["runs"][0]
    assert [r["id"] for r in quiet["tool"]["driver"]["rules"]] == list(KNOWN_OBJECTIVES)


# -- OSCAL --------------------------------------------------------------------------------------------------------


def test_oscal_has_one_observation_per_workload_objective_with_the_reports_word(tmp_path: Path) -> None:
    rc, result = _oscal(tmp_path, MIXED)
    assert rc == 1
    report = _report(MIXED)
    want = sorted((w["workload"], o, s) for w in report["workloads"] for o, s in w["objectives"].items())
    got = sorted(
        (_props(o, "workload")[0], _props(o, "objective")[0], _props(o, "state")[0]) for o in result["observations"]
    )
    assert got == want
    assert _props(result, "verdict") == ["not-contained"] and _props(result, "exit-code") == ["1"]
    for o in result["observations"]:
        assert o["methods"] == ["EXAMINE"] and set(o) >= {"uuid", "description", "methods", "collected"}


def test_oscal_is_not_satisfied_on_a_proven_path_and_satisfied_only_on_contained_rows(tmp_path: Path) -> None:
    _, result = _oscal(tmp_path, MIXED)
    state = {f["title"].split(" ")[0]: f["target"]["status"] for f in result["findings"]}
    for cid in ("AC-6", "CM-7", "SC-39", "SC-4"):  # RC-1 and RC-7, where the privileged container is
        assert state[cid] == {"state": "not-satisfied", "reason": "fail"}, cid
    for cid in ("SC-7", "SC-7(5)", "AC-4", "CM-5"):  # RC-4 and RC-5 are contained on both workloads
        assert state[cid] == {"state": "satisfied", "reason": "pass"}, cid
    for f in result["findings"]:
        assert f["target"]["type"] == "objective-id"
        label = f["title"].split(" ")[0]
        assert f["target"]["target-id"] == IDS["controls"][label]["objectiveId"]
        assert f["related-observations"]


def test_oscal_never_marks_a_control_satisfied_while_a_mapped_objective_is_undetermined(tmp_path: Path) -> None:
    """RC-2 to RC-5 are undetermined, so every control they map to has no finding at all: it is excluded and named
    in a property, as `kube_noob.oscal` excludes a control whose evidence was not gathered. And because the report
    is undetermined, no OTHER control is satisfied either (rt24 M3): RC-1 and RC-7 are contained here, and CM-7,
    SC-4 and SC-39 read `satisfied` in an exit-5 report before."""
    rc, result = _oscal(tmp_path, [_dep(), *BASE], accepted=frozenset())
    assert rc == 5
    rows = export.rows(_report([_dep(), *BASE], accepted=frozenset()))
    undetermined = {r["objective"] for r in rows if r["state"] == "undetermined"}
    assert undetermined == {"RC-2", "RC-3", "RC-4", "RC-5"}
    assert {r["state"] for r in rows if r["objective"] in {"RC-1", "RC-7"}} == {"contained"}
    assert "findings" not in result
    selection = result["reviewed-controls"]["control-selections"][0]
    assert "include-controls" not in selection and selection["include-all"] == {}
    excluded = {c["control-id"] for c in selection["exclude-controls"]}
    touched = {cid for oid in undetermined for cid, _why in controls.NIST[oid][0]}
    assert {oscal.control_id(c) for c in touched} <= excluded and {"cm-7", "sc-4", "sc-39"} <= excluded
    assert set(_props(result, "control-not-determined")) == excluded
    assert _props(result, "verdict") == ["undetermined"]


def test_a_proven_path_elsewhere_does_not_unsay_a_control_whose_rows_are_all_contained() -> None:
    """The other side of the rule above, so it is not read as "satisfied only in a contained report": a report
    that is `not-contained` with nothing undetermined decided every row, and RC-4 contained on every workload is
    evidence about SC-7 whatever RC-1 found."""
    report = _report(MIXED)
    assert report["verdict"] == "not-contained" and "undetermined" not in export.counts(report)
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    state = {f["title"].split(" ")[0]: f["target"]["status"]["state"] for f in result["findings"]}
    assert state["SC-7"] == "satisfied" and state["SC-39"] == "not-satisfied"


@pytest.mark.parametrize("where", ["row", "workload", "report", "gap"])
def test_anything_undetermined_anywhere_leaves_no_control_satisfied(where: str) -> None:
    report = _report(MIXED)
    if where == "row":
        report["workloads"][0]["objectives"]["RC-5"] = "undetermined"
    elif where == "workload":
        report["workloads"][1]["verdict"] = "contradicted"
    elif where == "report":
        report["verdict"] = "undetermined"
    else:
        report["input"]["notRead"] = ["a Role a binding names"]
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    states = [f["target"]["status"]["state"] for f in result.get("findings", [])]
    assert "satisfied" not in states and "not-satisfied" in states, "the proven path is still a finding"


def test_an_objective_no_workload_reports_is_never_named_as_contained() -> None:
    """RC-8 is written only for a workload whose account carries a cloud identity. AC-6 and IA-5 map to it, and
    the finding said "RC-1, RC-2, RC-3, RC-8 ... are contained" of a report with no RC-8 row (rt24 H2)."""
    report = _report([_dep(), *BASE])
    assert "RC-8" not in {r["objective"] for r in export.rows(report)}
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    for f in result["findings"]:
        label = f["title"].split(" ")[0]
        named = _props(f, "containment-objective")
        assert "RC-8" not in named and "RC-8" not in f["description"], label
        assert ("RC-8" in _props(f, "containment-objective-not-reported")) == (label in {"AC-6", "IA-5"}), label
        assert f["target"]["status"]["state"] == "satisfied"
        observed = {u["observation-uuid"] for u in f["related-observations"]}
        rows_named = [
            o for o in result["observations"] if o["uuid"] in observed and _props(o, "objective")[0] not in named
        ]
        assert rows_named == [], label


@pytest.mark.parametrize(
    ("drop", "undecided"),
    [
        (
            "RC-7",
            {"SC-4", "SC-39"},
        ),  # the in-pod reader always writes RC-7 beside RC-1: a workload without it was not read
        ("RC-2", {"AC-3", "AC-6", "IA-5"}),  # and with no RC-2 row nothing shows the identity reader looked for RC-8
    ],
)
def test_a_workload_missing_a_mapped_objective_leaves_its_controls_undetermined(drop: str, undecided: set[str]) -> None:
    report = _report([_dep(), _dep("api"), *BASE])
    assert report["verdict"] == "contained"
    del report["workloads"][0]["objectives"][drop]
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    state = {f["title"].split(" ")[0]: f["target"]["status"]["state"] for f in result.get("findings", [])}
    assert undecided.isdisjoint(state), sorted(undecided & set(state))
    assert state.get("SC-7") == "satisfied", "the negative control: RC-4 has a row on every workload"


def test_oscal_satisfies_nothing_while_the_report_itself_is_undetermined() -> None:
    """A refused document could hold anything: every workload row is contained and no control is shown satisfied."""
    report = _report([_dep(), NOT_AN_OBJECT, *BASE])
    assert {r["state"] for r in export.rows(report)} == {"contained"}
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    assert "findings" not in result
    selection = result["reviewed-controls"]["control-selections"][0]
    assert "include-controls" not in selection and selection["exclude-controls"]
    gap = [o for o in result["observations"] if _props(o, "scope") == ["report"]]
    assert gap and _props(gap[0], "state") == ["undetermined"]


def test_the_negative_control_a_contained_report_is_satisfied_and_excludes_only_what_nothing_reported() -> None:
    report = _report([_dep(), *BASE])
    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    states = {f["target"]["status"]["state"] for f in result["findings"]}
    assert states == {"satisfied"} and len(result["findings"]) >= 8
    reported = {r["objective"] for r in export.rows(report)}
    selection = result["reviewed-controls"]["control-selections"][0]
    for c in selection.get("exclude-controls", []):
        label = next(k for k, v in IDS["controls"].items() if v["controlId"] == c["control-id"])
        mapped = {oid for oid in controls.NIST if oid.startswith("RC-") and label in dict(controls.NIST[oid][0])}
        assert mapped.isdisjoint(reported), f"{label} was excluded though {sorted(mapped & reported)} reported"


# -- the NIST table -----------------------------------------------------------------------------------------------


def test_the_nist_table_names_every_containment_and_runtime_control_and_no_other() -> None:
    cat = controls.catalogue()["controls"]
    want = [c["id"] for c in cat if c["family"] in {"containment", "runtime-evidence"}]
    assert list(controls.NIST) == want
    for cid, (found, sections) in controls.NIST.items():
        assert found, f"{cid} maps to no control"
        ids = [i for i, _why in found]
        assert len(ids) == len(set(ids)), cid
        for label, why in found:
            assert re.fullmatch(r"[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?", label), label
            assert label in controls.NIST_800_53, f"{cid}: {label} has no title"
            assert why and len(why) <= 110 and not why.endswith("."), f"{cid} {label}: one short reason"
        for s in sections:
            assert re.fullmatch(r"4\.[1-5]", s) and s in controls.SP800_190, f"{cid}: {s}"
    used = {i for found, _s in controls.NIST.values() for i, _why in found}
    assert used == set(controls.NIST_800_53), "a title nobody maps to, or a mapping with no title"


def test_every_800_53_id_and_title_is_the_one_nists_catalogue_publishes() -> None:
    """The vendored rows were read out of NIST's OSCAL catalogue; a control added to the table without one fails."""
    assert IDS["_catalogVersion"] == controls.NIST_SOURCES["800-53"]["version"] == "5.2.0"
    assert IDS["_oscalVersion"] == oscal.OSCAL_VERSION
    assert set(IDS["controls"]) == set(controls.NIST_800_53)
    for label, row in IDS["controls"].items():
        assert controls.NIST_800_53[label] == row["title"], label
        assert oscal.control_id(label) == row["controlId"] and oscal.objective_id(label) == row["objectiveId"]
    from kube_noob.audit.controls import TITLES

    for label in set(TITLES) & set(controls.NIST_800_53):
        assert TITLES[label] == controls.NIST_800_53[label], f"{label}: two titles for one control"


def test_a_framework_nobody_checked_is_in_the_catalogue_marked_and_in_no_evidence_document(tmp_path: Path) -> None:
    """SP 800-190's section titles were not compared with the publication. Until the day is set they are shown,
    marked unchecked, and neither SARIF nor OSCAL cites them."""
    sources = {s["framework"]: s for s in controls.catalogue()["nist"]}
    assert sources["800-53"]["checked"] and sources["800-190"]["source"].startswith("https://")
    for cid in controls.NIST:
        cited = controls.nist_evidence(cid)
        assert cited["800-53"] == [i for i, _why in controls.NIST[cid][0]]
        assert ("800-190" in cited) == bool(sources["800-190"]["checked"] and controls.NIST[cid][1]), cid
    if sources["800-190"]["checked"]:
        return
    _, run = _sarif(tmp_path, MIXED)
    assert "800-190" not in json.dumps(run)
    _, result = _oscal(tmp_path, MIXED)
    assert "800-190" not in json.dumps(result)


def test_the_catalogue_prints_each_controls_nist_ids(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["posture", "controls", "--format", "json"]) == 0
    cat = json.loads(capsys.readouterr().out)
    by_id = {c["id"]: c for c in cat["controls"]}
    for cid, (found, sections) in controls.NIST.items():
        nist = by_id[cid]["nist"]
        assert [(n["id"], n["title"], n["why"]) for n in nist["800-53"]] == [
            (i, controls.NIST_800_53[i], why) for i, why in found
        ]
        assert [n["section"] for n in nist["800-190"]] == list(sections)
    assert by_id["SPEC-RBAC"]["nist"]["800-53"], "an audit control's ids come from the audit's own table"
    assert "nist" not in by_id["IMG-USER"], "no mapping is absent, not an empty list"
    # Each entry says, on its own, which framework's ids nobody checked (rt24 L1): in JSON and on the text line.
    checked = by_id["RC-1"]["nist"]["checked"]
    assert checked == {s["framework"]: s["checked"] for s in cat["nist"]} and checked["800-53"]
    assert cli.main(["posture", "controls"]) == 0
    text = capsys.readouterr().out
    assert "NIST SP 800-53: AC-6, CM-7, SC-39" in text
    mark = "" if checked["800-190"] else " (unverified)"
    assert f"NIST SP 800-190{mark}: 4.4, 4.5" in text
    assert ("NIST SP 800-190: " in text) == bool(checked["800-190"]), "an unchecked framework is never printed bare"


def test_the_guide_holds_the_table_and_the_export_commands() -> None:
    doc = (ROOT / "docs" / "runtime-security.md").read_text(encoding="utf-8")
    assert "| RC-4 | **SC-7** Boundary Protection:" in doc and "| RUN-POLICY | **AU-2** Event Logging:" in doc
    assert "kube-noob posture contain -f cluster-export/ --profile profile.yaml --format sarif" in doc
    assert "kube-noob posture contain -f cluster-export/ --profile profile.yaml --oscal" in doc


# -- every renderer counts the same rows ---------------------------------------------------------------------------

_TEXT_ROW = re.compile(r"^'(?P<ref>[^']+)': (?P<verdict>[a-z -]+) \((?P<objectives>RC-[^)]*)\)$")
_OBJECTIVE = re.compile(r"(RC-\d) (contained|not-contained|undetermined|contradicted|not evaluated)")


def _tally(pairs: list[tuple[str, str, str]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for _ref, _oid, state in pairs:
        out[state] = out.get(state, 0) + 1
    return dict(sorted(out.items()))


@pytest.mark.parametrize("accepted", [ALL, frozenset()], ids=["all-accepted", "none-accepted"])
def test_text_json_sarif_oscal_and_html_agree_on_every_workload_objective(accepted: frozenset[str]) -> None:
    report = _report(MIXED, accepted=accepted)
    as_json = sorted((w["workload"], o, s) for w in report["workloads"] for o, s in w["objectives"].items())
    want = _tally(as_json)
    assert len(want) >= 2 and export.counts(report) == want

    # The text view counts every workload by verdict and spells out the objectives of each one it does not fold.
    verdicts = sorted(w["verdict"] for w in report["workloads"])
    text = assess.render_text(report)
    (headline,) = [ln for ln in text if ln.startswith("workloads: ")]
    counted = sorted(v for n, v in re.findall(r"(\d+) ([a-z-]+)", headline) for _ in range(int(n)))
    assert counted == verdicts
    as_text = []
    for line in text:
        m = _TEXT_ROW.match(line)
        if m:
            as_text += [(m["ref"], oid, state) for oid, state in _OBJECTIVE.findall(m["objectives"])]
    assert as_text and set(as_text) <= set(as_json)
    spelled = {ref for ref, _o, _s in as_text}
    assert sorted(as_text) == [row for row in as_json if row[0] in spelled]

    run = export.sarif(report)["runs"][0]
    said = run["invocations"][0]["properties"]
    assert said["workloadObjectives"] == want
    listed = sorted((w["workload"], o, s) for w in said["workloads"] for o, s in w["objectives"].items())
    assert listed == as_json
    results = sorted(
        (r["properties"]["workload"], r["ruleId"], r["properties"]["state"])
        for r in run["results"]
        if r["ruleId"] != export.UNDETERMINED_RULE
    )
    assert results == [row for row in as_json if row[2] != "contained"]

    result = export.assessment_results(report, timestamp=WHEN)["assessment-results"]["results"][0]
    observed = sorted(
        (_props(o, "workload")[0], _props(o, "objective")[0], _props(o, "state")[0])
        for o in result["observations"]
        if _props(o, "scope") != ["report"]
    )
    assert observed == as_json
    for state, n in want.items():
        assert _props(result, "workload-objectives-" + state.replace(" ", "-")) == [str(n)]

    # The page draws all eight objectives per workload, an unreported one as "not evaluated", and writes
    # "not contained" as two words.
    page = html.render_html(report)
    drawn = re.findall(r"RC-1 [a-z -]+(?:, RC-\d [a-z -]+){7}", page)
    assert len(drawn) == len(report["workloads"])
    on_page: list[tuple[str, str]] = []
    for label in drawn:
        pairs = [tuple(part.split(" ", 1)) for part in label.split(", ")]
        on_page += [(o, s.replace("not contained", "not-contained")) for o, s in pairs if s != "not evaluated"]
    assert sorted(on_page) == sorted((o, s) for _ref, o, s in as_json)
    assert sorted(w["verdict"] for w in said["workloads"]) == verdicts
    assert sorted(v.split("=", 1)[1] for v in _props(result, "workload-verdict")) == verdicts


# -- determinism and the schemas -----------------------------------------------------------------------------------


def test_the_same_input_writes_the_same_bytes(tmp_path: Path) -> None:
    argv = ["posture", "contain", *_files(tmp_path, MIXED, frozenset()), "--format", "sarif"]
    first, second = _run(argv), _run(argv)
    assert first == second and first[1].isascii()
    a = export.assessment_results(_report(MIXED), timestamp=WHEN)
    b = export.assessment_results(_report(list(reversed(MIXED))), timestamp=WHEN)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True), "the order of the documents is not content"
    uuid5 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    result = a["assessment-results"]["results"][0]
    ids = [a["assessment-results"]["uuid"], result["uuid"]]
    ids += [o["uuid"] for o in result["observations"]] + [f["uuid"] for f in result["findings"]]
    assert len(ids) == len(set(ids)) and [u for u in ids if not uuid5.match(u)] == []
    other = export.assessment_results(_report(MIXED, accepted=frozenset()), timestamp=WHEN)
    assert other["assessment-results"]["uuid"] != a["assessment-results"]["uuid"], "another verdict, another record"


def _cases() -> dict[str, Doc]:
    from kube_noob.containment import runtime

    events = [OPENING, _event("create", "pods", "web-5d8f-x7k2q", sub="exec")]
    log = runtime.read([json.dumps(e) for e in events], since="2026-12-08T10:00:00Z")
    odd = _dep()
    odd["metadata"]["name"] = "web\nx"  # a name YAML can carry and OSCAL's single-line title cannot (rt24 M2)
    return {
        "newline-name": _report([odd, *BASE], accepted=frozenset()),
        "many-reasons": _report(_many()),
        "contained": _report([_dep(), *BASE]),
        "mixed": _report(MIXED),
        "undetermined": _report(MIXED, accepted=frozenset()),
        "no-workload": _report([BASE[0]]),
        "audit-log": _report([_dep(), *BASE], log=log),
    }


def test_the_sarif_document_validates_against_the_vendored_oasis_schema() -> None:
    schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
    for name, report in _cases().items():
        doc = export.sarif(report, where={WEB: {"uri": "k8s/web.yaml", "line": 3, "document": 0}}, files=["k8s"])
        try:
            jsonschema.validate(doc, schema)
        except jsonschema.ValidationError as exc:  # pragma: no cover - the message is the point
            pytest.fail(f"{name}: {exc.message} at {list(exc.absolute_path)}")
        run = doc["runs"][0]
        ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        for r in run["results"]:
            assert ids[r["ruleIndex"]] == r["ruleId"], name
            assert r["locations"], f"{name}: code scanning does not show a result with no location"


def test_both_documents_validate_with_the_validator_ci_runs(tmp_path: Path) -> None:
    """ajv, as CI runs it: Python's `jsonschema` cannot compile the OSCAL schema's Unicode property escapes."""
    node = shutil.which("node")
    probe = node and subprocess.run(
        [
            node,
            "-e",
            "Promise.all([import('ajv'),import('ajv-draft-04'),import('ajv-formats')]).then(()=>process.exit(0),()=>process.exit(1))",
        ],
        capture_output=True,
        check=False,
        cwd=ROOT,
    )
    if not node or not probe or probe.returncode != 0:
        pytest.skip("ajv is not installed: npm install --no-save ajv@8.17.1 ajv-formats@3.0.1 ajv-draft-04@1.0.0")
    for name, report in _cases().items():
        for kind, schema, doc in (
            ("sarif", SARIF_SCHEMA, export.sarif(report, files=["m.yaml"])),
            ("oscal", OSCAL_SCHEMA, export.assessment_results(report, timestamp=WHEN, import_ap="plans/ap.json")),
        ):
            path = tmp_path / f"{name}.{kind}.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            done = subprocess.run(
                [node, str(VALIDATOR), str(schema), str(path)], capture_output=True, text=True, check=False, cwd=ROOT
            )
            assert done.returncode == 0, f"{name} {kind}: {done.stdout}{done.stderr}"


# -- the command ---------------------------------------------------------------------------------------------------


def test_the_exit_code_is_the_reports_in_every_format(tmp_path: Path) -> None:
    for docs, accepted, want in (([_dep(), *BASE], ALL, 0), (MIXED, ALL, 1), ([_dep(), *BASE], frozenset(), 5)):
        files = _files(tmp_path, docs, accepted)
        codes = {
            fmt: _run(["posture", "contain", *files, *extra])[0]
            for fmt, extra in (
                ("text", []),
                ("json", ["--format", "json"]),
                ("sarif", ["--format", "sarif"]),
                ("oscal", ["--oscal"]),
                ("oscal-yaml", ["--oscal", "--format", "yaml"]),
            )
        }
        assert set(codes.values()) == {want}, codes


def test_oscal_as_yaml_is_the_same_document(tmp_path: Path) -> None:
    files = _files(tmp_path, MIXED)
    _, as_yaml, _ = _run(["posture", "contain", *files, "--oscal", "--format", "yaml"])
    _, as_json, _ = _run(["posture", "contain", *files, "--oscal", "--oscal-import-ap", "plans/ap.json"])
    loaded = yaml.safe_load(as_yaml)["assessment-results"]
    assert loaded["import-ap"]["href"] == oscal.NO_PLAN and "remarks" in loaded["import-ap"]
    assert json.loads(as_json)["assessment-results"]["import-ap"] == {"href": "plans/ap.json"}


@pytest.mark.parametrize(
    ("extra", "said"),
    [
        (["--format", "sarif", "--oscal"], "one document"),
        (["--oscal", "--format", "html"], "--oscal writes its document as JSON or YAML"),
        (["--format", "sarif", "--fix", "FIXED"], "--fix adds a remediation section"),
        (["--oscal", "--fix", "FIXED"], "--fix adds a remediation section"),
        (["--oscal-import-ap", "plans/ap.json"], "give --oscal too"),
        (["--oscal", "--oscal-import-ap", "C:\\plans\\ap.json"], "not a URI reference"),
        # A receipt (G517) binds the report, which an export replaces: neither is written beside the other.
        (["--format", "sarif", "--receipt", "RECEIPT"], "a receipt binds the report"),
        (["--oscal", "--receipt", "RECEIPT"], "a receipt binds the report"),
        (["--format", "sarif", "--verify-receipt", "RECEIPT"], "a receipt binds the report"),
        (["--oscal", "--verify-receipt", "RECEIPT"], "a receipt binds the report"),
    ],
)
def test_what_neither_document_carries_is_refused_not_dropped(tmp_path: Path, extra: list[str], said: str) -> None:
    extra = [str(tmp_path / "fixed.yaml") if x == "FIXED" else x for x in extra]
    extra = [str(tmp_path / "r.json") if x == "RECEIPT" else x for x in extra]
    rc, out, err = _run(["posture", "contain", *_files(tmp_path, MIXED), *extra])
    assert rc == 2 and out == "" and said in err, err
    assert not (tmp_path / "fixed.yaml").exists()
    assert not (tmp_path / "r.json").exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["posture", "controls", "--format", "sarif"],
        ["posture", "tripwires", "-f", "M", "--format", "sarif"],
        ["posture", "scan", "-f", "M", "--format", "sarif"],
        ["search", "route 503", "--format", "sarif"],
    ],
)
def test_every_other_command_still_refuses_sarif(tmp_path: Path, argv: list[str]) -> None:
    (m,) = _files(tmp_path, MIXED, None)[1:]
    rc, out, err = _run([m if x == "M" else x for x in argv])
    assert rc == 2 and out == ""
    # `posture netpol` has its own SARIF since G529; every command with no findings to put in one still refuses.
    assert "--format sarif is for `kube-noob audit`, `kube-noob posture contain` and `kube-noob posture netpol`" in err

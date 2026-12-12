"""Evidence that cannot show it lost nothing does not hold a `contained` verdict up (G531).

G528 said per source what was lost, what was checked and what no record could show, and then let the third change
nothing: `unproven` "changes no verdict, because no verdict rested on the file". One did. A report given an audit log
of three events, or one whose events carry no time, or a Falco host with one metrics snapshot, read `contained` and
exited 0 -- and what that `contained` meant was "no event in a file that could not have shown a missing one".

The rules this file holds:

- **An unproven source that an objective the report passed reads leaves the report undetermined, exit 5,** and the
  reason names the source and the first thing it could not prove.
- **"Reads" is per objective, from the readers** (`completeness.READS`): the audit log can take RC-1 to RC-5 and RC-8
  away, Falco and Tetragon RC-1, RC-3, RC-4 and RC-7, Hubble RC-4, CloudTrail RC-8. A source none of whose objectives
  the report passed for any workload is a caveat, said and changing nothing.
- **A source no file of which could pass a check is never `unproven`.** Hubble and CloudTrail are `unprovable`: a
  caveat in every renderer, negative evidence only. Giving one must not read worse than withholding it. What it
  says it lost, and what it shows happened, still take the verdict away.
- **`--accept-unproven` says what the report would read, and is not a verdict:** still undetermined, still exit 5.

The negative controls come first: evidence whose checks passed still exits 0, and so does evidence no passed
objective reads.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from kube_noob.containment import assess, cloud, completeness, export, html, profile, runtime, sensors
from kube_noob.containment.model import KNOWN_OBJECTIVES
from tests.test_containment_cloudtrail import ISSUER, _irsa
from tests.test_containment_evidence_completeness import (
    POLICY,
    SENSED_AT,
    WEB,
    _audit,
    _cli,
    _dense,
    _later,
    _pod,
    _sensed,
    _snapshot,
    _source,
)
from tests.test_containment_runtime import BASE, T0, _dep, _event
from tests.test_containment_sensors import _flow
from tests.test_containment_sideways import ALL

Doc = dict[str, Any]
ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "kube_noob" / "containment"
SPARSE = [_event("get", "configmaps", "x", at="2026-12-08T09:59:00Z"), _event("get", "configmaps", "y")]
EXEC = {"process_exec": {"process": {"binary": "/bin/ls"}}, "node_name": "n1", "time": "t"}
PROFILE = {
    "apiVersion": profile.API_VERSION,
    "kind": "ContainmentProfile",
    "spec": {"acceptedAssumptions": sorted(ALL)},
}
DROPPED = _flow(verdict="DROPPED")


def _section(report: Doc) -> Doc:
    return dict(report["evidenceCompleteness"])


# --- the negative controls -----------------------------------------------------------------------------------------


def test_the_negative_control_evidence_whose_checks_passed_still_reads_contained() -> None:
    """A dense log with no hole, from before the collection to after it, under a policy that writes everything."""
    report = _audit(_dense(), policy=POLICY)
    src = _source(report, "audit-log")
    assert report["verdict"] == "contained" and report["exitCode"] == 0
    assert src["state"] == "no gap found" and src["effect"] == "none"
    assert _section(report)["undetermined"] == []
    # Never "complete": what no audit log can show is still said, and is what it is -- not a check that failed.
    assert any("audit backend dropped nothing" in n for n in src["neverShown"])
    assert src["notProven"] == src["neverShown"]


def test_the_negative_control_a_falco_that_counted_no_drop_between_two_snapshots_still_reads_contained() -> None:
    report = _sensed([_snapshot(), _later()])
    src = _source(report, "falco")
    assert report["verdict"] == "contained" and report["exitCode"] == 0
    assert src["state"] == "no gap found" and src["reliedOnFor"] == ["RC-1", "RC-3", "RC-4", "RC-7"]


def _clouded(docs: list[Doc] | None = None, **more: Any) -> Doc:
    """A CloudTrail file whose one exchange is this cluster's, for an account in a namespace the review did not
    read: it lands on no workload here."""
    trail = cloud.read(json.dumps({"Records": [_irsa(subject="system:serviceaccount:elsewhere:default")]}))
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return assess.assess_documents(
        given, profile.Profile(ALL), input_digest="d" * 64, cloud=trail, clusters=(ISSUER,), **more
    )


def test_the_negative_control_a_cloud_trail_beside_no_rc8_assertion_is_a_caveat() -> None:
    """CloudTrail can only take RC-8 away, no workload here carries an RC-8 assertion, and no file of it could have
    passed a check: unprovable, a caveat, exit 0."""
    report = _clouded()
    src = _source(report, "cloud-events")
    assert report["verdict"] == "contained" and report["exitCode"] == 0
    assert "RC-8" not in report["workloads"][0]["objectives"]
    assert src["state"] == "unprovable" and src["failableChecks"] is False
    assert src["reads"] == ["RC-8"] and src["reliedOnFor"] == []
    assert src["effect"] == "caveat" and _section(report)["undetermined"] == []
    assert any("a caveat: supplied, and no file of this source" in x for x in assess.render_text(report))


def test_the_negative_control_an_unproven_source_no_passed_objective_reads_adds_no_reason() -> None:
    """Falco with one snapshot is unproven. Beside a workload none of whose RC-1, RC-3, RC-4 and RC-7 the report
    passed, its silence holds nothing up: a caveat, no reason, and the verdict is what the manifests made it."""
    docs = copy.deepcopy([_dep(), *BASE])
    docs[0]["spec"]["template"]["spec"]["hostPID"] = True
    read = sensors.read([json.dumps(_snapshot())])
    without = assess.assess_documents(copy.deepcopy(docs), profile.Profile(), input_digest="d" * 64)
    report = assess.assess_documents(docs, profile.Profile(), input_digest="d" * 64, sensors=read)
    src = _source(report, "falco")
    assert not {"RC-1", "RC-3", "RC-4", "RC-7"} & {
        o for o, state in report["workloads"][0]["objectives"].items() if state == "contained"
    }
    assert src["state"] == "unproven" and src["reliedOnFor"] == [] and src["effect"] == "caveat"
    assert src["caveat"].startswith("no objective this report passed reads this source")
    assert _section(report)["undetermined"] == []
    assert (report["verdict"], report["exitCode"]) == (without["verdict"], without["exitCode"]) == ("not-contained", 1)


def _hubble(events: list[Doc]) -> Doc:
    return _sensed(events)


def test_the_negative_control_hubble_flows_beside_a_contained_rc4_still_read_contained() -> None:
    """No Hubble file can show it lost no flow, so one that shows no loss is not held against the review: with it
    the report reads what it reads without it."""
    report = _hubble([DROPPED])
    src = _source(report, "hubble")
    assert report["workloads"][0]["objectives"]["RC-4"] == "contained"
    assert report["verdict"] == "contained" and report["exitCode"] == 0
    assert src["state"] == "unprovable" and src["failableChecks"] is False and src["proven"] == []
    assert src["effect"] == "caveat" and src["caveat"] == completeness.NEGATIVE_ONLY
    assert src["reliedOnFor"] == ["RC-4"] and _section(report)["undetermined"] == []
    assert report["evidenceCompleteness"]["state"] == "unprovable"


def test_a_hubble_that_says_it_lost_flows_is_still_undetermined() -> None:
    """Unprovable is about silence. A `lost_events` record is the source saying it lost something."""
    lost = {
        "lost_events": {"source": "OBSERVER_EVENTS_QUEUE", "num_events_lost": "12"},
        "node_name": "n1",
        "time": "2026-12-08T11:00:00Z",
    }
    report = _hubble([DROPPED, lost])
    src = _source(report, "hubble")
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    assert src["state"] == "incomplete" and src["effect"] == "undetermined" and "caveat" not in src


def test_a_hubble_flow_that_left_the_pod_still_takes_the_verdict_away() -> None:
    report = _hubble([_flow()])
    assert report["workloads"][0]["objectives"]["RC-4"] != "contained" and report["exitCode"] != 0
    assert _source(report, "hubble")["state"] == "unprovable"


def test_only_a_source_with_a_check_a_file_can_fail_is_ever_unproven() -> None:
    assert set(completeness.FAILABLE_CHECKS) == set(completeness.READS)
    assert {k for k, v in completeness.FAILABLE_CHECKS.items() if not v} == {"hubble", "gke", "ovn", "cloud-events"}
    # Tetragon has one (a canary seen), and passed none here: unproven, exit 5 -- not a caveat.
    report = _sensed([EXEC])
    src = _source(report, "tetragon")
    assert src["failableChecks"] is True and src["state"] == "unproven" and src["effect"] == "undetermined"
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5


# --- an unproven source an objective was passed on -----------------------------------------------------------------


def test_a_log_too_sparse_to_have_a_hole_found_in_it_does_not_hold_contained_up() -> None:
    report = _audit(SPARSE, policy=POLICY)
    src = _source(report, "audit-log")
    assert src["state"] == "unproven" and src["effect"] == "undetermined"
    assert src["reliedOnFor"] == ["RC-1", "RC-2", "RC-3", "RC-4", "RC-5"]
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    # No workload is undetermined by itself: the reason is the evidence, and it says which and what.
    assert [w["verdict"] for w in report["workloads"]] == ["contained"]
    (why,) = _section(report)["undetermined"]
    assert why.startswith("audit-log is unproven and RC-1, RC-2, RC-3, RC-4, RC-5 read contained for 1 workload(s)")
    assert src["notProven"][0] in why and "too few to tell a silence from a quiet cluster" in why


def test_events_with_no_time_do_not_hold_contained_up() -> None:
    undated = [
        {k: v for k, v in e.items() if k != "stageTimestamp"} | {"auditID": f"u{i}"} for i, e in enumerate(_dense(5))
    ]
    report = _audit([*_dense(), *undated], policy=POLICY)
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    (why,) = _section(report)["undetermined"]
    assert "audit-log is unproven" in why and "when 5 event(s) of the log were written" in why


def test_a_falco_host_with_one_metrics_snapshot_does_not_hold_contained_up() -> None:
    report = _sensed([_snapshot()])
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    (why,) = _section(report)["undetermined"]
    assert why.startswith("falco is unproven and RC-1, RC-3, RC-4, RC-7 read contained")
    assert "that falco on n1 dropped nothing: 1 dated metrics snapshot(s)" in why


def test_a_source_nothing_was_proven_about_found_no_gap_because_it_looked_for_none() -> None:
    """Tetragon's file can show a loss and never that there was none: with no canary seen, no check passed at all."""
    report = _sensed([EXEC])
    src = _source(report, "tetragon")
    assert src["proven"] == [] and src["state"] == "unproven" and src["failedChecks"] == 1
    assert report["verdict"] == "undetermined"
    (why,) = _section(report)["undetermined"]
    # The reason names the check it failed, never the line no file could have bettered (rt37 L1).
    assert "tetragon is unproven" in why and "that tetragon on n1 saw what ran there: no canary was seen there" in why
    assert "tetragon_observer_ringbuf_events_lost_total" not in why


def test_one_sources_proof_does_not_stand_in_for_anothers() -> None:
    """Falco proven and Tetragon not, both reading RC-1: no reader offers one as a second source for the other's
    assertion, so the unproven one still leaves the report undetermined."""
    report = _sensed([_snapshot(), _later(), EXEC])
    assert _source(report, "falco")["state"] == "no gap found"
    assert report["verdict"] == "undetermined"
    (why,) = _section(report)["undetermined"]
    assert why.startswith("tetragon is unproven")


def test_a_path_out_is_still_a_path_out_beside_unproven_evidence() -> None:
    """Undetermined is not worse than not-contained: the unproven log is said, and exit 1 stays exit 1."""
    exec_ = _event("create", "pods", "web-5d8f-x7k2q", sub="exec", ns="shop")
    docs = copy.deepcopy([_dep(), *BASE])
    docs[0]["spec"]["template"]["spec"]["hostPID"] = True
    log = runtime.read([json.dumps(e) for e in [*SPARSE, exec_]], since=T0)
    report = assess.assess_documents(docs, profile.Profile(ALL), input_digest="d" * 64, log=log)
    assert report["verdict"] == "not-contained" and report["exitCode"] == 1


# --- which objectives each source reads ----------------------------------------------------------------------------


def _named_in(*modules: str) -> set[str]:
    found: set[str] = set()
    for m in modules:
        found |= set(re.findall(r'"(RC-\d)"', (SRC / f"{m}.py").read_text(encoding="utf-8")))
    return found


@pytest.mark.parametrize(
    ("source", "modules"),
    [
        ("audit-log", ("runtime", "chains")),
        ("falco", ("sensors", "canary")),
        ("tetragon", ("sensors", "processes", "canary")),
        ("cloud-events", ("cloud",)),
    ],
)
def test_the_table_names_every_objective_a_sources_reader_names(source: str, modules: tuple[str, ...]) -> None:
    """A reader that starts taking another objective away must be added to the table, or its silence on that
    objective would hold a pass up unsaid."""
    reads = set(completeness.READS[source])
    assert _named_in(*modules) <= reads | ({"RC-8"} if source == "cloud-events" else set())
    assert reads <= set(KNOWN_OBJECTIVES) and "RC-6" not in reads


def test_the_table_has_a_row_for_every_source_the_section_can_name() -> None:
    assert set(completeness.READS) == {"audit-log", *completeness._SENSOR_BLIND, "cloud-events"}
    # `assess._clouded` writes RC-8 and nothing else; a flow, the only thing read from Hubble, is RC-4.
    assert completeness.READS["cloud-events"] == ("RC-8",) and completeness.READS["hubble"] == ("RC-4",)
    text = (SRC / "assess.py").read_text(encoding="utf-8")
    assert re.findall(r'setdefault\("(RC-\d)"', text.split("def _clouded(")[1].split("\ndef ")[0]) == ["RC-8"]


def test_the_document_carries_the_same_table() -> None:
    doc = (ROOT / "docs" / "runtime-security.md").read_text(encoding="utf-8")
    names = {"audit-log": "audit log", "falco": "Falco", "tetragon": "Tetragon", "hubble": "Hubble"}
    names |= {"gke": "GKE Dataplane V2", "ovn": "OVN-Kubernetes"}
    for source, reads in completeness.READS.items():
        shown = names.get(source, "CloudTrail")
        (row,) = re.findall(rf"^\| {shown} \| `{source}` \| ([^|]+) \|", doc, flags=re.M)
        assert tuple(re.findall(r"RC-\d", row)) == reads


# --- --accept-unproven ---------------------------------------------------------------------------------------------


def test_accept_unproven_says_what_the_report_would_read_and_is_not_a_verdict() -> None:
    log = runtime.read([json.dumps(e) for e in SPARSE], since=T0)
    docs = copy.deepcopy([_dep(), *BASE])
    report = assess.assess_documents(docs, profile.Profile(ALL), input_digest="d" * 64, log=log, accept_unproven=True)
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5
    trusted = _section(report)["ifUnprovenTrusted"]
    assert trusted["wouldRead"] == "contained" and trusted["note"].startswith("not a verdict")
    # Nothing in it can be read as the verdict or as an exit code.
    assert set(trusted) == {"wouldRead", "note"}


def test_accept_unproven_adds_nothing_when_nothing_was_unproven_and_nothing_without_it() -> None:
    log = runtime.read([json.dumps(e) for e in _dense()], since=T0)
    log.blind, log.policy_unread, log.policy_notes = [], [], []
    docs = copy.deepcopy([_dep(), *BASE])
    given = assess.assess_documents(docs, profile.Profile(ALL), input_digest="d" * 64, log=log, accept_unproven=True)
    assert given["verdict"] == "contained" and "ifUnprovenTrusted" not in _section(given)
    assert "ifUnprovenTrusted" not in _section(_audit(SPARSE, policy=POLICY))


def test_what_the_report_would_read_is_everything_else_it_already_is() -> None:
    """Trusting the unproven evidence does not trust away an unreadable document."""
    log = runtime.read([json.dumps(e) for e in SPARSE], since=T0)
    docs = [*copy.deepcopy([_dep(), *BASE]), "not an object"]
    report = assess.assess_documents(docs, profile.Profile(ALL), input_digest="d" * 64, log=log, accept_unproven=True)
    assert _section(report)["ifUnprovenTrusted"]["wouldRead"] == "undetermined"


# --- every renderer ------------------------------------------------------------------------------------------------


@pytest.fixture
def run(tmp_path: Path) -> list[str]:
    manifests = tmp_path / "m.yaml"
    manifests.write_text(yaml.safe_dump_all([_dep(), *BASE]), encoding="utf-8")
    prof = tmp_path / "profile.yaml"
    prof.write_text(
        yaml.safe_dump(PROFILE),
        encoding="utf-8",
    )
    audit = tmp_path / "audit.log"
    audit.write_text("\n".join(json.dumps(e) for e in SPARSE) + "\n", encoding="utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text(yaml.safe_dump(POLICY), encoding="utf-8")
    dense = tmp_path / "dense.log"
    dense.write_text("\n".join(json.dumps(e) for e in _dense()) + "\n", encoding="utf-8")
    return [
        "posture",
        "contain",
        "-f",
        str(manifests),
        "--profile",
        str(prof),
        "--collected-at",
        T0,
        "--audit-policy",
        str(policy),
        "--audit-log",
        str(audit),
    ]


UNPROVEN = "audit-log is unproven and RC-1, RC-2, RC-3, RC-4, RC-5 read contained for 1 workload(s)"


def test_the_command_exits_0_on_the_dense_log_and_5_on_the_sparse_one(run: list[str]) -> None:
    dense = str(Path(run[-1]).with_name("dense.log"))
    code, out, _ = _cli([*run[:-1], dense])
    assert code == 0 and "containment: contained (exit 0)" in out and "UNDETERMINED" not in out
    assert "audit-log: no gap found (0 lost" in out
    code, out, _ = _cli(run)
    assert code == 5 and "containment: undetermined (exit 5)" in out
    assert f"  UNDETERMINED: {UNPROVEN}" in out and "--accept-unproven also says" in out
    assert "the report is undetermined although no workload is" in out


@pytest.mark.parametrize("form", ["text", "json", "yaml", "sarif", "html", "oscal"])
def test_accept_unproven_never_yields_exit_0_in_any_format(run: list[str], form: str) -> None:
    flags = ["--oscal", "--format", "json"] if form == "oscal" else ["--format", form]
    code, out, _ = _cli([*run, "--accept-unproven", *flags])
    assert code == 5
    assert "not a verdict" in out and "contained" in out


def test_the_text_report_says_undetermined_before_what_it_would_read(run: list[str]) -> None:
    code, out, _ = _cli([*run, "--accept-unproven"])
    assert code == 5 and out.startswith("containment: undetermined (exit 5)")
    (line,) = [x for x in out.splitlines() if "--accept-unproven" in x]
    assert line.startswith("  UNDETERMINED all the same (--accept-unproven): trusting the unproven evidence, ")
    assert "the report would read 'contained'; not a verdict" in line
    assert line.endswith("the verdict is undetermined and the assessment's exit code is 5")


def test_the_json_and_yaml_reports_carry_the_reason_and_what_it_would_read(run: list[str]) -> None:
    code, out, _ = _cli([*run, "--accept-unproven", "--format", "json"])
    report = json.loads(out)
    assert code == 5 and report["verdict"] == "undetermined" and report["exitCode"] == 5
    section = report["evidenceCompleteness"]
    assert section["undetermined"][0].startswith(UNPROVEN)
    assert section["ifUnprovenTrusted"]["wouldRead"] == "contained"
    code, out, _ = _cli([*run, "--accept-unproven", "--format", "yaml"])
    assert code == 5 and yaml.safe_load(out)["evidenceCompleteness"] == section


def test_the_sarif_document_carries_the_unproven_source_as_a_failing_result(run: list[str]) -> None:
    """`kind: fail`, `level: error`, classified an evidence gap, on a run that exits 5 (G520): a consumer that reads
    only `level` must not see a clean file."""
    from tests.test_sarif_kind_level import SCHEMA

    code, out, _ = _cli([*run, "--accept-unproven", "--format", "sarif"])
    doc = json.loads(out)
    jsonschema.validate(doc, SCHEMA)
    sarif_run = doc["runs"][0]
    (result,) = [r for r in sarif_run["results"] if r["properties"].get("source") == export.UNPROVEN_SOURCE]
    assert code == 5 and result["ruleId"] == export.UNDETERMINED_RULE
    assert (result["kind"], result["level"]) == ("fail", "error")
    assert result["properties"]["classification"] == "evidence-gap"
    assert result["properties"]["reasonDetails"][0]["kind"] == "evidence-unproven"
    assert UNPROVEN in result["message"]["text"]
    invocation = sarif_run["invocations"][0]
    assert invocation["exitCode"] == 5 and invocation["properties"]["verdict"] == "undetermined"
    (note,) = [
        n
        for n in invocation["toolExecutionNotifications"]
        if (n.get("properties") or {}).get("kind") == "if-unproven-trusted"
    ]
    # A note, never a result: what the report would read is not something the run found.
    assert note["level"] == "note" and note["properties"] == {
        "kind": "if-unproven-trusted",
        "wouldRead": "contained",
        "verdict": "undetermined",
    }
    assert "not a verdict" in note["message"]["text"]
    assert not any("would read" in r["message"]["text"] for r in sarif_run["results"])


def test_the_sarif_document_of_the_dense_log_has_no_such_result(run: list[str]) -> None:
    dense = str(Path(run[-1]).with_name("dense.log"))
    code, out, _ = _cli([*run[:-1], dense, "--accept-unproven", "--format", "sarif"])
    sarif_run = json.loads(out)["runs"][0]
    assert code == 0 and sarif_run["results"] == []
    assert "if-unproven-trusted" not in out and "not a verdict" not in out


def test_the_oscal_document_carries_the_reason_the_effect_and_what_it_would_read(run: list[str]) -> None:
    code, out, _ = _cli([*run, "--accept-unproven", "--oscal", "--format", "json"])
    result = json.loads(out)["assessment-results"]["results"][0]
    assert code == 5
    props = {p["name"]: p for p in result["props"]}
    assert props["verdict"]["value"] == "undetermined" and props["exit-code"]["value"] == "5"
    assert props["if-unproven-trusted"]["value"] == "contained"
    assert props["if-unproven-trusted"]["remarks"].startswith("not a verdict")
    gaps = [o for o in result["observations"] if o["title"] == "Containment report undetermined"]
    assert any(UNPROVEN in o["description"] for o in gaps)
    (source,) = [o for o in result["observations"] if o["title"] == "Evidence completeness: audit-log"]
    said = [(p["name"], p["value"]) for p in source["props"]]
    assert ("evidence-completeness", "unproven") in said and ("evidence-completeness-effect", "undetermined") in said
    assert [v for n, v in said if n == "evidence-relied-on-for"] == ["RC-1", "RC-2", "RC-3", "RC-4", "RC-5"]


def test_the_html_page_says_undetermined_and_what_it_would_read_is_not_its_headline(run: list[str]) -> None:
    code, out, _ = _cli([*run, "--accept-unproven", "--format", "html"])
    assert code == 5
    assert "Unproven, and an objective was passed on it: the report is undetermined" in out
    assert "audit-log is unproven and RC-1" in out
    assert "<b>Undetermined all the same.</b>" in out and "the report would read <b>contained</b>" in out
    report = _audit(SPARSE, policy=POLICY)
    report["evidenceCompleteness"]["undetermined"] = "gone"
    assert "Part of this section is unreadable" in html.render_html(report)


def test_the_mcp_tool_returns_the_same_verdict_and_never_a_pass() -> None:
    from kube_noob.config import load_settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    def ask(events: list[Doc], **more: Any) -> Doc:
        out = Toolkit(load_settings()).containment_assess(
            ContainmentIn(
                manifests=yaml.safe_dump_all([_dep(), *BASE]),
                profile=yaml.safe_dump(PROFILE),
                audit_log="\n".join(json.dumps(e) for e in events),
                audit_policy=yaml.safe_dump(POLICY),
                collected_at=T0,
                **more,
            )
        )
        return out if isinstance(out, dict) else out.model_dump()

    # The negative control first.
    assert (ask(_dense())["verdict"], ask(_dense())["exitCode"]) == ("contained", 0)
    plain = ask(SPARSE)
    assert (plain["verdict"], plain["exitCode"]) == ("undetermined", 5)
    assert plain["evidenceCompleteness"]["undetermined"][0].startswith(UNPROVEN)
    assert "ifUnprovenTrusted" not in plain["evidenceCompleteness"]
    given = ask(SPARSE, accept_unproven=True)
    assert (given["verdict"], given["exitCode"]) == ("undetermined", 5)
    assert given["evidenceCompleteness"]["ifUnprovenTrusted"]["wouldRead"] == "contained"


def test_the_workload_this_file_reviews_is_the_one_the_completeness_tests_review() -> None:
    assert _audit(_dense(), policy=POLICY)["workloads"][0]["workload"] == WEB


@pytest.mark.parametrize("form", ["text", "json", "yaml", "sarif", "html", "oscal"])
def test_hubble_flows_exit_0_with_the_caveat_in_every_renderer(run: list[str], form: str) -> None:
    flows = Path(run[-1]).with_name("hubble.json")
    flows.write_text(json.dumps(DROPPED) + "\n", encoding="utf-8")
    dense = str(Path(run[-1]).with_name("dense.log"))
    flags = ["--oscal", "--format", "json"] if form == "oscal" else ["--format", form]
    code, out, _ = _cli([*run[:-1], dense, "--sensor-events", str(flows), *flags])
    assert code == 0
    assert "negative evidence only" in out and "unprovable" in out
    if form == "text":
        assert (
            "containment: contained (exit 0)" in out and "  hubble: unprovable (0 lost, 0 proven, 1 not proven)" in out
        )
        assert "    a caveat: supplied, and no file of this source can be shown to have no gap" in out
        assert "UNDETERMINED" not in out
    if form == "sarif":
        sarif_run = json.loads(out)["runs"][0]
        assert sarif_run["results"] == []
        (note,) = [
            n
            for n in sarif_run["invocations"][0]["toolExecutionNotifications"]
            if (n.get("properties") or {}).get("kind") == "evidence-caveat"
        ]
        assert note["level"] == "note" and note["properties"]["source"] == "hubble"
    if form == "oscal":
        result = json.loads(out)["assessment-results"]["results"][0]
        (source,) = [o for o in result["observations"] if o["title"] == "Evidence completeness: hubble"]
        said = {p["name"]: p for p in source["props"]}
        assert said["evidence-completeness"]["value"] == "unprovable"
        assert said["evidence-completeness-effect"]["value"] == "caveat"
        assert "negative evidence only" in said["evidence-caveat"]["remarks"]


def test_the_receipt_records_accept_unproven_with_the_other_flags(run: list[str], tmp_path: Path) -> None:
    receipt = tmp_path / "receipt.json"
    code, _, err = _cli([*run, "--accept-unproven", "--receipt", str(receipt)])
    assert code == 5, err
    assert json.loads(receipt.read_text(encoding="utf-8"))["payload"]["settings"]["acceptUnproven"] is True
    plain = tmp_path / "plain.json"
    _cli([*run, "--receipt", str(plain)])
    assert json.loads(plain.read_text(encoding="utf-8"))["payload"]["settings"]["acceptUnproven"] is False


# --- rt37: a proof that proved nothing ------------------------------------------------------------------------------
#
# The negative controls are the ones above and in tests/test_containment_evidence_completeness.py: two different
# snapshots that span the collection, over which the event count rose, still read contained; so does the dense log.

EARLY = "2026-12-08T10:30:00.000000000Z"


def _falco_state(events: list[Doc], docs: list[Doc] | None = None, since: str | None = SENSED_AT) -> tuple[Doc, Doc]:
    report = _sensed(events, docs, since)
    return report, _source(report, "falco")


def test_the_negative_control_two_snapshots_that_span_the_collection_and_count_more_events_are_proof() -> None:
    report, src = _falco_state([_snapshot(), _later()])
    assert report["exitCode"] == 0 and src["state"] == "no gap found" and src["notProven"] == src["neverShown"]
    (said,) = src["proven"]
    assert "(2 metrics snapshots, no restart between them), from before the input was collected" in said
    # Out of order in the file is the same evidence: they are read by their times.
    assert _falco_state([_later(), _snapshot()])[1]["state"] == "no gap found"


@pytest.mark.parametrize(
    ("events", "why"),
    [
        ([_snapshot(), _snapshot()], "1 dated metrics snapshot(s) (1 line(s) repeat a snapshot already read"),
        ([_snapshot(), _snapshot(**{"scap.n_evts": 191234})], "two at different times are needed"),
        ([_snapshot(), _later(**{"scap.n_evts": 91234})], "scap.n_evts does not rise from its first snapshot"),
        (
            [_snapshot(), _snapshot() | {"time": "2026-12-08T11:00:00.000000001Z"}],
            "two at different times are needed",
        ),
        ([_snapshot() | {"time": "yesterday"}, _later() | {"time": "later"}], "carry no time that can be read"),
        ([_snapshot(), _later() | {"time": "t"}], "carry no time that can be read"),
    ],
    ids=["the-same-line-twice", "one-moment", "no-more-events", "a-nanosecond-apart", "no-times", "one-time"],
)
def test_snapshots_that_are_one_moment_or_in_no_order_prove_no_drop(events: list[Doc], why: str) -> None:
    """rt37 H1: each of these read "no gap found" and exited 0."""
    report, src = _falco_state(events)
    assert src["proven"] == [] and src["state"] == "unproven", src
    assert any(why in n for n in src["notProven"]), src["notProven"]
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5


def test_one_falco_file_given_twice_is_one_file(run: list[str], tmp_path: Path) -> None:
    """rt37 H1 at the command: the file under two flags, and two copies of it in --evidence."""
    one = tmp_path / "falco.json"
    one.write_text(json.dumps(_snapshot()) + "\n", encoding="utf-8")
    base = [*run[:8], "--collected-at", SENSED_AT]
    code, out, _ = _cli([*base, "--sensor-events", str(one), "--sensor-events", str(one)])
    assert code == 5 and "UNDETERMINED: falco is unproven" in out and "repeat a snapshot already read" in out
    copies = tmp_path / "evidence"
    copies.mkdir()
    for name in ("a.json", "b.json"):
        (copies / name).write_text(one.read_text(encoding="utf-8"), encoding="utf-8")
    code, out, _ = _cli([*base, "--evidence", str(copies)])
    assert code == 5 and "UNDETERMINED: falco is unproven" in out
    # The negative control, through the same flags: two different snapshots in two files.
    two = tmp_path / "later.json"
    two.write_text(json.dumps(_later()) + "\n", encoding="utf-8")
    code, out, _ = _cli([*base, "--sensor-events", str(one), "--sensor-events", str(two)])
    assert code == 0 and "falco: no gap found" in out


def test_falco_proves_nothing_since_a_collection_its_snapshots_do_not_span() -> None:
    """rt37 M3: two snapshots from 2020 proved no drop for a review collected in 2026."""
    old = [_snapshot() | {"time": "2020-01-01T00:00:00Z"}, _later() | {"time": "2020-01-01T01:00:00Z"}]
    report, src = _falco_state(old)
    assert report["exitCode"] == 5 and src["state"] == "unproven"
    assert any("the input was collected at 2026-12-08T11:00:00+00:00, outside them" in n for n in src["notProven"])
    # Collected before the first snapshot: what was dropped between is in no snapshot.
    assert _falco_state([_snapshot(), _later()], since="2026-12-08T10:00:00Z")[1]["state"] == "unproven"
    # And with no time given at all, nothing says the snapshots are of the review.
    report, src = _falco_state([_snapshot(), _later()], since=None)
    assert report["exitCode"] == 5 and any("no --collected-at says when" in n for n in src["notProven"])


def test_a_node_a_reviewed_pod_runs_on_with_no_heartbeat_is_not_proven() -> None:
    """rt37 M3: Falco proven on n1 read "no gap found" for a review whose pod runs on n2."""
    docs = [_dep(), *BASE, _pod("n2")]
    report, src = _falco_state([_snapshot(), _later()], docs)
    assert report["exitCode"] == 5 and src["state"] == "unproven"
    assert any(n.startswith("that falco on n2 dropped nothing: the file holds no drop event") for n in src["notProven"])
    assert "that falco on n2 dropped nothing" in _section(report)["undetermined"][0]
    # The negative control: the pod on the node the snapshots are from.
    report, src = _falco_state([_snapshot(), _later()], [_dep(), *BASE, _pod("n1")])
    assert report["exitCode"] == 0 and src["state"] == "no gap found"


def test_a_heartbeat_that_names_no_host_is_never_a_hosts_proof() -> None:
    """rt37 L4: two Falcos that name no host were one host with two snapshots."""
    first, second = _snapshot(""), _later("")
    for snap in (first, second):
        del snap["output_fields"]["evt.hostname"]
    report, src = _falco_state([first, second])
    assert src["proven"] == [] and report["exitCode"] == 5
    assert any("name no host" in n and "cannot be told apart" in n for n in src["notProven"])


CANARY_DOCS_AT = "2026-12-10T10:00:00Z"


def _canaried(events: list[Doc]) -> Doc:
    from tests.test_containment_canary import DOCS, NONCE

    read = sensors.read(json.dumps(e) for e in events)
    return assess.assess_documents(
        copy.deepcopy(DOCS),
        profile.Profile(ALL),
        input_digest="d" * 64,
        sensors=read,
        canary=NONCE,
        collected_at=CANARY_DOCS_AT,
    )


def test_the_negative_control_a_tetragon_canary_on_every_node_is_no_gap_found() -> None:
    from tests.test_containment_canary import DB_POD, WEB_POD, _tetragon_canary

    report = _canaried([_tetragon_canary(WEB_POD), _tetragon_canary(DB_POD)])
    assert _source(report, "tetragon")["state"] == "no gap found" and report["exitCode"] == 0


def test_one_tetragon_canary_does_not_cover_the_node_it_was_not_seen_on() -> None:
    """rt37 H2: one canary seen anywhere read "no gap found" for every node the file named."""
    from tests.test_containment_canary import DB_POD, WEB_POD, _tetragon_canary

    elsewhere = {"process_exec": {"process": {"binary": "/bin/ls"}}, "node_name": "n3", "time": "t"}
    report = _canaried([_tetragon_canary(WEB_POD), _tetragon_canary(DB_POD), elsewhere])
    src = _source(report, "tetragon")
    assert src["state"] == "unproven" and report["exitCode"] == 5
    assert any(
        n.startswith("that tetragon on n3 saw what ran there: no canary was seen there") for n in src["notProven"]
    )


def test_a_falco_canary_never_covers_a_tetragon_node() -> None:
    """rt37 H2: Falco's canaries on n1 and n2, Tetragon's on n1 only, and Tetragon records from n2."""
    from tests.test_containment_canary import DB_POD, WEB_POD, _falco_canary, _tetragon_canary

    on_n2 = {"process_exec": {"process": {"binary": "/bin/ls"}}, "node_name": "n2", "time": "t"}
    report = _canaried([_falco_canary(WEB_POD), _falco_canary(DB_POD), _tetragon_canary(WEB_POD), on_n2])
    assert _source(report, "falco")["state"] == "no gap found"
    src = _source(report, "tetragon")
    assert src["canaryNodes"] == ["n1"] and src["state"] == "unproven"
    assert any("that tetragon on n2 saw what ran there" in n for n in src["notProven"])
    assert report["exitCode"] == 5 and _section(report)["undetermined"][0].startswith("tetragon is unproven")
    # Without Tetragon's records from n2 it is still asked about n2: a reviewed pod runs there (rt37 M3).
    report = _canaried([_falco_canary(WEB_POD), _falco_canary(DB_POD), _tetragon_canary(WEB_POD)])
    assert _source(report, "tetragon")["state"] == "unproven" and report["exitCode"] == 5


def _at(second: float, i: int) -> Doc:
    from datetime import UTC, datetime, timedelta

    when = datetime(2026, 12, 8, 9, 59, 50, tzinfo=UTC) + timedelta(seconds=second)
    return _event("get", "configmaps", "x", at=when.isoformat().replace("+00:00", "Z")) | {"auditID": f"i{i}"}


def test_a_log_of_three_instants_repeated_has_no_rhythm() -> None:
    """rt37 H3: 120 lines at three times had a median interval of zero, fell to the 30 s floor, and proved no hole."""
    events = [_at(20 * (i % 3), i) for i in range(120)]
    report = _audit(events, policy=POLICY)
    src = _source(report, "audit-log")
    assert src["files"][0]["medianIntervalSeconds"] is None and src["silenceThresholdSeconds"] is None
    assert not any("no silence longer" in p for p in src["proven"])
    assert any("120 dated event(s) at 3 different time(s) are too few" in n for n in src["notProven"])
    assert report["verdict"] == "undetermined" and report["exitCode"] == 5


def test_the_negative_control_a_dense_log_written_at_every_stage_still_has_its_rhythm() -> None:
    """A real log writes RequestReceived and ResponseComplete for one request at one time: twice the lines, the
    same instants, and the same rhythm."""
    events = []
    for e in _dense():
        events += [e | {"stage": "RequestReceived"}, e]
    report = _audit(events, policy=POLICY)
    src = _source(report, "audit-log")
    assert report["verdict"] == "contained" and src["state"] == "no gap found"
    assert src["files"][0]["medianIntervalSeconds"] == 2.0 and src["silenceThresholdSeconds"] == 40.0
    assert runtime.Span(times=runtime.array("d", [1.0] * 500)).median is None  # never zero: one instant is none


def test_an_empty_file_beside_a_full_log_is_a_reason(run: list[str], tmp_path: Path) -> None:
    """rt37 L3."""
    dense = str(Path(run[-1]).with_name("dense.log"))
    empty = tmp_path / "rotated.log"
    empty.write_text("", encoding="utf-8")
    code, out, _ = _cli([*run[:-1], dense, "--audit-log", str(empty)])
    assert code == 5 and f"the log file {empty} is empty: an empty file is not a log in which nothing happened" in out
    code, out, _ = _cli([*run[:-1], dense])  # the negative control
    assert code == 0 and "is empty" not in out


# --- rt37 M2: flow logs with no source, and a file with nothing in it ----------------------------------------------


@pytest.mark.parametrize("form", ["text", "json", "yaml", "sarif", "html", "oscal"])
@pytest.mark.parametrize("source", ["gke", "ovn"])
def test_gke_and_ovn_flow_logs_are_named_sources_and_caveats_in_every_renderer(
    run: list[str], tmp_path: Path, source: str, form: str
) -> None:
    from tests.test_containment_sensors import _acl, _gke_record

    line = (
        json.dumps(_gke_record({"instance": "34.120.0.10"}, disposition="deny"))
        if source == "gke"
        else _acl("34.120.0.10", verdict="drop")
    )
    flows = tmp_path / "flows.log"
    flows.write_text(line + "\n", encoding="utf-8")
    dense = str(Path(run[-1]).with_name("dense.log"))
    flags = ["--oscal", "--format", "json"] if form == "oscal" else ["--format", form]
    code, out, _ = _cli([*run[:-1], dense, "--sensor-events", str(flows), *flags])
    assert code == 0 and "negative evidence only" in out and "unprovable" in out
    if form == "json":
        section = json.loads(out)["evidenceCompleteness"]
        (src,) = [s for s in section["sources"] if s["source"] == source]
        assert src["state"] == "unprovable" and src["reads"] == ["RC-4"] and src["effect"] == "caveat"
        assert section["state"] == "unprovable"
    if form == "text":
        assert f"  {source}: unprovable (0 lost, 0 proven, 1 not proven)" in out


def test_an_empty_sensor_file_is_a_reason_and_never_unproven_at_exit_0(run: list[str], tmp_path: Path) -> None:
    empty = tmp_path / "falco.json"
    empty.write_text("\n", encoding="utf-8")
    dense = str(Path(run[-1]).with_name("dense.log"))
    code, out, _ = _cli([*run[:-1], dense, "--sensor-events", str(empty)])
    assert code == 5
    assert f"the sensor file {empty} holds no record: an empty file is not a sensor that saw nothing" in out
    # Beside a file that holds something, the empty one is still named.
    full = tmp_path / "later.json"
    full.write_text(json.dumps(DROPPED) + "\n", encoding="utf-8")
    code, out, _ = _cli([*run[:-1], dense, "--sensor-events", str(full), "--sensor-events", str(empty)])
    assert code == 5 and f"the sensor file {empty} holds no record" in out


def test_evidence_with_no_source_to_name_is_never_unproven_at_exit_0() -> None:
    """Whatever a reader makes of a file, a section that names no source says so as a reason."""
    section: Doc = {"state": "unproven", "sources": [], "note": ""}
    assert completeness.rely(section, [{"objectives": {"RC-1": "contained"}}]) == section["undetermined"] != []
    report = _sensed([])
    assert report["evidenceCompleteness"]["sources"] == [] and report["exitCode"] == 5


# --- rt37 M1: the note beside a verdict that is not undetermined ---------------------------------------------------


@pytest.mark.parametrize("form", ["text", "json", "yaml", "sarif", "html", "oscal"])
def test_beside_a_proven_path_out_the_note_names_the_verdict_the_report_has(run: list[str], form: str) -> None:
    """It said "the verdict is undetermined and the exit code is 5" on a report that was not-contained, exit 1."""
    docs = copy.deepcopy([_dep(), *BASE])
    docs[0]["spec"]["template"]["spec"]["hostPID"] = True
    Path(run[3]).write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    flags = ["--oscal", "--format", "json"] if form == "oscal" else ["--format", form]
    code, out, _ = _cli([*run, "--accept-unproven", *flags])
    assert code == 1
    out = " ".join(out.split())  # YAML folds a long line
    assert "the verdict is not-contained and the assessment" in out and "exit code is 1" in out
    assert "the verdict is undetermined" not in out and "exit code is 5" not in out
    assert "Undetermined all the same" not in out and "UNDETERMINED all the same" not in out
    if form == "text":
        assert " NOT-CONTAINED all the same (--accept-unproven): " in out
    if form == "sarif":
        (note,) = [
            n
            for n in json.loads(out)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            if (n.get("properties") or {}).get("kind") == "if-unproven-trusted"
        ]
        assert note["properties"]["verdict"] == "not-contained" and note["properties"]["wouldRead"] == "not-contained"


def test_the_fix_line_says_its_verdicts_are_from_the_manifests_alone(run: list[str], tmp_path: Path) -> None:
    """rt37 L2: "the fixed manifests read contained (exit 0)" beside a report that exits 5 on its evidence."""
    code, out, _ = _cli([*run, "--fix", str(tmp_path / "fixed.yaml")])
    assert code == 5
    (line,) = [x for x in out.splitlines() if x.startswith("fix: ")]
    assert line.startswith("fix: from the manifests alone, without the runtime evidence, the fixed manifests read ")


def test_a_report_the_test_helper_rewrote_cannot_be_taken_for_a_real_one() -> None:
    """rt37 L5."""
    from tests.containment_as_read import TRUSTED_BY_A_TEST, trusting

    log = runtime.read([json.dumps(e) for e in SPARSE], since=T0)
    real = assess.assess_documents(
        copy.deepcopy([_dep(), *BASE]), profile.Profile(ALL), input_digest="d" * 64, log=log, accept_unproven=True
    )
    rewritten = trusting(real)
    section = rewritten["evidenceCompleteness"]
    assert rewritten["verdict"] == "contained" and section[TRUSTED_BY_A_TEST] is True
    assert (
        section["undetermined"] == []
        and section["undeterminedBeforeTrusting"] == real["evidenceCompleteness"]["undetermined"]
    )
    assert "ifUnprovenTrusted" not in section and TRUSTED_BY_A_TEST not in real["evidenceCompleteness"]


def test_the_backstops_a_source_with_a_check_and_none_passed_and_a_reason_that_names_no_limit() -> None:
    """Every reader now says which check failed, so these two are reached by no file a test can write. They are held
    here, where they are decided: a source that has a check and passed none is unproven with or without a line saying
    so, and a reason never falls back on a line no file could have bettered (rt37 L1)."""
    assert completeness._state("tetragon", [], [], []) == "unproven"
    assert completeness._state("hubble", [], [], []) == "unprovable"
    assert completeness._state("tetragon", [], ["a canary"], []) == "no gap found"
    limit = "what the kernel ring buffer lost"
    src: Doc = {
        "source": "tetragon",
        "state": "unproven",
        "notProven": [limit],
        "neverShown": [limit],
        "failedChecks": 0,
    }
    section: Doc = {"state": "unproven", "sources": [src | {"nodes": ["n1"]}], "note": ""}
    (why,) = completeness.rely(section, [{"objectives": {"RC-1": "contained"}}])
    assert why.endswith("not proven: no canary was seen on n1: run `posture tripwires --canary`") and limit not in why
    audit: Doc = src | {"source": "audit-log"}
    (why,) = completeness.rely(
        {"state": "unproven", "sources": [audit], "note": ""}, [{"objectives": {"RC-1": "contained"}}]
    )
    assert why.endswith("not proven: no check on it passed") and limit not in why

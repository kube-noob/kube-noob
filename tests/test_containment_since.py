"""`posture contain --since PREVIOUS` (G523): what got worse since the last review, and nothing turned into a pass.

The rules this file holds:

- **The negative control is quiet**: the same inputs twice give nothing worse, nothing reappeared, nothing closed,
  a comparable pair, `regressed: false`, and the assessment's exit code.
- **Each change is named**: worse, better, same, new and gone per workload, each objective's change, a proven path
  the previous report did not list (`pathsReappeared`), and a new workload that is not contained.
- **A path is closed only on a decided objective with nothing unread**; one whose objective is undetermined now, or
  in a run that could not read everything it was given, is `unknown`. Closed is never proof, and better is not either:
  the exit code stays the assessment's.
- **A Pod is counted under the owner G516 finds for it**, unless it reads worse than its owner.
- **`since.summary` counts each change and says `regressed`**, and the exit code is always the assessment's: a
  comparison neither raises nor lowers it. There is no `--fail-on-worse`.
- **A previous file that is not one is refused** (exit 4), and one that is not there, or the wrong kind of path, is a
  usage error (exit 2).
- **Every renderer says it**, and the SARIF `baselineState` values are the schema's.
"""

from __future__ import annotations

import copy
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import admission, profile, since
from kube_noob.containment.model import Edge, ObjectiveResult, Source
from tests.test_containment_sideways import ALL, BASE, NS, RESTRICTED, _dep, _grant

ROOT = Path(__file__).resolve().parent.parent
SARIF_SCHEMA = json.loads((ROOT / "tests" / "fixtures" / "sarif" / "sarif-schema-2.1.0.json").read_text("utf-8"))
Doc = dict[str, Any]
WEB, BAD, OLD, NEW, KEEP = (f"Deployment/{NS}/{n}" for n in ("web", "bad", "old", "new", "keep"))
PRIVILEGED = {"securityContext": {**RESTRICTED, "privileged": True}}
#: A token mounted and a Role that reads Secrets: a proven RC-2 and RC-3 path, which only the RBAC objects make.
TOKEN = {"automountServiceAccountToken": True}
SECRETS = _grant([{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}])


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)


def _main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class Run:
    """Manifests and a profile in ``tmp_path``, and the command over them."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.n = 0

    def files(self, docs: list[Any], accepted: frozenset[str] = ALL) -> list[str]:
        self.n += 1
        m = self.root / f"m{self.n}.yaml"
        m.write_text(yaml.safe_dump_all(copy.deepcopy(docs)), encoding="utf-8")
        p = self.root / f"p{self.n}.yaml"
        body = {
            "apiVersion": profile.API_VERSION,
            "kind": profile.KIND,
            "spec": {"acceptedAssumptions": sorted(accepted)},
        }
        p.write_text(yaml.safe_dump(body), encoding="utf-8")
        return ["-f", str(m), "--profile", str(p)]

    def review(self, docs: list[Any], accepted: frozenset[str] = ALL, name: str = "previous.json") -> Path:
        _code, out, err = _main(["posture", "contain", *self.files(docs, accepted), "--format", "json"])
        assert out, err
        path = self.root / name
        path.write_text(out, encoding="utf-8")
        return path

    def since(
        self, previous: Path, docs: list[Any], *extra: str, accepted: frozenset[str] = ALL, fmt: str = "json"
    ) -> tuple[int, Any, str]:
        code, out, err = _main(
            ["posture", "contain", *self.files(docs, accepted), "--since", str(previous), "--format", fmt, *extra]
        )
        if fmt in {"json", "sarif"} and out:
            return code, json.loads(out), err
        return code, out, err


def _plain(run: Run, docs: list[Any], accepted: frozenset[str] = ALL) -> int:
    code, _out, _err = _main(["posture", "contain", *run.files(docs, accepted), "--format", "json"])
    return code


# -- the negative control -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("docs", "expected"), [([_dep(), *BASE], 0), ([_dep(), _dep("bad", container=PRIVILEGED), *BASE], 1)]
)
def test_the_negative_control_the_same_inputs_twice_change_nothing(
    tmp_path: Path, docs: list[Doc], expected: int
) -> None:
    run = Run(tmp_path)
    previous = run.review(docs)
    code, report, err = run.since(previous, docs)
    s = report["since"]
    assert (code, report["exitCode"]) == (expected, expected) and "assessmentExitCode" not in report, err
    assert s["comparable"] is True and s["notComparable"] == []
    assert s["bundle"]["change"] == "same"
    assert s["summary"] == {
        "regressed": False,
        "worse": 0,
        "objectivesWorse": 0,
        "bundleWorse": False,
        "reappeared": 0,
        "newNotContained": 0,
        "notCompared": 0,
        "better": 0,
        "closed": 0,
        "unknown": 0,
    }
    assert s["counts"] == {"worse": 0, "better": 0, "same": len(report["workloads"]), "new": 0, "gone": 0}
    assert (s["workloads"], s["pathsReappeared"], s["pathsClosed"], s["pathsUnknown"]) == ([], [], [], [])
    # The report is the one --format json prints without --since: the edges kept to compare with are not in it.
    assert not [w for w in report["workloads"] if "edges" in w or "everyReason" in w]
    code, text, _ = run.since(previous, docs, fmt="text")
    assert "regressed: false;" in text.splitlines()[0] and code == expected


# -- each change ----------------------------------------------------------------------------------------------------


def test_each_change_is_named_per_workload_and_objective(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(), _dep("bad", container=PRIVILEGED), _dep("keep"), _dep("old"), *BASE])
    now = [_dep(container=PRIVILEGED), _dep("bad"), _dep("keep"), _dep("new", {"hostPID": True}), *BASE]
    code, report, _ = run.since(previous, now)
    s = report["since"]
    by = {w["workload"]: w for w in s["workloads"]}
    assert {r: (w["was"], w["now"], w["change"]) for r, w in by.items()} == {
        WEB: ("contained", "not-contained", "worse"),
        BAD: ("not-contained", "contained", "better"),
        OLD: ("contained", None, "gone"),
        NEW: (None, "not-contained", "new"),
    }
    assert s["counts"] == {"worse": 1, "better": 1, "same": 1, "new": 1, "gone": 1}
    assert by[WEB]["objectives"]["RC-1"] == {"was": "contained", "now": "not-contained", "change": "worse"}
    assert by[BAD]["objectives"]["RC-1"]["change"] == "better"
    assert s["worse"] == [{"workload": WEB, "was": "contained", "now": "not-contained"}]
    assert {(o["workload"], o["objective"]) for o in s["objectivesWorse"]} == {(WEB, "RC-1"), (WEB, "RC-7")}
    (fresh,) = s["newNotContained"]
    assert fresh["workload"] == NEW and fresh["verdict"] == "not-contained" and fresh["paths"]
    # A contained objective had no proven path, so every path of WEB's is one the previous review did not have.
    assert {(p["workload"], p["objective"]) for p in s["pathsReappeared"]} == {(WEB, "RC-1"), (WEB, "RC-7")}
    assert s["better"] == [{"workload": BAD, "was": "not-contained", "now": "contained"}]
    assert since.BETTER_IS_NOT_PROOF in s["notes"] and since.RENAMED in s["notes"]
    assert s["summary"] == {
        "regressed": True,
        "worse": 1,
        "objectivesWorse": 2,
        "bundleWorse": False,
        "reappeared": 2,
        "newNotContained": 1,
        "notCompared": 0,
        "better": 1,
        "closed": 2,
        "unknown": 0,
    }
    assert code == 1 == _plain(run, now)


def test_a_path_that_reappears_after_a_fix_is_named_with_its_objective_and_ends(tmp_path: Path) -> None:
    run = Run(tmp_path)
    broken = [_dep("web", TOKEN), *BASE, *SECRETS]
    fixed = [_dep("web", TOKEN), *BASE]
    first = run.review(broken, name="first.json")
    second = run.review(fixed, name="second.json")
    code, report, _ = run.since(second, broken)
    s = report["since"]
    assert {p["objective"] for p in s["pathsReappeared"]} == {"RC-2", "RC-3"}
    for p in s["pathsReappeared"]:
        assert p["workload"] == WEB and p["from"] == f"workload:{WEB}" and p["relation"] == "can"
        assert p["to"].startswith("capability:read Secrets") and p["previousObjective"] == "contained"
        assert p["path"] == f"{p['from']} {p['relation']} {p['to']}"
    # Against the first review, which had it, the same path has not reappeared.
    code, report, _ = run.since(first, broken)
    assert report["since"]["pathsReappeared"] == [] and report["since"]["summary"]["reappeared"] == 0
    assert code == 1


def test_a_path_reappeared_beside_another_on_an_objective_that_was_already_not_contained(tmp_path: Path) -> None:
    """The verdict and the objective are the same; only the path list says something came back."""
    run = Run(tmp_path)
    previous = run.review([_dep("web", TOKEN, PRIVILEGED), *BASE])
    _code, report, _ = run.since(previous, [_dep("web", TOKEN, PRIVILEGED), *BASE, *SECRETS])
    s = report["since"]
    assert s["worse"] == [] and s["counts"]["same"] == 1
    assert {p["objective"] for p in s["pathsReappeared"]} == {"RC-2", "RC-3"}
    assert {p["previousObjective"] for p in s["pathsReappeared"]} == {"contained"}


# -- closed is not proof --------------------------------------------------------------------------------------------


def test_a_path_gone_on_a_decided_objective_is_closed_and_not_proof(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep("web", TOKEN), *BASE, *SECRETS])
    code, report, _ = run.since(previous, [_dep("web", TOKEN), *BASE])
    s = report["since"]
    assert {(p["objective"], p["relation"]) for p in s["pathsClosed"]} == {("RC-2", "can"), ("RC-3", "can")}
    assert s["pathsUnknown"] == [] and since.CLOSED_IS_NOT_PROOF in s["notes"]
    # Closed is counted, and is not a regression.
    assert (s["summary"]["closed"], s["summary"]["regressed"]) == (2, False)
    assert code == 0


def test_a_path_read_absent_on_an_assumption_nobody_accepted_is_unknown_beside_a_proven_one() -> None:
    """The objective is decided (another path holds), and this path is read absent only under an assumption the
    profile does not accept: that is undetermined, as `model.decide` reads it, so it is not closed."""
    other = {
        "objective": "RC-1",
        "from": f"workload:{WEB}",
        "relation": "escapes-to-node",
        "to": "node:b",
        "state": "holds",
    }
    was = {**other, "to": "node:a", "state": "absent", "assumptions": ["devices-do-not-reach-the-node"]}
    objectives = {"RC-1": "not-contained"}
    report: Doc = {
        "verdict": "not-contained",
        "profile": {"accepted": [], "boundary": [], "cni": None, "withheld": []},
        "input": {"refused": [], "notRead": []},
        "runtime": None,
        "workloads": [{"workload": WEB, "verdict": "not-contained", "objectives": objectives, "edges": [other, was]}],
    }
    prev = since.Previous(
        file="p",
        kind="report",
        sha256="0" * 64,
        verdict="not-contained",
        workloads={WEB: "not-contained"},
        objectives={WEB: objectives},
        paths={
            WEB: {
                ("RC-1", f"workload:{WEB} escapes-to-node node:a"),
                ("RC-1", f"workload:{WEB} escapes-to-node node:b"),
            }
        },
        profile=report["profile"],
        release=None,
        streams=set(),
        gaps=set(),
    )
    section, _ = since.compare(prev, report)
    assert section["pathsClosed"] == []
    (unsure,) = section["pathsUnknown"]
    assert unsure["to"] == "node:a" and unsure["why"] == "the path was read now and not decided"
    report["profile"]["accepted"] = ["devices-do-not-reach-the-node"]
    section, _ = since.compare(prev, report)
    assert [p["to"] for p in section["pathsClosed"]] == ["node:a"] and section["pathsUnknown"] == []


@pytest.mark.parametrize("missing", ["a document nobody read", "no assumption accepted"])
def test_a_path_gone_where_evidence_is_missing_is_unknown_not_closed(tmp_path: Path, missing: str) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep("web", TOKEN), *BASE, *SECRETS])
    if missing == "a document nobody read":
        code, report, _ = run.since(previous, [_dep("web", TOKEN), *BASE, "a line of text where a manifest should be"])
        why = "could not read everything it was given"
    else:
        code, report, _ = run.since(previous, [_dep("web", TOKEN), *BASE], accepted=frozenset())
        why = "its objective is undetermined now"
        assert report["since"]["comparable"] is False
    s = report["since"]
    assert s["pathsClosed"] == [] and (s["summary"]["closed"], s["summary"]["unknown"]) == (0, 2)
    assert {p["objective"] for p in s["pathsUnknown"]} == {"RC-2", "RC-3"}
    assert {why in p["why"] for p in s["pathsUnknown"]} == {True}
    assert since.CLOSED_IS_NOT_PROOF not in s["notes"]
    assert code == 5


def test_better_is_never_proof_and_the_exit_stays_the_assessments(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(container=PRIVILEGED), *BASE])
    # Better, and contained: exit 0 is the assessment's own.
    code, report, _ = run.since(previous, [_dep(), *BASE])
    s = report["since"]
    assert s["better"] and s["bundle"]["change"] == "better" and since.BETTER_IS_NOT_PROOF in s["notes"]
    assert (code, s["summary"]["better"], s["summary"]["regressed"]) == (0, 1, False)
    # Better, from a proven path to undetermined: listed, and the exit is the undetermined assessment's 5.
    code, report, _ = run.since(previous, [_dep(), *BASE], accepted=frozenset())
    s = report["since"]
    assert s["better"] == [{"workload": WEB, "was": "not-contained", "now": "undetermined"}]
    assert s["bundle"] == {"was": "not-contained", "now": "undetermined", "change": "better"}
    assert code == 5 == _plain(run, [_dep(), *BASE], frozenset())


# -- the exit code is the assessment's -------------------------------------------------------------------------------


def test_a_regression_never_changes_the_exit_code_and_a_5_stays_5(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(), *BASE])
    worse = [_dep(container=PRIVILEGED), *BASE]
    code, report, _ = run.since(previous, worse)
    assert (code, report["exitCode"], report["since"]["summary"]["regressed"]) == (1, 1, True)
    # Worse, from contained to undetermined: regressed, and exit 5, the assessment's.
    code, report, _ = run.since(previous, [_dep(), *BASE], accepted=frozenset())
    assert report["since"]["worse"] == [{"workload": WEB, "was": "contained", "now": "undetermined"}]
    assert (code, report["since"]["summary"]["regressed"]) == (5, True)


def test_the_removed_flag_is_refused_by_the_parser(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(), *BASE])
    argv = ["posture", "contain", *run.files([_dep(), *BASE]), "--since", str(previous), "--fail-on-worse"]
    err = io.StringIO()
    with redirect_stderr(err), pytest.raises(SystemExit) as stopped:
        cli.main(argv)
    assert stopped.value.code == 2 and "unrecognized arguments: --fail-on-worse" in err.getvalue()


def _evidence_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reader that writes RC-6, the evidence-only objective: a path it proves is a path, and the verdict, which
    RC-6 does not decide, stays contained (model.EVIDENCE_ONLY)."""
    real = admission.objectives

    def with_rc6(docs: list[Any], *, input_digest: str) -> dict[str, dict[str, ObjectiveResult]]:
        out = real(docs, input_digest=input_digest)
        seen = Edge(
            f"workload:{WEB}", "network:seen by a sensor", "reaches", "holds", Source("export", "e" * 64, "x"), "b"
        )
        out.setdefault(WEB, {})["RC-6"] = ObjectiveResult("RC-6", (seen,))
        return out

    from kube_noob.containment import assess

    monkeypatch.setattr(assess.admission, "objectives", with_rc6)


def test_a_contained_run_that_regressed_still_exits_0_and_says_regressed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one shape where the assessment exits 0 and something is worse: a path only the evidence-only RC-6 shows.
    The comparison does not raise the exit (every other worse reading makes the assessment exit 1 or 5 itself); it
    says `regressed: true`, which a CI reads from the JSON."""
    run = Run(tmp_path)
    previous = run.review([_dep(), *BASE])
    _evidence_only(monkeypatch)
    code, report, _ = run.since(previous, [_dep(), *BASE])
    assert (code, report["verdict"], report["exitCode"]) == (0, "contained", 0)
    assert [p["objective"] for p in report["since"]["pathsReappeared"]] == ["RC-6"]
    summary = report["since"]["summary"]
    assert (summary["regressed"], summary["reappeared"], summary["objectivesWorse"]) == (True, 1, 1)
    code, text, _ = run.since(previous, [_dep(), *BASE], fmt="text")
    first = text.splitlines()[0]
    assert code == 0 and first.startswith("since '") and "regressed: true;" in first and "(exit 0)" in first


# -- a Pod and its owner (G516) -------------------------------------------------------------------------------------


def _pod(name: str, owner: tuple[str, str] | None, container: Doc | None = None) -> Doc:
    d = _dep("web", container=container)
    meta: Doc = {"name": name, "namespace": NS, "labels": {"app": "web"}}
    if owner:
        meta["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "controller": True}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": d["spec"]["template"]["spec"]}


def test_a_pod_of_a_rollout_is_counted_under_its_owner_and_a_worse_pod_is_not_hidden(tmp_path: Path) -> None:
    run = Run(tmp_path)
    bad = _dep(container=PRIVILEGED)
    previous = run.review([bad, _pod("web-7c9d8-aaaaa", ("ReplicaSet", "web-7c9d8"), PRIVILEGED), *BASE])
    code, report, _ = run.since(
        previous, [bad, _pod("web-5f6g7-bbbbb", ("ReplicaSet", "web-5f6g7"), PRIVILEGED), *BASE]
    )
    s = report["since"]
    fresh = [w for w in s["workloads"] if w["change"] == "new"]
    assert [(w["workload"], w["owner"], w["countedUnder"]) for w in fresh] == [(f"Pod/{NS}/web-5f6g7-bbbbb", WEB, WEB)]
    assert s["newNotContained"] == [] and [
        w["change"] for w in s["workloads"] if w["workload"] != fresh[0]["workload"]
    ] == ["gone"]
    # A Pod worse than its contained owner is new and not contained, whoever owns it.
    previous = run.review([_dep(), _pod("web-7c9d8-aaaaa", ("ReplicaSet", "web-7c9d8")), *BASE])
    code, report, _ = run.since(
        previous, [_dep(), _pod("web-5f6g7-bbbbb", ("ReplicaSet", "web-5f6g7"), PRIVILEGED), *BASE]
    )
    assert code == 1
    (worse_pod,) = report["since"]["newNotContained"]
    assert worse_pod["workload"] == f"Pod/{NS}/web-5f6g7-bbbbb"
    # A bare Pod has no owner, and is new.
    _code, report, _ = run.since(previous, [_dep(), _pod("web-zzz", None, PRIVILEGED), *BASE])
    assert [w["workload"] for w in report["since"]["newNotContained"]] == [f"Pod/{NS}/web-zzz"]


# -- comparability --------------------------------------------------------------------------------------------------


def test_an_incomparable_profile_release_or_evidence_is_said_and_still_compared(tmp_path: Path) -> None:
    run = Run(tmp_path)
    narrow = ALL - {"cni-enforces-networkpolicy"}
    previous = run.review([_dep(), *BASE], accepted=narrow)
    _code, report, _ = run.since(previous, [_dep(container=PRIVILEGED), *BASE])
    s = report["since"]
    assert s["comparable"] is False
    (why,) = s["notComparable"]
    assert "accepted now and not then: cni-enforces-networkpolicy" in why
    assert s["profileDigest"]["previous"] != s["profileDigest"]["now"]
    assert s["worse"] and s["pathsReappeared"]  # still compared
    # A report from before G523 says no release; one from another release says which.
    doc = json.loads(previous.read_text())
    doc.pop("tool")
    previous.write_text(json.dumps(doc))
    _, report, _ = run.since(previous, [_dep(), *BASE], accepted=narrow)
    assert [w for w in report["since"]["notComparable"] if "does not say which kube-noob release" in w]
    doc["tool"] = {"name": "kube-noob", "version": "0.0.1"}
    previous.write_text(json.dumps(doc))
    _, report, _ = run.since(previous, [_dep(), *BASE], accepted=narrow)
    assert [w for w in report["since"]["notComparable"] if "written by kube-noob 0.0.1" in w]


def test_a_previous_report_that_was_itself_undetermined_is_compared_and_said(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(), *BASE], accepted=frozenset())
    code, report, _ = run.since(previous, [_dep(), *BASE])
    s = report["since"]
    assert s["previous"]["verdict"] == "undetermined" and s["bundle"]["change"] == "better"
    assert [n for n in s["notes"] if "was itself undetermined" in n]
    assert s["comparable"] is False and code == 0


@pytest.mark.parametrize("kind", ["receipt", "attestation"])
def test_a_receipt_or_attestation_gives_verdicts_and_says_paths_were_not_compared(tmp_path: Path, kind: str) -> None:
    run = Run(tmp_path)
    docs = [_dep("web", TOKEN, PRIVILEGED), *BASE]
    target = tmp_path / f"{kind}.json"
    code, _out, err = _main(["posture", "contain", *run.files(docs), f"--{kind}", str(target), "--format", "json"])
    assert target.is_file(), err
    code, report, _ = run.since(target, [*docs, *SECRETS])
    s = report["since"]
    assert s["previous"]["kind"] == kind and s["previous"]["pathsRecorded"] is False and s["comparable"] is True
    # RC-1 was not contained before: its paths cannot be compared. RC-2 was contained: its new path reappeared.
    assert {p["objective"] for p in s["pathsNotCompared"]} == {"RC-1", "RC-7"}
    assert {p["why"] for p in s["pathsNotCompared"]} == {since.VERDICTS_ONLY}
    assert {p["objective"] for p in s["pathsReappeared"]} == {"RC-2", "RC-3"}
    assert (s["summary"]["notCompared"], s["summary"]["reappeared"], s["summary"]["regressed"]) == (2, 2, True)
    assert code == 1


def test_a_report_that_withheld_a_workloads_reasons_cannot_show_its_paths_were_absent(tmp_path: Path) -> None:
    """Past 50 reasons a report lists a count, not the rest: a proven path not among the listed is not compared,
    never reappeared and never the same."""
    run = Run(tmp_path)
    docs = [_dep(container=PRIVILEGED), *BASE]
    previous = run.review(docs)
    doc = json.loads(previous.read_text())
    (w,) = doc["workloads"]
    w["reasons"] = [r for r in w["reasons"] if "RC-7: path out" not in r]
    w["reasonsWithheld"] = 1
    previous.write_text(json.dumps(doc))
    code, report, _ = run.since(previous, docs)
    s = report["since"]
    (unsure,) = s["pathsNotCompared"]
    assert unsure["objective"] == "RC-7" and "withheld 1 reason(s)" in unsure["why"]
    assert s["pathsReappeared"] == [] and code == 1
    # Not shown absent is not shown fine: it alone makes the comparison regressed.
    assert (s["summary"]["notCompared"], s["summary"]["worse"], s["summary"]["regressed"]) == (1, 0, True)


# -- refusals -------------------------------------------------------------------------------------------------------


def _refused(run: Run, previous: Path, says: str, expected: int = 4) -> None:
    code, out, err = _main(["posture", "contain", *run.files([_dep(), *BASE]), "--since", str(previous)])
    assert (code, out) == (expected, ""), err
    assert says in err, err


@pytest.mark.parametrize(
    ("damage", "says"),
    [
        (lambda t: t[: len(t) // 2], "not JSON, or not all of it"),
        (
            lambda t: t.replace('"kube-noob/containment v1"', '"kube-noob/containment v2"', 1),
            "schema 'kube-noob/containment v2'",
        ),
        (lambda t: t.replace('{\n  "schema"', '{\n  "verdict": "contained",\n  "schema"', 1), "given twice"),
        (lambda t: "[" * 600 + "]" * 600, "nested too deeply"),
        (lambda t: yaml.safe_dump(json.loads(t)), "not JSON"),
        (lambda t: json.dumps({"runs": [], "version": "2.1.0"}), "not a `posture contain --format json` report"),
        (lambda t: t.replace('"verdict": "not-contained"', '"verdict": "contained"', 1), "is not consistent"),
        (lambda t: t.replace('"verdict": "not-contained"', '"verdict": "fine"', 1), "not a state this kube-noob reads"),
        (lambda t: t + "{}", "not JSON, or not all of it"),
    ],
)
def test_a_previous_file_that_is_not_a_report_is_refused(tmp_path: Path, damage: Any, says: str) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(container=PRIVILEGED), *BASE])
    previous.write_text(damage(previous.read_text()), encoding="utf-8")
    _refused(run, previous, says)


def test_a_previous_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = tmp_path / "previous.json"
    previous.write_bytes(b'{"schema": "\xff"}')
    _refused(run, previous, "not UTF-8 text")


def test_a_tampered_receipt_and_a_huge_file_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path)
    receipt = tmp_path / "r.json"
    _main(["posture", "contain", *run.files([_dep(), *BASE]), "--receipt", str(receipt), "--format", "json"])
    doc = json.loads(receipt.read_text())
    doc["payload"]["verdict"]["input"]["state"] = "not-contained"
    receipt.write_text(json.dumps(doc))
    _refused(run, receipt, "does not match the payloadDigest")
    previous = run.review([_dep(), *BASE])
    monkeypatch.setattr(since, "MAX_BYTES", previous.stat().st_size - 1)
    _refused(run, previous, "is more than the")


def test_a_previous_file_not_there_or_in_the_wrong_place_is_a_usage_error(tmp_path: Path) -> None:
    run = Run(tmp_path)
    _refused(run, tmp_path / "nope.json", "No such file", expected=2)
    _refused(run, tmp_path, "is a directory", expected=2)
    previous = run.review([_dep(), *BASE])
    argv = ["posture", "contain", *run.files([_dep(), *BASE])]
    for extra, says in (
        (["--since", "-"], "not standard input"),
        (["--since", str(previous), "--oscal"], "an OSCAL document does not carry"),
        (["--since", str(previous), "--receipt", str(tmp_path / "r.json")], "in a run of their own"),
        (["--since", str(previous), "--verify-receipt", str(previous)], "in a run of their own"),
        (["--since", argv[3]], "not an input of this run"),
    ):
        code, out, err = _main([*argv, *extra])
        assert (code, out) == (2, ""), (extra, err)
        assert says in err, (extra, err)
    inside = tmp_path / "dir"
    inside.mkdir()
    (inside / "m.yaml").write_text(yaml.safe_dump_all([_dep(), *BASE]))
    (inside / "previous.json").write_text(previous.read_text())
    code, _out, err = _main(["posture", "contain", "-f", str(inside), "--since", str(inside / "previous.json")])
    assert code == 2 and "not inside a directory this run reads" in err


# -- every renderer -------------------------------------------------------------------------------------------------


def test_every_renderer_says_what_got_worse(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(), _dep("bad", container=PRIVILEGED), *BASE])
    now = [_dep(container=PRIVILEGED), _dep("bad", container=PRIVILEGED), _dep("new", {"hostPID": True}), *BASE]
    codes = {}
    code, report, _ = run.since(previous, now)
    codes["json"] = code
    summary = report["since"]["summary"]
    assert (summary["regressed"], summary["worse"], summary["newNotContained"]) == (True, 1, 1)
    code, out, _ = run.since(previous, now, fmt="yaml")
    codes["yaml"] = code
    assert yaml.safe_load(out)["since"] == report["since"]
    code, text, _ = run.since(previous, now, fmt="text")
    codes["text"] = code
    first = text.splitlines()[0]
    assert "regressed: true;" in first and "1 worse" in first and "1 new not contained" in first
    assert f"WORSE: '{WEB}'" in text and f"NEW, not contained: '{NEW}'" in text and "REAPPEARED:" in text
    code, page, _ = run.since(previous, now, fmt="html")
    codes["html"] = code
    placard = page[page.index('<header class="placard') : page.index("</header>")]
    assert "REGRESSED; 1 worse" in placard and "Since the previous review" in page
    assert WEB in page and NEW in page and "Paths that reappeared" in page
    code, sarif, _ = run.since(previous, now, fmt="sarif")
    codes["sarif"] = code
    jsonschema.validate(sarif, SARIF_SCHEMA)
    (run_,) = sarif["runs"]
    assert run_["invocations"][0]["properties"]["sinceSummary"] == summary
    assert set(codes.values()) == {1}


def test_sarif_results_carry_a_baseline_state_the_schema_allows(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review(
        [_dep("web", TOKEN), _dep("bad", container=PRIVILEGED), _dep("keep", TOKEN, PRIVILEGED), *BASE]
    )
    now = [
        _dep("web", TOKEN, PRIVILEGED),  # RC-1 contained before: new
        _dep("bad", container=PRIVILEGED),  # the same paths: unchanged
        _dep("keep", TOKEN, PRIVILEGED),
        _dep("new", {"hostPID": True}),  # a new workload: new
        *BASE,
        "a line of text where a manifest should be",
    ]
    _code, sarif, _ = run.since(previous, now, fmt="sarif")
    jsonschema.validate(sarif, SARIF_SCHEMA)
    (run_,) = sarif["runs"]
    assert run_["baselineGuid"] == since.baseline_guid(since.load(previous).sha256)
    allowed = set(SARIF_SCHEMA["definitions"]["result"]["properties"]["baselineState"]["enum"])
    states = {(r["properties"].get("workload"), r["ruleId"]): r.get("baselineState") for r in run_["results"]}
    assert set(states.values()) <= allowed
    assert states[(WEB, "RC-1")] == "new" and states[(NEW, "RC-1")] == "new"
    assert states[(BAD, "RC-1")] == "unchanged"
    by = {(r["properties"].get("workload"), r["ruleId"]): r for r in run_["results"]}
    assert by[(WEB, "RC-1")]["properties"]["since"]["objectiveChange"] == "worse"
    assert by[(WEB, "RC-1")]["properties"]["since"]["pathsReappeared"]
    # The unread document is a report-level gap the previous report did not have.
    gaps = [r for r in run_["results"] if r["ruleId"] == "kube-noob/containment-undetermined"]
    assert gaps and {r.get("baselineState") for r in gaps} == {"new"}


def test_sarif_claims_no_baseline_state_the_previous_file_cannot_show(tmp_path: Path) -> None:
    run = Run(tmp_path)
    docs = [_dep(container=PRIVILEGED), *BASE]
    receipt = tmp_path / "r.json"
    _main(["posture", "contain", *run.files(docs), "--receipt", str(receipt), "--format", "json"])
    _code, sarif, _ = run.since(receipt, docs, fmt="sarif")
    jsonschema.validate(sarif, SARIF_SCHEMA)
    results = sarif["runs"][0]["results"]
    assert results and {"baselineState" in r for r in results} == {False}
    assert {r["properties"]["since"]["baseline"] for r in results} == {"not compared: " + since.VERDICTS_ONLY}


def test_without_since_no_renderer_changes(tmp_path: Path) -> None:
    run = Run(tmp_path)
    code, out, _ = _main(["posture", "contain", *run.files([_dep(), *BASE]), "--format", "json"])
    report = json.loads(out)
    assert "since" not in report and "assessmentExitCode" not in report and code == 0
    _code, out, _ = _main(["posture", "contain", *run.files([_dep(), *BASE]), "--format", "sarif"])
    assert "baselineGuid" not in json.loads(out)["runs"][0]

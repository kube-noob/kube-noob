"""`posture contain --since PREVIOUS` (G523): what got worse since the last review, and nothing turned into a pass.

The rules this file holds:

- **The negative control is quiet**: the same inputs twice give nothing worse, nothing reappeared, nothing closed,
  a comparable pair, `regressed: false`, `checked: true`, and the assessment's exit code.
- **Each change is named**: worse, better, same, new and gone per workload, each objective's change, a proven path
  the previous report did not list (`pathsReappeared`), and a new workload that is not contained.
- **A path is closed only where this run reads it absent** (rt29 H2); one with no reading now (evidence that is not
  given again, or saw nothing), an undetermined objective, a dropped stream or an unread input is `unknown`. Closed is
  never proof, better is not either, and proven-then-undetermined-now is `not-decided-now`, never better (rt29 M3).
- **A Pod is counted under the owner G516 finds for it** only when no objective reads worse than the owner's and every
  path proven for it is proven for the owner (rt29 H1): an ownerReference is the Pod's own claim.
- **`since.summary` says `regressed` and `checked`, read together** (rt29 H3): `regressed: false` with `checked:
  false` is "could not tell". A new report-level gap is a regression (H4); a path a receipt cannot compare is not, it
  makes the comparison unchecked (M1). The exit code is always the assessment's; there is no `--fail-on-worse`.
- **The same path seen again later is the same path** (rt29 M2): the sighting's time and pod name are not its key.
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

    def review(
        self, docs: list[Any], accepted: frozenset[str] = ALL, name: str = "previous.json", extra: tuple[str, ...] = ()
    ) -> Path:
        _code, out, err = _main(["posture", "contain", *self.files(docs, accepted), "--format", "json", *extra])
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


def _summary(**said: Any) -> Doc:
    """since.summary with nothing to say, and what ``said`` overrides."""
    out: Doc = {
        "regressed": False,
        "checked": True,
        "comparable": True,
        "worse": 0,
        "objectivesWorse": 0,
        "bundleWorse": False,
        "notDecidedNow": 0,
        "objectivesNotDecidedNow": 0,
        "bundleNotDecidedNow": False,
        "reappeared": 0,
        "newNotContained": 0,
        "gapsNew": 0,
        "notCompared": 0,
        "gapsNotCompared": 0,
        "unknown": 0,
        "better": 0,
        "closed": 0,
        "gone": 0,
    }
    assert set(said) <= set(out), set(said) - set(out)
    return {**out, **said}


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
    assert s["summary"] == _summary()
    same = len(report["workloads"])
    assert s["counts"] == {"worse": 0, "not-decided-now": 0, "better": 0, "same": same, "new": 0, "gone": 0}
    assert (s["workloads"], s["pathsReappeared"], s["pathsClosed"], s["pathsUnknown"]) == ([], [], [], [])
    # The report is the one --format json prints without --since: the edges kept to compare with are not in it.
    assert not [w for w in report["workloads"] if "edges" in w or "everyReason" in w]
    code, text, _ = run.since(previous, docs, fmt="text")
    assert "regressed: false, checked: true;" in text.splitlines()[0] and code == expected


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
    assert s["counts"] == {"worse": 1, "not-decided-now": 0, "better": 1, "same": 1, "new": 1, "gone": 1}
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
    # BAD's privileged path is gone, and since G526 the in-pod reader reads it absent by name (`privileged` unset):
    # closed on RC-1 and RC-7, so nothing is unknown. Before G526 it was unknown -- the reader wrote only "no escape
    # route" -- and the comparison unchecked (tests/test_containment_absent_edges.py holds the closing).
    assert s["summary"] == _summary(
        regressed=True,
        worse=1,
        objectivesWorse=2,
        reappeared=2,
        newNotContained=1,
        better=1,
        closed=2,
        gone=1,
    )
    assert {(p["workload"], p["objective"]) for p in s["pathsClosed"]} == {(BAD, "RC-1"), (BAD, "RC-7")}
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


def test_a_path_is_closed_only_where_this_run_reads_it_absent(tmp_path: Path) -> None:
    """A NetworkPolicy added: each destination the network reader reads is read absent now, so those paths closed.
    A Role removed: since G526 the RBAC reader reads each right absent by name, so that path is closed too. A hostPath
    volume removed is not read at all now -- its path is in its name, which a spec without it cannot give -- so
    nothing says it is absent and it is unknown (rt29 H2)."""
    run = Run(tmp_path)
    open_egress = [d for d in BASE if d.get("kind") != "NetworkPolicy"]
    previous = run.review([_dep(), *open_egress])
    code, report, _ = run.since(previous, [_dep(), *BASE])
    s = report["since"]
    assert s["pathsClosed"] and {(p["objective"], p["relation"]) for p in s["pathsClosed"]} == {("RC-4", "reaches")}
    assert s["pathsUnknown"] == [] and since.CLOSED_IS_NOT_PROOF in s["notes"]
    # Closed is counted, and is neither a regression nor a gap in the check.
    assert s["summary"] == _summary(closed=len(s["pathsClosed"]), better=1)
    assert code == 0
    previous = run.review([_dep("web", TOKEN), *BASE, *SECRETS], name="rbac.json")
    code, report, _ = run.since(previous, [_dep("web", TOKEN), *BASE])
    s = report["since"]
    assert s["pathsUnknown"] == [] and {p["objective"] for p in s["pathsClosed"]} == {"RC-2", "RC-3"}
    assert (s["summary"]["regressed"], s["summary"]["checked"], s["summary"]["closed"]) == (False, True, 2)
    host = {"volumes": [{"name": "h", "hostPath": {"path": "/srv"}}]}
    previous = run.review([_dep("web", host), *BASE], name="hostpath.json")
    code, report, _ = run.since(previous, [_dep("web"), *BASE])
    s = report["since"]
    assert s["pathsClosed"] == [] and {p["objective"] for p in s["pathsUnknown"]} == {"RC-1", "RC-7"}
    assert {"nothing read now says the path is absent" in p["why"] for p in s["pathsUnknown"]} == {True}
    assert (s["summary"]["regressed"], s["summary"]["checked"], s["summary"]["unknown"]) == (False, False, 2)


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
                (
                    "RC-1",
                    since.path_key(f"workload:{WEB} escapes-to-node node:a"),
                ): f"workload:{WEB} escapes-to-node node:a",
                (
                    "RC-1",
                    since.path_key(f"workload:{WEB} escapes-to-node node:b"),
                ): f"workload:{WEB} escapes-to-node node:b",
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


def test_better_is_never_proof_and_no_longer_decided_is_not_better(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(container=PRIVILEGED), *BASE])
    # Better, and contained: exit 0 is the assessment's own.
    code, report, _ = run.since(previous, [_dep(), *BASE])
    s = report["since"]
    assert s["better"] and s["bundle"]["change"] == "better" and since.BETTER_IS_NOT_PROOF in s["notes"]
    assert (code, s["summary"]["better"], s["summary"]["regressed"]) == (0, 1, False)
    # From a proven path to no verdict: not better, a regression of its own (rt29 M3), and exit 5, the assessment's.
    code, report, _ = run.since(previous, [_dep(), *BASE], accepted=frozenset())
    s = report["since"]
    assert s["better"] == [] and s["notDecidedNow"] == [
        {"workload": WEB, "was": "not-contained", "now": "undetermined"}
    ]
    assert s["bundle"] == {"was": "not-contained", "now": "undetermined", "change": "not-decided-now"}
    assert (s["summary"]["notDecidedNow"], s["summary"]["bundleNotDecidedNow"], s["summary"]["regressed"]) == (
        1,
        True,
        True,
    )
    assert {o["objective"] for o in s["objectivesNotDecidedNow"]} == {"RC-1", "RC-7"} - {
        o for o, st in report["workloads"][0]["objectives"].items() if st in since.DECIDED
    }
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
    assert first.startswith("since '") and "regressed: true, checked: true;" in first
    assert code == 0 and "(exit 0)" in first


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


def test_a_pod_with_a_path_its_owner_does_not_have_is_new_and_not_contained(tmp_path: Path) -> None:
    """rt29 H1 T1: the owner and the Pod both read not contained, and the Pod's token reads Secrets the owner's
    template does not mount: the Pod is not a rollout of its owner, whatever its ownerReference says."""
    run = Run(tmp_path)
    bad = _dep(container=PRIVILEGED)
    previous = run.review([bad, _pod("web-1-a", ("ReplicaSet", "web-1"), PRIVILEGED), *BASE, *SECRETS])
    pod = _pod("web-2-b", ("ReplicaSet", "web-2"), PRIVILEGED)
    pod["spec"]["automountServiceAccountToken"] = True
    code, report, _ = run.since(previous, [bad, pod, *BASE, *SECRETS])
    s = report["since"]
    (fresh,) = s["newNotContained"]
    assert fresh["workload"] == f"Pod/{NS}/web-2-b" and s["summary"]["regressed"] is True
    entry = next(w for w in s["workloads"] if w["workload"] == fresh["workload"])
    assert entry["owner"] == WEB and "countedUnder" not in entry
    assert code == 1


def test_a_pod_with_another_path_on_objectives_its_owner_also_fails_is_new(tmp_path: Path) -> None:
    """rt29 H1: every objective of the Pod reads as its owner's (both privileged), and the Pod also shares the
    node's PID namespace. No objective is worse; a path is new, so the Pod is not counted under its owner."""
    run = Run(tmp_path)
    bad = _dep(container=PRIVILEGED)
    previous = run.review([bad, _pod("web-1-a", ("ReplicaSet", "web-1"), PRIVILEGED), *BASE])
    pod = _pod("web-2-b", ("ReplicaSet", "web-2"), PRIVILEGED)
    pod["spec"]["hostPID"] = True
    _code, report, _ = run.since(previous, [bad, pod, *BASE])
    s = report["since"]
    ours = {w["workload"]: w for w in report["workloads"]}
    assert ours[f"Pod/{NS}/web-2-b"]["objectives"] == ours[WEB]["objectives"]
    assert [w["workload"] for w in s["newNotContained"]] == [f"Pod/{NS}/web-2-b"]
    assert [p for p in s["newNotContained"][0]["paths"] if "hostPID" in p]


def test_a_pod_that_claims_an_owner_it_does_not_match_is_not_hidden_behind_it(tmp_path: Path) -> None:
    """rt29 H1 T1b: an unrelated privileged, host-network Pod whose ownerReference names the not-contained owner's
    ReplicaSet. Its RC-4 reads worse than the owner's, so it is new, and SARIF and the summary say so together."""
    run = Run(tmp_path)
    bad = _dep(container=PRIVILEGED)
    previous = run.review([bad, _dep("other"), *BASE])
    evil = _pod("evil", ("ReplicaSet", "web-xx"), PRIVILEGED)
    evil["spec"]["hostNetwork"] = True
    now = [bad, _dep("other"), evil, *BASE]
    _code, report, _ = run.since(previous, now)
    s = report["since"]
    assert [w["workload"] for w in s["newNotContained"]] == [f"Pod/{NS}/evil"] and s["summary"]["regressed"] is True
    _code, sarif, _ = run.since(previous, now, fmt="sarif")
    jsonschema.validate(sarif, SARIF_SCHEMA)
    results = sarif["runs"][0]["results"]
    new_pods = {r["properties"]["workload"] for r in results if r.get("baselineState") == "new"}
    assert new_pods == {f"Pod/{NS}/evil"}


def test_sarif_and_the_summary_agree_on_a_rollout_pod_counted_under_its_owner(tmp_path: Path) -> None:
    """Counted under its owner, a rollout Pod's results are as new as its owner's -- not `new` beside regressed
    false (rt29 H1, SARIF/summary parity)."""
    run = Run(tmp_path)
    bad = _dep(container=PRIVILEGED)
    previous = run.review([bad, _pod("web-1-a", ("ReplicaSet", "web-1"), PRIVILEGED), *BASE])
    now = [bad, _pod("web-2-b", ("ReplicaSet", "web-2"), PRIVILEGED), *BASE]
    _code, report, _ = run.since(previous, now)
    assert report["since"]["newNotContained"] == [] and report["since"]["summary"]["regressed"] is False
    _code, sarif, _ = run.since(previous, now, fmt="sarif")
    results = sarif["runs"][0]["results"]
    pod_states = {r.get("baselineState") for r in results if r["properties"]["workload"] == f"Pod/{NS}/web-2-b"}
    owner_states = {r.get("baselineState") for r in results if r["properties"]["workload"] == WEB}
    assert pod_states == owner_states == {"unchanged"}
    pods = [r for r in results if r["properties"]["workload"].startswith("Pod/")]
    assert pods and {r["properties"]["since"].get("countedUnder") for r in pods} == {WEB}


# -- evidence ------------------------------------------------------------------------------------------------------


def _flows(path: Path, *flows: Doc) -> str:
    path.write_text("".join(json.dumps(f) + "\n" for f in flows), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("now_given", ["dropped", "empty"])
def test_a_path_only_evidence_showed_is_unknown_when_the_evidence_is_not_there_now(
    tmp_path: Path, now_given: str
) -> None:
    """rt29 H2 T8, T9c: a flow Hubble saw made RC-4 not contained. With the sensor file dropped, or empty, nothing
    reads the path absent: it is unknown, never closed, and the comparison is not checked."""
    from tests.test_containment_sensors import _flow

    run = Run(tmp_path)
    docs = [_dep(), *BASE]
    previous = run.review(docs, extra=("--sensor-events", _flows(tmp_path / "f1.json", _flow())))
    extra = () if now_given == "dropped" else ("--sensor-events", _flows(tmp_path / "f0.json"))
    _code, report, _ = run.since(previous, docs, *extra)
    s = report["since"]
    assert s["pathsClosed"] == [] and [p["objective"] for p in s["pathsUnknown"]] == ["RC-4"]
    why = s["pathsUnknown"][0]["why"]
    # An empty file is a reason of its own since rt37 M2, and that is why the path is unknown; it read "nothing read
    # now says the path is absent" while an empty file passed for a quiet sensor. Unknown either way, never closed.
    said = "sensor-events" if now_given == "dropped" else "this run could not read everything it was given"
    assert said in why and ("holds no record" in why) is (now_given == "empty")
    assert (s["summary"]["closed"], s["summary"]["checked"]) == (0, False)


def test_the_same_flow_seen_a_day_later_is_the_same_path(tmp_path: Path) -> None:
    """rt29 M2 T9: the sighting's time and pod are not the path."""
    from tests.test_containment_sensors import _flow

    run = Run(tmp_path)
    docs = [_dep(), *BASE]
    first = _flow()
    later = json.loads(json.dumps(first).replace("2026-12-08T11:00:00", "2026-12-09T11:00:00"))
    later["flow"]["source"]["pod_name"] = "web-5d8f-zzzzz"
    previous = run.review(docs, extra=("--sensor-events", _flows(tmp_path / "f1.json", first)))
    _code, report, _ = run.since(previous, docs, "--sensor-events", _flows(tmp_path / "f2.json", later))
    s = report["since"]
    assert (s["pathsReappeared"], s["pathsClosed"], s["pathsUnknown"]) == ([], [], [])
    assert s["summary"] == _summary()
    assert since.path_key("x (Hubble, 2026-12-08T11:00:00Z) from pod web-a1") == "x (Hubble, <time>) from pod <pod>"


def test_a_new_reason_to_be_undetermined_is_a_regression_on_a_not_contained_bundle(tmp_path: Path) -> None:
    """rt29 H4 T5: the bundle was and is not contained, and a document now goes unread: that gap is new."""
    run = Run(tmp_path)
    docs = [_dep("web", TOKEN), _dep("ok"), *BASE, *SECRETS]
    unread = [*docs, "a line of text where a manifest should be"]
    previous = run.review(docs)
    _code, report, _ = run.since(previous, unread)
    s = report["since"]
    (gap,) = s["gapsNew"]
    assert gap["source"] == "input" and gap["kind"] == "input-refused"
    assert (s["summary"]["gapsNew"], s["summary"]["regressed"]) == (1, True)
    _code, text, _ = run.since(previous, unread, fmt="text")
    assert "1 new gap(s)" in text.splitlines()[0] and "NEW GAP: (input)" in text
    # The same gap twice is not new.
    again = run.review(unread, name="again.json")
    code, report, _ = run.since(again, unread)
    assert report["since"]["summary"]["gapsNew"] == 0 and code == 1


def test_gone_is_counted_and_said_and_is_not_a_regression(tmp_path: Path) -> None:
    """rt29 M4: a workload removed is visible in every headline."""
    run = Run(tmp_path)
    previous = run.review([_dep(), _dep("old", container=PRIVILEGED), *BASE])
    code, report, _ = run.since(previous, [_dep(), *BASE])
    assert report["since"]["summary"] == _summary(gone=1) and code == 0
    _code, text, _ = run.since(previous, [_dep(), *BASE], fmt="text")
    assert "1 gone" in text.splitlines()[0]
    _code, page, _ = run.since(previous, [_dep(), *BASE], fmt="html")
    assert "1 gone" in page[page.index('<header class="placard') : page.index("</header>")]


def test_checked_false_is_said_as_could_not_tell_in_every_headline(tmp_path: Path) -> None:
    run = Run(tmp_path)
    docs = [_dep(container=PRIVILEGED), *BASE]
    receipt = tmp_path / "receipt.json"
    _main(["posture", "contain", *run.files(docs), "--receipt", str(receipt), "--format", "json"])
    _code, text, _ = run.since(receipt, docs, fmt="text")
    assert "regressed: false, checked: false (could not tell in full" in text.splitlines()[0]
    assert since.CHECKED_FALSE in text
    _code, page, _ = run.since(receipt, docs, fmt="html")
    placard = page[page.index('<header class="placard') : page.index("</header>")]
    assert "regressed: false, checked: false (could not tell in full" in placard
    _code, sarif, _ = run.since(receipt, docs, fmt="sarif")
    said = sarif["runs"][0]["invocations"][0]["properties"]["sinceSummary"]
    assert (said["regressed"], said["checked"]) == (False, False)
    # Only a JSON boolean is read: 1 equals True in Python and is not one.
    assert since.headline({"regressed": 1, "checked": 1}).startswith("regressed: unreadable, checked: unreadable")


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
    # The reappeared paths are a regression; the paths a receipt cannot compare are not, they leave it unchecked.
    summary = s["summary"]
    assert (summary["notCompared"], summary["reappeared"], summary["regressed"], summary["checked"]) == (
        2,
        2,
        True,
        False,
    )
    assert code == 1


def test_a_receipt_baseline_of_the_same_review_is_not_a_regression_and_is_not_checked(tmp_path: Path) -> None:
    """rt29 M1: a receipt with any not-contained workload made `regressed` permanently true."""
    run = Run(tmp_path)
    docs = [_dep(container=PRIVILEGED), *BASE]
    target = tmp_path / "receipt.json"
    _main(["posture", "contain", *run.files(docs), "--receipt", str(target), "--format", "json"])
    code, report, _ = run.since(target, docs)
    assert report["since"]["summary"] == _summary(checked=False, notCompared=2) and code == 1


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
    # Not shown absent is not shown fine, and not shown worse: the comparison is unchecked, not regressed.
    assert s["summary"] == _summary(checked=False, notCompared=1)


# -- refusals -------------------------------------------------------------------------------------------------------


def _edit(text: str, change: Any) -> str:
    doc = json.loads(text)
    change(doc)
    return json.dumps(doc)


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
        # rt29 L1, L2: a section of the wrong type is refused, never a crash and never read as evidence given.
        (lambda t: _edit(t, lambda d: d["input"].__setitem__("refused", 7)), "input.refused is not a list"),
        (lambda t: _edit(t, lambda d: d.__setitem__("sensors", {"reasons": 9})), "sensors.reasons is not a list"),
        (lambda t: _edit(t, lambda d: d["profile"].__setitem__("boundary", 5)), "profile.boundary is not a list"),
        (lambda t: _edit(t, lambda d: d.__setitem__("runtime", 5)), "runtime section is neither null nor a mapping"),
        (lambda t: _edit(t, lambda d: d.__setitem__("input", "x")), "input section is not a mapping"),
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
    assert "regressed: true, checked: true;" in first and "1 worse" in first and "1 new not contained" in first
    assert f"WORSE: '{WEB}'" in text and f"NEW, not contained: '{NEW}'" in text and "REAPPEARED:" in text
    code, page, _ = run.since(previous, now, fmt="html")
    codes["html"] = code
    placard = page[page.index('<header class="placard') : page.index("</header>")]
    assert "regressed: true, checked: true; 1 worse" in placard and "Since the previous review" in page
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

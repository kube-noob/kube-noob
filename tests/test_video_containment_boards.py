"""The containment video draws its verdicts instead of dumping terminal text (G535): the ways out of the step-up pod
as lanes, the same lanes after --fix, the two pods of the lateral bundle and the evidence of the runtime bundle. Every
lane, count, state, time and exit code on those boards is what `kube-noob posture contain --format json` returned on
the bundle the board names, and every objective's words are the title `kube-noob posture controls` gives it."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
VIDEO = ROOT / "demos" / "video"
sys.path.insert(0, str(VIDEO))
sys.path.insert(0, str(VIDEO / "stage"))

import facts as vfacts  # noqa: E402

BOARD_KINDS = {"lanes": ("stepup", "fix"), "peers": ("lateral",), "evidence": ("files", "sequence")}


@pytest.fixture(scope="module")
def facts() -> vfacts.Facts:
    return vfacts.Facts()


def _cli(where: Path, *args: str) -> tuple[int, Any]:
    r = subprocess.run(
        [sys.executable, "-m", "kube_noob", *args, "--format", "json"],
        cwd=where,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env={**os.environ, "KUBE_NOOB_LEARNING_ENABLED": "false"},
    )
    return r.returncode, json.loads(r.stdout)


def _contain(name: str, *extra: str) -> tuple[int, dict[str, Any]]:
    code, rep = _cli(ROOT / vfacts.CONTAIN / name, *vfacts.CONTAIN_ARGS, *extra)
    assert code == rep["exitCode"]
    return code, rep


@pytest.fixture(scope="module")
def titles() -> dict[str, str]:
    _, cat = _cli(ROOT, "posture", "controls")
    return {c["id"]: c["title"] for c in cat["controls"] if c["family"] == "containment"}


def _way(path: str) -> str:
    return path.split(":", 1)[0]


def _spec() -> dict[str, Any]:
    return json.loads((VIDEO / "stage" / "videos.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def test_the_ways_out_board_is_the_ledger_posture_contain_returned(facts: vfacts.Facts, titles: dict[str, str]) -> None:
    code, rep = _contain("stepup")
    (w,) = rep["workloads"]
    board = facts.contain("stepup")
    assert board["kind"] == "lanes" and board["exit"] == code == facts.get("contain.stepup_exit")
    assert (board["workload"], board["verdict"]) == (w["workload"], w["verdict"])
    assert board["command"] == "kube-noob " + " ".join(vfacts.CONTAIN_ARGS)
    cut, supply = w["ledger"]["cut"], w["ledger"]["supply"]
    # one lane per way out the report has, in the order the voice-over names them, none left out and none invented
    assert [ln["way"] for ln in board["lanes"]] == [k for k in vfacts.WAY_OUT if any(_way(c["path"]) == k for c in cut)]
    assert {ln["way"] for ln in board["lanes"]} == {_way(c["path"]) for c in cut + supply}
    for lane in board["lanes"]:
        mine = [c for c in cut if _way(c["path"]) == lane["way"]]
        assert lane["open"] == len(mine)
        assert lane["undetermined"] == sum(_way(s["path"]) == lane["way"] for s in supply)
        assert lane["fields"] == list(dict.fromkeys(vfacts.short_field(c["field"]) for c in mine))
        assert lane["state"] == ("not-contained" if mine else "undetermined")
        assert lane["words"] == vfacts.WAY_OUT[lane["way"]]
        # the objectives a lane breaks are the report's own reasons, in the catalogue's words
        rcs = sorted({r.split(":", 1)[0] for r in w["reasons"] for c in mine if r.endswith(" " + c["path"])})
        assert rcs and lane["objectives"] == [titles[rc] for rc in rcs]
    assert sum(ln["open"] for ln in board["lanes"]) == facts.get("contain.stepup_paths") == len(cut)
    assert len({f for ln in board["lanes"] for f in ln["fields"]}) == facts.get("contain.stepup_fields")


def test_the_fix_board_puts_every_path_in_the_lane_it_left(facts: vfacts.Facts, tmp_path: Path) -> None:
    for name in ("manifests.yaml", "profile.yaml"):
        shutil.copyfile(ROOT / vfacts.CONTAIN / "stepup" / name, tmp_path / name)
    code, rep = _cli(tmp_path, *vfacts.CONTAIN_ARGS, "--fix", "fixed.yaml")
    (w,) = rep["remediation"]["workloads"]
    board = facts.contain("fix")
    before = facts.contain("stepup")
    assert board["kind"] == "lanes" and board["exit"] == code == rep["remediation"]["after"]["exitCode"]
    assert board["command"].endswith("--fix fixed.yaml") and board["verdict"] == rep["remediation"]["after"]["verdict"]
    assert [ln["way"] for ln in board["lanes"]] == [ln["way"] for ln in before["lanes"]]  # the same lanes, after
    for lane in board["lanes"]:
        n = {k: sum(_way(p) == lane["way"] for p in w[k]) for k in ("closed", "stillOpen", "nowUndetermined")}
        assert (lane["closed"], lane["open"], lane["undetermined"]) == (
            n["closed"],
            n["stillOpen"],
            n["nowUndetermined"],
        )
        assert lane["state"] == (
            "not-contained" if lane["open"] else "undetermined" if lane["undetermined"] else "contained"
        )
    sums = [sum(ln[k] for ln in board["lanes"]) for k in ("closed", "open", "undetermined")]
    assert sums == [facts.get(f"contain.fix_{k}") for k in ("closed", "open", "undetermined")]
    assert sums == [len(w["closed"]), len(w["stillOpen"]), len(w["nowUndetermined"])] and all(sums)
    # the summary under the lanes is the line the command printed for this workload
    assert board["line"].strip().startswith(f"'{w['workload']}': ") and f"{sums[0]} closed, " in board["line"]


def test_the_lateral_board_names_the_pod_to_vouch_for(facts: vfacts.Facts, titles: dict[str, str]) -> None:
    code, rep = _contain("lateral")
    by = {x["workload"]: x for x in rep["workloads"]}
    board = facts.contain("lateral")
    assert board["kind"] == "peers" and board["exit"] == code == facts.get("contain.lateral_exit")
    caller, callee = board["from"], board["to"]
    assert by[callee["workload"]]["verdict"] == callee["verdict"] == "not-contained"
    assert by[caller["workload"]]["verdict"] == caller["verdict"] == "undetermined"
    for pod in (caller, callee):
        real = by[pod["workload"]]["objectives"]
        assert [(o["title"], o["state"]) for o in pod["objectives"]] == [(titles[rc], real[rc]) for rc in sorted(real)]
    (accept,) = by[caller["workload"]]["ledger"]["accept"]
    assert accept.endswith(callee["workload"]) and accept in board["vouch"]
    assert board["edge"] in next(r for r in by[caller["workload"]]["reasons"] if callee["workload"] in r)
    assert callee["fields"] == list(
        dict.fromkeys(vfacts.short_field(c["field"]) for c in by[callee["workload"]]["ledger"]["cut"])
    )


def test_the_evidence_boards_route_each_file_and_replay_the_sequence(facts: vfacts.Facts) -> None:
    clean, before = _contain("runtime")
    code, rep = _contain("runtime", *vfacts.CONTAIN_EVIDENCE)
    _, cat = _cli(ROOT, "posture", "controls")
    flags = {e["kind"]: e["flag"] for e in cat["evidence"]}
    files = facts.contain("files")
    assert files["kind"] == "evidence" and (files["before"], files["after"]) == (
        {"verdict": before["verdict"], "exit": clean},
        {"verdict": rep["verdict"], "exit": code},
    )
    assert [(f["path"], f["kind"], f["flag"]) for f in files["files"]] == [
        (f["path"], f["kind"], flags[f["kind"]]) for f in rep["evidence"]["files"]
    ]
    assert len(files["files"]) == facts.get("contain.evidence_files")
    seq = facts.contain("sequence")
    (chain,) = rep["runtime"]["chains"]
    assert [(s["step"], s["what"]) for s in seq["steps"]] == [(s["step"], s["what"]) for s in chain["steps"]]
    assert all(
        re.fullmatch(r"\d\d:\d\d:\d\d", s["time"]) and s["time"] in r["at"]
        for s, r in zip(seq["steps"], chain["steps"], strict=True)
    )
    assert seq["sequence"] == chain["sequence"] and seq["after"]["exit"] == code == facts.get("contain.runtime_exit")
    (w,) = rep["workloads"]
    assert [o["state"] for o in seq["taken"]] == [s for s in w["objectives"].values() if s != "contained"]
    assert seq["note"] == rep["runtime"]["note"]  # the product's words: a quiet log gives no verdict back


def test_the_containment_video_draws_boards_and_types_none(facts: vfacts.Facts) -> None:
    import video_script

    schema = json.loads((VIDEO / "stage" / "videos.schema.json").read_text(encoding="utf-8"))
    scenes = _spec()["videos"]["containment"]["scenes"]
    assert not [s for s in scenes if s["kind"] == "shell"]  # no terminal dump in the middle of the video
    drawn = [(s["kind"], s["contain"]) for s in scenes if s["kind"] in BOARD_KINDS]
    assert drawn == [
        ("lanes", "stepup"),
        ("peers", "lateral"),
        ("evidence", "files"),
        ("evidence", "sequence"),
        ("lanes", "fix"),
    ]
    v = video_script.load("containment", facts)
    for s in v["scenes"]:
        if s["kind"] in BOARD_KINDS:
            assert s["board"] == facts.contain(s["contain"]) and s["contain"] in BOARD_KINDS[s["kind"]]
    # a board cannot be typed into videos.json, a board scene must name its run, and a run belongs to one kind
    changes: list[Callable[[dict[str, Any]], object]] = [
        lambda s: s.__setitem__("board", {"exit": 0}),
        lambda s: s.pop("contain"),
        lambda s: s.__setitem__("contain", "nope"),
    ]
    for change in changes:
        bad = json.loads(json.dumps(_spec()))
        change(next(s for s in bad["videos"]["containment"]["scenes"] if s["kind"] == "lanes"))
        assert list(jsonschema.Draft202012Validator(schema).iter_errors(bad))
    with pytest.raises(vfacts.FactError, match="unknown containment board"):
        facts.contain("nope")
    stage = (VIDEO / "stage" / "stage.html").read_text(encoding="utf-8")
    for kind in BOARD_KINDS:
        assert f"  {kind}(L, dur, sc, T)" in stage, kind
    for state in ("not-contained", "undetermined", "contained"):
        assert f".kb .{state} " in stage, state  # each verdict has a colour of its own


def test_a_way_out_with_no_words_is_refused_not_drawn_with_a_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vfacts, "WAY_OUT", {k: v for k, v in vfacts.WAY_OUT.items() if k != "node"})
    with pytest.raises(vfacts.FactError, match="no words for the way out 'node'"):
        vfacts.Facts().contain("stepup")

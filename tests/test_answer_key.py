"""`posture detections --alerts`: what any tool saw of the recorded attacks (G771)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import detections
from kube_noob.cli import main

Obj = dict[str, Any]
TAPES = detections.recordings()[1]
ATTACKS = [t for t in TAPES if t.attack]


def order(t: detections.Recording) -> list[str]:
    return list(dict.fromkeys(str(e["auditID"]) for e in t.lines if e["auditID"] in t.attack))


def ask(tmp_path: Path, capsys: pytest.CaptureFixture[str], lines: list[Any]) -> tuple[int, Obj]:
    (tmp_path / "a.jsonl").write_text("\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines))
    code = main(["posture", "detections", "--alerts", str(tmp_path / "a.jsonl"), "--format", "json"])
    return code, json.loads(capsys.readouterr().out)


def test_the_answers_are_real_requests_and_each_has_one_place() -> None:
    every = [i for t in TAPES for i in {str(e["auditID"]) for e in t.lines}]
    assert all(len(order(t)) == len(t.attack) for t in ATTACKS)
    held = [i for t in ATTACKS for i in t.attack]
    assert len(held) == len(set(held)) and all(every.count(i) == 1 for i in held)


def test_a_tool_that_tells_of_each_attack_sees_all(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, r = ask(tmp_path, capsys, [{"rule": "x", "event": {"auditID": order(t)[0]}} for t in ATTACKS])
    assert (code, r["verdict"], r["seen"], r["ordinary"]["told"]) == (0, "all-seen", len(ATTACKS), 0)
    assert all(a["doneBefore"] == 0 for a in r["attacks"])


def test_one_that_is_missed_is_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, r = ask(tmp_path, capsys, [{"auditID": order(t)[0]} for t in ATTACKS[1:]])
    assert (code, r["missed"]) == (1, [ATTACKS[0].id])


def test_an_attack_that_is_told_of_at_its_end_is_told_of_late(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    t = max(ATTACKS, key=lambda t: len(t.attack))
    r = ask(tmp_path, capsys, [{"auditID": order(t)[-1]}])[1]
    a = next(a for a in r["attacks"] if a["id"] == t.id)
    assert a["seen"] and a["doneBefore"] == len(t.attack) - 1


def test_a_tool_that_tells_of_everything_is_loud(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r = ask(tmp_path, capsys, [e for t in TAPES for e in t.lines])[1]
    assert r["seen"] == len(ATTACKS) and r["ordinary"]["told"] == r["ordinary"]["of"] > 1000


@pytest.mark.parametrize(
    "wrap",
    [
        lambda i: {"output_fields": {"ka.auditid": i}},
        lambda i: {"message": f'seen: {{"auditID":"{i}","verb":"get"}} by rule 7'},
        lambda i: {"hits": [{"_source": {"kubernetes": {"audit": {"auditID": i}}}}]},
    ],
    ids=["falco", "quoted", "elastic"],
)
def test_the_number_is_found_wherever_a_tool_keeps_it(
    wrap: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert ask(tmp_path, capsys, [wrap(order(ATTACKS[0])[0])])[1]["seen"] == 1


@pytest.mark.parametrize("line", [{"rule": "x", "time": "2026-12-26T10:03:22Z"}, "not json", {"auditID": "0" * 36}])
def test_an_alert_that_cannot_be_placed_is_no_miss_and_no_hit(
    line: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, r = ask(tmp_path, capsys, [line, *({"auditID": order(t)[0]} for t in ATTACKS)])
    assert (code, r["verdict"]) == (5, "not-determined") and r["seen"] == len(ATTACKS)


def test_no_alert_at_all_is_not_a_result(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, r = ask(tmp_path, capsys, [""])
    assert code == 5 and "no alert" in r["notDetermined"][0]

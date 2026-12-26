"""`kube-noob withdrawn` (G685): answers of released versions that were wrong.

scripts/withdrawn_versions.py asks every release on PyPI; here the code at hand is asked, and has to be right."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import __version__, cli, withdrawn
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
KEPT = withdrawn.load()
LIST = """
releases: [0.1.0, 0.2.0, 0.10.0]
entries:
- {id: one, title: One was wrong, look: Look there., fixed: G1, runs: [[gate, -f, a]],
   wrongIn: {gate: [0.1.0, 0.2.0], posture scan: [0.2.0]}}
- {id: two, title: Two is wrong, look: Look here., fixed: G2, runs: [[audit]], wrongIn: {audit: [0.10.0]}}
"""


def run(capsys: pytest.CaptureFixture[str], *words: str) -> tuple[int, str, str]:
    code = cli.main(["withdrawn", *words])
    out = capsys.readouterr()
    return code, out.out, out.err


# ------------------------------------------------------------------------------------------------- the list


@pytest.mark.parametrize(("entry", "args"), [pytest.param(e, r, id=f"{e['id']}-{withdrawn.command_of(r)}")
                                             for e in KEPT.entries for r in e["runs"]])  # fmt: skip
def test_what_is_taken_back_is_right_now(entry: Obj, args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    for name, text in (entry.get("files") or {}).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    for name, target in (entry.get("links") or {}).items():
        (tmp_path / name).symlink_to(target)
    monkeypatch.chdir(tmp_path)
    try:
        code = cli.main(args)
    except SystemExit as exc:
        code = int(exc.code or 0)
    out = capsys.readouterr().out
    if entry.get("says"):
        assert code == 0 and not withdrawn.re.search(entry["says"], out)
        assert "deployment-api" in out  # the policy is there, and it is another one
    else:
        assert code != 0


def test_each_entry_was_wrong_in_a_release_and_says_what_to_do() -> None:
    assert len(KEPT.entries) >= 17 and len({e["id"] for e in KEPT.entries}) == len(KEPT.entries)
    assert KEPT.releases == sorted(KEPT.releases, key=withdrawn.order)
    for e in KEPT.entries:
        assert set(e["wrongIn"]) == {withdrawn.command_of(r) for r in e["runs"]}
        assert e["look"].endswith(".") and not e["title"].endswith(".") and e["fixed"].startswith("G")


@pytest.mark.parametrize(("text", "why"), [
    ("a: 1", "it has `releases` and `entries`"), ("[]", "it has `releases` and `entries`"),
    ("{releases: [one], entries: []}", "is no version"), ("{releases: [0.1.0], entries: [{id: x}]}", "entry 1"),
    ("{releases: [0.1.0], entries: [{id: x, title: x, look: x, fixed: x, runs: [], wrongIn: {gate: [0.2.0]}}]}",
     "not in `releases`"),
])  # fmt: skip
def test_what_is_no_list_is_refused(text: str, why: str) -> None:
    with pytest.raises(ConfigError, match=why):
        withdrawn.load(text)


def test_neighbours_among_the_releases_are_one_span() -> None:
    releases = ["0.1.0", "0.2.0", "0.10.0", "0.11.0"]
    assert withdrawn.spans(["0.2.0", "0.10.0"], releases) == "0.2.0 to 0.10.0"
    assert withdrawn.spans(["0.1.0", "0.10.0", "0.11.0"], releases) == "0.1.0, 0.10.0 to 0.11.0"


# ------------------------------------------------------------------------------------------------- whose answer


def ask(*made: withdrawn.Made, accepted: tuple[str, ...] = (), unread: tuple[str, ...] = ()) -> Obj:
    return withdrawn.report(withdrawn.load(LIST), made, unread, accepted)


def test_a_version_is_asked_with_and_without_its_command() -> None:
    made = withdrawn.Made
    assert [f["id"] for f in ask(made("a", "0.2.0"))["findings"]] == ["one"]
    assert [f["commands"] for f in ask(made("a", "0.2.0", "posture"))["findings"]] == [["posture scan"]]
    assert ask(made("a", "0.1.0", "posture scan"))["verdict"] == "ok"
    assert ask(made("a", "0.1.0", "gat"))["verdict"] == "ok"
    (f,) = ask(made("a", "0.2.0"), made("b", "0.1.0", "gate"))["findings"]
    assert f["objects"] == ["a", "b"] and f["rightFrom"] == "0.10.0"
    (f,) = ask(made("a", "0.10.0"))["findings"]
    assert f["rightFrom"] is None
    assert ask(made("a", "0.2.0"), accepted=("one",))["verdict"] == "ok"


def test_a_version_that_the_list_does_not_know_is_no_pass() -> None:
    r = ask(withdrawn.Made("a", "0.3.0"))
    assert withdrawn.exit_code(r) == 5 and "does not know 0.3.0" in r["notDetermined"][0]["what"]
    assert "take a newer one" not in r["notDetermined"][0]["what"]
    assert "take a newer one" in ask(withdrawn.Made("a", "0.10.1"))["notDetermined"][0]["what"]
    assert withdrawn.exit_code(ask(unread=("x",))) == 5


def test_what_a_report_says_of_who_made_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.yaml").write_text("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: b}\n")
    cli.main(["audit", "-f", "a.yaml", "--receipt", "receipt.json"])
    capsys.readouterr()
    cli.main(["audit", "-f", "a.yaml", "--format", "sarif"])
    sarif = capsys.readouterr().out
    cli.main(["gate", "-f", "a.yaml", "--format", "json"])
    gate = capsys.readouterr().out
    receipt = (tmp_path / "receipt.json").read_text()
    said = dict(withdrawn.from_files([("receipt", receipt), ("sarif", sarif), ("gate", gate), ("none", "a: 1")]))
    assert said["receipt"] == [withdrawn.Made("receipt", __version__, "audit")]
    assert said["sarif"] == [withdrawn.Made("sarif", __version__)]
    assert said["gate"] == [withdrawn.Made("gate", __version__, "gate")]
    assert said["none"] == []


def test_another_tool_is_not_asked_about() -> None:
    assert withdrawn.made_by("x", {"tool": {"name": "trivy", "version": "0.14.0"}}) == []
    deep: Any = {"name": "kube-noob", "version": "0.14.0"}
    for _ in range(200):
        deep = [deep]
    assert withdrawn.made_by("x", deep) == []


# ------------------------------------------------------------------------------------------------- the command


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys)
    assert (
        code == 0 and f"{len(KEPT.entries)} answers of kube-noob are taken back" in out and "verify: 0.10.0 to" in out
    )
    code, out, _ = run(capsys, "--version", "0.14.0", "--command", "verify")
    assert code == 1 and "TAKEN BACK `verify` allowed a command that stops every pod of a workload" in out
    assert "right from: 0.17.0 (G601)" in out and "--accept scale-to-zero" in out
    assert run(capsys, "--version", "99.0.0")[0] == 5
    report = tmp_path / "gate.json"
    report.write_text(
        json.dumps({"tool": {"name": "kube-noob", "version": "0.13.0"}, "failOn": "high", "passed": True})
    )
    code, out, _ = run(capsys, str(report), "--format", "json")
    held = json.loads(out)
    assert code == 1 and all("gate" in f["commands"] for f in held["findings"]) and "answers" not in held
    report.write_text("a: 1")
    assert run(capsys, str(report))[0] == 5
    assert run(capsys, str(report), "--version", "0.14.0")[0] == 1  # the version is given


def test_a_newer_list_is_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    newer = tmp_path / "list.yaml"
    newer.write_text(LIST)
    code, out, _ = run(capsys, "--list", str(newer), "--version", "0.10.0")
    assert code == 1 and "Two is wrong" in out and "right from: the next release" in out


@pytest.mark.parametrize("words", [("--version", "soon"), ("--command", "nothing"), ("--version", "0.14")])
def test_what_the_command_does_not_take(words: tuple[str, ...], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, *words)[0] == 2

"""`kube-noob withdrawn` (G685): answers of released versions that were wrong.

scripts/withdrawn_versions.py asks every release on PyPI; here the code at hand is asked, and has to be right."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import __version__, cli, withdrawn
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
ROOT = Path(__file__).parents[1]
KEPT = withdrawn.load()
LIST = """
releases: [0.1.0, 0.2.0, 0.10.0]
entries:
- {id: one, title: One was wrong, look: Look there., fixed: G1, runs: [[gate, -f, a]],
   wrongIn: {gate: [0.1.0, 0.2.0], posture scan: [0.2.0]}}
- {id: two, title: Two is wrong, look: Look here., fixed: G2, runs: [[audit]], wrongIn: {audit: [0.10.0]}}
"""
OURS = {"name": "kube-noob", "version": "0.14.0"}
ENTRY = "{releases: [0.1.0], entries: [{id: x, title: x, look: x, fixed: x, runs: [[a]], wrongIn: %s}]}"
_spec = importlib.util.spec_from_file_location("withdrawn_versions", ROOT / "scripts" / "withdrawn_versions.py")
assert _spec and _spec.loader
VERSIONS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(VERSIONS)


def run(capsys: pytest.CaptureFixture[str], *words: str) -> tuple[int, str, str]:
    code = cli.main(["withdrawn", *words])
    out = capsys.readouterr()
    return code, out.out, out.err


# ------------------------------------------------------------------------------------------------- the list


@pytest.mark.parametrize(("entry", "args"), [pytest.param(e, r, id=f"{e['id']}-{withdrawn.command_of(r)}")
                                             for e in KEPT.entries for r in e["runs"]])  # fmt: skip
def test_what_is_taken_back_is_right_now(entry: Obj, args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    VERSIONS.lay_out(entry, tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(entry.get("stdin", "").encode()), encoding="utf-8"))
    try:
        code = cli.main(args)
    except SystemExit as exc:
        code = int(exc.code or 0)
    assert VERSIONS.judged(entry, code, capsys.readouterr().out) == "right"


def test_a_crash_is_no_right_answer() -> None:
    entry = {"runs": [["audit"]]}
    assert [VERSIONS.judged(entry, c, "") for c in (0, 1, 5, 2, 4, 70)] == ["wrong", "right", "right"] + ["other"] * 3
    assert VERSIONS.judged({**entry, "right": [2]}, 1, "") == "other"
    said = {**entry, "says": "^bad", "now": "^good"}
    assert [VERSIONS.judged(said, c, t) for c, t in ((0, "bad"), (0, "good"), (0, "else"), (1, "good"))] == [
        "wrong", "right", "other", "other"]  # fmt: skip


def test_each_entry_was_wrong_in_a_release_and_says_what_to_do() -> None:
    assert len(KEPT.entries) >= 33 and len({e["id"] for e in KEPT.entries}) == len(KEPT.entries)
    assert KEPT.releases == sorted(KEPT.releases, key=withdrawn.order)
    for e in KEPT.entries:
        assert set(e["wrongIn"]) == {withdrawn.command_of(r) for r in e["runs"]}
        assert e["look"].endswith(".") and not e["title"].endswith(".") and e["fixed"].startswith("G")


@pytest.mark.parametrize(("text", "why"), [
    ("a: 1", "`releases` and `entries`"), ("", "`releases` and `entries`"), ("[]", "`releases` and `entries`"),
    ("{releases: [one], entries: [1]}", "is no version"), ("{releases: [0.10], entries: [1]}", "is no version"),
    ("{releases: [0.1.0], entries: [{id: x}]}", "entry 1"), (ENTRY % "{gate: [0.2.0]}", "does not have"),
    (ENTRY % "{}", "entry 1"), (ENTRY % "{1: [0.1.0]}", "does not have"), (ENTRY % "{gate: []}", "does not have"),
    (ENTRY.replace("entries: [", "entries: [{id: x, title: x, look: x, fixed: x, runs: [[a]], wrongIn: {a: [0.1.0]}}, ")
     % "{gate: [0.1.0]}", "has x twice"),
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
    assert [f["commands"] for f in ask(made("a", "0.2.0", ("posture scan",)))["findings"]] == [["posture scan"]]
    assert ask(made("a", "0.1.0", ("posture scan",)))["verdict"] == "ok"
    assert [f["commands"] for f in ask(made("a", "0.2.0", ("audit", "gate")))["findings"]] == [["gate"]]
    (f,) = ask(made("a", "0.2.0"), made("b", "0.1.0", ("gate",)))["findings"]
    assert f["objects"] == ["a", "b"] and f["rightFrom"] == "0.10.0"
    (f,) = ask(made("a", "0.10.0"))["findings"]
    assert f["rightFrom"] is None
    assert ask(made("a", "0.2.0"), accepted=("one",))["verdict"] == "ok"


def test_what_the_list_does_not_know_is_no_pass() -> None:
    for version in ("0.3.0", "0.2.0.dev1", "0.2", "None"):
        r = ask(withdrawn.Made("a", version))
        assert withdrawn.exit_code(r) == 5 and f"does not know {version}" in r["notDetermined"][0]["what"]
        assert "take a newer one" not in r["notDetermined"][0]["what"]
    assert "take a newer one" in ask(withdrawn.Made("a", "0.10.1"))["notDetermined"][0]["what"]
    r = ask(withdrawn.Made("a", "0.1.0", ("plan",)))
    assert withdrawn.exit_code(r) == 5 and "nothing about plan, right or wrong" in r["notDetermined"][0]["what"]
    assert withdrawn.exit_code(ask(withdrawn.Made("a", "0.1.0", ("audit",)), unread=("x",))) == 5


def test_a_release_knows_itself_before_it_is_one() -> None:
    kept = withdrawn.load()
    kept.releases.remove("0.17.0")
    kept.here = "0.18.0"
    assert withdrawn.report(kept, [withdrawn.Made("a", "0.18.0")])["verdict"] == "ok"
    assert withdrawn.load(LIST).here == ""  # a file does not know which version it came with


def made_of(text: str) -> tuple[list[tuple[str, tuple[str, ...]]], bool]:
    ((_, made, silent),) = withdrawn.from_files([("x", text)])
    return [(m.version, m.commands) for m in made], silent


def test_what_a_report_says_of_who_made_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    monkeypatch.chdir(tmp_path)
    by_id = {e["id"]: e for e in KEPT.entries}
    VERSIONS.lay_out(by_id["reverse-shell-in-the-events"], tmp_path)
    VERSIONS.lay_out(by_id["netpol-closes-what-comes-in"], tmp_path)
    here = __version__

    def said(*words: str) -> Any:
        cli.main(list(words))
        return made_of(capsys.readouterr().out)

    def wrote(name: str, *words: str) -> Any:
        cli.main([*words, name])
        capsys.readouterr()
        return made_of((tmp_path / name).read_text())

    contain = ["posture", "contain", "-f", "m.yaml", "--profile", "p.yaml"]
    netpol = by_id["netpol-closes-what-comes-in"]["runs"][0][:-2]
    both = ("audit", "gate")
    assert said("audit", "-f", "m.yaml", "--format", "sarif") == ([(here, both)], False)
    assert wrote("g.sarif", "gate", "-f", "m.yaml", "--sarif") == ([(here, both)], False)
    assert said("gate", "-f", "m.yaml", "--format", "json") == ([(here, ("gate",))], False)
    assert said("gate", "-f", "m.yaml", "--format", "yaml") == ([(here, ("gate",))], False)
    assert wrote("r.json", "audit", "-f", "m.yaml", "--receipt") == ([(here, ("audit",))], False)
    assert said("audit", "-f", "m.yaml", "--oscal") == ([(here, both)], False)
    assert said("gate", "-f", "m.yaml", "--oscal") == ([(here, both)], False)
    assert said(*contain, "--format", "json") == ([(here, ("posture contain",))], False)
    assert said(*contain, "--format", "sarif") == ([(here, ("posture contain",))], False)
    assert wrote("c.json", *contain, "--receipt") == ([(here, ("posture contain",))], False)
    assert said(*contain, "--oscal") == ([(here, ("posture contain",))], False)
    assert said(*netpol, "--format", "json") == ([(here, ("posture netpol",))], False)
    assert said(*netpol, "--format", "sarif") == ([(here, ("posture netpol",))], False)
    assert wrote("n.yaml", *netpol, "--write-policy") == ([(here, ("posture netpol",))], False)
    assert said("audit", "-f", "m.yaml", "--format", "json") == ([], True)  # it does not say its version


@pytest.mark.parametrize("doc", [
    {"name": "kube-noob", "version": "0.14.0", "apiVersion": "v2"}, {"input": OURS}, {"tool": OURS}, [], "x",
    {"tool": {"name": "trivy", "version": "0.14.0"}, "failOn": 1, "passed": True}, {"schema": "kube-noob.receipt/1"},
    {"runs": [{"tool": {"driver": {"name": "trivy", "version": "0.14.0"}}}, 7]},
    {"assessment-results": {"metadata": []}}, {"assessment-results": {"metadata": {"title": "x", "version": "0.14.0"}}},
    {"metadata": {"annotations": {"kube-noob.io/generated-by": "me"}}},
])  # fmt: skip
def test_what_kube_noob_did_not_write_is_no_report_of_it(doc: Any) -> None:
    assert made_of(json.dumps(doc)) == ([], True)


def test_a_part_that_does_not_say_it_is_named() -> None:
    gate = json.dumps({"tool": {"name": "kube-noob", "version": "0.13.0"}, "failOn": "high", "passed": True})
    assert made_of(f"{{}}\n---\n{gate}".replace("{}", "a: 1", 1)) == ([("0.13.0", ("gate",))], True)
    assert made_of("") == ([], True)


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
    gate, junk = tmp_path / "gate.json", tmp_path / "junk.json"
    gate.write_text(json.dumps({"tool": {"name": "kube-noob", "version": "0.13.0"}, "failOn": "high", "passed": True}))
    junk.write_text("a: 1")
    code, out, _ = run(capsys, str(gate), "--format", "json")
    held = json.loads(out)
    assert code == 1 and all(f["commands"] == ["gate"] for f in held["findings"]) and "answers" not in held
    code, out, _ = run(capsys, "--command", "posture netpol")
    assert code == 0 and "1 answers of kube-noob" in out and "verify" not in out


def test_a_report_that_says_nothing_is_never_left_out(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, junk = tmp_path / "good.json", tmp_path / "junk.json"
    good.write_text(json.dumps({"tool": {"name": "kube-noob", "version": "0.17.0"}, "failOn": "high", "passed": True}))
    junk.write_text("a: 1")
    assert run(capsys, str(good))[0] == 0
    for order in ((good, junk), (junk, good), (junk,)):
        code, out, _ = run(capsys, *map(str, order))
        assert code == 5 and f"{junk} does not say which version" in out
    code, out, _ = run(capsys, str(junk), "--version", "0.14.0", "--command", "verify")
    assert code == 1 and f"{junk}: made by 0.14.0, verify" in out
    assert run(capsys, str(good), str(junk), "--version", "0.14.0")[0] == 1
    assert run(capsys, str(good), "--version", "0.14.0")[0] == 2  # it says its version itself
    assert run(capsys, str(junk), "--version", "0.14.0", "--version", "0.13.0")[0] == 2
    assert run(capsys, str(tmp_path))[0] == 2  # a folder
    assert run(capsys, "")[0] == 2  # an empty variable
    assert run(capsys, str(good), "--command", "verify")[0] == 2  # it says its command itself
    assert run(capsys, str(good), "--command", "gate")[0] == 0


def test_a_newer_list_is_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    newer = tmp_path / "list.yaml"
    newer.write_text(LIST)
    code, out, _ = run(capsys, "--list", str(newer), "--version", "0.10.0")
    assert code == 1 and "Two is wrong" in out and "right from: the next release" in out


def test_a_command_that_the_list_has_nothing_about(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "--version", "0.17.0", "--command", "explain")
    assert code == 5 and "nothing about explain, right or wrong" in out


@pytest.mark.parametrize("words", [("--version", "soon"), ("--command", "nothing"), ("--version", "0.14")])
def test_what_the_command_does_not_take(words: tuple[str, ...], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(capsys, *words)[0] == 2

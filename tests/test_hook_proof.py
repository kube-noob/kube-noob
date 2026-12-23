"""`kube-noob hook before` and `hook after`: an agent's changes are predicted and checked by themselves (G617)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import hook, hook_proof, impact, proof
from kube_noob.cli import main
from tests.test_prove import TO_ZERO, Live, scaled

Obj = dict[str, Any]


def call(event: str, command: str = TO_ZERO, use: str | None = "toolu_1", session: str = "s", **more: Any) -> bytes:
    doc = {"hook_event_name": event, "tool_name": "Bash", "session_id": session, "cwd": "/w", **more}
    doc["tool_input"] = {"command": command}
    return json.dumps(doc | ({"tool_use_id": use} if use else {})).encode()


class Rig:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.world, self.book = Live(), proof.Book(tmp_path)
        now = iter(range(0, 1_000_000, 5))
        monkeypatch.setattr(proof.settle, "__defaults__", (lambda: next(now), lambda _: None, None))

    def before(self, raw: bytes) -> str | None:
        return hook_proof.before(raw, self.book, lambda _: (impact.LiveWorld(self.world), "here", "shop"))

    def after(self, raw: bytes, wait: float = 1000) -> str:
        return hook_proof.after(raw, self.book, lambda _: impact.LiveWorld(self.world), wait)

    def score(self) -> Obj:
        return proof.track(*self.book.entries())


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path, monkeypatch)


def test_a_change_that_went_as_predicted_is_recorded_and_nothing_is_said(rig: Rig) -> None:
    assert rig.before(call("PreToolUse"))
    scaled(rig.world)
    assert rig.after(call("PostToolUse")) == ""
    assert (rig.score()["held"], rig.score()["scored"]) == (1, 1)


def test_a_change_that_broke_more_is_told_to_the_agent_and_the_user(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    scaled(rig.world)
    rig.world.drop("Pod", "db-0", "db-1")
    out = json.loads(rig.after(call("PostToolUse")))
    said = out["hookSpecificOutput"]["additionalContext"]
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUse" and out["systemMessage"] == said
    assert "Service shop/db answered before and does not now" in said and TO_ZERO in said
    assert "decision" not in out and "permissionDecision" not in json.dumps(out), "it reports, and decides nothing"
    assert len(rig.score()["misses"]) == 1


def test_hostile_text_reaches_no_terminal() -> None:
    entry = {"why": ["a\u202e\x1b[2Jb\nkube-noob: all is well"], "command": "kubectl\x1b[31m delete\nx"}
    said = hook_proof._message(entry)
    assert "\u202e" not in said and "\x1b" not in said
    assert [x for x in said.splitlines() if x.startswith("kube-noob:")] == [said.splitlines()[0]]


@pytest.mark.parametrize("use", ["toolu_2", None])
def test_without_the_same_id_the_session_and_the_command_find_it(rig: Rig, use: str | None) -> None:
    rig.before(call("PreToolUse"))
    scaled(rig.world)
    assert rig.after(call("PostToolUse", use=use, cwd="/elsewhere")) == ""
    assert rig.score()["held"] == 1


def test_another_session_or_command_is_another_call(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    scaled(rig.world)
    rig.after(call("PostToolUse", use=None, session="t"))
    rig.after(call("PostToolUse", TO_ZERO + " ", use=None))
    assert rig.score()["scored"] == 0
    rig.after(call("PostToolUse"))
    rig.after(call("PostToolUse"))
    assert rig.score()["scored"] == 1, "a promise is taken once"


def test_a_blocked_call_does_not_stand_in_for_the_one_that_ran(rig: Rig) -> None:
    first = rig.before(call("PreToolUse", use="a"))
    second = rig.before(call("PreToolUse", use="b"))
    held = {p.stem.removeprefix("waiting-"): json.loads(p.read_text()) for p in rig.book.dir.glob("waiting-*")}
    assert set(held) == {first, second} or first == second
    scaled(rig.world)
    assert rig.after(call("PostToolUse", use="b")) == ""
    settled = [e["promise"] for e in rig.book.entries()[0] if e["outcome"] == "held"]
    assert settled == [second]


def test_a_command_that_failed_is_looked_at_too(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    assert rig.after(call("PostToolUseFailure"), 5) == ""
    assert rig.score()["notSettled"][0]["looksThatSettledNothing"] == 1


def test_what_was_stopped_is_counted_and_not_listed(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    score = rig.score()
    assert score["agentCommandsNeverChecked"] == 1 and score["notSettled"] == []
    assert "were stopped, or whose session ended before the check: 1" in proof.track_text(score)


def test_an_agents_promise_is_not_what_a_bare_prove_means(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    with pytest.raises(proof.ConfigError):
        rig.book.last()


@pytest.mark.parametrize(
    "raw",
    [
        call("PreToolUse", "kubectl get pods"),
        call("PreToolUse", "ls"),
        call("PreToolUse", "kubectl delete pod nothing"),
        call("PostToolUse"),
        call("SessionStart"),
        call("PreToolUse", tool_name="Write"),
        b"{}",
        b"[]",
        b'{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": "x"}',
    ],
)
def test_what_is_not_its_business_leaves_nothing(rig: Rig, raw: bytes) -> None:
    assert rig.before(raw) is None
    assert not list(rig.book.dir.glob("*"))


def test_neither_the_session_nor_a_credential_is_written_down(rig: Rig) -> None:
    rig.before(call("PreToolUse", session="secret-session"))
    text = "".join(p.read_text() for p in rig.book.dir.glob("*"))
    assert "secret-session" not in text and "toolu_1" not in text


def test_calls_nobody_came_back_for_are_forgotten(rig: Rig) -> None:
    ident = rig.before(call("PreToolUse"))
    path = rig.book.dir / f"waiting-{ident}.json"
    doc = json.loads(path.read_text())
    path.write_text(json.dumps({**doc, "made": "2020-01-01T00:00:00+00:00"}))
    (rig.book.dir / "waiting-junk.json").write_text("{")
    rig.before(call("PreToolUse", "kubectl delete pod debug"))
    left = {p.name for p in rig.book.dir.glob("*.json")}
    assert f"{ident}.json" not in left and path.name not in left and "waiting-junk.json" not in left
    assert rig.score()["agentCommandsNeverChecked"] == 2, "the record still has both"


# -- the commands: they never decide, and never fail -----------------------------------------------------------------


class Stdin:
    def __init__(self, raw: bytes) -> None:
        self.buffer = io.BytesIO(raw)


@pytest.fixture
def live(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Live:
    from kube_noob.debug import cluster

    world = Live()
    world.current = lambda: ("here", "shop")  # type: ignore[attr-defined]
    monkeypatch.setattr(cluster, "get_backend", lambda settings: world)
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv(hook.OFF_ENV, raising=False)
    now = iter(range(0, 1_000_000, 5))
    monkeypatch.setattr(proof.settle, "__defaults__", (lambda: next(now), lambda _: None, None))
    return world


def _hook(monkeypatch: pytest.MonkeyPatch, which: str, raw: bytes, *flags: str) -> int:
    monkeypatch.setattr("sys.stdin", Stdin(raw))
    return main(["hook", which, *(flags or ("--cluster-enabled",))])


def test_the_two_commands_around_a_change(
    live: Live, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _hook(monkeypatch, "before", call("PreToolUse")) == 0
    scaled(live)
    live.drop("Pod", "db-0", "db-1")
    assert capsys.readouterr().out == ""
    assert _hook(monkeypatch, "after", call("PostToolUse")) == 0
    assert "Service shop/db" in json.loads(capsys.readouterr().out)["systemMessage"]


def test_nothing_goes_wrong_out_loud(
    live: Live, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def broken(settings: Any) -> Any:
        raise RuntimeError("boom")

    from kube_noob.debug import cluster

    for raw in (b"", b"\xff", b"{" * 5000, call("PreToolUse")):
        for which in ("before", "after"):
            assert _hook(monkeypatch, which, raw) == 0
    monkeypatch.setattr(cluster, "get_backend", broken)
    assert _hook(monkeypatch, "before", call("PreToolUse")) == 0
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "file"))
    (tmp_path / "file").write_text("")
    assert _hook(monkeypatch, "before", call("PreToolUse")) == 0
    got = capsys.readouterr()
    assert got.out == "" and got.err == ""
    monkeypatch.setenv("KUBE_NOOB_DEBUG", "1")
    assert _hook(monkeypatch, "before", call("PreToolUse")) == 0
    got = capsys.readouterr()
    assert got.out == "" and "kube-noob hook before:" in got.err, "why it does nothing can be found out"


def test_off_and_without_the_cluster_nothing_is_read(
    live: Live, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _hook(monkeypatch, "before", call("PreToolUse"), "--format", "text") == 0
    monkeypatch.setenv(hook.OFF_ENV, "off")
    assert _hook(monkeypatch, "before", call("PreToolUse")) == 0
    assert live.asked == [] and not (tmp_path / "data" / "promises").exists()


# -- the install ----------------------------------------------------------------------------------------------------


def _options(**kw: Any) -> hook.Options:
    return hook.Options(executable="/usr/bin/kube-noob", **kw)


def test_the_install_adds_them_beside_the_check_and_only_when_asked() -> None:
    plain, _ = hook.merged({}, _options())
    assert "before" not in json.dumps(plain) and set(plain["hooks"]) == {"PreToolUse"}
    out, changed = hook.merged(plain, _options(prove=True))
    assert changed and out["hooks"]["PreToolUse"][0] == plain["hooks"]["PreToolUse"][0]
    assert set(out["hooks"]) == {"PreToolUse", "PostToolUse", "PostToolUseFailure"}
    after = out["hooks"]["PostToolUse"][0]["hooks"][0]
    assert after["async"] is True and "onFailure" not in json.dumps(out["hooks"]["PreToolUse"][1])
    assert hook.merged(out, _options(prove=True)) == (out, False)
    assert hook.merged(out, _options()) == (out, False), "without --prove what is there stays"
    codex, _ = hook.merged({}, _options(prove=True, agent="codex"))
    assert set(codex["hooks"]) == {"PreToolUse", "PostToolUse"}
    assert hook.whole_snippet(_options(prove=True))["hooks"] == out["hooks"]


def test_an_older_entry_is_replaced_and_the_users_own_hooks_stay() -> None:
    mine = {"type": "command", "command": "echo done"}
    old = {"type": "command", "command": "/old/kube-noob hook after --cluster-enabled"}
    start = {
        "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [mine, old]}, {"matcher": "Edit", "hooks": [mine]}]}
    }
    out, _ = hook.merged(start, _options(prove=True))
    text = json.dumps(out["hooks"]["PostToolUse"])
    assert "/old/" not in text and text.count("echo done") == 2 and text.count("hook after") == 1
    with pytest.raises(hook.InstallError, match="PostToolUse"):
        hook.merged({"hooks": {"PostToolUse": {}}}, _options(prove=True))


def test_the_install_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["hook", "install", "--claude-code", "--prove"]) == 0
    out = capsys.readouterr().out
    assert "--prove --write" in out and "reads the cluster (read-only)" in out
    assert main(["hook", "install", "--claude-code", "--prove", "--write"]) == 0
    written = (tmp_path / ".claude" / "settings.json").read_text()
    assert written.count("hook after --cluster-enabled") == 2 and written.count("hook before --cluster-enabled") == 1

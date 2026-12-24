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

    def ran(self, command: str) -> None:
        """What the other watcher writes first, while this one is still looking."""
        doc = next(
            d for p in self.book.dir.glob("[0-9a-f]*.json") if (d := json.loads(p.read_text()))["command"] == command
        )
        self.book.note(proof.RAN, command, doc)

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
    bad = "a\u202e\x1b[2Jb\nkube-noob: all is well"
    entry = {"why": [bad], "command": "kubectl\x1b[31m delete\nx", "outcome": "wrong"}
    said = hook_proof._message(entry, [bad], [bad], [bad])
    assert "\u202e" not in said and "\x1b" not in said
    assert [x for x in said.splitlines() if x.startswith("kube-noob:")] == [said.splitlines()[0]]
    long = hook_proof._message(entry, [], ["x" * 9000], [])
    assert len(long) < 4200 and long.endswith("tell the user.")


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


def test_a_command_that_failed_is_looked_at_too(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    assert rig.after(call("PostToolUseFailure"), 5) == ""
    assert rig.score()["notSettled"][0]["looksThatSettledNothing"] == 1


def test_what_was_stopped_is_counted_and_not_listed(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    score = rig.score()
    assert score["agentCommandsNeverChecked"] == 1 and score["notSettled"] == []
    assert "were predicted and not seen to run: 1" in proof.track_text(score)


def test_an_agents_promise_is_not_what_a_bare_prove_means(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    with pytest.raises(proof.ConfigError):
        rig.book.last()


@pytest.mark.parametrize(
    "raw",
    [
        call("PreToolUse", "kubectl get pods"),
        call("PreToolUse", "ls"),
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


def test_a_change_that_names_nothing_there_says_so_to_whoever_debugs(rig: Rig) -> None:
    with pytest.raises(proof.ProofError, match="names nothing"):
        rig.before(call("PreToolUse", "kubectl delete pod nothing"))


DB_TO_ZERO = "kubectl scale sts/db --replicas=0"


def _db_to_zero(rig: Rig) -> None:
    rig.world.one("StatefulSet", "db")["spec"]["replicas"] = 0
    rig.world.drop("Pod", "db-0", "db-1")


def test_calls_without_an_id_are_told_apart_by_their_command(rig: Rig) -> None:
    rig.before(call("PreToolUse", use=None))
    last = rig.before(call("PreToolUse", "kubectl delete pod debug", use=None))
    path = rig.book.dir / f"waiting-{last}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "made": "2999-01-01T00:00:00+00:00"}))
    scaled(rig.world)
    rig.after(call("PostToolUse", use=None), 200)
    looked = {e["promise"] for e in rig.book.entries()[0] if e["outcome"] != proof.MADE}
    assert looked and last not in looked


def test_an_input_that_is_too_large_is_left_alone(rig: Rig) -> None:
    assert rig.before(call("PreToolUse", padding="x" * hook_proof.MAX_INPUT)) is None


def test_two_changes_at_once_are_not_each_others_miss(rig: Rig) -> None:
    """The review: the first watcher saw what the second change did, and told the agent it was wrong."""
    rig.before(call("PreToolUse", use="a"))
    scaled(rig.world)
    rig.before(call("PreToolUse", DB_TO_ZERO, use="b"))
    _db_to_zero(rig)
    rig.ran(DB_TO_ZERO)
    assert rig.after(call("PostToolUse", use="a")) == "", "the second promise foresaw it"
    assert rig.after(call("PostToolUse", DB_TO_ZERO, use="b")) == ""
    score = rig.score()
    assert (score["held"], score["scored"], score["misses"]) == (1, 1, [])
    assert "ran at about the same time" in score["notSettled"][0]["why"][0]


@pytest.mark.parametrize("case", ["never ran", "foresaw something else", "ran on another cluster"])
def test_what_did_not_do_it_excuses_nothing(rig: Rig, case: str) -> None:
    """The second review: a stopped command, an unrelated one and one on another cluster each hid real harm."""
    other = "kubectl delete pod debug" if case == "foresaw something else" else DB_TO_ZERO
    rig.before(call("PreToolUse", use="a"))
    scaled(rig.world)
    if case == "ran on another cluster":
        rig.world.one("Namespace", "kube-system")["metadata"]["uid"] = "elsewhere"
    rig.before(call("PreToolUse", other, use="b"))
    rig.world.one("Namespace", "kube-system")["metadata"]["uid"] = "Namespace-None-kube-system"
    if case != "never ran":
        rig.ran(other)
    rig.world.drop("Pod", "db-0", "db-1")
    assert "Service shop/db" in json.loads(rig.after(call("PostToolUse", use="a")))["systemMessage"], case
    assert [m["command"] for m in rig.score()["misses"]] == [TO_ZERO], case


def test_a_miss_keeps_what_the_other_change_does_not_explain(rig: Rig) -> None:
    rig.before(call("PreToolUse", use="a"))
    rig.world.one("Deployment", "web")["spec"]["replicas"] = 0
    rig.before(call("PreToolUse", DB_TO_ZERO, use="b"))
    _db_to_zero(rig)
    rig.ran(DB_TO_ZERO)
    said = json.loads(rig.after(call("PostToolUse", use="a")))["systemMessage"]
    assert "pod shop/web-1-a was to stop and runs" in said and "shop/db" not in said
    (miss,) = rig.score()["misses"]
    assert not any("shop/db" in w for w in miss["why"])
    assert any("shop/db" in w for e in rig.book.entries()[0] for w in e["touches"].get("explained") or [])


def test_a_change_plan_does_not_model_may_have_done_it(rig: Rig, tmp_path: Path) -> None:
    rig.before(call("PreToolUse", use="a"))
    scaled(rig.world)
    apply = "kubectl -n shop delete -f db.yaml --token=hunter2"
    assert rig.after(call("PostToolUse", apply, use="b", cwd=str(tmp_path))) == ""
    rig.world.drop("Pod", "db-0", "db-1")
    said = json.loads(rig.after(call("PostToolUse", use="a")))["systemMessage"]
    assert "no prediction foresaw" in said and "not predicted: kubectl delete\n" in said and "Service shop/db" in said
    assert rig.score()["misses"] == [] and len(rig.score()["notSettled"]) == 1


def test_only_a_change_to_a_cluster_is_noted(rig: Rig, tmp_path: Path) -> None:
    for line in ("ls", "kubectl get pods", "git push", "helm list"):
        rig.after(call("PostToolUse", line, cwd=str(tmp_path)))
    assert rig.book.entries()[0] == []


def test_a_change_without_a_promise_excuses_no_pod_that_did_not_stop(rig: Rig, tmp_path: Path) -> None:
    rig.before(call("PreToolUse", use="a"))
    rig.world.one("Deployment", "web")["spec"]["replicas"] = 0
    rig.after(call("PostToolUse", "kubectl apply -f x.yaml", use="b", cwd=str(tmp_path)))
    assert "pod shop/web-1-a was to stop and runs" in rig.after(call("PostToolUse", use="a"))
    assert len(rig.score()["misses"]) == 1


def test_a_check_that_was_cut_short_is_listed_with_its_command(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def stopped(*_: Any) -> Obj:
        raise KeyboardInterrupt

    rig.before(call("PreToolUse"))
    monkeypatch.setattr(hook_proof.proof, "settle", stopped)
    with pytest.raises(KeyboardInterrupt):
        rig.after(call("PostToolUse"))
    (row,) = rig.score()["notSettled"]
    assert row["command"] == TO_ZERO and "the session ended before the check did" in row["why"][0]
    assert rig.score()["agentCommandsNeverChecked"] == 0


def test_what_was_told_before_or_of_another_cluster_is_news_again() -> None:
    rows = [("a", "k", "shop/one"), ("me", "k", ""), ("b", "k", "shop/db"), ("c", "l", "shop/web")]
    entries = [{"promise": p, "cluster": c, "touches": {"told": [x] if x else []}} for p, c, x in rows]
    assert hook_proof._told_since(entries, {"id": "me", "cluster": "k"}) == {"shop/db"}


def test_a_second_outage_of_the_same_service_is_told_again(rig: Rig) -> None:
    kept = [rig.world.one("Pod", n) for n in ("db-0", "db-1")]
    for use, line, gone in (("a", TO_ZERO, "web"), ("b", "kubectl delete pod debug", "debug")):
        rig.before(call("PreToolUse", line, use=use))
        if gone == "web":
            scaled(rig.world)
        else:
            rig.world.drop("Pod", "debug")
        rig.world.drop("Pod", "db-0", "db-1")
        assert "Service shop/db" in rig.after(call("PostToolUse", line, use=use)), use
        rig.world.objects.extend(kept)


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        ("kubectl apply -f x.yaml ; mysql -u root -phunter2 -e 'select 1'", "kubectl apply"),
        ("kubectl create secret generic s --from-literal=k=hunter2 --from-literal p=hunter2", "kubectl create"),
        ("helm upgrade hunter2 ./hunter2 --set password=hunter2", "helm upgrade"),
        ("kubectl apply -f a.yaml && helm install hunter2 b", "kubectl apply, helm install"),
        ("psql -c 'DROP DATABASE hunter2'", ""),
        ("kubectl port-forward pod/hunter2 1", ""),
        ("echo hunter2", ""),
    ],
)
def test_nothing_of_a_line_without_a_promise_is_written_down(rig: Rig, tmp_path: Path, line: str, kind: str) -> None:
    """The third review: a password on such a line went into the record, which cannot be changed afterwards."""
    rig.after(call("PostToolUse", line, cwd=str(tmp_path)))
    assert [e["command"] for e in rig.book.entries()[0]] == ([kind] if kind else [])
    assert not any("hunter2" in p.read_text() for p in rig.book.dir.glob("*"))


def test_what_only_an_unpredicted_change_may_explain_is_told(rig: Rig, tmp_path: Path) -> None:
    rig.before(call("PreToolUse", "kubectl delete pod web-1-a", use="a"))
    rig.world.drop("Pod", "web-1-a")
    rig.after(call("PostToolUse", "kubectl apply -f x.yaml", use="b", cwd=str(tmp_path)))
    said = json.loads(rig.after(call("PostToolUse", "kubectl delete pod web-1-a", use="a"), 2000))["systemMessage"]
    assert "Deployment shop/web was to have 3 ready pods again and has 2" in said and "kubectl apply" in said
    assert rig.score()["misses"] == [] and len(rig.score()["notSettled"]) == 1


def test_two_changes_to_one_workload_do_not_excuse_each_other(rig: Rig) -> None:
    lines = {"a": "kubectl delete pod web-1-a", "b": "kubectl delete pod web-1-b"}
    for use, line in lines.items():
        rig.before(call("PreToolUse", line, use=use))
    for line in lines.values():
        rig.ran(line)
    rig.world.drop("Pod", "web-1-a", "web-1-b")
    for use, line in lines.items():
        assert "ready pods again and has 1" in rig.after(call("PostToolUse", line, use=use), 2000), use
    assert len(rig.score()["misses"]) == 2


def test_a_workload_that_another_change_deletes_is_no_news(rig: Rig) -> None:
    pod, whole = "kubectl delete pod web-1-a", "kubectl delete deploy web"
    rig.before(call("PreToolUse", pod, use="a"))
    rig.before(call("PreToolUse", whole, use="b"))
    rig.ran(whole)
    rig.world.drop("Deployment", "web")
    rig.world.drop("Pod", *("web-1-a", "web-1-b", "web-1-c"))
    assert rig.after(call("PostToolUse", pod, use="a"), 2000) == ""
    assert rig.score()["misses"] == []


def test_what_was_changed_long_before_explains_nothing() -> None:
    def entry(what: str, minute: int) -> Obj:
        at = f"2026-12-23T00:{minute:02}:00+00:00"
        return {
            "promise": "a" if what == proof.MADE else "",
            "outcome": what,
            "at": at,
            "ran": "",
            "cluster": "k",
            "touches": {},
        }

    mine = entry(proof.MADE, 10)
    assert proof.overlapping([entry(proof.OTHER, 9), mine], "a")
    assert not proof.overlapping([entry(proof.OTHER, 7), mine], "a")


def test_the_case_of_a_miss_outlives_the_call(rig: Rig) -> None:
    ident = rig.before(call("PreToolUse"))
    scaled(rig.world)
    rig.world.drop("Pod", "db-0", "db-1")
    rig.after(call("PostToolUse"))
    taken = rig.book.dir / f"taken-{ident}.json"
    taken.write_text(json.dumps({**json.loads(taken.read_text()), "made": "2020-01-01T00:00:00+00:00"}))
    hook_proof._forget(rig.book, "")
    assert not taken.exists() and (rig.book.dir / f"{ident}.json").exists()


def test_a_command_does_not_excuse_itself(rig: Rig, tmp_path: Path) -> None:
    line = "kubectl delete pod web-1-a"
    raw = call("PostToolUse", line, cwd=str(tmp_path))
    rig.before(call("PreToolUse", line))
    rig.world.drop("Pod", "web-1-a")
    assert "ready pods again" in rig.after(raw, 2000)
    assert rig.after(raw, 2000) == "", "a second copy of the hook has nothing to say"
    assert not any(e["outcome"] == proof.OTHER for e in rig.book.entries()[0])
    assert len(rig.score()["misses"]) == 1


def test_a_command_that_failed_explains_nothing(rig: Rig, tmp_path: Path) -> None:
    rig.before(call("PreToolUse", use="a"))
    scaled(rig.world)
    rig.before(call("PreToolUse", DB_TO_ZERO, use="b"))
    rig.after(call("PostToolUseFailure", DB_TO_ZERO, use="b"))
    rig.after(call("PostToolUseFailure", "kubectl apply -f x.yaml", use="c", cwd=str(tmp_path)))
    rig.world.drop("Pod", "db-0", "db-1")
    assert "Service shop/db" in rig.after(call("PostToolUse", use="a"))
    assert [m["command"] for m in rig.score()["misses"]] == [TO_ZERO]


def test_what_was_changed_just_before_may_have_done_it(rig: Rig, tmp_path: Path) -> None:
    rig.after(call("PostToolUse", "kubectl apply -f db.yaml", use="b", cwd=str(tmp_path)))
    rig.before(call("PreToolUse", use="a"))
    scaled(rig.world)
    rig.world.drop("Pod", "db-0", "db-1")
    assert "not predicted: kubectl apply" in rig.after(call("PostToolUse", use="a"))
    assert rig.score()["misses"] == []


def test_one_outage_is_one_message(rig: Rig) -> None:
    other = "kubectl delete pod debug"
    rig.before(call("PreToolUse", use="a"))
    rig.before(call("PreToolUse", other, use="b"))
    scaled(rig.world)
    rig.world.drop("Pod", "debug", "db-0", "db-1")
    assert "Service shop/db" in rig.after(call("PostToolUse", use="a"))
    assert rig.after(call("PostToolUse", other, use="b")) == ""


def test_a_service_that_was_gone_at_the_last_look_only_is_no_news(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    kept = [rig.world.one("Pod", n) for n in ("db-0", "db-1")]
    looks = [0]
    real = rig.world.get

    def get(resource: str, *a: Any, **kw: Any) -> Obj:
        looks[0] += resource == "namespaces"
        gone = looks[0] == 24
        rig.world.objects = [o for o in rig.world.objects if o not in kept] + ([] if gone else kept)
        return real(resource, *a, **kw)

    rig.world.get = get  # type: ignore[method-assign]
    assert rig.after(call("PostToolUseFailure"), 118) == "" and looks[0] == 24


def test_which_other_changes_are_asked() -> None:
    def made(ident: str, ran: str = "x", cluster: str = "k", hour: int = 0) -> Obj:
        at = f"2026-12-23T0{hour}:00:00+00:00"
        return {"promise": ident, "outcome": proof.MADE, "at": at, "ran": ran, "cluster": cluster, "touches": {}}

    book = [made("a"), made("b", ran=""), made("c"), made("d", cluster="l")]
    assert [e["promise"] for e in proof.overlapping(book, "a")] == ["c"]
    assert [e["promise"] for e in proof.overlapping(book, "c")] == ["a"]
    assert proof.overlapping([*book, made("e", hour=3)], "e") == [], "what was open hours ago explains nothing now"
    done = {**made("a"), "outcome": "held"}
    assert proof.overlapping([made("a"), done, made("c")], "c") == [], "nor does what was over by then"
    assert proof.overlapping(book, "z") == []


def test_a_change_that_was_settled_before_is_no_excuse(rig: Rig) -> None:
    rig.before(call("PreToolUse", use="a"))
    scaled(rig.world)
    rig.after(call("PostToolUse", use="a"))
    other = "kubectl delete pod debug"
    rig.before(call("PreToolUse", other, use="b"))
    rig.world.drop("Pod", "debug", "db-0", "db-1")
    rig.after(call("PostToolUse", other, use="b"))
    assert [m["command"] for m in rig.score()["misses"]] == [other]


def test_harm_of_a_command_that_went_half_way_is_told(rig: Rig) -> None:
    rig.before(call("PreToolUse"))
    scaled(rig.world, 1)
    rig.world.drop("Pod", "db-0", "db-1")
    out = json.loads(rig.after(call("PostToolUseFailure")))
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUseFailure"
    assert "Service shop/db" in out["systemMessage"] and "does not ask" not in out["systemMessage"]
    assert rig.score()["misses"] == [] and not list(rig.book.dir.glob("[0-9a-f]" * 12 + ".json"))


def test_a_command_that_failed_is_not_watched_for_a_quarter_of_an_hour(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    waits = []

    def settle(doc: Obj, world: Any, wait: float) -> Obj:
        waits.append(wait)
        return proof._outcome(doc, "not-settled", None, [])

    monkeypatch.setattr(hook_proof.proof, "settle", settle)
    for event in ("PostToolUse", "PostToolUseFailure"):
        rig.before(call("PreToolUse"))
        rig.after(call(event), None)  # type: ignore[arg-type]
    assert waits == [hook_proof.WATCH, hook_proof.WATCH_FAILED] and waits[1] < waits[0] / 5


def test_a_long_watch_reads_less_often() -> None:
    from tests.test_prove import promise

    def looks(wait: float) -> int:
        world, now, count = Live(), [0.0], [0]

        def sleep(seconds: float) -> None:
            now[0] += seconds
            count[0] += 1

        proof.settle(promise(world, TO_ZERO), lambda: impact.LiveWorld(world), wait, lambda: now[0], sleep)
        return count[0]

    assert looks(300) == 150 and looks(1020) < 130


def test_a_blocked_calls_promise_never_stands_in_for_a_later_call(rig: Rig) -> None:
    """The review: the later call could not read the cluster, kept nothing, and took the earlier one's promise."""
    rig.before(call("PreToolUse", use="a"))
    rig.world.refuse = {"namespaces"}
    with pytest.raises(proof.ProofError):
        rig.before(call("PreToolUse", use="b"))
    rig.world.refuse = set()
    scaled(rig.world)
    rig.after(call("PostToolUse", use="b"))
    assert rig.score()["scored"] == 0 and rig.score()["agentCommandsNeverChecked"] == 1


def test_an_id_of_another_session_is_another_call(rig: Rig) -> None:
    rig.before(call("PreToolUse", "kubectl delete pod debug", session="s", use="x"))
    rig.world.drop("Pod", "debug")
    rig.after(call("PostToolUse", session="t", use="x"))
    assert rig.score()["scored"] == 0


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
    naive = {**doc, "id": "0123456789ab", "made": "2026-12-23T00:00:00"}
    (rig.book.dir / "waiting-0123456789ab.json").write_text(json.dumps(naive))
    outside = rig.book.dir.parent / "outside.json"
    outside.write_text("mine")
    away = {**doc, "id": "../outside", "made": "2020-01-01T00:00:00+00:00"}
    (rig.book.dir / "waiting-away.json").write_text(json.dumps(away))
    rig.before(call("PreToolUse", "kubectl delete pod debug"))
    left = {p.name for p in rig.book.dir.glob("*.json")}
    assert f"{ident}.json" not in left and len([x for x in left if x.startswith("waiting-")]) == 1
    assert outside.read_text() == "mine"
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
    for args in (["--bogus"], ["--format", "nope"], ["-h"]):
        try:
            assert main(["hook", "before", *args]) == main(["--bogus", "hook", "before", *args]) == 0
        except SystemExit as exc:
            raise AssertionError("an agent takes exit 2 for a block") from exc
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


def test_an_entry_the_user_wrote_or_changed_is_theirs() -> None:
    for command in (
        "/usr/bin/kube-noob hook after --cluster-enabled --config /my.yaml",
        "kube-noob --config /my.yaml hook after --cluster-enabled",
        "KUBE_NOOB_DEBUG=1 kube-noob hook after --cluster-enabled",
        "uvx kube-noob hook after --cluster-enabled",
        "python -m kube_noob hook after --cluster-enabled",
    ):
        own = {"matcher": "Bash", "hooks": [{"type": "command", "command": command, "timeout": 99}]}
        out, _ = hook.merged({"hooks": {"PostToolUse": [own]}}, _options(prove=True))
        assert out["hooks"]["PostToolUse"] == [own], command
    for other in (
        "echo kube-noob hook",
        "make hook after",
        "echo 'kube-noob: hook before ran' >> /tmp/log",
        "true # kube-noob hook after --cluster-enabled",
    ):
        assert hook._proof_hook(other) == ("", False), other


def test_an_entry_that_never_sees_a_shell_command_is_in_nobodys_place() -> None:
    after = {"type": "command", "command": "kube-noob hook after --cluster-enabled"}
    start = {"hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [after]}], "PreToolUse": [{"hooks": [after]}]}}
    out, _ = hook.merged(start, _options(prove=True))
    assert "hook before" in json.dumps(out["hooks"]["PreToolUse"]), "an after in the wrong event is no before"
    assert [g["matcher"] for g in out["hooks"]["PostToolUse"]] == ["Edit", "Bash"]
    for matcher in ("Bash|PowerShell", "Bash.*", "*", ""):
        both = {"matcher": matcher, "hooks": [after]}
        out, _ = hook.merged({"hooks": {"PostToolUse": [both]}}, _options(prove=True))
        assert len(out["hooks"]["PostToolUse"]) == 1, matcher
    for matcher in ("(", 7, "Bas"):
        out, _ = hook.merged({"hooks": {"PostToolUse": [{"matcher": matcher, "hooks": [after]}]}}, _options(prove=True))
        assert len(out["hooks"]["PostToolUse"]) == 2, matcher
    twice = {
        "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [after, after]}, {"matcher": "Bash", "hooks": [after]}]}
    }
    out, _ = hook.merged(twice, _options(prove=True))
    assert json.dumps(out["hooks"]["PostToolUse"]).count("hook after") == 1 and len(out["hooks"]["PostToolUse"]) == 1


def test_a_group_the_user_left_empty_stays() -> None:
    mine = [{"matcher": "Edit", "hooks": []}, {"matcher": "Bash", "hooks": [], "description": "kept"}]
    out, _ = hook.merged({"hooks": {"PostToolUse": list(mine)}}, _options(prove=True))
    assert out["hooks"]["PostToolUse"][:2] == mine and len(out["hooks"]["PostToolUse"]) == 3


def test_a_group_after_ours_keeps_its_place() -> None:
    out, _ = hook.merged({}, _options(prove=True))
    out["hooks"]["PostToolUse"].append({"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt"}]})
    assert hook.merged(out, _options(prove=True)) == (out, False)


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


def test_an_applied_file_is_predicted_from_the_agents_directory(rig: Rig, tmp_path: Path) -> None:
    from kube_noob.cli import _files_of

    web = next(o for o in rig.world.objects if o["kind"] == "Deployment" and o["metadata"]["name"] == "web")
    labels = {"app": "web"}
    template = {"metadata": {"labels": labels}, "spec": {"containers": [{"name": "c"}]}}
    web["spec"].update(selector={"matchLabels": labels}, template=template)
    meta = {"name": "web", "namespace": "shop"}
    file = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": {**web["spec"], "replicas": 0}}
    (tmp_path / "web.yaml").write_text(json.dumps(file), encoding="utf-8")

    def before(command: str, cwd: Path) -> str | None:
        raw = call("PreToolUse", command, cwd=str(cwd))
        world = lambda _: (impact.LiveWorld(rig.world), "here", "shop")  # noqa: E731
        return hook_proof.before(raw, rig.book, world, _files_of)

    ident = before("kubectl apply -f web.yaml", tmp_path)
    assert ident is not None and rig.book.load(ident)["verdict"] == "deny"
    (tmp_path / "sub").mkdir()
    assert before("kubectl apply -f ../web.yaml", tmp_path / "sub") is None, "outside the directory it is not read"

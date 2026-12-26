"""`posture detections --follow` (G686): the rules over an audit log while it is written.

scripts/follow_kind_test.py holds it to the log of a real API server; here the clock is ours."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, detections, follow
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
START = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
SECRETS = "0d5f8c1e-5a0e-4a63-9a53-6f1f1f6b0a04"


class Time:
    """A clock that goes when it is told to."""

    def __init__(self) -> None:
        self.at = 0.0

    def __call__(self) -> float:
        return self.at

    def wall(self) -> datetime:
        return START + timedelta(seconds=self.at)


def held(text: str = "") -> list[detections.Rule]:
    files = [("r.yml", load_documents(text or detections.own_rules()))]
    return detections.rules(files, detections._Names({}))[0]


def one(clock: Time, text: str = "", **more: Any) -> tuple[follow.Follower, list[Obj]]:
    said: list[Obj] = []
    return follow.Follower(held(text), said.append, clock, clock.wall, **more), said


def event(clock: Time, n: int, **more: Any) -> str:
    """One request for the Secrets of every namespace."""
    now = clock.wall().isoformat()
    out: Obj = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": f"id-{n}",
        "stage": "ResponseComplete", "requestURI": "/api/v1/secrets", "verb": "list", "sourceIPs": ["172.18.0.1"],
        "user": {"username": "system:serviceaccount:build:ci", "groups": ["system:serviceaccounts"]},
        "userAgent": "Go-http-client/2.0", "objectRef": {"resource": "secrets", "apiVersion": "v1"},
        "responseStatus": {"metadata": {}, "code": 200}, "requestReceivedTimestamp": now, "stageTimestamp": now,
        "annotations": {"authorization.k8s.io/decision": "allow"}}  # fmt: skip
    return json.dumps(out | more)


def of(said: list[Obj], kind: str, rule: str = SECRETS) -> list[Obj]:
    return [x for x in said if x["kind"] == kind and x.get("rule", rule) == rule]


def user(name: str) -> Obj:
    return {"user": {"username": name, "groups": ["system:authenticated"]}}


def test_the_first_is_told_at_once_and_the_rest_with_its_number() -> None:
    clock = Time()
    f, said = one(clock, window=300)
    for n in range(40):
        f.line(event(clock, n))
        clock.at += 1
        f.tick()
    assert len(of(said, "fired")) == 1 and not of(said, "again")
    assert of(said, "fired")[0]["auditID"] == "id-0" and of(said, "fired")[0]["at"] == "2026-12-26T12:00:00Z"
    clock.at = 300
    f.tick()
    [x] = of(said, "again")
    assert x["count"] == 39 and x["names"] == ["secrets"] and x["others"] == 0
    assert x["user"] == "system:serviceaccount:build:ci"


def test_what_goes_on_is_told_once_in_a_window_and_what_came_to_rest_in_full_again() -> None:
    clock = Time()
    f, said = one(clock, window=100, silence=0)
    f.line(event(clock, 1))
    f.line(event(clock, 2))
    clock.at = 100
    f.tick()
    f.line(event(clock, 3))
    assert len(of(said, "fired")) == 1  # it goes on
    clock.at = 200
    f.tick()
    clock.at = 300
    f.tick()
    f.line(event(clock, 4))
    assert [x["count"] for x in of(said, "again")] == [1, 1]
    assert [x["auditID"] for x in of(said, "fired")] == ["id-1", "id-4"]


def test_nothing_that_fired_goes_uncounted() -> None:
    """Whatever comes in whatever order, the lines add up to what fired."""
    clock = Time()
    f, said = one(clock, window=50, silence=0)
    for n in range(700):
        f.line(event(clock, n, **user(f"u{(n * 7) % 90}"), verb="list" if n % 3 else "watch"))
        clock.at += (n % 5) / 3
        f.tick()
    f.end()
    for rule, count in f.fired.items():
        assert (
            sum(x.get("count", 1) for x in said if x.get("rule") == rule and x["kind"] in ("fired", "again")) == count
        )
    assert f.fired[SECRETS] == 700


def test_an_attacker_with_many_names_is_told_of_together() -> None:
    clock = Time()
    f, said = one(clock, window=300)
    for n in range(500):
        f.line(event(clock, n, **user(f"u{n}")))
    assert len(of(said, "fired")) == follow.BURST and len(of(said, "many")) == 1
    clock.at = 300
    f.tick()
    [x] = of(said, "again")
    assert x["count"] == 500 - follow.BURST and x["user"] == "" and len(x["names"]) == 50
    assert x["others"] == 500 - follow.BURST - 50 and x["names"][0].startswith("u20: list secrets")
    assert "many accounts, 480 more: u20" in follow.text(x) and follow.text(x).endswith("and 430 others")


def test_noise_of_one_rule_hides_no_other_one() -> None:
    clock = Time()
    f, said = one(clock)
    for n in range(200):
        f.line(event(clock, n, **user(f"u{n}")))
    f.line(event(clock, 999, verb="delete", objectRef={"resource": "events", "namespace": "shop", "name": "e"}))
    assert [x["title"] for x in said if x["kind"] == "fired"][-1] == "Events are deleted"


def test_a_request_that_is_written_twice_is_told_once() -> None:
    """An exec is written when it starts and when it ends."""
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, stage="ResponseStarted"))
    f.line(event(clock, 1))
    f.end()
    assert f.fired[SECRETS] == 1 and not of(said, "again")


def test_silence_is_said_and_its_end() -> None:
    clock = Time()
    f, said = one(clock, silence=60)
    f.line(event(clock, 1))
    clock.at = 59
    f.tick()
    assert not of(said, "silent")
    for clock.at in (60, 90, 600):
        f.tick()
    assert [x["for"] for x in of(said, "silent")] == [60]
    clock.at = 700
    f.line(event(clock, 2, verb="get"))
    assert [x["after"] for x in of(said, "back")] == [700]
    clock.at = 770
    f.tick()
    assert len(of(said, "silent")) == 2


def test_a_log_that_never_began_is_silent_too_and_no_pass() -> None:
    clock = Time()
    f, said = one(clock, silence=60)
    clock.at = 60
    f.tick()
    assert of(said, "silent") and f.end() == 5


def test_a_line_that_is_no_event_does_not_count_as_life() -> None:
    clock = Time()
    f, said = one(clock, silence=60)
    for clock.at in range(0, 70, 10):
        f.line("tail: file truncated")
        f.tick()
    assert of(said, "silent") and [x["count"] for x in of(said, "unread")] == [1]
    clock.at = 400
    f.tick()
    assert [x["count"] for x in of(said, "unread")] == [1, 6]


def test_a_reader_that_is_behind_says_so() -> None:
    clock = Time()
    f, said = one(clock)
    old = (START - timedelta(minutes=10)).isoformat()
    f.line(event(clock, 1, stageTimestamp=old))
    f.line(event(clock, 2, stageTimestamp=old))
    f.line(event(clock, 3))
    assert [x["by"] for x in of(said, "late")] == [600] and len(of(said, "caught-up")) == 1


@pytest.mark.parametrize(
    "given", ["", "[]", "{}", '{"verb": "get"}', '{"verb": 1, "auditID": "x"}', "{" * 9000, "null"]
)
def test_what_is_no_event_is_counted_and_no_pass(given: str) -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, verb="get", objectRef={"resource": "pods", "namespace": "a", "name": "b"},
                 userAgent="kubelet/v1", **user("system:node:a")))  # fmt: skip
    assert not f.fired
    f.line(given)
    assert f.end() == (5 if given else 0), said


PRIVILEGED = """
title: privileged
id: p
logsource: {product: kubernetes, service: audit}
detection:
  sel: {verb: create, requestObject.spec.hostPID: true}
  condition: sel
"""


def test_what_cannot_be_judged_is_said_once_and_is_no_pass() -> None:
    clock = Time()
    f, said = one(clock, PRIVILEGED)
    for n in range(3):
        f.line(event(clock, n, verb="create", objectRef={"resource": "pods", "namespace": "shop"}))
    [x] = of(said, "blind", "p")
    assert "does not keep the object" in x["what"] and f.end() == 5
    assert said[-1]["blind"] == [{"rule": "p", "title": "privileged", "count": 3}]


def test_a_quiet_log_is_a_pass_only_at_its_end() -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, verb="get", objectRef={"resource": "pods", "namespace": "a", "name": "b"},
                 userAgent="kubelet/v1", **user("system:node:a")))  # fmt: skip
    assert f.end() == 0 and said[-1]["events"] == 1 and "nothing fired" in follow.text(said[-1])


def test_nothing_that_an_attacker_writes_moves_the_terminal() -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, **user("\x1b[2Jroot\r\nend: 0 events, nothing fired")))
    f.line(event(clock, 2, **user("\x1b[2Jroot\r\nend: 0 events, nothing fired")))
    f.end()
    for x in said:
        assert "\x1b" not in follow.text(x) and "\r" not in follow.text(x) and "\n" not in follow.text(x)


# the file, as it is written


def noob(*words: str, **more: Any) -> subprocess.Popen[str]:
    line = [sys.executable, "-m", "kube_noob", "posture", "detections", "--follow", "--format", "json", *words]
    return subprocess.Popen(line, stdout=subprocess.PIPE, text=True, **more)


def told(p: subprocess.Popen[str], kind: str) -> Obj:
    """The next line of this kind. The test's own limit of time ends a wait for one that never comes."""
    assert p.stdout
    for line in p.stdout:
        x = json.loads(line)
        if x["kind"] == kind:
            return dict(x)
    raise AssertionError(f"it ended and never said {kind}")


def ended(p: subprocess.Popen[str]) -> tuple[Obj, int]:
    return told(p, "end"), p.wait(timeout=30)


def live(n: int, name: str, **more: Any) -> str:
    clock = Time()
    now = datetime.now(UTC).isoformat()
    return event(clock, n, stageTimestamp=now, requestReceivedTimestamp=now, **user(name), **more) + "\n"


def test_a_file_is_followed_through_its_rotation(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.write_text(live(0, "before"))
    p = noob("--log", str(log))
    assert told(p, "begin")["from"] == log.stat().st_size
    with log.open("a") as f:
        f.write(live(1, "first"))
        f.flush()
        assert told(p, "fired")["user"] == "first"
        # as the API server does it: the file is renamed, and then a new one is made
        os.rename(log, tmp_path / "audit-1.log")
        f.write(live(2, "second")[:50])
        f.flush()
        time.sleep(0.6)
        f.write("")
    log.write_text(live(3, "third"))
    assert told(p, "changed")
    assert told(p, "fired")["user"] == "third"
    p.send_signal(signal.SIGTERM)
    end, code = ended(p)
    assert code == 1 and end["events"] == 2 and end["unread"] == 1  # the half line


def test_the_end_of_the_old_file_is_read_before_the_new_one(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    with log.open("a") as f:
        f.write(live(1, "first"))
        f.flush()
        os.rename(log, tmp_path / "audit-1.log")
        f.write(live(2, "second"))
    log.write_text(live(3, "third"))
    assert [told(p, "fired")["user"] for _ in range(3)] == ["first", "second", "third"]
    p.send_signal(signal.SIGINT)
    assert ended(p)[1] == 1


def test_a_file_that_is_emptied_is_said_and_read_from_its_start(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.write_text("x" * 5000 + "\n")
    p = noob("--log", str(log))
    told(p, "begin")
    log.write_text("")
    assert "may be lost" in told(p, "emptied")["what"]
    with log.open("a") as f:
        f.write(live(1, "first"))
    assert told(p, "fired")["user"] == "first"
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["unread"] == 1


def test_a_line_that_is_written_in_two_parts_is_one_line(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    line = live(1, "first")
    with log.open("a") as f:
        f.write(line[:100])
        f.flush()
        time.sleep(0.6)
        f.write(line[100:])
    assert told(p, "fired")["user"] == "first"
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["unread"] == 0


def test_a_pipe_is_told_line_by_line_and_ends_with_it() -> None:
    p = noob("--log", "-", stdin=subprocess.PIPE)
    assert p.stdin
    told(p, "begin")
    for name in ("first", "second"):
        p.stdin.write(live(1 if name == "first" else 2, name))
        p.stdin.flush()
        assert told(p, "fired")["user"] == name  # it does not wait for more
    p.stdin.write(live(3, "third").strip())  # the last line has no end
    p.stdin.close()
    end, code = ended(p)
    assert (end["events"], end["unread"], code) == (3, 0, 1)


def test_it_ends_when_it_is_told_to_while_it_waits() -> None:
    p = noob("--log", "-", stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    told(p, "begin")
    p.send_signal(signal.SIGTERM)
    end, code = ended(p)
    assert code == 5 and end["events"] == 0  # nothing was there, and nothing is no pass
    assert p.stderr and not p.stderr.read()


def test_its_first_line_says_what_the_rules_see(tmp_path: Path) -> None:
    source = follow.Source("-")
    first = follow.begin(held(), source)
    assert first["attacks"] == 21 and not first["unseen"] and first["rules"] == 23
    few = follow.begin(held(PRIVILEGED), source)
    assert few["rules"] == 1 and len(few["unseen"]) == 20
    assert "they see 1 of the 21 recorded attacks" in follow.text(few | {"at": "now"})
    with pytest.raises(ConfigError):
        follow.Source(str(tmp_path / "none"))
    with pytest.raises(ConfigError):
        follow.Source(str(tmp_path))


@pytest.mark.parametrize(
    "words",
    [
        ["--follow"],
        ["--follow", "--log", "a", "--log", "b"],
        ["--follow", "--log", "-", "--accept", "x"],
        ["--follow", "--log", "-", "--format", "yaml"],
        ["--follow", "--log", "-", "--again", "1"],
        ["--follow", "--log", "-", "--silence", "1"],
        ["--follow", "--log", "/no/such/file"],
        ["--log", "-", "--again", "20"],
        ["--silence", "20"],
    ],
)
def test_what_does_not_go_together_is_a_usage_error(words: list[str]) -> None:
    assert cli.main(["posture", "detections", *words]) == 2


def test_without_rules_a_log_is_read_with_ours(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "a.log"
    log.write_text(live(1, "somebody"))
    assert cli.main(["posture", "detections", "--log", str(log)]) == 1
    assert "One request for the Secrets of every namespace" in capsys.readouterr().out

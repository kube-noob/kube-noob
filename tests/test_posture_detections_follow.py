"""`posture detections --follow` (G686): the rules over an audit log while it is written.

scripts/follow_kind_test.py holds it to the log of a real API server; here the clock is ours."""

from __future__ import annotations

import gzip
import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob import accounts, cli, detections, follow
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
    assert x["count"] == 39 and x["names"] == ["secrets"] and not x["others"]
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
    assert x["count"] == 500 - follow.BURST and "user" not in x and len(x["names"]) == 50
    assert x["others"] == 500 - follow.BURST - 50 and x["names"][0].startswith("u20 list secrets")
    assert "many accounts, 480 more: u20 list" in follow.text(x) and follow.text(x).endswith("and 430 others")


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
    f.end()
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
    assert "does not keep the object" in x["why"] and f.end() == 5
    assert [x["count"] for x in of(said, "blind-again", "p")] == [2]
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
    p = subprocess.Popen(line, stdout=subprocess.PIPE, text=True, **more)
    limit = threading.Timer(40, p.kill)  # a line that never comes ends the test, and not the run
    limit.daemon = True
    limit.start()
    return p


def told(p: subprocess.Popen[str], kind: str) -> Obj:
    """The next line of this kind."""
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


@pytest.mark.parametrize("wait", [0, 0.001, 0.02, 0.3])
@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_it_ends_when_it_is_told_to_while_it_waits(number: signal.Signals, wait: float) -> None:
    p = noob("--log", "-", stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    told(p, "begin")
    time.sleep(wait)
    p.send_signal(number)
    p.send_signal(number)  # some ask the group and the program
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


# what an attacker chooses


def test_an_audit_id_that_is_used_again_hides_nothing() -> None:
    """The API server takes the number of a request from whoever sends it (the header Audit-ID)."""
    clock = Time()
    f, said = one(clock)
    pods = [("a", "mine"), ("a", "vault"), ("b", "etcd")]
    for name, pod in pods:
        clock.at += 1
        f.line(event(clock, 1, verb="get", requestURI=f"/api/v1/namespaces/x/pods/{pod}/exec", **user(name),
                     objectRef={"resource": "pods", "subresource": "exec", "namespace": "x", "name": pod}))  # fmt: skip
    f.end()
    names = [x["what"] for x in said if x["kind"] == "fired"]
    names += [n for x in said if x["kind"] == "again" for n in x["names"]]
    assert {n for _, n in pods} == {n.partition("/")[2].partition("/")[2] for n in names}
    assert f.fired["0d5f8c1e-5a0e-4a63-9a53-6f1f1f6b0a05"] == 3


def deep(clock: Time, bad: str) -> str:
    ref = {"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "shop", "name": "web"}
    whole = event(clock, 1, verb="patch", level="Request", objectRef=ref, requestObject={"z": "BAD"})
    return whole.replace('"BAD"', bad)


@pytest.mark.parametrize("bad", ["[" * 500 + "]" * 500, "9" * 5000, '{"a": ' * 90 + '"}{][,:\\""' + "}" * 90])
def test_a_body_that_nobody_can_read_hides_no_request(bad: str) -> None:
    clock = Time()
    f, said = one(clock)
    f.line(deep(clock, bad))
    assert "A container added to a running pod" in [x["title"] for x in of(said, "fired", "x") + said if "title" in x]
    [x] = of(said, "unread")
    assert "pods/ephemeralcontainers shop/web" in x["what"][0] and f.events == 1
    assert f.end() == 1
    # inside what a shipper puts around it, too
    g, more = one(clock)
    g.line(json.dumps({"log": deep(clock, bad)}))
    assert [x["title"] for x in more if x["kind"] == "fired"] == [x["title"] for x in said if x["kind"] == "fired"]


def test_a_rule_about_such_a_body_does_not_judge() -> None:
    clock = Time()
    f, said = one(clock, PRIVILEGED)
    f.line(deep(clock, "[" * 500 + "]" * 500).replace('"patch"', '"create"'))
    assert "cannot be read" in of(said, "blind", "p")[0]["why"] and f.end() == 5


NESTED = "[" * 99 + "]" * 99


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1',
        '{"a": 1}}',
        f'{{"requestObject": 1, "requestObject": {NESTED}}}',
        f'{{"verb": {NESTED}}}',
        f'{{"verb": "get", "requestObject": {NESTED}}} {{"verb": "x"}}',
        "[]",
        "x",
        '{"a": 1}',
    ],
)
def test_only_an_event_is_read_without_its_objects(text: str) -> None:
    assert accounts.without_objects(text) is None


def test_the_address_that_the_server_saw_is_told_and_not_the_ones_the_client_names() -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, sourceIPs=[f"10.0.0.{n}" for n in range(9)] + ["203.0.113.66"]))
    [x] = of(said, "fired")
    assert x["from"] == "203.0.113.66" and len(x["claimed"]) == 5
    assert "from 203.0.113.66" in follow.text(x) and "10.0.0" not in follow.text(x)


def test_what_succeeds_after_a_refusal_is_told() -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, responseStatus={"code": 403}))
    f.line(event(clock, 2))
    f.line(event(clock, 3, impersonatedUser={"username": "admin", "groups": ["system:masters"]}))
    assert [(x["code"], x["actingAs"]) for x in of(said, "fired")] == [
        (403, ""), (200, ""), (200, 'admin in ["system:masters"]')]  # fmt: skip


def test_one_long_value_does_not_end_a_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Time()
    f, said = one(clock, """
title: tokens
id: t
logsource: {product: kubernetes, service: audit}
detection:
  sel: {requestURI|re: '(?i).*(curl|wget|nc|bash).*(token|secret).*'}
  condition: sel
""")  # fmt: skip
    f.line(event(clock, 1, requestURI="/exec?command=curl" + "a" * 700_000))
    assert "too long" in of(said, "blind", "t")[0]["why"]
    f.line(event(clock, 2, requestURI="/exec?command=curl&command=token"))
    assert of(said, "fired", "t") and f.end() == 1


def test_what_is_kept_is_small_however_long_the_names_are() -> None:
    clock = Time()
    f, said = one(clock)
    for n in range(300):
        f.line(event(clock, n, auditID=f"{n}" * 30_000, requestURI=f"/api/{n}" + "a" * 100_000, objectRef=None,
                     **user("system:anonymous" + f"{n}" * 9_000)))  # fmt: skip
    f.end()
    assert sum(len(json.dumps(x)) for x in said) < 400_000


def test_a_name_cannot_pass_for_more_of_the_line() -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, **user("alice get pods a/b from 10.0.0.1")))
    f.line(event(clock, 2, **user("##vso[task.setvariable variable=x]y")))
    first, second = (follow.text(x) for x in of(said, "fired"))
    assert '"alice get pods a/b from 10.0.0.1" list secrets' in first and "##vso[" not in second


def test_the_first_line_of_a_request_waits_for_its_answer() -> None:
    clock = Time()
    f, said = one(clock)
    f.line(event(clock, 1, stage="RequestReceived", responseStatus=None))
    assert not of(said, "fired")
    f.line(event(clock, 1, responseStatus={"code": 403}))
    assert of(said, "fired")[0]["code"] == 403


# how it ends


def test_what_it_did_not_do_is_no_pass() -> None:
    clock = Time()
    fine = {"verb": "get", "objectRef": {"resource": "pods", "namespace": "a", "name": "b"}, "userAgent": "kubelet/v1"}
    old = (START - timedelta(hours=1)).isoformat()
    late, _ = one(clock)
    late.line(event(clock, 1, stageTimestamp=old, **fine, **user("system:node:a")))
    assert late.end() == 5
    for detection in (
        "{sel: {verb: patch}, timeframe: 5m, condition: sel}",
        "{sel: {capabilities: x}, condition: sel}",
    ):
        text = (
            f"{PRIVILEGED}---\ntitle: two\nlogsource: {{product: kubernetes, service: audit}}\ndetection: {detection}\n"
        )
        f, _ = one(clock, text)
        f.line(event(clock, 1, **fine, **user("system:node:a")))
        assert f.end() == 5 and len(follow.not_run(f.held)) == 1, detection
    f, said = one(clock)
    record = {"category": "kube-audit-admin", "properties": {"log": event(clock, 1, **fine, **user("system:node:a"))}}
    f.line(json.dumps(record))
    f.line(json.dumps(record))
    assert len(of(said, "part")) == 1 and "leaves out every get" in follow.text(of(said, "part")[0]) and f.end() == 5


def test_what_was_written_before_it_is_ended_is_read(tmp_path: Path) -> None:
    clock = Time()
    now = datetime.now(UTC).isoformat()
    quiet = event(clock, 1, verb="get", objectRef={"resource": "pods", "namespace": "a", "name": "b"},
                  userAgent="kubelet/v1", stageTimestamp=now, **user("system:node:a")) + "\n"  # fmt: skip
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    with log.open("a") as f:
        f.write(quiet * 5000 + live(2, "last"))
    p.send_signal(signal.SIGTERM)
    assert told(p, "fired")["user"] == "last"
    end, code = ended(p)
    assert (end["events"], end["unread"], code) == (5001, 0, 1)


def test_a_name_that_the_terminal_cannot_show_ends_nothing() -> None:
    line = [sys.executable, "-m", "kube_noob", "posture", "detections", "--follow", "--log", "-"]
    p = subprocess.run(line, input=live(1, "\u0416") + live(2, "b"), capture_output=True, text=True, check=False,
                       env={**os.environ, "PYTHONIOENCODING": "ascii"}, timeout=60)  # fmt: skip
    assert p.returncode == 1 and "end: 2 events" in p.stdout


# files, under a writer that does not wait


def test_a_writer_that_never_stops_is_read_once(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.write_text(live(0, "old") * 50)
    p = noob("--log", str(log))
    told(p, "begin")
    stop, wrote = time.monotonic() + 3, 0
    names = iter(range(10**6))
    out = log.open("a")
    while time.monotonic() < stop:
        for _ in range(20):
            out.write(live(wrote, "new"))
            out.flush()
            wrote += 1
        if wrote % 1000 == 0:  # as the API server starts a new file
            out.close()
            os.rename(log, tmp_path / f"audit-2026-12-26T00-00-{next(names):06}.log")
            out = log.open("a")
        time.sleep(0.002)
    out.close()
    p.send_signal(signal.SIGTERM)
    end, code = ended(p)
    assert (end["events"], end["unread"], code) == (wrote, 0, 1) and not end["late"]


def test_files_that_came_and_went_between_two_looks_are_read(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    (tmp_path / "audit-2026-12-25.log").write_text(live(9, "long-ago"))
    (tmp_path / "audit-webhook.log").write_text(live(9, "another-log"))
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    p.send_signal(signal.SIGSTOP)
    for n, name in enumerate(("first", "second", "third")):
        with log.open("a") as f:
            f.write(live(n, name))
        time.sleep(0.02)
        os.rename(log, tmp_path / f"audit-2026-12-26T0{n}.log")
        log.touch()
    p.send_signal(signal.SIGCONT)
    assert [told(p, "fired")["user"] for _ in range(3)] == ["first", "second", "third"]
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["events"] == 3


@pytest.mark.parametrize("gone", [False, True])
def test_a_file_that_is_packed_after_it_was_read_is_no_loss(tmp_path: Path, gone: bool) -> None:
    """The API server packs a full file at once with --audit-log-compress, and takes the plain one away then."""
    log = tmp_path / "audit.log"
    log.write_text(live(0, "old"))
    p = noob("--log", str(log))
    told(p, "begin")
    for n in range(3):
        with log.open("a") as f:
            f.write(live(n, f"u{n}"))
        assert told(p, "fired")["user"] == f"u{n}"
        p.send_signal(signal.SIGSTOP)
        full = tmp_path / f"audit-2026-12-26T0{n}.log"
        os.rename(log, full)
        (tmp_path / f"{full.name}.gz").write_bytes(gzip.compress(full.read_bytes()) if gone else b"\x1f\x8bhalf")
        if gone:
            full.unlink()
        log.touch()
        p.send_signal(signal.SIGCONT)
        told(p, "changed")
    p.send_signal(signal.SIGTERM)
    end, _ = ended(p)
    assert (end["events"], end["unread"]) == (3, 0)


def test_a_packed_file_that_was_not_read_before_is_read(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    p.send_signal(signal.SIGSTOP)
    log.write_text(live(1, "first"))
    os.rename(log, tmp_path / "audit-1.log")
    time.sleep(0.02)
    (tmp_path / "audit-2.log.gz").write_bytes(gzip.compress(live(2, "second").encode()))
    log.write_text(live(3, "third"))
    p.send_signal(signal.SIGCONT)
    assert [told(p, "fired")["user"] for _ in range(3)] == ["first", "second", "third"]
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["unread"] == 0


def test_a_file_that_cannot_be_read_does_not_end_it(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    p.send_signal(signal.SIGSTOP)
    os.rename(log, tmp_path / "audit-1.log")
    time.sleep(0.02)
    (tmp_path / "audit-2.log.gz").write_bytes(gzip.compress(live(2, "second").encode() * 50)[:-30])
    (tmp_path / "audit-3.log.zst").write_bytes(b"x")
    log.touch()
    p.send_signal(signal.SIGCONT)
    assert told(p, "broken")
    with log.open("a") as f:
        f.write(live(3, "third"))
    while told(p, "fired")["user"] != "third":
        pass
    p.send_signal(signal.SIGTERM)
    assert ended(p)[1] == 1


@pytest.mark.parametrize("packed", [True, False])
def test_a_file_that_cannot_be_read_any_more_is_said(tmp_path: Path, packed: bool) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    p.send_signal(signal.SIGSTOP)
    if packed:
        os.rename(log, tmp_path / "audit-1.log")
        (tmp_path / "audit-2.log.zst").write_bytes(b"x")
    else:
        log.unlink()
    log.write_text("")
    p.send_signal(signal.SIGCONT)
    assert ("packed" if packed else "deleted") in told(p, "broken")["what"]
    p.send_signal(signal.SIGTERM)
    assert ended(p)[1] == 5


def test_a_file_that_was_emptied_and_grew_past_the_place_is_noticed(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.write_text(live(0, "old"))
    p = noob("--log", str(log))
    told(p, "begin")
    p.send_signal(signal.SIGSTOP)
    log.write_text(live(1, "first") + live(2, "second") * 3)
    p.send_signal(signal.SIGCONT)
    assert told(p, "emptied") and told(p, "fired")["user"] == "first"
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["events"] == 4


def test_it_begins_where_a_line_begins(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    line = live(1, "first")
    log.write_text(live(0, "old") + line[:200])
    p = noob("--log", str(log))
    told(p, "begin")
    with log.open("a") as f:
        f.write(line[200:])
    assert told(p, "fired")["user"] == "first"
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["unread"] == 0


def test_a_log_at_rest_says_what_such_a_body_belongs_to(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "a.log"
    log.write_text(deep(Time(), "[" * 500 + "]" * 500) + "\n")
    assert cli.main(["posture", "detections", "--log", str(log)]) == 1
    out = capsys.readouterr().out
    assert "A container added to a running pod" in out and "1 line of the log cannot be read" in out


def test_a_key_that_is_given_twice_hides_nothing_in_what_a_shipper_wraps() -> None:
    clock = Time()
    f, said = one(clock)
    line = deep(clock, '1, "z": 2')
    f.line(json.dumps({"message": line}))
    assert "A container added to a running pod" in [x.get("title") for x in said] and f.unread == 1


@pytest.mark.parametrize(
    "text",
    [
        '{"a": "' + '\\"x' * 100_000,  # cut inside of a text that is full of quotes
        '{"requestObject": ' + "[" * 1_000_000,
        '{"requestObject": ' + "[" * 1_000_000 + "]" * 1_000_000 + "}",
        '{"requestObject": "' + "\\" * 1_000_001,
    ],
)
def test_no_line_takes_long(text: str) -> None:
    """Each is some milliseconds. One that is tried from every quote anew would take hours, and end the run."""
    assert (accounts.without_objects(text) is None) != text.endswith("}")


def test_the_rest_of_an_event_is_what_a_json_reader_finds() -> None:
    from random import Random

    r = Random(686)
    pieces = ['"', "\\", "{", "}", "[", "]", ":", ",", "a", '"verb":"x"', "\n", "\u0416"]

    def value(level: int) -> Any:
        kind = r.randrange(5 if level < 6 else 3)
        text = "".join(r.choice(pieces) for _ in range(r.randrange(8)))
        if kind == 3:
            return [value(level + 1) for _ in range(r.randrange(4))]
        return {text + str(n): value(level + 1) for n in range(r.randrange(4))} if kind == 4 else (
            r.choice([1, None, True, -1.5]) if kind == 0 else text)  # fmt: skip

    for n in range(2000):
        event = {"verb": "get", "auditID": value(6), "requestObject": "BODY", "user": value(3), "z": value(2)}
        nest = r.randrange(65, 200)
        body = '{"k": ' * nest + json.dumps(value(0)) + "}" * nest
        text = json.dumps(event, indent=n % 3 or None, ensure_ascii=bool(n % 2)).replace('"BODY"', body, 1)
        got = accounts.without_objects(text)
        assert got and got.pop("annotations") and got == {k: v for k, v in event.items() if k != "requestObject"}


def test_a_log_without_answers_is_no_pass() -> None:
    clock = Time()
    f, said = one(clock)
    for n in range(3):
        f.line(event(clock, n, stage="RequestReceived", responseStatus=None))
    assert f.end() == 5 and len(of(said, "part")) == 1
    f, said = one(clock, silence=0)
    clean = {"verb": "get", "userAgent": "kubelet/v1", "objectRef": {"resource": "pods", "name": "a", "namespace": "b"}}
    for stage in ("RequestReceived", "ResponseComplete"):
        f.line(event(clock, 1, stage=stage, **clean, **user("system:node:a")))
    clock.at += 500
    f.tick()
    assert not of(said, "part") and f.end() == 0


def test_a_field_that_a_shipper_adds_is_no_dead_rule() -> None:
    clock = Time()
    f, _ = one(clock, PRIVILEGED.replace("requestObject.spec.hostPID: true", "cluster: prod"))
    assert follow.not_run(f.held)
    f.line(event(clock, 1, cluster="test"))
    assert f.end() == 0


def test_a_redirected_file_is_read_to_its_end_when_it_is_ended(tmp_path: Path) -> None:
    log = tmp_path / "a.log"
    clock = Time()
    quiet = event(clock, 1, verb="get", objectRef={"resource": "pods", "namespace": "a", "name": "b"},
                  userAgent="kubelet/v1", **user("system:node:a")) + "\n"  # fmt: skip
    log.write_text(quiet * 20_000 + live(2, "last"))
    with log.open() as f:
        p = noob("--log", "-", stdin=f)
        told(p, "begin")
        p.send_signal(signal.SIGTERM)
        end, code = ended(p)
    assert (end["events"], code) == (20_001, 1) and not end["unread"]


@pytest.mark.parametrize("more", [{}, {"impersonatedUser": {"username": "eve"}}])
def test_a_request_and_its_answer_are_one_request(more: Obj) -> None:
    """The API server fills in the name of what was made, and whom somebody acts as, after the first line."""
    clock = Time()
    f, said = one(clock, silence=0)
    clean = {"verb": "create", "userAgent": "kubelet/v1", **user("system:node:a")}
    where = {"resource": "events", "namespace": "b"}
    f.line(event(clock, 1, stage="RequestReceived", responseStatus=None, objectRef=where, **clean))
    f.line(event(clock, 1, objectRef={**where, "name": "made"}, **clean, **more))
    f.line(event(clock, 2, stage="RequestReceived", responseStatus=None, **{**clean, "verb": "watch"}, objectRef=where))
    clock.at = 500
    f.tick()
    assert not of(said, "part") and f.end() == 0


def test_names_that_logrotate_uses_again_hide_no_file(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")

    def pack(name: str) -> None:
        with log.open("a") as f:
            f.write(live(len(name), name))
        time.sleep(0.02)
        for n in range(9, 0, -1):
            if (tmp_path / f"audit.log.{n}.gz").exists():
                os.rename(tmp_path / f"audit.log.{n}.gz", tmp_path / f"audit.log.{n + 1}.gz")
        (tmp_path / "audit.log.1.gz").write_bytes(gzip.compress(log.read_bytes()))
        log.unlink()

    with log.open("a") as f:
        f.write(live(0, "zero"))
    assert told(p, "fired")["user"] == "zero"
    for names in (["one"], ["two", "three", "four"]):
        p.send_signal(signal.SIGSTOP)
        for name in names:
            pack(name)
        log.touch()
        p.send_signal(signal.SIGCONT)
        got = []
        while len(got) < len(names):
            got.append(told(p, "fired")["user"])
        assert got == names
    p.send_signal(signal.SIGTERM)
    end, _ = ended(p)
    assert (end["events"], end["unread"]) == (5, 0)


def test_files_that_a_client_makes_begin_alike_are_two(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    log.touch()
    p = noob("--log", str(log))
    told(p, "begin")
    p.send_signal(signal.SIGSTOP)
    for n in (1, 2):
        with log.open("a") as f:
            f.write('{"kind": "Event", "requestURI": "/' + "a" * 1000 + '", ' + live(7, f"u{n}")[1:])
        time.sleep(0.02)
        (tmp_path / f"audit-{n}.log.gz").write_bytes(gzip.compress(log.read_bytes()))
        log.unlink()
    log.touch()
    p.send_signal(signal.SIGCONT)
    assert [told(p, "fired")["user"] for _ in range(2)] == ["u1", "u2"]
    p.send_signal(signal.SIGTERM)
    assert ended(p)[0]["unread"] == 0

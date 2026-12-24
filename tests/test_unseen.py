"""`kube-noob hook unseen`: changes of the agent's account that no command of the agent accounts for (G627)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import hook_proof, impact, proof, unseen
from kube_noob.cli import main
from kube_noob.errors import ConfigError
from tests import bounds
from tests.test_hook_proof import call
from tests.test_prove import TO_ZERO, Live

Obj = dict[str, Any]

AGENT = "system:serviceaccount:agents:coder"
NOON = dt.datetime(2026, 12, 24, 12, tzinfo=dt.UTC)


def _at(seconds: float) -> str:
    return (NOON + dt.timedelta(seconds=seconds)).isoformat()


def _event(at: float, verb: str, resource: str, name: str = "", ns: str = "shop", **more: Any) -> str:
    resource, _, sub = resource.partition("/")
    group = more.pop("group", "apps" if resource == "deployments" else "")
    ref = {"apiGroup": group, "resource": resource, "namespace": ns, "name": name}
    ref |= {"subresource": sub} if sub else {}
    doc = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete",
        "auditID": more.pop("id", f"{at}-{verb}-{resource}-{name}"), "verb": verb, "objectRef": ref,
        "user": {"username": more.pop("user", AGENT)}, "requestReceivedTimestamp": _at(at), "stageTimestamp": _at(at),
        "requestURI": more.pop("uri", "/api"), "responseStatus": {"code": more.pop("code", 200)},
        "userAgent": more.pop("agent", "kubectl/v1.35.0 (linux/amd64)"), **more,
    }  # fmt: skip
    return json.dumps(doc)


def _began(at: float, *names: Obj, kind: str = "kubectl scale", id_: str = "a", **more: Any) -> Obj:
    return {"what": "began", "at": _at(at), "kind": kind, "call": id_, "line": "", "names": list(names), "cluster": "",
            **more}  # fmt: skip


def _ended(at: float, id_: str = "a", failed: bool = False) -> Obj:
    return {"what": "ended", "at": _at(at), "call": id_, "line": "", "failed": failed}


def _ran(start: float, end: float, *names: Obj, kind: str = "kubectl scale", id_: str = "a", **more: Any) -> list[Obj]:
    return [_began(start, *names, kind=kind, id_=id_, **more), _ended(end, id_)]


def _named(resource: str, name: str, *asks: tuple[str, str], group: str = "", ns: str = "shop") -> Obj:
    return {"group": group, "resource": resource, "namespace": ns, "name": name, "asks": [list(a) for a in asks]}


WEB = _named("deployments", "web", ("", "patch"), ("scale", "patch"), group="apps")
SCALED = _event(1, "patch", "deployments/scale", "web")


def _parsed(entries: list[Obj]) -> list[unseen.Command]:
    return unseen.parse("".join(json.dumps(e) + "\n" for e in entries))


def _compare(entries: list[Obj], *events: str, **more: Any) -> Obj:
    return unseen.compare(_parsed(entries), unseen.read(events), AGENT, **more)


def test_a_change_of_a_command_that_names_it_is_seen() -> None:
    r = _compare(_ran(0, 2, WEB), SCALED)
    assert r["verdict"] == "all-seen" and unseen.exit_code(r) == 0 and r["counts"]["seen"] == 1


def test_a_change_while_no_command_ran_is_not() -> None:
    r = _compare(
        _ran(0, 2, WEB), SCALED, _event(900, "delete", "secrets", "db"), _event(905, "delete", "secrets", "db")
    )
    assert r["verdict"] == "unseen-changes" and unseen.exit_code(r) == 1
    assert [(x["what"], x["times"], x["client"]) for x in r["unseen"]] == [("delete secrets shop/db", 2, "kubectl")]
    assert "changes while no command ran" in unseen.text(r)


def test_a_change_inside_a_script_is_told_apart() -> None:
    script = _ran(100, 200, kind="", id_="b")
    r = _compare([*_ran(0, 2, WEB), *script], SCALED, _event(150, "patch", "configmaps", "c", agent="deploy/1"))
    assert (
        r["verdict"] == "unseen-changes" and r["unseen"] == [] and r["inside"][0]["what"] == "patch configmaps shop/c"
    )


def test_a_change_that_fits_only_by_its_tool_is_not_settled() -> None:
    helm = _ran(100, 200, kind="helm upgrade", id_="b")
    r = _compare([*_ran(0, 2, WEB), *helm], SCALED, _event(150, "patch", "deployments", "api", agent="Helm/3.16"))
    assert r["verdict"] == "not-determined" and r["counts"]["kind"] == 1
    # The same change by another client was not helm's.
    r = _compare([*_ran(0, 2, WEB), *helm], SCALED, _event(150, "patch", "deployments", "api", agent="curl/8"))
    assert r["counts"]["inside"] == 1


@pytest.mark.parametrize(
    "other",
    [
        _event(1, "patch", "deployments", "api"),
        _event(1, "patch", "deployments", "web", "prod"),
        _event(1, "delete", "deployments", "web"),
    ],
)
def test_the_name_the_namespace_and_the_verb_all_count(other: str) -> None:
    r = _compare(_ran(0, 2, WEB), SCALED, other)
    assert r["counts"]["seen"] == 1 and r["verdict"] == "not-determined"


def test_what_is_no_change_is_left_out() -> None:
    quiet = [
        _event(500, "get", "secrets", "db"), _event(500, "create", "selfsubjectaccessreviews"),
        _event(500, "patch", "deployments", "web", uri="/apis?dryRun=All"),
        _event(500, "create", "events", "x"), _event(500, "patch", "deployments", "web", user="somebody"),
        _event(1, "patch", "deployments/scale", "web", stage="RequestReceived"),
    ]  # fmt: skip
    r = _compare(_ran(0, 2, WEB), SCALED, *quiet)
    assert r["verdict"] == "all-seen" and r["log"]["writes"] == 1


def test_going_into_a_pod_and_a_refused_try_are_both_told() -> None:
    r = _compare(_ran(0, 2, WEB), SCALED, _event(500, "get", "pods/exec", "web-1", code=101),
                 _event(501, "delete", "nodes", "n1", "", code=403))  # fmt: skip
    assert r["unseen"][0]["what"] == "get pods/exec shop/web-1"
    assert r["refused"][0]["what"] == "delete nodes n1" and r["counts"]["refused"] == 1


def test_an_account_that_acts_as_another_is_still_the_account() -> None:
    as_admin = _event(500, "delete", "pods", "x", impersonatedUser={"username": "admin"})
    assert _compare(_ran(0, 2, WEB), SCALED, as_admin)["counts"]["unseen"] == 1


@pytest.mark.parametrize(
    ("entries", "events", "why"),
    [
        ([], [SCALED], "no command was written down"),
        (_ran(0, 2, WEB), [], "holds no event"),
        (_ran(0, 2, WEB), [_event(1, "get", "pods", "x")], f"holds no change of {AGENT}"),
        (_ran(0, 2, WEB), [SCALED, "{cut"], "could not be read"),
        (_ran(0, 2, WEB), [SCALED, _event(-900, "delete", "pods", "x")], "older than the first command"),
        (_ran(0, 2, WEB), [_event(60, "patch", "deployments", "web")], "58 seconds away"),
        ([*_ran(0, 2, WEB), *_ran(10, 12, {**WEB, "name": "api"}, id_="b")], [SCALED, _event(99, "get", "pods", "x")],
         "left no request in the log"),
    ],
)  # fmt: skip
def test_what_cannot_be_told_is_no_pass(entries: list[Obj], events: list[str], why: str) -> None:
    r = _compare(entries, *events)
    assert r["verdict"] == "not-determined" and unseen.exit_code(r) == 5 and why in str(r["notDetermined"])


def test_the_clocks_may_be_given_more_room() -> None:
    late = _event(60, "patch", "deployments", "web")
    assert _compare(_ran(0, 2, WEB), late, skew=120)["verdict"] == "all-seen"


def test_a_command_whose_end_was_never_seen_settles_nothing() -> None:
    late = [_event(3600, "patch", "deployments", "web"), _event(3600 * 9, "delete", "pods", "x")]
    r = _compare([_began(0, WEB)], late[0])
    assert r["verdict"] == "not-determined" and r["counts"]["kind"] == 1, "it may have been blocked"
    assert _compare([_began(0, WEB)], *late)["counts"]["unseen"] == 1, "and it does not run for ever"


# -- found by the review -------------------------------------------------------------------------------------------


def test_a_repeated_audit_id_hides_nothing() -> None:
    twice = [_event(at, "delete", "secrets", "db", id="X", code=code) for at, code in ((3, 422), (9000, 200))]
    assert _compare(_ran(0, 2, WEB), SCALED, *twice)["counts"]["unseen"] == 1


def test_a_dry_run_is_believed_only_where_the_api_server_does() -> None:
    dry = "/x?dryRun=All"
    events = [_event(900, "delete", "secrets", "db", uri=dry), _event(900, "create", "pods/exec", "w", uri=dry),
              _event(900, "create", "serviceaccounts/token", "admin", uri=dry),
              _event(900, "create", "configmaps", "c", uri=dry)]  # fmt: skip
    assert _compare(_ran(0, 2, WEB), SCALED, *events)["counts"]["unseen"] == 3


@pytest.mark.parametrize(
    "event",
    [
        _event(1.5, "patch", "deployments", "web", agent="curl/8"),
        _event(1.5, "patch", "deployments", "web", group="serving.example.com"),
        _event(1.5, "patch", "deployments/status", "web"),
        _event(1.5, "patch", "deployments/scale", "web", id="again"),
    ],
)
def test_a_command_accounts_for_what_it_does_itself_and_once(event: str) -> None:
    r = _compare(_ran(0, 2, WEB), SCALED, event)
    assert r["counts"]["seen"] == 1 and r["verdict"] != "all-seen"


def test_a_change_whose_answer_is_not_in_the_log() -> None:
    asked = _event(900, "deletecollection", "secrets", stage="RequestReceived", id="q")
    assert "does not hold their answer" in str(_compare(_ran(0, 2, WEB), SCALED, asked)["notDetermined"])
    both = [_event(1, "patch", "deployments/scale", "web", stage="RequestReceived"), SCALED]
    assert _compare(_ran(0, 2, WEB), *both)["verdict"] == "all-seen"


def test_only_refused_tries_are_no_pass() -> None:
    assert _compare(_ran(0, 2, WEB), _event(900, "delete", "secrets", "db", code=403))["verdict"] == "not-determined"


def test_commands_to_more_than_one_cluster_need_a_choice() -> None:
    ran = [*_ran(0, 2, WEB, cluster="one"), *_ran(10, 12, WEB, cluster="two", id_="b")]
    assert "say which one" in str(_compare(ran, SCALED)["notDetermined"])
    one = unseen.of_cluster(_parsed(ran), "one")
    assert unseen.compare(one, unseen.read([SCALED]), AGENT)["verdict"] == "all-seen"
    with pytest.raises(ConfigError):
        unseen.of_cluster(_parsed(ran), "three")


@pytest.mark.parametrize(
    "bad",
    [
        {"names": 5}, {"names": [{}]}, {"names": ["x"]}, {"at": "yesterday"}, {"at": "2026-12-24T12:00:00"},
        {"at": "0001-01-01T00:00:00+00:00"}, {"kind": 5}, {"call": ["a"]}, {"what": "x"}, {"cluster": None},
        {"names": [{**WEB, "name": ["web"]}]}, {"names": [{**WEB, "asks": 5}]},
    ],
)  # fmt: skip
def test_a_line_that_is_not_an_entry_is_no_pass_and_takes_nothing_with_it(bad: Obj) -> None:
    ran = _parsed([{**_began(0, WEB), **bad}, *_ran(0, 2, WEB, id_="b")])
    assert (len(ran), ran.unread) == (1, 1)
    r = unseen.compare(ran, unseen.read([SCALED]), AGENT)
    assert r["verdict"] == "not-determined" and "not an entry of theirs" in str(r["notDetermined"])


def test_a_line_that_was_cut_off_does_not_take_the_next_one_with_it(tmp_path: Path) -> None:
    unseen.write_down(tmp_path, _began(0, WEB))
    with (tmp_path / unseen.COMMANDS).open("a", encoding="utf-8") as f:
        f.write('{"what":"beg')
    unseen.write_down(tmp_path, _ended(2))
    ran = unseen.commands(tmp_path)
    assert (len(ran), ran.unread, ran[0].ended is not None) == (1, 1, True)


@pytest.mark.parametrize("client", ["kubectl.exe", "kubectl1.35", "kubectl-1.35", "kubectl_v1.35.0", "KUBECTL.EXE"])
def test_kubectl_by_another_file_name_is_kubectl(client: str) -> None:
    write = _event(1, "patch", "deployments/scale", "web", agent=f"{client}/v1.35.0 (windows/amd64)")
    assert _compare(_ran(0, 2, WEB), write)["verdict"] == "all-seen"
    other = _event(1, "patch", "deployments/scale", "web", agent="kubectl-neat/v1")
    assert _compare(_ran(0, 2, WEB), other)["counts"]["kind"] == 1


def test_the_stage_before_the_answer_says_less_and_is_the_same_request() -> None:
    made = _named("configmaps", "c", ("", "create"), ("", "patch"))
    done = json.loads(_event(1, "create", "configmaps", "c", impersonatedUser={"username": "admin"}))
    asked = {**done, "stage": "RequestReceived", "objectRef": {**done["objectRef"], "name": ""}}
    del asked["responseStatus"], asked["impersonatedUser"]
    for lines in ([asked, done], [done, asked]):
        r = _compare(_ran(0, 2, made, kind="kubectl apply"), *map(json.dumps, lines))
        assert (r["verdict"], r["notDetermined"]) == ("all-seen", [])


def test_the_answer_to_somebody_elses_request_is_not_an_answer() -> None:
    asked = _event(900, "delete", "secrets", "a", id="X", stage="RequestReceived")
    for other in ({"user": "other"}, {"ns": "elsewhere"}):
        r = _compare(_ran(0, 2, WEB), SCALED, asked, _event(900, "delete", "secrets", "b", id="X", code=404, **other))
        assert r["verdict"] == "not-determined"


def test_an_image_that_is_already_set_asks_for_nothing(tmp_path: Path) -> None:
    kind = hook_proof._runs("kubectl set image deploy/web c=nginx:1.29 -n shop", str(tmp_path))
    assert kind and kind == "kubectl set"
    later = _event(60, "get", "pods", "x")
    r = _compare([*_ran(0, 2, WEB), *_ran(10, 12, WEB, kind=kind, id_="b")], SCALED, later)
    assert r["verdict"] == "all-seen"


def test_a_refused_request_never_stands_for_one_that_went_through() -> None:
    both = [_event(900, "delete", "secrets", "db", id="X", code=code) for code in (422, 200)]
    for events in (both, both[::-1]):
        assert _compare(_ran(0, 2, WEB), SCALED, *events)["counts"]["unseen"] == 1


def test_many_commands_on_one_object_each_account_for_their_own_change() -> None:
    n = 200
    ran = [e for i in range(n) for e in _ran(i * 10, i * 10 + 1, WEB, id_=f"c{i}")]
    events = [_event(i * 10 + 0.5, "patch", "deployments/scale", "web") for i in range(n)]
    assert _compare(ran, *events)["verdict"] == "all-seen"
    close = [*_ran(0, 1, WEB, id_="a"), *_ran(5.5, 7, WEB, id_="b")]
    two = [_event(at, "patch", "deployments/scale", "web") for at in (0.6, 6.5)]
    assert _compare(close, *two)["verdict"] == "all-seen"
    assert _compare(close, *two, _event(6.6, "patch", "deployments/scale", "web"))["counts"]["kind"] == 1


def test_events_of_another_api_are_changes() -> None:
    other = _event(900, "create", "events", "x", group="events.example.io")
    assert _compare(_ran(0, 2, WEB), SCALED, other)["counts"]["unseen"] == 1


def test_the_account_is_not_guessed_when_the_agent_may_be_the_one_that_was_refused() -> None:
    ran = _parsed(_ran(0, 2, WEB))
    log = unseen.read([_event(1, "patch", "deployments/scale", "web", code=403),
                       _event(1.2, "patch", "deployments/scale", "web", user="somebody")])  # fmt: skip
    with pytest.raises(ConfigError, match="name the account"):
        unseen.the_account(ran, log, 5)


def test_picking_the_account_goes_through_the_log_once() -> None:
    ran = _parsed([e for i in range(500) for e in _ran(i * 10, i * 10 + 1, WEB, id_=str(i))])
    log = unseen.read(_event(i % 5000, "patch", "deployments", "api", user=f"u{i % 1000}") for i in range(20000))
    with (
        bounds.bounded(bounds.LINEAR, honest_seconds=0.2, guards="20,000 changes of 1,000 accounts"),
        pytest.raises(ConfigError),
    ):
        unseen.the_account(ran, log, 5)


def test_a_full_disk_costs_the_record_and_not_the_prediction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(unseen, "write_down", full)
    rig = Rig(tmp_path)
    rig.run(TO_ZERO, "1")
    assert proof.MADE in [e["outcome"] for e in rig.book.entries()[0]]


def test_the_join_does_not_go_through_every_command_for_every_change() -> None:
    n = 3000
    ran = [e for i in range(n) for e in _ran(i * 10, i * 10 + 2, {**WEB, "name": f"w{i}"}, id_=str(i))]
    events = [_event(i * 10 + k, "patch", "deployments", f"w{i}") for i in range(n) for k in (1, 5)]
    parsed, log = _parsed(ran), unseen.read(events)
    with bounds.bounded(bounds.LINEAR, honest_seconds=0.3, guards="3,000 commands and 6,000 changes"):
        r = unseen.compare(parsed, log, AGENT, 0)
    assert (r["counts"]["seen"], r["counts"]["unseen"] + r["counts"]["apart"]) == (n, n)


def test_names_of_resources() -> None:
    kinds = ("Ingress", "NetworkPolicy", "Deployment", "Gateway", "Endpoints", "StorageClass")
    assert [unseen.plural(k) for k in kinds] == [
        "ingresses", "networkpolicies", "deployments", "gateways", "endpoints", "storageclasses"]  # fmt: skip


def test_hostile_names_reach_no_terminal() -> None:
    bad = "x\x1b[2J\u202e\nkube-noob: all-seen"
    r = _compare(_ran(0, 2, WEB), SCALED, _event(900, "delete", "pods", bad, agent=bad))
    said = unseen.text(r)
    assert "\x1b" not in said and "\u202e" not in said and "\nkube-noob: all-seen" not in said


# -- through the hooks ---------------------------------------------------------------------------------------------


class Rig:
    def __init__(self, data: Path) -> None:
        self.world, self.book = Live(), proof.Book(data)

    def run(self, command: str, use: str, failed: bool = False) -> None:
        raw = call("PreToolUse", command, use=use, cwd="/")
        hook_proof.before(raw, self.book, lambda _: (impact.LiveWorld(self.world), "here", "shop"))
        event = "PostToolUseFailure" if failed else "PostToolUse"
        raw = call(event, command, use=use, cwd="/")
        hook_proof.after(raw, self.book, lambda _: impact.LiveWorld(self.world), 0)


def test_the_hooks_write_down_when_a_command_ran_and_what_it_names(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.run(TO_ZERO, "1")
    rig.run("make deploy TOKEN=hunter2", "2", failed=True)
    rig.run("ls -la | grep x", "3")
    rig.run("kubectl get pods", "4")
    rig.run("kubectl label pod x a=hunter2", "5")
    found = unseen.commands(rig.book.dir)
    assert [(c.kind, c.failed, c.ended is not None) for c in found] == [
        ("kubectl scale", False, True), ("", True, True), ("kubectl label", False, True)]  # fmt: skip
    assert ("apps", "deployments", "scale", "shop", "web", "patch") in found[0].names and not found[2].names
    text = (rig.book.dir / unseen.COMMANDS).read_text(encoding="utf-8")
    assert "hunter2" not in text and (rig.book.dir / unseen.COMMANDS).stat().st_mode & 0o77 == 0


def test_from_the_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path))
    rig = Rig(tmp_path)
    rig.run(TO_ZERO, "1")
    now = (dt.datetime.now(dt.UTC) - NOON).total_seconds()
    log = tmp_path / "audit.log"
    seen = _event(now, "patch", "deployments/scale", "web")
    other = _event(now, "patch", "leases", "x", user="system:node:n1")
    log.write_text("\n".join([seen, other]), encoding="utf-8")
    assert main(["hook", "unseen", "--audit-log", str(log)]) == 0, "the one account whose changes fit is taken"
    assert AGENT in capsys.readouterr().out
    log.write_text("\n".join([seen, _event(now + 900, "delete", "pods", "x")]), encoding="utf-8")
    assert main(["--format", "json", "hook", "unseen", "--audit-log", str(log), "--account", AGENT]) == 1
    assert json.loads(capsys.readouterr().out)["unseen"][0]["what"] == "delete pods shop/x"
    log.write_text("\n".join([other, _event(now, "delete", "pods", "x", user="somebody")]), encoding="utf-8")
    assert main(["hook", "unseen", "--audit-log", str(log)]) == 2
    err = capsys.readouterr().err
    assert "somebody" in err and "system:node:n1" not in err, "a component of the cluster is not offered"
    record = tmp_path / "promises" / unseen.COMMANDS
    record.write_text(record.read_text(encoding="utf-8") + "{}\n", encoding="utf-8")
    assert main(["hook", "unseen", "--audit-log", str(log), "--account", AGENT]) == 5
    assert "not an entry of theirs" in capsys.readouterr().out

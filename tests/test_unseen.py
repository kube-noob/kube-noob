"""`kube-noob hook unseen`: changes of the agent's account that no command of the agent accounts for (G627)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import hook_proof, impact, proof, unseen
from kube_noob.cli import main
from tests.test_hook_proof import call
from tests.test_prove import TO_ZERO, Live

Obj = dict[str, Any]

AGENT = "system:serviceaccount:agents:coder"
NOON = dt.datetime(2026, 12, 24, 12, tzinfo=dt.UTC)


def _at(seconds: float) -> str:
    return (NOON + dt.timedelta(seconds=seconds)).isoformat()


def _event(at: float, verb: str, resource: str, name: str = "", ns: str = "shop", **more: Any) -> str:
    resource, _, sub = resource.partition("/")
    ref = {"resource": resource, "namespace": ns, "name": name, **({"subresource": sub} if sub else {})}
    doc = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "stage": "ResponseComplete",
        "auditID": more.pop("id", f"{at}-{verb}-{resource}-{name}"), "verb": verb, "objectRef": ref,
        "user": {"username": more.pop("user", AGENT)}, "requestReceivedTimestamp": _at(at), "stageTimestamp": _at(at),
        "requestURI": more.pop("uri", "/api"), "responseStatus": {"code": more.pop("code", 200)},
        "userAgent": more.pop("agent", "kubectl/v1.35.0 (linux/amd64)"), **more,
    }  # fmt: skip
    return json.dumps(doc)


def _entry(outcome: str, at: float, kind: str = "kubectl scale", call_: str = "a", **touches: Any) -> Obj:
    about = {"call": call_, "line": "", **touches}
    return {"outcome": outcome, "at": _at(at), "command": kind, "touches": about, "promise": "", "cluster": ""}


def _ran(start: float, end: float, *names: Obj, kind: str = "kubectl scale", id_: str = "a") -> list[Obj]:
    return [
        _entry(proof.BEGAN, start, kind, id_, since=_at(start), names=list(names)),
        _entry(proof.ENDED, end, kind, id_, failed=False),
    ]


WEB: Obj = {"resource": "deployments", "namespace": "shop", "name": "web", "verbs": ["patch", "update"]}
SCALED = _event(1, "patch", "deployments/scale", "web")


def _compare(entries: list[Obj], *events: str, **more: Any) -> Obj:
    return unseen.compare(entries, unseen.read(events, AGENT), AGENT, **more)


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
        _event(500, "delete", "pods", "x", stage="RequestReceived"),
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
        (_ran(0, 2, WEB), [_event(1, "get", "pods", "x")], f"holds no write of {AGENT}"),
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


def test_a_command_whose_end_was_never_seen_does_not_run_for_ever() -> None:
    began = _entry(proof.BEGAN, 0, since=_at(0), names=[WEB])
    assert _compare([began], _event(3600, "patch", "deployments", "web"))["counts"]["seen"] == 1
    assert _compare([began], _event(3600 * 9, "delete", "pods", "x"))["counts"]["unseen"] == 1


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
    found = unseen.commands(rig.book.entries()[0])
    assert [(c.kind, c.failed, c.ended is not None) for c in found] == [
        ("kubectl scale", False, True), ("", True, True), ("kubectl label", False, True)]  # fmt: skip
    assert found[0].names == [
        {"resource": "deployments", "namespace": "shop", "name": "web", "verbs": ["patch", "update"]}
    ]
    assert "hunter2" not in (tmp_path / "promises" / proof.RECORD).read_text(encoding="utf-8")
    assert proof.track(*rig.book.entries())["broken"] is None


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
    log.write_text(other, encoding="utf-8")
    assert main(["hook", "unseen", "--audit-log", str(log)]) == 2
    assert "system:node:n1" in capsys.readouterr().err
    record = tmp_path / "promises" / proof.RECORD
    record.write_text(record.read_text(encoding="utf-8").replace("kubectl scale", "kubectl other"), encoding="utf-8")
    assert main(["hook", "unseen", "--audit-log", str(log), "--account", AGENT]) == 2
    assert "cannot be trusted" in capsys.readouterr().err

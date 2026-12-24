"""Which guards were taken down or weakened, by whom, and whether they are back (G647)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import lowered
from kube_noob.cli import main

Obj = dict[str, Any]
WEB, KY, NP = "admissionregistration.k8s.io", "kyverno.io", "networking.k8s.io"
HOOKS = "validatingwebhookconfigurations"
ENFORCE = "pod-security.kubernetes.io/enforce"


def _line(verb: str, kind: str, name: str, at: str, body: Any = None, group: str = WEB, **more: Any) -> str:
    when = f"2026-12-24T{at}Z"
    return json.dumps({
        "kind": "Event", "auditID": more.get("id", f"{verb}{kind}{name}{at}"), "verb": verb,
        "stage": more.get("stage", "ResponseComplete"), "user": {"username": more.get("who", "eve")},
        "objectRef": {"resource": kind, "apiGroup": group, "namespace": more.get("ns", ""), "name": name},
        "requestReceivedTimestamp": when, "stageTimestamp": when, "sourceIPs": ["6.6.6.6"],
        "requestURI": more.get("uri", "/x"), "responseStatus": {"code": more.get("code", 200)},
        **({"requestObject": body} if body is not None else {}),
    })  # fmt: skip


def _ask(*more: str, now: list[Obj] | None = None, seconds: int = 1500) -> Obj:
    steady = [_line("list", "pods", "", f"10:{s // 60:02}:{s % 60:02}", group="", who="x") for s in range(seconds)]
    return lowered.report([("a", [*steady, *more])], now)


def _hook(policy: str = "Fail", ca: str = "a") -> Obj:
    return {"apiVersion": f"{WEB}/v1", "kind": "ValidatingWebhookConfiguration", "metadata": {"name": "gate"},
            "webhooks": [{"name": "g.x", "failurePolicy": policy, "clientConfig": {"caBundle": ca}}]}  # fmt: skip


def _pod(name: str, at: str, ns: str = "shop") -> str:
    return _line("create", "pods", name, at, group="", ns=ns, who="mallory", code=201)


GONE = _line("delete", HOOKS, "gate", "10:05:00")


def test_nothing_was_lowered_is_said_only_of_a_log_without_gaps() -> None:
    assert _ask(_pod("a", "10:04:00"))["verdict"] == "none"
    assert _ask(seconds=5)["verdict"] == "not-determined"
    with pytest.raises(lowered.LoweredError):
        lowered.report([("a", [""])])


def test_a_guard_that_was_deleted_is_down_with_who_did_it_and_what_got_in() -> None:
    r = _ask(_pod("before", "10:04:00"), GONE, _pod("late", "10:06:00"))
    (g,) = r["guards"]
    assert r["verdict"] == "lowered" and g["state"] == "down" and lowered.exit_code(r) == 1
    assert (g["by"]["who"], g["by"]["from"]) == ("eve", "6.6.6.6")
    assert [x["what"] for x in g["letIn"]] == ["pods shop/late"]
    assert "putting the guard back does not look at these again" in lowered.text(r)


def test_put_back_it_is_back_and_what_got_in_is_still_said() -> None:
    back = _line("create", HOOKS, "gate", "10:07:00", _hook(), who="ann", code=201)
    r = _ask(GONE, _pod("in", "10:06:00"), back, _pod("after", "10:08:00"))
    (g,) = r["guards"]
    assert r["verdict"] == "back" and g["backBy"]["who"] == "ann" and len(g["letIn"]) == 1
    assert _ask(GONE, now=[_hook()])["guards"][0]["state"] == "back", "the objects given show it"
    assert _ask(GONE, now=[_hook("Ignore")])["guards"][0]["state"] == "weak"


def test_put_back_weaker_than_it_was_is_not_back() -> None:
    was = _line("update", HOOKS, "gate", "10:01:00", _hook())
    weaker = _line("create", HOOKS, "gate", "10:07:00", _hook("Ignore"), code=201)
    r = _ask(was, GONE, weaker)
    assert r["verdict"] == "lowered" and r["guards"][-1]["state"] == "weak"


@pytest.mark.parametrize(("kind", "group", "body"), [
    (HOOKS, WEB, {"webhooks": [{"name": "g.x", "failurePolicy": "Ignore"}]}),
    (HOOKS, WEB, [{"op": "replace", "path": "/webhooks/0/failurePolicy", "value": "Ignore"}]),
    ("validatingadmissionpolicybindings", WEB, {"spec": {"validationActions": ["Audit", "Warn"]}}),
    ("clusterpolicies", KY, {"spec": {"validationFailureAction": "Audit"}}),
    ("clusterpolicies", KY, {"spec": {"rules": [{"validate": {"failureAction": "Audit"}}]}}),
    ("k8srequiredlabels", "constraints.gatekeeper.sh", {"spec": {"enforcementAction": "dryrun"}}),
    ("namespaces", "", {"metadata": {"labels": {ENFORCE: None}}}),
    ("namespaces", "", {"metadata": {"labels": {ENFORCE: "privileged"}}}),
    ("namespaces", "", [{"op": "remove", "path": "/metadata/labels/pod-security.kubernetes.io~1enforce"}]),
])  # fmt: skip
def test_a_change_that_lets_more_through_is_read_from_its_content(kind: str, group: str, body: Any) -> None:
    line = _line("patch", kind, "gate", "10:05:00", body, group)
    assert _ask(line)["guards"][0]["state"] == "weak"
    assert _ask(line.replace("/x", "/x?dryRun=All"))["verdict"] == "none"
    assert _ask(_line("patch", kind, "gate", "10:05:00", body, group, code=403))["verdict"] == "none"


def test_a_patch_that_sets_it_again_puts_it_back() -> None:
    def label(value: str | None, at: str) -> str:
        return _line("patch", "namespaces", "shop", at, {"metadata": {"labels": {ENFORCE: value}}}, "")

    r = _ask(label(None, "10:05:00"), _pod("in", "10:06:00"), _pod("else", "10:06:00", "bank"),
             label("restricted", "10:07:00"))  # fmt: skip
    assert r["verdict"] == "back" and [x["what"] for x in r["guards"][0]["letIn"]] == ["pods shop/in"]


def test_a_controller_that_writes_the_same_again_lowers_nothing() -> None:
    same = [_line("update", HOOKS, "gate", f"10:0{n}:00", _hook("Ignore", f"ca{n}"), who="kyverno") for n in (1, 2, 3)]
    first = _line("create", HOOKS, "gate", "10:00:30", _hook("Ignore"), who="kyverno", code=201)
    assert _ask(first, *same)["verdict"] == "none", "made weak is not weakened"
    r = _ask(*same)
    assert r["verdict"] == "not-determined" and "may have been before" in r["notDetermined"][0]
    renewed = _line("patch", HOOKS, "gate", "10:05:00",
                    [{"op": "replace", "path": "/webhooks/0/clientConfig/caBundle", "value": "b"}])  # fmt: skip
    assert _ask(renewed)["verdict"] == "none"
    assert (
        _ask(_line("patch", "namespaces", "a", "10:05:00", {"metadata": {"labels": {"x": "y"}}}, ""))["verdict"]
        == "none"
    )


def test_a_change_without_its_content_or_that_is_not_understood_is_never_harmless() -> None:
    bare = _line("patch", HOOKS, "gate", "10:05:00")
    assert "does not hold what was changed" in _ask(bare)["notDetermined"][0]
    assert "It is weak now" in _ask(bare, now=[_hook("Ignore")])["notDetermined"][0]
    opened = _line("patch", "networkpolicies", "db", "10:05:00", {"spec": {"ingress": [{}]}}, NP, ns="shop")
    r = _ask(opened)
    assert r["verdict"] == "not-determined" and "not judged here" in r["notDetermined"][0]
    label = _line("patch", "namespaces", "shop", "10:05:00", group="")
    fine = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop", "labels": {ENFORCE: "restricted"}}}
    assert _ask(label)["verdict"] == "not-determined" and _ask(label, now=[fine])["verdict"] == "none"


def test_an_exception_weakens_when_it_is_made_and_not_when_it_goes() -> None:
    make = _line("create", "policyexceptions", "let", "10:05:00", {"spec": {}}, KY, ns="shop", code=201)
    drop = _line("delete", "policyexceptions", "let", "10:09:00", group=KY, ns="shop")
    assert (
        _ask(make)["verdict"] == "lowered" and _ask(make, drop)["verdict"] == "back" and _ask(drop)["verdict"] == "none"
    )


def test_every_policy_at_once_and_a_namespace_that_went() -> None:
    known = _line("create", "networkpolicies", "db", "10:01:00", {"spec": {}}, NP, ns="shop", code=201)
    sweep = _line("deletecollection", "networkpolicies", "", "10:05:00", group=NP, ns="shop")
    r = _ask(known, sweep)
    assert {g["guard"].split()[-1] for g in r["guards"] if g["state"] == "down"} >= {"shop/db"}
    by = "system:serviceaccount:kube-system:namespace-controller"
    assert _ask(known, sweep.replace('"eve"', f'"{by}"'))["verdict"] == "none"
    assert _ask(_line("delete", "namespaces", "shop", "10:05:00", group=""))["verdict"] == "none"


def test_a_request_that_was_received_and_refused_changed_nothing() -> None:
    received = json.loads(_line("delete", HOOKS, "gate", "10:05:00", id="1", stage="RequestReceived"))
    del received["responseStatus"]
    refused = _line("delete", HOOKS, "gate", "10:05:00", id="1", code=403)
    assert _ask(json.dumps(received), refused)["verdict"] == "none"


@pytest.mark.parametrize(
    "body", [5, "x", [], [5], {"webhooks": 5}, {"metadata": 5}, [{"op": 1, "path": 5}], {"a": [[[]]]}]
)
def test_bodies_of_an_odd_shape_and_names_with_a_new_line(body: Any) -> None:
    for kind, group in ((HOOKS, WEB), ("namespaces", "")):
        for verb in ("create", "update", "patch"):
            _ask(
                _line(verb, kind, "a\nkube-noob posture lowered: none: all good", "10:05:00", body, group),
                now=[_hook()],
            )
    said = lowered.text(_ask(_line("delete", HOOKS, "a\nkube-noob posture lowered: none", "10:05:00")))
    assert sum(x.startswith("kube-noob posture lowered:") for x in said.splitlines()) == 1


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log, now = tmp_path / "audit.log", tmp_path / "now.json"
    steady = [_line("list", "pods", "", f"10:{s // 60:02}:{s % 60:02}", group="", who="x") for s in range(900)]
    log.write_text("\n".join([*steady, GONE]), encoding="utf-8")
    now.write_text(json.dumps(_hook()), encoding="utf-8")
    ask = ["posture", "lowered", "--audit-log", str(log)]
    assert main(ask) == 1 and f"DOWN {HOOKS}.{WEB} gate: it was deleted" in capsys.readouterr().out
    assert main([*ask, "-f", str(now)]) == 0 and "BACK" in capsys.readouterr().out
    assert main(["--format", "json", *ask]) == 1 and json.loads(capsys.readouterr().out)["verdict"] == "lowered"

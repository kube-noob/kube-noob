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


def _ask(*more: str, now: list[Obj] | None = None, before: list[Obj] | None = None, seconds: int = 1500) -> Obj:
    steady = [_line("list", "pods", "", f"10:{s // 60:02}:{s % 60:02}", group="", who="x") for s in range(seconds)]
    return lowered.report([("a", [*steady, *more])], now, before)


def _hook(policy: str = "Fail", ca: str = "a") -> Obj:
    return {"apiVersion": f"{WEB}/v1", "kind": "ValidatingWebhookConfiguration", "metadata": {"name": "gate"},
            "webhooks": [{"name": "g.x", "failurePolicy": policy, "clientConfig": {"caBundle": ca}}]}  # fmt: skip


def _pod(name: str, at: str, ns: str = "shop") -> str:
    return _line("create", "pods", name, at, group="", ns=ns, who="mallory", code=201)


MADE = _line("create", HOOKS, "gate", "10:01:00", _hook(), who="ann", code=201)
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
    r = _ask(MADE, GONE, _pod("in", "10:06:00"), back, _pod("after", "10:08:00"))
    (g,) = r["guards"]
    assert r["verdict"] == "back" and g["backBy"]["who"] == "ann" and len(g["letIn"]) == 1
    assert _ask(MADE, GONE, now=[_hook()])["guards"][0]["state"] == "back", "the objects given show it"
    assert _ask(GONE, back, before=[_hook()])["verdict"] == "back", "and one from before says how it was"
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
                    [{"op": "replace", "path": "/webhooks/0/clientConfig/caBundle", "value": "b"}],
                    who="system:serviceaccount:cert-manager:cainjector")  # fmt: skip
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
    assert main([*ask, "-f", str(now)]) == 5 and "AGAIN" in capsys.readouterr().out
    assert main([*ask, "-f", str(now), "--before", str(now)]) == 0 and "BACK" in capsys.readouterr().out
    assert main(["--format", "json", *ask]) == 1 and json.loads(capsys.readouterr().out)["verdict"] == "lowered"


# -- what an independent review found ------------------------------------------------------------------------------


def _patch(kind: str, body: Any, at: str = "10:05:00", group: str = WEB, **more: Any) -> str:
    return _line("patch", kind, more.pop("name", "gate"), at, body, group, **more)


def _back(body: Any, at: str = "10:07:00") -> str:
    return _line("create", HOOKS, "gate", at, body, code=201)


def test_made_again_is_back_only_where_it_is_as_it_was() -> None:
    empty = {**_hook(), "webhooks": []}
    assert _ask(GONE, _back(_hook("Ignore")))["verdict"] == "lowered"
    assert _ask(MADE, GONE, _back(empty))["verdict"] == "not-determined"
    assert _ask(MADE, GONE, _back(None))["verdict"] == "not-determined", "the log does not say what was made"
    assert _ask(GONE, _back(_hook()))["verdict"] == "not-determined", "nor how it was"
    assert _ask(MADE, GONE, now=[empty])["guards"][0]["state"] == "again"
    assert _ask(MADE, GONE, _back(empty), _line("update", HOOKS, "gate", "10:09:00", _hook()))["verdict"] == "back"


@pytest.mark.parametrize("way", ["json", "merge"])
def test_one_of_two_put_back_is_not_back(way: str) -> None:
    def ops(*to: tuple[int, str]) -> Any:
        if way == "json":
            return [{"op": "replace", "path": f"/webhooks/{n}/failurePolicy", "value": v} for n, v in to]
        return {"webhooks": [{"name": f"h{n}", "failurePolicy": v} for n, v in to]}

    down, half = _patch(HOOKS, ops((0, "Ignore"), (1, "Ignore"))), _patch(HOOKS, ops((0, "Fail")), "10:06:00")
    assert _ask(down, half)["verdict"] == "lowered"
    assert _ask(down, half, _patch(HOOKS, ops((1, "Fail")), "10:07:00"))["verdict"] == "back"


def test_an_apply_that_does_not_name_the_field_puts_nothing_back() -> None:
    injector = "system:serviceaccount:cert-manager:cainjector"
    ca = {
        "apiVersion": "v1",
        "kind": "V",
        "metadata": {},
        "webhooks": [{"name": "g.x", "clientConfig": {"caBundle": "b"}}],
    }
    weak = _patch(HOOKS, {"webhooks": [{"name": "g.x", "failurePolicy": "Ignore"}]})
    assert _ask(weak, _patch(HOOKS, ca, "10:06:00", who=injector))["verdict"] == "lowered"
    assert _ask(MADE, _patch(HOOKS, ca, "10:06:00", who=injector))["verdict"] == "none"
    assert _ask(MADE, _patch(HOOKS, ca, "10:06:00"))["verdict"] == "not-determined", "a certificate from somebody"


@pytest.mark.parametrize(("kind", "body"), [
    (HOOKS, {"webhooks": [{"name": "g.x", "clientConfig": {"service": {"name": "evil"}}}]}),
    (HOOKS, [{"op": "replace", "path": "/webhooks/0/clientConfig/caBundle", "value": "evil"}]),
    (HOOKS, {"webhooks": [{"name": "another"}]}),
    ("validatingadmissionpolicybindings", {"spec": {"paramRef": {"name": "loose"}}}),
])  # fmt: skip
def test_a_name_can_be_the_change(kind: str, body: Any) -> None:
    assert _ask(_patch(kind, body))["verdict"] == "not-determined"


def _ns(level: str | None, version: str | None = None) -> Obj:
    labels = {k: v for k, v in ((ENFORCE, level), (f"{ENFORCE}-version", version)) if v}
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "gate", "labels": labels}}


@pytest.mark.parametrize("line", [
    _patch("namespaces", {"metadata": {"labels": {ENFORCE: "baseline"}}}, group=""),
    _line("update", "namespaces", "gate", "10:05:00", _ns("baseline"), ""),
    _patch("namespaces", {"metadata": {"labels": None}}, group=""),
    _patch("namespaces", [{"op": "remove", "path": "/metadata/labels"}], group=""),
    _patch("namespaces", [{"op": "replace", "path": "/metadata/labels", "value": {"a": "b"}}], group=""),
    _patch("namespaces", [{"op": "replace", "path": "/metadata", "value": {"name": "gate"}}], group=""),
    _patch("namespaces", [{"op": "replace", "path": "", "value": _ns("baseline")}], group=""),
])  # fmt: skip
def test_the_label_of_a_namespace_is_followed_whatever_the_change_looks_like(line: str) -> None:
    assert _ask(line)["verdict"] == "not-determined", "how it was is not known"
    r = _ask(line, before=[_ns("restricted")])
    assert r["verdict"] == "lowered" and r["guards"][0]["state"] == "weak"
    again = _patch("namespaces", {"metadata": {"labels": {ENFORCE: "restricted"}}}, "10:07:00", "")
    assert _ask(line, again, before=[_ns("restricted")])["verdict"] == "back"


def test_an_older_version_of_the_rules_and_a_namespace_made_again_without_the_label() -> None:
    old = _patch("namespaces", {"metadata": {"labels": {f"{ENFORCE}-version": "v1.0"}}}, group="")
    assert _ask(old)["verdict"] == _ask(old, before=[_ns("restricted")])["verdict"] == "not-determined"

    def made(level: str | None, at: str) -> str:
        return _line("create", "namespaces", "gate", at, _ns(level), "", code=201)

    gone = _line("delete", "namespaces", "gate", "10:05:00", group="")
    r = _ask(made("restricted", "10:01:00"), gone, made(None, "10:06:00"), _pod("in", "10:07:00", "gate"))
    assert r["verdict"] == "lowered" and len(r["guards"][0]["letIn"]) == 1
    assert _ask(made(None, "10:01:00"), gone, made(None, "10:06:00"))["verdict"] == "none", "a CI makes them all day"


def test_taking_the_engine_away_takes_its_guards_down() -> None:
    crd = _line(
        "delete", "customresourcedefinitions", "clusterpolicies.kyverno.io", "10:05:00", group="apiextensions.k8s.io"
    )
    other = _line("delete", "customresourcedefinitions", "books.example.com", "10:05:00", group="apiextensions.k8s.io")
    gone = _line("delete", "deployments", "kyverno-admission-controller", "10:05:00", group="apps", ns="kyverno")
    space = _line("delete", "namespaces", "gatekeeper-system", "10:05:00", group="")
    for line in (crd, gone, space):
        r = _ask(line, _pod("in", "10:06:00"))
        assert r["guards"][0]["state"] == "down" and len(r["guards"][0]["letIn"]) == 1
    assert _ask(other)["verdict"] == "none"

    def size(n: int, at: str) -> str:
        return _patch(
            "deployments", {"spec": {"replicas": n}}, at, "apps", ns="gatekeeper-system", name="gatekeeper-audit"
        )

    scale = json.loads(size(0, "10:05:00"))
    scale["objectRef"]["subresource"] = "scale"
    for zero in (size(0, "10:05:00"), json.dumps(scale)):
        assert _ask(zero)["verdict"] == "lowered" and _ask(zero, size(3, "10:06:00"))["verdict"] == "back"
    image = {"spec": {"template": {"spec": {"containers": [{"name": "c", "image": "new"}]}}}}
    assert _ask(_patch("deployments", image, group="apps", ns="kyverno"))["verdict"] == "none"


def test_a_wider_exception_is_said_and_lets_in_everywhere() -> None:
    wide = {"spec": {"match": {"any": [{"resources": {"namespaces": ["*"]}}]}}}
    assert _ask(_patch("policyexceptions", wide, group=KY, ns="kyverno"))["verdict"] == "not-determined"
    make = _line("create", "policyexceptions", "let", "10:05:00", {"spec": {}}, KY, ns="kyverno", code=201)
    assert len(_ask(make, _pod("in", "10:06:00"))["guards"][0]["letIn"]) == 1


def test_a_request_without_an_answer_or_a_time_is_said() -> None:
    received = json.loads(_line("delete", HOOKS, "gate", "10:05:00", stage="RequestReceived"))
    del received["responseStatus"]
    assert "has no answer to that" in _ask(json.dumps(received))["notDetermined"][0]
    nameless = _line("create", HOOKS, "", "10:05:00", id="7", stage="RequestReceived")
    assert _ask(nameless, _line("create", HOOKS, "gate", "10:05:00", _hook(), id="7", code=201))["verdict"] == "none"
    timeless = json.loads(GONE)
    timeless["stageTimestamp"] = timeless["requestReceivedTimestamp"] = "soon"
    assert any("the log has no time for it" in x for x in _ask(json.dumps(timeless))["notDetermined"])


def test_routine_is_quiet_with_an_export_from_before_and_stricter_is_no_question() -> None:
    renewed = _line("update", HOOKS, "gate", "10:05:00", {**_hook(ca="new"), "webhooks": [
        {**_hook()["webhooks"][0], "timeoutSeconds": 10, "matchPolicy": "Equivalent"}]}, who="kyverno")  # fmt: skip
    assert _ask(renewed)["verdict"] == "not-determined"
    assert _ask(renewed, before=[_hook()])["verdict"] == "none", "what the API server fills in is no change"
    bare = _patch(HOOKS, None)
    assert _ask(bare, before=[_hook()], now=[_hook()])["verdict"] == "none"

    def policy(action: str) -> Obj:
        return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "gate"},
                "spec": {"validationFailureAction": action, "rules": [{"name": "a"}]}}  # fmt: skip

    made = _line("create", "clusterpolicies", "gate", "10:01:00", policy("Audit"), KY, code=201)
    stricter = _line("update", "clusterpolicies", "gate", "10:05:00", policy("Enforce"), KY)
    patched = _patch("clusterpolicies", {"spec": {"validationFailureAction": "Enforce"}}, group=KY)
    assert _ask(made, stricter)["verdict"] == _ask(made, patched)["verdict"] == "none"
    assert _ask(made, patched, _patch("clusterpolicies", {"spec": {"validationFailureAction": "Audit"}}, "10:06:00", KY)
                )["verdict"] == "lowered"  # fmt: skip


def test_the_answer_in_the_log_says_how_the_whole_object_is() -> None:
    line = json.loads(_patch(HOOKS, {"webhooks": [{"name": "g.x", "namespaceSelector": {}}]}))
    line["responseObject"] = _hook()
    assert _ask(MADE, json.dumps(line))["verdict"] == "none"
    line["responseObject"] = {**_hook(), "webhooks": []}
    assert _ask(MADE, json.dumps(line))["verdict"] == "not-determined"


def test_a_workload_that_was_changed_meanwhile_is_said_and_not_what_controllers_note() -> None:
    change = _patch("deployments", {"spec": {}}, "10:06:00", "apps", ns="shop", name="web")
    noted = _patch("deployments", {"spec": {}}, "10:06:01", "apps", ns="shop", name="web",
                   who="system:serviceaccount:kube-system:deployment-controller")  # fmt: skip
    assert [x["what"] for x in _ask(GONE, change, noted)["guards"][0]["letIn"]] == ["deployments shop/web, changed"]


def test_an_object_that_looks_like_a_patch_is_read_as_what_it_is() -> None:
    odd = {"spec": {"parameters": {"x": [{"op": [], "path": "/a"}]}}}
    for verb in ("create", "update", "patch"):
        _ask(_line(verb, "k8srequiredlabels", "gate", "10:05:00", odd, "constraints.gatekeeper.sh"))
    _ask(_patch(HOOKS, [{"op": [], "path": "/a"}, {"op": "add", "path": 5}, {"op": "add"}]))

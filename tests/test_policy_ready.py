"""`kube-noob policy ready` (G673): which policies may go from warning to refusing."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob import policy_ready
from kube_noob.cli import main
from kube_noob.generate import policies as pol
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
T0 = datetime(2026, 12, 1, tzinfo=UTC)
MADE = {"creationTimestamp": "2026-12-01T00:00:00Z"}
NAME = "kube-noob-kn-s001"


def policy(spare: bool = False, rule: str = "KN-S001", actions: Any = ("Warn", "Audit")) -> list[Obj]:
    docs = pol.documents(pol.checks_for("kubernetes")[rule], "vap", "audit", "kubernetes", spare_existing=spare)
    for d in docs:
        d["metadata"] |= MADE
    docs[1]["spec"]["validationActions"] = list(actions)
    return docs


def workload(name: str = "web", privileged: bool = False, kind: str = "Deployment", **meta: Any) -> Obj:
    box = {"name": "a", "image": "registry.example.com/a:1", "securityContext": {"privileged": privileged}}
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": "shop", **meta},
            "spec": {"replicas": 1, "template": {"metadata": {}, "spec": {"containers": [box]}}}}  # fmt: skip


SPACE = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}}


def event(hours: float, failed: Any = None, verb: str = "update", user: str = "ann", **more: Any) -> str:
    at = (T0 + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    ref = {"apiGroup": "apps", "resource": "deployments", "namespace": "shop", "name": "web"}
    body = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": f"a{hours}{user}", "stage": "ResponseComplete",
            "verb": verb, "user": {"username": user}, "objectRef": ref, "responseStatus": {"code": 200},
            "requestURI": "/apis/apps/v1/namespaces/shop/deployments/web",
            "requestReceivedTimestamp": at, "stageTimestamp": at, **more}  # fmt: skip
    if failed is not None:
        said = {"message": "m", "expressionIndex": 0, "validationActions": ["Warn", "Audit"]}
        rows = [{**said, "policy": f, "binding": f} for f in failed]
        body["annotations"] = {"validation.policy.admission.k8s.io/validation_failure": json.dumps(rows)}
    return json.dumps(body)


def quiet(first: int = 0, last: int = 24 * 9) -> list[str]:
    return [event(h / 2) for h in range(first * 2, last * 2)]


def ask(objects: list[Obj], log: list[str] | None = None, **more: Any) -> Obj:
    items = {"apiVersion": "v1", "kind": "List", "items": objects}
    seen = policy_ready.read_log(quiet() if log is None else log) if log != [] else None
    given = {"every": True, "complete": True} | more
    return policy_ready.report([("e.json", load_documents(json.dumps(items)))], seen, **given)


def why(r: Obj) -> str:
    return " | ".join(x["what"] for x in r["notDetermined"])


def test_a_quiet_week_and_nothing_there_that_breaks_it() -> None:
    r = ask([*policy(), SPACE, workload()])
    assert r["verdict"] == "ready" and policy_ready.exit_code(r) == 0
    row = r["bindings"][0]
    assert row["next"].startswith(f"kubectl patch validatingadmissionpolicybinding {NAME} --type merge -p ")
    assert '"validationActions":["Deny","Audit"]' in row["next"]


def test_a_quiet_log_is_not_enough() -> None:
    r = ask([*policy(), SPACE, workload(privileged=True), workload("ok")])
    assert r["verdict"] == "not-ready" and policy_ready.exit_code(r) == 1
    f = r["findings"][0]
    assert f["pods"] == ["Deployment shop/web"] and f["severity"] == "high"
    assert "would not be made again after a drain" in f["detail"] and "--spare-existing" in f["fix"]


def test_a_policy_that_spares_what_is_there_is_ready_with_it() -> None:
    assert ask([*policy(spare=True), SPACE, workload(privileged=True)])["verdict"] == "ready"


def test_a_set_that_belongs_to_a_deployment_is_not_told_twice() -> None:
    owner = [{"kind": "Deployment", "name": "web", "controller": True}]
    r = ask([*policy(), SPACE, workload(privileged=True), workload("web-1", True, "ReplicaSet", ownerReferences=owner)])
    assert r["findings"][0]["pods"] == ["Deployment shop/web"]


def test_what_somebody_tried_is_named_and_starts_the_time_anew() -> None:
    log = [*quiet(), event(24 * 8, [NAME], user="bob"), event(24 * 8.1, [NAME], user="bob")]
    r = ask([*policy(), SPACE, workload()], log)
    assert r["verdict"] == "not-ready"
    assert "deployments shop/web by bob (2 times" in r["findings"][0]["tried"][0]
    assert ask([*policy(), SPACE, workload()], [*quiet(), event(5, [NAME], user="bob")])["verdict"] == "ready"


@pytest.mark.parametrize(
    "line",
    [
        event(200, [NAME], requestURI="/apis/apps/v1/namespaces/shop/deployments/web?dryRun=All"),
        event(200, [NAME], responseStatus={"code": 403}),
        event(200, ["another"]),
    ],
)
def test_a_request_that_changed_nothing_here_does_not_count(line: str) -> None:
    assert ask([*policy(), SPACE, workload()], [*quiet(), line])["verdict"] == "ready"


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"log": []}, "no audit log is given"),
        ({"every": False}, "--every-api-server"),
        ({"log": quiet(0, 24 * 3)}, "without an hour missing"),
        ({"log": [*quiet(0, 24 * 8), *quiet(24 * 8 + 5, 24 * 9)]}, "without an hour missing"),
        ({"log": [*quiet(), "no json"]}, "could not be read"),
        ({"log": [*quiet(), event(200, [])]}, "and not which"),
        ({"complete": False}, "--complete"),
        ({"days": 30}, "30 days are asked for"),
    ],
)  # fmt: skip
def test_what_is_not_known_is_not_ready(change: Obj, said: str) -> None:
    r = ask([*policy(), SPACE, workload()], **change)
    assert r["verdict"] == "not-determined" and policy_ready.exit_code(r) == 5
    assert said in why(r)


def test_the_week_begins_after_the_last_change() -> None:
    docs = policy()
    docs[0]["metadata"]["managedFields"] = [{"time": "2026-12-08T00:00:00Z", "manager": "kubectl"}]
    r = ask([*docs, SPACE, workload()])
    assert r["verdict"] == "not-determined" and "2026-12-08" in why(r)
    docs[0]["metadata"]["managedFields"] = [{"time": "2026-12-08T00:00:00Z", "subresource": "status"}]
    assert ask([*docs, SPACE, workload()])["verdict"] == "ready"
    del docs[0]["metadata"]["creationTimestamp"], docs[0]["metadata"]["managedFields"]
    assert "do not say when" in why(ask([*docs, SPACE, workload()]))


def test_a_log_without_a_write_of_what_it_looks_at() -> None:
    other = {"apiGroup": "", "resource": "secrets", "namespace": "shop", "name": "x"}
    log = [event(h / 2, objectRef=other) for h in range(24 * 9 * 2)]
    assert "the log holds no write" in why(ask([*policy(), SPACE, workload()], log))


def test_a_policy_that_only_warns_has_to_audit_first() -> None:
    r = ask([*policy(actions=["Warn"]), SPACE, workload()])
    assert r["verdict"] == "not-determined" and '["Warn","Audit"]' in why(r)


def test_one_that_refuses_already_is_no_question() -> None:
    r = ask([*policy(actions=["Deny"]), SPACE, workload(privileged=True)])
    assert r["verdict"] == "ready" and r["bindings"][0]["state"] == "refuses already"


def test_what_the_files_lack() -> None:
    docs = policy()
    assert "is not in the files" in why(ask([docs[1], SPACE]))
    assert "hold nothing it looks at" in why(ask([*docs, SPACE]))
    r = ask([docs[0], SPACE, workload()])
    assert r["verdict"] == "not-determined" and "has no binding" in str(r["notes"])


def test_what_is_accepted_is_what_was_seen() -> None:
    objects = [*policy(), SPACE, workload(privileged=True)]
    key = ask(objects)["findings"][0]["acceptAs"]
    assert ask(objects, accepted=[key])["verdict"] == "ready"
    r = ask([*objects, workload("db", True)], accepted=[key])
    assert r["verdict"] == "not-ready" and "nothing here is accepted" in why(r)


def test_nothing_a_terminal_acts_on() -> None:
    log = [*quiet(), event(24 * 8.5, [NAME], user="bob\x1b[2J\nx")]
    r = ask([*policy(), SPACE, workload(privileged=True)], log)
    assert "\x1b" not in policy_ready.text(r) and "\nx" not in policy_ready.text(r)


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    items = {"apiVersion": "v1", "kind": "List", "items": [*policy(), SPACE, workload()]}
    (tmp_path / "e.json").write_text(json.dumps(items))
    (tmp_path / "audit.log").write_text("\n".join(quiet()))
    given = ["policy", "ready", "-f", str(tmp_path / "e.json"), "--audit-log", str(tmp_path / "audit.log")]
    assert main([*given, "--every-api-server", "--complete"]) == 0
    assert "switch it on: kubectl patch" in capsys.readouterr().out
    assert main([*given, "--format", "json"]) == 5
    assert json.loads(capsys.readouterr().out)["bindings"][0]["state"] == "not determined"
    assert main([*given, "--days", "0"]) == 2

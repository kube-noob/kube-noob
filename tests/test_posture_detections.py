"""`posture detections` (G679): rules for the audit log, over recordings of attacks.

scripts/record_attacks.py makes the recordings on a real cluster; tests/data/sigma_answers.json holds what the reference
implementation of Sigma says of 600 random rules over 40 real audit events."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, detections
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
ROOT = Path(__file__).parents[1]
OURS = ROOT / "src" / "kube_noob" / "data" / "recordings" / "rules.yml"
EVENT: Obj = {
    "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request", "auditID": "a", "stage": "ResponseComplete",
    "requestURI": "/api/v1/namespaces/shop/pods", "verb": "create", "sourceIPs": ["172.18.0.1", "10.0.0.7"],
    "user": {"username": "system:serviceaccount:build:ci", "groups": ["system:serviceaccounts", "system:authenticated"],
             "extra": {"authentication.kubernetes.io/pod-name": ["ci-0"]}},
    "userAgent": "kubectl/v1.37.1", "objectRef": {"resource": "pods", "namespace": "shop", "apiVersion": "v1"},
    "responseStatus": {"metadata": {}, "code": 201}, "requestReceivedTimestamp": "2026-12-26T09:47:01.317000Z",
    "stageTimestamp": "2026-12-26T09:47:01.330000Z",
    "requestObject": {"kind": "Pod", "metadata": {"name": "x"}, "spec": {"containers": [
        {"name": "a", "image": "registry.example/a:1"},
        {"name": "b", "image": "registry.example/b*", "securityContext": {"privileged": True}}]}},
    "annotations": {"authorization.k8s.io/decision": "allow"}}  # fmt: skip


def rule(detection: Any, title: str = "one", **more: Any) -> Obj:
    if "condition" not in detection:
        detection = {"sel": detection, "condition": "sel"}
    source = {"product": "kubernetes", "service": "audit"}
    return {"title": title, "id": title, "logsource": source, "detection": detection, **more}


def fires(detection: Any, event: Obj = EVENT) -> bool:
    return detections._read(rule(detection)["detection"], {}).test(detections._Line(event))


def files(*rules: Obj) -> list[Any]:
    return [("r.yml", load_documents("\n---\n".join(json.dumps(r) for r in rules)))]


def ask(*rules: Obj, names: dict[str, str] | None = None, accepted: tuple[str, ...] = ()) -> Obj:
    return detections.report(files(*rules), names or {}, accepted)


# ------------------------------------------------------------------------------------------------- the rules


def test_the_reference_implementation_says_the_same() -> None:
    held = json.loads((ROOT / "tests" / "data" / "sigma_answers.json").read_text(encoding="utf-8"))
    lines = [detections._Line(e) for e in held["events"]]
    fired = 0
    for detection, answers in held["rules"]:
        part = detections._read(detection, {})
        said = "".join("1" if part.test(x) else "0" for x in lines)
        assert said == answers, detection
        # What is known without a line is so for every line.
        assert part.always is None or set(said) == {"1" if part.always else "0"}, detection
        fired += said.count("1")
    assert len(held["rules"]) == 600 and fired > 2000


@pytest.mark.parametrize(("detection", "so"), [
    ({"verb": "CREATE"}, True), ({"verb|cased": "CREATE"}, False), ({"verb": "crea?e"}, True), ({"verb": "c*"}, True),
    ({"verb": ["get", "create"]}, True), ({"verb": "create", "objectRef.resource": "secrets"}, False),
    ({"responseStatus.code": 201}, True), ({"responseStatus.code": "201"}, True),
    ({"responseStatus.code|gte": 400}, False), ({"responseStatus.code|lt": 400}, True),
    # In a list any of the values will do.
    ({"requestObject.spec.containers.securityContext.privileged": True}, True),
    ({"requestObject.spec.containers.name": "b"}, True), ({"user.groups": "system:masters"}, False),
    ({"sourceIPs|cidr": "10.0.0.0/8"}, True), ({"sourceIPs|cidr": "192.168.0.0/16"}, False),
    # A key may hold dots itself.
    ({"annotations.authorization.k8s.io/decision": "allow"}, True),
    ({"user.extra.authentication.kubernetes.io/pod-name|exists": True}, True),
    ({"objectRef.subresource": None}, True), ({"objectRef.resource": None}, False),
    ({"objectRef.subresource|exists": False}, True), ({"user.username|re": "^system:serviceaccount:b.*ci$"}, True),
    ({"user.username|re": "SERVICEACCOUNT"}, False), ({"user.username|re|i": "SERVICEACCOUNT"}, True),
    ({"requestURI|contains|all": ["shop", "/pods"]}, True), ({"requestURI|contains|all": ["shop", "secrets"]}, False),
    ({"requestObject.spec.containers.image|endswith": r"b\*"}, True), ({"verb|endswith": r"\*"}, False),
    ({"verb|neq": "get"}, True), ({"verb|neq": "create"}, False),
    ({"objectRef.apiVersion|fieldref": "objectRef.resource"}, False),
    ({"user.username|contains|fieldref": "verb"}, False),
    (["kubectl", "no such word"], True), (["no such word"], False), ([{"verb": "get"}, {"verb": "create"}], True),
])  # fmt: skip
def test_what_a_search_finds(detection: Any, so: bool) -> None:
    assert fires(detection) is so


@pytest.mark.parametrize(("condition", "so"), [
    ("yes", True), ("not yes", False), ("no or yes", True), ("no and yes", False), ("not no and yes", True),
    ("yes or no and no", True), ("(yes or no) and no", False), ("1 of them", True), ("any of them", True),
    ("all of them", False), ("all of y*", True), ("1 of n*", False), ("not 1 of n*", True), ("all of yes", True),
    (["no", "yes"], True), ("not (no or yes)", False),
])  # fmt: skip
def test_what_a_condition_says(condition: Any, so: bool) -> None:
    assert fires({"yes": {"verb": "create"}, "no": {"verb": "get"}, "condition": condition}) is so


@pytest.mark.parametrize(("detection", "said"), [
    ({"verb|base64": "x"}, "the modifier base64"), ({"verb|re": "a(?=b)"}, "the regular expression"),
    ({"sel": {"verb": "get"}, "condition": "sel | count() > 5"}, "a condition that counts"),
    ({"sel": {"verb": "get"}, "timeframe": "5m", "condition": "sel"}, "a time frame"),
    ({"sel": {"verb": "get"}, "condition": "other"}, "no search of the rule"),
    ({"sel": {"verb": "get"}, "condition": "(sel"}, "not closed"),
    ({"sel": {"verb": "get"}, "condition": "sel sel"}, "sel"),
    ({"sel": {"verb": "get"}, "condition": "1 of nothing*"}, "names no search"),
    ({"sel": {}, "condition": "sel"}, "nothing in it"),
    ({"sel": {"verb": "get"}, "condition": None}, "without a condition"),
    ({"verb": {"a": 1}}, "a value of the kind dict"), ({"sourceIPs|cidr": "here"}, "no network"),
    ({"responseStatus.code|gt": "x"}, "takes a number"), ({"verb": []}, "has no value"),
    ({"verb|exists": "yes"}, "takes true or false"),
])  # fmt: skip
def test_a_rule_that_cannot_be_run_is_said_to_be(detection: Any, said: str) -> None:
    r = ask(rule(detection), *_ours())
    assert r["verdict"] == "not-determined" and detections.exit_code(r) == 5
    assert said in r["notDetermined"][0]["what"] and r["rules"][0]["state"] == "not-run"
    assert ask(rule(detection), *_ours(), accepted=(r["notDetermined"][0]["acceptAs"],))["verdict"] == "ok"


def test_rules_for_other_logs_are_left_out() -> None:
    other = {**rule({"verb": "get"}), "logsource": {"product": "windows"}}
    r = ask(other, {"kind": "ConfigMap"}, *_ours())
    assert r["verdict"] == "ok" and r["rulesForOtherLogs"] == 2
    joined = {"title": "many", "correlation": {"type": "event_count"}}
    assert "joins several events" in ask(joined, *_ours())["notDetermined"][0]["what"]
    assert "no rule in the files" in str(ask(other)["notDetermined"])


# ------------------------------------------------------------------------------------------------- the recordings


def _ours() -> list[Obj]:
    return [d.data for d in load_documents(OURS.read_text(encoding="utf-8"))]


def test_the_rules_that_come_along_see_every_attack() -> None:
    """The first recording that a rule is written for is in its place in the file, and it fires on that one."""
    r = ask(*_ours())
    assert r["verdict"] == "ok" and not r["findings"], r["findings"]
    assert all(a["seenBy"] for a in r["attacks"]) and len(r["attacks"]) == 21
    assert {x["state"] for x in r["rules"]} == {"seen"}
    loud = {x["title"]: x["ordinaryRequests"] for x in r["rules"] if x["ordinaryRequests"]}
    # Somebody looks for a fault with a shell, and an account that may read almost everything asks for Secrets.
    assert set(loud) == {"A command in a running container", "An application asks for what it may not have"}


def test_the_recordings_are_what_they_say() -> None:
    index, tapes = detections.recordings()
    assert index["kubernetes"].startswith("v1.") and len(tapes) == 22
    for t in tapes:
        ids = {x["auditID"] for x in t.lines}
        assert t.attack <= ids and (bool(t.attack) == bool(t.commands)), t.id
        assert all(x["apiVersion"] == "audit.k8s.io/v1" for x in t.lines)
        if t.attack:
            assert len(ids - t.attack) > 5, f"{t.id} has nothing going on beside it"
    whole = "\n".join(json.dumps(x) for t in tapes for x in t.lines)
    # No token, no key and nothing that a Secret holds
    for word in ("eyJ", "PRIVATE KEY", "for-a-test-only", "for a test only"):
        assert word not in whole, word
    secrets = [x for t in tapes for x in t.lines if (x.get("objectRef") or {}).get("resource") == "secrets"]
    assert secrets and not [x for x in secrets if "requestObject" in x or "responseObject" in x]


def test_a_recording_that_was_changed_is_refused(tmp_path: Path) -> None:
    detections.export(tmp_path / "out")
    index = json.loads((tmp_path / "out" / "index.json").read_text(encoding="utf-8"))
    one = index["recordings"][0]
    assert hashlib.sha256((tmp_path / "out" / f"{one['id']}.jsonl").read_bytes()).hexdigest() == one["sha256"]
    with gzip.open(tmp_path / one["file"], "wb") as f:
        f.write(b"{}\n")
    with pytest.raises(ValueError, match="is not the one"):
        detections.raw(one, tmp_path)
    with pytest.raises(FileExistsError):
        detections.export(tmp_path / "out")


def test_an_attack_that_no_rule_sees() -> None:
    r = ask(rule({"verb": "delete", "objectRef.resource": "events"}, "events"))
    assert r["verdict"] == "at-risk" and detections.exit_code(r) == 1
    missed = {f["objects"][0] for f in r["findings"] if f["id"] == "not-seen"}
    assert len(missed) == 20 and "traces-removed" not in missed
    assert ask(rule({"verb": "delete", "objectRef.resource": "events"}, "events"),
               accepted=tuple(f["acceptAs"] for f in r["findings"]))["verdict"] == "ok"  # fmt: skip


def test_only_what_the_attacker_did_counts() -> None:
    # The controllers write events and leases beside every attack.
    r = ask(rule({"user.username|startswith": "system:serviceaccount:kube-system:"}, "beside"))
    assert not [a for a in r["attacks"] if a["seenBy"]]
    assert r["rules"][0]["state"] == "silent" and r["rules"][0]["ordinaryRequests"] > 0


@pytest.mark.parametrize(("detection", "said"), [
    ({"verb": "create", "objectRef.resource": "pods", "capabilities": "*"}, "no audit event has a field capabilities"),
    ({"responseStatus.code": "ALLOW"}, "responseStatus.code is a number, and never 'ALLOW'"),
    ({"objectref.resource": "pods"}, "it is called objectRef"),
    ({"user.name": "x"}, "no audit event has a field user.name"),
    ({"a": {"verb": "create"}, "b": {"nope": 1}, "condition": "a and b"}, "no audit event has a field nope"),
    ({"a": {"verb": "create"}, "b": {"nope|exists": False}, "condition": "a and not b"}, "nope"),
    ({"verb|fieldref": "nope"}, "nope"),
])  # fmt: skip
def test_a_rule_that_can_never_fire(detection: Any, said: str) -> None:
    r = ask(rule(detection, "dead"), *_ours())
    f = r["findings"][0]
    assert f["id"] == "never-fires" and f["severity"] == "high" and said in f["title"], r
    assert r["rules"][0]["state"] == "never-fires"


def test_a_rule_that_may_fire_all_the_same() -> None:
    for detection in ({"a": {"verb": "create"}, "b": {"nope": 1}, "condition": "a or b"}, {"nope": None},
                      {"a": {"verb": "create"}, "b": {"nope": 1}, "condition": "a and not b"},
                      {"requestObject.anything.at.all": 1}, {"annotations.example.com/x": "y"}):  # fmt: skip
        assert ask(rule(detection), *_ours())["verdict"] == "ok"
    mapped = {"capabilities": "requestObject.spec.containers.securityContext.capabilities.add"}
    named = rule({"verb": "create", "objectRef.resource": "pods", "capabilities": "*"})
    assert ask(named, *_ours(), names=mapped)["verdict"] == "ok"


def test_a_log_of_your_own() -> None:
    line = json.dumps(EVENT)
    r = detections.on_a_log(files(*_ours()), {}, [line, line, ""])
    assert r["verdict"] == "at-risk" and r["events"] == 2
    f = next(f for f in r["findings"] if f["objects"] and "privileged" in f["title"])
    assert f["count"] == 2 and f["lines"][0]["user"] == "system:serviceaccount:build:ci" and f["severity"] == "high"
    assert len(f["lines"]) == 1
    # What was accepted is what those did, and not what somebody else does next.
    key = (f["acceptAs"],)
    more = {**EVENT, "user": {"username": "eve"}}
    r = detections.on_a_log(files(*_ours()), {}, [line], key)
    assert next(x["accepted"] for x in r["findings"] if "privileged" in x["title"])
    r = detections.on_a_log(files(*_ours()), {}, [line, json.dumps(more)], key)
    assert not next(x["accepted"] for x in r["findings"] if "privileged" in x["title"])
    assert "nothing here is accepted as" in str(r["notDetermined"])
    quiet = {**EVENT, "verb": "get", "userAgent": "app/1", "requestObject": None}
    assert detections.on_a_log(files(rule({"verb": "delete"})), {}, [json.dumps(quiet)])["verdict"] == "ok"
    # A log without the objects of requests says nothing about a rule that goes by them.
    bare = {k: v for k, v in EVENT.items() if k != "requestObject"}
    r = detections.on_a_log(files(rule({"requestObject.spec.hostPID": True})), {}, [json.dumps(bare)])
    assert r["verdict"] == "not-determined" and "no line of the log has that" in r["notDetermined"][0]["what"]
    r = detections.on_a_log(files(rule({"verb": "delete"})), {}, [line, "no json"])
    assert r["verdict"] == "not-determined" and "1 lines of the log cannot be read" in str(r["notDetermined"])
    assert "no audit event" in str(detections.on_a_log(files(rule({"verb": "x"})), {}, [])["notDetermined"])


def test_a_pattern_that_takes_too_long_ends_the_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(detections.re2, "Meter", lambda *_: _Spent())
    r = detections.on_a_log(files(rule({"verb": "c*e"})), {}, [json.dumps(EVENT)])
    assert r["verdict"] == "not-determined" and "takes too long" in r["notDetermined"][0]["what"]


class _Spent:
    def spend(self, steps: int) -> None:
        raise detections.re2.Re2Unsupported("more work than is followed here")


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    line = ["posture", "detections"]
    assert cli.main(line) == 0
    said = capsys.readouterr().out
    assert "21 attacks, recorded on Kubernetes" in said and "guard-taken-away: Deletes the binding" in said
    assert cli.main([*line, "-r", str(OURS)]) == 0
    assert "23 rules see 21 of 21 attacks" in capsys.readouterr().out
    (tmp_path / "r.yml").write_text(json.dumps(rule({"capabilities": "*"}, "Privileged pod")))
    assert cli.main([*line, "-r", str(tmp_path / "r.yml")]) == 1
    said = capsys.readouterr().out
    assert "HIGH Privileged pod can never fire: no audit event has a field capabilities" in said
    assert "--accept not-seen=all-secrets" in said
    assert cli.main([*line, "--export", str(tmp_path / "out")]) == 0
    capsys.readouterr()
    log = tmp_path / "out" / "all-secrets.jsonl"
    assert cli.main(["--format", "json", *line, "-r", str(OURS), "--log", str(log)]) == 1
    assert "Secrets of every namespace" in str(json.loads(capsys.readouterr().out)["findings"])
    for wrong in (["--log", str(log)], ["--export", str(tmp_path / "out")], ["-r", str(OURS), "--map", "x"],
                  ["-r", str(OURS), "--export", "y"]):  # fmt: skip
        assert cli.main([*line, *wrong]) == 2
        capsys.readouterr()
